package jobs

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/EdwardShen125/reeve/internal/wire"
)

var leaseNow = time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)

func leaseResources(ls []Lease) []string {
	var out []string
	for _, l := range ls {
		out = append(out, l.Resource)
	}
	return out
}

func countLeases(t *testing.T, s *Store) int {
	t.Helper()
	n := 0
	err := s.db.View(func(tx *bolt.Tx) error {
		if b := tx.Bucket(bucketLeases); b != nil {
			return b.ForEach(func(_, _ []byte) error { n++; return nil })
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// The bucket is created on the first write, as pairings and idempotency
// are: a store that never leased has none, and a state.db from before
// leases opens unchanged.
func TestLeaseBucketAppearsOnTheFirstWrite(t *testing.T) {
	s := open(t)
	if err := s.db.View(func(tx *bolt.Tx) error {
		if tx.Bucket(bucketLeases) != nil {
			t.Fatal("a store that never leased has a leases bucket")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AcquireLease("gpu:0", "pair:ed19:aaaa", time.Minute, leaseNow); err != nil {
		t.Fatal(err)
	}
	if countLeases(t, s) != 1 {
		t.Fatal("the lease was not written")
	}
}

// Acquire gives the resource to the holder until now+ttl; the holder
// re-acquires to extend; another principal's live lease is BusyLease,
// naming the resource and the expiry and never the holder.
func TestLeaseAcquireExtendAndBusy(t *testing.T) {
	s := open(t)
	l, err := s.AcquireLease("gpu:0", "pair:ed19:aaaa", time.Minute, leaseNow)
	if err != nil {
		t.Fatal(err)
	}
	if l.Resource != "gpu:0" || l.Holder != "pair:ed19:aaaa" || !l.ExpiresAt.Equal(leaseNow.Add(time.Minute)) {
		t.Fatalf("acquire: %+v", l)
	}
	if l.Card() != (wire.Lease{Resource: "gpu:0", ExpiresAt: leaseNow.Add(time.Minute)}) {
		t.Fatalf("card form: %+v", l.Card())
	}
	// The holder extends it from now.
	l, err = s.AcquireLease("gpu:0", "pair:ed19:aaaa", 2*time.Minute, leaseNow.Add(10*time.Second))
	if err != nil || !l.ExpiresAt.Equal(leaseNow.Add(130*time.Second)) {
		t.Fatalf("extend: %+v %v", l, err)
	}
	// Another principal: busy, with the resource and the expiry named
	// and neither identity in the text.
	_, err = s.AcquireLease("gpu:0", "ed19:bbbb", time.Minute, leaseNow.Add(20*time.Second))
	var busy *BusyLease
	if !errors.Is(err, ErrLeaseBusy) || !errors.As(err, &busy) {
		t.Fatalf("another holder's acquire: %v", err)
	}
	if busy.Resource != "gpu:0" || !busy.ExpiresAt.Equal(leaseNow.Add(130*time.Second)) {
		t.Fatalf("busy: %+v", busy)
	}
	if strings.Contains(err.Error(), "aaaa") || strings.Contains(err.Error(), "bbbb") {
		t.Fatalf("the busy text names a holder: %v", err)
	}
	// The holder's record is unchanged by the refused acquire.
	live, err := s.LiveLeases(leaseNow.Add(20 * time.Second))
	if err != nil || len(live) != 1 || live[0].Holder != "pair:ed19:aaaa" || !live[0].ExpiresAt.Equal(leaseNow.Add(130*time.Second)) {
		t.Fatalf("live: %+v %v", live, err)
	}
	// Another resource is another lease; the list is by resource.
	if _, err = s.AcquireLease("display", "ed19:bbbb", time.Minute, leaseNow); err != nil {
		t.Fatal(err)
	}
	if live, err = s.LiveLeases(leaseNow); err != nil || !slices.Equal(leaseResources(live), []string{"display", "gpu:0"}) {
		t.Fatalf("live by resource: %v %v", leaseResources(live), err)
	}
	// A sub-second expiry rounds up to the next second, RFC 3339 UTC: a
	// lease never runs out before its ttl.
	if l, err = s.AcquireLease("gpu:1", "ed19:bbbb", 1500*time.Millisecond, leaseNow.Add(700*time.Millisecond)); err != nil || !l.ExpiresAt.Equal(leaseNow.Add(3*time.Second)) {
		t.Fatalf("to the second: %+v %v", l, err)
	}
	// A whole-second now + ttl stays as it is, in UTC.
	if l, err = s.AcquireLease("gpu:2", "ed19:bbbb", time.Minute, leaseNow.In(time.FixedZone("x", 3600))); err != nil || !l.ExpiresAt.Equal(leaseNow.Add(time.Minute)) || l.ExpiresAt.Location() != time.UTC {
		t.Fatalf("whole second: %+v %v", l, err)
	}
}

// Expiry is judged on read: a lease is live while now is before its
// expiresAt, gone at it, and the read that notices deletes the record.
func TestLeaseExpiryIsJudgedOnRead(t *testing.T) {
	s := open(t)
	if _, err := s.AcquireLease("gpu:0", "a", time.Second, leaseNow); err != nil {
		t.Fatal(err)
	}
	// A millisecond before: still live, nothing deleted.
	if live, err := s.LiveLeases(leaseNow.Add(999 * time.Millisecond)); err != nil || len(live) != 1 {
		t.Fatalf("before the expiry: %+v %v", live, err)
	}
	if countLeases(t, s) != 1 {
		t.Fatal("a live lease was deleted")
	}
	// At the expiry: gone, and the record with it.
	if live, err := s.LiveLeases(leaseNow.Add(time.Second)); err != nil || len(live) != 0 {
		t.Fatalf("at the expiry: %+v %v", live, err)
	}
	if countLeases(t, s) != 0 {
		t.Fatal("an expired lease stayed in the bucket")
	}
	// The resource is free for the next principal.
	if l, err := s.AcquireLease("gpu:0", "b", time.Minute, leaseNow.Add(time.Second)); err != nil || l.Holder != "b" {
		t.Fatalf("after the expiry: %+v %v", l, err)
	}
	// An acquire takes over an expired record of another holder without
	// a LiveLeases pass in between.
	if _, err := s.AcquireLease("display", "a", time.Second, leaseNow); err != nil {
		t.Fatal(err)
	}
	if l, err := s.AcquireLease("display", "b", time.Minute, leaseNow.Add(2*time.Second)); err != nil || l.Holder != "b" {
		t.Fatalf("takeover of an expired lease: %+v %v", l, err)
	}
}

// Release ends the holder's lease and answers it; a free resource is not
// an error; another principal's live lease is BusyLease; DropLease ends
// any holder's (the owner's path).
func TestLeaseReleaseByHolderAndOwner(t *testing.T) {
	s := open(t)
	if l, held, err := s.ReleaseLease("gpu:0", "a", leaseNow); err != nil || held || l != (Lease{}) {
		t.Fatalf("releasing a free resource: %+v %v %v", l, held, err)
	}
	if _, err := s.AcquireLease("gpu:0", "a", time.Minute, leaseNow); err != nil {
		t.Fatal(err)
	}
	_, _, err := s.ReleaseLease("gpu:0", "b", leaseNow)
	if !errors.Is(err, ErrLeaseBusy) {
		t.Fatalf("another principal's release: %v", err)
	}
	if live, _ := s.LiveLeases(leaseNow); len(live) != 1 {
		t.Fatalf("the refused release deleted the lease: %+v", live)
	}
	l, held, err := s.ReleaseLease("gpu:0", "a", leaseNow)
	if err != nil || !held || l.Holder != "a" {
		t.Fatalf("the holder's release: %+v %v %v", l, held, err)
	}
	if countLeases(t, s) != 0 {
		t.Fatal("the release left the record")
	}
	// The owner's path ends any lease, and says whether there was one.
	if _, err = s.AcquireLease("gpu:0", "a", time.Minute, leaseNow); err != nil {
		t.Fatal(err)
	}
	if l, held, err := s.DropLease("gpu:0", leaseNow); err != nil || !held || l.Holder != "a" {
		t.Fatalf("drop: %+v %v %v", l, held, err)
	}
	if _, held, err := s.DropLease("gpu:0", leaseNow); err != nil || held {
		t.Fatalf("drop of a free resource: %v %v", held, err)
	}
	// A release past the expiry is a release of a free resource, not a
	// refusal of the expired holder.
	if _, err = s.AcquireLease("gpu:0", "a", time.Second, leaseNow); err != nil {
		t.Fatal(err)
	}
	if _, held, err := s.ReleaseLease("gpu:0", "b", leaseNow.Add(time.Second)); err != nil || held {
		t.Fatalf("release past the expiry by another: %v %v", held, err)
	}
}

// A lease is a durable record: it is there after the store is reopened.
func TestLeaseSurvivesReopen(t *testing.T) {
	home := t.TempDir()
	s, err := Open(home)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AcquireLease("gpu:0", "a", time.Minute, time.Now()); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s, err = Open(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	live, err := s.LiveLeases(time.Now())
	if err != nil || len(live) != 1 || live[0].Resource != "gpu:0" || live[0].Holder != "a" {
		t.Fatalf("after the reopen: %+v %v", live, err)
	}
}

// A record needs a resource, a holder and a positive ttl.
func TestLeaseRefusesAnEmptyResourceHolderAndTTL(t *testing.T) {
	s := open(t)
	for _, c := range []struct {
		resource, holder string
		ttl              time.Duration
	}{
		{"", "a", time.Minute}, {"gpu:0", "", time.Minute}, {"gpu:0", "a", 0}, {"gpu:0", "a", -time.Minute},
	} {
		if _, err := s.AcquireLease(c.resource, c.holder, c.ttl, leaseNow); err == nil {
			t.Fatalf("%+v was accepted", c)
		}
	}
	if countLeases(t, s) != 0 {
		t.Fatal("a refused lease was written")
	}
}
