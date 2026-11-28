package jobs

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// digest is a scope key the way the daemon spells one: 32 bytes.
func digest(b byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = b
	}
	return k
}

// reserve asserts the verdict of one ReserveIdempotency call.
func reserve(t *testing.T, s *Store, key []byte, hash string, want IdemStatus) IdemRecord {
	t.Helper()
	rec, status, err := s.ReserveIdempotency(key, hash)
	if err != nil {
		t.Fatal(err)
	}
	if status != want {
		t.Fatalf("status %q, want %q (record %+v)", status, want, rec)
	}
	return rec
}

// A key is reserved once: the next request with the same body finds it in
// flight until the holder completes, and the one with another body is a
// conflict whatever the first one's state.
func TestReserveIdempotencyAnswersReservedInflightConflictAndReplay(t *testing.T) {
	s := open(t)
	k, other := digest(1), digest(2)
	h1, h2 := "sha256:"+string(bytes.Repeat([]byte("a"), 64)), "sha256:"+string(bytes.Repeat([]byte("b"), 64))
	result := wire.Job{JobID: "j-1", State: wire.JobSubmitted}

	rec := reserve(t, s, k, h1, IdemReserved)
	if rec.State != IdemNew || rec.BodyHash != h1 || rec.At == 0 || len(rec.Result) != 0 {
		t.Fatalf("reserved record %+v", rec)
	}
	// The same key and body while the holder is in flight.
	if rec = reserve(t, s, k, h1, IdemInflight); rec.State != IdemNew {
		t.Fatalf("in-flight record %+v", rec)
	}
	// The same key, another body: a conflict, and nothing is written over
	// the holder's record.
	reserve(t, s, k, h2, IdemConflict)
	reserve(t, s, k, h1, IdemInflight)
	// Another key is another record.
	reserve(t, s, other, h1, IdemReserved)

	if err := s.CompleteIdempotency(k, h1, result); err != nil {
		t.Fatal(err)
	}
	rec = reserve(t, s, k, h1, IdemReplay)
	if rec.State != IdemDone {
		t.Fatalf("replayed record %+v", rec)
	}
	want, _ := json.Marshal(result)
	if !bytes.Equal(rec.Result, want) {
		t.Fatalf("stored result %s, want %s", rec.Result, want)
	}
	// At stays the reservation's: the retention counts from the request.
	reserve(t, s, k, h2, IdemConflict)
	if n := countBucket(t, s); n != 2 {
		t.Fatalf("%d records, want 2", n)
	}
}

// Complete lands only on the record the caller holds: the key it reserved,
// for the body it reserved, still new. Anything else is ErrIdemLost and
// changes nothing.
func TestCompleteIdempotencyRefusesAKeyTheCallerDoesNotHold(t *testing.T) {
	s := open(t)
	k := digest(3)
	h1, h2 := "sha256:h1", "sha256:h2"
	reserve(t, s, k, h1, IdemReserved)
	if err := s.CompleteIdempotency(k, h2, wire.Job{JobID: "x"}); !errors.Is(err, ErrIdemLost) {
		t.Fatalf("another body: %v", err)
	}
	if err := s.CompleteIdempotency(digest(4), h1, wire.Job{JobID: "x"}); !errors.Is(err, ErrIdemLost) {
		t.Fatalf("an unknown key: %v", err)
	}
	if err := s.CompleteIdempotency(k, h1, make(chan int)); err == nil {
		t.Fatal("a result that cannot be encoded was accepted")
	}
	if rec := reserve(t, s, k, h1, IdemInflight); rec.State != IdemNew {
		t.Fatalf("the record changed: %+v", rec)
	}
	// Completed once, a second Complete is lost: the record is done.
	if err := s.CompleteIdempotency(k, h1, wire.Job{JobID: "j-9"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteIdempotency(k, h1, wire.Job{JobID: "j-10"}); !errors.Is(err, ErrIdemLost) {
		t.Fatalf("a second complete: %v", err)
	}
	if rec := reserve(t, s, k, h1, IdemReplay); !bytes.Contains(rec.Result, []byte("j-9")) {
		t.Fatalf("the record after a second complete: %+v", rec)
	}
}

// Release gives the key back: the record is gone and the next reserve is a
// fresh one. A record that is not the caller's (another body, or done) is
// left alone, and releasing nothing is not an error.
func TestReleaseIdempotencyFreesTheKeyAndSparesOthers(t *testing.T) {
	s := open(t)
	k := digest(5)
	h1, h2 := "sha256:h1", "sha256:h2"
	if err := s.ReleaseIdempotency(k, h1); err != nil {
		t.Fatalf("releasing a key nobody holds: %v", err)
	}
	reserve(t, s, k, h1, IdemReserved)
	if err := s.ReleaseIdempotency(k, h2); err != nil {
		t.Fatal(err)
	}
	reserve(t, s, k, h1, IdemInflight) // another body's release changed nothing
	if err := s.ReleaseIdempotency(k, h1); err != nil {
		t.Fatal(err)
	}
	rec := reserve(t, s, k, h1, IdemReserved) // free again: the retry runs
	if rec.State != IdemNew {
		t.Fatalf("%+v", rec)
	}
	// A done record is the key's answer until it ages out: not released.
	if err := s.CompleteIdempotency(k, h1, wire.Job{JobID: "j-1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReleaseIdempotency(k, h1); err != nil {
		t.Fatal(err)
	}
	reserve(t, s, k, h1, IdemReplay)
}

// Keys are kept 24 h on the store's clock: a record past the retention is
// swept by the next reserve, whatever its state, and a key that aged out
// is free again.
func TestIdempotencyRecordsOlderThanADayAreSweptAtTheNextReserve(t *testing.T) {
	s := open(t)
	now := time.Unix(1_800_000_000, 0).UTC()
	s.now = func() time.Time { return now }
	old, oldDone, fresh := digest(6), digest(7), digest(8)
	h := "sha256:h"
	reserve(t, s, old, h, IdemReserved)
	reserve(t, s, oldDone, h, IdemReserved)
	if err := s.CompleteIdempotency(oldDone, h, wire.Job{JobID: "j-old"}); err != nil {
		t.Fatal(err)
	}
	// 23 h 59 m 59 s later both are kept: the second one answers.
	now = now.Add(IdempotencyRetention - time.Second)
	reserve(t, s, old, h, IdemInflight)
	reserve(t, s, oldDone, h, IdemReplay)
	// One second more: both are gone, and the keys are free.
	now = now.Add(2 * time.Second)
	reserve(t, s, fresh, h, IdemReserved)
	if n := countBucket(t, s); n != 1 {
		t.Fatalf("%d records after the sweep, want 1", n)
	}
	rec := reserve(t, s, old, h, IdemReserved)
	if rec.At != now.Unix() {
		t.Fatalf("the re-reserved record is stamped %d, want %d", rec.At, now.Unix())
	}
	reserve(t, s, oldDone, h, IdemReserved)
	if rec := reserve(t, s, fresh, h, IdemInflight); rec.At != now.Unix() {
		t.Fatalf("the fresh record was re-stamped: %+v", rec)
	}
}

// The bucket holds a digest as its key and a hash as its body: never the
// key as sent, never the body as sent. A value decodes as a record whose
// hash is the protocol's spelling.
func TestTheIdempotencyBucketHoldsDigestsAndHashesOnly(t *testing.T) {
	s := open(t)
	k := digest(9)
	h := "sha256:" + string(bytes.Repeat([]byte("c"), 64))
	reserve(t, s, k, h, IdemReserved)
	if err := s.CompleteIdempotency(k, h, wire.Job{JobID: "j-1"}); err != nil {
		t.Fatal(err)
	}
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketIdempotency)
		if b == nil {
			t.Fatal("no idempotency bucket after a reserve")
		}
		return b.ForEach(func(k, v []byte) error {
			if len(k) != 32 {
				t.Errorf("key is %d bytes, want the 32 of a sha256: %x", len(k), k)
			}
			var rec IdemRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			if rec.BodyHash != h || rec.State != IdemDone {
				t.Errorf("record %+v", rec)
			}
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
}

// countBucket is the number of records in the bucket.
func countBucket(t *testing.T, s *Store) int {
	t.Helper()
	n := 0
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketIdempotency)
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, _ []byte) error { n++; return nil })
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}
