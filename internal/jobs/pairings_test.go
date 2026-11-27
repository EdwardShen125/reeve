package jobs

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/EdwardShen125/reeve/internal/wire"
)

func pairing(node string) Pairing {
	return Pairing{
		NodeID:      node,
		SigningKey:  bytes.Repeat([]byte{7}, 32),
		TokenSHA256: bytes.Repeat([]byte{9}, 32),
		Surfaces:    []string{"exec", "transfer"},
		Owner:       false,
	}
}

// A pairing round-trips under its node id with every field intact; an
// unknown node is not found; CreatedAt is stamped when the caller set none.
func TestAPairingRoundTripsUnderItsNodeID(t *testing.T) {
	s := open(t)
	p := pairing("ed19:0b77ccdd")
	p.Owner = true
	if err := s.PutPairing(p); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.Pairing("ed19:0b77ccdd")
	if err != nil || !ok {
		t.Fatalf("pairing: ok=%v err=%v", ok, err)
	}
	if !bytes.Equal(got.SigningKey, p.SigningKey) || !bytes.Equal(got.TokenSHA256, p.TokenSHA256) ||
		!got.Owner || !slices.Equal(got.Surfaces, []string{"exec", "transfer"}) || got.CreatedAt.IsZero() || !got.LastSeen.Equal(got.CreatedAt) {
		t.Fatalf("pairing came back %+v", got)
	}
	if _, ok, _ = s.Pairing("ed19:nobody"); ok {
		t.Fatal("an unknown node was found")
	}
	// The stored copy does not alias the caller's slices.
	p.Surfaces[0] = "delegate"
	if got, _, _ = s.Pairing("ed19:0b77ccdd"); got.Surfaces[0] != "exec" {
		t.Fatalf("the store aliases the caller's surfaces: %v", got.Surfaces)
	}
}

// PutPairing replaces a record (re-approval) and keeps the first CreatedAt.
func TestPutPairingReplacesAndKeepsCreatedAt(t *testing.T) {
	s := open(t)
	first := pairing("ed19:aaaa")
	first.CreatedAt = time.Unix(100, 0).UTC()
	if err := s.PutPairing(first); err != nil {
		t.Fatal(err)
	}
	second := first
	second.Surfaces = []string{"exec", "delegate"}
	if err := s.PutPairing(second); err != nil {
		t.Fatal(err)
	}
	got, _, _ := s.Pairing("ed19:aaaa")
	if !got.CreatedAt.Equal(first.CreatedAt) || !slices.Equal(got.Surfaces, second.Surfaces) {
		t.Fatalf("replace lost the record: %+v", got)
	}
}

// Pairings lists every record by node id; TouchPairing moves LastSeen only;
// DeletePairing removes it and a second delete is ErrNotFound.
func TestPairingsListTouchAndDelete(t *testing.T) {
	s := open(t)
	for _, id := range []string{"ed19:cc", "ed19:aa", "ed19:bb"} {
		if err := s.PutPairing(pairing(id)); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.Pairings()
	if err != nil || len(list) != 3 {
		t.Fatalf("pairings: %d %v", len(list), err)
	}
	if !slices.Equal([]string{list[0].NodeID, list[1].NodeID, list[2].NodeID}, []string{"ed19:aa", "ed19:bb", "ed19:cc"}) {
		t.Fatalf("not sorted by node id: %v", list)
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	if err := s.TouchPairing("ed19:bb", now); err != nil {
		t.Fatal(err)
	}
	got, _, _ := s.Pairing("ed19:bb")
	if !got.LastSeen.Equal(now) || !got.CreatedAt.Equal(list[1].CreatedAt) {
		t.Fatalf("touch moved the wrong field: %+v", got)
	}
	if err := s.TouchPairing("ed19:nobody", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("touching an unknown node: %v", err)
	}
	if err := s.DeletePairing("ed19:bb"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Pairing("ed19:bb"); ok {
		t.Fatal("the pairing survived its deletion")
	}
	if err := s.DeletePairing("ed19:bb"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleting an unknown node: %v", err)
	}
	if list, _ = s.Pairings(); len(list) != 2 {
		t.Fatalf("after the delete: %d pairings", len(list))
	}
}

// The pairing record is the wire the daemon reads back after a restart:
// the node key, the token hash, the surfaces and the owner flag.
func TestAPairingSurvivesReopeningTheStore(t *testing.T) {
	home := t.TempDir()
	s, err := Open(home)
	if err != nil {
		t.Fatal(err)
	}
	p := pairing("ed19:7f00")
	p.Owner = true
	if err := s.PutPairing(p); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	got, ok, err := s.Pairing("ed19:7f00")
	if err != nil || !ok || !got.Owner || !bytes.Equal(got.TokenSHA256, p.TokenSHA256) {
		t.Fatalf("after reopen: ok=%v err=%v %+v", ok, err, got)
	}
}

// A store that has never held a pairing answers every read and every
// update on an unknown node as not found, and never creates the bucket.
func TestAPairingStoreWithNoBucketAnswersNotFound(t *testing.T) {
	s := open(t)
	now := time.Unix(1_700_000_000, 0).UTC()
	if err := s.TouchPairing("ed19:nobody", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("touch without a bucket: %v", err)
	}
	if err := s.DeletePairing("ed19:nobody"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete without a bucket: %v", err)
	}
	if _, ok, err := s.Pairing("ed19:nobody"); err != nil || ok {
		t.Fatalf("read without a bucket: ok=%v err=%v", ok, err)
	}
	if list, err := s.Pairings(); err != nil || len(list) != 0 {
		t.Fatalf("list without a bucket: %v %v", list, err)
	}
	_ = s.db.View(func(tx *bolt.Tx) error {
		if tx.Bucket(bucketPairings) != nil {
			t.Error("a read created the pairings bucket")
		}
		return nil
	})
}

// A principal with a stored surface grant is what policy needs: the
// record's surfaces feed wire.Principal.Surfaces.
func TestPairingSurfacesFeedThePrincipal(t *testing.T) {
	s := open(t)
	if err := s.PutPairing(pairing("ed19:1234")); err != nil {
		t.Fatal(err)
	}
	got, _, _ := s.Pairing("ed19:1234")
	p := wire.Principal{Subject: got.NodeID, Kind: "paired", Source: "pairing", Owner: got.Owner, Surfaces: got.Surfaces}
	if !slices.Contains(p.Surfaces, "exec") || p.Owner {
		t.Fatalf("principal %+v", p)
	}
}
