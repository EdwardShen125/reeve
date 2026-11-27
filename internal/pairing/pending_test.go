package pairing

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/identity"
)

func signingKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	return priv
}

// identityNodeID is the identity package's derivation, for the equality test.
func identityNodeID(pub ed25519.PublicKey) string { return identity.NodeID(pub) }

func validPending(t *testing.T) Pending {
	t.Helper()
	key := signingKey(t)
	enc, _, err := GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	return Pending{
		NodeID:        KeyID(key.Public().(ed25519.PublicKey)),
		SigningKey:    key.Public().(ed25519.PublicKey),
		EncryptionKey: enc,
		Surfaces:      []string{"exec"},
		ClientInfo:    map[string]string{"name": "mac-studio", "version": "0.1"},
	}
}

// A valid request is added with a fresh pairing id and its first-seen time,
// read back intact, and removed.
func TestAPendingRequestRoundTrips(t *testing.T) {
	l := NewPendingList()
	now := time.Unix(1_700_000_000, 0).UTC()
	p := validPending(t)
	id, err := l.Add(p, now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(id, "p-") || len(id) != 2+12 {
		t.Fatalf("pairing id %q", id)
	}
	got, ok := l.Get(id)
	if !ok {
		t.Fatal("the request was not stored")
	}
	if got.NodeID != p.NodeID || !slices.Equal(got.SigningKey, p.SigningKey) || !slices.Equal(got.EncryptionKey, p.EncryptionKey) ||
		!slices.Equal(got.Surfaces, p.Surfaces) || got.ClientInfo["name"] != "mac-studio" || !got.FirstSeen.Equal(now) || got.PairingID != id {
		t.Fatalf("stored %+v", got)
	}
	// The list holds its own copy of the caller's slices and maps.
	p.Surfaces[0] = "delegate"
	p.ClientInfo["name"] = "evil"
	if got, _ = l.Get(id); got.Surfaces[0] != "exec" || got.ClientInfo["name"] != "mac-studio" {
		t.Fatal("the list aliases the caller's slices")
	}
	l.Remove(id)
	if _, ok := l.Get(id); ok {
		t.Fatal("the request survived Remove")
	}
	// Removing an unknown id is a no-op.
	l.Remove("p-nobody")
	// Two ids are fresh.
	a := NewPairingID()
	b := NewPairingID()
	if a == b || len(a) != 14 || strings.TrimLeft(a[2:], "0123456789abcdef") != "" {
		t.Fatalf("ids %q %q", a, b)
	}
}

// Add validates the request and names the field that is wrong: the node
// id must derive from the signing key, the encryption key is 32 bytes, and
// the surfaces are non-empty and each one of exec, delegate, transfer.
func TestAddValidatesAndNamesTheField(t *testing.T) {
	l := NewPendingList()
	now := time.Now()
	add := func(mutate func(*Pending)) error {
		p := validPending(t)
		mutate(&p)
		_, err := l.Add(p, now)
		return err
	}
	cases := []struct {
		name, field string
		mutate      func(*Pending)
	}{
		{"wrong node id", "nodeId", func(p *Pending) { p.NodeID = "ed19:0000000000000000" }},
		{"empty node id", "nodeId", func(p *Pending) { p.NodeID = "" }},
		{"short signing key", "signingKey", func(p *Pending) { p.SigningKey = p.SigningKey[:31] }},
		{"nil signing key", "signingKey", func(p *Pending) { p.SigningKey = nil }},
		{"short encryption key", "encryptionKey", func(p *Pending) { p.EncryptionKey = p.EncryptionKey[:31] }},
		{"nil encryption key", "encryptionKey", func(p *Pending) { p.EncryptionKey = nil }},
		{"no surfaces", "surfaces", func(p *Pending) { p.Surfaces = nil }},
		{"empty surfaces", "surfaces", func(p *Pending) { p.Surfaces = []string{} }},
		{"unknown surface", "surfaces", func(p *Pending) { p.Surfaces = []string{"exec", "shell"} }},
		{"empty surface", "surfaces", func(p *Pending) { p.Surfaces = []string{""} }},
	}
	for _, c := range cases {
		err := add(c.mutate)
		if !errors.Is(err, ErrInvalidPending) {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if !strings.Contains(err.Error(), c.field) {
			t.Errorf("%s: error %q does not name %s", c.name, err, c.field)
		}
	}
	if l.Len() != 0 {
		t.Fatalf("%d invalid requests were stored", l.Len())
	}
	// Every valid surface is accepted, in any order.
	for _, s := range []string{"exec", "delegate", "transfer"} {
		if err := add(func(p *Pending) { p.Surfaces = []string{s} }); err != nil {
			t.Errorf("surface %s: %v", s, err)
		}
	}
	// A caller that brings its own id keeps it.
	if err := add(func(p *Pending) { p.PairingID = "p-abcdef012345" }); err != nil {
		t.Fatal(err)
	}
	if _, ok := l.Get("p-abcdef012345"); !ok {
		t.Fatal("the caller's id was not kept")
	}
	// The same id twice is refused, not overwritten.
	err := add(func(p *Pending) { p.PairingID = "p-abcdef012345" })
	if !errors.Is(err, ErrDuplicatePending) {
		t.Fatalf("duplicate id: %v", err)
	}
}

// Expire drops the requests older than an hour and says how many; the
// ones within the hour stay.
func TestExpireDropsRequestsOlderThanAnHour(t *testing.T) {
	l := NewPendingList()
	t0 := time.Unix(1_700_000_000, 0).UTC()
	ids := make([]string, 3)
	for i := range ids {
		id, err := l.Add(validPending(t), t0.Add(time.Duration(i)*time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		ids[i] = id
	}
	if n := l.Expire(t0.Add(30 * time.Minute)); n != 0 {
		t.Fatalf("expired %d at 30 minutes", n)
	}
	// At 61 minutes the first (0 min) is gone and the other two (1, 2 min)
	// are not; at 62 the second goes too.
	if n := l.Expire(t0.Add(61 * time.Minute)); n != 1 {
		t.Fatalf("expired %d at 61 minutes, want 1", n)
	}
	if _, ok := l.Get(ids[0]); ok {
		t.Fatal("the oldest request survived")
	}
	for _, id := range ids[1:] {
		if _, ok := l.Get(id); !ok {
			t.Fatalf("a request within the hour expired: %s", id)
		}
	}
	if n := l.Expire(t0.Add(62 * time.Minute)); n != 1 {
		t.Fatalf("expired %d at 62 minutes, want 1", n)
	}
	if _, ok := l.Get(ids[2]); !ok {
		t.Fatal("a request within the hour expired")
	}
	// Exactly an hour old is still pending; a second past is not.
	t1 := time.Unix(1_700_000_000, 0).UTC()
	id, _ := l.Add(validPending(t), t1)
	if n := l.Expire(t1.Add(PendingTTL)); n != 0 {
		t.Fatalf("expired %d exactly at the ttl", n)
	}
	if n := l.Expire(t1.Add(PendingTTL + time.Second)); n != 1 {
		t.Fatalf("expired %d a second past the ttl, want 1", n)
	}
	_ = id
	if l.Len() != 1 {
		t.Fatalf("%d left", l.Len())
	}
}

// All is every pending request, oldest first.
func TestAllListsPendingRequestsOldestFirst(t *testing.T) {
	l := NewPendingList()
	t0 := time.Unix(1_700_000_000, 0).UTC()
	for i := 3; i > 0; i-- {
		if _, err := l.Add(validPending(t), t0.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	all := l.All()
	if len(all) != 3 {
		t.Fatalf("%d pending", len(all))
	}
	for i := 1; i < len(all); i++ {
		if all[i-1].FirstSeen.After(all[i].FirstSeen) {
			t.Fatalf("not oldest first: %v", all)
		}
	}
}

// KeyID is the identity package's node id: ed19: plus the first 8 bytes of
// the public key in hex.
func TestKeyIDMatchesTheIdentityNodeID(t *testing.T) {
	key := signingKey(t)
	pub := key.Public().(ed25519.PublicKey)
	id := KeyID(pub)
	if id != identityNodeID(pub) {
		t.Fatalf("KeyID %q, identity.NodeID %q", id, identityNodeID(pub))
	}
	if len(id) != 5+16 || id[:5] != "ed19:" {
		t.Fatalf("KeyID %q", id)
	}
	if KeyID(nil) != "" || KeyID(pub[:31]) != "" {
		t.Fatal("a key of the wrong size has a node id")
	}
}
