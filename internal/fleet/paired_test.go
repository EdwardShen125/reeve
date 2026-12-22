package fleet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// A node this machine holds a pairing credential for is a peer: read at
// every refresh, so a pairing that just landed shows up without a restart;
// fetched pinned to the id the credential is keyed by; never forgotten
// while it is away, since the owner vouched for it — unlike a record the
// network sent.
func TestPairedPeersArePeers(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	nodeID := identity.NodeID(key.Public())
	now := time.Now()
	peer := peerCard("dev-win", now)
	peer.NodeID = nodeID
	srv, addr := serveCardTLS(t, key, trimmedOf(peer))

	paired := map[string]string{}
	buf := &bytes.Buffer{}
	f := New(Options{Self: "ed19:0000000000000001", Log: slog.New(slog.NewTextHandler(buf, nil)), Paired: func() map[string]string { return paired }})

	if err := f.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh with no pairing: %v", err)
	}
	if got := f.Peers(); len(got) != 0 {
		t.Fatalf("Peers() before the pairing landed: %v", got)
	}

	// The pairing lands: the next refresh fetches it, no restart.
	paired[addr] = nodeID
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if got := f.Peers(); len(got) != 1 || got[0] != BaseURL(addr) {
		t.Fatalf("Peers() = %v, want the paired address", got)
	}
	if r := f.Resolve("dev-win"); len(r) != 1 || r[0].Addr != BaseURL(addr) {
		t.Fatalf("Resolve(name) = %+v", r)
	}
	if strings.Contains(buf.String(), "not answering") {
		t.Fatalf("a healthy paired peer logged a failure: %s", buf)
	}

	// Away for longer than a discovered peer's TTL: still a peer, its
	// card stale, and back once it answers.
	srv.Close()
	later := now.Add(3 * wire.CardTTL)
	f.opt.Now = func() time.Time { return later }
	for range 3 {
		_ = f.Refresh(context.Background())
	}
	if got := f.Peers(); len(got) != 1 {
		t.Fatalf("a paired peer was forgotten while away: %v", got)
	}
	if c, ok := f.Lookup(nodeID); !ok || !c.Stale {
		t.Fatalf("the away peer's card: ok=%v stale=%v", ok, c.Stale)
	}
	// A malformed pin or address is left out, never dialed.
	paired["not a url"] = "not-a-node"
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh with a malformed pairing: %v", err)
	}
	if got := f.Peers(); len(got) != 1 {
		t.Fatalf("a malformed pairing became a peer: %v", got)
	}
	delete(paired, "not a url")

	// A server whose key is not the pin's is refused, as a discovered
	// peer's is: the record, the leaf and the card must agree.
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	otherCard := peerCard("other", now)
	otherCard.NodeID = identity.NodeID(other.Public())
	s2, addr2 := serveCardTLS(t, other, trimmedOf(otherCard))
	defer s2.Close()
	paired[addr2] = identity.NodeID(key.Public())
	_ = f.Refresh(context.Background())
	if r := f.Resolve(nodeID); len(r) != 1 || r[0].Addr != BaseURL(addr) {
		t.Fatalf("another key's server was cached for the paired node: %+v", r)
	}

	// A static entry and a pairing naming one address: one peer.
	f.opt.Peers = []string{addr2 + "#" + identity.NodeID(other.Public())}
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if got := f.Peers(); len(got) != 2 {
		t.Fatalf("Peers() = %v, want the two addresses once each", got)
	}
	if r := f.Resolve(otherCard.NodeID); len(r) != 1 || r[0].Name != "other" {
		t.Fatalf("the static entry at the paired address: %+v", r)
	}
}
