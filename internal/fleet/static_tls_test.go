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

// A TLS-only listener on a network without multicast is a static entry with
// the node id after `#`: the card is fetched over TLS pinned to that id and
// cached under the address alone, so Resolve hands `pair request --to` the
// URL and the card's node id, exactly as an mDNS peer would.
func TestStaticPeerOverTLSIsPinnedToItsNodeID(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, ed25519.SeedSize))
	nodeID := identity.NodeID(key.Public())
	now := time.Now()
	peer := peerCard("win-box", now)
	peer.NodeID = nodeID
	_, addr := serveCardTLS(t, key, trimmedOf(peer))
	buf := &bytes.Buffer{}
	f := New(Options{Peers: []string{addr + "#" + nodeID}, Self: "ed19:0000000000000001", Log: slog.New(slog.NewTextHandler(buf, nil))})

	if err := f.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	cards := f.Cards()
	if len(cards) != 1 || cards[0].Name != "win-box" || cards[0].NodeID != nodeID {
		t.Fatalf("cards = %+v", cards)
	}
	if r := f.Resolve(nodeID); len(r) != 1 || r[0].Addr != addr {
		t.Fatalf("Resolve(nodeID) = %+v, want the address without the pin %q", r, addr)
	}
	if r := f.Resolve("win-box"); len(r) != 1 || r[0].Addr != addr || r[0].NodeID != nodeID {
		t.Fatalf("Resolve(name) = %+v", r)
	}
	if got := f.Peers(); len(got) != 1 || got[0] != addr {
		t.Fatalf("Peers() = %v, want [%s]", got, addr)
	}
	if strings.Contains(buf.String(), "level=WARN") {
		t.Fatalf("a healthy pinned peer warned: %s", buf)
	}
}

// The pin is three facts that must agree: the entry's node id, the TLS leaf
// and the card. A server whose key is not the pin's fails the handshake, and
// a card naming another node under the right key is refused; either way the
// entry is a static failure the caller retries, and nothing is cached.
func TestStaticPeerOverTLSRefusesAnotherNode(t *testing.T) {
	pinned := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, ed25519.SeedSize))
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x22}, ed25519.SeedSize))
	nodeID := identity.NodeID(pinned.Public())
	now := time.Now()

	// Another machine answering at the address.
	card := peerCard("liar", now)
	card.NodeID = nodeID // claims the pinned node, but the leaf is another key's
	_, otherAddr := serveCardTLS(t, other, trimmedOf(card))
	// The pinned key's leaf, a card naming some other node.
	liar := peerCard("liar", now)
	liar.NodeID = identity.NodeID(other.Public())
	_, liarAddr := serveCardTLS(t, pinned, trimmedOf(liar))

	buf := &bytes.Buffer{}
	f := New(Options{Peers: []string{otherAddr + "#" + nodeID, liarAddr + "#" + nodeID}, Self: "ed19:0000000000000001", Log: slog.New(slog.NewTextHandler(buf, nil))})
	err := f.Refresh(context.Background())
	if err == nil {
		t.Fatal("Refresh accepted a pinned entry answered by another node")
	}
	if !strings.Contains(err.Error(), otherAddr) || !strings.Contains(err.Error(), liarAddr) {
		t.Fatalf("the failure does not name both entries: %v", err)
	}
	if cards := f.Cards(); len(cards) != 0 {
		t.Fatalf("a card from a server that is not the pinned node was cached: %+v", cards)
	}
}

// A malformed entry is a misconfiguration the owner hears about on every
// refresh (a static failure, so the fast retry), never a silent skip.
func TestMalformedStaticEntryIsAStaticFailure(t *testing.T) {
	buf := &bytes.Buffer{}
	f := New(Options{Peers: []string{"https://127.0.0.1:1", "win-box:4747#ed19:0123456789abcdef"}, Log: slog.New(slog.NewTextHandler(buf, nil))})
	err := f.Refresh(context.Background())
	if err == nil {
		t.Fatal("Refresh accepted an https entry with no pin and a pin on a plaintext entry")
	}
	for _, want := range []string{"node id", "https"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the failure does not say %q: %v", want, err)
		}
	}
	if n := len(f.Peers()); n != 2 {
		t.Fatalf("Peers() = %v, want both entries listed by address", f.Peers())
	}
}

// A configured peer is not a record: one that stops answering is retried
// like any static entry and keeps its card, and is never forgotten after a
// TTL the way a discovered peer that never answered is.
func TestPinnedStaticPeerGoingQuietIsRetriedAndKeepsItsCard(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, ed25519.SeedSize))
	nodeID := identity.NodeID(key.Public())
	clock := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	peer := peerCard("win-box", clock)
	peer.NodeID = nodeID
	srv, addr := serveCardTLS(t, key, trimmedOf(peer))
	buf := &bytes.Buffer{}
	f := New(Options{Peers: []string{addr + "#" + nodeID}, Self: "ed19:0000000000000001", Log: slog.New(slog.NewTextHandler(buf, nil)), Now: func() time.Time { return clock }})
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	srv.Close()

	clock = clock.Add(3 * wire.CardTTL)
	if err := f.Refresh(context.Background()); err == nil {
		t.Fatal("an unreachable pinned peer was not reported")
	}
	if got := f.Peers(); len(got) != 1 || got[0] != addr {
		t.Fatalf("a configured peer was forgotten: %v", got)
	}
	cards := f.Cards()
	if len(cards) != 1 || !cards[0].Stale {
		t.Fatalf("the last card was dropped or not marked stale: %+v", cards)
	}
	if strings.Contains(buf.String(), "forgotten") {
		t.Fatalf("a configured peer was logged as forgotten: %s", buf)
	}
}
