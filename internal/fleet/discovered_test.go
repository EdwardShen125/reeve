package fleet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/identity"
)

// serveCardTLS serves a card the way a non-loopback listener does: TLS with
// the self-signed leaf whose key is the node key, so only a client pinned
// to that node id (or one that skips verification) gets through.
func serveCardTLS(t *testing.T, key ed25519.PrivateKey, c any) (*httptest.Server, string) {
	t.Helper()
	pem, err := identity.IssueCert(key, nil, []net.IP{net.IPv4(127, 0, 0, 1)}, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := identity.Certificate(pem, key)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writeCard(w, c) }))
	s.Config.ErrorLog = log.New(io.Discard, "", 0) // a refused handshake is the point of these tests
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s, "https://" + s.Listener.Addr().String()
}

func TestAddDiscoveredPeer(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	nodeID := identity.NodeID(key.Public())
	now := time.Now()
	peer := peerCard("mac-studio", now)
	peer.NodeID = nodeID
	_, addr := serveCardTLS(t, key, trimmedOf(peer))
	buf := &bytes.Buffer{}
	f := New(Options{Self: "ed19:0000000000000001", Log: slog.New(slog.NewTextHandler(buf, nil))})

	if f.Add(addr, "not-a-node") {
		t.Fatal("Add took a malformed pin")
	}
	if !f.Add(addr, nodeID) {
		t.Fatal("Add did not take a new peer")
	}
	if f.Add(addr, nodeID) {
		t.Fatal("Add took the same peer twice")
	}
	if got := f.Peers(); len(got) != 1 || got[0] != addr {
		t.Fatalf("Peers() = %v", got)
	}
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	cards := f.Cards()
	if len(cards) != 1 || cards[0].Name != "mac-studio" || cards[0].NodeID != nodeID {
		t.Fatalf("cards = %+v", cards)
	}
	if a, ok := f.Addr("mac-studio"); !ok || a != addr {
		t.Fatalf("Addr(name) = %q %v", a, ok)
	}
	if a, ok := f.Addr(nodeID); !ok || a != addr {
		t.Fatalf("Addr(nodeID) = %q %v", a, ok)
	}
	if _, ok := f.Addr("nobody"); ok {
		t.Fatal("Addr found a node that is not there")
	}
	if strings.Contains(buf.String(), "not answering") {
		t.Fatalf("a healthy peer logged a failure: %s", buf)
	}

	// The pinned client refuses a server whose key is not the pin's.
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	s2, addr2 := serveCardTLS(t, other, trimmedOf(peer))
	_ = s2
	if !f.Add(addr2, nodeID) {
		t.Fatal("Add did not take the second address")
	}
	_ = f.Refresh(context.Background())
	if _, ok := f.Addr(nodeID); !ok {
		t.Fatal("the pinned peer lost its card")
	}
	if a, _ := f.Addr(nodeID); a != addr {
		t.Fatalf("the other key's server was cached: %s", a)
	}
	// A record that claims one node but is answered by another is refused.
	liar := peerCard("liar", now)
	liar.NodeID = identity.NodeID(other.Public())
	s3, addr3 := serveCardTLS(t, other, trimmedOf(liar))
	_ = s3
	f.Add(addr3, nodeID)
	_ = f.Refresh(context.Background())
	for _, c := range f.Cards() {
		if c.Name == "liar" {
			t.Fatal("a card naming another node than its record was cached")
		}
	}
}

func TestDiscoveredPeerGoingQuiet(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	nodeID := identity.NodeID(key.Public())
	peer := peerCard("laptop", time.Now())
	peer.NodeID = nodeID
	s, addr := serveCardTLS(t, key, trimmedOf(peer))
	buf := &bytes.Buffer{}
	f := New(Options{Log: slog.New(slog.NewTextHandler(buf, nil))})
	f.Add(addr, nodeID)
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.Close()
	// A discovered peer that went away is not a fleet failure: no error,
	// the last card stays (stale by its own clock), one warning.
	for i := 0; i < 3; i++ {
		if err := f.Refresh(context.Background()); err != nil {
			t.Fatalf("refresh %d: %v", i, err)
		}
	}
	if n := strings.Count(buf.String(), "not answering"); n != 1 {
		t.Fatalf("warnings = %d, want one per outage:\n%s", n, buf)
	}
	cards := f.Cards()
	if len(cards) != 1 || cards[0].Name != "laptop" {
		t.Fatalf("the card of a quiet peer was dropped: %+v", cards)
	}
}

// A peer that appears is fetched at once, not on the next slow tick.
func TestAddKicksTheRefreshLoop(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	nodeID := identity.NodeID(key.Public())
	peer := peerCard("laptop", time.Now())
	peer.NodeID = nodeID
	s, addr := serveCardTLS(t, key, trimmedOf(peer))
	f := New(Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go f.Run(ctx, time.Hour)
	time.Sleep(50 * time.Millisecond)
	if !f.Add(addr, nodeID) {
		t.Fatal("Add refused the peer")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := f.Addr("laptop"); ok {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = s
	t.Fatal("the new peer was not fetched until the next tick")
}
