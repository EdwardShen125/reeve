package fleet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"fmt"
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
	"github.com/EdwardShen125/reeve/internal/wire"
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
	if r := f.Resolve("mac-studio"); len(r) != 1 || r[0].Addr != addr || r[0].NodeID != nodeID {
		t.Fatalf("Resolve(name) = %+v", r)
	}
	if r := f.Resolve(nodeID); len(r) != 1 || r[0].Addr != addr {
		t.Fatalf("Resolve(nodeID) = %+v", r)
	}
	if r := f.Resolve("nobody"); len(r) != 0 {
		t.Fatalf("Resolve found a node that is not there: %+v", r)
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
	if r := f.Resolve(nodeID); len(r) != 1 || r[0].Addr != addr {
		t.Fatalf("the pinned peer lost its card, or the other key's server was cached: %+v", r)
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
		if len(f.Resolve("laptop")) == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = s
	t.Fatal("the new peer was not fetched until the next tick")
}

// Two nodes may share a name (an mDNS name is unauthenticated): resolve
// lists both, and the caller refuses the ambiguity.
func TestResolveListsEveryNodeOfAName(t *testing.T) {
	now := time.Now().UTC()
	a := peerCard("mac-studio", now)
	a.NodeID = "ed19:0a0b0c0d0e0f1011"
	b := peerCard("mac-studio", now)
	b.NodeID = "ed19:0a0b0c0d0e0f1022"
	f := New(Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	for addr, c := range map[string]wire.Card{"https://10.0.0.2:4747": trimmedOf(b), "https://10.0.0.1:4747": trimmedOf(a)} {
		if err := f.Put(addr, c, now); err != nil {
			t.Fatal(err)
		}
	}
	r := f.Resolve("mac-studio")
	if len(r) != 2 || r[0].Addr != "https://10.0.0.1:4747" || r[1].Addr != "https://10.0.0.2:4747" {
		t.Fatalf("Resolve = %+v, want both in address order", r)
	}
	if r := f.Resolve("ed19:0a0b0c0d0e0f1022"); len(r) != 1 {
		t.Fatalf("a node id is unambiguous: %+v", r)
	}
}

// The set a record feeds is bounded, and a record nobody vouches for is
// forgotten after one TTL without an answer.
func TestDiscoveredSetIsBoundedAndExpires(t *testing.T) {
	buf := &bytes.Buffer{}
	clock := time.Now()
	f := New(Options{Log: slog.New(slog.NewTextHandler(buf, nil)), Now: func() time.Time { return clock }})
	for i := 0; i < MaxDiscovered; i++ {
		if !f.Add(fmt.Sprintf("https://127.0.0.1:%d", i+1), fmt.Sprintf("ed19:%016x", i+1)) { // closed ports: refused at once
			t.Fatalf("Add refused peer %d below the limit", i)
		}
	}
	if f.Add("https://127.0.0.1:65", "ed19:00000000000000ff") || f.Add("https://127.0.0.1:66", "ed19:00000000000000fe") {
		t.Fatal("Add took a peer past the limit")
	}
	if n := strings.Count(buf.String(), "limit is reached"); n != 1 {
		t.Fatalf("limit warnings = %d, want one:\n%s", n, buf)
	}
	if n := len(f.Peers()); n != MaxDiscovered {
		t.Fatalf("peers = %d", n)
	}
	// Nobody answers (nothing listens there): inside a TTL they are retried
	// (one warning each, once), and on the first refresh past a TTL they
	// are forgotten.
	_ = f.Refresh(context.Background())
	clock = clock.Add(wire.CardTTL - time.Second)
	_ = f.Refresh(context.Background())
	if n := len(f.Peers()); n != MaxDiscovered {
		t.Fatalf("peers inside the TTL = %d", n)
	}
	before := strings.Count(buf.String(), "not answering")
	clock = clock.Add(2 * time.Second)
	_ = f.Refresh(context.Background())
	if n := len(f.Peers()); n != 0 {
		t.Fatalf("peers past a TTL without an answer = %d, want 0", n)
	}
	if strings.Count(buf.String(), "not answering") != before {
		t.Fatalf("a forgotten peer was warned about again:\n%s", buf)
	}
	if n := strings.Count(buf.String(), "level=WARN"); n > MaxDiscovered+1 {
		t.Fatalf("warnings = %d, want at most one per peer plus the limit:\n%s", n, buf)
	}
}

// A record that names this node is this machine's own announcement coming
// back, or an imitation: not a peer, forgotten without an outage warning.
func TestDiscoveredRecordNamingThisNodeIsForgotten(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	nodeID := identity.NodeID(key.Public())
	peer := peerCard("mac-studio", time.Now())
	peer.NodeID = nodeID
	_, addr := serveCardTLS(t, key, trimmedOf(peer))
	buf := &bytes.Buffer{}
	f := New(Options{SelfName: "mac-studio", Log: slog.New(slog.NewTextHandler(buf, nil))})
	f.Add(addr, nodeID)
	_ = f.Refresh(context.Background())
	if n := len(f.Peers()); n != 0 {
		t.Fatalf("the peer is still there: %v", f.Peers())
	}
	if strings.Contains(buf.String(), "not answering") || !strings.Contains(buf.String(), "names this node") {
		t.Fatalf("wrong log:\n%s", buf)
	}
}
