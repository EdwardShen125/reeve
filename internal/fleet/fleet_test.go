package fleet

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/wire"
)

func peerCard(name string, now time.Time) wire.Card {
	return wire.Card{
		Schema: wire.CardSchema, NodeID: "ed19:0a0b0c0d0e0f1011", Name: name, OS: "macos", Arch: "arm64",
		Presence: wire.Presence{State: "unknown"}, Link: wire.Link{Kind: "direct"},
		ProbedAt: now, ExpiresAt: now.Add(wire.CardTTL),
	}
}

func serve(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s
}

func writeCard(w http.ResponseWriter, c wire.Card) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(c)
}

func TestRefreshCachesStrangerCards(t *testing.T) {
	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	srv := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/card" {
			http.NotFound(w, r)
			return
		}
		c := peerCard("mac-studio", now)
		c.Agents = nil
		writeCard(w, card.Project(c, card.TierStranger, nil))
	}))
	f := New(Options{Peers: []string{srv.URL + "/"}, Now: func() time.Time { return now }})
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	cards := f.Cards()
	if len(cards) != 1 || cards[0].Name != "mac-studio" || !cards[0].Trimmed || cards[0].Stale {
		t.Fatalf("cards %+v", cards)
	}
	c, ok := f.Lookup("mac-studio")
	if !ok || c.NodeID != "ed19:0a0b0c0d0e0f1011" {
		t.Fatalf("lookup by name: ok=%v %+v", ok, c)
	}
	if _, ok := f.Lookup("ed19:0a0b0c0d0e0f1011"); !ok {
		t.Fatal("lookup by node id failed")
	}
	if _, ok := f.Lookup("nope"); ok {
		t.Fatal("lookup of an unknown target succeeded")
	}
}

func TestRefreshVerifiesSignedCardsAgainstPinnedKeys(t *testing.T) {
	now := time.Now().UTC()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	signed, err := card.Sign(peerCard("mac-studio", now), priv)
	if err != nil {
		t.Fatal(err)
	}
	signed.NodeID = "ed19:9c1a7f04" // keyId check needs the node id to be the signer's
	if err := card.Verify(signed, pub); err == nil {
		t.Fatal("test setup: a card whose node id is not the key id verified")
	}
	signed, _ = card.Sign(peerCard("mac-studio", now), priv)
	tampered := signed
	tampered.Name = "evil"

	h := func(c wire.Card) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writeCard(w, c) })
	}
	keys := func(string) (ed25519.PublicKey, bool) { return pub, true }
	f := New(Options{Peers: []string{serve(t, h(signed)).URL}, Now: time.Now})
	f.opt.Keys = keys
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if cards := f.Cards(); len(cards) != 1 || cards[0].Sig == nil {
		t.Fatalf("a verified signed card was not kept with its signature: %+v", cards)
	}
	f = New(Options{Peers: []string{serve(t, h(tampered)).URL}, Keys: keys})
	if err := f.Refresh(context.Background()); err == nil {
		t.Fatal("a tampered card passed verification")
	}
	if cards := f.Cards(); len(cards) != 0 {
		t.Fatalf("a tampered card was cached: %+v", cards)
	}
	// Signed, but no pinned key: kept, with the unverifiable signature removed.
	f = New(Options{Peers: []string{serve(t, h(signed)).URL}})
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if cards := f.Cards(); len(cards) != 1 || cards[0].Sig != nil {
		t.Fatalf("unknown key: %+v", cards)
	}
}

func TestUnreachablePeerKeepsTheLastCardAndItGoesStale(t *testing.T) {
	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	srv := serve(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writeCard(w, peerCard("mac-studio", now)) }))
	f := New(Options{Peers: []string{srv.URL}, Now: func() time.Time { return now }})
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	srv.Close()
	later := now.Add(wire.CardTTL + time.Second)
	f.opt.Now = func() time.Time { return later }
	// The failure is reported, never fatal; the cache decides what to keep.
	if err := f.Refresh(context.Background()); err == nil {
		t.Fatal("an unreachable peer was not reported")
	}
	cards := f.Cards()
	if len(cards) != 1 || !cards[0].Stale {
		t.Fatalf("the last card was dropped or not marked stale: %+v", cards)
	}
}

func TestBadCardsAreIgnored(t *testing.T) {
	for _, body := range []string{`not json`, `{}`, `{"schema":"reeve.card/v0","nodeId":"ed19:x","name":"x"}`, `{"schema":"reeve.card/v1","name":"x"}`} {
		srv := serve(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
		f := New(Options{Peers: []string{srv.URL}})
		// An error is expected; what matters is that nothing was cached.
		if err := f.Refresh(context.Background()); err == nil {
			t.Errorf("%q: a bad card was accepted", body)
		}
		if cards := f.Cards(); len(cards) != 0 {
			t.Errorf("%q cached: %+v", body, cards)
		}
	}
}

func TestCardsAreSortedByName(t *testing.T) {
	now := time.Now().UTC()
	f := New(Options{Now: time.Now})
	zeta, alpha := peerCard("zeta", now), peerCard("alpha", now)
	zeta.NodeID, alpha.NodeID = "ed19:0000000000000001", "ed19:0000000000000002"
	f.Put(zeta, now)
	f.Put(alpha, now)
	if cards := f.Cards(); len(cards) != 2 || cards[0].Name != "alpha" || cards[1].Name != "zeta" {
		t.Fatalf("order %+v", cards)
	}
}

func TestBaseURL(t *testing.T) {
	for in, want := range map[string]string{"mac-studio:4747": "http://mac-studio:4747", "https://win:4747/": "https://win:4747", "http://[::1]:4747": "http://[::1]:4747"} {
		if got := BaseURL(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

// A peer that was down when we started should be noticed in seconds, not on
// the next 20-second tick; a healthy fleet keeps the slow cadence.
func TestNextDelayBacksOffOnlyWhileFailing(t *testing.T) {
	if d := nextDelay(nil, 20*time.Second); d != 20*time.Second {
		t.Errorf("healthy: %v", d)
	}
	if d := nextDelay(errors.New("refused"), 20*time.Second); d != RetryDelay {
		t.Errorf("failing: %v", d)
	}
	if d := nextDelay(errors.New("refused"), time.Second); d != time.Second {
		t.Errorf("interval shorter than the retry delay must win: %v", d)
	}
}
