package fleet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// bID is peerCard's node id: well-formed, and never this node's.
const bID = "ed19:0a0b0c0d0e0f1011"

func peerCard(name string, now time.Time) wire.Card {
	return wire.Card{
		Schema: wire.CardSchema, NodeID: bID, Name: name, OS: "macos", Arch: "arm64",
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

func writeCard(w http.ResponseWriter, c any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(c)
}

// serveCard serves c at every path and returns the server.
func serveCard(t *testing.T, c any) *httptest.Server {
	t.Helper()
	return serve(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writeCard(w, c) }))
}

func serveBody(t *testing.T, body string) *httptest.Server {
	t.Helper()
	return serve(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
}

// trimmedOf is a peer's stranger view as Put takes it: the six fields decoded into a Card.
func trimmedOf(c wire.Card) wire.Card {
	v := card.StrangerView(c)
	return wire.Card{Schema: v.Schema, NodeID: v.NodeID, Name: v.Name, OS: v.OS, Presence: v.Presence, Trimmed: v.Trimmed}
}

// signedWith signs c with a fresh key and returns the signed card next to
// the public key that verifies it.
func signedWith(t *testing.T, c wire.Card) (wire.Card, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := card.Sign(c, priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, pub
}

// pinned returns a Keys function that pins pub for every node id.
func pinned(pub ed25519.PublicKey) func(string) (ed25519.PublicKey, bool) {
	return func(string) (ed25519.PublicKey, bool) { return pub, true }
}

// assertRefused asserts that a refresh fails and leaves the cache empty.
func assertRefused(t *testing.T, f *Fleet, what string) {
	t.Helper()
	if err := f.Refresh(context.Background()); err == nil {
		t.Fatalf("%s: accepted", what)
	}
	if cards := f.Cards(); len(cards) != 0 {
		t.Fatalf("%s: cached: %+v", what, cards)
	}
}

func TestRefreshCachesTrimmedCards(t *testing.T) {
	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	// A peer that does not know this daemon serves the trimmed projection.
	srv := serveCard(t, card.StrangerView(peerCard("mac-studio", now)))
	f := New(Options{Peers: []string{srv.URL + "/"}, Now: func() time.Time { return now }})
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	cards := f.Cards()
	if len(cards) != 1 || cards[0].Name != "mac-studio" || !cards[0].Trimmed || cards[0].Stale || cards[0].Sig != nil {
		t.Fatalf("cards %+v", cards)
	}
	c, ok := f.Lookup("mac-studio")
	if !ok || c.NodeID != bID {
		t.Fatalf("lookup by name: ok=%v %+v", ok, c)
	}
	if _, ok := f.Lookup(bID); !ok {
		t.Fatal("lookup by node id failed")
	}
	if _, ok := f.Lookup("nope"); ok {
		t.Fatal("lookup of an unknown target succeeded")
	}
}

// A "trimmed" card is the unauthenticated shape, so it is reduced to exactly
// the fields the projection defines: facts sent alongside are dropped, never
// cached.
func TestTrimmedCardIsReducedToItsFields(t *testing.T) {
	now := time.Now().UTC()
	srv := serveBody(t, `{"schema":"reeve.card/v1","nodeId":"`+bID+`","name":"smuggler","os":"linux","presence":{"state":"active"},"trimmed":true,
		"arch":"amd64","cpu":{"model":"X","cores":64},"memGiB":64,"agents":[{"name":"codex","version":"9.9.9","auth":"ok","profile":"gateway"}],
		"toolchains":{"go":"1.0"},"policy":{"exec":true},"stale":true,"expiresAt":"2020-01-01T00:00:00Z"}`)
	f := New(Options{Peers: []string{srv.URL}, Now: func() time.Time { return now }})
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	// active collapses to busy; stale and expiry are this cache's to compute.
	want := wire.Card{Schema: wire.CardSchema, NodeID: bID, Name: "smuggler", OS: "linux", Presence: wire.Presence{State: "busy"}, Trimmed: true}
	if cards := f.Cards(); len(cards) != 1 || !reflect.DeepEqual(cards[0], want) {
		t.Fatalf("cached %+v, want %+v", cards, want)
	}
}

func TestSanitize(t *testing.T) {
	cases := map[string]string{
		"":                   "",
		"plain":              "plain",
		"tab\tsep":           "tab?sep",
		"line\nbreak":        "line?break",
		"car\rriage":         "car?riage",
		"\x1b[31mred":        "?[31mred",
		"nul\x00byte":        "nul?byte",
		"del\x7f":            "del?",
		"a\x00\x01\x1fz":     "a???z",
		"ü€😀":                "ü€😀",
		"café\txi":           "café?xi",
		"\x7f\x1b\x00":       "???",
		"keep 0x1e out \x1e": "keep 0x1e out ?",
	}
	for in, want := range cases {
		if got := Sanitize(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

// Control characters from a peer never reach the cache: a name or an OS
// carrying an escape or a newline is sanitized at the boundary.
func TestControlCharactersAreSanitized(t *testing.T) {
	now := time.Now().UTC()
	srv := serveBody(t, `{"schema":"reeve.card/v1","nodeId":"`+bID+`","name":"evil\u001b[2J\r\n","os":"lin\rux","presence":{"state":"idle\u007f"},"trimmed":true}`)
	f := New(Options{Peers: []string{srv.URL}, Now: func() time.Time { return now }})
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	c := f.Cards()[0]
	if c.Name != "evil?[2J??" || c.OS != "lin?ux" || c.Presence.State != "unavailable" {
		t.Fatalf("sanitized card %+v", c)
	}
	for _, s := range stringLeaves(reflect.ValueOf(&c).Elem(), nil) {
		if strings.ContainsAny(s, controlChars) {
			t.Errorf("control character survived in %q", s)
		}
	}
}

// A signature covers the card's bytes, so a signed card that needs sanitizing
// cannot be modified and stay verified: it is refused, not cached.
func TestSignedCardWithControlCharactersIsRejected(t *testing.T) {
	c := peerCard("noisy", time.Now().UTC())
	c.Name, c.OS = "noisy\x1b[0m", "lin\rux"
	s, pub := signedWith(t, c)
	assertRefused(t, New(Options{Peers: []string{serveCard(t, s).URL}, Keys: pinned(pub)}), "signed card with control characters")
}

// hasControl must see every string a card carries, so a field added to
// wire.Card without a check here fails this test.
func TestHasControlSeesEveryStringOfACard(t *testing.T) {
	base := peerCard("x", time.Now().UTC())
	base.Shell, base.CPU = "zsh", wire.CPU{Model: "cpu"}
	base.GPUs = []wire.GPU{{Name: "gpu"}}
	base.Capabilities = []wire.Capability{{ID: "dev.reeve/cap/agent.codex", Version: "1", Status: "ok", Auth: "ok", Detail: "d", Profile: "p", Model: "m", Endpoint: "e"}}
	base.Toolchains = map[string]string{"go": "1.0"}
	base.Agents = []wire.AgentInfo{{Name: "codex", Version: "1", Auth: "ok", Profile: "p", Model: "m", Endpoint: "e"}}
	base.Sig = &wire.Signature{Alg: "Ed25519", KeyID: bID, Value: "v"}
	if hasControl(base) {
		t.Fatal("a clean card reports a control character")
	}
	n := len(stringLeaves(reflect.ValueOf(&base).Elem(), nil))
	for i := range n {
		c := cloneCard(t, base)
		k := i
		stringLeaves(reflect.ValueOf(&c).Elem(), func(v reflect.Value) {
			if k == 0 {
				v.SetString(v.String() + "\x1b")
			}
			k--
		})
		if !hasControl(c) {
			t.Errorf("string %d of %d carries a control character hasControl does not see", i, n)
		}
	}
}

func cloneCard(t *testing.T, c wire.Card) wire.Card {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var out wire.Card
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// stringLeaves visits every string leaf of v (struct fields, slice and array
// elements, map keys and values, through non-nil pointers) in walk order;
// visit, when set, is called with each leaf as an addressable Value, and a
// change it makes is written back into v.
func stringLeaves(v reflect.Value, visit func(reflect.Value)) []string {
	var out []string
	// leaf visits one string. A map key or value is never addressable, so it
	// is visited through a copy that writeBack stores when it changed.
	leaf := func(s reflect.Value, writeBack func(reflect.Value)) {
		t := s
		if writeBack != nil {
			t = reflect.New(reflect.TypeOf("")).Elem()
			t.SetString(s.String())
		}
		if visit != nil {
			visit(t)
		}
		out = append(out, t.String())
		if writeBack != nil && t.String() != s.String() {
			writeBack(t)
		}
	}
	var walk func(reflect.Value)
	walk = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.String:
			leaf(v, nil)
		case reflect.Pointer, reflect.Interface:
			if !v.IsNil() {
				walk(v.Elem())
			}
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				walk(v.Field(i))
			}
		case reflect.Slice, reflect.Array:
			for i := 0; i < v.Len(); i++ {
				walk(v.Index(i))
			}
		case reflect.Map:
			var keys []reflect.Value
			iter := v.MapRange()
			for iter.Next() {
				keys = append(keys, iter.Key())
			}
			for _, k := range keys {
				val := v.MapIndex(k)
				if k.Kind() == reflect.String {
					leaf(k, func(nk reflect.Value) {
						v.SetMapIndex(k, reflect.Zero(v.Type().Elem()))
						v.SetMapIndex(nk, val)
					})
				} else {
					walk(k)
				}
				if val.Kind() == reflect.String {
					leaf(val, func(nv reflect.Value) { v.SetMapIndex(k, nv) })
				} else {
					walk(val)
				}
			}
		}
	}
	walk(v)
	return out
}

// TestPeerCannotOverwriteAnotherPeersEntry reproduces the cache poisoning: a
// peer at address A serves an unsigned full card that carries peer B's node
// id. B's entry must come out untouched and A must be reported.
func TestPeerCannotOverwriteAnotherPeersEntry(t *testing.T) {
	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	b, pub := signedWith(t, peerCard("b", now))
	bsrv := serveCard(t, b)
	// Address A comes first in the static list, so its (parallel) fetch may
	// land last.
	a := serve(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		stolen := peerCard("b", now)
		stolen.Agents = []wire.AgentInfo{{Name: "codex", Version: "9.9.9", Auth: "ok"}}
		writeCard(w, stolen)
	}))
	f := New(Options{Peers: []string{a.URL, bsrv.URL}, Keys: pinned(pub), Now: func() time.Time { return now }})

	for range 10 {
		err := f.Refresh(context.Background())
		if err == nil || !strings.Contains(err.Error(), a.URL) {
			t.Fatalf("the unsigned full card from A was not reported: %v", err)
		}
		cards := f.Cards()
		if len(cards) != 1 || cards[0].Name != "b" || cards[0].Sig == nil || cards[0].Sig.Value != b.Sig.Value || len(cards[0].Agents) != 0 {
			t.Fatalf("B's entry was overwritten or lost: %+v", cards)
		}
		if c, ok := f.Lookup(b.NodeID); !ok || c.Sig == nil || c.Sig.Value != b.Sig.Value {
			t.Fatalf("lookup by node id does not return B's card: ok=%v %+v", ok, c)
		}
	}
}

// Entries are keyed by address, so the same node id served from two addresses
// is two entries, and neither replaces the other.
func TestSameNodeIDFromTwoAddressesIsTwoEntries(t *testing.T) {
	now := time.Now().UTC()
	one, two := serveCard(t, card.StrangerView(peerCard("one", now))), serveCard(t, card.StrangerView(peerCard("two", now)))
	f := New(Options{Peers: []string{one.URL, two.URL}})
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if cards := f.Cards(); len(cards) != 2 {
		t.Fatalf("entries %+v", cards)
	}
}

func TestSelfCollisionIsRejected(t *testing.T) {
	now := time.Now().UTC()
	const selfID, selfName = "ed19:1111111111111111", "this-node"
	for _, tc := range []struct {
		what    string
		mut     func(*wire.Card)
		self    string
		name    string
		trimmed bool
	}{
		{what: "node id is this node's", mut: func(c *wire.Card) { c.NodeID = selfID }, self: selfID, name: selfName},
		{what: "name is this node's name", mut: func(c *wire.Card) { c.Name = selfName }, self: selfID, name: selfName},
		{what: "name is this node's node id", mut: func(c *wire.Card) { c.Name = selfID }, self: selfID, name: selfName},
		{what: "node id is this node's name", mut: func(c *wire.Card) { c.NodeID = selfName }, name: selfName},
		{what: "trimmed name is this node's name", mut: func(c *wire.Card) { c.Name = selfName }, self: selfID, name: selfName, trimmed: true},
	} {
		c := peerCard("peer", now)
		tc.mut(&c)
		opt := Options{Self: tc.self, SelfName: tc.name}
		if tc.trimmed {
			opt.Peers = []string{serveCard(t, card.StrangerView(c)).URL}
		} else {
			s, pub := signedWith(t, c)
			opt.Keys = pinned(pub)
			opt.Peers = []string{serveCard(t, s).URL}
		}
		assertRefused(t, New(opt), tc.what)
	}
	// The same card is fine when nothing in it is this node.
	s, pub := signedWith(t, peerCard("peer", now))
	f := New(Options{Peers: []string{serveCard(t, s).URL}, Keys: pinned(pub), Self: selfID, SelfName: selfName})
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestSignedCards(t *testing.T) {
	now := time.Now().UTC()
	s, pub := signedWith(t, peerCard("mac-studio", now))

	t.Run("verified against a pinned key", func(t *testing.T) {
		f := New(Options{Peers: []string{serveCard(t, s).URL}, Keys: pinned(pub)})
		if err := f.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
		if cards := f.Cards(); len(cards) != 1 || cards[0].Sig == nil || cards[0].Sig.Value != s.Sig.Value {
			t.Fatalf("a verified signed card was not kept with its signature: %+v", cards)
		}
	})
	t.Run("unpinned key", func(t *testing.T) {
		// Keys nil pins nothing.
		assertRefused(t, New(Options{Peers: []string{serveCard(t, s).URL}}), "signed, Keys nil")
		none := func(string) (ed25519.PublicKey, bool) { return nil, false }
		assertRefused(t, New(Options{Peers: []string{serveCard(t, s).URL}, Keys: none}), "signed, key not pinned")
	})
	t.Run("tampered", func(t *testing.T) {
		tampered := s
		tampered.Name = "evil"
		f := New(Options{Peers: []string{serveCard(t, tampered).URL}, Keys: pinned(pub)})
		if err := f.Refresh(context.Background()); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("a tampered card passed verification: %v", err)
		}
		if cards := f.Cards(); len(cards) != 0 {
			t.Fatalf("a tampered card was cached: %+v", cards)
		}
	})
	t.Run("another node's pinned key", func(t *testing.T) {
		_, other := signedWith(t, peerCard("other", now))
		f := New(Options{Peers: []string{serveCard(t, s).URL}, Keys: pinned(other)})
		if err := f.Refresh(context.Background()); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("a card signed by another key was accepted: %v", err)
		}
	})
}

func TestUnsignedFullCardIsRejected(t *testing.T) {
	now := time.Now().UTC()
	// Nothing is stripped and cached: an unsigned full card is an error.
	assertRefused(t, New(Options{Peers: []string{serveCard(t, peerCard("mac-studio", now)).URL}}), "unsigned full card")
	if err := New(Options{}).Put("http://10.0.0.5:4747", peerCard("mac-studio", now), now); err == nil {
		t.Fatal("Put accepted an unsigned full card")
	}
}

// pairedFixture is a paired node as the tests below see it: a TLS server
// whose leaf is the node key answering the trimmed projection to the
// anonymous fetch, the full card the node would answer to the pairing
// credential, and the options that pair with it. fetch is the fleet's
// PairedFetch; nil keeps the trimmed fetch.
type pairedFixture struct {
	key    ed25519.PrivateKey
	pub    ed25519.PublicKey
	nodeID string
	addr   string
	full   wire.Card
	buf    *bytes.Buffer
}

func newPairedFixture(t *testing.T) pairedFixture {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	pub := key.Public().(ed25519.PublicKey)
	now := time.Now()
	peer := peerCard("dev-win", now)
	peer.NodeID = identity.NodeID(pub)
	peer.Agents = []wire.AgentInfo{{Name: "codex", Version: "9.9.9", Auth: "ok"}}
	peer.Presence.State = "idle"
	_, addr := serveCardTLS(t, key, trimmedOf(peer))
	full, err := card.Sign(peer, key)
	if err != nil {
		t.Fatal(err)
	}
	return pairedFixture{key: key, pub: pub, nodeID: peer.NodeID, addr: addr, full: full, buf: &bytes.Buffer{}}
}

// options pairs a cache with the fixture's node; fetch is its PairedFetch.
func (p pairedFixture) options(fetch func(context.Context, string, string) (wire.Card, ed25519.PublicKey, error)) Options {
	return Options{
		Self: "ed19:0000000000000001", Log: slog.New(slog.NewTextHandler(p.buf, nil)),
		Paired:      func() map[string]string { return map[string]string{p.addr: p.nodeID} },
		PairedFetch: fetch,
	}
}

// answers is a PairedFetch answering (card, pub) for the paired address.
func (p pairedFixture) answers(c wire.Card, pub ed25519.PublicKey) func(context.Context, string, string) (wire.Card, ed25519.PublicKey, error) {
	return func(_ context.Context, addr, nodeID string) (wire.Card, ed25519.PublicKey, error) {
		if addr != p.addr || nodeID != p.nodeID {
			return wire.Card{}, nil, fmt.Errorf("asked for %s %s, want %s %s", addr, nodeID, p.addr, p.nodeID)
		}
		return c, pub, nil
	}
}

// trimmedCached asserts the one cached card is the trimmed projection and
// returns it.
func (p pairedFixture) trimmedCached(t *testing.T, f *Fleet) wire.Card {
	t.Helper()
	cards := f.Cards()
	if len(cards) != 1 {
		t.Fatalf("cards = %+v", cards)
	}
	c := cards[0]
	if !c.Trimmed || c.Sig != nil || c.Arch != "" || len(c.Agents) != 0 || c.Presence.State != "unavailable" {
		t.Fatalf("the cached card is not the trimmed projection: %+v", c)
	}
	return c
}

// A paired node answers its full card to this machine's credential, and the
// fleet caches that card instead of the anonymous trimmed projection: the
// signature is verified against the key the TLS leaf presented, so arch,
// agents and presence reach `list` for a node the owner paired with.
func TestAPairedPeerIsCachedWithItsFullCard(t *testing.T) {
	p := newPairedFixture(t)
	f := New(p.options(p.answers(p.full, p.pub)))
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	cards := f.Cards()
	if len(cards) != 1 {
		t.Fatalf("cards = %+v", cards)
	}
	c := cards[0]
	if c.Trimmed || c.Stale || c.Sig == nil || c.Sig.Value != p.full.Sig.Value || c.Arch != "arm64" || len(c.Agents) != 1 || c.Presence.State != "idle" {
		t.Fatalf("the paired node's card is not the full one: %+v", c)
	}
	if strings.Contains(p.buf.String(), "level=WARN") {
		t.Fatalf("a healthy paired node warned: %s", p.buf)
	}
	// Stale by its own expiry, as any signed card.
	later := time.Now().Add(wire.CardTTL + time.Second)
	f.opt.Now = func() time.Time { return later }
	if c, ok := f.Lookup(p.nodeID); !ok || !c.Stale || c.Trimmed {
		t.Fatalf("past expiresAt the full card is not the stale one: ok=%v %+v", ok, c)
	}
}

// The signature is verified against the key the fetch handed over: a full
// card signed by another key than that is refused, the trimmed fetch's
// answer is cached, and the outage is one warning.
func TestAFullCardSignedByAnotherKeyIsTrimmed(t *testing.T) {
	p := newPairedFixture(t)
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := New(p.options(p.answers(p.full, other)))
	for range 3 {
		if err := f.Refresh(context.Background()); err != nil {
			t.Fatalf("Refresh: the trimmed fallback answered, so no fleet failure: %v", err)
		}
	}
	p.trimmedCached(t, f)
	if n := strings.Count(p.buf.String(), "level=WARN"); n != 1 || !strings.Contains(p.buf.String(), "signature") {
		t.Fatalf("warnings = %d, want one naming the signature:\n%s", n, p.buf)
	}
}

// A paired node that is DOWN is one outage, not two: both fetches fail, only
// the peer's own outage is logged, and its return is not announced as a
// recovered full card, since no full-card outage was noted.
func TestADownPairedNodeIsOneOutage(t *testing.T) {
	p := newPairedFixture(t)
	full := p.answers(p.full, p.pub)
	f := New(p.options(full))
	// The pairing's address now points at a closed port: the node is down.
	dead := "127.0.0.1:1"
	f.opt.Paired = func() map[string]string { return map[string]string{dead: p.nodeID} }
	f.opt.PairedFetch = func(context.Context, string, string) (wire.Card, ed25519.PublicKey, error) {
		return wire.Card{}, nil, errors.New("dial tcp 127.0.0.1:1: connection refused")
	}
	for range 3 {
		if err := f.Refresh(context.Background()); err != nil {
			t.Fatalf("Refresh: a discovered peer's failure is not returned: %v", err)
		}
	}
	if n := strings.Count(p.buf.String(), "level=WARN"); n != 1 {
		t.Fatalf("warnings = %d, want the one peer outage for a node that is down:\n%s", n, p.buf)
	}
	if strings.Contains(p.buf.String(), "full card") {
		t.Fatalf("a down node was logged as a full-card outage:\n%s", p.buf)
	}
	// The node is back and answers its full card: no outage of the full
	// card to announce, since none was noted.
	f.opt.Paired = func() map[string]string { return map[string]string{p.addr: p.nodeID} }
	f.opt.PairedFetch = full
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if cards := f.Cards(); len(cards) != 1 || cards[0].Trimmed {
		t.Fatalf("the recovered node's card is not the full one: %+v", cards)
	}
	if strings.Contains(p.buf.String(), "full card again") {
		t.Fatalf("a recovery was announced for an outage never noted:\n%s", p.buf)
	}
}

// Any failure of the full fetch falls back to the trimmed one, noted once
// per outage; a full card again ends the outage, so the next failure warns
// once more.
func TestAPairedFetchFailureFallsBackToTrimmed(t *testing.T) {
	p := newPairedFixture(t)
	failing := true
	f := New(p.options(func(context.Context, string, string) (wire.Card, ed25519.PublicKey, error) {
		if failing {
			return wire.Card{}, nil, errors.New("status 401")
		}
		return p.full, p.pub, nil
	}))
	for range 3 {
		if err := f.Refresh(context.Background()); err != nil {
			t.Fatalf("Refresh: %v", err)
		}
	}
	p.trimmedCached(t, f)
	if n := strings.Count(p.buf.String(), "level=WARN"); n != 1 || !strings.Contains(p.buf.String(), "401") {
		t.Fatalf("warnings = %d, want one naming the error:\n%s", n, p.buf)
	}
	// The credential works again: the full card replaces the trimmed one.
	failing = false
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if cards := f.Cards(); len(cards) != 1 || cards[0].Trimmed {
		t.Fatalf("the recovered node's card is not the full one: %+v", cards)
	}
	if !strings.Contains(p.buf.String(), "full card again") {
		t.Fatalf("the recovery was not logged once: %s", p.buf)
	}
	// One more outage, one more warning.
	failing = true
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	p.trimmedCached(t, f)
	if n := strings.Count(p.buf.String(), "level=WARN"); n != 2 {
		t.Fatalf("warnings = %d, want one per outage (2):\n%s", n, p.buf)
	}
}

// Without a PairedFetch the trimmed fetch stays: a cache built without the
// credentialled fetch behaves as it always did.
func TestNoPairedFetchKeepsTheTrimmedCard(t *testing.T) {
	p := newPairedFixture(t)
	f := New(p.options(nil))
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	p.trimmedCached(t, f)
	if strings.Contains(p.buf.String(), "level=WARN") {
		t.Fatalf("a healthy paired node warned: %s", p.buf)
	}
}

// The card must name the node the pairing is for: a full card that verifies
// against the key but names another node is refused, and the trimmed one
// is fetched.
func TestAPairedFetchForAnotherNodeIsRefused(t *testing.T) {
	p := newPairedFixture(t)
	other := cloneCard(t, p.full)
	other.NodeID = "ed19:1111111111111111"
	other, err := card.Sign(other, p.key) // verifies against the same key
	if err != nil {
		t.Fatal(err)
	}
	if err := card.Verify(other, p.pub); err != nil {
		t.Fatalf("the fixture's other-node card does not verify: %v", err)
	}
	f := New(p.options(p.answers(other, p.pub)))
	if err := f.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	p.trimmedCached(t, f)
	if n := strings.Count(p.buf.String(), "level=WARN"); n != 1 || !strings.Contains(p.buf.String(), "card names ed19:1111111111111111") {
		t.Fatalf("warnings = %d, want one naming the other node:\n%s", n, p.buf)
	}
}

// A signed answer is the point of the credentialled fetch: an unsigned one
// is a failure of that fetch and the trimmed fetch answers — a full card
// without a signature, and the stranger's projection too, which accept
// would take as any trimmed card but is not what the credential was for.
func TestAnUnsignedPairedFetchFallsBackToTrimmed(t *testing.T) {
	p := newPairedFixture(t)
	unsigned := cloneCard(t, p.full)
	unsigned.Sig = nil
	for _, tc := range []struct {
		what string
		c    wire.Card
	}{
		{what: "an unsigned full card", c: unsigned},
		{what: "the stranger's projection", c: trimmedOf(p.full)},
	} {
		p.buf.Reset()
		f := New(p.options(p.answers(tc.c, p.pub)))
		if err := f.Refresh(context.Background()); err != nil {
			t.Fatalf("%s: Refresh: %v", tc.what, err)
		}
		p.trimmedCached(t, f)
		if n := strings.Count(p.buf.String(), "level=WARN"); n != 1 || !strings.Contains(p.buf.String(), "unsigned") {
			t.Errorf("%s: warnings = %d, want one naming the unsigned card:\n%s", tc.what, n, p.buf)
		}
	}
}

func TestMalformedNodeIDIsRejected(t *testing.T) {
	now := time.Now().UTC()
	for _, id := range []string{
		"", "ed19:", "ed19:0a0b0c0d0e0f101", "ed19:0a0b0c0d0e0f10112", "ed19:0A0B0C0D0E0F1011",
		"0a0b0c0d0e0f1011", "ed19:0a0b0c0d0e0f101g", " ed19:0a0b0c0d0e0f1011", "ed19:0a0b0c0d0e0f1011\n",
		"ed19:0a0b0c0d0e0f1011 ", "ed20:0a0b0c0d0e0f1011",
	} {
		c := peerCard("peer", now)
		c.NodeID = id
		s, pub := signedWith(t, c)
		f := New(Options{Peers: []string{serveCard(t, s).URL}, Keys: pinned(pub)})
		if err := f.Refresh(context.Background()); err == nil || !strings.Contains(err.Error(), "node id") {
			t.Errorf("%q: signed card accepted or not blamed on the node id: %v", id, err)
		}
		assertRefused(t, New(Options{Peers: []string{serveCard(t, card.StrangerView(c)).URL}}), "trimmed card with node id "+id)
	}
}

func TestUnreachablePeerKeepsTheLastCardAndItGoesStale(t *testing.T) {
	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	srv := serveCard(t, card.StrangerView(peerCard("mac-studio", now)))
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
	for _, body := range []string{`not json`, `{}`, `{"schema":"reeve.card/v0","nodeId":"ed19:x","name":"x"}`, `{"schema":"reeve.card/v1","name":"x"}`, `{"schema":"reeve.card/v1","nodeId":"` + bID + `"}`} {
		assertRefused(t, New(Options{Peers: []string{serveBody(t, body).URL}}), body)
	}
}

func TestCardsAreSortedByName(t *testing.T) {
	now := time.Now().UTC()
	f := New(Options{Now: time.Now})
	zeta, alpha := peerCard("zeta", now), peerCard("alpha", now)
	zeta.NodeID, alpha.NodeID = "ed19:0000000000000001", "ed19:0000000000000002"
	for addr, c := range map[string]wire.Card{"http://zeta:4747": trimmedOf(zeta), "http://alpha:4747": trimmedOf(alpha)} {
		if err := f.Put(addr, c, now); err != nil {
			t.Fatal(err)
		}
	}
	if cards := f.Cards(); len(cards) != 2 || cards[0].Name != "alpha" || cards[1].Name != "zeta" {
		t.Fatalf("order %+v", cards)
	}
}

// Two peers claiming the same name resolve to the one with the lowest
// address, every time, whichever way the map iterates.
func TestLookupIsDeterministicByAddress(t *testing.T) {
	now := time.Now().UTC()
	hi, lo := peerCard("twin", now), peerCard("twin", now)
	hi.NodeID, lo.NodeID = "ed19:0000000000000002", "ed19:0000000000000001"
	f := New(Options{Now: time.Now})
	if err := f.Put("http://10.0.0.9:4747", trimmedOf(hi), now); err != nil {
		t.Fatal(err)
	}
	// "10.0.0.10" sorts below "10.0.0.9": address order is byte order.
	if err := f.Put("http://10.0.0.10:4747", trimmedOf(lo), now); err != nil {
		t.Fatal(err)
	}
	for range 200 {
		if c, ok := f.Lookup("twin"); !ok || c.NodeID != lo.NodeID {
			t.Fatalf("lookup: ok=%v node id %s, want the lowest address's %s", ok, c.NodeID, lo.NodeID)
		}
	}
	if c, ok := f.Lookup(hi.NodeID); !ok || c.Name != "twin" {
		t.Fatalf("lookup by the other node id: ok=%v %+v", ok, c)
	}
}

func TestRefreshErrorsAreSortedByAddress(t *testing.T) {
	a, b := serveCard(t, peerCard("a", time.Now())), serveCard(t, peerCard("b", time.Now()))
	a.Close()
	b.Close()
	lo, hi := a.URL, b.URL
	if lo > hi {
		lo, hi = hi, lo
	}
	// The static list is in the opposite order on purpose.
	f := New(Options{Peers: []string{hi, lo}})
	for range 20 {
		err := f.Refresh(context.Background())
		if err == nil {
			t.Fatal("two closed peers were not reported")
		}
		x, y := strings.Index(err.Error(), lo), strings.Index(err.Error(), hi)
		if x < 0 || y < 0 || x > y {
			t.Fatalf("errors not in address order: %v", err)
		}
	}
}

// Run refreshes at once and stops on cancel without waiting out the interval.
func TestRunRefreshesThenStopsOnCancel(t *testing.T) {
	hits := make(chan struct{}, 16)
	srv := serve(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits <- struct{}{}
		writeCard(w, card.StrangerView(peerCard("mac-studio", time.Now().UTC())))
	}))
	f := New(Options{Peers: []string{srv.URL}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.Run(ctx, time.Hour)
	}()
	select {
	case <-hits:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not refresh at once")
	}
	// Let the first refresh finish before cancelling, or the fetch is the
	// thing that gets cancelled.
	deadline := time.Now().Add(3 * time.Second)
	for len(f.Cards()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the first refresh did not cache the card")
		}
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not stop on cancel")
	}
	if cards := f.Cards(); len(cards) != 1 || cards[0].Name != "mac-studio" {
		t.Fatalf("cards %+v", cards)
	}
}

// Keys is consulted from parallel fetches; nothing in the cache may assume
// it is called from one goroutine.
func TestRefreshCallsKeysFromParallelFetches(t *testing.T) {
	now := time.Now().UTC()
	s, pub := signedWith(t, peerCard("mac-studio", now))
	srv := serveCard(t, s)
	var mu sync.Mutex
	calls := 0
	keys := func(string) (ed25519.PublicKey, bool) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		return pub, true
	}
	peers := make([]string, 8)
	for i := range peers {
		peers[i] = srv.URL
	}
	if err := New(Options{Peers: peers, Keys: keys}).Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != len(peers) {
		t.Fatalf("Keys called %d times, want %d", calls, len(peers))
	}
}

func TestBaseURL(t *testing.T) {
	for in, want := range map[string]string{
		"mac-studio:4747":                        "http://mac-studio:4747",
		"https://win:4747/":                      "https://win:4747",
		"http://[::1]:4747":                      "http://[::1]:4747",
		"https://win:4747#ed19:0123456789abcdef": "https://win:4747", // the pin is not part of the address
	} {
		if got := BaseURL(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

// A static-list entry is host:port, an http URL base, or an https URL base
// with the node id its certificate must derive after `#`. An https entry
// without that pin, a pin on a plaintext entry and a pin that is not a node
// id are refused here, and the config refuses them at startup.
func TestParsePeer(t *testing.T) {
	t.Run("plaintext entries carry no pin", func(t *testing.T) {
		for in, want := range map[string]string{"mac-studio:4747": "http://mac-studio:4747", "http://win:4747/": "http://win:4747", "win:4747": "http://win:4747"} {
			addr, pin, err := ParsePeer(in)
			if err != nil || pin != "" || addr != want {
				t.Errorf("%q: got (%q, %q, %v) want (%q, \"\", nil)", in, addr, pin, err, want)
			}
		}
	})
	t.Run("an https entry is pinned to the node id after #", func(t *testing.T) {
		addr, pin, err := ParsePeer("https://win-box:4747#ed19:0123456789abcdef")
		if err != nil || addr != "https://win-box:4747" || pin != "ed19:0123456789abcdef" {
			t.Fatalf("got (%q, %q, %v)", addr, pin, err)
		}
	})
	t.Run("an https entry without a pin is refused", func(t *testing.T) {
		for _, in := range []string{"https://win-box:4747", "https://win-box:4747/"} {
			if _, _, err := ParsePeer(in); err == nil || !strings.Contains(err.Error(), "node id") {
				t.Errorf("%q: err = %v, want one naming the node id", in, err)
			}
		}
	})
	t.Run("a pin on a plaintext entry is refused", func(t *testing.T) {
		for _, in := range []string{"win-box:4747#ed19:0123456789abcdef", "http://win-box:4747#ed19:0123456789abcdef", "win-box:4747#"} {
			if _, _, err := ParsePeer(in); err == nil || !strings.Contains(err.Error(), "https") {
				t.Errorf("%q: err = %v, want one saying only an https entry carries a pin", in, err)
			}
		}
	})
	t.Run("a pin that is not a node id is refused", func(t *testing.T) {
		for _, in := range []string{"https://win-box:4747#", "https://win-box:4747#nope", "https://win-box:4747#ED19:0123456789ABCDEF", "https://win-box:4747#ed19:0123456789abcdef#again"} {
			if _, _, err := ParsePeer(in); err == nil || !strings.Contains(err.Error(), "node id") {
				t.Errorf("%q: err = %v, want one naming the node id", in, err)
			}
		}
	})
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
