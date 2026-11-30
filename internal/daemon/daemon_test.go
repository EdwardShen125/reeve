package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/probe"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// fakeResolver claims every caller with a fixed owner bit.
type fakeResolver struct{ owner bool }

func (f fakeResolver) Resolve(*http.Request) (wire.Principal, bool, error) {
	return wire.Principal{Subject: "pair:ed19:aaaa", Kind: "paired", Source: "pairing", Owner: f.owner}, true, nil
}

type testSrv struct {
	s    *Server
	h    http.Handler // the network listener's face: strangers unless resolved
	ctl  http.Handler // the control endpoint's face: the owner
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

var testMethods = []string{"reeve.hello", "reeve.describe", "reeve.fleet"}

func builtCard(now time.Time) wire.Card {
	return card.Build(card.BuildInput{
		NodeID: "ed19:9c1a7f04", Name: "win11-pro", TransferMaxBytes: 10 << 30, Now: now,
		Facts: probe.Facts{
			Hostname: "win11-pro", OS: "windows", Arch: "amd64", Shell: "powershell", Cores: 16,
			Toolchains: map[string]string{"dotnet": "9.0.3"}, Agents: []wire.AgentInfo{{Name: "codex", Version: "0.62.0", Auth: "unknown", Profile: "gateway", Model: "m", Endpoint: "e"}},
		},
	})
}

func newServerWith(t *testing.T, r identity.Resolver) testSrv {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := New(Options{
		Config:       &config.Config{Node: config.Node{Name: "win11-pro"}},
		Resolver:     r,
		Key:          priv,
		Card:         builtCard(time.Now().UTC()),
		Version:      "0.0.0-test",
		Methods:      testMethods,
		Capabilities: []string{},
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	return testSrv{s: s, h: s.Handler(), ctl: s.ControlHandler(), pub: pub, priv: priv}
}

// newServer is a daemon with no network identity: its network face resolves
// nobody; the owner reaches it over the control face.
func newServer(t *testing.T) (*Server, http.Handler) {
	ts := newServerWith(t, identity.Chain{})
	return ts.s, ts.ctl
}

// resultInto decodes the generic result into a typed value.
func resultInto(t *testing.T, resp *wire.Response, v any) error {
	t.Helper()
	raw, err := json.Marshal(resp.Result)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

func rpc(t *testing.T, h http.Handler, remoteAddr, method string, params any, headers map[string]string) (*httptest.ResponseRecorder, *wire.Response) {
	t.Helper()
	envelope := map[string]any{"jsonrpc": "2.0", "id": "t-1", "method": method}
	if params != nil {
		envelope["params"] = params
	}
	body, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/rpc", bytes.NewReader(body))
	if remoteAddr != "" {
		r.RemoteAddr = remoteAddr
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	// The mutating methods need an Idempotency-Key (PROTOCOL section 4),
	// and a well-behaved client such as rpcclient sends one on every
	// call: the tests of those methods get a fresh one here, as Call mints
	// one. The tests of the header itself send it, or not, through their
	// own request (idempotency_test.go).
	if _, given := headers[idempotencyHeader]; !given && slices.Contains(idempotentMethods, method) {
		r.Header.Set(idempotencyHeader, newID("k"))
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	var resp wire.Response
	if strings.Contains(rec.Header().Get("Content-Type"), "json") {
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("%s: not a json-rpc body: %v: %s", method, err, rec.Body.String())
		}
	}
	return rec, &resp
}

// rpcRaw sends body verbatim and decodes the answer.
func rpcRaw(t *testing.T, h http.Handler, remoteAddr, body string) (*httptest.ResponseRecorder, *wire.Response) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/v1/rpc", strings.NewReader(body))
	r.RemoteAddr = remoteAddr
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	var resp wire.Response
	if strings.Contains(rec.Header().Get("Content-Type"), "json") {
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("not a json-rpc body: %v: %s", err, rec.Body.String())
		}
	}
	return rec, &resp
}

func get(t *testing.T, h http.Handler, path, remoteAddr string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.RemoteAddr = remoteAddr
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func TestHelloReturnsPrincipalMethodsAndCapabilities(t *testing.T) {
	_, h := newServer(t)
	rec, resp := rpc(t, h, "127.0.0.1:5000", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
	if rec.Code != 200 || resp.Error != nil {
		t.Fatalf("code %d error %+v body %s", rec.Code, resp.Error, rec.Body.String())
	}
	// JSON-RPC 2.0 requires the member on every response; a client that checks it
	// rejects an envelope without it.
	if !strings.Contains(rec.Body.String(), `"jsonrpc":"2.0"`) {
		t.Fatalf("envelope lacks jsonrpc 2.0: %s", rec.Body.String())
	}
	if rec.Header().Get("Reeve-Protocol-Version") != "1" {
		t.Errorf("version header %q", rec.Header().Get("Reeve-Protocol-Version"))
	}
	if string(resp.ID) != `"t-1"` {
		t.Errorf("id %s", resp.ID)
	}
	var out wire.HelloResult
	if err := resultInto(t, resp, &out); err != nil {
		t.Fatal(err)
	}
	if out.ServerInfo.Name != "reeve" || out.ServerInfo.Version != "0.0.0-test" || out.ServerInfo.NodeID != "ed19:9c1a7f04" {
		t.Errorf("serverInfo %+v", out.ServerInfo)
	}
	// serverInfo.methods is the RPC surface; capabilities is the hello
	// vocabulary: the MCP face, which every daemon serves since M3.
	// doctor needs no store: every daemon advertises it (PROTOCOL 8.7), and
	// place is every daemon's as fleet is (PROTOCOL 7).
	if !slices.Equal(out.ServerInfo.Methods, append(slices.Clone(testMethods), methodPlace, methodDoctor)) {
		t.Errorf("serverInfo.methods %v", out.ServerInfo.Methods)
	}
	if !slices.Equal(out.Capabilities, []string{"mcp.face"}) {
		t.Errorf("capabilities %v (nil: %v)", out.Capabilities, out.Capabilities == nil)
	}
	if !strings.Contains(rec.Body.String(), `"capabilities":["mcp.face"]`) {
		t.Errorf("capabilities on the wire: %s", rec.Body.String())
	}
	if out.Principal.Subject != "local" || !out.Principal.Owner || out.Principal.Source != "control" {
		t.Errorf("principal %+v", out.Principal)
	}
}

func TestRPCFromUnknownPrincipalIsRefused(t *testing.T) {
	ts := newServerWith(t, identity.Chain{})
	rec, resp := rpc(t, ts.h, "127.0.0.1:1", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
	if rec.Code != 200 || resp.Error == nil || resp.Error.Code != wire.CodePrincipalUnknown || resp.Error.Data.Reason != "principal_unknown" {
		t.Fatalf("got %+v %s", resp.Error, rec.Body.String())
	}
}

func TestDescribeReturnsOwnSignedCard(t *testing.T) {
	ts := newServerWith(t, identity.Chain{})
	for _, target := range []string{"", "win11-pro"} {
		rec, resp := rpc(t, ts.ctl, "127.0.0.1:1", "reeve.describe", map[string]any{"target": target}, nil)
		if resp.Error != nil {
			t.Fatalf("target %q: %+v", target, resp.Error)
		}
		var c wire.Card
		if err := resultInto(t, resp, &c); err != nil {
			t.Fatal(err)
		}
		// The owner's card carries profile, model and endpoint, null for
		// the vendor's own default: what the daemon applies at spawn, which
		// is no profile here, whatever the probe's fixture said.
		if c.NodeID != ts.s.Card().NodeID || c.Trimmed || c.Stale || c.Agents[0].Profile != "" || !strings.Contains(rec.Body.String(), `"profile":null,"model":null,"endpoint":null`) {
			t.Fatalf("target %q: card %+v body %s", target, c, rec.Body.String())
		}
		if err := card.Verify(c, ts.pub); err != nil {
			t.Fatalf("target %q: owner card does not verify: %v", target, err)
		}
	}
	_, resp := rpc(t, ts.ctl, "127.0.0.1:1", "reeve.describe", map[string]any{"target": "mac-studio"}, nil)
	if resp.Error == nil || resp.Error.Code != wire.CodeTargetUnavailable {
		t.Fatalf("unknown target: %+v", resp.Error)
	}
}

func TestCardIsProjectedPerTier(t *testing.T) {
	ts := newServerWith(t, fakeResolver{owner: false})
	var c wire.Card
	if _, resp := rpc(t, ts.h, "10.0.0.9:1", "reeve.describe", nil, nil); resp.Error != nil {
		t.Fatal(resp.Error)
	} else if err := resultInto(t, resp, &c); err != nil {
		t.Fatal(err)
	}
	if c.Sig == nil || c.Trimmed || len(c.Agents) != 1 {
		t.Fatalf("principal tier: %+v / %+v", c.Sig, c.Agents)
	}
	if c.Agents[0].Profile != "" || c.Agents[0].Model != "" || c.Agents[0].Endpoint != "" || c.Agents[0].Name != "codex" {
		t.Fatalf("principal tier leaks owner facts: %+v", c.Agents[0])
	}
	if a := agentCapability(c); a == nil || a.Profile != "" || a.Model != "" || a.Endpoint != "" {
		t.Fatalf("principal tier leaks owner facts in capabilities: %+v", c.Capabilities)
	}
	if err := card.Verify(c, ts.pub); err != nil {
		t.Fatalf("principal tier does not verify: %v", err)
	}
	if c.Sig.Value == ts.s.Card().Sig.Value {
		t.Fatal("principal tier reuses the owner signature")
	}
	rec := get(t, ts.h, "/v1/card", "10.0.0.9:1")
	var viaHTTP wire.Card
	if err := json.Unmarshal(rec.Body.Bytes(), &viaHTTP); err != nil || rec.Code != 200 || viaHTTP.Trimmed || len(viaHTTP.Agents) != 1 || viaHTTP.Agents[0].Profile != "" {
		t.Fatalf("principal tier over HTTP: %d %s (%v)", rec.Code, rec.Body.String(), err)
	}
}

// A peer's cached card reaches a non-owner the way this node's own card
// does: without profile, model and endpoint, and without the signature,
// which cannot cover the projection. The owner gets it as cached.
func TestFleetProjectsPeerCardsForNonOwners(t *testing.T) {
	now := time.Now().UTC()
	peer := builtCard(now)
	peer.NodeID, peer.Name, peer.OS = "ed19:0a0b0c0d0e0f1011", "mac-studio", "macos"
	peerPub, peerPriv, _ := ed25519.GenerateKey(rand.Reader)
	signed, err := card.Sign(peer, peerPriv)
	if err != nil {
		t.Fatal(err)
	}
	newFleet := func() *fleet.Fleet {
		fl := fleet.New(fleet.Options{Keys: func(string) (ed25519.PublicKey, bool) { return peerPub, true }})
		if err := fl.Put("http://10.0.0.5:4747", signed, now); err != nil {
			t.Fatal(err)
		}
		return fl
	}
	peerCardOf := func(t *testing.T, cards []wire.Card) wire.Card {
		t.Helper()
		for _, c := range cards {
			if c.NodeID == peer.NodeID {
				return c
			}
		}
		t.Fatalf("peer missing from %+v", cards)
		return wire.Card{}
	}

	ts := newServerWith(t, fakeResolver{owner: false})
	ts.s.opt.Fleet = newFleet()
	var cards []wire.Card
	if _, resp := rpc(t, ts.h, "10.0.0.9:1", "reeve.fleet", nil, nil); resp.Error != nil {
		t.Fatal(resp.Error)
	} else if err := resultInto(t, resp, &cards); err != nil {
		t.Fatal(err)
	}
	if len(cards) != 2 {
		t.Fatalf("fleet %+v", cards)
	}
	got := peerCardOf(t, cards)
	if got.Sig != nil || got.Trimmed || len(got.Agents) != 1 || got.Agents[0].Profile != "" || got.Agents[0].Model != "" || got.Agents[0].Endpoint != "" {
		t.Fatalf("peer card served to a non-owner unprojected: sig=%+v agents=%+v", got.Sig, got.Agents)
	}
	if a := agentCapability(got); a == nil || a.Profile != "" || a.Endpoint != "" {
		t.Fatalf("peer capabilities served to a non-owner unprojected: %+v", got.Capabilities)
	}
	// This node's own card is still a signed card of the caller's tier.
	if own := cards[len(cards)-1]; own.NodeID != ts.s.Card().NodeID {
		t.Fatalf("order %+v", cards)
	} else if own.Sig == nil || own.Agents[0].Profile != "" {
		t.Fatalf("own card for a non-owner: %+v", own)
	}
	var described wire.Card
	if _, resp := rpc(t, ts.h, "10.0.0.9:1", "reeve.describe", map[string]any{"target": "mac-studio"}, nil); resp.Error != nil {
		t.Fatal(resp.Error)
	} else if err := resultInto(t, resp, &described); err != nil {
		t.Fatal(err)
	}
	if described.Sig != nil || described.Agents[0].Profile != "" {
		t.Fatalf("describe of a peer served to a non-owner unprojected: %+v", described)
	}

	// The owner gets the cached card as-is, signature and profile included.
	ts = newServerWith(t, identity.Chain{})
	ts.s.opt.Fleet = newFleet()
	if _, resp := rpc(t, ts.ctl, "127.0.0.1:1", "reeve.fleet", nil, nil); resp.Error != nil {
		t.Fatal(resp.Error)
	} else if err := resultInto(t, resp, &cards); err != nil {
		t.Fatal(err)
	}
	if got = peerCardOf(t, cards); got.Sig == nil || got.Sig.Value != signed.Sig.Value || got.Agents[0].Profile != "gateway" {
		t.Fatalf("owner's view of a peer card: sig=%+v agents=%+v", got.Sig, got.Agents)
	}
	if err := card.Verify(got, peerPub); err != nil {
		t.Fatalf("the owner's copy of a peer card no longer verifies: %v", err)
	}
}

func TestStaleCardIsServedWithTheHint(t *testing.T) {
	ts := newServerWith(t, identity.Chain{})
	ts.s.SetCard(builtCard(time.Now().Add(-2 * time.Minute).UTC()))
	var c wire.Card
	if _, resp := rpc(t, ts.ctl, "127.0.0.1:1", "reeve.describe", nil, nil); resp.Error != nil {
		t.Fatal(resp.Error)
	} else if err := resultInto(t, resp, &c); err != nil {
		t.Fatal(err)
	}
	if !c.Stale {
		t.Fatal("a card past expiresAt was served without stale:true")
	}
	if err := card.Verify(c, ts.pub); err != nil {
		t.Fatalf("the stale hint broke the signature: %v", err)
	}
	rec := get(t, ts.ctl, "/v1/card", "127.0.0.1:1")
	if !strings.Contains(rec.Body.String(), `"stale":true`) {
		t.Fatalf("GET /v1/card hid staleness: %s", rec.Body.String())
	}
	// The stranger view has no expiry, so it is never stale, even when the
	// card behind it is.
	rec = get(t, ts.h, "/v1/card", "192.0.2.9:1")
	var stranger map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &stranger); err != nil {
		t.Fatal(err)
	}
	if _, has := stranger["stale"]; has || strings.Contains(rec.Body.String(), "stale") {
		t.Fatalf("the stranger view carries a stale hint: %s", rec.Body.String())
	}
}

func TestFleetListsOnlyThisNode(t *testing.T) {
	s, h := newServer(t)
	_, resp := rpc(t, h, "127.0.0.1:1", "reeve.fleet", nil, nil)
	if resp.Error != nil {
		t.Fatal(resp.Error)
	}
	var cards []wire.Card
	if err := resultInto(t, resp, &cards); err != nil || len(cards) != 1 || cards[0].NodeID != s.Card().NodeID {
		t.Fatalf("fleet %v %+v", err, cards)
	}
}

// reeve.fleet takes {depth}. Absent or 0 means 1, and 1 is the only depth
// there is: anything else is invalid_params.
func TestFleetDepthParam(t *testing.T) {
	_, h := newServer(t)
	for _, p := range []string{`{"depth":1}`, `{"depth":0}`, `{"depth":null}`} {
		_, resp := rpcRaw(t, h, "127.0.0.1:1", `{"jsonrpc":"2.0","id":1,"method":"reeve.fleet","params":`+p+`}`)
		if resp.Error != nil {
			t.Errorf("%s: %+v", p, resp.Error)
		}
	}
	for _, p := range []string{`{"depth":2}`, `{"depth":3}`, `{"depth":-1}`, `{"depth":1.5}`, `{"depth":"1"}`, `{"depth":true}`, `"x"`, `[]`} {
		_, resp := rpcRaw(t, h, "127.0.0.1:1", `{"jsonrpc":"2.0","id":1,"method":"reeve.fleet","params":`+p+`}`)
		if resp.Error == nil || resp.Error.Code != wire.CodeInvalidParams || resp.Error.Data.Reason != "invalid_params" {
			t.Errorf("%s: got %+v, want -32602 invalid_params", p, resp.Error)
		}
	}
}

func TestUnknownMethod(t *testing.T) {
	_, h := newServer(t)
	for _, m := range []string{"reeve.exec.run", "tools/list"} {
		_, resp := rpc(t, h, "127.0.0.1:1", m, nil, nil)
		if resp.Error == nil || resp.Error.Code != wire.CodeMethodNotFound || resp.Error.Data.Reason != "method_not_found" {
			t.Errorf("%s: %+v", m, resp.Error)
		}
	}
}

// The version is a major with minor revisions: the major must be 1, and
// anything after the dot is accepted.
func TestVersionNegotiation(t *testing.T) {
	_, h := newServer(t)
	for _, v := range []string{"1", "1.1", "1.0", "1.12"} {
		_, resp := rpc(t, h, "127.0.0.1:1", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, map[string]string{"Reeve-Protocol-Version": v})
		if resp.Error != nil {
			t.Errorf("header version %s: %+v", v, resp.Error)
		}
		_, resp = rpc(t, h, "127.0.0.1:1", "reeve.hello", wire.HelloParams{ProtocolVersion: v}, nil)
		if resp.Error != nil {
			t.Errorf("hello version %s: %+v", v, resp.Error)
		}
	}
	for _, v := range []string{"2", "10", "0", "2.0", "1x", "x1", "", " 1"} {
		_, resp := rpc(t, h, "127.0.0.1:1", "reeve.hello", wire.HelloParams{ProtocolVersion: v}, nil)
		if resp.Error == nil || resp.Error.Code != wire.CodeUnsupportedVersion {
			t.Errorf("hello version %q: %+v", v, resp.Error)
		}
		if v == "" {
			continue // an absent header is fine
		}
		_, resp = rpc(t, h, "127.0.0.1:1", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, map[string]string{"Reeve-Protocol-Version": v})
		if resp.Error == nil || resp.Error.Code != wire.CodeUnsupportedVersion {
			t.Errorf("header version %q: %+v", v, resp.Error)
		}
	}
}

func TestEnvelopeErrors(t *testing.T) {
	_, h := newServer(t)
	raw := func(body string) *wire.Error {
		_, resp := rpcRaw(t, h, "127.0.0.1:1", body)
		return resp.Error
	}
	if e := raw(`{`); e == nil || e.Code != wire.CodeParseError {
		t.Errorf("parse: %+v", e)
	}
	if e := raw(`{"jsonrpc":"2.0","method":"reeve.hello"}`); e == nil || e.Code != wire.CodeInvalidRequest {
		t.Errorf("no id: %+v", e)
	}
	if e := raw(`{"jsonrpc":"2.0","id":1,"method":"reeve.hello","params":"x"}`); e == nil || e.Code != wire.CodeInvalidParams {
		t.Errorf("params: %+v", e)
	}
}

// headerCounter counts WriteHeader calls: net/http logs a superfluous one
// and keeps the first status, so the test must see every call.
type headerCounter struct {
	http.ResponseWriter
	calls atomic.Int32
}

func (h *headerCounter) WriteHeader(code int) {
	h.calls.Add(1)
	h.ResponseWriter.WriteHeader(code)
}

func TestOversizedBodyWritesTheHeaderOnce(t *testing.T) {
	_, h := newServer(t)
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "reeve.hello", "params": map[string]string{"pad": strings.Repeat("x", wire.MaxBody)}})
	r := httptest.NewRequest(http.MethodPost, "/v1/rpc", bytes.NewReader(body))
	r.RemoteAddr = "127.0.0.1:1"
	rec := httptest.NewRecorder()
	hc := &headerCounter{ResponseWriter: rec}
	h.ServeHTTP(hc, r)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("status %d, body %s", rec.Code, rec.Body.String())
	}
	if n := hc.calls.Load(); n != 1 {
		t.Errorf("WriteHeader called %d times, want exactly 1", n)
	}
	var resp wire.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Error == nil || resp.Error.Code != wire.CodeInvalidRequest {
		t.Errorf("error body: %s (%v)", rec.Body.String(), err)
	}
}

func TestHTTPSurfaces(t *testing.T) {
	ts := newServerWith(t, identity.Chain{})
	rec := get(t, ts.h, "/.well-known/reeve.json", "192.0.2.1:1")
	var wk struct {
		NodeID          string            `json:"nodeId"`
		ProtocolVersion string            `json:"protocolVersion"`
		ServerVersion   string            `json:"serverVersion"`
		Endpoints       map[string]string `json:"endpoints"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &wk); err != nil || rec.Code != 200 || wk.NodeID != "ed19:9c1a7f04" || wk.ProtocolVersion != "1" || wk.ServerVersion != "0.0.0-test" || wk.Endpoints["rpc"] != "/v1/rpc" {
		t.Fatalf("well-known %d %s (%v)", rec.Code, rec.Body.String(), err)
	}
	// Only what is served is advertised: rpc, card and the MCP face (the
	// rpc endpoint with the Mcp-Method header) until the event stream lands.
	if want := map[string]string{"rpc": "/v1/rpc", "card": "/v1/card", "mcp": "/v1/rpc"}; !maps.Equal(wk.Endpoints, want) {
		t.Fatalf("endpoints %v, want %v", wk.Endpoints, want)
	}
	rec = get(t, ts.h, "/v1/card", "192.0.2.1:1")
	var stranger map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &stranger); err != nil || rec.Code != 200 {
		t.Fatalf("stranger card %d %s (%v)", rec.Code, rec.Body.String(), err)
	}
	// The stranger projection is facts only and unsigned (PROTOCOL section 5):
	// exactly these six keys, so no zero-valued card field can ride along.
	if got := slices.Sorted(maps.Keys(stranger)); !slices.Equal(got, []string{"name", "nodeId", "os", "presence", "schema", "trimmed"}) {
		t.Fatalf("stranger card keys %v: %s", got, rec.Body.String())
	}
	if _, has := stranger["sig"]; has || strings.Contains(rec.Body.String(), `"sig"`) {
		t.Fatalf("stranger card carries a signature: %s", rec.Body.String())
	}
	if string(stranger["trimmed"]) != "true" || string(stranger["name"]) != `"win11-pro"` || string(stranger["os"]) != `"windows"` {
		t.Fatalf("stranger card facts: %s", rec.Body.String())
	}
	if rec = get(t, ts.h, "/v1/rpc", "127.0.0.1:1"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /v1/rpc: %d", rec.Code)
	}
}

// The owner is whoever reached the daemon over the control endpoint
// (DESIGN FR6), never whoever happens to call from 127.0.0.1: on the network
// face a loopback caller is a stranger and gets the six-key trimmed card,
// the same as any other unpaired address.
func TestLoopbackOnTheNetworkFaceIsAStranger(t *testing.T) {
	ts := newServerWith(t, identity.Chain{})
	for _, addr := range []string{"127.0.0.1:5000", "[::1]:1", "192.0.2.1:1"} {
		rec := get(t, ts.h, "/v1/card", addr)
		var got map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		if keys := slices.Sorted(maps.Keys(got)); !slices.Equal(keys, []string{"name", "nodeId", "os", "presence", "schema", "trimmed"}) {
			t.Fatalf("%s on the network face got %v", addr, keys)
		}
		_, resp := rpc(t, ts.h, addr, "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
		if resp.Error == nil || resp.Error.Code != wire.CodePrincipalUnknown {
			t.Fatalf("%s: hello on the network face: %+v", addr, resp.Error)
		}
	}
}

// The control face answers the owner whatever the connection's address
// says: the listener already checked who is on the other end.
func TestControlFaceIsTheOwner(t *testing.T) {
	ts := newServerWith(t, identity.Chain{})
	rec := get(t, ts.ctl, "/v1/card", "192.0.2.1:1")
	var c wire.Card
	if err := json.Unmarshal(rec.Body.Bytes(), &c); err != nil {
		t.Fatal(err)
	}
	if c.Trimmed || c.Sig == nil || c.Sig.Value == "" {
		t.Fatalf("control face served %s", rec.Body.String())
	}
	if err := card.Verify(c, ts.pub); err != nil {
		t.Fatalf("owner card does not verify: %v", err)
	}
	_, resp := rpc(t, ts.ctl, "192.0.2.1:1", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
	var out wire.HelloResult
	if err := resultInto(t, resp, &out); err != nil {
		t.Fatal(err)
	}
	if !out.Principal.Owner || out.Principal.Source != "control" {
		t.Fatalf("principal on the control face: %+v", out.Principal)
	}
}

// The listener's slowloris bounds: reads are bounded, idle keep-alives are
// closed, and writes are not, because an SSE response in M3 stays open for
// as long as the job runs.
func TestNewHTTPServerTimeouts(t *testing.T) {
	srv := NewHTTPServer(http.NotFoundHandler())
	if srv.ReadTimeout != 30*time.Second || srv.IdleTimeout != 120*time.Second || srv.ReadHeaderTimeout != 10*time.Second {
		t.Errorf("timeouts: read %v idle %v header %v", srv.ReadTimeout, srv.IdleTimeout, srv.ReadHeaderTimeout)
	}
	if srv.WriteTimeout != 0 {
		t.Errorf("WriteTimeout %v must stay unset for SSE", srv.WriteTimeout)
	}
}

// An error from a peer may carry no data; logging its reason must not panic.
func TestReasonOfAnErrorWithoutData(t *testing.T) {
	if got := errorReason(nil); got != "" {
		t.Errorf("nil error: %q", got)
	}
	if got := errorReason(&wire.Error{Code: wire.CodeInternalError, Message: "x"}); got != "" {
		t.Errorf("error without data: %q", got)
	}
	if got := errorReason(wire.NewError(wire.CodePolicyDenied, "policy_denied", "x")); got != "policy_denied" {
		t.Errorf("error with data: %q", got)
	}
}

// agentCapability is the card's agent.codex capability, the one that carries
// profile, model and endpoint for the owner.
func agentCapability(c wire.Card) *wire.Capability {
	for i := range c.Capabilities {
		if c.Capabilities[i].ID == card.CapPrefix+"agent.codex" {
			return &c.Capabilities[i]
		}
	}
	return nil
}

// waitFor polls cond until it holds; the bound is generous because the
// suite runs whole trees under -race beside other packages, and a loaded
// machine is slow, not wrong: a condition that never holds still fails.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestRefreshLoopReplacesAndSignsTheCard(t *testing.T) {
	ts := newServerWith(t, identity.Chain{})
	base := time.Now().UTC()
	calls := 0
	ts.s.opt.Probe = func(context.Context) (wire.Card, error) {
		calls++
		return builtCard(base.Add(time.Duration(calls) * time.Second)), nil
	}
	ts.s.opt.RefreshInterval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = ts.s.Run(ctx) }()
	waitFor(t, "the card to be refreshed", func() bool { return ts.s.Card().ProbedAt.After(base) })
	c := ts.s.Card()
	if c.Sig == nil {
		t.Fatal("a refreshed card was served unsigned")
	}
	if err := card.Verify(c, ts.pub); err != nil {
		t.Fatalf("refreshed card does not verify: %v", err)
	}
}

func TestRefreshFailureKeepsTheLastCard(t *testing.T) {
	ts := newServerWith(t, identity.Chain{})
	before := ts.s.Card()
	// Every probe fails, and each one announces itself, so the test knows
	// the loop saw the failure and went on rather than guessing by sleeping.
	calls := make(chan struct{}, 16)
	ts.s.opt.Probe = func(context.Context) (wire.Card, error) {
		calls <- struct{}{}
		return wire.Card{}, context.DeadlineExceeded
	}
	ts.s.opt.RefreshInterval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = ts.s.Run(ctx) }()
	<-calls
	<-calls // the loop survived one failure and probed again
	after := ts.s.Card()
	if !after.ProbedAt.Equal(before.ProbedAt) || after.Sig == nil {
		t.Fatal("a failed refresh replaced or unsigned the card")
	}
	// The last good card is still served; staleness is the consumer's clock.
	if _, resp := rpc(t, ts.ctl, "127.0.0.1:1", "reeve.describe", nil, nil); resp.Error != nil {
		t.Fatal(resp.Error)
	}
}

func TestFleetIncludesPeersAndDescribeResolvesThem(t *testing.T) {
	ts := newServerWith(t, identity.Chain{})
	now := time.Now().UTC()
	peerPub, peerPriv, _ := ed25519.GenerateKey(rand.Reader)
	peer := builtCard(now)
	peer.NodeID, peer.Name = "ed19:0a0b0c0d0e0f1011", "mac-studio"
	signed, err := card.Sign(peer, peerPriv)
	if err != nil {
		t.Fatal(err)
	}
	fl := fleet.New(fleet.Options{Keys: func(string) (ed25519.PublicKey, bool) { return peerPub, true }})
	if err := fl.Put("http://10.0.0.5:4747", signed, now); err != nil {
		t.Fatal(err)
	}
	ts.s.opt.Fleet = fl

	var cards []wire.Card
	if _, resp := rpc(t, ts.ctl, "127.0.0.1:1", "reeve.fleet", nil, nil); resp.Error != nil {
		t.Fatal(resp.Error)
	} else if err := resultInto(t, resp, &cards); err != nil {
		t.Fatal(err)
	}
	if len(cards) != 2 || cards[0].Name != "mac-studio" || cards[1].Name != "win11-pro" {
		t.Fatalf("fleet must be self plus peers, by name: %+v", cards)
	}
	if err := card.Verify(cards[1], ts.pub); err != nil {
		t.Fatalf("own card in fleet lost its signature: %v", err)
	}

	var c wire.Card
	if _, resp := rpc(t, ts.ctl, "127.0.0.1:1", "reeve.describe", map[string]any{"target": "mac-studio"}, nil); resp.Error != nil {
		t.Fatal(resp.Error)
	} else if err := resultInto(t, resp, &c); err != nil {
		t.Fatal(err)
	}
	if c.Name != "mac-studio" || c.NodeID != "ed19:0a0b0c0d0e0f1011" || c.Sig == nil {
		t.Fatalf("describe resolved the wrong card: %+v", c)
	}
	if _, resp := rpc(t, ts.ctl, "127.0.0.1:1", "reeve.describe", map[string]any{"target": "nope"}, nil); resp.Error == nil || resp.Error.Code != wire.CodeTargetUnavailable {
		t.Fatalf("unknown target: %+v", resp.Error)
	}
}

// A probe that ends with a context error is a failed probe like any other.
func TestRunKeepsTheLastCardWhenTheProbeReportsTheContext(t *testing.T) {
	ts := newServerWith(t, identity.Chain{})
	before := ts.s.Card()
	calls := make(chan struct{}, 16)
	ts.s.opt.Probe = func(context.Context) (wire.Card, error) {
		calls <- struct{}{}
		// A card and an error together: the error wins.
		return builtCard(time.Now()), context.DeadlineExceeded
	}
	ts.s.opt.RefreshInterval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = ts.s.Run(ctx) }()
	<-calls
	<-calls
	if after := ts.s.Card(); !after.ProbedAt.Equal(before.ProbedAt) {
		t.Fatal("a card from an expired probe context replaced the last card")
	}
}
