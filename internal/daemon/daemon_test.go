package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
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

func (f fakeResolver) Resolve(string) (wire.Principal, bool, error) {
	return wire.Principal{Subject: "pair:ed19:aaaa", Kind: "paired", Source: "pairing", Owner: f.owner}, true, nil
}

type testSrv struct {
	s    *Server
	h    http.Handler
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func builtCard(now time.Time) wire.Card {
	return card.Build(card.BuildInput{
		NodeID: "ed19:9c1a7f04", Name: "win11-pro", TransferMaxBytes: 10 << 30, Now: now,
		Facts: probe.Facts{
			Hostname: "win11-pro", OS: "windows", Arch: "amd64", Shell: "powershell", Cores: 16,
			Toolchains: map[string]string{"dotnet": "9.0.3"}, Agents: []wire.AgentInfo{{Name: "codex", Version: "0.62.0", Auth: "unknown", Profile: "gateway"}},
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
		Capabilities: []string{"reeve.hello", "reeve.describe"},
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	return testSrv{s: s, h: s.Handler(), pub: pub, priv: priv}
}

func newServer(t *testing.T) (*Server, http.Handler) {
	ts := newServerWith(t, identity.Chain{identity.Loopback{}})
	return ts.s, ts.h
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

func get(t *testing.T, h http.Handler, path, remoteAddr string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.RemoteAddr = remoteAddr
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func TestHelloReturnsPrincipalAndCapabilities(t *testing.T) {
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
	if out.Principal.Subject != "local" || !out.Principal.Owner || out.Principal.Source != "loopback" {
		t.Errorf("principal %+v", out.Principal)
	}
	if len(out.Capabilities) != 2 {
		t.Errorf("capabilities %v", out.Capabilities)
	}
}

func TestRPCFromUnknownPrincipalIsRefused(t *testing.T) {
	_, h := newServer(t)
	rec, resp := rpc(t, h, "192.0.2.1:1", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
	if rec.Code != 200 || resp.Error == nil || resp.Error.Code != wire.CodePrincipalUnknown || resp.Error.Data.Reason != "principal_unknown" {
		t.Fatalf("got %+v %s", resp.Error, rec.Body.String())
	}
}

func TestDescribeReturnsOwnSignedCard(t *testing.T) {
	ts := newServerWith(t, identity.Chain{identity.Loopback{}})
	for _, target := range []string{"", "win11-pro"} {
		_, resp := rpc(t, ts.h, "127.0.0.1:1", "reeve.describe", map[string]any{"target": target}, nil)
		if resp.Error != nil {
			t.Fatalf("target %q: %+v", target, resp.Error)
		}
		var c wire.Card
		if err := resultInto(t, resp, &c); err != nil {
			t.Fatal(err)
		}
		if c.NodeID != ts.s.Card().NodeID || c.Trimmed || c.Stale || c.Agents[0].Profile != "gateway" {
			t.Fatalf("target %q: card %+v", target, c)
		}
		if err := card.Verify(c, ts.pub); err != nil {
			t.Fatalf("target %q: owner card does not verify: %v", target, err)
		}
	}
	_, resp := rpc(t, ts.h, "127.0.0.1:1", "reeve.describe", map[string]any{"target": "mac-studio"}, nil)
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
	if c.Sig == nil || c.Trimmed || c.Agents[0].Profile != "" || c.Agents[0].Name != "codex" {
		t.Fatalf("principal tier: %+v / %+v", c.Sig, c.Agents)
	}
	if err := card.Verify(c, ts.pub); err != nil {
		t.Fatalf("principal tier does not verify: %v", err)
	}
	if c.Sig.Value == ts.s.Card().Sig.Value {
		t.Fatal("principal tier reuses the owner signature")
	}
	rec := get(t, ts.h, "/v1/card", "10.0.0.9:1")
	var viaHTTP wire.Card
	if err := json.Unmarshal(rec.Body.Bytes(), &viaHTTP); err != nil || rec.Code != 200 || viaHTTP.Trimmed || viaHTTP.Agents[0].Profile != "" {
		t.Fatalf("principal tier over HTTP: %d %s (%v)", rec.Code, rec.Body.String(), err)
	}
}

func TestStaleCardIsServedWithTheHint(t *testing.T) {
	ts := newServerWith(t, identity.Chain{identity.Loopback{}})
	ts.s.SetCard(builtCard(time.Now().Add(-2 * time.Minute).UTC()))
	var c wire.Card
	if _, resp := rpc(t, ts.h, "127.0.0.1:1", "reeve.describe", nil, nil); resp.Error != nil {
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
	rec := get(t, ts.h, "/v1/card", "127.0.0.1:1")
	if !strings.Contains(rec.Body.String(), `"stale":true`) {
		t.Fatalf("GET /v1/card hid staleness: %s", rec.Body.String())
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

func TestUnknownMethod(t *testing.T) {
	_, h := newServer(t)
	for _, m := range []string{"reeve.exec.run", "tools/list"} {
		_, resp := rpc(t, h, "127.0.0.1:1", m, nil, nil)
		if resp.Error == nil || resp.Error.Code != wire.CodeMethodNotFound || resp.Error.Data.Reason != "method_not_found" {
			t.Errorf("%s: %+v", m, resp.Error)
		}
	}
}

func TestVersionNegotiation(t *testing.T) {
	_, h := newServer(t)
	_, resp := rpc(t, h, "127.0.0.1:1", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, map[string]string{"Reeve-Protocol-Version": "2"})
	if resp.Error == nil || resp.Error.Code != wire.CodeUnsupportedVersion {
		t.Errorf("header version 2: %+v", resp.Error)
	}
	_, resp = rpc(t, h, "127.0.0.1:1", "reeve.hello", wire.HelloParams{ProtocolVersion: "9"}, nil)
	if resp.Error == nil || resp.Error.Code != wire.CodeUnsupportedVersion {
		t.Errorf("hello version 9: %+v", resp.Error)
	}
}

func TestEnvelopeErrors(t *testing.T) {
	_, h := newServer(t)
	raw := func(body string) *wire.Error {
		r := httptest.NewRequest(http.MethodPost, "/v1/rpc", strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var resp wire.Response
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("%s: %v", body, err)
		}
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

func TestHTTPSurfaces(t *testing.T) {
	ts := newServerWith(t, identity.Chain{identity.Loopback{}})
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
	rec = get(t, ts.h, "/v1/card", "192.0.2.1:1")
	var stranger wire.Card
	if err := json.Unmarshal(rec.Body.Bytes(), &stranger); err != nil || rec.Code != 200 {
		t.Fatalf("stranger card %d %s (%v)", rec.Code, rec.Body.String(), err)
	}
	// The stranger projection is facts only and unsigned (PROTOCOL §5).
	if !stranger.Trimmed || stranger.Sig != nil || stranger.Name != "win11-pro" || stranger.OS != "windows" || len(stranger.Agents) != 0 ||
		len(stranger.Capabilities) != 0 || len(stranger.Toolchains) != 0 || stranger.Arch != "" || stranger.Policy.Exec {
		t.Fatalf("stranger card leaks facts: %s", rec.Body.String())
	}
	if rec = get(t, ts.h, "/v1/rpc", "127.0.0.1:1"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /v1/rpc: %d", rec.Code)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestRefreshLoopReplacesAndSignsTheCard(t *testing.T) {
	ts := newServerWith(t, identity.Chain{identity.Loopback{}})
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
	ts := newServerWith(t, identity.Chain{identity.Loopback{}})
	before := ts.s.Card()
	ts.s.opt.Probe = func(context.Context) (wire.Card, error) { return wire.Card{}, context.DeadlineExceeded }
	ts.s.opt.RefreshInterval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = ts.s.Run(ctx) }()
	time.Sleep(60 * time.Millisecond)
	after := ts.s.Card()
	if !after.ProbedAt.Equal(before.ProbedAt) || after.Sig == nil {
		t.Fatal("a failed refresh replaced or unsigned the card")
	}
	// The last good card is still served; staleness is the consumer's clock.
	if _, resp := rpc(t, ts.h, "127.0.0.1:1", "reeve.describe", nil, nil); resp.Error != nil {
		t.Fatal(resp.Error)
	}
}

func TestFleetIncludesPeersAndDescribeResolvesThem(t *testing.T) {
	ts := newServerWith(t, identity.Chain{identity.Loopback{}})
	fl := fleet.New(fleet.Options{})
	peer := builtCard(time.Now().UTC())
	peer.NodeID, peer.Name, peer.Sig = "ed19:0a0b0c0d0e0f1011", "mac-studio", nil
	fl.Put(peer, time.Now())
	ts.s.opt.Fleet = fl

	var cards []wire.Card
	if _, resp := rpc(t, ts.h, "127.0.0.1:1", "reeve.fleet", nil, nil); resp.Error != nil {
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
	if _, resp := rpc(t, ts.h, "127.0.0.1:1", "reeve.describe", map[string]any{"target": "mac-studio"}, nil); resp.Error != nil {
		t.Fatal(resp.Error)
	} else if err := resultInto(t, resp, &c); err != nil {
		t.Fatal(err)
	}
	if c.Name != "mac-studio" || c.NodeID != "ed19:0a0b0c0d0e0f1011" {
		t.Fatalf("describe resolved the wrong card: %+v", c)
	}
	if _, resp := rpc(t, ts.h, "127.0.0.1:1", "reeve.describe", map[string]any{"target": "nope"}, nil); resp.Error == nil || resp.Error.Code != wire.CodeTargetUnavailable {
		t.Fatalf("unknown target: %+v", resp.Error)
	}
}
