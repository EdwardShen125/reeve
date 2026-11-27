package daemon

import (
	"bytes"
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
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/probe"
	"github.com/EdwardShen125/reeve/internal/wire"
)

func newServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	c := card.Build(card.BuildInput{
		NodeID: "ed19:9c1a7f04", Name: "win11-pro", TransferMaxBytes: 10 << 30, Now: time.Unix(0, 0).UTC(),
		Facts: probe.Facts{
			Hostname: "win11-pro", OS: "windows", Arch: "amd64", Shell: "powershell", Cores: 16,
			Toolchains: map[string]string{"dotnet": "9.0.3"}, Agents: []wire.AgentInfo{{Name: "codex", Version: "0.62.0", Auth: "unknown", Profile: "gateway"}},
		},
	})
	s := New(Options{
		Config:       &config.Config{Node: config.Node{Name: "win11-pro"}},
		Resolver:     identity.Chain{identity.Loopback{}},
		Card:         c,
		Version:      "0.0.0-test",
		Capabilities: []string{"reeve.hello", "reeve.describe"},
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	return s, s.Handler()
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

func TestDescribeReturnsOwnUnsignedCard(t *testing.T) {
	s, h := newServer(t)
	for _, target := range []string{"", "win11-pro"} {
		_, resp := rpc(t, h, "127.0.0.1:1", "reeve.describe", map[string]any{"target": target}, nil)
		if resp.Error != nil {
			t.Fatalf("target %q: %+v", target, resp.Error)
		}
		var c wire.Card
		if err := resultInto(t, resp, &c); err != nil {
			t.Fatal(err)
		}
		if c.NodeID != s.Card().NodeID || c.Sig != nil || c.Trimmed || c.Agents[0].Profile != "gateway" {
			t.Fatalf("target %q: card %+v", target, c)
		}
	}
	_, resp := rpc(t, h, "127.0.0.1:1", "reeve.describe", map[string]any{"target": "mac-studio"}, nil)
	if resp.Error == nil || resp.Error.Code != wire.CodeTargetUnavailable {
		t.Fatalf("unknown target: %+v", resp.Error)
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
	s, h := newServer(t)
	get := func(path, remoteAddr string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.RemoteAddr = remoteAddr
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	rec := get("/.well-known/reeve.json", "192.0.2.1:1")
	var wk struct {
		NodeID          string            `json:"nodeId"`
		ProtocolVersion string            `json:"protocolVersion"`
		ServerVersion   string            `json:"serverVersion"`
		Endpoints       map[string]string `json:"endpoints"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &wk); err != nil || rec.Code != 200 || wk.NodeID != "ed19:9c1a7f04" || wk.ProtocolVersion != "1" || wk.ServerVersion != "0.0.0-test" || wk.Endpoints["rpc"] != "/v1/rpc" {
		t.Fatalf("well-known %d %s (%v)", rec.Code, rec.Body.String(), err)
	}
	rec = get("/v1/card", "127.0.0.1:1")
	var full wire.Card
	if err := json.Unmarshal(rec.Body.Bytes(), &full); err != nil || rec.Code != 200 || full.Trimmed || full.Agents[0].Profile != "gateway" {
		t.Fatalf("full card %d %s (%v)", rec.Code, rec.Body.String(), err)
	}
	rec = get("/v1/card", "192.0.2.1:1")
	var trimmed wire.Card
	if err := json.Unmarshal(rec.Body.Bytes(), &trimmed); err != nil || rec.Code != 200 || !trimmed.Trimmed || trimmed.Agents[0].Profile != "" {
		t.Fatalf("trimmed card %d %s (%v)", rec.Code, rec.Body.String(), err)
	}
	if rec = get("/v1/rpc", "127.0.0.1:1"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /v1/rpc: %d", rec.Code)
	}
	_ = s
}
