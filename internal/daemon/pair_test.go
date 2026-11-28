package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/pairing"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// fakeClock is a Now the tests move.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// pairSrv is a daemon with the pairing machinery wired, served over HTTP
// the way the network face is; ctl is the owner's control face.
type pairSrv struct {
	s    *Server
	url  string
	ctl  http.Handler
	home string
	now  *fakeClock
}

func pairRules() policy.Rules {
	return policy.Rules{Repos: []string{"home://src/*"}, CommandsAllow: []string{"go *"}, MaxSec: 3600, Egress: "ask", ExecApproval: "on-risk"}
}

// newPairSrv builds a daemon with a store, a policy and an audit chain under
// a temp home and serves its network face over httptest. The configuration
// is Default() with the pairing TTL set to one minute so expiry can be
// tested without an hour's wait.
func newPairSrv(t *testing.T, opt func(*config.Config)) pairSrv {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", home)
	}
	if err := os.MkdirAll(filepath.Join(home, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := jobs.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	aud, err := audit.Open(home, "ed19:9c1a7f04", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })
	cfg := config.Default()
	cfg.Node.Name = "target"
	cfg.Policy.Pairing.PendingTTL = config.Duration(time.Minute)
	if opt != nil {
		opt(cfg)
	}
	now := &fakeClock{t: time.Now()}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	s := New(Options{
		Config:  cfg,
		Key:     priv,
		Card:    card.Build(card.BuildInput{NodeID: identity.NodeID(priv.Public()), Name: cfg.Node.Name, Now: now.Now()}),
		Version: "0.0.0-test",
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		Home:    home,
		Jobs:    store,
		Policy:  policy.New(pairRules()),
		Runner: func(context.Context, wire.ExecPlan, exec.Options) (exec.Result, error) {
			return exec.Result{ExitCode: 0}, nil
		},
		Audit: aud,
		Now:   now.Now,
	})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return pairSrv{s: s, url: ts.URL, ctl: s.ControlHandler(), home: home, now: now}
}

// caller is a node that wants to pair: a fresh node key and enc key.
type caller struct {
	nodeID          string
	sign            ed25519.PrivateKey
	encPriv, encPub []byte
}

func newCaller(t *testing.T) caller {
	t.Helper()
	_, sign, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	priv, pub, err := pairing.GenerateX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	return caller{nodeID: identity.NodeID(sign.Public()), sign: sign, encPriv: priv, encPub: pub}
}

// request sends the signed pair.request and returns the pairing id the
// -32001 answer names.
func (c caller) request(t *testing.T, url string, surfaces []string) string {
	t.Helper()
	cl, err := rpcclient.New(url, rpcclient.Credentials{Key: c.sign})
	if err != nil {
		t.Fatal(err)
	}
	err = cl.Call(context.Background(), "reeve.pair.request", map[string]any{
		"nodeId": c.nodeID, "signingKey": base64.StdEncoding.EncodeToString(c.sign.Public().(ed25519.PublicKey)),
		"encryptionKey": base64.StdEncoding.EncodeToString(c.encPub), "surfaces": surfaces,
		"clientInfo": map[string]string{"name": "caller"},
	}, nil)
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodePrincipalUnknown || !we.Data.Pending || we.Data.PairingID == "" {
		t.Fatalf("pair.request: %v", err)
	}
	return we.Data.PairingID
}

// pairedClient is a client with A's token and key.
func (c caller) client(t *testing.T, url, token string) *rpcclient.Client {
	t.Helper()
	cl, err := rpcclient.New(url, rpcclient.Credentials{Token: token, Key: c.sign})
	if err != nil {
		t.Fatal(err)
	}
	return cl
}

// poll polls once and returns (token, surfaces, error).
func (c caller) poll(t *testing.T, url, id string) (string, []string, error) {
	t.Helper()
	cl, err := rpcclient.New(url, rpcclient.Credentials{Key: c.sign})
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		Token    string   `json:"token"`
		Surfaces []string `json:"surfaces"`
	}
	err = cl.Call(context.Background(), "reeve.pair.poll", map[string]any{"pairingId": id}, &r)
	if err != nil {
		return "", nil, err
	}
	blob, err := base64.RawURLEncoding.DecodeString(r.Token)
	if err != nil {
		t.Fatalf("token is not base64url: %v", err)
	}
	token, err := pairing.Open(c.encPriv, blob)
	if err != nil {
		t.Fatalf("open seal: %v", err)
	}
	return string(token), r.Surfaces, nil
}

func approve(t *testing.T, srv pairSrv, id string, surfaces []string, owner bool) (*wire.Response, error) {
	t.Helper()
	return call(t, srv.ctl, "reeve.pending.approve", map[string]any{"pairingId": id, "surfaces": surfaces, "owner": owner})
}

func call(t *testing.T, h http.Handler, method string, params any) (*wire.Response, error) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "t-1", "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/rpc", bytes.NewReader(body))
	// A mutating method needs an Idempotency-Key (PROTOCOL section 4); a
	// fresh one per call, as rpcclient.Call mints.
	if slices.Contains(idempotentMethods, method) {
		r.Header.Set(idempotencyHeader, newID("k"))
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	var resp wire.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("%s: not json-rpc: %v: %s", method, err, rec.Body.String())
	}
	if resp.Error != nil {
		return &resp, resp.Error
	}
	return &resp, nil
}

func mustOK(t *testing.T, resp *wire.Response, err error) json.RawMessage {
	t.Helper()
	if err != nil {
		t.Fatalf("error %+v", resp.Error)
	}
	return json.RawMessage(mustMarshal(t, resp.Result))
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestPairingHandshakeEndToEnd walks PROTOCOL section 8.8: the request, the
// owner's approval over the control endpoint, the sealed delivery, use of
// the token with a signature, and what refuses without one.
func TestPairingHandshakeEndToEnd(t *testing.T) {
	srv := newPairSrv(t, nil)
	a := newCaller(t)

	// 1. Request: signed, with a fresh node key; -32001 pending + id.
	id := a.request(t, srv.url, []string{"exec"})
	if strings.HasPrefix(id, "p-") != true {
		t.Fatalf("pairing id %q", id)
	}
	// A stranger now learns that a request is pending.
	_, resp := rpc(t, srv.s.Handler(), "127.0.0.1:9", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
	if e := wantError(t, resp, nil); e.Code != wire.CodePrincipalUnknown || !e.Data.Pending {
		t.Fatalf("stranger while a request is pending: %+v", e)
	}
	// Still pending: poll answers pending, not a token.
	if _, _, err := a.poll(t, srv.url, id); !isPending(err) {
		t.Fatalf("poll before approval: %v", err)
	}

	// 2. Approve over the control handler, with the exec surface.
	resp, err := approve(t, srv, id, []string{"exec"}, false)
	if err != nil {
		t.Fatalf("approve: %+v", resp.Error)
	}
	var rec pairingRecord
	if err := json.Unmarshal(mustOK(t, resp, err), &rec); err != nil {
		t.Fatal(err)
	}
	if rec.NodeID != a.nodeID || rec.State != "approved" || len(rec.Surfaces) != 1 || rec.Surfaces[0] != "exec" {
		t.Fatalf("approve result %+v", rec)
	}
	// The pending list shows it approved but undelivered.
	if list := pendingList(t, srv); len(list) != 1 || list[0].State != "approved" {
		t.Fatalf("pending list %+v", list)
	}

	// 3. Delivery: the sealed token, opened with A's enc key.
	token, surfaces, err := a.poll(t, srv.url, id)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	if token == "" || len(surfaces) != 1 || surfaces[0] != "exec" {
		t.Fatalf("delivery %q %v", token, surfaces)
	}
	if len(pendingList(t, srv)) != 0 {
		t.Fatalf("the record stays after delivery: %+v", pendingList(t, srv))
	}
	ps, err := srv.s.opt.Jobs.Pairings()
	if err != nil || len(ps) != 1 || ps[0].NodeID != a.nodeID || string(ps[0].TokenSHA256) != string(tokenSum(token)) {
		t.Fatalf("pairings store %+v %v", ps, err)
	}

	// 4. Use: exec.prepare with bearer + signature, policy on-risk with
	// commands.allow ["go *"]: allowed without approval.
	c := a.client(t, srv.url, token)
	var plan wire.Plan
	if err := c.Call(context.Background(), "reeve.exec.prepare", map[string]any{"cmd": "go version", "cwd": "home://src"}, &plan); err != nil {
		t.Fatalf("paired exec.prepare: %v", err)
	}
	if plan.NeedsApproval {
		t.Fatalf("allowed command needs approval: %+v", plan)
	}
	var hello wire.HelloResult
	if err := c.Call(context.Background(), "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, &hello); err != nil {
		t.Fatal(err)
	}
	if hello.Principal.Subject != a.nodeID || hello.Principal.Kind != "paired" || hello.Principal.Owner {
		t.Fatalf("principal %+v", hello.Principal)
	}
	// The paired node was seen.
	if p, ok, _ := srv.s.opt.Jobs.Pairing(a.nodeID); !ok || p.LastSeen.IsZero() {
		t.Fatalf("pairing not touched: %+v", p)
	}

	// 5. A replayed request: -32001.
	raw := signedRequest(t, srv.url, token, a.sign, "reeve.hello", map[string]any{"protocolVersion": "1"})
	if code := sendRaw(t, raw); code != 0 {
		t.Fatalf("first send: %d", code)
	}
	raw2 := signedRequest(t, srv.url, token, a.sign, "reeve.hello", map[string]any{"protocolVersion": "1"})
	if code := sendRaw(t, raw2); code != 0 {
		t.Fatalf("fresh request refused: %d", code)
	}
	// The replay is the very same bytes, signed once and sent twice.
	replay := signedRequest(t, srv.url, token, a.sign, "reeve.hello", map[string]any{"protocolVersion": "1"})
	if code := sendRaw(t, replay); code != 0 {
		t.Fatalf("replay first send: %d", code)
	}
	if code := sendRaw(t, replay); code != wire.CodePrincipalUnknown {
		t.Fatalf("replay: want -32001, got %d", code)
	}

	// 6. The token without a signature: -32001.
	bearerOnly(t, srv.url, token, wire.CodePrincipalUnknown)

	// 7. delegate is not A's surface: -32002 surface.exec at the policy's
	// surface gate (the delegate method arrives with M5; the gate is what
	// decides it, evaluated here for the resolved principal).
	d := srv.s.opt.Policy.Evaluate(hello.Principal, wire.Plan{Op: wire.OpDelegate})
	if d.Allowed || d.Rule != "surface.exec" {
		t.Fatalf("delegate for an exec-only pairing: %+v", d)
	}
	// And a paired node without exec cannot call exec.* either.
	b := newCaller(t)
	idB := b.request(t, srv.url, []string{"transfer"})
	if _, err := approve(t, srv, idB, []string{"transfer"}, false); err != nil {
		t.Fatal(err)
	}
	tokenB, _, err := b.poll(t, srv.url, idB)
	if err != nil {
		t.Fatal(err)
	}
	err = b.client(t, srv.url, tokenB).Call(context.Background(), "reeve.exec.prepare", map[string]any{"cmd": "go version", "cwd": "home://src"}, nil)
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodePolicyDenied || we.Data.Reason != "surface.exec" {
		t.Fatalf("exec without the surface: %v", err)
	}
	// pending.* and revoke from a peer: -32002 surface.exec.
	err = a.client(t, srv.url, token).Call(context.Background(), "reeve.revoke", map[string]any{"nodeId": b.nodeID}, nil)
	if !errors.As(err, &we) || we.Code != wire.CodePolicyDenied || we.Data.Reason != "surface.exec" {
		t.Fatalf("revoke from a peer: %v", err)
	}

	// 8. Revoke: the token is principal_unknown afterwards.
	resp, err = call(t, srv.ctl, "reeve.revoke", map[string]any{"nodeId": a.nodeID})
	if err != nil {
		t.Fatalf("revoke: %+v", resp.Error)
	}
	err = a.client(t, srv.url, token).Call(context.Background(), "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
	if !errors.As(err, &we) || we.Code != wire.CodePrincipalUnknown {
		t.Fatalf("revoked token: %v", err)
	}
	if ps, _ := srv.s.opt.Jobs.Pairings(); len(ps) != 1 || ps[0].NodeID != b.nodeID {
		t.Fatalf("after revoke %+v", ps)
	}

	// Audit: approve, deny (none here), revoke rows of kind pairing.
	rows := auditRows(t, srv.home)
	var kinds []string
	for _, r := range rows {
		if r.Kind == "pairing" {
			kinds = append(kinds, r.Op+":"+r.Outcome)
		}
	}
	if strings.Join(kinds, ",") != "pending.approve:approved,pending.approve:approved,revoke:revoked" {
		t.Fatalf("pairing audit rows %v", kinds)
	}
}

// TestPairingApproveRefusesAnInvalidSurface: an unknown surface is -32602
// and nothing is approved.
func TestPairingApproveRefusesAnInvalidSurface(t *testing.T) {
	srv := newPairSrv(t, nil)
	a := newCaller(t)
	id := a.request(t, srv.url, []string{"exec"})
	resp, err := approve(t, srv, id, []string{"exec", "shell"}, false)
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodeInvalidParams || we.Data.Rule != "surfaces" || !strings.Contains(err.Error(), "shell") {
		t.Fatalf("invalid surface: %v (%+v)", err, resp.Error)
	}
	if _, err := approve(t, srv, id, nil, false); !errors.As(err, &we) || we.Code != wire.CodeInvalidParams {
		t.Fatalf("no surface: %v", err)
	}
	if list := pendingList(t, srv); len(list) != 1 || list[0].State != "pending" {
		t.Fatalf("still pending %+v", list)
	}
	if ps, _ := srv.s.opt.Jobs.Pairings(); len(ps) != 0 {
		t.Fatalf("a refused approval stored a pairing: %+v", ps)
	}
	// An unknown id is -32602 too.
	if _, err := approve(t, srv, "p-unknown", []string{"exec"}, false); !errors.As(err, &we) || we.Code != wire.CodeInvalidParams {
		t.Fatalf("unknown id: %v", err)
	}
}

// TestPairingRequestRefusesAMismatchedNodeId: the field errors map to
// -32602 naming the field.
func TestPairingRequestRefusesBadParams(t *testing.T) {
	srv := newPairSrv(t, nil)
	a := newCaller(t)
	cl, err := rpcclient.New(srv.url, rpcclient.Credentials{Key: a.sign})
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.StdEncoding.EncodeToString(a.sign.Public().(ed25519.PublicKey))
	enc := base64.StdEncoding.EncodeToString(a.encPub)
	for _, c := range []struct {
		name, field string
		params      map[string]any
	}{
		{"nodeId not derived from the key", "nodeId", map[string]any{"nodeId": "ed19:0000000000000000", "signingKey": pub, "encryptionKey": enc, "surfaces": []string{"exec"}}},
		{"short signing key", "signingKey", map[string]any{"nodeId": a.nodeID, "signingKey": "AAAA", "encryptionKey": enc, "surfaces": []string{"exec"}}},
		{"short encryption key", "encryptionKey", map[string]any{"nodeId": a.nodeID, "signingKey": pub, "encryptionKey": "AAAA", "surfaces": []string{"exec"}}},
		{"no surfaces", "surfaces", map[string]any{"nodeId": a.nodeID, "signingKey": pub, "encryptionKey": enc, "surfaces": []string{}}},
		{"bad surface", "surfaces", map[string]any{"nodeId": a.nodeID, "signingKey": pub, "encryptionKey": enc, "surfaces": []string{"shell"}}},
	} {
		err := cl.Call(context.Background(), "reeve.pair.request", c.params, nil)
		var we *wire.Error
		if !errors.As(err, &we) || we.Code != wire.CodeInvalidParams || !strings.Contains(err.Error(), c.field) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if srv.s.pair.pending.Len() != 0 {
		t.Fatalf("a refused request was recorded: %d", srv.s.pair.pending.Len())
	}
}

// TestPairingRequestMustBeSigned: a pair.request without a signature, or
// signed under another key than the body names, is -32001.
func TestPairingRequestMustBeSigned(t *testing.T) {
	srv := newPairSrv(t, nil)
	a := newCaller(t)
	other := newCaller(t)
	cl, err := rpcclient.New(srv.url)
	if err != nil {
		t.Fatal(err)
	}
	params := map[string]any{"nodeId": a.nodeID, "signingKey": base64.StdEncoding.EncodeToString(a.sign.Public().(ed25519.PublicKey)), "encryptionKey": base64.StdEncoding.EncodeToString(a.encPub), "surfaces": []string{"exec"}}
	err = cl.Call(context.Background(), "reeve.pair.request", params, nil)
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodePrincipalUnknown || we.Data.Pending {
		t.Fatalf("unsigned request: %v", err)
	}
	// Signed by another node: the keyid is not the body's signingKey.
	wrong, err := rpcclient.New(srv.url, rpcclient.Credentials{Key: other.sign})
	if err != nil {
		t.Fatal(err)
	}
	params["nodeId"] = a.nodeID
	if err := wrong.Call(context.Background(), "reeve.pair.request", params, nil); !errors.As(err, &we) || we.Code != wire.CodePrincipalUnknown {
		t.Fatalf("request signed by another key: %v", err)
	}
	if srv.s.pair.pending.Len() != 0 {
		t.Fatal("an unsigned request was recorded")
	}
}

// TestPairingPollWithAnotherKeyIsUnknown: the poll is verified with the
// pending record's signing key, so another node polling the id learns
// nothing, not even that it is pending.
func TestPairingPollWithAnotherKeyIsUnknown(t *testing.T) {
	srv := newPairSrv(t, nil)
	a := newCaller(t)
	other := newCaller(t)
	id := a.request(t, srv.url, []string{"exec"})
	_, _, err := other.poll(t, srv.url, id)
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodePrincipalUnknown || we.Data.Pending {
		t.Fatalf("poll with another key: %v", err)
	}
	// After approval too: the token does not go to another key.
	if _, err := approve(t, srv, id, []string{"exec"}, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := other.poll(t, srv.url, id); !errors.As(err, &we) || we.Code != wire.CodePrincipalUnknown || we.Data.Pending {
		t.Fatalf("approved poll with another key: %v", err)
	}
	// The real requester still gets it.
	if token, _, err := a.poll(t, srv.url, id); err != nil || token == "" {
		t.Fatalf("real poll: %v", err)
	}
	// An unknown id: -32001 without pending.
	if _, _, err := a.poll(t, srv.url, "p-nope"); !errors.As(err, &we) || we.Code != wire.CodePrincipalUnknown || we.Data.Pending {
		t.Fatalf("unknown id: %v", err)
	}
}

// TestPairingDeny: a denied request answers denied:true until it expires.
func TestPairingDeny(t *testing.T) {
	srv := newPairSrv(t, nil)
	a := newCaller(t)
	id := a.request(t, srv.url, []string{"exec"})
	resp, err := call(t, srv.ctl, "reeve.pending.deny", map[string]any{"pairingId": id})
	var rec pairingRecord
	if err := json.Unmarshal(mustOK(t, resp, err), &rec); err != nil || rec.State != "denied" {
		t.Fatalf("deny: %v %+v", err, rec)
	}
	if list := pendingList(t, srv); len(list) != 0 {
		t.Fatalf("denied still listed: %+v", list)
	}
	_, _, err = a.poll(t, srv.url, id)
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodePrincipalUnknown || !we.Data.Denied {
		t.Fatalf("poll after deny: %v", err)
	}
	// Denying again is -32602: nothing is pending.
	if _, err := call(t, srv.ctl, "reeve.pending.deny", map[string]any{"pairingId": id}); !errors.As(err, &we) || we.Code != wire.CodeInvalidParams {
		t.Fatalf("deny twice: %v", err)
	}
	if ps, _ := srv.s.opt.Jobs.Pairings(); len(ps) != 0 {
		t.Fatalf("a denied request became a pairing: %+v", ps)
	}
}

// TestPairingPendingExpires: a request is gone after policy.pairing.pendingTTL.
func TestPairingPendingExpires(t *testing.T) {
	srv := newPairSrv(t, nil)
	a := newCaller(t)
	id := a.request(t, srv.url, []string{"exec"})
	srv.now.Advance(time.Minute + time.Second)
	if _, err := approve(t, srv, id, []string{"exec"}, false); err == nil {
		t.Fatal("an expired request was approved")
	}
	if list := pendingList(t, srv); len(list) != 0 {
		t.Fatalf("expired request listed: %+v", list)
	}
	_, _, err := a.poll(t, srv.url, id)
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodePrincipalUnknown || we.Data.Pending {
		t.Fatalf("poll after expiry: %v", err)
	}
	// A stranger is not told about a pending request any more.
	_, resp := rpc(t, srv.s.Handler(), "127.0.0.1:9", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
	if e := wantError(t, resp, nil); e.Data.Pending {
		t.Fatalf("pending flag after expiry: %+v", e)
	}
	// A denied record expires too.
	id = a.request(t, srv.url, []string{"exec"})
	if _, err := call(t, srv.ctl, "reeve.pending.deny", map[string]any{"pairingId": id}); err != nil {
		t.Fatal(err)
	}
	srv.now.Advance(time.Minute + time.Second)
	if _, _, err := a.poll(t, srv.url, id); !errors.As(err, &we) || we.Data.Denied {
		t.Fatalf("denied remembered past the ttl: %v", err)
	}
}

// TestPairingOwnerIsTheOwner: --owner at approval, or owner.nodes in the
// config, makes the paired node an owner.
func TestPairingOwnerIsTheOwner(t *testing.T) {
	srv := newPairSrv(t, func(c *config.Config) { c.Owner.Nodes = []string{"placeholder"} })
	a := newCaller(t)
	b := newCaller(t)
	idA := a.request(t, srv.url, []string{"exec"})
	idB := b.request(t, srv.url, []string{"exec"})
	if _, err := approve(t, srv, idA, []string{"exec"}, true); err != nil {
		t.Fatal(err)
	}
	srv.s.opt.Config.Owner.Nodes = []string{b.nodeID}
	if _, err := approve(t, srv, idB, []string{"exec"}, false); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		c   caller
		id  string
		why string
	}{
		{a, idA, "--owner"},
		{b, idB, "owner.nodes"},
	} {
		token, _, err := c.c.poll(t, srv.url, c.id)
		if err != nil {
			t.Fatal(err)
		}
		var hello wire.HelloResult
		if err := c.c.client(t, srv.url, token).Call(context.Background(), "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, &hello); err != nil {
			t.Fatal(err)
		}
		if !hello.Principal.Owner {
			t.Fatalf("%s: not an owner: %+v", c.why, hello.Principal)
		}
	}
}

// TestPairingHelloAdvertisesTheMethods: serverInfo.methods names the pairing
// methods and capabilities names pairing, once a store is wired.
func TestPairingHelloAdvertisesTheMethods(t *testing.T) {
	srv := newPairSrv(t, nil)
	_, resp := rpc(t, srv.ctl, "", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
	var h wire.HelloResult
	if err := resultInto(t, resp, &h); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"reeve.pair.request", "reeve.pair.poll", "reeve.pending.list", "reeve.pending.approve", "reeve.pending.deny", "reeve.revoke"} {
		if !slices.Contains(h.ServerInfo.Methods, m) {
			t.Errorf("methods lack %s: %v", m, h.ServerInfo.Methods)
		}
	}
	if !slices.Contains(h.Capabilities, "pairing") {
		t.Errorf("capabilities lack pairing: %v", h.Capabilities)
	}
	// Without a store there is nothing to pair into.
	ts := newServerWith(t, identity.Chain{})
	_, resp = rpc(t, ts.ctl, "", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
	if err := resultInto(t, resp, &h); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(h.ServerInfo.Methods, "reeve.pair.request") || slices.Contains(h.Capabilities, "pairing") {
		t.Fatalf("a daemon without a store advertises pairing: %v %v", h.ServerInfo.Methods, h.Capabilities)
	}
}

// TestPairingApproveIsTheOwnersSurface: a paired node cannot approve, deny,
// list or revoke, and a stranger cannot either.
func TestPairingApproveIsTheOwnersSurface(t *testing.T) {
	srv := newPairSrv(t, nil)
	a := newCaller(t)
	id := a.request(t, srv.url, []string{"exec"})
	if _, err := approve(t, srv, id, []string{"exec"}, false); err != nil {
		t.Fatal(err)
	}
	token, _, err := a.poll(t, srv.url, id)
	if err != nil {
		t.Fatal(err)
	}
	c := a.client(t, srv.url, token)
	var we *wire.Error
	for _, m := range []string{"reeve.pending.list", "reeve.pending.approve", "reeve.pending.deny", "reeve.revoke"} {
		err := c.Call(context.Background(), m, map[string]any{"pairingId": "p-x", "nodeId": a.nodeID, "surfaces": []string{"exec"}}, nil)
		if !errors.As(err, &we) || we.Code != wire.CodePolicyDenied || we.Data.Reason != "surface.exec" {
			t.Errorf("%s from a peer: %v", m, err)
		}
	}
	for _, m := range []string{"reeve.pending.list", "reeve.revoke"} {
		if _, resp := rpc(t, srv.s.Handler(), "127.0.0.1:9", m, map[string]any{"nodeId": a.nodeID}, nil); resp.Error == nil || resp.Error.Code != wire.CodePrincipalUnknown {
			t.Errorf("%s from a stranger: %+v", m, resp.Error)
		}
	}
}

// TestPairingTokenAloneNeverResolves has teeth: with the signature
// requirement disabled (a verifier that admits everything, injected here
// the way the daemon injects its own), the bearer alone resolves, which is
// exactly what the production verifier must prevent.
func TestPairingTokenAloneNeverResolves(t *testing.T) {
	srv := newPairSrv(t, nil)
	a := newCaller(t)
	id := a.request(t, srv.url, []string{"exec"})
	if _, err := approve(t, srv, id, []string{"exec"}, false); err != nil {
		t.Fatal(err)
	}
	token, _, err := a.poll(t, srv.url, id)
	if err != nil {
		t.Fatal(err)
	}
	bearerOnly(t, srv.url, token, wire.CodePrincipalUnknown)
	// Also not for an owner's method, and not over the control face's
	// methods when the signature is missing: a stolen token is useless.
	err = bearerOnlyCall(t, srv.url, token, "reeve.pending.list")
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodePrincipalUnknown {
		t.Fatalf("bearer alone over a network method: %v", err)
	}
	// A wrong token: -32001, with the signature.
	cl, err := rpcclient.New(srv.url, rpcclient.Credentials{Token: "not-the-token", Key: a.sign})
	if err != nil {
		t.Fatal(err)
	}
	err = cl.Call(context.Background(), "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
	if !errors.As(err, &we) || we.Code != wire.CodePrincipalUnknown {
		t.Fatalf("wrong token: %v", err)
	}
	// The tooth: a verifier that skips the signature lets the bearer in.
	insecure := identity.NewPairingResolver(identity.PairingOptions{
		Source:     pairStore{store: srv.s.opt.Jobs},
		Verifier:   admitAll{},
		OwnerNodes: func() []string { return srv.s.opt.Config.Owner.Nodes },
		Now:        time.Now,
	})
	body := mustMarshal(t, map[string]any{"jsonrpc": "2.0", "id": "t-1", "method": "reeve.hello", "params": map[string]any{"protocolVersion": "1"}})
	r := httptest.NewRequest(http.MethodPost, "/v1/rpc", bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	p, ok, err := insecure.Resolve(r)
	if err != nil || !ok || p.Subject != a.nodeID {
		t.Fatalf("with the signature requirement disabled the bearer should resolve; got ok=%v p=%+v err=%v", ok, p, err)
	}
}

// TestPairingReplayIsRefused has teeth: the nonce memory is what refuses a
// replayed request; a verifier without memory (a fresh one per call, as a
// daemon that lost its nonce cache would be) admits the second copy.
func TestPairingReplayIsRefused(t *testing.T) {
	srv := newPairSrv(t, nil)
	a := newCaller(t)
	id := a.request(t, srv.url, []string{"exec"})
	if _, err := approve(t, srv, id, []string{"exec"}, false); err != nil {
		t.Fatal(err)
	}
	token, _, err := a.poll(t, srv.url, id)
	if err != nil {
		t.Fatal(err)
	}
	raw := signedRequest(t, srv.url, token, a.sign, "reeve.hello", map[string]any{"protocolVersion": "1"})
	if code := sendRaw(t, raw); code != 0 {
		t.Fatalf("first send: %d", code)
	}
	if code := sendRaw(t, raw); code != wire.CodePrincipalUnknown {
		t.Fatalf("replay: want -32001, got %d", code)
	}
	// The tooth: without nonce memory the same bytes pass twice.
	amnesic := identity.NewPairingResolver(identity.PairingOptions{
		Source:   pairStore{store: srv.s.opt.Jobs},
		Verifier: freshVerifier{},
		Now:      time.Now,
	})
	srv.s.opt.Resolver = identity.Chain{amnesic}
	raw = signedRequest(t, srv.url, token, a.sign, "reeve.hello", map[string]any{"protocolVersion": "1"})
	if code := sendRaw(t, raw); code != 0 {
		t.Fatalf("amnesic first send: %d", code)
	}
	if code := sendRaw(t, raw); code != 0 {
		t.Fatalf("with the nonce check disabled the replay should pass; got %d", code)
	}
}

// TestPairingResolverPutsTheBodyBack: the resolver reads the body and puts
// it back, so the dispatcher still decodes the bytes the signature covered,
// and the MCP face sees them too.
func TestPairingResolverPutsTheBodyBack(t *testing.T) {
	srv := newPairSrv(t, nil)
	a := newCaller(t)
	id := a.request(t, srv.url, []string{"exec"})
	if _, err := approve(t, srv, id, []string{"exec"}, false); err != nil {
		t.Fatal(err)
	}
	token, _, err := a.poll(t, srv.url, id)
	if err != nil {
		t.Fatal(err)
	}
	// A body the signature covers reaches the dispatcher intact: the
	// result decodes from what was signed, not from an empty stream.
	var h wire.HelloResult
	if err := a.client(t, srv.url, token).Call(context.Background(), "reeve.hello", wire.HelloParams{ProtocolVersion: "1", ClientInfo: map[string]any{"name": "x"}}, &h); err != nil {
		t.Fatal(err)
	}
	// A body changed after signing: the digest does not match, so the
	// caller is not resolved and nothing is dispatched.
	req := signedRequest(t, srv.url, token, a.sign, "reeve.hello", map[string]any{"protocolVersion": "1"})
	tampered := []byte(`{"jsonrpc":"2.0","id":"t-1","method":"reeve.revoke","params":{"nodeId":"ed19:0000000000000000"}}`)
	req.Body = io.NopCloser(bytes.NewReader(tampered))
	req.ContentLength = int64(len(tampered))
	if code := sendRaw(t, req); code != wire.CodePrincipalUnknown {
		t.Fatalf("tampered body: want -32001, got %d", code)
	}
	if ps, _ := srv.s.opt.Jobs.Pairings(); len(ps) != 1 {
		t.Fatalf("the tampered revoke landed: %+v", ps)
	}
}

// admitAll is a verifier with the signature requirement disabled.
type admitAll struct{}

func (admitAll) Verify(*http.Request, []byte, ed25519.PublicKey) error { return nil }

// freshVerifier is a verifier without nonce memory: a new one per request.
type freshVerifier struct{}

func (freshVerifier) Verify(r *http.Request, body []byte, key ed25519.PublicKey) error {
	return pairing.NewVerifier(nil, 0, 0).Verify(r, body, key)
}

func pendingList(t *testing.T, srv pairSrv) []pairingRecord {
	t.Helper()
	resp, err := call(t, srv.ctl, "reeve.pending.list", nil)
	var list []pairingRecord
	if err != nil {
		t.Fatalf("pending.list: %+v", resp.Error)
	}
	if err := json.Unmarshal(mustMarshal(t, resp.Result), &list); err != nil {
		t.Fatal(err)
	}
	return list
}

func tokenSum(token string) []byte {
	s := sha256.Sum256([]byte(token))
	return s[:]
}

func isPending(err error) bool {
	var we *wire.Error
	return errors.As(err, &we) && we.Code == wire.CodePrincipalUnknown && we.Data.Pending
}

// signedRequest builds the request a paired client sends, signed once.
func signedRequest(t *testing.T, url, token string, key ed25519.PrivateKey, method string, params any) *http.Request {
	t.Helper()
	body := mustMarshal(t, map[string]any{"jsonrpc": "2.0", "id": "t-1", "method": method, "params": params})
	req, err := http.NewRequest(http.MethodPost, url+"/v1/rpc", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if err := pairing.Sign(req, body, key, time.Now()); err != nil {
		t.Fatal(err)
	}
	return req
}

// sendRaw sends the request as it is, headers and all, and returns the
// error code (0 for a result).
func sendRaw(t *testing.T, req *http.Request) int {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var r wire.Response
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		t.Fatal(err)
	}
	if r.Error != nil {
		return r.Error.Code
	}
	return 0
}

// bearerOnly sends the token with no signature at all and checks the code.
func bearerOnly(t *testing.T, url, token string, want int) {
	t.Helper()
	err := bearerOnlyCall(t, url, token, "reeve.hello")
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != want {
		t.Fatalf("bearer only: want %d, got %v", want, err)
	}
}

func bearerOnlyCall(t *testing.T, url, token, method string) error {
	t.Helper()
	body := mustMarshal(t, map[string]any{"jsonrpc": "2.0", "id": "t-1", "method": method, "params": map[string]any{"protocolVersion": "1"}})
	req, err := http.NewRequest(http.MethodPost, url+"/v1/rpc", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var r wire.Response
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		t.Fatal(err)
	}
	return r.Error
}

// TestPairingStrangerWithoutPendingHasNoPendingFlag: data.pending is only
// set when a request is pending.
func TestPairingStrangerWithoutPendingHasNoPendingFlag(t *testing.T) {
	srv := newPairSrv(t, nil)
	_, resp := rpc(t, srv.s.Handler(), "127.0.0.1:9", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
	if e := wantError(t, resp, nil); e.Code != wire.CodePrincipalUnknown || e.Data.Pending {
		t.Fatalf("stranger: %+v", e)
	}
	// The keyid of the caller's signature names its own pending request.
	a := newCaller(t)
	id := a.request(t, srv.url, []string{"exec"})
	req := signedRequest(t, srv.url, "no-such-token", a.sign, "reeve.hello", map[string]any{"protocolVersion": "1"})
	var r wire.Response
	if err := json.NewDecoder(send(t, req).Body).Decode(&r); err != nil {
		t.Fatal(err)
	}
	if r.Error.Code != wire.CodePrincipalUnknown || !r.Error.Data.Pending || r.Error.Data.PairingID != id {
		t.Fatalf("a caller waiting on its own request: %+v", r.Error)
	}
}

func send(t *testing.T, req *http.Request) *http.Response {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}
