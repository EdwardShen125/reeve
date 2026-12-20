package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/daemon"
	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/pairing"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// remoteHome is a data root with a short path for the control socket on
// unix, t.TempDir() on Windows (there is no "/tmp" there, and the pipe has
// no path cap).
func remoteHome(t *testing.T, prefix string) string {
	t.Helper()
	home := t.TempDir()
	if runtime.GOOS != "windows" {
		var err error
		if home, err = os.MkdirTemp("/tmp", prefix+"-"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(home) })
	}
	return home
}

// isolateHome points HOME (USERPROFILE on Windows) at a temp dir with a src/
// under it, so home:// on every daemon here resolves there and nothing
// touches the user's real home.
func isolateHome(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", home)
	}
	if err := os.MkdirAll(filepath.Join(home, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
}

// pairedNode is a daemon the proxy reaches over TLS: its own node key,
// whose self-signed certificate is the leaf, a store with the pairings, a
// policy, and a fake runner that counts its runs.
type pairedNode struct {
	home string
	key  ed25519.PrivateKey
	url  string
	ctl  http.Handler
	runs atomic.Int32
	card wire.Card
}

// startPairedNode builds b; customize, when given, touches the daemon's
// Options before New (a store to reach over TLS), with b's data root.
func startPairedNode(t *testing.T, name, execApproval string, customize ...func(home string, o *daemon.Options)) *pairedNode {
	t.Helper()
	n := &pairedNode{home: remoteHome(t, "reeve-node-")}
	var err error
	if n.key, err = identity.EnsureNodeKey(n.home); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(n.home, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := jobs.Open(n.home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	aud, err := audit.Open(n.home, identity.NodeID(n.key.Public()), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })
	cfg := config.Default()
	cfg.Node.Name = name
	cfg.Policy.Pairing.PendingTTL = config.Duration(time.Minute)
	opts := daemon.Options{
		Config:  cfg,
		Key:     n.key,
		Card:    card.Build(card.BuildInput{NodeID: identity.NodeID(n.key.Public()), Name: name, Now: time.Now().UTC()}),
		Version: "0.0.0-test",
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		Home:    n.home,
		Jobs:    store,
		Policy:  policy.New(policy.Rules{Repos: []string{"home://src/*"}, CommandsAllow: []string{"go *"}, MaxSec: 3600, Egress: "ask", ExecApproval: execApproval}),
		Audit:   aud,
		Runner: func(context.Context, wire.ExecPlan, exec.Options) (exec.Result, error) {
			n.runs.Add(1)
			return exec.Result{ExitCode: 0}, nil
		},
	}
	for _, c := range customize {
		c(n.home, &opts)
	}
	srv := daemon.New(opts)
	n.card = srv.Card()
	// The control endpoint, where the owner approves pairings.
	ln, err := control.Listen(n.home)
	if err != nil {
		t.Fatal(err)
	}
	ctl := daemon.NewHTTPServer(srv.ControlHandler())
	go func() { _ = ctl.Serve(ln) }()
	t.Cleanup(func() { _ = ctl.Close() })
	n.ctl = srv.ControlHandler()
	// The network face over TLS with the node's own certificate.
	pem, _, err := identity.EnsureCert(n.home, n.key, []string{name, "localhost"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := identity.Certificate(pem, n.key)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(srv.Handler())
	ts.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	n.url = ts.URL
	return n
}

func (n *pairedNode) nodeID() string { return identity.NodeID(n.key.Public()) }

// ctlCall is one JSON-RPC call on the owner's control face.
func ctlCall(t *testing.T, h http.Handler, method string, params any) (*wire.Response, error) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "t", "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/rpc", bytes.NewReader(body)))
	var resp wire.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("%s: %v: %s", method, err, rec.Body.String())
	}
	if resp.Error != nil {
		return &resp, resp.Error
	}
	return &resp, nil
}

// pairWith walks the three RPC calls of PROTOCOL section 8.8 from home's
// node to b: the signed request over TLS (first contact), the owner's
// approval on b's control endpoint (as an owner when owner is set), and the
// sealed poll, opened with home's enc key and stored under
// identity/pairings.json.
func pairWith(t *testing.T, home string, b *pairedNode, owner bool) {
	t.Helper()
	sign, err := identity.EnsureNodeKey(home)
	if err != nil {
		t.Fatal(err)
	}
	enc, encPub, err := identity.EnsureEncKey(home)
	if err != nil {
		t.Fatal(err)
	}
	c, err := rpcclient.New(b.url, rpcclient.Credentials{Key: sign, InsecureFirstContact: true})
	if err != nil {
		t.Fatal(err)
	}
	err = c.Call(context.Background(), "reeve.pair.request", map[string]any{
		"nodeId": identity.NodeID(sign.Public()), "signingKey": base64.StdEncoding.EncodeToString(sign.Public().(ed25519.PublicKey)),
		"encryptionKey": base64.StdEncoding.EncodeToString(encPub), "surfaces": []string{"exec"}, "clientInfo": map[string]string{"name": "a"},
	}, nil)
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodePrincipalUnknown || !we.Data.Pending {
		t.Fatalf("pair.request: %v", err)
	}
	resp, err := ctlCall(t, b.ctl, "reeve.pending.approve", map[string]any{"pairingId": we.Data.PairingID, "surfaces": []string{"exec"}, "owner": owner})
	if err != nil {
		t.Fatalf("approve: %+v", resp.Error)
	}
	var r struct {
		Token    string   `json:"token"`
		Surfaces []string `json:"surfaces"`
	}
	if err := c.Call(context.Background(), "reeve.pair.poll", map[string]any{"pairingId": we.Data.PairingID}, &r); err != nil {
		t.Fatalf("poll: %v", err)
	}
	blob, err := base64.RawURLEncoding.DecodeString(r.Token)
	if err != nil {
		t.Fatal(err)
	}
	token, err := pairing.Open(enc, blob)
	if err != nil {
		t.Fatal(err)
	}
	pairings, err := identity.ReadPairings(home)
	if err != nil {
		t.Fatal(err)
	}
	pairings[b.nodeID()] = identity.Pairing{URL: b.url, Token: string(token), Name: b.card.Name, Surfaces: r.Surfaces, PairedAt: time.Now().UTC()}
	if err := identity.WritePairings(home, pairings); err != nil {
		t.Fatal(err)
	}
}

// startProxyNode is the daemon the proxy talks to: the control endpoint
// under home, a store, and a fleet that lists b (its signed card, pinned to
// its key).
func startProxyNode(t *testing.T, home string, b *pairedNode) {
	t.Helper()
	var err error
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Node.Name = "a"
	key, err := identity.EnsureNodeKey(home)
	if err != nil {
		t.Fatal(err)
	}
	store, err := jobs.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	aud, err := audit.Open(home, identity.NodeID(key.Public()), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })
	peers := fleet.New(fleet.Options{
		Self: identity.NodeID(key.Public()), SelfName: "a",
		Keys: func(nodeID string) (ed25519.PublicKey, bool) {
			if nodeID == b.nodeID() {
				return b.key.Public().(ed25519.PublicKey), true
			}
			return nil, false
		},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err := peers.Put(b.url, b.card, time.Now()); err != nil {
		t.Fatal(err)
	}
	srv := daemon.New(daemon.Options{
		Config: cfg, Key: key, Card: card.Build(card.BuildInput{NodeID: identity.NodeID(key.Public()), Name: "a", Now: time.Now().UTC()}),
		Version: "0.0.0-test", Methods: methods, Capabilities: capabilities, Resolver: identity.Chain{}, Fleet: peers,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Home: home, Jobs: store, Policy: policy.New(policyRules(cfg.Policy)), Audit: aud,
	})
	ln, err := control.Listen(home)
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := daemon.NewHTTPServer(srv.ControlHandler())
	go func() { _ = httpSrv.Serve(ln) }()
	t.Cleanup(func() { _ = httpSrv.Close() })
}

// Two daemons in-process: a is paired to b (request, approve as owner,
// sealed poll), and the proxy with a's home executes on b over TLS pinned
// to b's node id, where b's fake runner runs the job; the approval a's
// owner gives through the proxy lands on b; job_events follows the job
// there.
func TestMCPServeRunsOnAnotherPairedNode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the helper is the test binary, see TestMCPServeListsToolsAndRunsAPreApprovedCommand")
	}
	isolateHome(t)
	b := startPairedNode(t, "b", "always")
	home := remoteHome(t, "reeve-proxy-")
	startProxyNode(t, home, b)
	pairWith(t, home, b, true)

	cs := mcpProxy(t, home)
	raw, text, isErr := mcpCall(t, cs, mcpface.ToolExec, map[string]any{"target": "b", "cmd": "go version", "cwd": "home://src"})
	var paused mcpface.ApprovalRequired
	if isErr || json.Unmarshal(raw, &paused) != nil || paused.Status != mcpface.StatusApprovalRequired || paused.JobID == "" || paused.Request.RequestID == "" {
		t.Fatalf("exec on b: %s %s", text, raw)
	}
	// Nothing ran yet: the job waits for a's owner on b.
	if b.runs.Load() != 0 {
		t.Fatalf("ran %d times before the approval", b.runs.Load())
	}
	raw, text, isErr = mcpCall(t, cs, mcpface.ToolApprove, map[string]any{
		"jobId": paused.JobID, "requestId": paused.Request.RequestID, "optionId": "allow-once",
	})
	var j wire.Job
	if isErr || json.Unmarshal(raw, &j) != nil || j.JobID != paused.JobID {
		t.Fatalf("approve on b through the proxy: %s %s", text, raw)
	}
	// Without waitMs the call waits for the terminal state over TLS — in
	// rounds under the RPC client's own timeout — and returns the job
	// with its result, so one call holds the outcome.
	raw, text, isErr = mcpCall(t, cs, mcpface.ToolJobEvents, map[string]any{"jobId": j.JobID})
	var page mcpface.EventsPage
	if isErr || json.Unmarshal(raw, &page) != nil {
		t.Fatalf("job_events: %s %s", text, raw)
	}
	if page.State != wire.JobCompleted || page.Job == nil || page.Job.Result == nil || page.Job.Result.ExitCode == nil || *page.Job.Result.ExitCode != 0 || b.runs.Load() != 1 {
		t.Fatalf("the job did not run on b: %+v runs=%d", page, b.runs.Load())
	}
	// The audit chain on b has the approval and the policy decision.
	rows, err := auditRows(t, b.home)
	if err != nil || len(rows) == 0 {
		t.Fatalf("audit rows on b: %v %d", err, len(rows))
	}

	// A name a's fleet does not list names the target.
	raw, text, isErr = mcpCall(t, cs, mcpface.ToolExec, map[string]any{"target": "c", "cmd": "go version", "cwd": "home://src"})
	var env struct {
		Error *wire.Error `json:"error"`
	}
	if !isErr || json.Unmarshal(raw, &env) != nil || env.Error.Code != wire.CodeTargetUnavailable || !strings.Contains(text, "c") {
		t.Fatalf("unknown target: %s %s", text, raw)
	}
}

// Without the owner flag the pairing is a principal with exec only: the
// job runs on b, and an approval through the proxy is refused by b with
// the sentence that says where the decision has to be made.
func TestMCPServeApproveOnAnotherNodeNeedsOwner(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the helper is the test binary, see TestMCPServeListsToolsAndRunsAPreApprovedCommand")
	}
	isolateHome(t)
	b := startPairedNode(t, "b", "always")
	home := remoteHome(t, "reeve-proxy-")
	startProxyNode(t, home, b)
	pairWith(t, home, b, false)

	cs := mcpProxy(t, home)
	raw, text, isErr := mcpCall(t, cs, mcpface.ToolExec, map[string]any{"target": "b", "cmd": "go version", "cwd": "home://src"})
	// The job pauses on b, and the request is not shown: listing a job's
	// approvals is the owner's surface too.
	var job wire.Job
	if isErr || json.Unmarshal(raw, &job) != nil || job.State != wire.JobAuthRequired || job.JobID == "" {
		t.Fatalf("exec on b: %s %s", text, raw)
	}
	if b.runs.Load() != 0 {
		t.Fatalf("ran %d times without an approval", b.runs.Load())
	}
	raw, text, isErr = mcpCall(t, cs, mcpface.ToolApprove, map[string]any{
		"jobId": job.JobID, "requestId": "r-none", "optionId": "allow-once",
	})
	var env struct {
		Error *wire.Error `json:"error"`
	}
	if !isErr || json.Unmarshal(raw, &env) != nil || env.Error.Code != wire.CodePolicyDenied {
		t.Fatalf("approve without being an owner: %s %s", text, raw)
	}
	for _, want := range []string{"approve on the target with `reeve approve`", "pair with --owner"} {
		if !strings.Contains(text, want) {
			t.Fatalf("%q missing from %q", want, text)
		}
	}
}

func auditRows(t *testing.T, home string) ([]json.RawMessage, error) {
	t.Helper()
	rows := []json.RawMessage{}
	entries, err := os.ReadDir(filepath.Join(home, "audit"))
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(home, "audit", e.Name()))
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if line != "" {
				rows = append(rows, json.RawMessage(line))
			}
		}
	}
	return rows, nil
}
