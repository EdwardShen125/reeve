package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/daemon"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/secrets"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// startSecretDaemon is startDaemon with the secret store the way serve
// opens it; it returns the data root and the store, so a test can read what
// the CLI wrote without going through the CLI again.
func startSecretDaemon(t *testing.T) (string, secrets.Store) {
	t.Helper()
	home := t.TempDir()
	if runtime.GOOS != "windows" {
		var err error
		if home, err = os.MkdirTemp("/tmp", "reeve-secret-"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(home) })
	}
	store, err := daemon.OpenSecrets(home)
	if err != nil {
		t.Fatal(err)
	}
	srv := daemon.New(daemon.Options{
		Config:       config.Default(),
		Card:         card.Build(card.BuildInput{NodeID: "ed19:9c1a7f04", Name: "win11-pro", Now: time.Now().UTC()}),
		Version:      "0.0.0-test",
		Methods:      methods,
		Capabilities: capabilities,
		Resolver:     identity.Chain{},
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Home:         home,
		Secrets:      store,
	})
	ln, err := control.Listen(home)
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := daemon.NewHTTPServer(srv.ControlHandler())
	go func() { _ = httpSrv.Serve(ln) }()
	t.Cleanup(func() { _ = httpSrv.Close() })
	return home, store
}

// runRootIn is runRoot with stdin.
func runRootIn(t *testing.T, in string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	root := newRootCmd(&out)
	root.SetArgs(args)
	root.SetIn(strings.NewReader(in))
	err := root.ExecuteContext(context.Background())
	return out.String(), err
}

const canary = "sk-ant-api03-canary-NEVER-PRINT-ME-0123456789"

// `reeve secret set NAME` reads the whole of stdin, trims the one trailing
// newline a terminal or `echo` adds, and prints the name, never the value.
func TestSecretSetReadsStdinAndTrimsTheNewline(t *testing.T) {
	home, store := startSecretDaemon(t)
	for _, tc := range []struct{ stdin, want string }{
		{canary + "\n", canary},
		{canary + "\r\n", canary},
		{canary, canary},
		{"first\nsecond\n", "first\nsecond"},
		{"  padded  \n", "  padded  "},
	} {
		out, err := runRootIn(t, tc.stdin, "secret", "set", "LLAM_KEY", "--home", home)
		if err != nil {
			t.Fatalf("%q: %v", tc.stdin, err)
		}
		if !strings.Contains(out, "LLAM_KEY") || strings.Contains(out, canary) || strings.Contains(out, "padded") {
			t.Errorf("output names the value or not the secret: %q", out)
		}
		got, err := store.Get("LLAM_KEY")
		if err != nil || got != tc.want {
			t.Errorf("stdin %q stored %q (%d bytes), want %q (%d bytes): %v", tc.stdin, got, len(got), tc.want, len(tc.want), err)
		}
	}
}

func TestSecretSetRefusesAnEmptyValue(t *testing.T) {
	home, store := startSecretDaemon(t)
	for _, stdin := range []string{"", "\n", "\r\n"} {
		out, err := runRootIn(t, stdin, "secret", "set", "LLAM_KEY", "--home", home)
		if err == nil || !strings.Contains(err.Error(), "empty") {
			t.Errorf("stdin %q: %v", stdin, err)
		}
		if strings.Contains(out+errText(err), canary) {
			t.Errorf("stdin %q: the output carries a value", stdin)
		}
	}
	if _, err := store.Get("LLAM_KEY"); !errors.Is(err, secrets.ErrNoSuchSecret) {
		t.Fatalf("an empty value was stored: %v", err)
	}
	// A bad name is the daemon's refusal, passed through, naming the name.
	_, err := runRootIn(t, canary+"\n", "secret", "set", "bad name", "--home", home)
	if err == nil || !strings.Contains(err.Error(), "name") || strings.Contains(err.Error(), canary) {
		t.Fatalf("bad name: %v", err)
	}
	// One argument, no more, no less.
	if _, err := runRootIn(t, "v\n", "secret", "set", "--home", home); err == nil {
		t.Fatal("set without a name accepted")
	}
	if _, err := runRootIn(t, "v\n", "secret", "set", "A", "B", "--home", home); err == nil {
		t.Fatal("set with two names accepted")
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// `reeve secret ls` prints the names one per line, sorted; `reeve secret
// rm NAME` removes one, and removing it again is the daemon's refusal.
func TestSecretLsAndRm(t *testing.T) {
	home, _ := startSecretDaemon(t)
	for _, n := range []string{"ZETA", "ALPHA"} {
		if _, err := runRootIn(t, canary+"\n", "secret", "set", n, "--home", home); err != nil {
			t.Fatal(err)
		}
	}
	out, err := runRootIn(t, "", "secret", "ls", "--home", home)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n"); !slices.Equal(lines, []string{"ALPHA", "ZETA"}) {
		t.Fatalf("ls printed %q", out)
	}
	out, err = runRootIn(t, "", "secret", "rm", "ZETA", "--home", home)
	if err != nil || !strings.Contains(out, "ZETA") || strings.Contains(out, canary) {
		t.Fatalf("rm: %q %v", out, err)
	}
	out, err = runRootIn(t, "", "secret", "ls", "--home", home)
	if err != nil || strings.TrimSuffix(out, "\n") != "ALPHA" {
		t.Fatalf("ls after rm: %q %v", out, err)
	}
	_, err = runRootIn(t, "", "secret", "rm", "ZETA", "--home", home)
	if err == nil || !strings.Contains(err.Error(), "ZETA") {
		t.Fatalf("rm of an unset secret: %v", err)
	}
	if _, err := runRootIn(t, "", "secret", "rm", "ALPHA", "--home", home); err != nil {
		t.Fatal(err)
	}
	if out, err = runRootIn(t, "", "secret", "ls", "--home", home); err != nil || out != "" {
		t.Fatalf("ls of an empty store printed %q (%v)", out, err)
	}
}

// Without a daemon the verbs say so, the way the other one-shot verbs do.
func TestSecretWithoutADaemon(t *testing.T) {
	home := t.TempDir()
	_, err := runRootIn(t, "v\n", "secret", "set", "A", "--home", home)
	if err == nil || !strings.Contains(err.Error(), "no daemon") || strings.Contains(err.Error(), "v\n") {
		t.Fatalf("set without a daemon: %v", err)
	}
}

// rawRequest is one HTTP request as it reached a recorded daemon.
type rawRequest struct {
	Method string
	Path   string
	Header http.Header
	Body   string
}

// recordedDaemon is a daemon on the control socket that keeps every raw
// request and answers each with what answer says for its method and params.
type recordedDaemon struct {
	mu       sync.Mutex
	requests []rawRequest
	answer   func(method string, params map[string]any) (any, *wire.Error)
}

func (d *recordedDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var req wire.Request
	_ = json.Unmarshal(raw, &req)
	var params map[string]any
	if len(req.Params) > 0 {
		_ = json.Unmarshal(req.Params, &params)
	}
	d.mu.Lock()
	d.requests = append(d.requests, rawRequest{Method: r.Method, Path: r.URL.Path, Header: r.Header.Clone(), Body: string(raw)})
	answer := d.answer
	d.mu.Unlock()
	result, werr := answer(req.Method, params)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Reeve-Protocol-Version", wire.ProtocolVersion)
	_ = json.NewEncoder(w).Encode(wire.Response{JSONRPC: "2.0", ID: req.ID, Result: result, Error: werr})
}

func (d *recordedDaemon) all() []rawRequest {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]rawRequest(nil), d.requests...)
}

// startRecordedDaemon serves a recorded daemon on a control socket under a
// short home, answering the secret methods the way the daemon does.
func startRecordedDaemon(t *testing.T) (*recordedDaemon, string) {
	t.Helper()
	home := remoteHome(t, "reeve-rec-")
	d := &recordedDaemon{answer: func(method string, _ map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.secret.set":
			return map[string]any{"name": "LLAM_KEY", "setAt": "2026-11-30T04:05:06Z"}, nil
		case "reeve.secret.delete":
			return map[string]any{"name": "ZETA"}, nil
		case "reeve.secret.list":
			return map[string]any{"names": []string{"LLAM_KEY"}}, nil
		}
		return nil, wire.NewError(wire.CodeMethodNotFound, "method_not_found", "method not found")
	}}
	ln, err := control.Listen(home)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: d}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return d, home
}

// Locally, the value is in the X-Reeve-Secret header and nowhere else: the
// body carries the name alone, no Idempotency-Key travels, and rm and ls
// send no header at all. The output names the secret, never the value.
func TestSecretVerbsSendTheHeaderAndNotTheBody(t *testing.T) {
	d, home := startRecordedDaemon(t)
	const value = "s3cr3t-token-value-123"
	out, err := runRootIn(t, value+"\n", "secret", "set", "LLAM_KEY", "--home", home)
	if err != nil || out != "secret LLAM_KEY set\n" {
		t.Fatalf("set: %q %v", out, err)
	}
	if out, err = runRootIn(t, "", "secret", "rm", "ZETA", "--home", home); err != nil || out != "secret ZETA removed\n" {
		t.Fatalf("rm: %q %v", out, err)
	}
	if out, err = runRootIn(t, "", "secret", "ls", "--home", home); err != nil || out != "LLAM_KEY\n" {
		t.Fatalf("ls: %q %v", out, err)
	}
	reqs := d.all()
	if len(reqs) != 3 {
		t.Fatalf("%d requests reached the daemon", len(reqs))
	}
	set, rm, ls := reqs[0], reqs[1], reqs[2]
	if values := set.Header.Values(wire.SecretHeader); len(values) != 1 || values[0] != wire.EncodeSecret(value) {
		t.Fatalf("set's header: %q", values)
	}
	if set.Method != http.MethodPost || set.Path != "/v1/rpc" || set.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("set's request: %s %s %v", set.Method, set.Path, set.Header)
	}
	for _, r := range []rawRequest{set, rm, ls} {
		if r.Header.Get("Idempotency-Key") != "" || strings.Contains(r.Body, value) || strings.Contains(r.Body, wire.EncodeSecret(value)) {
			t.Fatalf("%s carries what it must not: %q %q", r.Body, r.Header.Get("Idempotency-Key"), r.Body)
		}
	}
	if set.Body != `{"jsonrpc":"2.0","id":"reeve.secret.set","method":"reeve.secret.set","params":{"name":"LLAM_KEY"}}` {
		t.Fatalf("set's body: %s", set.Body)
	}
	if rm.Body != `{"jsonrpc":"2.0","id":"reeve.secret.delete","method":"reeve.secret.delete","params":{"name":"ZETA"}}` || rm.Header.Get(wire.SecretHeader) != "" {
		t.Fatalf("rm: %s %q", rm.Body, rm.Header)
	}
	if ls.Body != `{"jsonrpc":"2.0","id":"reeve.secret.list","method":"reeve.secret.list","params":{}}` || ls.Header.Get(wire.SecretHeader) != "" {
		t.Fatalf("ls: %s %q", ls.Body, ls.Header)
	}
	// The real daemon over the same socket: the stdin cases still hold
	// through the header, a multi-line and a padded value included.
	real, store := startSecretDaemon(t)
	for _, tc := range []struct{ stdin, want string }{{"first\nsecond\n", "first\nsecond"}, {"  padded  \n", "  padded  "}} {
		if _, err := runRootIn(t, tc.stdin, "secret", "set", "MULTI", "--home", real); err != nil {
			t.Fatalf("%q: %v", tc.stdin, err)
		}
		if got, err := store.Get("MULTI"); err != nil || got != tc.want {
			t.Fatalf("stdin %q stored %q, want %q: %v", tc.stdin, got, tc.want, err)
		}
	}
}

// --target is a node this machine paired with, by name or by node id: the
// verb dials it over TLS with the pairing's token and this machine's key,
// and the value reaches its store through the header. A node that is not
// paired says so before anything is dialed; a node that paired this machine
// without --owner answers method_not_found, and the verb says why.
func TestSecretTargetDialsThePairedRemote(t *testing.T) {
	isolateHome(t)
	var bStore secrets.Store
	b := startPairedNode(t, "b", "on-risk", func(home string, o *daemon.Options) {
		var err error
		if bStore, err = daemon.OpenSecrets(home); err != nil {
			t.Fatal(err)
		}
		o.Secrets = bStore
	})
	home := remoteHome(t, "reeve-a-")
	pairWith(t, home, b, true)
	const value = "s3cr3t-token-value-123"
	out, err := runRootIn(t, value+"\n", "secret", "set", "LLAM_KEY", "--target", "b", "--home", home)
	if err != nil || out != "secret LLAM_KEY set on b\n" {
		t.Fatalf("set on b: %q %v", out, err)
	}
	if got, err := bStore.Get("LLAM_KEY"); err != nil || got != value {
		t.Fatalf("b's store: %q %v", got, err)
	}
	if out, err = runRootIn(t, "", "secret", "ls", "--target", "b", "--home", home); err != nil || out != "LLAM_KEY\n" {
		t.Fatalf("ls on b: %q %v", out, err)
	}
	if out, err = runRootIn(t, "", "secret", "ls", "--target", b.nodeID(), "--home", home); err != nil || out != "LLAM_KEY\n" {
		t.Fatalf("ls on b by node id: %q %v", out, err)
	}
	if out, err = runRootIn(t, "", "secret", "rm", "LLAM_KEY", "--target", "b", "--home", home); err != nil || out != "secret LLAM_KEY removed on b\n" {
		t.Fatalf("rm on b: %q %v", out, err)
	}
	if _, err := bStore.Get("LLAM_KEY"); !errors.Is(err, secrets.ErrNoSuchSecret) {
		t.Fatalf("b's store after rm: %v", err)
	}
	// Not paired: said before anything is dialed, and without the value.
	_, err = runRootIn(t, value+"\n", "secret", "set", "K", "--target", "nowhere", "--home", home)
	if err == nil || !strings.Contains(err.Error(), `not paired with "nowhere"`) || strings.Contains(err.Error(), value) {
		t.Fatalf("an unpaired target: %v", err)
	}
	if _, err := bStore.Get("K"); !errors.Is(err, secrets.ErrNoSuchSecret) {
		t.Fatalf("an unpaired target set a secret: %v", err)
	}
	// Paired without --owner: the node answers method_not_found, and the
	// verb says what to do about it, without the value.
	other := remoteHome(t, "reeve-c-")
	pairWith(t, other, b, false)
	_, err = runRootIn(t, value+"\n", "secret", "set", "K", "--target", "b", "--home", other)
	if err == nil || !strings.Contains(err.Error(), "not an owner") || !strings.Contains(err.Error(), "--owner") || !strings.Contains(err.Error(), "not found") || strings.Contains(err.Error(), value) {
		t.Fatalf("a non-owner pairing: %v", err)
	}
	if _, err := bStore.Get("K"); !errors.Is(err, secrets.ErrNoSuchSecret) {
		t.Fatalf("a non-owner set a secret: %v", err)
	}
	// This machine's own store was never touched by a --target call.
	if names, err := daemon.OpenSecrets(home); err == nil {
		if got, _ := names.Names(); len(got) != 0 {
			t.Fatalf("the local store holds %v", got)
		}
	}
}

// openSecrets follows secrets.backend: file seals the value under
// <home>/secrets with the node's key, so the file-only opener reads what
// serve's store wrote; auto opens on every platform, falling back to the
// files where there is no keychain.
func TestOpenSecretsFollowsTheConfig(t *testing.T) {
	home := t.TempDir()
	key, err := identity.EnsureNodeKey(home)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Secrets.Backend = config.SecretsFile
	s, err := openSecrets(home, cfg, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set("LLAM_KEY", canary); err != nil {
		t.Fatal(err)
	}
	other, err := daemon.OpenSecrets(home)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := other.Get("LLAM_KEY"); err != nil || got != canary {
		t.Fatalf("the file-only opener reads %q, %v", got, err)
	}
	cfg.Secrets.Backend = config.SecretsAuto
	if _, err := openSecrets(home, cfg, key); err != nil {
		t.Fatalf("auto: %v", err)
	}
	cfg.Secrets.Backend = "tpm"
	if _, err := openSecrets(home, cfg, key); err == nil || !strings.Contains(err.Error(), "tpm") {
		t.Fatalf("a choice the config refuses: %v", err)
	}
}
