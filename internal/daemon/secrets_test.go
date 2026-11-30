package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/secrets"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// secretSrv is a daemon with the secret store the way serve wires it, an
// audit chain, a job store and a log the test can read back.
type secretSrv struct {
	*Server
	ctl  http.Handler
	net  http.Handler
	home string
	log  *bytes.Buffer
}

func newSecretSrv(t *testing.T, withStore bool) secretSrv {
	t.Helper()
	home := t.TempDir()
	if runtime.GOOS != "windows" {
		var err error
		if home, err = os.MkdirTemp("/tmp", "reeve-secret-"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(home) })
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
	logs := &bytes.Buffer{}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opt := Options{
		Config:       &config.Config{Node: config.Node{Name: "target"}},
		Key:          priv,
		Card:         card.Build(card.BuildInput{NodeID: "ed19:9c1a7f04", Name: "target", Now: time.Now().UTC()}),
		Version:      "0.0.0-test",
		Methods:      testMethods,
		Capabilities: []string{},
		Resolver:     identity.Chain{},
		Log:          slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Home:         home,
		Jobs:         store,
		Audit:        aud,
	}
	if withStore {
		// The store serve opens: under the data root, keyed by the node's
		// enc key.
		if opt.Secrets, err = OpenSecrets(home); err != nil {
			t.Fatal(err)
		}
	}
	s := New(opt)
	return secretSrv{Server: s, ctl: s.ControlHandler(), net: s.Handler(), home: home, log: logs}
}

func secretCall(t *testing.T, h http.Handler, method string, params any) *wire.Response {
	t.Helper()
	_, resp := rpc(t, h, "192.0.2.1:1", method, params, nil)
	return resp
}

// secretOK is the response to a method that must succeed.
func secretOK(t *testing.T, h http.Handler, method string, params any) *wire.Response {
	t.Helper()
	resp := secretCall(t, h, method, params)
	if resp.Error != nil {
		t.Fatalf("%s: %v", method, resp.Error.Message)
	}
	return resp
}

// secretRequest is one POST /v1/rpc with a secret method's params, from the
// owner's address, with whatever headers set adds.
func secretRequest(t *testing.T, method string, params any, set func(*http.Request)) *http.Request {
	t.Helper()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "t-1", "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/rpc", bytes.NewReader(body))
	r.RemoteAddr = "192.0.2.1:1"
	if set != nil {
		set(r)
	}
	return r
}

// secretServe answers one request and decodes the envelope.
func secretServe(t *testing.T, h http.Handler, r *http.Request) *wire.Response {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	var resp wire.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("%s: not a json-rpc body: %v: %s", r.Method, err, rec.Body.String())
	}
	return &resp
}

// secretSet is reeve.secret.set the way a client sends it (rpcclient.
// SecretSet): the name in the params, the value in the X-Reeve-Secret
// header, encoded, and nowhere else.
func secretSet(t *testing.T, h http.Handler, name, value string) *wire.Response {
	t.Helper()
	return secretServe(t, h, secretRequest(t, "reeve.secret.set", map[string]any{"name": name}, func(r *http.Request) {
		r.Header.Set(wire.SecretHeader, wire.EncodeSecret(value))
	}))
}

// secretWantInvalidParams asserts a -32602 whose reason and message say
// what was wrong, and returns it.
func secretWantInvalidParams(t *testing.T, resp *wire.Response, reason, messagePart string) *wire.Error {
	t.Helper()
	if resp.Error == nil || resp.Error.Code != wire.CodeInvalidParams || errorReason(resp.Error) != reason || !strings.Contains(resp.Error.Message, messagePart) {
		t.Fatalf("want -32602 %s naming %q: %v", reason, messagePart, resp.Error)
	}
	return resp.Error
}

// The owner sets a secret over the control endpoint through the header,
// the store holds it, the answer names it and when it was set (RFC 3339,
// UTC, to the second), list names it, delete removes it, and a second
// delete names the name.
func TestSecretSetListDeleteOverTheControlFace(t *testing.T) {
	srv := newSecretSrv(t, true)
	before := time.Now().UTC().Truncate(time.Second)
	var got secretSetResult
	resp := secretSet(t, srv.ctl, "LLAM_KEY", "sk-live-1")
	if resp.Error != nil {
		t.Fatalf("set: %v", resp.Error.Message)
	}
	if err := resultInto(t, resp, &got); err != nil || got.Name != "LLAM_KEY" {
		t.Fatalf("set: %v %+v", err, got)
	}
	if got.SetAt.Location() != time.UTC || got.SetAt.Nanosecond() != 0 || got.SetAt.Before(before) || got.SetAt.After(time.Now().UTC().Add(time.Second)) {
		t.Fatalf("setAt %s is not RFC 3339 UTC to the second around now", got.SetAt)
	}
	raw, err := json.Marshal(resp.Result)
	if err != nil || !strings.Contains(string(raw), `"setAt":"`+got.SetAt.Format(time.RFC3339)+`"`) {
		t.Fatalf("setAt on the wire: %s %v", raw, err)
	}
	v, err := srv.opt.Secrets.Get("LLAM_KEY")
	if err != nil || v != "sk-live-1" {
		t.Fatalf("store: %q %v", v, err)
	}
	if resp := secretSet(t, srv.ctl, "OTHER", "x"); resp.Error != nil {
		t.Fatalf("second set: %v", resp.Error.Message)
	}
	var list secretListResult
	if err := resultInto(t, secretOK(t, srv.ctl, "reeve.secret.list", map[string]any{}), &list); err != nil || !slices.Equal(list.Names, []string{"LLAM_KEY", "OTHER"}) {
		t.Fatalf("list: %v %+v", err, list)
	}
	var deleted secretNameResult
	if err := resultInto(t, secretOK(t, srv.ctl, "reeve.secret.delete", map[string]any{"name": "LLAM_KEY"}), &deleted); err != nil || deleted.Name != "LLAM_KEY" {
		t.Fatalf("delete: %v %+v", err, deleted)
	}
	if _, err := srv.opt.Secrets.Get("LLAM_KEY"); !errors.Is(err, secrets.ErrNoSuchSecret) {
		t.Fatalf("store after delete: %v", err)
	}
	if err := resultInto(t, secretOK(t, srv.ctl, "reeve.secret.list", map[string]any{}), &list); err != nil || !slices.Equal(list.Names, []string{"OTHER"}) {
		t.Fatalf("list after delete: %v %+v", err, list)
	}
	if rpcErr := secretCall(t, srv.ctl, "reeve.secret.delete", map[string]any{"name": "LLAM_KEY"}).Error; rpcErr == nil || rpcErr.Code != wire.CodeInvalidParams || errorReason(rpcErr) != "name" || !strings.Contains(rpcErr.Message, "LLAM_KEY") {
		t.Fatalf("delete of an unknown name: %v", rpcErr)
	}
	// An empty list is [], never null.
	if err := resultInto(t, secretOK(t, srv.ctl, "reeve.secret.delete", map[string]any{"name": "OTHER"}), &deleted); err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(secretOK(t, srv.ctl, "reeve.secret.list", map[string]any{}).Result)
	if err != nil || !strings.Contains(string(raw), `"names":[]`) {
		t.Fatalf("empty list: %s %v", raw, err)
	}
}

// A value the store refuses arrives the same way, through the header: the
// store's own rules apply (empty, NUL, over 64 KiB), the answer is -32602
// with reason value, and nothing is stored. A bad name is reason name.
// Neither the error nor the log carries the value.
func TestSecretRPCRefusesBadNamesAndValues(t *testing.T) {
	srv := newSecretSrv(t, true)
	const value = "the-value-must-not-be-echoed-anywhere"
	for _, tc := range []struct {
		params map[string]any
		header string
		reason string
	}{
		{params: map[string]any{"name": "bad name"}, header: value, reason: "name"},
		{params: map[string]any{"name": ""}, header: value, reason: "name"},
		{params: map[string]any{}, header: value, reason: "name"},
		{params: map[string]any{"name": "GOOD"}, header: "", reason: "value"},
		{params: map[string]any{"name": "GOOD"}, header: "a\x00b", reason: "value"},
		{params: map[string]any{"name": "GOOD"}, header: strings.Repeat("v", secrets.MaxValueLen+1), reason: "value"},
	} {
		r := secretRequest(t, "reeve.secret.set", tc.params, func(r *http.Request) {
			r.Header.Set(wire.SecretHeader, wire.EncodeSecret(tc.header))
		})
		resp := secretServe(t, srv.ctl, r)
		if resp.Error == nil || resp.Error.Code != wire.CodeInvalidParams || errorReason(resp.Error) != tc.reason {
			t.Errorf("%v: %v", tc.params, resp.Error)
			continue
		}
		if strings.Contains(resp.Error.Message, value) || strings.Contains(srv.log.String(), value) {
			t.Errorf("%v: the value reached the error or the log", tc.params)
		}
	}
	if _, err := srv.opt.Secrets.Get("GOOD"); !errors.Is(err, secrets.ErrNoSuchSecret) {
		t.Fatalf("a refused set left a secret behind: %v", err)
	}
	if rpcErr := secretCall(t, srv.ctl, "reeve.secret.delete", map[string]any{"name": "bad name"}).Error; rpcErr == nil || rpcErr.Code != wire.CodeInvalidParams || errorReason(rpcErr) != "name" {
		t.Fatalf("delete with a bad name: %v", rpcErr)
	}
}

// The value has one way in, the X-Reeve-Secret header, and no other: a
// value in the params is refused whether or not the header is there (an
// old client learns where the value goes), a missing header, a duplicated
// one (a smuggling shape, whichever a proxy would pick), one that is not
// the encoding and one over the encoded size limit are too. Every refusal
// names the header, none names what it held, and nothing is stored.
func TestSecretSetTakesTheHeaderOnly(t *testing.T) {
	srv := newSecretSrv(t, true)
	const token = "s3cr3t-token-value-123"
	encoded := wire.EncodeSecret(token)
	// A value in the params, no header: what an M5.2 client sent.
	secretWantInvalidParams(t, secretCall(t, srv.ctl, "reeve.secret.set", map[string]any{"name": "K", "value": token}), "invalid_params", wire.SecretHeader)
	// A value in the params beside the header: still refused.
	resp := secretServe(t, srv.ctl, secretRequest(t, "reeve.secret.set", map[string]any{"name": "K", "value": "v"}, func(r *http.Request) {
		r.Header.Set(wire.SecretHeader, encoded)
	}))
	secretWantInvalidParams(t, resp, "invalid_params", wire.SecretHeader)
	// `"value": null` is a value key all the same.
	secretWantInvalidParams(t, secretCall(t, srv.ctl, "reeve.secret.set", map[string]any{"name": "K", "value": nil}), "invalid_params", wire.SecretHeader)
	// No header at all.
	secretWantInvalidParams(t, secretCall(t, srv.ctl, "reeve.secret.set", map[string]any{"name": "K"}), "invalid_params", wire.SecretHeader)
	// The header twice.
	resp = secretServe(t, srv.ctl, secretRequest(t, "reeve.secret.set", map[string]any{"name": "K"}, func(r *http.Request) {
		r.Header.Add(wire.SecretHeader, encoded)
		r.Header.Add(wire.SecretHeader, wire.EncodeSecret("other"))
	}))
	if e := secretWantInvalidParams(t, resp, "invalid_params", wire.SecretHeader); !strings.Contains(e.Message, "2 times") || !strings.Contains(e.Message, "exactly once") {
		t.Fatalf("a duplicated header does not say so: %v", e)
	}
	// Not the encoding: verbatim, or bare base64url, or garbage after the
	// prefix.
	for _, h := range []string{token, base64.RawURLEncoding.EncodeToString([]byte(token)), "b64:" + token} {
		resp = secretServe(t, srv.ctl, secretRequest(t, "reeve.secret.set", map[string]any{"name": "K"}, func(r *http.Request) {
			r.Header.Set(wire.SecretHeader, h)
		}))
		e := secretWantInvalidParams(t, resp, "invalid_params", wire.SecretHeader)
		if strings.Contains(e.Message, token) {
			t.Fatalf("the refusal names the value: %v", e)
		}
	}
	// Over the limit before anything is decoded: the encoding of a value
	// one byte past the store's cap, refused as the store would (reason
	// value), naming the size and not the value.
	over := wire.EncodeSecret(strings.Repeat("v", secrets.MaxValueLen+1))
	resp = secretServe(t, srv.ctl, secretRequest(t, "reeve.secret.set", map[string]any{"name": "K"}, func(r *http.Request) {
		r.Header.Set(wire.SecretHeader, over)
	}))
	if e := secretWantInvalidParams(t, resp, "value", "limit"); !strings.Contains(e.Message, wire.SecretHeader) {
		t.Fatalf("the size refusal does not name the header: %v", e)
	}
	// A bad name with the token in the header: the name is what is named.
	resp = secretServe(t, srv.ctl, secretRequest(t, "reeve.secret.set", map[string]any{"name": "bad name"}, func(r *http.Request) {
		r.Header.Set(wire.SecretHeader, encoded)
	}))
	secretWantInvalidParams(t, resp, "name", "bad name")
	if _, err := srv.opt.Secrets.Get("K"); !errors.Is(err, secrets.ErrNoSuchSecret) {
		t.Fatalf("a refused set left a secret behind: %v", err)
	}
	if strings.Contains(srv.log.String(), token) || strings.Contains(srv.log.String(), encoded) {
		t.Fatal("the value or its encoding reached the log")
	}
}

// The secret methods are the owner's and are not advertised: a paired
// principal on the network face gets method_not_found, and hello on either
// face never lists them.
func TestSecretMethodsAreTheOwnersAndUnadvertised(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store, err := secrets.Open(t.TempDir(), bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	s := New(Options{
		Config:       &config.Config{Node: config.Node{Name: "win11-pro"}},
		Resolver:     fakeResolver{owner: false},
		Key:          priv,
		Card:         builtCard(time.Now().UTC()),
		Version:      "0.0.0-test",
		Methods:      testMethods,
		Capabilities: []string{},
		Secrets:      store,
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	network, control := s.Handler(), s.ControlHandler()

	// A paired principal on the network face: not found, whichever of the
	// three it asks for, params value or header, and nothing is stored.
	for _, m := range secretMethods {
		for _, params := range []map[string]any{{"name": "K"}, {"name": "K", "value": "v"}} {
			rpcErr := secretCall(t, network, m, params).Error
			if rpcErr == nil || rpcErr.Code != wire.CodeMethodNotFound {
				t.Errorf("%s on the network face: %v", m, rpcErr)
			}
		}
		if m == "reeve.secret.set" {
			if rpcErr := secretSet(t, network, "K", "v").Error; rpcErr == nil || rpcErr.Code != wire.CodeMethodNotFound {
				t.Errorf("set through the header on the network face: %v", rpcErr)
			}
		}
	}
	if _, err := store.Get("K"); !errors.Is(err, secrets.ErrNoSuchSecret) {
		t.Fatalf("a paired principal set a secret: %v", err)
	}
	// The owner on the control face reaches them.
	secretOK(t, control, "reeve.secret.list", map[string]any{})
	// Hello on either face lists neither the methods nor a capability for
	// them.
	for name, h := range map[string]http.Handler{"network": network, "control": control} {
		_, resp := rpc(t, h, "192.0.2.1:1", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
		var out wire.HelloResult
		if err := resultInto(t, resp, &out); err != nil {
			t.Fatal(err)
		}
		for _, m := range secretMethods {
			if slices.Contains(out.ServerInfo.Methods, m) || slices.Contains(out.Capabilities, m) {
				t.Errorf("hello on the %s face advertises %s", name, m)
			}
		}
		if (name == "network") == out.Principal.Owner {
			t.Fatalf("the %s face resolved owner=%t", name, out.Principal.Owner)
		}
	}
	// A daemon without a store does not answer them either, even for the owner.
	srv := newSecretSrv(t, false)
	if rpcErr := secretSet(t, srv.ctl, "K", "v").Error; rpcErr == nil || rpcErr.Code != wire.CodeMethodNotFound {
		t.Fatalf("set without a store: %v", rpcErr)
	}
}

// The value is in the store's ciphertext and nowhere else: the log has the
// method and the principal and not the value; the audit rows name the
// secret; no file under the data root holds it; and the same
// Idempotency-Key on two sets runs twice, so nothing was recorded for a
// replay (the method is not one of section 4's).
func TestSecretValueNeverReachesLogAuditOrIdempotency(t *testing.T) {
	srv := newSecretSrv(t, true)
	const value = "s3cr3t-token-value-123"
	set := func(v, key string) *wire.Response {
		return secretServe(t, srv.ctl, secretRequest(t, "reeve.secret.set", map[string]any{"name": "LLAM_KEY"}, func(r *http.Request) {
			r.Header.Set(wire.SecretHeader, wire.EncodeSecret(v))
			if key != "" {
				r.Header.Set(idempotencyHeader, key)
			}
		}))
	}
	for _, v := range []string{value, value + "-again"} {
		if resp := set(v, "the-same-key-twice"); resp.Error != nil {
			t.Fatalf("set: %v", resp.Error.Message)
		}
	}
	if got, err := srv.opt.Secrets.Get("LLAM_KEY"); err != nil || got != value+"-again" {
		t.Fatalf("the second set with the same key did not run (an idempotency record?): %q %v", got, err)
	}
	if resp := secretServe(t, srv.ctl, secretRequest(t, "reeve.secret.delete", map[string]any{"name": "LLAM_KEY"}, nil)); resp.Error != nil {
		t.Fatalf("delete: %v", resp.Error.Message)
	}
	log := srv.log.String()
	for _, want := range []string{"method=reeve.secret.set", "method=reeve.secret.delete", "principal=local"} {
		if !strings.Contains(log, want) {
			t.Errorf("the log lacks %q", want)
		}
	}
	for _, leak := range []string{value, value + "-again", wire.EncodeSecret(value), wire.EncodeSecret(value + "-again")} {
		if strings.Contains(log, leak) {
			t.Fatalf("the value reached the daemon's log: %q", leak)
		}
	}
	// The audit chain has one row per mutation, naming the secret.
	rows := secretAuditRows(t, srv.home)
	if len(rows) != 3 {
		t.Fatalf("%d audit rows: %+v", len(rows), rows)
	}
	for i, want := range []struct{ op, outcome string }{{"secret.set", "allowed"}, {"secret.set", "allowed"}, {"secret.delete", "revoked"}} {
		r := rows[i]
		if r.Kind != "policy_mutation" || r.Op != want.op || r.Outcome != want.outcome || !strings.Contains(r.Detail, "LLAM_KEY") || r.Principal == "" {
			t.Errorf("row %d: %+v", i, r)
		}
	}
	// Every file under the data root: the audit, the job store, the log
	// is in memory (checked above); the store's own files are ciphertext.
	err := filepath.WalkDir(srv.home, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, leak := range []string{value, value + "-again"} {
			if bytes.Contains(b, []byte(leak)) {
				t.Errorf("%s carries the value in the clear", filepath.Base(path))
			}
		}
		if strings.Contains(path, "secrets") && bytes.Contains(b, []byte("LLAM_KEY")) {
			t.Errorf("%s carries the name in the clear", filepath.Base(path))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// secretAuditRows is the day's audit chain.
func secretAuditRows(t *testing.T, home string) []audit.Row {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(audit.Dir(home), time.Now().UTC().Format("2006-01-02")+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []audit.Row
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var r audit.Row
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, r)
	}
	return rows
}

// Over TLS as a remote owner principal (PROTOCOL 8.8: a node approved with
// --owner, or one in owner.nodes): the paired node sets a secret through
// the header with rpcclient.SecretSet, lists and deletes it; the same call
// from a paired node that is not an owner is method_not_found and stores
// nothing; and the token reaches no audit row and no file under the data
// root.
func TestSecretSetOverTLSAsARemoteOwnerPrincipal(t *testing.T) {
	srv := newPairSrv(t, nil)
	store, err := OpenSecrets(srv.home)
	if err != nil {
		t.Fatal(err)
	}
	srv.s.opt.Secrets = store
	// The network face over TLS with the node's own certificate, the way
	// serve listens; the plain face is what the pairing helpers dial.
	pem, err := identity.IssueCert(srv.s.opt.Key, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Now(), identity.CertValidity)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := identity.Certificate(pem, srv.s.opt.Key)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(srv.s.Handler())
	ts.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	nodeID := srv.s.Card().NodeID
	paired := func(c caller, token string) *rpcclient.Client {
		t.Helper()
		cl, err := rpcclient.New(ts.URL, rpcclient.Credentials{Token: token, Key: c.sign, NodeID: nodeID})
		if err != nil {
			t.Fatal(err)
		}
		return cl
	}
	owner, peer := newCaller(t), newCaller(t)
	idOwner := owner.request(t, srv.url, []string{"exec"})
	idPeer := peer.request(t, srv.url, []string{"exec"})
	if _, err := approve(t, srv, idOwner, []string{"exec"}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := approve(t, srv, idPeer, []string{"exec"}, false); err != nil {
		t.Fatal(err)
	}
	ownerToken, _, err := owner.poll(t, srv.url, idOwner)
	if err != nil {
		t.Fatal(err)
	}
	peerToken, _, err := peer.poll(t, srv.url, idPeer)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const token = "s3cr3t-token-value-123"

	// The owner, through the header over TLS.
	res, err := paired(owner, ownerToken).SecretSet(ctx, "LLAM_KEY", token)
	if err != nil || res.Name != "LLAM_KEY" || res.SetAt.IsZero() || res.SetAt.Location() != time.UTC {
		t.Fatalf("owner set: %v %+v", err, res)
	}
	if v, err := store.Get("LLAM_KEY"); err != nil || v != token {
		t.Fatalf("store: %q %v", v, err)
	}
	names, err := paired(owner, ownerToken).SecretList(ctx)
	if err != nil || !slices.Equal(names, []string{"LLAM_KEY"}) {
		t.Fatalf("owner list: %v %v", names, err)
	}
	rows := secretAuditRows(t, srv.home)
	if last := rows[len(rows)-1]; last.Op != "secret.set" || last.Principal != owner.nodeID {
		t.Fatalf("the audit row does not name the owner principal: %+v", last)
	}

	// A paired node that is not an owner: method_not_found, nothing stored.
	_, err = paired(peer, peerToken).SecretSet(ctx, "OTHER", token)
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodeMethodNotFound {
		t.Fatalf("a non-owner set: %v", err)
	}
	if _, err := store.Get("OTHER"); !errors.Is(err, secrets.ErrNoSuchSecret) {
		t.Fatalf("a non-owner set a secret: %v", err)
	}
	// owner.nodes makes it an owner, read live.
	srv.s.opt.Config.Owner.Nodes = []string{peer.nodeID}
	if res, err = paired(peer, peerToken).SecretSet(ctx, "OTHER", "v"); err != nil || res.Name != "OTHER" {
		t.Fatalf("owner.nodes set: %v %+v", err, res)
	}
	if names, err = paired(peer, peerToken).SecretList(ctx); err != nil || !slices.Equal(names, []string{"LLAM_KEY", "OTHER"}) {
		t.Fatalf("owner.nodes list: %v %v", names, err)
	}
	if name, err := paired(owner, ownerToken).SecretDelete(ctx, "LLAM_KEY"); err != nil || name != "LLAM_KEY" {
		t.Fatalf("owner delete: %q %v", name, err)
	}
	if _, err := store.Get("LLAM_KEY"); !errors.Is(err, secrets.ErrNoSuchSecret) {
		t.Fatalf("store after delete: %v", err)
	}
	// The token is in no audit row and in no file under the data root
	// (the store's own files are ciphertext).
	for _, r := range secretAuditRows(t, srv.home) {
		if b, _ := json.Marshal(r); strings.Contains(string(b), token) {
			t.Fatalf("an audit row carries the value: %s", b)
		}
	}
	err = filepath.WalkDir(srv.home, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(b, []byte(token)) {
			t.Errorf("%s carries the value in the clear", filepath.Base(path))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestSecretFilesAreOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}
	srv := newSecretSrv(t, true)
	if resp := secretSet(t, srv.ctl, "LLAM_KEY", "v"); resp.Error != nil {
		t.Fatalf("set: %v", resp.Error.Message)
	}
	dir := filepath.Join(srv.home, "secrets")
	di, err := os.Stat(dir)
	if err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("secrets dir mode: %v %v", di.Mode().Perm(), err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		fi, err := e.Info()
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v", e.Name(), fi.Mode().Perm())
		}
	}
	// The store is keyed by the node's enc key, which serve creates on
	// first use.
	if _, err := os.Stat(filepath.Join(srv.home, "identity", "enc.key")); err != nil {
		t.Fatalf("enc.key: %v", err)
	}
}

// OpenSecrets opens the same store twice under one data root, and a
// different one under another: the key is the node's.
func TestOpenSecretsIsBoundToTheDataRoot(t *testing.T) {
	home := t.TempDir()
	a, err := OpenSecrets(home)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Set("K", "v"); err != nil {
		t.Fatal(err)
	}
	b, err := OpenSecrets(home)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := b.Get("K"); err != nil || v != "v" {
		t.Fatalf("second open: %q %v", v, err)
	}
	c, err := OpenSecrets(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get("K"); !errors.Is(err, secrets.ErrNoSuchSecret) {
		t.Fatalf("another root: %v", err)
	}
}
