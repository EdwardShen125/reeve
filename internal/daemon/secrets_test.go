package daemon

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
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

// The owner sets a secret over the control endpoint, the store holds it,
// list names it, delete removes it, and a second delete names the name.
func TestSecretSetListDeleteOverTheControlFace(t *testing.T) {
	srv := newSecretSrv(t, true)
	var got secretNameResult
	if err := resultInto(t, secretOK(t, srv.ctl, "reeve.secret.set", map[string]any{"name": "LLAM_KEY", "value": "sk-live-1"}), &got); err != nil || got.Name != "LLAM_KEY" {
		t.Fatalf("set: %v %+v", err, got)
	}
	v, err := srv.opt.Secrets.Get("LLAM_KEY")
	if err != nil || v != "sk-live-1" {
		t.Fatalf("store: %q %v", v, err)
	}
	if err := resultInto(t, secretOK(t, srv.ctl, "reeve.secret.set", map[string]any{"name": "OTHER", "value": "x"}), &got); err != nil {
		t.Fatal(err)
	}
	var list secretListResult
	if err := resultInto(t, secretOK(t, srv.ctl, "reeve.secret.list", map[string]any{}), &list); err != nil || !slices.Equal(list.Names, []string{"LLAM_KEY", "OTHER"}) {
		t.Fatalf("list: %v %+v", err, list)
	}
	if err := resultInto(t, secretOK(t, srv.ctl, "reeve.secret.delete", map[string]any{"name": "LLAM_KEY"}), &got); err != nil || got.Name != "LLAM_KEY" {
		t.Fatalf("delete: %v %+v", err, got)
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
	if err := resultInto(t, secretOK(t, srv.ctl, "reeve.secret.delete", map[string]any{"name": "OTHER"}), &got); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(secretOK(t, srv.ctl, "reeve.secret.list", map[string]any{}).Result)
	if err != nil || !strings.Contains(string(raw), `"names":[]`) {
		t.Fatalf("empty list: %s %v", raw, err)
	}
}

func TestSecretRPCRefusesBadNamesAndValues(t *testing.T) {
	srv := newSecretSrv(t, true)
	const value = "the-value-must-not-be-echoed-anywhere"
	for _, tc := range []struct {
		params map[string]any
		reason string
	}{
		{map[string]any{"name": "bad name", "value": value}, "name"},
		{map[string]any{"name": "", "value": value}, "name"},
		{map[string]any{"value": value}, "name"},
		{map[string]any{"name": "GOOD", "value": ""}, "value"},
		{map[string]any{"name": "GOOD", "value": "a\x00b"}, "value"},
		{map[string]any{"name": "GOOD"}, "value"},
	} {
		rpcErr := secretCall(t, srv.ctl, "reeve.secret.set", tc.params).Error
		if rpcErr == nil || rpcErr.Code != wire.CodeInvalidParams || errorReason(rpcErr) != tc.reason {
			t.Errorf("%v: %v", tc.params, rpcErr)
			continue
		}
		if strings.Contains(rpcErr.Message, value) || strings.Contains(srv.log.String(), value) {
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
	// three it asks for, and nothing is stored.
	for _, m := range secretMethods {
		params := map[string]any{"name": "K"}
		if m == "reeve.secret.set" {
			params["value"] = "v"
		}
		rpcErr := secretCall(t, network, m, params).Error
		if rpcErr == nil || rpcErr.Code != wire.CodeMethodNotFound {
			t.Errorf("%s on the network face: %v", m, rpcErr)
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
	if rpcErr := secretCall(t, srv.ctl, "reeve.secret.set", map[string]any{"name": "K", "value": "v"}).Error; rpcErr == nil || rpcErr.Code != wire.CodeMethodNotFound {
		t.Fatalf("set without a store: %v", rpcErr)
	}
}

// The value is in the store's ciphertext and nowhere else: not in the audit
// rows, which name the secret, not in the log, not in the job store.
func TestSecretValueNeverReachesAuditEventsOrLogs(t *testing.T) {
	srv := newSecretSrv(t, true)
	const value = "sk-live-leak-canary-0123456789abcdef"
	secretOK(t, srv.ctl, "reeve.secret.set", map[string]any{"name": "LLAM_KEY", "value": value})
	secretOK(t, srv.ctl, "reeve.secret.delete", map[string]any{"name": "LLAM_KEY"})
	if strings.Contains(srv.log.String(), value) {
		t.Fatal("the value is in the daemon's log")
	}
	// The audit chain has one row per mutation, naming the secret.
	var rows []audit.Row
	raw, err := os.ReadFile(filepath.Join(audit.Dir(srv.home), time.Now().UTC().Format("2006-01-02")+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var r audit.Row
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, r)
	}
	if len(rows) != 2 {
		t.Fatalf("%d audit rows: %s", len(rows), raw)
	}
	for i, want := range []struct{ op, outcome string }{{"secret.set", "allowed"}, {"secret.delete", "revoked"}} {
		r := rows[i]
		if r.Kind != "policy_mutation" || r.Op != want.op || r.Outcome != want.outcome || !strings.Contains(r.Detail, "LLAM_KEY") || r.Principal == "" {
			t.Errorf("row %d: %+v", i, r)
		}
	}
	// Every file under the data root: the audit, the job store, the log
	// is in memory (checked above); the store's own files are ciphertext.
	err = filepath.WalkDir(srv.home, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(b, []byte(value)) {
			t.Errorf("%s carries the value in the clear", path)
		}
		if strings.Contains(path, "secrets") && bytes.Contains(b, []byte("LLAM_KEY")) {
			t.Errorf("%s carries the name in the clear", path)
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
	secretOK(t, srv.ctl, "reeve.secret.set", map[string]any{"name": "LLAM_KEY", "value": "v"})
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
