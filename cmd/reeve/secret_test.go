package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/daemon"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/secrets"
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
