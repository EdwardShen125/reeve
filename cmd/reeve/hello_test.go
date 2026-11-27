package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/daemon"
	"github.com/EdwardShen125/reeve/internal/identity"
)

// startDaemon runs a daemon the way serve does, on the control endpoint
// under home only, and returns home.
func startDaemon(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	if runtime.GOOS != "windows" {
		var err error
		if home, err = os.MkdirTemp("/tmp", "reeve-cmd-"); err != nil { // short: unix socket path cap
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(home) })
	}
	ln, err := control.Listen(home)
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
	})
	httpSrv := daemon.NewHTTPServer(srv.ControlHandler())
	go func() { _ = httpSrv.Serve(ln) }()
	t.Cleanup(func() { _ = httpSrv.Close() })
	return home
}

func runRoot(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	root := newRootCmd(&out)
	root.SetArgs(args)
	err := root.ExecuteContext(context.Background())
	return out.String(), err
}

// The one-shot verbs talk to their daemon over the control endpoint, where
// the local user is the owner; nothing is typed by hand to find it.
func TestHelloAndListGoOverTheControlEndpoint(t *testing.T) {
	home := startDaemon(t)

	out, err := runRoot(t, "hello", "--home", home)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"owner": true`, `"source": "control"`, `"reeve.hello"`, `"capabilities": []`} {
		if !strings.Contains(out, want) {
			t.Errorf("hello output lacks %s:\n%s", want, out)
		}
	}

	out, err = runRoot(t, "list", "--home", home)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "win11-pro") || !strings.Contains(out, "ed19:9c1a7f04") {
		t.Errorf("list output:\n%s", out)
	}
}

// Without a daemon the verb says so instead of a bare dial error.
func TestHelloWithoutADaemonNamesTheProblem(t *testing.T) {
	_, err := runRoot(t, "hello", "--home", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "reeve serve") {
		t.Fatalf("got %v", err)
	}
}

// An explicit unix:// target is the same control endpoint, spelled out.
func TestHelloWithAnExplicitControlTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the control endpoint is a named pipe on Windows")
	}
	home := startDaemon(t)
	out, err := runRoot(t, "hello", "--home", t.TempDir(), "unix://"+control.Path(home))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"owner": true`) {
		t.Fatalf("the control endpoint through an explicit target lost the owner:\n%s", out)
	}
}
