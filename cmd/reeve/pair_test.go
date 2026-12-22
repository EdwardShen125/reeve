package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/daemon"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/policy"
)

// startPairDaemon is startDaemon with a store, so the pairing methods are
// answered; it returns the home and the network face's URL.
func startPairDaemon(t *testing.T) (string, string) {
	t.Helper()
	home := t.TempDir()
	if runtime.GOOS != "windows" {
		var err error
		if home, err = os.MkdirTemp("/tmp", "reeve-pair-"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(home) })
	}
	store, err := jobs.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := daemon.New(daemon.Options{
		Config:       config.Default(),
		Card:         card.Build(card.BuildInput{NodeID: "ed19:9c1a7f04", Name: "target", Now: time.Now().UTC()}),
		Version:      "0.0.0-test",
		Methods:      methods,
		Capabilities: capabilities,
		Resolver:     identity.Chain{},
		Log:          log,
		Home:         home,
		Jobs:         store,
		Policy:       policy.New(policy.Rules{}),
	})
	ln, err := control.Listen(home)
	if err != nil {
		t.Fatal(err)
	}
	ctl := daemon.NewHTTPServer(srv.ControlHandler())
	go func() { _ = ctl.Serve(ln) }()
	t.Cleanup(func() { _ = ctl.Close() })
	net := httptest.NewServer(srv.Handler())
	t.Cleanup(net.Close)
	return home, net.URL
}

// `reeve pair request --no-wait` signs with the local node key, prints the
// pairing id and the exact approve command, and the target lists the
// request; `reeve pairings` and `reeve pending list` then work over the
// control endpoint, as does `reeve pending approve` and `reeve pair poll`.
func TestPairRequestThenApproveAndPoll(t *testing.T) {
	targetHome, url := startPairDaemon(t)
	callerHome := t.TempDir()

	out, err := runRoot(t, "pair", "request", "--to", url, "--surface", "exec,transfer", "--home", callerHome, "--name", "caller", "--no-wait")
	if err != nil {
		t.Fatal(err)
	}
	id := pairingIDIn(t, out)
	// The approve line names the request; its surfaces are what was asked.
	if !strings.Contains(out, "reeve pending approve "+id+"\n") || !strings.Contains(out, "collect the token later") {
		t.Fatalf("output:\n%s", out)
	}
	// The target's owner sees the request with the client's name.
	out, err = runRoot(t, "pending", "list", "--home", targetHome)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, id) || !strings.Contains(out, "pending") || !strings.Contains(out, "caller") || !strings.Contains(out, "exec, transfer") {
		t.Fatalf("pending list:\n%s", out)
	}
	// Still pending: poll says so and stores nothing.
	out, err = runRoot(t, "pair", "poll", "--to", url, "--pairing", id, "--home", callerHome)
	if err != nil || !strings.Contains(out, "still pending") {
		t.Fatalf("poll pending: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(callerHome, "identity", "pairings.json")); !os.IsNotExist(err) {
		t.Fatal("a pending poll wrote a credential")
	}
	// Approve over the control endpoint with the surfaces the owner chooses.
	out, err = runRoot(t, "pending", "approve", id, "--surface", "exec", "--home", targetHome)
	if err != nil || !strings.Contains(out, "approved") {
		t.Fatalf("approve: %v\n%s", err, out)
	}
	out, err = runRoot(t, "pairings", "--home", targetHome)
	if err != nil || !strings.Contains(out, "ed19:") || !strings.Contains(out, "[exec]") {
		t.Fatalf("pairings: %v\n%s", err, out)
	}
	// The poll delivers: the seal opens with the caller's enc key and the
	// credential lands in identity/pairings.json, 0600.
	out, err = runRoot(t, "pair", "poll", "--to", url, "--pairing", id, "--home", callerHome)
	if err != nil || !strings.Contains(out, "paired with target") || !strings.Contains(out, "surfaces: exec") {
		t.Fatalf("poll delivered: %v\n%s", err, out)
	}
	pairings, err := identity.ReadPairings(callerHome)
	if err != nil {
		t.Fatal(err)
	}
	if len(pairings) != 1 {
		t.Fatalf("pairings %v", pairings)
	}
	for nodeID, p := range pairings {
		if nodeID != "ed19:9c1a7f04" || p.URL != url || p.Token == "" || p.Name != "target" {
			t.Fatalf("credential %s: %+v", nodeID, p)
		}
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(identity.PairingsPath(callerHome)); fi.Mode().Perm() != 0o600 {
			t.Fatalf("pairings.json is %o", fi.Mode().Perm())
		}
	}
	// The stored token works against the target, keyed by the server's
	// node id; revoke the caller's node, and the list is empty again.
	callerKey, err := identity.EnsureNodeKey(callerHome)
	if err != nil {
		t.Fatal(err)
	}
	callerID := identity.NodeID(callerKey.Public())
	out, err = runRoot(t, "revoke", callerID, "--home", targetHome)
	if err != nil || !strings.Contains(out, "revoked") {
		t.Fatalf("revoke: %v\n%s", err, out)
	}
	out, err = runRoot(t, "pairings", "--home", targetHome)
	if err != nil || !strings.Contains(out, "no pairings") {
		t.Fatalf("pairings after revoke: %v\n%s", err, out)
	}
	if _, err := runRoot(t, "revoke", "ed19:0000000000000000", "--home", targetHome); err == nil {
		t.Fatal("revoking an unpaired node accepted")
	}
}

// Refusals: a bad surface, a missing --to, a request to a target that is
// not a daemon.
func TestPairRequestRefusals(t *testing.T) {
	_, url := startPairDaemon(t)
	if _, err := runRoot(t, "pair", "request", "--home", t.TempDir()); err == nil {
		t.Fatal("no --to accepted")
	}
	if _, err := runRoot(t, "pair", "request", "--to", url, "--surface", "shell", "--home", t.TempDir()); err == nil || !strings.Contains(err.Error(), "shell") {
		t.Fatalf("bad surface: %v", err)
	}
	// A name is the daemon's to resolve: with none running, join says so
	// rather than dialing anything.
	if _, err := runRoot(t, "pair", "join", "dev-win", "--home", t.TempDir()); err == nil || !strings.Contains(err.Error(), "no daemon is serving") {
		t.Fatalf("join by a name with no daemon: %v", err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	t.Cleanup(ts.Close)
	if _, err := runRoot(t, "pair", "request", "--to", ts.URL, "--home", t.TempDir(), "--no-wait"); err == nil {
		t.Fatal("a non-daemon target accepted")
	}
}

func pairingIDIn(t *testing.T, out string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if i := strings.Index(line, "request p-"); i >= 0 {
			rest := line[i+len("request "):]
			id, _, _ := strings.Cut(rest, " ")
			return id
		}
	}
	t.Fatalf("no pairing id in:\n%s", out)
	return ""
}
