package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/daemon"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/policy"
)

// shortHome is a data root with a short path (the unix socket cap).
func shortHome(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return t.TempDir()
	}
	home, err := os.MkdirTemp("/tmp", "reeve-exec-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	return home
}

// startExecDaemon is a daemon with the job machinery, configured by yaml,
// reachable over its control endpoint. It returns the data root.
func startExecDaemon(t *testing.T, yaml string) string {
	t.Helper()
	home := shortHome(t)
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "config", "reeve.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadFrom(home)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := control.Listen(home)
	if err != nil {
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
	srv := daemon.New(daemon.Options{
		Config:       cfg,
		Card:         card.Build(card.BuildInput{NodeID: "ed19:9c1a7f04", Name: cfg.Node.Name, Now: time.Now().UTC()}),
		Version:      "0.0.0-test",
		Methods:      methods,
		Capabilities: capabilities,
		Resolver:     identity.Chain{},
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Home:         home,
		Jobs:         store,
		Policy:       policy.New(policyRules(cfg.Policy)),
		Audit:        aud,
	})
	httpSrv := daemon.NewHTTPServer(srv.ControlHandler())
	go func() { _ = httpSrv.Serve(ln) }()
	t.Cleanup(func() { _ = httpSrv.Close() })
	return home
}

// allowPolicy lets the test binary run anywhere under the home directory.
func allowPolicy(execApproval string) string {
	return "node: { name: testbox }\npolicy:\n  repos: { allow: [home://] }\n  commands: { allow: [\"" + os.Args[0] + " *\"] }\n  execApproval: " + execApproval + "\n"
}

// TestHelperProcessCLI is the child of the exec tests.
func TestHelperProcessCLI(t *testing.T) {
	if os.Getenv("REEVE_CLI_HELPER") != "1" {
		return
	}
	_, _ = io.WriteString(os.Stdout, "helper-line\n")
	_, _ = io.WriteString(os.Stderr, "helper-err\n")
	if os.Getenv("REEVE_CLI_EXIT") == "3" {
		os.Exit(3)
	}
	os.Exit(0)
}

func helperCmd() string { return os.Args[0] + " -test.run=TestHelperProcessCLI" }

// `reeve exec` prepares, runs and streams a command through the daemon over
// the control endpoint; a pre-approved command needs no human, and a
// failing one fails the verb with the job's exit code.
func TestExecRunsACommandThroughTheDaemon(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the helper is the test binary, whose path on Windows carries spaces and backslashes the glob does not expect")
	}
	home := startExecDaemon(t, allowPolicy("on-risk"))
	out, err := runRoot(t, "exec", "--home", home, "--cwd", "home://", "--env", "REEVE_CLI_HELPER=1", "--timeoutSec", "30", "--", helperCmd())
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"helper-line", "helper-err", "completed", "exit 0"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
	// The job is on record.
	out, err = runRoot(t, "jobs", "--home", home, "completed")
	if err != nil || !strings.Contains(out, "completed") || !strings.Contains(out, "exec") {
		t.Fatalf("jobs: %v\n%s", err, out)
	}
	// A failing command: the verb exits with the job's code and says so.
	t.Setenv("REEVE_CLI_EXIT", "3")
	out, err = runRoot(t, "exec", "--home", home, "--cwd", "home://", "--env", "REEVE_CLI_HELPER=1", "--", helperCmd())
	if err == nil || !strings.Contains(err.Error(), "exit 3") || !strings.Contains(out, "failed") {
		t.Fatalf("exit 3: %v\n%s", err, out)
	}
}

// A command the policy denies never becomes a job; the verb names the rule.
func TestExecDeniedByPolicyNamesTheRule(t *testing.T) {
	// No helper path in this policy: a Windows path's backslashes are YAML
	// escapes inside a double-quoted scalar, and this test needs no helper.
	home := startExecDaemon(t, "node: { name: testbox }\npolicy:\n  repos: { allow: [home://] }\n  commands: { allow: [\"echo *\"] }\n")
	// Outside every allowed root: an absolute directory, not under home://.
	outside := t.TempDir()
	out, err := runRoot(t, "exec", "--home", home, "--cwd", outside, "--", "go test ./...")
	if err == nil || !strings.Contains(err.Error(), "repos.allow") {
		t.Fatalf("%v\n%s", err, out)
	}
	out, err = runRoot(t, "jobs", "--home", home)
	if err != nil || strings.Contains(out, "j-") {
		t.Fatalf("a denied plan became a job: %v\n%s", err, out)
	}
}

// With execApproval always, the verb reports the request and waits; a
// second terminal approves with `reeve approve`, and the job completes.
func TestExecWaitsForApprovalGivenFromAnotherTerminal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("see TestExecRunsACommandThroughTheDaemon")
	}
	home := startExecDaemon(t, allowPolicy("always"))
	type result struct {
		out string
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := runRoot(t, "exec", "--home", home, "--cwd", "home://", "--env", "REEVE_CLI_HELPER=1", "--timeoutSec", "30", "--", helperCmd())
		done <- result{out, err}
	}()
	// The pending request is listable, with the option a human picks.
	var jobID, requestID string
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		out, err := runRoot(t, "approvals", "--home", home)
		if err != nil {
			t.Fatal(err)
		}
		if f := strings.Fields(pendingLine(out)); len(f) >= 2 {
			jobID, requestID = f[0], f[1]
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if jobID == "" {
		t.Fatal("no pending approval appeared")
	}
	out, err := runRoot(t, "approve", jobID, requestID, "--home", home, "--option", "allow-once")
	if err != nil || !strings.Contains(out, "decided: allow-once") {
		t.Fatalf("approve: %v\n%s", err, out)
	}
	select {
	case r := <-done:
		if r.err != nil || !strings.Contains(r.out, "needs approval") || !strings.Contains(r.out, "completed") {
			t.Fatalf("exec: %v\n%s", r.err, r.out)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("exec did not return after the approval")
	}
	// An unoffered option is refused by name, and a decided request cannot
	// be decided again.
	_, err = runRoot(t, "approve", jobID, requestID, "--home", home, "--option", "allow-forever")
	if err == nil || !strings.Contains(err.Error(), "not offered") {
		t.Fatalf("unoffered option: %v", err)
	}
	// `reeve job` prints the record with its events.
	out, err = runRoot(t, "job", jobID, "--home", home, "--events")
	if err != nil || !strings.Contains(out, "approval.requested") || !strings.Contains(out, "approval.resolved") {
		t.Fatalf("job --events: %v\n%s", err, out)
	}
}

// pendingLine returns the first approvals line that names a job.
func pendingLine(out string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "j-") {
			return l
		}
	}
	return ""
}
