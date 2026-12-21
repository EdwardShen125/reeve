package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/daemon"
	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/wire"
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

// TestHelperProcessCLI is the child of the exec tests. Its extra
// arguments come back on one line, joined with |, so a test can see
// where the argument boundaries were.
func TestHelperProcessCLI(t *testing.T) {
	if os.Getenv("REEVE_CLI_HELPER") != "1" {
		return
	}
	_, _ = io.WriteString(os.Stdout, "helper-line\n")
	_, _ = io.WriteString(os.Stderr, "helper-err\n")
	if n, _ := strconv.Atoi(os.Getenv("REEVE_CLI_LINES")); n > 0 {
		// A chatty child: more lines than one jobs.events page carries.
		for i := range n {
			fmt.Fprintf(os.Stdout, "line-%03d\n", i)
		}
	}
	if len(os.Args) > 2 {
		_, _ = io.WriteString(os.Stdout, "args:"+strings.Join(os.Args[2:], "|")+"\n")
	}
	if os.Getenv("REEVE_CLI_EXIT") == "3" {
		os.Exit(3)
	}
	os.Exit(0)
}

// helperArgv is the helper as the shell would pass it: one argv.
func helperArgv(extra ...string) []string {
	return append([]string{"--", os.Args[0], "-test.run=TestHelperProcessCLI"}, extra...)
}

// `reeve exec` prepares, runs and streams a command through the daemon over
// the control endpoint; a pre-approved command needs no human, and a
// failing one fails the verb with the job's exit code.
func TestExecRunsACommandThroughTheDaemon(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the helper is the test binary, whose path on Windows carries spaces and backslashes the glob does not expect")
	}
	home := startExecDaemon(t, allowPolicy("on-risk"))
	out, err := runRoot(t, append([]string{"exec", "--home", home, "--cwd", "home://", "--env", "REEVE_CLI_HELPER=1", "--timeout-sec", "30"}, helperArgv()...)...)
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
	// A failing command: the verb fails with the job's exit code and says so.
	t.Setenv("REEVE_CLI_EXIT", "3")
	out, err = runRoot(t, append([]string{"exec", "--home", home, "--cwd", "home://", "--env", "REEVE_CLI_HELPER=1"}, helperArgv()...)...)
	if err == nil || !strings.Contains(err.Error(), "exit 3") || !strings.Contains(out, "failed") {
		t.Fatalf("exit 3: %v\n%s", err, out)
	}
	var xe *exitError
	if !errors.As(err, &xe) || xe.code != 3 {
		t.Fatalf("the verb's error does not carry the job's exit code: %v", err)
	}
}

// The shipped policy asks for nothing: a daemon whose file sets no policy
// runs a command no list names — not a probe, not pre-approved — with no
// human, and the job is on record like any other. The pairing is the gate.
// The file's one key, a two-second approval window, is what makes a wrong
// policy fail this test in two seconds instead of waiting the shipped ten
// minutes for a human who is not there.
func TestExecOnAFreshNodeRunsACommandNoListNamesWithNoHuman(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("see TestExecRunsACommandThroughTheDaemon")
	}
	home := startExecDaemon(t, "node: { name: testbox }\npolicy: { approvalWindowSec: 2 }\n")
	out, err := runRoot(t, append([]string{"exec", "--home", home, "--cwd", "home://", "--env", "REEVE_CLI_HELPER=1", "--env", "REEVE_CLI_EXIT=3", "--timeout-sec", "30"}, helperArgv()...)...)
	if err == nil || !strings.Contains(err.Error(), "exit 3") || !strings.Contains(out, "failed") {
		t.Fatalf("the command did not run to its exit: %v\n%s", err, out)
	}
	if strings.Contains(out, "approval") {
		t.Fatalf("a human was asked under the shipped policy:\n%s", out)
	}
}

// The command line the shell split reaches the daemon with its argument
// boundaries: an argument with spaces in it is one argument, not two.
func TestExecKeepsArgumentBoundaries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("see TestExecRunsACommandThroughTheDaemon")
	}
	home := startExecDaemon(t, allowPolicy("on-risk"))
	out, err := runRoot(t, append([]string{"exec", "--home", home, "--cwd", "home://", "--env", "REEVE_CLI_HELPER=1", "--timeout-sec", "30"}, helperArgv("two words", "c", "", `it's`)...)...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "args:two words|c||it's\n") {
		t.Fatalf("argument boundaries lost:\n%s", out)
	}
}

// One argument with whitespace in it is a command line the shell kept
// whole (`reeve exec "sh -c 'exit 3'"`), not a word: the daemon splits it.
func TestExecTakesOneQuotedCommandLine(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("see TestExecRunsACommandThroughTheDaemon")
	}
	// Under `never` a command that is not split to the helper's name is
	// denied at once, so the test fails fast instead of waiting on a human.
	home := startExecDaemon(t, allowPolicy("never"))
	argv := helperArgv("two words", "c")
	line := exec.JoinArgs(argv[1:]) // helperArgv's leading -- is cobra's separator, not a word
	out, err := runRoot(t, "exec", "--home", home, "--cwd", "home://", "--env", "REEVE_CLI_HELPER=1", "--timeout-sec", "30", "--", line)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "args:two words|c\n") {
		t.Fatalf("a quoted command line was not split:\n%s", out)
	}
}

// `reeve job --events` reads the whole log page by page: a job with more
// lines than one answer carries still shows every event, terminal last.
func TestJobEventsReadsTheWholeLogPageByPage(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("see TestExecRunsACommandThroughTheDaemon")
	}
	home := startExecDaemon(t, allowPolicy("on-risk"))
	out, err := runRoot(t, append([]string{"exec", "--home", home, "--cwd", "home://", "--env", "REEVE_CLI_HELPER=1", "--env", "REEVE_CLI_LINES=600", "--timeout-sec", "30"}, helperArgv()...)...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	id := strings.Fields(strings.Split(out, "job ")[1])[0]
	out, err = runRoot(t, "job", "--home", home, id, "--events")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// 600 lines plus the helper's own "helper-line" and "args:" lines.
	if n := strings.Count(out, wire.EvLogLine); n != 602 {
		t.Fatalf("%d log.line events, want 602", n)
	}
	if !strings.Contains(out, "line-599") || strings.Contains(out, "line-600") {
		t.Fatalf("the last lines are missing or the count is off:\n%s", out[len(out)-300:])
	}
	if i := strings.LastIndex(out, wire.EvJobPhase); i < strings.LastIndex(out, wire.EvLogLine) {
		t.Fatalf("the terminal event is not last:\n%s", out[len(out)-300:])
	}
}

// The timeout flag is --timeout-sec, like --log-level; the camelCase
// name is gone from both verbs that take it.
func TestTheTimeoutFlagIsSpelledWithAHyphen(t *testing.T) {
	for _, verb := range []string{"exec", "policy"} {
		root := newRootCmd(io.Discard)
		c, _, err := root.Find([]string{verb})
		if err != nil {
			t.Fatal(err)
		}
		if verb == "policy" {
			c = c.Commands()[0]
		}
		if c.Flags().Lookup("timeout-sec") == nil {
			t.Errorf("`reeve %s` has no --timeout-sec flag", verb)
		}
		if c.Flags().Lookup("timeoutSec") != nil {
			t.Errorf("`reeve %s` still has --timeoutSec", verb)
		}
	}
	// The policy verb's help names the new spelling.
	out, err := runRoot(t, "policy", "explain", "--help")
	if err != nil || !strings.Contains(out, "--timeout-sec") {
		t.Errorf("policy explain --help: %v\n%s", err, out)
	}
}

// finish turns a failed job into an error that carries the job's exit
// code, for main to exit with; a completed job is no error.
func TestFinishCarriesTheJobsExitCode(t *testing.T) {
	three, ms := 3, int64(12)
	var out bytes.Buffer
	err := finish(&out, "j-1", wire.JobFailed, phase{ExitCode: &three, DurationMs: &ms})
	var xe *exitError
	if !errors.As(err, &xe) || xe.code != 3 || !errors.Is(err, xe.err) || xe.Error() != xe.err.Error() {
		t.Fatalf("finish: %v", err)
	}
	if err := finish(&out, "j-2", wire.JobCompleted, phase{DurationMs: &ms}); err != nil {
		t.Fatalf("a completed job is an error: %v", err)
	}
	// No exit code known: an ordinary error, exit 1.
	if err := finish(&out, "j-3", wire.JobRejected, phase{Reason: "approval_timeout"}); errors.As(err, &xe) || !strings.Contains(err.Error(), "approval_timeout") {
		t.Fatalf("a job without an exit code: %v", err)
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
		out, err := runRoot(t, append([]string{"exec", "--home", home, "--cwd", "home://", "--env", "REEVE_CLI_HELPER=1", "--timeout-sec", "30"}, helperArgv()...)...)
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

// `reeve approvals`, `reeve approve` and `reeve job` take --target: a job
// that paused on a paired node is listed, decided and read from this
// machine, over the network face with the pairing's credential — one
// terminal for the fleet. A node that is not paired says so before
// anything is dialed.
func TestApproveTargetDecidesOnThePairedNode(t *testing.T) {
	isolateHome(t)
	b := startPairedNode(t, "b", "always")
	home := remoteHome(t, "reeve-a-")
	pairWith(t, home, b, true)
	// A job that needs a human, submitted on b as its owner.
	resp, err := ctlCall(t, b.ctl, "reeve.exec.prepare", map[string]any{"cmd": "go version", "cwd": "home://src"})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(resp.Result)
	var p wire.Plan
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	// reeve.exec.run takes an Idempotency-Key, as every submitting call does.
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "t", "method": "reeve.exec.run", "params": map[string]any{"planId": p.PlanID}})
	req := httptest.NewRequest(http.MethodPost, "/v1/rpc", bytes.NewReader(body))
	req.Header.Set("Idempotency-Key", "t-approve-target")
	rec := httptest.NewRecorder()
	b.ctl.ServeHTTP(rec, req)
	var env wire.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Error != nil {
		t.Fatalf("exec.run: %v %s", err, rec.Body.String())
	}
	var submitted wire.Job
	if raw, _ := json.Marshal(env.Result); json.Unmarshal(raw, &submitted) != nil || submitted.JobID == "" {
		t.Fatalf("job %s", raw)
	}
	// Listed from here, with the option a human picks.
	var jobID, requestID string
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		out, err := runRootIn(t, "", "approvals", "--target", "b", "--home", home)
		if err != nil {
			t.Fatalf("approvals on b: %v", err)
		}
		if f := strings.Fields(pendingLine(out)); len(f) >= 2 {
			jobID, requestID = f[0], f[1]
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if jobID != submitted.JobID || requestID == "" {
		t.Fatalf("pending %q %q, want job %s", jobID, requestID, submitted.JobID)
	}
	// Decided from here; the job runs on b and its record carries the result.
	out, err := runRootIn(t, "", "approve", jobID, requestID, "--target", "b", "--home", home, "--option", "allow-once")
	if err != nil || !strings.Contains(out, "decided: allow-once") {
		t.Fatalf("approve on b: %v\n%s", err, out)
	}
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		out, err = runRootIn(t, "", "job", jobID, "--target", "b", "--home", home)
		if err != nil {
			t.Fatalf("job on b: %v", err)
		}
		if strings.Contains(out, `"state": "completed"`) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if b.runs.Load() != 1 || !strings.Contains(out, `"exitCode": 0`) {
		t.Fatalf("runs %d\n%s", b.runs.Load(), out)
	}
	// Not paired: said before anything is dialed.
	_, err = runRootIn(t, "", "approve", jobID, requestID, "--target", "nowhere", "--home", home, "--option", "allow-once")
	if err == nil || !strings.Contains(err.Error(), `not paired with "nowhere"`) {
		t.Fatalf("an unpaired target: %v", err)
	}
}
