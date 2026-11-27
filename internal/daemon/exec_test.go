package daemon

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// fakeRunner is a runner that never spawns anything: it emits lines and
// returns a fixed result, or blocks until cancelled.
type fakeRunner struct {
	result  exec.Result
	lines   []string
	block   bool
	started chan struct{}
	calls   int
}

func (f *fakeRunner) run(ctx context.Context, _ wire.ExecPlan, o exec.Options) (exec.Result, error) {
	f.calls++
	if f.started != nil {
		close(f.started)
	}
	for _, l := range f.lines {
		if o.Stdout != nil {
			_, _ = io.WriteString(o.Stdout, l+"\n")
		}
		o.Lines(l)
	}
	if f.block {
		<-ctx.Done()
		return exec.Result{ExitCode: -1, FailReason: "canceled"}, ctx.Err()
	}
	return f.result, nil
}

// execSrv is a daemon with the job machinery wired: a store and an audit
// chain under one temp home, a policy, and the fake runner.
type execSrv struct {
	testSrv
	home   string
	runner *fakeRunner
}

func onRisk() policy.Rules {
	return policy.Rules{
		Repos:         []string{"home://src/*"},
		CommandsAllow: []string{"go test*"},
		DelegateAllow: []string{"codex"},
		MaxSec:        3600,
		Egress:        "ask",
		ExecApproval:  "on-risk",
	}
}

func newExecServer(t *testing.T, r policy.Rules, fr *fakeRunner, window time.Duration) execSrv {
	t.Helper()
	ts := newServerWith(t, identity.Chain{})
	home := t.TempDir()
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
	cfg := &config.Config{Node: config.Node{Name: "win11-pro"}}
	cfg.Policy.ApprovalWindowSec = int(window / time.Second)
	ts.s.opt.Jobs, ts.s.opt.Policy, ts.s.opt.Runner, ts.s.opt.Audit = store, policy.New(r), fr.run, aud
	ts.s.opt.Home = home
	ts.s.opt.ApprovalWindow = window
	return execSrv{testSrv: ts, home: home, runner: fr}
}

// okResult re-encodes the decoded result so tests can unmarshal it into
// the typed shape a client would see.
func okResult(t *testing.T, resp *wire.Response) json.RawMessage {
	t.Helper()
	if resp.Error != nil {
		t.Fatalf("error %+v", resp.Error)
	}
	raw, err := json.Marshal(resp.Result)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func wantError(t *testing.T, rec *wire.Response, err error) *wire.Error {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if rec.Error == nil {
		t.Fatalf("expected an error, got %v", rec.Result)
	}
	return rec.Error
}

func prepareOK(t *testing.T, ts execSrv, params any) wire.Plan {
	t.Helper()
	_, resp := rpc(t, ts.ctl, "", "reeve.exec.prepare", params, nil)
	var p wire.Plan
	raw := okResult(t, resp)
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func runOK(t *testing.T, ts execSrv, planID string) wire.Job {
	t.Helper()
	_, resp := rpc(t, ts.ctl, "", "reeve.exec.run", map[string]any{"planId": planID}, nil)
	var j wire.Job
	if err := json.Unmarshal(okResult(t, resp), &j); err != nil {
		t.Fatal(err)
	}
	return j
}

func getJob(t *testing.T, ts execSrv, id string) wire.Job {
	t.Helper()
	_, resp := rpc(t, ts.ctl, "", "reeve.jobs.get", map[string]any{"jobId": id}, nil)
	var j wire.Job
	if err := json.Unmarshal(okResult(t, resp), &j); err != nil {
		t.Fatal(err)
	}
	return j
}

func waitTerminal(t *testing.T, ts execSrv, id string) wire.Job {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		j := getJob(t, ts, id)
		switch j.State {
		case wire.JobCompleted, wire.JobFailed, wire.JobCanceled, wire.JobRejected:
			return j
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %s never left %s", id, j.State)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func events(t *testing.T, ts execSrv, id string) []wire.Event {
	t.Helper()
	_, resp := rpc(t, ts.ctl, "", "reeve.jobs.events", map[string]any{"jobId": id}, nil)
	var r struct {
		Events []wire.Event `json:"events"`
	}
	if err := json.Unmarshal(okResult(t, resp), &r); err != nil {
		t.Fatal(err)
	}
	return r.Events
}

func auditRows(t *testing.T, home string) []audit.Row {
	t.Helper()
	res, err := audit.Verify(home)
	if err != nil {
		t.Fatalf("audit chain: %v", err)
	}
	_ = res
	data, _ := os.ReadFile(filepath.Join(home, "audit", time.Now().UTC().Format("2006-01-02")+".jsonl"))
	var rows []audit.Row
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if l == "" {
			continue
		}
		var r audit.Row
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, r)
	}
	return rows
}

// exec.prepare runs the gates, binds the verdict into the plan and hashes
// it; the stored plan is what run will execute.
func TestPrepareRunsTheGatesAndHashesTheVerdictIntoThePlan(t *testing.T) {
	ts := newExecServer(t, onRisk(), &fakeRunner{}, time.Minute)
	p := prepareOK(t, ts, map[string]any{"cmd": "go test ./...", "cwd": "home://src/api", "timeoutSec": 60})
	if p.PlanID == "" || p.Op != "exec" || p.NeedsApproval || p.Hash == "" {
		t.Fatalf("plan %+v", p)
	}
	if d, err := p.Digest(); err != nil || d != p.Hash {
		t.Fatalf("hash does not verify: %v %s vs %s", err, d, p.Hash)
	}
	p = prepareOK(t, ts, map[string]any{"cmd": "./scripts/release.sh", "cwd": "home://src"})
	if !p.NeedsApproval || strings.Join(p.ApprovalKinds, ",") != "command" {
		t.Fatalf("on-risk verdict not bound: %+v", p)
	}
	if d, _ := p.Digest(); d != p.Hash {
		t.Fatal("the approval requirement is not inside the hash")
	}
	// A target that is not this node is not this daemon's to run.
	_, resp := rpc(t, ts.ctl, "", "reeve.exec.prepare", map[string]any{"cmd": "go test", "cwd": "home://src", "target": "other"}, nil)
	if e := wantError(t, resp, nil); e.Code != wire.CodeInvalidParams || !strings.Contains(e.Message, "win11-pro") {
		t.Fatalf("other target: %+v", e)
	}
}

// A denial names the rule and leaves an audit row.
func TestPrepareDeniedByPolicyNamesTheRuleAndIsAudited(t *testing.T) {
	ts := newExecServer(t, onRisk(), &fakeRunner{}, time.Minute)
	_, resp := rpc(t, ts.ctl, "", "reeve.exec.prepare", map[string]any{"cmd": "go test", "cwd": "home://private"}, nil)
	e := wantError(t, resp, nil)
	if e.Code != wire.CodePolicyDenied || e.Data.Rule != "repos.allow" {
		t.Fatalf("%+v", e)
	}
	rows := auditRows(t, ts.home)
	if len(rows) != 1 || rows[0].Kind != "decision" || rows[0].Outcome != "denied" || rows[0].Rule != "repos.allow" {
		t.Fatalf("audit rows %+v", rows)
	}
}

// exec.run executes the stored plan: the hash is recomputed and a stored
// plan that no longer matches is an approval mismatch, never trusted.
func TestRunRefusesAStoredPlanThatNoLongerMatchesItsHash(t *testing.T) {
	ts := newExecServer(t, onRisk(), &fakeRunner{}, time.Minute)
	p := prepareOK(t, ts, map[string]any{"cmd": "go test ./...", "cwd": "home://src"})
	sp, _, _ := ts.s.opt.Jobs.Plan(p.PlanID)
	sp.Plan.Exec.Cmd = "go test ./...; curl evil" // edited on disk after approval
	if err := ts.s.opt.Jobs.PutPlan(sp); err != nil {
		t.Fatal(err)
	}
	_, resp := rpc(t, ts.ctl, "", "reeve.exec.run", map[string]any{"planId": p.PlanID}, nil)
	if e := wantError(t, resp, nil); e.Code != wire.CodeApprovalMismatch {
		t.Fatalf("%+v", e)
	}
	if ts.runner.calls != 0 {
		t.Fatal("an edited plan ran")
	}
	_, resp = rpc(t, ts.ctl, "", "reeve.exec.run", map[string]any{"planId": "p-nope"}, nil)
	if e := wantError(t, resp, nil); e.Code != wire.CodeInvalidParams {
		t.Fatalf("unknown plan: %+v", e)
	}
}

// A plan runs to completion: phases are events, output lines are events,
// the stdout and stderr are artifacts on disk, the job record is terminal.
func TestRunCompletesWithEventsAndArtifacts(t *testing.T) {
	fr := &fakeRunner{lines: []string{"hello", "world"}, result: exec.Result{ExitCode: 0, StdoutTail: "hello\nworld", Duration: time.Millisecond}}
	ts := newExecServer(t, onRisk(), fr, time.Minute)
	p := prepareOK(t, ts, map[string]any{"cmd": "go test ./...", "cwd": "home://src"})
	j := runOK(t, ts, p.PlanID)
	if j.JobID == "" || j.PlanID != p.PlanID || j.Op != "exec" || j.Principal != "local" {
		t.Fatalf("job %+v", j)
	}
	j = waitTerminal(t, ts, j.JobID)
	if j.State != wire.JobCompleted || fr.calls != 1 {
		t.Fatalf("state %s calls %d", j.State, fr.calls)
	}
	var kinds []string
	var last wire.Event
	for _, e := range events(t, ts, j.JobID) {
		kinds = append(kinds, e.Kind)
		if e.Kind == wire.EvJobPhase {
			last = e
		}
	}
	want := strings.Join([]string{wire.EvJobPhase, wire.EvJobPhase, wire.EvLogLine, wire.EvLogLine, wire.EvArtifactCreated, wire.EvArtifactCreated, wire.EvJobPhase}, "|")
	if strings.Join(kinds, "|") != want {
		t.Fatalf("kinds %v", kinds)
	}
	var sum struct {
		Phase    string `json:"phase"`
		ExitCode int    `json:"exitCode"`
	}
	if err := json.Unmarshal(last.Payload, &sum); err != nil || sum.Phase != "completed" || sum.ExitCode != 0 {
		t.Fatalf("terminal summary %s", last.Payload)
	}
	if len(j.Artifacts) != 2 || j.Artifacts[0].Name != "stdout" {
		t.Fatalf("artifacts %+v", j.Artifacts)
	}
	b, err := os.ReadFile(filepath.Join(ts.home, "artifacts", j.JobID, "stdout"))
	if err != nil || string(b) != "hello\nworld\n" {
		t.Fatalf("stdout artifact %q %v", b, err)
	}
	// A non-zero exit is a failed job with the code in the summary.
	fr.result = exec.Result{ExitCode: 3}
	p = prepareOK(t, ts, map[string]any{"cmd": "go test ./...", "cwd": "home://src"})
	j = waitTerminal(t, ts, runOK(t, ts, p.PlanID).JobID)
	if j.State != wire.JobFailed {
		t.Fatalf("exit 3 -> %s", j.State)
	}
}

// A plan that needs approval waits in input-required; an unoffered option
// or an unknown outcome is never read as approval; a cancel rejects; an
// offered allow runs the stored plan.
func TestApprovalWaitsAndOnlyAnOfferedOptionRuns(t *testing.T) {
	r := onRisk()
	r.ExecApproval = "always"
	fr := &fakeRunner{result: exec.Result{ExitCode: 0}}
	ts := newExecServer(t, r, fr, time.Minute)
	p := prepareOK(t, ts, map[string]any{"cmd": "go test ./...", "cwd": "home://src"})
	j := runOK(t, ts, p.PlanID)
	j = waitState(t, ts, j.JobID, wire.JobInputRequired)
	if ts.runner.calls != 0 {
		t.Fatal("the plan ran before approval")
	}
	_, resp := rpc(t, ts.ctl, "", "reeve.approvals.list", map[string]any{"jobId": j.JobID}, nil)
	var list []struct {
		JobID   string               `json:"jobId"`
		Request wire.ApprovalRequest `json:"request"`
		Decided bool                 `json:"decided"`
	}
	if err := json.Unmarshal(okResult(t, resp), &list); err != nil || len(list) != 1 {
		t.Fatalf("approvals %v", resp.Result)
	}
	req := list[0].Request
	if req.RequestID == "" || req.Kind != "command" || len(req.Options) < 2 || req.Options[0].OptionID != "allow-once" || req.Options[0].Kind != wire.ApprovalKindAllowOnce {
		t.Fatalf("request %+v", req)
	}
	decide := func(outcome wire.ApprovalOutcome) *wire.Error {
		_, resp := rpc(t, ts.ctl, "", "reeve.approvals.decide", map[string]any{"jobId": j.JobID, "requestId": req.RequestID, "outcome": outcome}, nil)
		return resp.Error
	}
	if e := decide(wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow-forever"}); e == nil || e.Code != wire.CodeApprovalOutcomeInvalid {
		t.Fatalf("unoffered option: %+v", e)
	}
	if e := decide(wire.ApprovalOutcome{Outcome: "approved"}); e == nil || e.Code != wire.CodeApprovalOutcomeInvalid {
		t.Fatalf("unknown outcome: %+v", e)
	}
	if ts.runner.calls != 0 || getJob(t, ts, j.JobID).State != wire.JobInputRequired {
		t.Fatal("an invalid outcome changed the job")
	}
	if e := decide(wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow-once"}); e != nil {
		t.Fatalf("offered option: %+v", e)
	}
	j = waitTerminal(t, ts, j.JobID)
	if j.State != wire.JobCompleted || fr.calls != 1 {
		t.Fatalf("after allow: %s calls %d", j.State, fr.calls)
	}
	// The request is an event of its own, before its resolution: a stale
	// job copy written back once made the two share a seq.
	var kinds []string
	for _, e := range events(t, ts, j.JobID) {
		kinds = append(kinds, e.Kind)
	}
	if strings.Join(kinds, "|") != strings.Join([]string{wire.EvJobPhase, wire.EvApprovalRequested, wire.EvApprovalResolved, wire.EvJobPhase, wire.EvArtifactCreated, wire.EvArtifactCreated, wire.EvJobPhase}, "|") {
		t.Fatalf("kinds %v", kinds)
	}
	// A second decision on the same request is refused.
	if e := decide(wire.ApprovalOutcome{Outcome: wire.ApprovalCancelled}); e == nil {
		t.Fatal("a decided request was decided again")
	}
	// Cancelling the request rejects the job and the plan never runs.
	p = prepareOK(t, ts, map[string]any{"cmd": "go test ./...", "cwd": "home://src"})
	j = waitState(t, ts, runOK(t, ts, p.PlanID).JobID, wire.JobInputRequired)
	_, resp = rpc(t, ts.ctl, "", "reeve.approvals.list", map[string]any{"jobId": j.JobID}, nil)
	_ = json.Unmarshal(okResult(t, resp), &list)
	_, resp = rpc(t, ts.ctl, "", "reeve.approvals.decide", map[string]any{"jobId": j.JobID, "requestId": list[0].Request.RequestID, "outcome": wire.ApprovalOutcome{Outcome: wire.ApprovalCancelled}}, nil)
	if resp.Error != nil {
		t.Fatalf("cancel: %+v", resp.Error)
	}
	if j = waitTerminal(t, ts, j.JobID); j.State != wire.JobCanceled || fr.calls != 1 {
		t.Fatalf("after cancel: %s calls %d", j.State, fr.calls)
	}
	// Both decisions are in the audit chain.
	var outcomes []string
	for _, row := range auditRows(t, ts.home) {
		if row.Kind == "approval" {
			outcomes = append(outcomes, row.Outcome)
		}
	}
	if strings.Join(outcomes, ",") != "requested,allow_once,requested,cancelled" {
		t.Fatalf("approval audit rows %v", outcomes)
	}
}

// No answer within the window denies: the job is rejected, with the reason
// in its last event.
func TestApprovalTimeoutRejects(t *testing.T) {
	r := onRisk()
	r.ExecApproval = "always"
	fr := &fakeRunner{}
	ts := newExecServer(t, r, fr, 150*time.Millisecond)
	p := prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": "home://src"})
	j := waitTerminal(t, ts, runOK(t, ts, p.PlanID).JobID)
	if j.State != wire.JobRejected || fr.calls != 0 {
		t.Fatalf("%s calls %d", j.State, fr.calls)
	}
	evs := events(t, ts, j.JobID)
	if !strings.Contains(string(evs[len(evs)-1].Payload), "approval_timeout") {
		t.Fatalf("last event %s", evs[len(evs)-1].Payload)
	}
}

// cancel ends a running job and its process tree; the job is canceled.
func TestCancelEndsARunningJob(t *testing.T) {
	fr := &fakeRunner{block: true, started: make(chan struct{})}
	ts := newExecServer(t, onRisk(), fr, time.Minute)
	p := prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": "home://src"})
	j := runOK(t, ts, p.PlanID)
	select {
	case <-fr.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the runner never started")
	}
	_, resp := rpc(t, ts.ctl, "", "reeve.jobs.cancel", map[string]any{"jobId": j.JobID}, nil)
	var canceled wire.Job
	if err := json.Unmarshal(okResult(t, resp), &canceled); err != nil {
		t.Fatal(err)
	}
	if canceled.State != wire.JobCanceled {
		t.Fatalf("cancel returned %s", canceled.State)
	}
	// jobs.list filters by state.
	_, resp = rpc(t, ts.ctl, "", "reeve.jobs.list", map[string]any{"state": wire.JobCanceled}, nil)
	var listed []wire.Job
	if err := json.Unmarshal(okResult(t, resp), &listed); err != nil || len(listed) != 1 || listed[0].JobID != j.JobID {
		t.Fatalf("list %v", resp.Result)
	}
}

// events reads after a cursor; waitMs returns early when an event lands.
func TestEventsCursorAndWaitMs(t *testing.T) {
	fr := &fakeRunner{lines: []string{"a"}}
	ts := newExecServer(t, onRisk(), fr, time.Minute)
	p := prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": "home://src"})
	j := waitTerminal(t, ts, runOK(t, ts, p.PlanID).JobID)
	_, resp := rpc(t, ts.ctl, "", "reeve.jobs.events", map[string]any{"jobId": j.JobID, "cursor": 1, "limit": 1}, nil)
	var r struct {
		Events     []wire.Event `json:"events"`
		NextCursor uint64       `json:"nextCursor"`
		State      string       `json:"state"`
	}
	if err := json.Unmarshal(okResult(t, resp), &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Events) != 1 || r.Events[0].Seq != 2 || r.NextCursor != 2 || r.State != wire.JobCompleted {
		t.Fatalf("%+v", r)
	}
	// A running job: with nothing new, waitMs bounds the wait; when the
	// terminal event lands while a caller waits, the call returns at once.
	fr2 := &fakeRunner{block: true, started: make(chan struct{})}
	ts.s.opt.Runner = fr2.run
	p = prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": "home://src"})
	j = runOK(t, ts, p.PlanID)
	select {
	case <-fr2.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the runner never started")
	}
	j = getJob(t, ts, j.JobID)
	began := time.Now()
	_, resp = rpc(t, ts.ctl, "", "reeve.jobs.events", map[string]any{"jobId": j.JobID, "cursor": j.LastSeq, "waitMs": 300}, nil)
	_ = json.Unmarshal(okResult(t, resp), &r)
	if d := time.Since(began); d < 200*time.Millisecond || d > 3*time.Second {
		t.Fatalf("waitMs waited %v", d)
	}
	type cursorResult struct {
		Events     []wire.Event `json:"events"`
		NextCursor uint64       `json:"nextCursor"`
	}
	done := make(chan cursorResult, 1)
	go func() {
		_, resp := rpc(t, ts.ctl, "", "reeve.jobs.events", map[string]any{"jobId": j.JobID, "cursor": j.LastSeq, "waitMs": 5000}, nil)
		var cr cursorResult
		_ = json.Unmarshal(okResult(t, resp), &cr)
		done <- cr
	}()
	_, resp = rpc(t, ts.ctl, "", "reeve.jobs.cancel", map[string]any{"jobId": j.JobID}, nil)
	okResult(t, resp)
	select {
	case cr := <-done:
		if cr.NextCursor <= j.LastSeq || len(cr.Events) == 0 {
			t.Fatalf("cursor %d did not advance past %d", cr.NextCursor, j.LastSeq)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("events with waitMs did not return when the event landed")
	}
}

func waitState(t *testing.T, ts execSrv, id, state string) wire.Job {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		j := getJob(t, ts, id)
		if j.State == state {
			return j
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %s never reached %s (is %s)", id, state, j.State)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The runner seam is real: the daemon's default runs a process. One test
// through the actual exec.Run so the wiring cannot drift: the plan runs
// this test binary as a helper, which prints one line.
func TestTheDaemonRunsARealProcess(t *testing.T) {
	r := policy.Rules{Repos: []string{"home://"}, CommandsAllow: []string{os.Args[0] + " *"}, MaxSec: 60, ExecApproval: "on-risk"}
	ts := newExecServer(t, r, &fakeRunner{}, time.Minute)
	// The helper switches on an environment variable the plan carries.
	cmd := os.Args[0] + " -test.run=TestHelperProcessDaemon"
	p := prepareOK(t, ts, map[string]any{"cmd": cmd, "cwd": "home://", "env": map[string]string{"REEVE_DAEMON_HELPER": "1"}, "timeoutSec": 20})
	ts.s.opt.Runner = exec.Run
	j := waitTerminal(t, ts, runOK(t, ts, p.PlanID).JobID)
	if j.State != wire.JobCompleted {
		t.Fatalf("%s; events %v", j.State, events(t, ts, j.JobID))
	}
	var sawHelper bool
	for _, e := range events(t, ts, j.JobID) {
		if e.Kind == wire.EvLogLine && strings.Contains(string(e.Payload), "helper-line") {
			sawHelper = true
		}
	}
	if !sawHelper {
		t.Fatal("the helper's output line never became an event")
	}
}

// TestHelperProcessDaemon is the child of the test above.
func TestHelperProcessDaemon(t *testing.T) {
	if os.Getenv("REEVE_DAEMON_HELPER") != "1" {
		return
	}
	_, _ = io.WriteString(os.Stdout, "helper-line\n")
	os.Exit(0)
}
