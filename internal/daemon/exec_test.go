package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// fakeRunner is a runner that never spawns anything: it emits lines and
// returns a fixed result, or blocks until canceled. stdin, when set,
// receives what the daemon fed the child; plan, when set, the plan it ran.
type fakeRunner struct {
	result   exec.Result
	lines    []string
	block    bool
	started  chan struct{}
	calls    int
	stdin    *string
	sawStdin *bool
	plan     *wire.ExecPlan
}

func (f *fakeRunner) run(ctx context.Context, x wire.ExecPlan, o exec.Options) (exec.Result, error) {
	f.calls++
	if f.plan != nil {
		*f.plan = x
	}
	if f.started != nil {
		close(f.started)
	}
	if f.sawStdin != nil {
		*f.sawStdin = o.Stdin != nil
	}
	if f.stdin != nil && o.Stdin != nil {
		b, _ := io.ReadAll(o.Stdin)
		*f.stdin = string(b)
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

// pairResolver admits every network caller as a paired principal who is
// not the owner.
type pairResolver struct{}

func (pairResolver) Resolve(*http.Request) (wire.Principal, bool, error) {
	return wire.Principal{Subject: "pair:ed19:aaaa", Kind: "paired", Source: "pairing"}, true, nil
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
	return newExecServerAs(t, identity.Chain{}, r, fr, window)
}

// newExecServerAs is newExecServer with the network face's resolver.
func newExecServerAs(t *testing.T, res identity.Resolver, r policy.Rules, fr *fakeRunner, window time.Duration) execSrv {
	t.Helper()
	ts := newServerWith(t, res)
	home := t.TempDir()
	// run resolves the plan's cwd before anything starts, so the test home
	// is the data root too and holds the directory the plans name.
	t.Setenv("HOME", home)
	if runtime.GOOS == "windows" {
		// os.UserHomeDir reads USERPROFILE there, not HOME.
		t.Setenv("USERPROFILE", home)
	}
	if err := os.MkdirAll(filepath.Join(home, "src"), 0o700); err != nil {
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
	// Generous for the same reason as waitFor: a loaded machine is slow.
	deadline := time.Now().Add(30 * time.Second)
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

// events reads the job's whole event log, page by page: one answer is
// bounded (see TestEventsAnswersAreBoundedAndPageThrough).
func events(t *testing.T, ts execSrv, id string) []wire.Event {
	t.Helper()
	var all []wire.Event
	var cursor uint64
	for {
		_, resp := rpc(t, ts.ctl, "", "reeve.jobs.events", map[string]any{"jobId": id, "cursor": cursor}, nil)
		var r struct {
			Events     []wire.Event `json:"events"`
			NextCursor uint64       `json:"nextCursor"`
		}
		if err := json.Unmarshal(okResult(t, resp), &r); err != nil {
			t.Fatal(err)
		}
		if len(r.Events) == 0 {
			return all
		}
		all = append(all, r.Events...)
		if r.NextCursor <= cursor {
			t.Fatalf("cursor did not advance past %d", cursor)
		}
		cursor = r.NextCursor
	}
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
	// A target that is not this node is not this daemon's to run: that is
	// target_unavailable (-32003), while a malformed request stays -32602.
	_, resp := rpc(t, ts.ctl, "", "reeve.exec.prepare", map[string]any{"cmd": "go test", "cwd": "home://src", "target": "other"}, nil)
	if e := wantError(t, resp, nil); e.Code != wire.CodeTargetUnavailable || e.Data.Reason != "target_unavailable" || !strings.Contains(e.Message, "win11-pro") || !strings.Contains(e.Message, "another node's") {
		t.Fatalf("other target: %+v", e)
	}
	_, resp = rpcRaw(t, ts.ctl, "", `{"jsonrpc":"2.0","id":"t-1","method":"reeve.exec.prepare","params":{"cmd":5}}`)
	if e := wantError(t, resp, nil); e.Code != wire.CodeInvalidParams {
		t.Fatalf("malformed params: %+v", e)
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
	// The record holds the same summary, so a client that reads the job
	// after the fact has the exit code and the output without paging
	// events: a sync exec's answer is the Job.
	if r := j.Result; r == nil || r.ExitCode == nil || *r.ExitCode != 0 || r.DurationMs == nil || r.StdoutTail != "hello\nworld" || r.StderrTail != "" || r.Reason != "" || r.Rule != "" {
		t.Fatalf("the job's result %+v", r)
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

// A plan that needs approval waits in auth-required (it needs a permission,
// not a clarification); an unoffered option or an unknown outcome is never
// read as approval; a cancel cancels; an offered allow runs the stored plan.
func TestApprovalWaitsAndOnlyAnOfferedOptionRuns(t *testing.T) {
	r := onRisk()
	r.ExecApproval = "always"
	fr := &fakeRunner{result: exec.Result{ExitCode: 0}}
	ts := newExecServer(t, r, fr, time.Minute)
	p := prepareOK(t, ts, map[string]any{"cmd": "go test ./...", "cwd": "home://src"})
	j := runOK(t, ts, p.PlanID)
	j = waitState(t, ts, j.JobID, wire.JobAuthRequired)
	if j.Phase != "" {
		t.Fatalf("a job paused for a human carries phase %q", j.Phase)
	}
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
	if ts.runner.calls != 0 || getJob(t, ts, j.JobID).State != wire.JobAuthRequired {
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
	// A second decision on the same request is invalid_params, never a
	// store failure.
	if e := decide(wire.ApprovalOutcome{Outcome: wire.ApprovalCancelled}); e == nil || e.Code != wire.CodeInvalidParams || e.Message != "request "+req.RequestID+" is already decided" {
		t.Fatalf("a decided request: %+v", e)
	}
	// Cancelling the request cancels the job and the plan never runs.
	p = prepareOK(t, ts, map[string]any{"cmd": "go test ./...", "cwd": "home://src"})
	j = waitState(t, ts, runOK(t, ts, p.PlanID).JobID, wire.JobAuthRequired)
	_, resp = rpc(t, ts.ctl, "", "reeve.approvals.list", map[string]any{"jobId": j.JobID}, nil)
	_ = json.Unmarshal(okResult(t, resp), &list)
	_, resp = rpc(t, ts.ctl, "", "reeve.approvals.decide", map[string]any{"jobId": j.JobID, "requestId": list[0].Request.RequestID, "outcome": wire.ApprovalOutcome{Outcome: wire.ApprovalCancelled}}, nil)
	if resp.Error != nil {
		t.Fatalf("cancel: %+v", resp.Error)
	}
	if j = waitTerminal(t, ts, j.JobID); j.State != wire.JobCanceled || fr.calls != 1 {
		t.Fatalf("after cancel: %s calls %d", j.State, fr.calls)
	}
	// Both decisions are in the audit chain; the free-text outcome spells
	// canceled with one l, like the job state.
	var outcomes []string
	for _, row := range auditRows(t, ts.home) {
		if row.Kind == "approval" {
			outcomes = append(outcomes, row.Outcome)
		}
	}
	if strings.Join(outcomes, ",") != "requested,allow_once,requested,canceled" {
		t.Fatalf("approval audit rows %v", outcomes)
	}
}

// allow-for-session is the third option of a command request, and what
// it covers is the exact plan: the same command in the same cwd for the
// same principal runs again without a request, on the record; another
// command, or the same one somewhere else, asks again.
func TestAllowForSessionRemembersTheExactPlan(t *testing.T) {
	r := onRisk()
	r.ExecApproval = "always"
	fr := &fakeRunner{result: exec.Result{ExitCode: 0}}
	ts := newExecServer(t, r, fr, time.Minute)
	p := prepareOK(t, ts, map[string]any{"cmd": "go test ./...", "cwd": "home://src"})
	j := waitState(t, ts, runOK(t, ts, p.PlanID).JobID, wire.JobAuthRequired)
	_, resp := rpc(t, ts.ctl, "", "reeve.approvals.list", map[string]any{"jobId": j.JobID}, nil)
	var list []struct {
		Request wire.ApprovalRequest `json:"request"`
	}
	if err := json.Unmarshal(okResult(t, resp), &list); err != nil || len(list) != 1 {
		t.Fatalf("approvals %v", resp.Result)
	}
	req := list[0].Request
	if len(req.Options) != 3 || req.Options[1].OptionID != "allow-for-session" || req.Options[1].Kind != wire.ApprovalKindAllowAlways || req.Options[1].Name == "" {
		t.Fatalf("the options %+v", req.Options)
	}
	_, resp = rpc(t, ts.ctl, "", "reeve.approvals.decide", map[string]any{"jobId": j.JobID, "requestId": req.RequestID, "outcome": wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow-for-session"}}, nil)
	if resp.Error != nil {
		t.Fatalf("allow-for-session: %+v", resp.Error)
	}
	if j = waitTerminal(t, ts, j.JobID); j.State != wire.JobCompleted || fr.calls != 1 {
		t.Fatalf("after allow-for-session: %s calls %d", j.State, fr.calls)
	}

	// The same plan again runs with no request.
	p = prepareOK(t, ts, map[string]any{"cmd": "go test ./...", "cwd": "home://src"})
	j = waitTerminal(t, ts, runOK(t, ts, p.PlanID).JobID)
	if j.State != wire.JobCompleted || fr.calls != 2 {
		t.Fatalf("the remembered plan: %s calls %d", j.State, fr.calls)
	}
	var paused bool
	for _, e := range events(t, ts, j.JobID) {
		paused = paused || e.Kind == wire.EvApprovalRequested
	}
	if paused {
		t.Fatal("the remembered plan asked again")
	}

	// Another command, and the same one with another environment, ask:
	// the decision covers the whole plan, not its first line.
	for _, plan := range []map[string]any{{"cmd": "go vet ./...", "cwd": "home://src"}, {"cmd": "go test ./...", "cwd": "home://src", "env": map[string]string{"GOFLAGS": "-mod=mod"}}} {
		q := prepareOK(t, ts, plan)
		if k := waitState(t, ts, runOK(t, ts, q.PlanID).JobID, wire.JobAuthRequired); k.State != wire.JobAuthRequired {
			t.Fatalf("%v did not ask: %s", plan, k.State)
		}
	}

	// What was skipped is on the record, between the request and the
	// decision that stand behind it.
	var outcomes []string
	for _, row := range auditRows(t, ts.home) {
		if row.Kind == "approval" {
			outcomes = append(outcomes, row.Outcome)
		}
	}
	if strings.Join(outcomes, ",") != "requested,allow_always,remembered,requested,requested" {
		t.Fatalf("approval audit rows %v", outcomes)
	}
}

// allow-for-session answers the command request it was decided on and
// nothing else: the same plan with egress asks for the egress again, and
// only that.
func TestAllowForSessionAnswersTheCommandNotTheEgress(t *testing.T) {
	fr := &fakeRunner{result: exec.Result{ExitCode: 0}}
	ts := newExecServer(t, onRisk(), fr, time.Minute)
	plan := map[string]any{"cmd": "make build", "cwd": "home://src", "egress": true}
	decide := func(j wire.Job, kind, option string) {
		t.Helper()
		_, resp := rpc(t, ts.ctl, "", "reeve.approvals.list", map[string]any{"jobId": j.JobID}, nil)
		var list []struct {
			Request wire.ApprovalRequest `json:"request"`
			Decided bool                 `json:"decided"`
		}
		if err := json.Unmarshal(okResult(t, resp), &list); err != nil {
			t.Fatal(err)
		}
		for _, a := range list {
			if a.Request.Kind == kind {
				_, resp = rpc(t, ts.ctl, "", "reeve.approvals.decide", map[string]any{"jobId": j.JobID, "requestId": a.Request.RequestID, "outcome": wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: option}}, nil)
				if resp.Error != nil {
					t.Fatalf("%s %s: %+v", kind, option, resp.Error)
				}
				return
			}
		}
		t.Fatalf("no %s request on %s", kind, j.JobID)
	}
	p := prepareOK(t, ts, plan)
	j := waitState(t, ts, runOK(t, ts, p.PlanID).JobID, wire.JobAuthRequired)
	decide(j, policy.KindCommand, "allow-for-session")
	decide(j, policy.KindEgress, "allow-once")
	if j = waitTerminal(t, ts, j.JobID); j.State != wire.JobCompleted || fr.calls != 1 {
		t.Fatalf("first run: %s calls %d", j.State, fr.calls)
	}
	p = prepareOK(t, ts, plan)
	j = waitState(t, ts, runOK(t, ts, p.PlanID).JobID, wire.JobAuthRequired)
	_, resp := rpc(t, ts.ctl, "", "reeve.approvals.list", map[string]any{"jobId": j.JobID}, nil)
	var list []struct {
		Request wire.ApprovalRequest `json:"request"`
	}
	if err := json.Unmarshal(okResult(t, resp), &list); err != nil || len(list) != 1 || list[0].Request.Kind != policy.KindEgress {
		t.Fatalf("the remembered command was asked again, or the egress was not: %v", resp.Result)
	}
	decide(j, policy.KindEgress, "allow-once")
	if j = waitTerminal(t, ts, j.JobID); j.State != wire.JobCompleted || fr.calls != 2 {
		t.Fatalf("second run: %s calls %d", j.State, fr.calls)
	}
}

// A shell plan goes through the gates as a shell line and reaches the
// runner as it was approved: the same line with no shell is refused as a
// control character, the shell line asks, and the plan that runs carries
// the shell flag.
func TestAShellPlanReachesTheRunnerAsItWasApproved(t *testing.T) {
	var got wire.ExecPlan
	fr := &fakeRunner{result: exec.Result{ExitCode: 0}, plan: &got}
	ts := newExecServer(t, onRisk(), fr, time.Minute)
	line := map[string]any{"cmd": "printf one && printf two", "cwd": "home://src"}
	_, resp := rpc(t, ts.ctl, "", "reeve.exec.prepare", line, nil)
	if resp.Error == nil || resp.Error.Code != wire.CodePolicyDenied || resp.Error.Data.Rule != "commands.shell" {
		t.Fatalf("the line with no shell: %+v", resp.Error)
	}
	p := prepareOK(t, ts, map[string]any{"cmd": "printf one && printf two", "cwd": "home://src", "shell": true})
	if !p.NeedsApproval || p.Exec == nil || !p.Exec.Shell {
		t.Fatalf("the shell plan did not ask, or lost its flag: %+v", p)
	}
	j := waitState(t, ts, runOK(t, ts, p.PlanID).JobID, wire.JobAuthRequired)
	_, resp = rpc(t, ts.ctl, "", "reeve.approvals.list", map[string]any{"jobId": j.JobID}, nil)
	var list []struct {
		Request wire.ApprovalRequest `json:"request"`
	}
	if err := json.Unmarshal(okResult(t, resp), &list); err != nil || len(list) != 1 {
		t.Fatalf("approvals %v", resp.Result)
	}
	_, resp = rpc(t, ts.ctl, "", "reeve.approvals.decide", map[string]any{"jobId": j.JobID, "requestId": list[0].Request.RequestID, "outcome": wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow-once"}}, nil)
	if resp.Error != nil {
		t.Fatalf("allow-once: %+v", resp.Error)
	}
	if j = waitTerminal(t, ts, j.JobID); j.State != wire.JobCompleted || fr.calls != 1 {
		t.Fatalf("after allow: %s calls %d", j.State, fr.calls)
	}
	if !got.Shell || got.Cmd != "printf one && printf two" {
		t.Fatalf("the runner got %+v", got)
	}
}

// allow-once remembers nothing: the same plan asks again.
func TestAllowOnceRemembersNothing(t *testing.T) {
	r := onRisk()
	r.ExecApproval = "always"
	fr := &fakeRunner{result: exec.Result{ExitCode: 0}}
	ts := newExecServer(t, r, fr, time.Minute)
	for i := 0; i < 2; i++ {
		p := prepareOK(t, ts, map[string]any{"cmd": "go test ./...", "cwd": "home://src"})
		j := waitState(t, ts, runOK(t, ts, p.PlanID).JobID, wire.JobAuthRequired)
		_, resp := rpc(t, ts.ctl, "", "reeve.approvals.list", map[string]any{"jobId": j.JobID}, nil)
		var list []struct {
			Request wire.ApprovalRequest `json:"request"`
		}
		_ = json.Unmarshal(okResult(t, resp), &list)
		_, resp = rpc(t, ts.ctl, "", "reeve.approvals.decide", map[string]any{"jobId": j.JobID, "requestId": list[0].Request.RequestID, "outcome": wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow-once"}}, nil)
		if resp.Error != nil {
			t.Fatalf("allow-once: %+v", resp.Error)
		}
		if j = waitTerminal(t, ts, j.JobID); j.State != wire.JobCompleted {
			t.Fatalf("after allow-once: %s", j.State)
		}
	}
	if fr.calls != 2 {
		t.Fatalf("calls %d", fr.calls)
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

// exec.* and approvals.* are the owner's surface: a paired peer that the
// resolver admits is refused with surface.exec and nothing is stored.
func TestExecAndApprovalsAreTheOwnersSurface(t *testing.T) {
	ts := newExecServerAs(t, pairResolver{}, onRisk(), &fakeRunner{result: exec.Result{ExitCode: 0}}, time.Minute)
	calls := []struct {
		method string
		params map[string]any
	}{
		{"reeve.exec.prepare", map[string]any{"cmd": "go test", "cwd": "home://src"}},
		{"reeve.exec.run", map[string]any{"planId": "p-x"}},
		{"reeve.approvals.list", map[string]any{"jobId": "j-x"}},
		{"reeve.approvals.decide", map[string]any{"jobId": "j-x", "requestId": "q-x", "outcome": wire.ApprovalOutcome{Outcome: wire.ApprovalCancelled}}},
	}
	for _, c := range calls {
		_, resp := rpc(t, ts.h, "127.0.0.1:9", c.method, c.params, nil)
		if e := wantError(t, resp, nil); e.Code != wire.CodePolicyDenied || e.Data.Reason != "surface.exec" {
			t.Fatalf("%s: %+v", c.method, e)
		}
	}
	// Nothing was stored: no job, no audit row.
	if js, _ := ts.s.opt.Jobs.Jobs(""); len(js) != 0 {
		t.Fatalf("jobs %v", js)
	}
	if rows := auditRows(t, ts.home); len(rows) != 0 {
		t.Fatalf("audit rows %+v", rows)
	}
	// The owner still gets through.
	p := prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": "home://src"})
	if j := waitTerminal(t, ts, runOK(t, ts, p.PlanID).JobID); j.State != wire.JobCompleted {
		t.Fatalf("owner: %s", j.State)
	}
}

// The approval request shows the whole plan the hash binds: command, cwd,
// env with sorted keys, stdin, timeout and egress; its kind is the
// request's kind, so an egress request does not say command.
func TestTheApprovalSubjectCarriesTheWholePlan(t *testing.T) {
	ts := newExecServer(t, onRisk(), &fakeRunner{result: exec.Result{ExitCode: 0}}, time.Minute)
	// Not pre-approved and with egress: one command request and one egress
	// request, both showing the whole plan.
	p := prepareOK(t, ts, map[string]any{"cmd": "make build", "cwd": "home://src", "env": map[string]string{"B": "2", "A": "1"}, "stdin": "hello\n", "timeoutSec": 30, "egress": true})
	j := waitState(t, ts, runOK(t, ts, p.PlanID).JobID, wire.JobAuthRequired)
	_, resp := rpc(t, ts.ctl, "", "reeve.approvals.list", map[string]any{"jobId": j.JobID}, nil)
	var list []struct {
		Request wire.ApprovalRequest `json:"request"`
	}
	if err := json.Unmarshal(okResult(t, resp), &list); err != nil || len(list) != 2 {
		t.Fatalf("approvals %v %v", resp.Result, err)
	}
	kinds := map[string]bool{}
	for _, a := range list {
		var subj struct {
			Kind       string            `json:"kind"`
			Command    string            `json:"command"`
			Cwd        string            `json:"cwd"`
			Env        map[string]string `json:"env"`
			Stdin      string            `json:"stdin"`
			TimeoutSec int               `json:"timeoutSec"`
			Egress     bool              `json:"egress"`
		}
		if err := json.Unmarshal(a.Request.Subject, &subj); err != nil {
			t.Fatalf("subject %s: %v", a.Request.Subject, err)
		}
		if subj.Kind != a.Request.Kind || subj.Command != "make build" || subj.Cwd != "home://src" || subj.Env["A"] != "1" || subj.Env["B"] != "2" || subj.Stdin != "hello\n" || subj.TimeoutSec != 30 || !subj.Egress {
			t.Fatalf("subject %s", a.Request.Subject)
		}
		if strings.Index(string(a.Request.Subject), `"A"`) > strings.Index(string(a.Request.Subject), `"B"`) {
			t.Fatalf("env keys not sorted: %s", a.Request.Subject)
		}
		kinds[a.Request.Kind] = true
	}
	if !kinds[policy.KindCommand] || !kinds[policy.KindEgress] {
		t.Fatalf("kinds %v", kinds)
	}
}

// A plan's stdin reaches the child; a plan without one leaves it unset.
func TestRunFeedsThePlansStdinToTheChild(t *testing.T) {
	var got string
	var saw bool
	fr := &fakeRunner{result: exec.Result{ExitCode: 0}, stdin: &got, sawStdin: &saw}
	ts := newExecServer(t, onRisk(), fr, time.Minute)
	p := prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": "home://src", "stdin": "echo this\n"})
	if j := waitTerminal(t, ts, runOK(t, ts, p.PlanID).JobID); j.State != wire.JobCompleted {
		t.Fatalf("%s", j.State)
	}
	if got != "echo this\n" || !saw {
		t.Fatalf("the child read %q (stdin set: %v)", got, saw)
	}
	saw = true
	p = prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": "home://src"})
	waitTerminal(t, ts, runOK(t, ts, p.PlanID).JobID)
	if saw {
		t.Fatal("a plan without stdin got a stdin")
	}
}

// jobs.cancel while the job waits for approval ends the job canceled: no
// other work is pending (PROTOCOL section 5).
func TestCancelDuringTheApprovalWaitCancelsTheJob(t *testing.T) {
	r := onRisk()
	r.ExecApproval = "always"
	fr := &fakeRunner{}
	ts := newExecServer(t, r, fr, time.Minute)
	p := prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": "home://src"})
	j := waitState(t, ts, runOK(t, ts, p.PlanID).JobID, wire.JobAuthRequired)
	_, resp := rpc(t, ts.ctl, "", "reeve.jobs.cancel", map[string]any{"jobId": j.JobID}, nil)
	var canceled wire.Job
	if err := json.Unmarshal(okResult(t, resp), &canceled); err != nil || canceled.State != wire.JobCanceled {
		t.Fatalf("cancel returned %s (%v)", canceled.State, err)
	}
	if j = waitTerminal(t, ts, j.JobID); j.State != wire.JobCanceled || j.Phase != "" {
		t.Fatalf("%s phase %q", j.State, j.Phase)
	}
	evs := events(t, ts, j.JobID)
	last := evs[len(evs)-1]
	if last.Kind != wire.EvJobPhase || !strings.Contains(string(last.Payload), `"reason":"canceled"`) {
		t.Fatalf("last event %s %s", last.Kind, last.Payload)
	}
	if fr.calls != 0 {
		t.Fatal("the plan ran")
	}
	// The pending request was decided cancelled (the wire outcome keeps two
	// l's) and its resolution is an event and an audit row.
	var resolved bool
	for _, e := range evs {
		if e.Kind == wire.EvApprovalResolved && strings.Contains(string(e.Payload), `"kind":"canceled"`) && strings.Contains(string(e.Payload), `"outcome":"cancelled"`) {
			resolved = true
		}
	}
	if !resolved {
		t.Fatalf("no resolution event: %+v", evs)
	}
	audited := false
	for _, row := range auditRows(t, ts.home) {
		if row.Kind == "approval" && row.Outcome == "canceled" {
			audited = true
		}
	}
	if !audited {
		t.Fatal("no audit row for the canceled request")
	}
}

// A human's decision that reached the store before the job's cancel (or
// the window's end) is the stored outcome: the daemon records no
// contradicting approval.resolved event and no audit row over it.
func TestAPendingResolutionIsRecordedOnlyWhenTheDecisionLands(t *testing.T) {
	r := onRisk()
	r.ExecApproval = "always"
	ts := newExecServer(t, r, &fakeRunner{}, time.Minute)
	p := prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": "home://src"})
	j := waitState(t, ts, runOK(t, ts, p.PlanID).JobID, wire.JobAuthRequired)
	reqs, err := ts.s.opt.Jobs.Approvals(j.JobID)
	if err != nil || len(reqs) != 1 {
		t.Fatalf("approvals %v %v", reqs, err)
	}
	req := reqs[0].Approval.Request
	// The human's decision reaches the store first, without the daemon
	// seeing it: a cancel or a timeout after that finds nothing to decide.
	allow := wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow-once"}
	if err := ts.s.opt.Jobs.DecideApproval(j.JobID, req.RequestID, allow); err != nil {
		t.Fatal(err)
	}
	ts.s.cancelPending(j, []wire.ApprovalRequest{req})
	ts.s.timeoutPending(j, []wire.ApprovalRequest{req})
	for _, e := range events(t, ts, j.JobID) {
		if e.Kind == wire.EvApprovalResolved {
			t.Fatalf("a resolution was recorded over the human's decision: %s", e.Payload)
		}
	}
	for _, row := range auditRows(t, ts.home) {
		if row.Kind == "approval" && row.Outcome != "requested" {
			t.Fatalf("audit row over the human's decision: %+v", row)
		}
	}
	a, ok, _ := ts.s.opt.Jobs.Approval(j.JobID, req.RequestID)
	if !ok || a.Outcome.OptionID != "allow-once" {
		t.Fatalf("the stored outcome %+v", a.Outcome)
	}
}

// Two decisions on one request at once: one lands and the other is
// invalid_params, whichever path it took, never internal_error.
func TestADecisionThatLostTheRaceIsInvalidParams(t *testing.T) {
	ts := newExecServer(t, onRisk(), &fakeRunner{}, time.Minute)
	for i := range 20 {
		jobID := "j-race-" + strconv.Itoa(i)
		if err := ts.s.opt.Jobs.PutJob(wire.Job{JobID: jobID, State: wire.JobAuthRequired}); err != nil {
			t.Fatal(err)
		}
		req := approvalRequest(policy.KindCommand, wire.Plan{PlanID: "p-race"})
		if err := ts.s.opt.Jobs.PutApproval(jobID, req); err != nil {
			t.Fatal(err)
		}
		o := wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow-once"}
		errs := make(chan *wire.Error, 2)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, e := ts.s.approvalDecide(identity.Owner, jobID, req.RequestID, o)
				errs <- e
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		won := 0
		for e := range errs {
			if e == nil {
				won++
				continue
			}
			if e.Code != wire.CodeInvalidParams || e.Message != "request "+req.RequestID+" is already decided" {
				t.Fatalf("loser: %+v", e)
			}
		}
		if won != 1 {
			t.Fatalf("iteration %d: %d winners", i, won)
		}
	}
}

// Every audit row names who the principal acted for, and an allowed plan
// that still needs approval is audited as allowed, with the rule that asks.
func TestAuditRowsCarryOnBehalfOfAndAnAllowedVerdictsRule(t *testing.T) {
	ts := newExecServer(t, onRisk(), &fakeRunner{result: exec.Result{ExitCode: 0}}, time.Minute)
	alice := wire.Subject{Subject: "user:alice", Kind: "human", Name: "Alice"}
	p := wire.Principal{Subject: "local", Kind: "local", Source: "control", Owner: true, OnBehalfOf: &alice}
	plan, werr := ts.s.execPrepare(p, "", wire.ExecPlan{Cmd: "go test", Cwd: "home://src", Env: map[string]string{"PATH": "/tmp/bin"}})
	if werr != nil {
		t.Fatalf("prepare: %+v", werr)
	}
	if !plan.NeedsApproval {
		t.Fatal("a redirecting env key does not ask")
	}
	rows := auditRows(t, ts.home)
	last := rows[len(rows)-1]
	if last.Kind != "decision" || last.Outcome != "allowed" || last.Rule != "env.redirect" || !strings.Contains(last.Detail, "PATH") || last.OnBehalfOf == nil || last.OnBehalfOf.Subject != "user:alice" {
		t.Fatalf("decision row %+v", last)
	}
	j, werr := ts.s.execRun(context.Background(), p, plan.PlanID)
	if werr != nil {
		t.Fatalf("run: %+v", werr)
	}
	waitState(t, ts, j.JobID, wire.JobAuthRequired)
	for _, row := range auditRows(t, ts.home) {
		if row.Kind == "approval" && (row.OnBehalfOf == nil || row.OnBehalfOf.Subject != "user:alice") {
			t.Fatalf("approval row without onBehalfOf: %+v", row)
		}
	}
	// A denial is still denied, with its rule.
	if _, werr := ts.s.execPrepare(p, "", wire.ExecPlan{Cmd: "go test", Cwd: "home://private"}); werr == nil {
		t.Fatal("a denied plan prepared")
	}
	rows = auditRows(t, ts.home)
	last = rows[len(rows)-1]
	if last.Outcome != "denied" || last.Rule != "repos.allow" || last.OnBehalfOf == nil {
		t.Fatalf("denied row %+v", last)
	}
}

// The card advertises exec exactly when the daemon has a job store and a
// runner (the default runner counts); the signed card says so too, and a
// refreshed card keeps it.
func TestTheCardAdvertisesExecExactlyWhenTheDaemonRunsJobs(t *testing.T) {
	store, err := jobs.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opts := func(j *jobs.Store, r Runner) Options {
		return Options{
			Config: &config.Config{Node: config.Node{Name: "win11-pro"}}, Key: priv, Card: builtCard(time.Now().UTC()),
			Jobs: j, Runner: r, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		}
	}
	with := New(opts(store, (&fakeRunner{}).run))
	if !with.Card().Policy.Exec {
		t.Fatal("a daemon with a store and a runner advertises exec:false")
	}
	if err := card.Verify(with.Card(), priv.Public().(ed25519.PublicKey)); err != nil {
		t.Fatalf("the flag broke the signature: %v", err)
	}
	with.SetCard(builtCard(time.Now().UTC()))
	if !with.Card().Policy.Exec {
		t.Fatal("a refreshed card lost exec:true")
	}
	if New(opts(nil, (&fakeRunner{}).run)).Card().Policy.Exec {
		t.Fatal("a daemon without a store advertises exec:true")
	}
	if !New(opts(store, nil)).Card().Policy.Exec {
		t.Fatal("a daemon with a store and the default runner advertises exec:false")
	}
}

// durations.maxSec bounds a plan that names no timeout: the job fails with
// reason timeout within the cap.
func TestMaxSecBoundsAPlanWithoutATimeout(t *testing.T) {
	r := onRisk()
	r.MaxSec = 1
	fr := &fakeRunner{block: true}
	ts := newExecServer(t, r, fr, time.Minute)
	p := prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": "home://src"})
	began := time.Now()
	j := waitTerminal(t, ts, runOK(t, ts, p.PlanID).JobID)
	if took := time.Since(began); took > 3*time.Second {
		t.Fatalf("the cap took %v to land", took)
	}
	if j.State != wire.JobFailed {
		t.Fatalf("%s; events %+v", j.State, events(t, ts, j.JobID))
	}
	evs := events(t, ts, j.JobID)
	if !strings.Contains(string(evs[len(evs)-1].Payload), `"reason":"timeout"`) {
		t.Fatalf("last event %s", evs[len(evs)-1].Payload)
	}
}

// realTemp is a temp dir with its symlinks resolved: on macOS a temp dir
// sits under /var, which is a link, and the policy must name the real path.
func realTemp(t *testing.T) string {
	t.Helper()
	p, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// A repos.allow root that is an absolute path cannot be left through a
// symlink: prepare matches the path as written, run matches where it
// resolves before anything starts.
func TestRunRechecksThePolicyAgainstTheResolvedDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a symlink needs a privilege on windows")
	}
	root, outside := realTemp(t), realTemp(t)
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "real"), 0o700); err != nil {
		t.Fatal(err)
	}
	r := onRisk()
	r.Repos = []string{root}
	fr := &fakeRunner{result: exec.Result{ExitCode: 0}}
	ts := newExecServer(t, r, fr, time.Minute)
	p := prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": filepath.Join(root, "link")})
	j := waitTerminal(t, ts, runOK(t, ts, p.PlanID).JobID)
	if j.State != wire.JobRejected || fr.calls != 0 {
		t.Fatalf("%s calls %d; events %+v", j.State, fr.calls, events(t, ts, j.JobID))
	}
	evs := events(t, ts, j.JobID)
	if evs[len(evs)-1].Kind != wire.EvJobPhase || !strings.Contains(string(evs[len(evs)-1].Payload), `"reason":"policy_denied"`) {
		t.Fatalf("last event %s", evs[len(evs)-1].Payload)
	}
	rows := auditRows(t, ts.home)
	if last := rows[len(rows)-1]; last.Kind != "decision" || last.Outcome != "denied" || last.Rule != "repos.allow" {
		t.Fatalf("audit row %+v", last)
	}
	// A directory that resolves under the root still runs.
	p = prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": filepath.Join(root, "real")})
	if j = waitTerminal(t, ts, runOK(t, ts, p.PlanID).JobID); j.State != wire.JobCompleted || fr.calls != 1 {
		t.Fatalf("under the root: %s calls %d; events %+v", j.State, fr.calls, events(t, ts, j.JobID))
	}
}

// A rule change between prepare and run is honored: the plan is evaluated
// again before the process starts.
func TestRunHonorsARuleChangedAfterPrepare(t *testing.T) {
	fr := &fakeRunner{result: exec.Result{ExitCode: 0}}
	ts := newExecServer(t, onRisk(), fr, time.Minute)
	p := prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": "home://src"})
	changed := onRisk()
	changed.CommandsDeny = []string{"go test*"}
	ts.s.opt.Policy = policy.New(changed)
	j := waitTerminal(t, ts, runOK(t, ts, p.PlanID).JobID)
	if j.State != wire.JobRejected || fr.calls != 0 {
		t.Fatalf("%s calls %d; events %+v", j.State, fr.calls, events(t, ts, j.JobID))
	}
	rows := auditRows(t, ts.home)
	if last := rows[len(rows)-1]; last.Outcome != "denied" || last.Rule != "commands.deny" || last.Op != "exec.run" {
		t.Fatalf("audit row %+v", last)
	}
}

// A cwd that no longer resolves is rejected with rule cwd before anything
// starts.
func TestRunRejectsACwdThatNoLongerResolves(t *testing.T) {
	root := realTemp(t)
	r := onRisk()
	r.Repos = []string{root}
	fr := &fakeRunner{result: exec.Result{ExitCode: 0}}
	ts := newExecServer(t, r, fr, time.Minute)
	missing := filepath.Join(root, "missing")
	p := prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": missing})
	j := waitTerminal(t, ts, runOK(t, ts, p.PlanID).JobID)
	if j.State != wire.JobRejected || fr.calls != 0 {
		t.Fatalf("%s calls %d", j.State, fr.calls)
	}
	// The denial's rule and detail are on the terminal event and on the
	// record, where prepare's refusal carried them all along — an agent
	// reading the job alone learns it was the directory, and no exit
	// code is claimed for a process that never ran.
	var sum struct {
		Rule     string `json:"rule"`
		Detail   string `json:"detail"`
		ExitCode *int   `json:"exitCode"`
	}
	lastPhase := events(t, ts, j.JobID)
	if err := json.Unmarshal(lastPhase[len(lastPhase)-1].Payload, &sum); err != nil || sum.Rule != "cwd" || !strings.Contains(sum.Detail, missing) || sum.ExitCode != nil {
		t.Fatalf("terminal payload %+v (%s)", sum, lastPhase[len(lastPhase)-1].Payload)
	}
	if r := j.Result; r == nil || r.Reason != "policy_denied" || r.Rule != "cwd" || !strings.Contains(r.Detail, missing) || r.ExitCode != nil {
		t.Fatalf("the job's result %+v", r)
	}
	rows := auditRows(t, ts.home)
	if last := rows[len(rows)-1]; last.Outcome != "denied" || last.Rule != "cwd" || !strings.Contains(last.Detail, missing) {
		t.Fatalf("audit row %+v", last)
	}
}

// Output lines are batched into transactions but reach the event log in
// order, with contiguous seqs, and every one of them before the terminal
// event.
func TestOutputLinesAreBatchedAndLandBeforeTheTerminalEvent(t *testing.T) {
	lines := make([]string, 300)
	for i := range lines {
		lines[i] = fmt.Sprintf("l-%03d", i)
	}
	fr := &fakeRunner{lines: lines, result: exec.Result{ExitCode: 0}}
	ts := newExecServer(t, onRisk(), fr, time.Minute)
	p := prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": "home://src"})
	j := waitTerminal(t, ts, runOK(t, ts, p.PlanID).JobID)
	if j.State != wire.JobCompleted {
		t.Fatalf("%s", j.State)
	}
	evs := events(t, ts, j.JobID)
	var got []string
	for i, e := range evs {
		if e.Seq != uint64(i+1) {
			t.Fatalf("event %d has seq %d", i, e.Seq)
		}
		if e.Kind == wire.EvLogLine {
			var l logLine
			_ = json.Unmarshal(e.Payload, &l)
			got = append(got, l.Line)
		}
	}
	if len(got) != len(lines) {
		t.Fatalf("%d lines became %d events", len(lines), len(got))
	}
	for i := range lines {
		if got[i] != lines[i] {
			t.Fatalf("line %d is %q", i, got[i])
		}
	}
	last := evs[len(evs)-1]
	if last.Kind != wire.EvJobPhase || !strings.Contains(string(last.Payload), `"phase":"completed"`) {
		t.Fatalf("the terminal event is not last: %s %s", last.Kind, last.Payload)
	}
	if j = getJob(t, ts, j.JobID); j.LastSeq != last.Seq {
		t.Fatalf("lastEventSeq %d, last event %d", j.LastSeq, last.Seq)
	}
}

// One answer is bounded: at most 500 events and about half of wire.MaxBody,
// whatever the job produced. A chatty job is read with the cursor; the
// client's MaxBody reader never sees an answer it would cut off.
func TestEventsAnswersAreBoundedAndPageThrough(t *testing.T) {
	lines := make([]string, 1200)
	for i := range lines {
		lines[i] = strings.Repeat("x", 2000) // 1200 x 2 KiB: 2.4 MB of payloads alone
	}
	fr := &fakeRunner{lines: lines, result: exec.Result{ExitCode: 0}}
	ts := newExecServer(t, onRisk(), fr, time.Minute)
	p := prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": "home://src"})
	j := waitTerminal(t, ts, runOK(t, ts, p.PlanID).JobID)
	total, pages := 0, 0
	var cursor uint64
	for {
		_, resp := rpc(t, ts.ctl, "", "reeve.jobs.events", map[string]any{"jobId": j.JobID, "cursor": cursor}, nil)
		raw := okResult(t, resp)
		var r struct {
			Events     []wire.Event `json:"events"`
			NextCursor uint64       `json:"nextCursor"`
			State      string       `json:"state"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		if len(r.Events) == 0 {
			break
		}
		pages++
		if len(r.Events) > 500 {
			t.Fatalf("page %d carries %d events", pages, len(r.Events))
		}
		if len(raw) > wire.MaxBody/2 {
			t.Fatalf("page %d is %d bytes, over half of MaxBody", pages, len(raw))
		}
		total += len(r.Events)
		if r.NextCursor <= cursor {
			t.Fatalf("cursor did not advance past %d", cursor)
		}
		cursor = r.NextCursor
	}
	if total != int(j.LastSeq) {
		t.Fatalf("paged through %d of %d events", total, j.LastSeq)
	}
	if pages < 3 {
		t.Fatalf("%d events came in %d pages: the bound is not applied", total, pages)
	}
	if r := events(t, ts, j.JobID); len(r) != total {
		t.Fatalf("events() read %d of %d", len(r), total)
	}
}

// The terminal job.phase event carries the output tails; with 1 MiB tails
// on both streams it would be the one answer a client cannot read.
func TestTheTerminalEventFitsOneAnswer(t *testing.T) {
	fr := &fakeRunner{result: exec.Result{ExitCode: 0, StdoutTail: strings.Repeat("x", 1<<20), StderrTail: strings.Repeat("y", 1<<20)}}
	ts := newExecServer(t, onRisk(), fr, time.Minute)
	p := prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": "home://src"})
	j := waitTerminal(t, ts, runOK(t, ts, p.PlanID).JobID)
	evs := events(t, ts, j.JobID)
	last := evs[len(evs)-1]
	var phase struct {
		StdoutTail string `json:"stdoutTail"`
		StderrTail string `json:"stderrTail"`
	}
	if err := json.Unmarshal(last.Payload, &phase); err != nil {
		t.Fatal(err)
	}
	if size := len(last.Payload); size > wire.MaxBody/2 {
		t.Fatalf("the terminal event is %d bytes, over half of MaxBody", size)
	}
	if phase.StdoutTail == "" || phase.StderrTail == "" {
		t.Fatalf("the tails vanished from the terminal event: %d %d", len(phase.StdoutTail), len(phase.StderrTail))
	}
}

// A job whose goroutine does not stop answers an internal_error that names
// the job, not the store.
func TestCancelOfAJobThatDoesNotStopIsADistinctError(t *testing.T) {
	ts := newExecServer(t, onRisk(), &fakeRunner{}, time.Minute)
	j := wire.Job{JobID: "j-stuck", State: wire.JobWorking}
	if err := ts.s.opt.Jobs.PutJob(j); err != nil {
		t.Fatal(err)
	}
	ts.s.runs.add(j.JobID, &run{cancel: func() {}, wake: make(chan struct{}, 1), done: make(chan struct{})})
	old := cancelGrace
	cancelGrace = 20 * time.Millisecond
	t.Cleanup(func() { cancelGrace = old })
	_, resp := rpc(t, ts.ctl, "", "reeve.jobs.cancel", map[string]any{"jobId": j.JobID}, nil)
	if e := wantError(t, resp, nil); e.Code != wire.CodeInternalError || e.Message != "job j-stuck did not stop within 30s" {
		t.Fatalf("%+v", e)
	}
}

// jobs.events never holds a connection longer than 30 s.
func TestEventsWaitMsIsCapped(t *testing.T) {
	if clampWaitMs(600000) != 30000 || clampWaitMs(500) != 500 || clampWaitMs(-1) != 0 {
		t.Fatal("waitMs is not clamped to [0, 30000]")
	}
}

// Job.phase is running while the process works and empty once the job is
// terminal; the job.phase payload keeps the state the job entered.
func TestTheJobCarriesItsPhaseWhileWorking(t *testing.T) {
	fr := &fakeRunner{block: true, started: make(chan struct{})}
	ts := newExecServer(t, onRisk(), fr, time.Minute)
	p := prepareOK(t, ts, map[string]any{"cmd": "go test", "cwd": "home://src"})
	j := runOK(t, ts, p.PlanID)
	select {
	case <-fr.started:
	case <-time.After(5 * time.Second):
		t.Fatal("the runner never started")
	}
	if j = getJob(t, ts, j.JobID); j.State != wire.JobWorking || j.Phase != "running" {
		t.Fatalf("%s phase %q", j.State, j.Phase)
	}
	_, resp := rpc(t, ts.ctl, "", "reeve.jobs.cancel", map[string]any{"jobId": j.JobID}, nil)
	var done wire.Job
	if err := json.Unmarshal(okResult(t, resp), &done); err != nil || done.State != wire.JobCanceled || done.Phase != "" {
		t.Fatalf("%s phase %q (%v)", done.State, done.Phase, err)
	}
	var working bool
	for _, e := range events(t, ts, j.JobID) {
		if e.Kind == wire.EvJobPhase && strings.Contains(string(e.Payload), `"phase":"working"`) {
			working = true
		}
	}
	if !working {
		t.Fatal("the working phase is not an event")
	}
}

// Free text spells canceled with one l, like the job state; only the
// approval outcome keeps two.
func TestEventsCanceledByTheCallerSayCanceled(t *testing.T) {
	ts := newExecServer(t, onRisk(), &fakeRunner{}, time.Minute)
	if err := ts.s.opt.Jobs.PutJob(wire.Job{JobID: "j-idle", State: wire.JobWorking}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan *wire.Error, 1)
	go func() {
		_, e := ts.s.jobEvents(ctx, "j-idle", 0, 0, 5000)
		errc <- e
	}()
	cancel()
	select {
	case e := <-errc:
		if e == nil || e.Code != wire.CodeInternalError || e.Message != "the request was canceled" {
			t.Fatalf("%+v", e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a canceled events call did not return")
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

// A long poll the daemon itself ends (a self-update's or a rollback's
// restart) is named as that, in the answer and so in the rpc log line; a
// caller that went away stays "the request was canceled".
func TestJobEventsNamesTheDaemonsOwnStop(t *testing.T) {
	r := onRisk()
	r.Repos, r.CommandsAllow, r.ExecApproval = []string{"home://"}, []string{"echo *"}, "always"
	ts := newExecServer(t, r, &fakeRunner{}, time.Minute)
	stop := make(chan struct{})
	ts.s.opt.Stop = stop
	j := runOK(t, ts, prepareOK(t, ts, map[string]any{"cmd": "echo x", "cwd": "home://", "timeoutSec": 60}).PlanID)
	j = waitState(t, ts, j.JobID, wire.JobAuthRequired)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, e := ts.s.jobEvents(ctx, j.JobID, j.LastSeq, 0, 5000)
	if e == nil || e.Code != wire.CodeInternalError || e.Data.Reason != "internal_error" {
		t.Fatalf("a caller's cancel: %+v, want internal_error / the request was canceled", e)
	}
	close(stop)
	_, e = ts.s.jobEvents(ctx, j.JobID, j.LastSeq, 0, 5000)
	if e == nil || e.Code != wire.CodeInternalError || e.Data.Reason != "daemon_restarting" {
		t.Fatalf("the daemon's own stop: %+v, want internal_error / daemon_restarting", e)
	}
}
