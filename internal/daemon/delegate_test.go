package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// fakeRun is a started fake agent: Wait runs the adapter's script against
// the session and the sink the daemon handed Start.
type fakeRun struct {
	ctx     context.Context
	session agents.Session
	sink    agents.Sink
	script  func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error)
	cancels *atomic.Int32
}

func (r *fakeRun) Wait() (agents.Result, error) {
	if r.script == nil {
		return agents.Result{Message: "done"}, nil
	}
	return r.script(r.ctx, r.session, r.sink)
}

func (r *fakeRun) Cancel() { r.cancels.Add(1) }

// fakeAdapter is an agents.Adapter whose Start answers a scripted Run and
// remembers the sessions it was started with.
type fakeAdapter struct {
	name     string
	status   agents.Status
	script   func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error)
	startErr error
	mu       sync.Mutex
	sessions []agents.Session
	cancels  atomic.Int32
}

func (f *fakeAdapter) Name() string { return f.name }

func (f *fakeAdapter) Detect(context.Context) (agents.Status, error) { return f.status, nil }

func (f *fakeAdapter) Start(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Run, error) {
	f.mu.Lock()
	f.sessions = append(f.sessions, s)
	f.mu.Unlock()
	if f.startErr != nil {
		return nil, f.startErr
	}
	return &fakeRun{ctx: ctx, session: s, sink: sink, script: f.script, cancels: &f.cancels}, nil
}

func (f *fakeAdapter) last() agents.Session {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sessions) == 0 {
		return agents.Session{}
	}
	return f.sessions[len(f.sessions)-1]
}

func (f *fakeAdapter) started() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sessions)
}

// delegateRules allows the agents "fake" and "ghost" (never registered), the repositories under home://src
// and the daemon's own worktrees and artifacts under the test home, which
// is the data root too.
func delegateRules() policy.Rules {
	return policy.Rules{
		Repos:         []string{"home://src/*", "home://worktrees/*", "home://artifacts/*"},
		DelegateAllow: []string{"fake", "ghost"},
		MaxSec:        3600,
		Egress:        "ask",
		ExecApproval:  "on-risk",
	}
}

// newDelegateServer is a daemon with the job machinery, an audit chain and
// one agent adapter registered under x.s.opt.Agents (none when ad is nil).
func newDelegateServer(t *testing.T, res identity.Resolver, r policy.Rules, ad agents.Adapter, cfg func(*config.Config)) execSrv {
	t.Helper()
	ts := newServerWith(t, res)
	home := t.TempDir()
	t.Setenv("HOME", home)
	if runtime.GOOS == "windows" {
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
	c := config.Default()
	c.Node.Name = "win11-pro"
	if cfg != nil {
		cfg(c)
	}
	fr := &fakeRunner{}
	ts.s.opt.Config = c
	ts.s.opt.Jobs, ts.s.opt.Policy, ts.s.opt.Runner, ts.s.opt.Audit = store, policy.New(r), fr.run, aud
	reg := &agents.Registry{}
	if ad != nil {
		reg.Register(ad)
	}
	ts.s.opt.Agents = reg
	ts.s.opt.Home = home
	ts.s.opt.ApprovalWindow = time.Minute
	return execSrv{testSrv: ts, home: home, runner: fr}
}

// delegateRPC is reeve.delegate as the owner over the control face.
func delegateRPC(t *testing.T, h http.Handler, params map[string]any) wire.Job {
	t.Helper()
	_, resp := rpc(t, h, "", "reeve.delegate", params, nil)
	var j wire.Job
	if err := json.Unmarshal(okResult(t, resp), &j); err != nil {
		t.Fatal(err)
	}
	return j
}

// delegateFail is reeve.delegate when the call must be refused.
func delegateFail(t *testing.T, h http.Handler, params map[string]any) *wire.Error {
	t.Helper()
	_, resp := rpc(t, h, "", "reeve.delegate", params, nil)
	return wantError(t, resp, nil)
}

func realPath(t *testing.T, p string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

func requireGit(t *testing.T) {
	t.Helper()
	if _, err := osexec.LookPath("git"); err != nil {
		t.Fatalf("git is not on PATH: %v", err)
	}
}

func testGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := osexec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// initRepo makes a repository with one commit and answers its HEAD.
func initRepo(t *testing.T, path string) string {
	t.Helper()
	requireGit(t)
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	testGit(t, path, "-c", "init.defaultBranch=main", "init", "-q")
	if err := os.WriteFile(filepath.Join(path, "README.md"), []byte("base\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	testGit(t, path, "add", "-A")
	testGit(t, path, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "init")
	return strings.TrimSpace(testGit(t, path, "rev-parse", "HEAD"))
}

// terminalPhase is the job's last job.phase event.
func terminalPhase(t *testing.T, evs []wire.Event) wire.Event {
	t.Helper()
	for i := len(evs) - 1; i >= 0; i-- {
		if evs[i].Kind == wire.EvJobPhase {
			return evs[i]
		}
	}
	t.Fatal("no job.phase event")
	return wire.Event{}
}

type phaseSummary struct {
	Phase   string `json:"phase"`
	Reason  string `json:"reason"`
	Summary struct {
		Usage        *wire.Usage     `json:"usage"`
		Artifacts    []wire.Artifact `json:"artifacts"`
		Result       *wire.JobResult `json:"result"`
		FinalMessage string          `json:"finalMessage"`
	} `json:"summary"`
}

func decodePhase(t *testing.T, e wire.Event) phaseSummary {
	t.Helper()
	var ps phaseSummary
	if err := json.Unmarshal(e.Payload, &ps); err != nil {
		t.Fatalf("job.phase payload %s: %v", e.Payload, err)
	}
	return ps
}

func kindsOf(evs []wire.Event) []string {
	out := make([]string, 0, len(evs))
	for _, e := range evs {
		out = append(out, e.Kind)
	}
	return out
}

func artifactNames(evs []wire.Event) []string {
	var out []string
	for _, e := range evs {
		if e.Kind != wire.EvArtifactCreated {
			continue
		}
		var a wire.Artifact
		if err := json.Unmarshal(e.Payload, &a); err != nil {
			continue
		}
		out = append(out, a.Name)
	}
	return out
}

func sha256Of(t *testing.T, path string) (int64, string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return int64(len(b)), "sha256:" + hex.EncodeToString(sum[:])
}

// A delegate with a repository: the worktree is the repo at its HEAD, the
// agent's file comes back as changes.patch and as reeve's commit on top,
// the usage and the message are on the job, and the events tell the story
// in order with the summary on the terminal phase.
func TestDelegateHappyPathWithAGitRepo(t *testing.T) {
	fa := &fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	fa.script = func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error) {
		sink.Event(ctx, wire.EvAgentMessage, map[string]any{"text": "working"})
		if err := os.WriteFile(filepath.Join(s.Worktree, "hello.txt"), []byte("hello\n"), 0o600); err != nil {
			return agents.Result{}, err
		}
		return agents.Result{SessionID: "s-1", Message: "done", Usage: wire.Usage{InputTokens: 10, OutputTokens: 5}}, nil
	}
	ts := newDelegateServer(t, identity.Chain{}, delegateRules(), fa, nil)
	base := initRepo(t, filepath.Join(ts.home, "src", "api"))
	j := delegateRPC(t, ts.ctl, map[string]any{"task": "add a file", "agent": "fake", "repo": "home://src/api"})
	if j.Op != wire.OpDelegate || j.State != wire.JobWorking || j.Phase != phaseSyncing || j.Principal != "local" || j.Target != "win11-pro" || j.PlanID == "" || j.JobID == "" {
		t.Fatalf("job as answered %+v", j)
	}
	if j.Deadline.IsZero() || time.Until(j.Deadline) > time.Hour {
		t.Fatalf("deadline %s (durations.maxSec 3600)", j.Deadline)
	}
	j = waitTerminal(t, ts, j.JobID)
	if j.State != wire.JobCompleted || j.Phase != "" {
		t.Fatalf("state %s phase %q", j.State, j.Phase)
	}
	if j.Result == nil || j.Result.BaseCommit != base || j.Result.HeadCommit == "" || j.Result.HeadCommit == base {
		t.Fatalf("result %+v (base %s)", j.Result, base)
	}
	if j.SessionID != "s-1" || j.Result.FinalMessage != "done" || j.Usage == nil || j.Usage.InputTokens != 10 || j.Usage.OutputTokens != 5 {
		t.Fatalf("session %q result %+v usage %+v", j.SessionID, j.Result, j.Usage)
	}
	if j.Result.Diffstat == "" || !strings.Contains(j.Result.Diffstat, "hello.txt") {
		t.Fatalf("diffstat %q", j.Result.Diffstat)
	}
	// The session the adapter got: the worktree under the data root, named
	// after the repo and the job, the task, the ceiling.
	s := fa.last()
	want := filepath.Join(realPath(t, ts.home), "worktrees", "api-"+j.JobID)
	if filepath.Clean(s.Worktree) != filepath.Clean(want) {
		t.Fatalf("worktree %s, wanted %s", s.Worktree, want)
	}
	if s.Task != "add a file" || s.Resume != "" || s.Timeout != time.Hour || s.Profile != "" {
		t.Fatalf("session %+v", s)
	}
	if out := strings.TrimSpace(testGit(t, s.Worktree, "log", "-1", "--format=%an <%ae> %s")); out != "reeve <reeve@localhost> reeve "+j.JobID {
		t.Fatalf("head commit %q", out)
	}
	if out := testGit(t, s.Worktree, "rev-parse", "HEAD^"); strings.TrimSpace(out) != base {
		t.Fatalf("the commit is not on top of the base: parent %s", out)
	}
	// The patch is an artifact, named on the job by content.
	patchPath := filepath.Join(ts.home, "artifacts", j.JobID, changesPatch)
	patch, err := os.ReadFile(patchPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(patch), "diff --git a/hello.txt") || !strings.Contains(string(patch), "+hello") {
		t.Fatalf("patch %s", patch)
	}
	if fi, _ := os.Stat(patchPath); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("patch mode %v", fi.Mode())
	}
	size, sum := sha256Of(t, patchPath)
	if len(j.Artifacts) != 1 || j.Artifacts[0].Name != changesPatch || j.Artifacts[0].Size != size || j.Artifacts[0].SHA256 != sum {
		t.Fatalf("artifacts %+v (patch %d %s)", j.Artifacts, size, sum)
	}
	// Events, in order, with the summary on the terminal phase.
	evs := events(t, ts, j.JobID)
	kinds := kindsOf(evs)
	wantKinds := []string{wire.EvJobPhase, wire.EvJobPhase, wire.EvAgentMessage, wire.EvJobPhase, wire.EvArtifactCreated, wire.EvUsageReport, wire.EvJobPhase}
	if strings.Join(kinds, "|") != strings.Join(wantKinds, "|") {
		t.Fatalf("kinds %v", kinds)
	}
	var phases []string
	for _, e := range evs {
		if e.Kind == wire.EvJobPhase {
			phases = append(phases, decodePhase(t, e).Phase)
		}
	}
	if strings.Join(phases, ",") != "syncing,running,finalizing,completed" {
		t.Fatalf("phases %v", phases)
	}
	var usage wire.Usage
	if err := json.Unmarshal(evs[5].Payload, &usage); err != nil || usage.InputTokens != 10 || usage.OutputTokens != 5 {
		t.Fatalf("usage.report %s (%v)", evs[5].Payload, err)
	}
	ps := decodePhase(t, terminalPhase(t, evs))
	if ps.Phase != wire.JobCompleted || ps.Reason != "" {
		t.Fatalf("terminal phase %+v", ps)
	}
	if ps.Summary.Usage == nil || ps.Summary.Usage.InputTokens != 10 || ps.Summary.Result == nil || ps.Summary.Result.HeadCommit != j.Result.HeadCommit || ps.Summary.FinalMessage != "done" || len(ps.Summary.Artifacts) != 1 {
		t.Fatalf("summary %+v", ps.Summary)
	}
	// jobs.get answers the job.
	if got := getJob(t, ts, j.JobID); got.State != wire.JobCompleted || got.Result == nil || got.Result.HeadCommit != j.Result.HeadCommit {
		t.Fatalf("jobs.get %+v", got)
	}
	// The decision is in the audit chain under op delegate, without the task.
	rows := auditRows(t, ts.home)
	if len(rows) != 1 || rows[0].Kind != "decision" || rows[0].Op != wire.OpDelegate || rows[0].Outcome != "allowed" || strings.Contains(rows[0].Detail, "add a file") {
		t.Fatalf("audit rows %+v", rows)
	}
}

// The agent's name defaults to the configured delegate default.
func TestDelegateAgentDefaultsToTheConfiguredDefault(t *testing.T) {
	fa := &fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newDelegateServer(t, identity.Chain{}, delegateRules(), fa, func(c *config.Config) { c.Policy.Delegate.Default = "fake" })
	j := waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "hi"}).JobID)
	if j.State != wire.JobCompleted {
		t.Fatalf("%s", j.State)
	}
	sp, ok, _ := ts.s.opt.Jobs.Plan(j.PlanID)
	if !ok || sp.Plan.Delegate == nil || sp.Plan.Delegate.Agent != "fake" || sp.Plan.Delegate.Task != "hi" {
		t.Fatalf("stored plan %+v", sp.Plan)
	}
}

// Without a repository the worktree is an empty directory; the declared
// outputs are copied under artifacts/<job>/outputs/ with their relative
// paths and announced, a secret-looking name is left out with a log line.
func TestDelegateCopiesDeclaredOutputsAndLeavesSecrets(t *testing.T) {
	fa := &fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	fa.script = func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error) {
		if entries, _ := os.ReadDir(s.Worktree); len(entries) != 0 {
			return agents.Result{}, fmt.Errorf("the scratch worktree is not empty: %d entries", len(entries))
		}
		for rel, body := range map[string]string{"report.md": "# report\n", "sub/x.json": "{\"x\":1}\n", ".env": "TOKEN=nope\n"} {
			p := filepath.Join(s.Worktree, outputsDir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				return agents.Result{}, err
			}
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				return agents.Result{}, err
			}
		}
		return agents.Result{Message: "ok"}, nil
	}
	ts := newDelegateServer(t, identity.Chain{}, delegateRules(), fa, nil)
	j := waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "write a report", "agent": "fake"}).JobID)
	if j.State != wire.JobCompleted {
		t.Fatalf("%s %+v", j.State, j.Result)
	}
	if j.Result == nil || j.Result.BaseCommit != "" || j.Result.HeadCommit != "" || j.Result.Diffstat != "" {
		t.Fatalf("a scratch job carries commits: %+v", j.Result)
	}
	s := fa.last()
	if want := filepath.Join(realPath(t, ts.home), "worktrees", j.JobID); filepath.Clean(s.Worktree) != filepath.Clean(want) {
		t.Fatalf("worktree %s, wanted %s", s.Worktree, want)
	}
	dir := filepath.Join(ts.home, "artifacts", j.JobID)
	if b, err := os.ReadFile(filepath.Join(dir, outputsDir, "report.md")); err != nil || string(b) != "# report\n" {
		t.Fatalf("report.md %q %v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, outputsDir, "sub", "x.json")); err != nil || string(b) != "{\"x\":1}\n" {
		t.Fatalf("sub/x.json %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(dir, outputsDir, ".env")); !os.IsNotExist(err) {
		t.Fatalf("the secret was copied (%v)", err)
	}
	evs := events(t, ts, j.JobID)
	if names := strings.Join(artifactNames(evs), ","); names != "outputs/report.md,outputs/sub/x.json" {
		t.Fatalf("artifact.created %s", names)
	}
	secretLine := false
	for _, e := range evs {
		if e.Kind == wire.EvLogLine && strings.Contains(string(e.Payload), ".env") {
			secretLine = true
		}
	}
	if !secretLine {
		t.Fatal("no log line names the left-out secret")
	}
	if len(j.Artifacts) != 2 || j.Artifacts[0].Name != "outputs/report.md" || j.Artifacts[1].Name != "outputs/sub/x.json" {
		t.Fatalf("artifacts %+v", j.Artifacts)
	}
	if size, sum := sha256Of(t, filepath.Join(dir, outputsDir, "sub", "x.json")); j.Artifacts[1].Size != size || j.Artifacts[1].SHA256 != sum {
		t.Fatalf("sub/x.json artifact %+v (file %d %s)", j.Artifacts[1], size, sum)
	}
}

// The agent's permission request pauses the job in auth-required with its
// phase unchanged; an offered option decides it and reaches the adapter;
// a cancel while pending ends the request as an exec's cancel does.
func TestDelegateApprovalRoundTrip(t *testing.T) {
	outcomes := make(chan wire.ApprovalOutcome, 1)
	errs := make(chan error, 1)
	fa := &fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ask := func(ctx context.Context, sink agents.Sink) (agents.Result, error) {
		out, err := sink.RequestApproval(ctx, wire.ApprovalRequest{
			Kind: policy.KindCommand, Title: "run tests", Description: "go test ./...",
			Options: []wire.ApprovalOption{{OptionID: "allow-once", Name: "Allow once", Kind: wire.ApprovalKindAllowOnce}, {OptionID: "reject-once", Name: "Reject", Kind: wire.ApprovalKindRejectOnce}},
		})
		if err != nil {
			errs <- err
			return agents.Result{}, err
		}
		outcomes <- out
		return agents.Result{Message: "done"}, nil
	}
	fa.script = func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error) {
		return ask(ctx, sink)
	}
	ts := newDelegateServer(t, identity.Chain{}, delegateRules(), fa, nil)
	j := delegateRPC(t, ts.ctl, map[string]any{"task": "run the tests", "agent": "fake"})
	j = waitState(t, ts, j.JobID, wire.JobAuthRequired)
	if j.Phase != phaseRunning {
		t.Fatalf("a job paused for a human carries phase %q", j.Phase)
	}
	evs := events(t, ts, j.JobID)
	var req wire.ApprovalRequest
	found := false
	for _, e := range evs {
		if e.Kind == wire.EvApprovalRequested {
			if err := json.Unmarshal(e.Payload, &req); err != nil {
				t.Fatal(err)
			}
			found = true
		}
	}
	if !found || req.RequestID == "" || req.Kind != policy.KindCommand || req.PlanID != j.PlanID || req.Title != "run tests" {
		t.Fatalf("approval.requested %+v (found %v)", req, found)
	}
	_, resp := rpc(t, ts.ctl, "", "reeve.approvals.decide", map[string]any{"jobId": j.JobID, "requestId": req.RequestID, "outcome": wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow-once"}}, nil)
	if resp.Error != nil {
		t.Fatalf("decide: %+v", resp.Error)
	}
	select {
	case out := <-outcomes:
		if out.Outcome != wire.ApprovalSelected || out.OptionID != "allow-once" {
			t.Fatalf("the adapter got %+v", out)
		}
	case err := <-errs:
		t.Fatalf("RequestApproval: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("the adapter was not answered")
	}
	if j = waitTerminal(t, ts, j.JobID); j.State != wire.JobCompleted {
		t.Fatalf("after allow: %s", j.State)
	}
	// Working came back between the pause and the end: the terminal event
	// is the last one and the request's resolution is before it.
	kinds := kindsOf(events(t, ts, j.JobID))
	if strings.Join(kinds, "|") != strings.Join([]string{wire.EvJobPhase, wire.EvJobPhase, wire.EvApprovalRequested, wire.EvApprovalResolved, wire.EvJobPhase, wire.EvUsageReport, wire.EvJobPhase}, "|") {
		t.Fatalf("kinds %v", kinds)
	}
	var outcomes2 []string
	for _, row := range auditRows(t, ts.home) {
		if row.Kind == "approval" {
			if row.Op != wire.OpDelegate {
				t.Fatalf("approval audit row op %q", row.Op)
			}
			outcomes2 = append(outcomes2, row.Outcome)
		}
	}
	if strings.Join(outcomes2, ",") != "requested,allow_once" {
		t.Fatalf("approval audit rows %v", outcomes2)
	}
	// A cancel while the request is pending: the adapter's call returns an
	// error and the request is resolved as canceled.
	fa.script = func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error) {
		return ask(ctx, sink)
	}
	j2 := delegateRPC(t, ts.ctl, map[string]any{"task": "again", "agent": "fake"})
	j2 = waitState(t, ts, j2.JobID, wire.JobAuthRequired)
	_, resp = rpc(t, ts.ctl, "", "reeve.jobs.cancel", map[string]any{"jobId": j2.JobID}, nil)
	okResult(t, resp)
	if j2 = waitTerminal(t, ts, j2.JobID); j2.State != wire.JobCanceled {
		t.Fatalf("after cancel: %s", j2.State)
	}
	select {
	case err := <-errs:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("RequestApproval answered %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RequestApproval did not return")
	}
	resolved := false
	for _, e := range events(t, ts, j2.JobID) {
		if e.Kind == wire.EvApprovalResolved && strings.Contains(string(e.Payload), `"kind":"canceled"`) && strings.Contains(string(e.Payload), `"outcome":"cancelled"`) {
			resolved = true
		}
	}
	if !resolved {
		t.Fatal("the pending request was not resolved as cancelled")
	}
	if fa.cancels.Load() != 1 {
		t.Fatalf("Cancel called %d times", fa.cancels.Load())
	}

	// A human's cancelled outcome calls the whole thing off (PROTOCOL
	// section 6): the adapter is answered cancelled, the run's context
	// ends and the job is canceled.
	fa.script = func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error) {
		return ask(ctx, sink)
	}
	j3 := delegateRPC(t, ts.ctl, map[string]any{"task": "once more", "agent": "fake"})
	j3 = waitState(t, ts, j3.JobID, wire.JobAuthRequired)
	for _, e := range events(t, ts, j3.JobID) {
		if e.Kind == wire.EvApprovalRequested {
			if err := json.Unmarshal(e.Payload, &req); err != nil {
				t.Fatal(err)
			}
		}
	}
	_, resp = rpc(t, ts.ctl, "", "reeve.approvals.decide", map[string]any{"jobId": j3.JobID, "requestId": req.RequestID, "outcome": wire.ApprovalOutcome{Outcome: wire.ApprovalCancelled}}, nil)
	if resp.Error != nil {
		t.Fatalf("decide cancelled: %+v", resp.Error)
	}
	select {
	case out := <-outcomes:
		if out.Outcome != wire.ApprovalCancelled {
			t.Fatalf("the adapter got %+v", out)
		}
	case err := <-errs:
		t.Fatalf("RequestApproval: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("the adapter was not answered")
	}
	if j3 = waitTerminal(t, ts, j3.JobID); j3.State != wire.JobCanceled {
		t.Fatalf("after a cancelled outcome: %s", j3.State)
	}
	if fa.cancels.Load() != 2 {
		t.Fatalf("Cancel called %d times", fa.cancels.Load())
	}
}

// jobs.cancel while the agent runs cancels the run: the adapter's Cancel is
// called and the job is canceled without a finalizing phase.
func TestDelegateCancelCancelsTheRun(t *testing.T) {
	started := make(chan struct{}, 4)
	fa := &fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	fa.script = func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error) {
		started <- struct{}{}
		<-ctx.Done()
		return agents.Result{}, ctx.Err()
	}
	ts := newDelegateServer(t, identity.Chain{}, delegateRules(), fa, nil)
	j := delegateRPC(t, ts.ctl, map[string]any{"task": "forever", "agent": "fake"})
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the agent never started")
	}
	_, resp := rpc(t, ts.ctl, "", "reeve.jobs.cancel", map[string]any{"jobId": j.JobID}, nil)
	var canceled wire.Job
	if err := json.Unmarshal(okResult(t, resp), &canceled); err != nil || canceled.State != wire.JobCanceled {
		t.Fatalf("cancel answered %s (%v)", canceled.State, err)
	}
	if j = waitTerminal(t, ts, j.JobID); j.State != wire.JobCanceled || j.Phase != "" {
		t.Fatalf("%s phase %q", j.State, j.Phase)
	}
	if fa.cancels.Load() != 1 {
		t.Fatalf("Cancel called %d times", fa.cancels.Load())
	}
	evs := events(t, ts, j.JobID)
	if kinds := kindsOf(evs); strings.Join(kinds, "|") != strings.Join([]string{wire.EvJobPhase, wire.EvJobPhase, wire.EvUsageReport, wire.EvJobPhase}, "|") {
		t.Fatalf("kinds %v", kinds)
	}
	if ps := decodePhase(t, terminalPhase(t, evs)); ps.Phase != wire.JobCanceled || ps.Reason != reasonCanceled {
		t.Fatalf("terminal phase %+v", ps)
	}
}

// timeoutSec bounds the run: the job fails with reason timeout and the
// adapter's session carried the ceiling.
func TestDelegateTimeoutEndsTheJobFailed(t *testing.T) {
	fa := &fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	fa.script = func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error) {
		<-ctx.Done()
		return agents.Result{}, ctx.Err()
	}
	ts := newDelegateServer(t, identity.Chain{}, delegateRules(), fa, nil)
	j := delegateRPC(t, ts.ctl, map[string]any{"task": "sleep", "agent": "fake", "timeoutSec": 1})
	began := time.Now()
	j = waitTerminal(t, ts, j.JobID)
	if j.State != wire.JobFailed {
		t.Fatalf("%s", j.State)
	}
	if d := time.Since(began); d > 5*time.Second {
		t.Fatalf("the ceiling took %v", d)
	}
	if s := fa.last(); s.Timeout != time.Second {
		t.Fatalf("session timeout %v", s.Timeout)
	}
	if ps := decodePhase(t, terminalPhase(t, events(t, ts, j.JobID))); ps.Phase != wire.JobFailed || ps.Reason != reasonTimeout {
		t.Fatalf("terminal phase %+v", ps)
	}
	if fa.cancels.Load() != 1 {
		t.Fatalf("Cancel called %d times", fa.cancels.Load())
	}
	// No timeoutSec under a policy with no maxSec: the default ceiling
	// still bounds the run (PROTOCOL section 14).
	old := defaultDelegateCeiling
	defaultDelegateCeiling = time.Second
	t.Cleanup(func() { defaultDelegateCeiling = old })
	rules := delegateRules()
	rules.MaxSec = 0
	ts2 := newDelegateServer(t, identity.Chain{}, rules, fa, nil)
	j = waitTerminal(t, ts2, delegateRPC(t, ts2.ctl, map[string]any{"task": "sleep", "agent": "fake"}).JobID)
	if j.State != wire.JobFailed {
		t.Fatalf("with the default ceiling: %s", j.State)
	}
	if fa.last().Timeout != time.Second || j.Deadline.IsZero() {
		t.Fatalf("session timeout %v, deadline %v", fa.last().Timeout, j.Deadline)
	}
	if ps := decodePhase(t, terminalPhase(t, events(t, ts2, j.JobID))); ps.Phase != wire.JobFailed || ps.Reason != reasonTimeout {
		t.Fatalf("terminal phase %+v", ps)
	}
}

// Every refusal before a job exists, and the two that end one.
func TestDelegateRefusals(t *testing.T) {
	fa := &fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newDelegateServer(t, identity.Chain{}, delegateRules(), fa, nil)
	cases := []struct {
		name, code, reason, rule, detail, has string
		params                                map[string]any
	}{
		{name: "empty task", code: "invalid_params", detail: "task", params: map[string]any{"task": "  "}},
		{name: "task over 256 KiB", code: "invalid_params", detail: "task", params: map[string]any{"task": strings.Repeat("a", taskMax+1)}},
		{name: "negative timeout", code: "invalid_params", detail: "timeoutSec", params: map[string]any{"task": "x", "agent": "fake", "timeoutSec": -1}},
		{name: "agent not in delegate.allow", code: "policy_denied", rule: "delegate.allow", params: map[string]any{"task": "x", "agent": "codex"}},
		{name: "repo outside repos.allow", code: "policy_denied", rule: "repos.allow", params: map[string]any{"task": "x", "agent": "fake", "repo": "home://private"}},
		{name: "unknown agent", code: "invalid_params", detail: "agent", has: "not installed", params: map[string]any{"task": "x", "agent": "ghost"}},
		{name: "profile", code: "invalid_params", reason: "profile_unknown", detail: "profile", params: map[string]any{"task": "x", "agent": "fake", "profile": "gateway"}},
		{name: "sync wip", code: "invalid_params", detail: "sync", has: "bundle", params: map[string]any{"task": "x", "agent": "fake", "sync": "wip"}},
		{name: "sync head", code: "invalid_params", detail: "sync", has: "bundle", params: map[string]any{"task": "x", "agent": "fake", "sync": "head"}},
	}
	for _, c := range cases {
		e := delegateFail(t, ts.ctl, c.params)
		if e == nil {
			t.Fatalf("%s: answered a job", c.name)
		}
		if c.code == "policy_denied" {
			if e.Code != wire.CodePolicyDenied || e.Data.Reason != "policy_denied" || e.Data.Rule != c.rule {
				t.Fatalf("%s: %+v", c.name, e)
			}
			continue
		}
		if e.Code != wire.CodeInvalidParams || (c.reason == "" && e.Data.Reason != "invalid_params") || (c.reason != "" && e.Data.Reason != c.reason) || (c.detail != "" && e.Data.Detail != c.detail) || (c.has != "" && !strings.Contains(e.Message, c.has)) {
			t.Fatalf("%s: %+v", c.name, e)
		}
	}
	if e := delegateFail(t, ts.ctl, map[string]any{"task": "x", "agent": "fake", "target": "other"}); e == nil || e.Code != wire.CodeTargetUnavailable || !strings.Contains(e.Message, "win11-pro") {
		t.Fatalf("other target: %+v", e)
	}
	// No job was stored and no agent started; the two policy denials are
	// audit rows under op delegate, and a malformed param is not a decision.
	if js, _ := ts.s.opt.Jobs.Jobs(""); len(js) != 0 {
		t.Fatalf("jobs %v", js)
	}
	if fa.started() != 0 {
		t.Fatal("an agent started for a refused job")
	}
	var denied, allowed []string
	for _, row := range auditRows(t, ts.home) {
		if row.Kind != "decision" || row.Op != wire.OpDelegate {
			t.Fatalf("audit row %+v", row)
		}
		if row.Outcome == "denied" {
			denied = append(denied, row.Rule)
		} else {
			allowed = append(allowed, row.Detail)
		}
	}
	// The unknown agent passed the policy (it is listed) and was refused
	// at the registry, and the profile and sync refusals come after the
	// policy and the agent: each left its allowed decision on the chain.
	if strings.Join(denied, ",") != "delegate.allow,repos.allow" || strings.Join(allowed, ",") != "agent ghost,agent fake,agent fake,agent fake" {
		t.Fatalf("denied %v allowed %v", denied, allowed)
	}
	// A paired principal without the delegate surface gets the surface
	// refusal exec answers, unaudited as exec leaves it, and nothing stored.
	paired := newDelegateServer(t, pairResolver{}, delegateRules(), fa, nil)
	e := delegateFail(t, paired.h, map[string]any{"task": "x", "agent": "fake"})
	if e == nil || e.Code != wire.CodePolicyDenied || e.Data.Reason != "surface.exec" || !strings.Contains(e.Message, "delegate") {
		t.Fatalf("surface: %+v", e)
	}
	if js, _ := paired.s.opt.Jobs.Jobs(""); len(js) != 0 || len(auditRows(t, paired.home)) != 0 {
		t.Fatal("the surface refusal stored something")
	}
	// With the surface, the same principal delegates.
	granted := newDelegateServer(t, surfaceResolver{subject: "pair:ed19:aaaa", surfaces: []string{policy.SurfaceDelegate}}, delegateRules(), fa, nil)
	j := delegateRPC(t, granted.h, map[string]any{"task": "x", "agent": "fake"})
	if j = waitTerminal(t, granted, j.JobID); j.State != wire.JobCompleted || j.Principal != "pair:ed19:aaaa" {
		t.Fatalf("granted: %s principal %q", j.State, j.Principal)
	}
	// An agent Detect finds uninstalled is the unknown-agent answer.
	uninstalled := newDelegateServer(t, identity.Chain{}, delegateRules(), &fakeAdapter{name: "fake", status: agents.Status{Installed: false}}, nil)
	if e := delegateFail(t, uninstalled.ctl, map[string]any{"task": "x", "agent": "fake"}); e == nil || e.Code != wire.CodeInvalidParams || e.Data.Detail != "agent" || !strings.Contains(e.Message, "not installed") {
		t.Fatalf("uninstalled: %+v", e)
	}
	// No registry at all: no agent is installed on this target.
	bare := newDelegateServer(t, identity.Chain{}, delegateRules(), nil, nil)
	if e := delegateFail(t, bare.ctl, map[string]any{"task": "x", "agent": "fake"}); e == nil || e.Code != wire.CodeInvalidParams || e.Data.Detail != "agent" {
		t.Fatalf("no registry: %+v", e)
	}
	// Installed but not logged in: the job is created and fails with the
	// vendor's hint in a log line.
	hint := "run `fake login` at https://example.test/code"
	login := newDelegateServer(t, identity.Chain{}, delegateRules(), &fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthLoginRequired, Detail: hint}}, nil)
	j = delegateRPC(t, login.ctl, map[string]any{"task": "x", "agent": "fake"})
	if j.State != wire.JobWorking {
		t.Fatalf("login-required answered %s", j.State)
	}
	if j = waitTerminal(t, login, j.JobID); j.State != wire.JobFailed {
		t.Fatalf("login-required: %s", j.State)
	}
	evs := events(t, login, j.JobID)
	if ps := decodePhase(t, terminalPhase(t, evs)); ps.Phase != wire.JobFailed || ps.Reason != reasonAuth {
		t.Fatalf("terminal phase %+v", ps)
	}
	hinted := false
	for _, e := range evs {
		if e.Kind == wire.EvLogLine && strings.Contains(string(e.Payload), hint) {
			hinted = true
		}
	}
	if !hinted {
		t.Fatalf("no log line carries the hint: %+v", evs)
	}
	// A repository that is not a git work tree fails in syncing.
	j = delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "fake", "repo": "home://src"})
	if j = waitTerminal(t, ts, j.JobID); j.State != wire.JobFailed {
		t.Fatalf("not a repo: %s", j.State)
	}
	evs = events(t, ts, j.JobID)
	if ps := decodePhase(t, terminalPhase(t, evs)); ps.Phase != wire.JobFailed || ps.Reason != reasonWorktree {
		t.Fatalf("terminal phase %+v", ps)
	}
	if kinds := kindsOf(evs); strings.Join(kinds, "|") != strings.Join([]string{wire.EvJobPhase, wire.EvLogLine, wire.EvJobPhase}, "|") {
		t.Fatalf("kinds %v", kinds)
	}
	if !strings.Contains(string(evs[1].Payload), "not a git work tree") {
		t.Fatalf("log line %s", evs[1].Payload)
	}
	if _, err := os.Stat(filepath.Join(realPath(t, ts.home), "worktrees")); !os.IsNotExist(err) {
		t.Fatalf("a failed worktree left something behind (%v)", err)
	}
}

// An adapter that cannot start fails the job with reason start; one whose
// Wait fails with a protocol error fails with that class, after the
// worktree was still finalized.
func TestDelegateStartAndWaitFailures(t *testing.T) {
	fa := &fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthReady}, startErr: errors.New("spawn: no such file")}
	ts := newDelegateServer(t, identity.Chain{}, delegateRules(), fa, nil)
	j := waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "fake"}).JobID)
	if j.State != wire.JobFailed {
		t.Fatalf("%s", j.State)
	}
	evs := events(t, ts, j.JobID)
	if ps := decodePhase(t, terminalPhase(t, evs)); ps.Phase != wire.JobFailed || ps.Reason != reasonStart {
		t.Fatalf("terminal phase %+v", ps)
	}
	if !strings.Contains(string(evs[2].Payload), "no such file") {
		t.Fatalf("log line %s", evs[2].Payload)
	}
	// A protocol error from Wait: the job fails with the class, and the
	// outputs the agent wrote before are still collected.
	fa.startErr = nil
	fa.script = func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error) {
		if err := os.MkdirAll(filepath.Join(s.Worktree, outputsDir), 0o755); err != nil {
			return agents.Result{}, err
		}
		if err := os.WriteFile(filepath.Join(s.Worktree, outputsDir, "partial.txt"), []byte("partial\n"), 0o600); err != nil {
			return agents.Result{}, err
		}
		return agents.Result{Message: "half"}, errors.New("app-server: unknown method response")
	}
	j = waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "fake"}).JobID)
	if j.State != wire.JobFailed || j.Result == nil || j.Result.FinalMessage != "half" || len(j.Artifacts) != 1 {
		t.Fatalf("%s result %+v artifacts %+v", j.State, j.Result, j.Artifacts)
	}
	if ps := decodePhase(t, terminalPhase(t, events(t, ts, j.JobID))); ps.Phase != wire.JobFailed || ps.Reason != reasonProtocol || ps.Summary.FinalMessage != "half" {
		t.Fatalf("terminal phase %+v", ps)
	}
	// A turn the agent could not finish is the agent's failure, named so,
	// and the message and usage it produced stay on the job.
	fa.script = func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error) {
		return agents.Result{SessionID: "sess-9", Message: "I could not", Usage: wire.Usage{InputTokens: 7}}, &agents.TurnError{Agent: "fake", Status: "failed", Message: "quota exceeded"}
	}
	j = waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "fake"}).JobID)
	if j.State != wire.JobFailed || j.SessionID != "sess-9" || j.Result == nil || j.Result.FinalMessage != "I could not" || j.Usage == nil || j.Usage.InputTokens != 7 {
		t.Fatalf("%s session %q result %+v usage %+v", j.State, j.SessionID, j.Result, j.Usage)
	}
	if ps := decodePhase(t, terminalPhase(t, events(t, ts, j.JobID))); ps.Phase != wire.JobFailed || ps.Reason != reasonAgent || ps.Summary.FinalMessage != "I could not" {
		t.Fatalf("terminal phase %+v", ps)
	}
	var logged bool
	for _, e := range events(t, ts, j.JobID) {
		logged = logged || (e.Kind == wire.EvLogLine && strings.Contains(string(e.Payload), "quota exceeded"))
	}
	if !logged {
		t.Fatalf("the turn's message is not in the log: %s", strings.Join(kindsOf(events(t, ts, j.JobID)), ","))
	}
	// A turn the orchestrator stopped is a cancel, with what it made.
	fa.script = func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error) {
		return agents.Result{Message: "stopped midway"}, &agents.TurnError{Agent: "fake", Status: "interrupted"}
	}
	j = waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "fake"}).JobID)
	if j.State != wire.JobCanceled || j.Result == nil || j.Result.FinalMessage != "stopped midway" {
		t.Fatalf("%s result %+v", j.State, j.Result)
	}
	if ps := decodePhase(t, terminalPhase(t, events(t, ts, j.JobID))); ps.Phase != wire.JobCanceled || ps.Reason != reasonCanceled {
		t.Fatalf("terminal phase %+v", ps)
	}
}

// The delegate half of the MCP face runs the RPC in process and answers
// the job; a refusal comes back as the wire error.
func TestMCPBackendDelegateRunsTheRPCInProcess(t *testing.T) {
	fa := &fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newDelegateServer(t, identity.Chain{}, delegateRules(), fa, nil)
	backend, ok := ts.s.backend().(mcpface.DelegateBackend)
	if !ok {
		t.Fatal("the backend offers no delegate")
	}
	j, err := backend.Delegate(context.Background(), identity.Owner, mcpface.DelegateRequest{Task: "hi", Agent: "fake"})
	if err != nil {
		t.Fatal(err)
	}
	if j.Op != wire.OpDelegate || j.State != wire.JobWorking || j.Phase != phaseSyncing {
		t.Fatalf("job %+v", j)
	}
	if j = waitTerminal(t, ts, j.JobID); j.State != wire.JobCompleted {
		t.Fatalf("%s", j.State)
	}
	if _, err := backend.Delegate(context.Background(), identity.Owner, mcpface.DelegateRequest{Task: "hi", Agent: "fake", Profile: "gateway"}); err == nil {
		t.Fatal("a profile went through")
	} else {
		var we *wire.Error
		if !errors.As(err, &we) || we.Code != wire.CodeInvalidParams || we.Data.Reason != "profile_unknown" {
			t.Fatalf("%v", err)
		}
	}
}

// A delegate job's artifacts are reachable as a pull's are: through
// reeve.resources.list and reeve.transfer.pull by job id.
func TestDelegateArtifactsAreReachableThroughResourcesAndPull(t *testing.T) {
	fa := &fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	fa.script = func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error) {
		if err := os.WriteFile(filepath.Join(s.Worktree, "out.txt"), []byte("out\n"), 0o600); err != nil {
			return agents.Result{}, err
		}
		return agents.Result{Message: "done"}, nil
	}
	ts := newDelegateServer(t, identity.Chain{}, delegateRules(), fa, nil)
	initRepo(t, filepath.Join(ts.home, "src", "api"))
	j := waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "fake", "repo": "home://src/api"}).JobID)
	if j.State != wire.JobCompleted {
		t.Fatalf("%s", j.State)
	}
	list, e := listRPC(t, ts.ctl, j.JobID)
	if e != nil || len(list.Jobs) != 1 || len(list.Jobs[0].Artifacts) != 1 || list.Jobs[0].Artifacts[0].Name != changesPatch {
		t.Fatalf("resources.list %+v %+v", list, e)
	}
	rec, resp := rpc(t, ts.ctl, "", "reeve.transfer.pull", map[string]any{"jobId": j.JobID, "glob": "**/*"}, nil)
	if resp.Error != nil || rec.Code != http.StatusOK {
		t.Fatalf("pull: %+v %d", resp.Error, rec.Code)
	}
	var pull struct {
		TxID     string `json:"txId"`
		Manifest struct {
			Files []struct {
				Path   string `json:"path"`
				SHA256 string `json:"sha256"`
			} `json:"files"`
		} `json:"manifest"`
		URLs []map[string]any `json:"urls"`
	}
	if err := json.Unmarshal(okResult(t, resp), &pull); err != nil {
		t.Fatal(err)
	}
	if pull.TxID == "" || len(pull.Manifest.Files) != 1 || pull.Manifest.Files[0].Path != changesPatch || pull.Manifest.Files[0].SHA256 != j.Artifacts[0].SHA256 || len(pull.URLs) != 1 {
		t.Fatalf("pull %+v", pull)
	}
}
