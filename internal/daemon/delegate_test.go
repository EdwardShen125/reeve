package daemon

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"slices"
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
	"github.com/EdwardShen125/reeve/internal/secrets"
	"github.com/EdwardShen125/reeve/internal/transfer"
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

func (f *fakeAdapter) Detect(context.Context, agents.Env) (agents.Status, error) {
	return f.status, nil
}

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
	// after the repo and the job, the task; no ceiling of its own — the
	// run's context is the ceiling, which the daemon can stop while a
	// permission request waits (PROTOCOL 8.2).
	s := fa.last()
	want := filepath.Join(realPath(t, ts.home), "worktrees", "api-"+j.JobID)
	if filepath.Clean(s.Worktree) != filepath.Clean(want) {
		t.Fatalf("worktree %s, wanted %s", s.Worktree, want)
	}
	if s.Task != "add a file" || s.Resume != "" || s.Timeout != 0 || s.Profile != "" {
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

// An adapter's note on the agent's version is the job's first log line,
// right after the syncing phase and before any turn: the audit of what
// ran against what. A job whose adapter notes nothing has no such line.
func TestDelegateLogsTheAdaptersNoteFirst(t *testing.T) {
	note := "codex-cli 0.180.0 is newer than the adapter's verified 0.179.0; delegate runs"
	fa := &fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthReady, Note: note}}
	fa.script = func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error) {
		return agents.Result{Message: "done"}, nil
	}
	ts := newDelegateServer(t, identity.Chain{}, delegateRules(), fa, nil)
	j := delegateRPC(t, ts.ctl, map[string]any{"task": "anything", "agent": "fake"})
	j = waitTerminal(t, ts, j.JobID)
	if j.State != wire.JobCompleted {
		t.Fatalf("state %s phase %q", j.State, j.Phase)
	}
	evs := events(t, ts, j.JobID)
	kinds := kindsOf(evs)
	if len(kinds) < 2 || kinds[0] != wire.EvJobPhase || kinds[1] != wire.EvLogLine {
		t.Fatalf("kinds %v", kinds)
	}
	var line struct {
		Line string `json:"line"`
	}
	if err := json.Unmarshal(evs[1].Payload, &line); err != nil || line.Line != "agent fake: "+note {
		t.Fatalf("log line %s (%v)", evs[1].Payload, err)
	}
	// Without a note, the first event after syncing is the run's own.
	fa.status = agents.Status{Installed: true, Auth: agents.AuthReady}
	fa.script = func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error) {
		return agents.Result{Message: "done"}, nil
	}
	j = waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "anything", "agent": "fake"}).JobID)
	for _, e := range events(t, ts, j.JobID) {
		if e.Kind == wire.EvLogLine {
			t.Fatalf("a job with no note logged a line: %s", e.Payload)
		}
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

// timeoutSec bounds the run: the job fails with reason timeout, and the
// ceiling is the run's context, not a bound of the adapter's own (the
// daemon stops it while a permission request waits).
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
	if s := fa.last(); s.Timeout != 0 {
		t.Fatalf("session timeout %v, want none: the context is the ceiling", s.Timeout)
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
	if fa.last().Timeout != 0 || j.Deadline.IsZero() {
		t.Fatalf("session timeout %v, deadline %v", fa.last().Timeout, j.Deadline)
	}
	if ps := decodePhase(t, terminalPhase(t, events(t, ts2, j.JobID))); ps.Phase != wire.JobFailed || ps.Reason != reasonTimeout {
		t.Fatalf("terminal phase %+v", ps)
	}
}

// The ceiling is the agent's time, not the human's: a permission request
// that waits longer than the whole timeoutSec does not end the job, the
// job's deadline moves by the wait, and once answered the clock goes on
// from where it stopped.
func TestDelegateCeilingStopsWhileARequestWaits(t *testing.T) {
	fa := &fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	fa.script = func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error) {
		if _, err := sink.RequestApproval(ctx, wire.ApprovalRequest{
			Kind: policy.KindCommand, Title: "run tests",
			Options: []wire.ApprovalOption{{OptionID: "allow-once", Kind: wire.ApprovalKindAllowOnce}, {OptionID: "reject-once", Kind: wire.ApprovalKindRejectOnce}},
		}); err != nil {
			return agents.Result{}, err
		}
		<-ctx.Done() // the agent works on until the ceiling
		return agents.Result{}, ctx.Err()
	}
	ts := newDelegateServer(t, identity.Chain{}, delegateRules(), fa, nil)
	j := delegateRPC(t, ts.ctl, map[string]any{"task": "run the tests", "agent": "fake", "timeoutSec": 1})
	j = waitState(t, ts, j.JobID, wire.JobAuthRequired)
	before := j.Deadline
	// Two and a half ceilings go by with nobody deciding.
	time.Sleep(2500 * time.Millisecond)
	if cur := getJob(t, ts, j.JobID); cur.State != wire.JobAuthRequired {
		t.Fatalf("after 2.5x timeoutSec waiting: %s", cur.State)
	}
	var req wire.ApprovalRequest
	for _, e := range events(t, ts, j.JobID) {
		if e.Kind == wire.EvApprovalRequested {
			if err := json.Unmarshal(e.Payload, &req); err != nil {
				t.Fatal(err)
			}
		}
	}
	if req.RequestID == "" {
		t.Fatal("no approval.requested event")
	}
	_, resp := rpc(t, ts.ctl, "", "reeve.approvals.decide", map[string]any{"jobId": j.JobID, "requestId": req.RequestID, "outcome": wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow-once"}}, nil)
	if resp.Error != nil {
		t.Fatalf("decide: %+v", resp.Error)
	}
	decided := time.Now()
	j = waitTerminal(t, ts, j.JobID)
	if ps := decodePhase(t, terminalPhase(t, events(t, ts, j.JobID))); j.State != wire.JobFailed || ps.Reason != reasonTimeout {
		t.Fatalf("after the wait: %s %+v, want failed by the ceiling that went on", j.State, ps)
	}
	// The remaining ceiling, about a second, ran after the decision —
	// the clock did not run down while the request waited.
	if d := time.Since(decided); d < 700*time.Millisecond {
		t.Fatalf("the run ended %v after the decision: the ceiling ran during the wait", d)
	}
	// The deadline on the wire moved by the wait.
	if moved := j.Deadline.Sub(before); moved < 2*time.Second {
		t.Fatalf("deadline moved by %v, want the 2.5s wait", moved)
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
		{name: "sync wip without a bundle", code: "invalid_params", detail: "bundleTx", has: "needs bundleTx", params: map[string]any{"task": "x", "agent": "fake", "sync": "wip"}},
		{name: "sync head without a bundle", code: "invalid_params", detail: "bundleTx", has: "needs bundleTx", params: map[string]any{"task": "x", "agent": "fake", "sync": "head"}},
		{name: "sync other", code: "invalid_params", detail: "sync", has: "none, wip or head", params: map[string]any{"task": "x", "agent": "fake", "sync": "later"}},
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
	// at the registry, and the profile refusal comes after the policy and
	// the agent; the sync refusals come before the policy (the plan names
	// the bundle), so they leave no decision. Each of the others left its
	// allowed decision on the chain.
	if strings.Join(denied, ",") != "delegate.allow,repos.allow" || strings.Join(allowed, ",") != "agent ghost,agent fake" {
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

// The bundled sync (PROTOCOL section 8.3): the repository travels as a
// git bundle in a push the orchestrator landed on this daemon, and the
// job's worktree is the bundle cloned under the data root, at the commit
// the agent's work is diffed against.

// xferView is a delegate server as the transfer test helpers see it.
func xferView(ts execSrv) xferSrv {
	return xferSrv{s: ts.s, h: ts.h, ctl: ts.ctl, home: ts.home}
}

// fileBody is one file of a push: its manifest path and its bytes.
type fileBody struct {
	name string
	body []byte
}

// pushedFile is a push opened on the daemon: its id and manifest hash.
type pushedFile struct {
	tx, hash string
}

// xferCall is an RPC over the face the caller has: the owner's control
// face, or the network face as the paired principal.
func xferCall(t *testing.T, ts execSrv, paired bool, method string, params any) map[string]any {
	t.Helper()
	x := xferView(ts)
	var out map[string]any
	var e *wire.Error
	if paired {
		out, e = pairedRPC(t, x, method, params)
	} else {
		out, e = ownerRPC(t, x, method, params)
	}
	if e != nil {
		t.Fatalf("%s: %+v", method, e)
	}
	return out
}

// beginPush opens a push through reeve.transfer.manifest, as the owner or
// as the paired principal, and uploads nothing: the push is receiving.
func beginPush(t *testing.T, ts execSrv, paired bool, files ...fileBody) pushedFile {
	t.Helper()
	m := transfer.Manifest{ChunkSize: transfer.ChunkSize}
	for _, f := range files {
		m.Files = append(m.Files, wire.ManifestFile{Path: f.name, Size: int64(len(f.body)), SHA256: digestOfBytes(f.body), Mode: 0o644})
		m.TotalBytes += int64(len(f.body))
	}
	out := xferCall(t, ts, paired, "reeve.transfer.manifest", map[string]any{"manifest": m})
	return pushedFile{tx: out["txId"].(string), hash: out["manifestHash"].(string)}
}

// pushFiles is beginPush with every chunk uploaded and the push finalized
// under home://inbox/<tx>, through the real transfer RPCs.
func pushFiles(t *testing.T, ts execSrv, paired bool, files ...fileBody) pushedFile {
	t.Helper()
	p := uploadPush(t, ts, paired, files...)
	xferCall(t, ts, paired, "reeve.transfer.finalize", map[string]any{"txId": p.tx, "manifestHash": p.hash})
	return p
}

// uploadPush is pushFiles without the finalize: every chunk is in the
// store, the push is committed, and nothing is on disk at Staged yet.
func uploadPush(t *testing.T, ts execSrv, paired bool, files ...fileBody) pushedFile {
	t.Helper()
	p := beginPush(t, ts, paired, files...)
	x := xferView(ts)
	face := x.ctl
	if paired {
		face = x.h
	}
	stream := []byte{}
	for _, f := range files {
		stream = append(stream, f.body...)
	}
	for n := range transfer.ChunkCount(int64(len(stream))) {
		part := stream[n*transfer.ChunkSize : min((n+1)*transfer.ChunkSize, len(stream))]
		if rec := putChunkOn(face, p.tx, n, part, sha(part)); rec.Code != http.StatusOK {
			t.Fatalf("put chunk %d: %d %s", n, rec.Code, rec.Body.String())
		}
	}
	return p
}

// wipCommit adds a second commit on branch wip in dir, with wip.txt, and
// answers its id; main stays checked out, so HEAD is the first commit.
func wipCommit(t *testing.T, dir string) string {
	t.Helper()
	testGit(t, dir, "checkout", "-q", "-b", "wip")
	if err := os.WriteFile(filepath.Join(dir, "wip.txt"), []byte("work in progress\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	testGit(t, dir, "add", "-A")
	testGit(t, dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "wip")
	wip := strings.TrimSpace(testGit(t, dir, "rev-parse", "HEAD"))
	testGit(t, dir, "checkout", "-q", "main")
	return wip
}

// gitBundle builds a bundle of the repository at dir with its HEAD and
// the wip branch, as the originating side does, and answers its bytes.
func gitBundle(t *testing.T, dir string) []byte {
	t.Helper()
	p := filepath.Join(t.TempDir(), "repo.bundle")
	testGit(t, dir, "bundle", "create", p, "HEAD", "refs/heads/wip")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// logLines is the job's log.line payloads that contain s.
func logLines(evs []wire.Event, s string) []string {
	var out []string
	for _, e := range evs {
		if e.Kind == wire.EvLogLine && strings.Contains(string(e.Payload), s) {
			out = append(out, string(e.Payload))
		}
	}
	return out
}

// worktreeFailed waits for the job and checks it failed in syncing with
// reason worktree and nothing at the worktree path.
func worktreeFailed(t *testing.T, ts execSrv, j wire.Job, wt string) []wire.Event {
	t.Helper()
	if j = waitTerminal(t, ts, j.JobID); j.State != wire.JobFailed {
		t.Fatalf("%s %+v", j.State, j.Result)
	}
	evs := events(t, ts, j.JobID)
	if ps := decodePhase(t, terminalPhase(t, evs)); ps.Phase != wire.JobFailed || ps.Reason != reasonWorktree {
		t.Fatalf("terminal phase %+v", ps)
	}
	if _, err := os.Stat(wt); !os.IsNotExist(err) {
		t.Fatalf("the worktree %s was left behind (%v)", wt, err)
	}
	return evs
}

// sync wip end to end: a repository with a WIP commit is bundled and
// pushed through the real transfer RPCs; the job's worktree is the bundle
// at the WIP commit, the agent's change comes back as changes.patch and
// as reeve's commit on top of it, and the stored plan references the
// push's manifest instead of the repository.
func TestDelegateSyncWIPEndToEnd(t *testing.T) {
	fa := &fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	var wipContent string
	fa.script = func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error) {
		// A file only the WIP commit has: the worktree is its tree.
		b, err := os.ReadFile(filepath.Join(s.Worktree, "wip.txt"))
		if err != nil {
			return agents.Result{}, err
		}
		wipContent = string(b)
		if b, err = os.ReadFile(filepath.Join(s.Worktree, "README.md")); err != nil || string(b) != "base\n" {
			return agents.Result{}, fmt.Errorf("README.md %q %v", b, err)
		}
		if err := os.WriteFile(filepath.Join(s.Worktree, "hello.txt"), []byte("hello\n"), 0o600); err != nil {
			return agents.Result{}, err
		}
		return agents.Result{Message: "done"}, nil
	}
	ts := newDelegateServer(t, identity.Chain{}, delegateRules(), fa, nil)
	dir := filepath.Join(ts.home, "src", "api")
	initRepo(t, dir)
	wip := wipCommit(t, dir)
	push := pushFiles(t, ts, false, fileBody{"repo.bundle", gitBundle(t, dir)})
	if _, err := os.Stat(filepath.Join(ts.home, "inbox", push.tx, "repo.bundle")); err != nil {
		t.Fatalf("the push did not land: %v", err)
	}
	j := delegateRPC(t, ts.ctl, map[string]any{"task": "add a file", "agent": "fake", "repo": "home://src/api", "sync": "wip", "bundleTx": push.tx, "baseCommit": wip})
	if j.State != wire.JobWorking || j.Phase != phaseSyncing {
		t.Fatalf("job as answered %+v", j)
	}
	j = waitTerminal(t, ts, j.JobID)
	if j.State != wire.JobCompleted {
		t.Fatalf("%s %+v", j.State, j.Result)
	}
	if wipContent != "work in progress\n" {
		t.Fatalf("the worktree's wip.txt %q", wipContent)
	}
	if j.Result == nil || j.Result.BaseCommit != wip || j.Result.HeadCommit == "" || j.Result.HeadCommit == wip {
		t.Fatalf("result %+v (wip %s)", j.Result, wip)
	}
	// The worktree is named after the repository and the job, under the
	// data root, and its HEAD is reeve's commit on top of the WIP commit.
	// Its bytes are the bundle's: no line-ending conversion by the local
	// git (Git for Windows would check out CRLF), recorded in its config.
	s := fa.last()
	wt := filepath.Join(realPath(t, ts.home), "worktrees", "api-"+j.JobID)
	if got := strings.TrimSpace(testGit(t, wt, "config", "core.autocrlf")); got != "false" {
		t.Fatalf("the worktree's core.autocrlf is %q, want false", got)
	}
	if filepath.Clean(s.Worktree) != filepath.Clean(wt) {
		t.Fatalf("worktree %s, wanted %s", s.Worktree, wt)
	}
	if out := strings.TrimSpace(testGit(t, wt, "rev-parse", "HEAD")); out != j.Result.HeadCommit {
		t.Fatalf("worktree HEAD %s, job head %s", out, j.Result.HeadCommit)
	}
	if out := strings.TrimSpace(testGit(t, wt, "log", "-1", "--format=%P")); out != wip {
		t.Fatalf("the commit's parent is %s, not the WIP commit %s", out, wip)
	}
	if out := strings.TrimSpace(testGit(t, wt, "diff", "--name-only", wip, "HEAD")); out != "hello.txt" {
		t.Fatalf("the diff against the base names %q", out)
	}
	patch, err := os.ReadFile(filepath.Join(ts.home, "artifacts", j.JobID, changesPatch))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(patch), "diff --git a/hello.txt") || !strings.Contains(string(patch), "+hello") || strings.Contains(string(patch), "wip.txt") {
		t.Fatalf("patch %s", patch)
	}
	if ps := decodePhase(t, terminalPhase(t, events(t, ts, j.JobID))); ps.Phase != wire.JobCompleted || ps.Summary.Result == nil || ps.Summary.Result.BaseCommit != wip {
		t.Fatalf("terminal phase %+v", ps)
	}
	// The stored plan: the sync as asked, no repository, the push's manifest.
	sp, ok, err := ts.s.opt.Jobs.Plan(j.PlanID)
	if err != nil || !ok {
		t.Fatalf("stored plan: %v %v", ok, err)
	}
	if sp.Plan.Delegate == nil || sp.Plan.Delegate.Sync != "wip" || sp.Plan.Delegate.Repo != "" || sp.Plan.Delegate.Task != "add a file" {
		t.Fatalf("stored plan %+v", sp.Plan.Delegate)
	}
	if len(sp.Plan.Transfers) != 1 || sp.Plan.Transfers[0].ManifestHash != push.hash || sp.Plan.Transfers[0].Direction != wire.OpTransferPush {
		t.Fatalf("stored plan transfers %+v (hash %s)", sp.Plan.Transfers, push.hash)
	}
	var decisions []audit.Row
	for _, row := range auditRows(t, ts.home) {
		if row.Kind == "decision" {
			decisions = append(decisions, row)
		}
	}
	if len(decisions) != 1 || decisions[0].Op != wire.OpDelegate || decisions[0].Outcome != "allowed" || !strings.Contains(decisions[0].Detail, "bundle "+push.tx) || strings.Contains(decisions[0].Detail, "add a file") {
		t.Fatalf("decision rows %+v", decisions)
	}
}

// sync head: the base is the bundle's HEAD; a baseCommit that is not it
// fails in syncing with both named, and nothing of the clone stays.
func TestDelegateSyncHeadFromABundle(t *testing.T) {
	fa := &fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	var sawWIP bool
	fa.script = func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error) {
		if _, err := os.Stat(filepath.Join(s.Worktree, "wip.txt")); err == nil {
			sawWIP = true
		}
		if err := os.WriteFile(filepath.Join(s.Worktree, "hello.txt"), []byte("hello\n"), 0o600); err != nil {
			return agents.Result{}, err
		}
		return agents.Result{Message: "done"}, nil
	}
	ts := newDelegateServer(t, identity.Chain{}, delegateRules(), fa, nil)
	dir := filepath.Join(ts.home, "src", "api")
	head := initRepo(t, dir)
	wip := wipCommit(t, dir)
	push := pushFiles(t, ts, false, fileBody{"repo.bundle", gitBundle(t, dir)})
	j := waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "fake", "repo": "home://src/api", "sync": "head", "bundleTx": push.tx, "baseCommit": head}).JobID)
	if j.State != wire.JobCompleted || sawWIP {
		t.Fatalf("%s %+v (wip.txt in the worktree: %v)", j.State, j.Result, sawWIP)
	}
	if j.Result == nil || j.Result.BaseCommit != head || j.Result.HeadCommit == head {
		t.Fatalf("result %+v (head %s)", j.Result, head)
	}
	if out := strings.TrimSpace(testGit(t, fa.last().Worktree, "log", "-1", "--format=%P")); out != head {
		t.Fatalf("the commit's parent is %s, not the HEAD %s", out, head)
	}
	// The WIP commit is in the bundle but is not its HEAD.
	j = delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "fake", "repo": "home://src/api", "sync": "head", "bundleTx": push.tx, "baseCommit": wip})
	wt := filepath.Join(realPath(t, ts.home), "worktrees", "api-"+j.JobID)
	evs := worktreeFailed(t, ts, j, wt)
	if lines := logLines(evs, head); len(lines) != 1 || !strings.Contains(lines[0], wip) {
		t.Fatalf("log lines %v", logLines(evs, "HEAD"))
	}
	if fa.started() != 1 {
		t.Fatalf("the agent started %d times", fa.started())
	}
	// A WIP commit the bundle does not carry fails the same way.
	missing := strings.Repeat("0123456789abcdef", 3)[:40]
	j = delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "fake", "repo": "home://src/api", "sync": "wip", "bundleTx": push.tx, "baseCommit": missing})
	wt = filepath.Join(realPath(t, ts.home), "worktrees", "api-"+j.JobID)
	evs = worktreeFailed(t, ts, j, wt)
	if lines := logLines(evs, missing); len(lines) != 1 {
		t.Fatalf("log lines %v", logLines(evs, "commit"))
	}
	// A corrupt bundle: git's stderr is the log line, and no worktree.
	junk := make([]byte, 4096)
	if _, err := rand.Read(junk); err != nil {
		t.Fatal(err)
	}
	bad := pushFiles(t, ts, false, fileBody{"repo.bundle", junk})
	j = delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "fake", "repo": "home://src/api", "sync": "wip", "bundleTx": bad.tx, "baseCommit": wip})
	wt = filepath.Join(realPath(t, ts.home), "worktrees", "api-"+j.JobID)
	evs = worktreeFailed(t, ts, j, wt)
	// Git quotes the path with forward slashes, whatever the OS.
	quoted := filepath.Join(realPath(t, ts.home), "inbox", bad.tx, "repo.bundle")
	if runtime.GOOS == "windows" {
		quoted = filepath.ToSlash(quoted)
	}
	if lines := logLines(evs, "'"+quoted+"'"); len(lines) != 1 || !strings.Contains(lines[0], "bundle verify") {
		t.Fatalf("no log line carries git's stderr: %v", logLines(evs, "bundle"))
	}
	if fa.started() != 1 {
		t.Fatalf("the agent started %d times", fa.started())
	}
	if entries, _ := os.ReadDir(filepath.Join(ts.home, "worktrees")); len(entries) != 1 {
		t.Fatalf("worktrees left behind: %v", entries)
	}
}

// Every refusal of a bundled sync before a job exists, the principal's
// own push, and a repository outside repos.allow that travels as a bundle.
func TestDelegateBundleRefusals(t *testing.T) {
	fa := &fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newDelegateServer(t, identity.Chain{}, delegateRules(), fa, nil)
	dir := filepath.Join(ts.home, "src", "api")
	head := initRepo(t, dir)
	wip := wipCommit(t, dir)
	bundle := gitBundle(t, dir)
	good := pushFiles(t, ts, false, fileBody{"repo.bundle", bundle})
	two := pushFiles(t, ts, false, fileBody{"repo.bundle", bundle}, fileBody{"README.md", []byte("base\n")})
	begun := beginPush(t, ts, false, fileBody{"repo.bundle", bundle})
	st := xferCall(t, ts, false, "reeve.transfer.status", map[string]any{"txId": begun.tx})
	if st["state"] != transfer.StateReceiving {
		t.Fatalf("a push that only began is %v", st["state"])
	}
	// Committed: every chunk is stored and verified, as a finalize that
	// died before landing them leaves the record; nothing is at Staged.
	committed := uploadPush(t, ts, false, fileBody{"repo.bundle", bundle})
	if _, e := ts.s.transfers().Commit(committed.tx); e != nil {
		t.Fatalf("commit: %v", e)
	}
	st = xferCall(t, ts, false, "reeve.transfer.status", map[string]any{"txId": committed.tx})
	if st["state"] != transfer.StateCommitted {
		t.Fatalf("an uploaded push is %v, want committed", st["state"])
	}
	cases := []struct {
		name, detail, has string
		params            map[string]any
	}{
		{name: "wip without bundleTx", detail: "bundleTx", has: `sync "wip" needs bundleTx`, params: map[string]any{"task": "x", "agent": "fake", "sync": "wip", "baseCommit": wip}},
		{name: "bundleTx with sync none", detail: "bundleTx", has: "arrives only with sync wip or head", params: map[string]any{"task": "x", "agent": "fake", "sync": "none", "bundleTx": good.tx}},
		{name: "bundleTx with no sync", detail: "bundleTx", has: "arrives only with sync wip or head", params: map[string]any{"task": "x", "agent": "fake", "bundleTx": good.tx}},
		{name: "baseCommit with sync none", detail: "baseCommit", has: "arrives only with sync wip or head", params: map[string]any{"task": "x", "agent": "fake", "baseCommit": wip}},
		{name: "baseCommit missing", detail: "baseCommit", has: "needs baseCommit", params: map[string]any{"task": "x", "agent": "fake", "sync": "wip", "bundleTx": good.tx}},
		{name: "baseCommit not hex", detail: "baseCommit", has: "not a commit id", params: map[string]any{"task": "x", "agent": "fake", "sync": "wip", "bundleTx": good.tx, "baseCommit": "zz" + wip[2:]}},
		{name: "baseCommit uppercase", detail: "baseCommit", has: "not a commit id", params: map[string]any{"task": "x", "agent": "fake", "sync": "wip", "bundleTx": good.tx, "baseCommit": strings.ToUpper(wip)}},
		{name: "baseCommit short", detail: "baseCommit", has: "not a commit id", params: map[string]any{"task": "x", "agent": "fake", "sync": "wip", "bundleTx": good.tx, "baseCommit": wip[:39]}},
		{name: "unknown bundleTx", detail: "bundleTx", has: `no push "t-ffffff"`, params: map[string]any{"task": "x", "agent": "fake", "sync": "wip", "bundleTx": "t-ffffff", "baseCommit": wip}},
		{name: "bundleTx not a transfer id", detail: "bundleTx", has: "is not a transfer id", params: map[string]any{"task": "x", "agent": "fake", "sync": "wip", "bundleTx": "../inbox", "baseCommit": wip}},
		{name: "bundleTx with a path", detail: "bundleTx", has: "is not a transfer id", params: map[string]any{"task": "x", "agent": "fake", "sync": "wip", "bundleTx": good.tx + "/../x", "baseCommit": wip}},
		{name: "push not landed", detail: "bundleTx", has: "is receiving, not landed", params: map[string]any{"task": "x", "agent": "fake", "sync": "wip", "bundleTx": begun.tx, "baseCommit": wip}},
		{name: "push committed, not finalized", detail: "bundleTx", has: "is committed, not landed: finalize lands a push", params: map[string]any{"task": "x", "agent": "fake", "sync": "wip", "bundleTx": committed.tx, "baseCommit": wip}},
		{name: "push with two files", detail: "bundleTx", has: "carries 2 files, want one bundle", params: map[string]any{"task": "x", "agent": "fake", "sync": "head", "bundleTx": two.tx, "baseCommit": head}},
	}
	for _, c := range cases {
		e := delegateFail(t, ts.ctl, c.params)
		if e == nil {
			t.Fatalf("%s: answered a job", c.name)
		}
		if e.Code != wire.CodeInvalidParams || e.Data.Reason != "invalid_params" || e.Data.Detail != c.detail || !strings.Contains(e.Message, c.has) {
			t.Fatalf("%s: %+v", c.name, e)
		}
	}
	if js, _ := ts.s.opt.Jobs.Jobs(""); len(js) != 0 {
		t.Fatalf("jobs %v", js)
	}
	if fa.started() != 0 {
		t.Fatal("an agent started for a refused job")
	}

	// A paired principal with the delegate and transfer surfaces may use
	// only its own pushes: the owner's is the policy's denial.
	res := surfaceResolver{subject: "pair:ed19:aaaa", surfaces: []string{policy.SurfaceDelegate, policy.SurfaceTransfer}}
	paired := newDelegateServer(t, res, delegateRules(), fa, nil)
	pdir := filepath.Join(paired.home, "src", "api")
	initRepo(t, pdir)
	wip2 := wipCommit(t, pdir)
	bundle = gitBundle(t, pdir)
	owners := pushFiles(t, paired, false, fileBody{"repo.bundle", bundle})
	e := delegateFail(t, paired.h, map[string]any{"task": "x", "agent": "fake", "sync": "wip", "bundleTx": owners.tx, "baseCommit": wip2})
	if e == nil || e.Code != wire.CodePolicyDenied || e.Data.Reason != "policy_denied" || e.Data.Rule != bundleRule || !strings.Contains(e.Message, "another principal") {
		t.Fatalf("the owner's push as a paired principal: %+v", e)
	}
	if js, _ := paired.s.opt.Jobs.Jobs(""); len(js) != 0 {
		t.Fatalf("jobs %v", js)
	}
	// Its own push: the job runs, with the plan as the owner's would be.
	own := pushFiles(t, paired, true, fileBody{"repo.bundle", bundle})
	j := delegateRPC(t, paired.h, map[string]any{"task": "x", "agent": "fake", "sync": "wip", "bundleTx": own.tx, "baseCommit": wip2})
	if j = waitTerminal(t, paired, j.JobID); j.State != wire.JobCompleted || j.Principal != "pair:ed19:aaaa" {
		t.Fatalf("own push: %s principal %q %+v", j.State, j.Principal, j.Result)
	}
	if j.Result == nil || j.Result.BaseCommit != wip2 {
		t.Fatalf("own push: %+v", j.Result)
	}
	sp, ok, err := paired.s.opt.Jobs.Plan(j.PlanID)
	if err != nil || !ok || len(sp.Plan.Transfers) != 1 || sp.Plan.Transfers[0].ManifestHash != own.hash || sp.Plan.Delegate.Repo != "" {
		t.Fatalf("stored plan %+v (%v %v)", sp.Plan, ok, err)
	}

	// A repository outside repos.allow is not refused when it travels as
	// a bundle: the plan has no repository to check.
	j = delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "fake", "repo": "home://private/api", "sync": "wip", "bundleTx": good.tx, "baseCommit": wip})
	if j = waitTerminal(t, ts, j.JobID); j.State != wire.JobCompleted || j.Result == nil || j.Result.BaseCommit != wip {
		t.Fatalf("a bundled repository outside repos.allow: %s %+v", j.State, j.Result)
	}
	sp, ok, err = ts.s.opt.Jobs.Plan(j.PlanID)
	if err != nil || !ok || sp.Plan.Delegate.Repo != "" || len(sp.Plan.Transfers) != 1 || sp.Plan.Transfers[0].ManifestHash != good.hash || sp.Plan.Transfers[0].Direction != wire.OpTransferPush {
		t.Fatalf("stored plan %+v (%v %v)", sp.Plan, ok, err)
	}
	if filepath.Base(fa.last().Worktree) != "api-"+j.JobID {
		t.Fatalf("worktree %s", fa.last().Worktree)
	}
	// With no bundle, the same repository is still denied.
	e = delegateFail(t, ts.ctl, map[string]any{"task": "x", "agent": "fake", "repo": "home://private/api"})
	if e == nil || e.Code != wire.CodePolicyDenied || e.Data.Rule != "repos.allow" {
		t.Fatalf("repo outside repos.allow without a bundle: %+v", e)
	}
}

// The worktree of a bundled sync is named after the repository as the
// caller spelled it, or "repo" when nothing usable is left of it; and the
// daemon's own GIT_DIR does not leak into the clone.
func TestDelegateBundleWorktreeName(t *testing.T) {
	fa := &fakeAdapter{name: "fake", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	fa.script = func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error) {
		if err := os.WriteFile(filepath.Join(s.Worktree, "hello.txt"), []byte("hello\n"), 0o600); err != nil {
			return agents.Result{}, err
		}
		return agents.Result{Message: "done"}, nil
	}
	ts := newDelegateServer(t, identity.Chain{}, delegateRules(), fa, nil)
	dir := filepath.Join(ts.home, "src", "My Repo (v2)")
	initRepo(t, dir)
	wip := wipCommit(t, dir)
	push := pushFiles(t, ts, false, fileBody{"repo.bundle", gitBundle(t, dir)})
	for repo, want := range map[string]string{"home://src/api": "api", "/": "repo", "": "repo", "home://src/..": "repo", "home://src/My Repo (v2)/": "MyRepov2"} {
		j := waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "fake", "repo": repo, "sync": "wip", "bundleTx": push.tx, "baseCommit": wip}).JobID)
		if j.State != wire.JobCompleted {
			t.Fatalf("repo %q: %s %+v", repo, j.State, j.Result)
		}
		if base := filepath.Base(fa.last().Worktree); base != want+"-"+j.JobID {
			t.Fatalf("repo %q: worktree %s, wanted %s", repo, base, want+"-"+j.JobID)
		}
	}
	// The daemon started inside a git work tree: its GIT_DIR, GIT_WORK_TREE
	// and GIT_INDEX_FILE say nothing about the job's worktree.
	t.Setenv("GIT_DIR", filepath.Join(dir, ".git"))
	t.Setenv("GIT_WORK_TREE", dir)
	t.Setenv("GIT_INDEX_FILE", filepath.Join(dir, ".git", "index"))
	j := waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "fake", "repo": "home://src/api", "sync": "wip", "bundleTx": push.tx, "baseCommit": wip}).JobID)
	if j.State != wire.JobCompleted || j.Result == nil || j.Result.BaseCommit != wip || j.Result.HeadCommit == wip {
		t.Fatalf("with GIT_DIR set: %s %+v (wip %s)", j.State, j.Result, wip)
	}
	if b, err := os.ReadFile(filepath.Join(fa.last().Worktree, "wip.txt")); err != nil || string(b) != "work in progress\n" {
		t.Fatalf("wip.txt %q %v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(ts.home, "artifacts", j.JobID, changesPatch)); err != nil || !strings.Contains(string(b), "hello.txt") {
		t.Fatalf("patch %q %v", b, err)
	}
}

// memSecrets is a secrets.Store in memory: the values a target holds.
type memSecrets map[string]string

func (m memSecrets) Get(name string) (string, error) {
	v, ok := m[name]
	if !ok {
		return "", secrets.ErrNoSuchSecret
	}
	return v, nil
}

func (m memSecrets) Set(name, value string) error { m[name] = value; return nil }

func (m memSecrets) Delete(name string) error { delete(m, name); return nil }

func (m memSecrets) Names() ([]string, error) { return slices.Sorted(maps.Keys(m)), nil }

// secretSentinel is the value of LLAM_KEY in the profile tests: nothing a
// job stores, emits or logs may carry it.
const secretSentinel = "sk-sentinel-123"

// profileRules allows the two vendors a profile covers.
func profileRules() policy.Rules {
	r := delegateRules()
	r.DelegateAllow = []string{"codex", "claude"}
	return r
}

// gatewayProfile is the profile of PROTOCOL section 8.6, for both vendors.
func gatewayProfile() config.Profile {
	return config.Profile{
		Codex: &config.CodexProfile{
			Model:    "gpt-6.1-sol",
			Provider: &config.Provider{ID: "gw", BaseURL: "https://llm.internal", EnvKey: "LLAM_KEY", WireAPI: "responses"},
			Extra:    map[string]string{"model_reasoning_effort": "high", "model_reasoning_summary": "detailed", "model_verbosity": "medium"},
		},
		Claude: &config.ClaudeProfile{
			Model: "claude-sonnet-5",
			Env:   map[string]string{"ANTHROPIC_BASE_URL": "https://llm.internal", "ANTHROPIC_CUSTOM_HEADERS": "X-Tenant: reeve", "ANTHROPIC_AUTH_TOKEN_FROM": "LLAM_KEY"},
		},
	}
}

// withSecrets gives a delegate server its secret store and a daemon log
// the test can read back.
func withSecrets(ts execSrv, m memSecrets) *bytes.Buffer {
	var buf bytes.Buffer
	l := slog.New(slog.NewTextHandler(&buf, nil))
	ts.s.opt.Log, ts.s.log = l, l
	ts.s.opt.Secrets = m
	return &buf
}

// envKeys names a session's environment variables, never their values.
func envKeys(m map[string]string) []string { return slices.Sorted(maps.Keys(m)) }

// assertNoSecretValue fails when the sentinel appears anywhere the job left
// a trace: its events, the job, the stored plan, the audit file, the daemon's
// log. Failure messages never print what they found.
func assertNoSecretValue(t *testing.T, ts execSrv, j wire.Job, log *bytes.Buffer) {
	t.Helper()
	var traces []string
	for _, e := range events(t, ts, j.JobID) {
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		traces = append(traces, string(b))
	}
	if b, err := json.Marshal(j); err != nil {
		t.Fatal(err)
	} else {
		traces = append(traces, string(b))
	}
	if sp, ok, _ := ts.s.opt.Jobs.Plan(j.PlanID); ok {
		if b, err := json.Marshal(sp); err != nil {
			t.Fatal(err)
		} else {
			traces = append(traces, string(b))
		}
	}
	traces = append(traces, auditFiles(t, ts.home)...)
	if log != nil {
		traces = append(traces, log.String())
	}
	for i, tr := range traces {
		if strings.Contains(tr, secretSentinel) {
			t.Fatalf("the secret value is in trace %d (%d bytes)", i, len(tr))
		}
	}
}

// auditFiles is the audit chain as written, every file's text.
func auditFiles(t *testing.T, home string) []string {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(home, "audit", "*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, n := range names {
		b, err := os.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, string(b))
	}
	return out
}

// A named profile is compiled for the agent before the job exists and
// reaches the session: Codex as -c pairs (the model, the provider as an
// inline model_providers table naming the secret, the extras in key order) with the
// env_key's value in the environment only; the plan carries the name; no
// event, log line, audit row, stored plan or daemon log carries the value.
func TestDelegateCodexProfileReachesTheSession(t *testing.T) {
	fa := &fakeAdapter{name: "codex", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newDelegateServer(t, identity.Chain{}, profileRules(), fa, func(c *config.Config) {
		c.AgentProfiles = map[string]config.Profile{"gateway": gatewayProfile()}
	})
	log := withSecrets(ts, memSecrets{"LLAM_KEY": secretSentinel})
	j := waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "codex", "profile": "gateway"}).JobID)
	if j.State != wire.JobCompleted {
		t.Fatalf("%s %+v", j.State, j.Result)
	}
	s := fa.last()
	want := []string{
		"-c", "model=gpt-6.1-sol",
		"-c", "model_provider=gw",
		"-c", "model_providers.gw.name=gw",
		"-c", "model_providers.gw.base_url=https://llm.internal",
		"-c", "model_providers.gw.wire_api=responses",
		"-c", "model_providers.gw.env_key=LLAM_KEY",
		"-c", "model_reasoning_effort=high",
		"-c", "model_reasoning_summary=detailed",
		"-c", "model_verbosity=medium",
	}
	if strings.Join(s.Args, " ") != strings.Join(want, " ") {
		t.Fatalf("args %q", s.Args)
	}
	if s.Profile != "gateway" || s.Task != "x" {
		t.Fatalf("session profile %q task %q", s.Profile, s.Task)
	}
	if keys := envKeys(s.Env); strings.Join(keys, ",") != "LLAM_KEY" || s.Env["LLAM_KEY"] != secretSentinel {
		t.Fatalf("env keys %v", keys)
	}
	// The stored plan carries the name, and nothing carries the value.
	sp, ok, err := ts.s.opt.Jobs.Plan(j.PlanID)
	if err != nil || !ok || sp.Plan.Delegate == nil || sp.Plan.Delegate.Profile != "gateway" {
		t.Fatalf("stored plan %+v (%v %v)", sp.Plan.Delegate, ok, err)
	}
	assertNoSecretValue(t, ts, j, log)
}

// The claude section is environment only: the model, every literal as
// written and every NAME_FROM resolved from the store into NAME; no args;
// the value is in the session's environment and nowhere else.
func TestDelegateClaudeProfileIsEnvironmentOnly(t *testing.T) {
	fa := &fakeAdapter{name: "claude", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newDelegateServer(t, identity.Chain{}, profileRules(), fa, func(c *config.Config) {
		c.AgentProfiles = map[string]config.Profile{"gateway": gatewayProfile()}
	})
	log := withSecrets(ts, memSecrets{"LLAM_KEY": secretSentinel})
	j := waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "claude", "profile": "gateway"}).JobID)
	if j.State != wire.JobCompleted {
		t.Fatalf("%s %+v", j.State, j.Result)
	}
	s := fa.last()
	if len(s.Args) != 0 {
		t.Fatalf("args %q", s.Args)
	}
	want := map[string]string{
		"ANTHROPIC_MODEL": "claude-sonnet-5", "ANTHROPIC_BASE_URL": "https://llm.internal",
		"ANTHROPIC_CUSTOM_HEADERS": "X-Tenant: reeve", "ANTHROPIC_AUTH_TOKEN": secretSentinel,
	}
	if !maps.Equal(s.Env, want) {
		t.Fatalf("env keys %v", envKeys(s.Env))
	}
	if s.Profile != "gateway" {
		t.Fatalf("session profile %q", s.Profile)
	}
	if sp, ok, _ := ts.s.opt.Jobs.Plan(j.PlanID); !ok || sp.Plan.Delegate.Profile != "gateway" {
		t.Fatalf("stored plan %+v", sp.Plan.Delegate)
	}
	assertNoSecretValue(t, ts, j, log)
}

// Every profile refusal before a job exists: a name the config does not
// hold is profile_unknown; a profile without the agent's section, or one
// naming a secret this target does not hold, is invalid_params naming the
// secret and never a value (a daemon with no secret store holds none). The
// refusal comes after the policy decision, as the agent's does, and stores
// no job.
func TestDelegateProfileRefusalsStoreNoJob(t *testing.T) {
	fa := &fakeAdapter{name: "codex", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	other := gatewayProfile()
	other.Codex = &config.CodexProfile{Model: "m", Provider: &config.Provider{ID: "gw", BaseURL: "https://other.internal", EnvKey: "OTHER_KEY", WireAPI: "responses"}}
	other.Claude = &config.ClaudeProfile{Env: map[string]string{"ANTHROPIC_API_KEY_FROM": "OTHER_KEY"}}
	ts := newDelegateServer(t, identity.Chain{}, profileRules(), fa, func(c *config.Config) {
		c.AgentProfiles = map[string]config.Profile{
			"gateway":     gatewayProfile(),
			"claude-only": {Claude: gatewayProfile().Claude},
			"other":       other,
		}
	})
	ts.s.opt.Agents.Register(&fakeAdapter{name: "claude", status: agents.Status{Installed: true, Auth: agents.AuthReady}})
	// The target holds one secret; the profiles below need another.
	log := withSecrets(ts, memSecrets{"LLAM_KEY": secretSentinel})
	cases := []struct {
		name, reason, has string
		params            map[string]any
	}{
		{name: "unknown profile", reason: "profile_unknown", has: `profile "nope" is not defined on this target`, params: map[string]any{"task": "x", "agent": "codex", "profile": "nope"}},
		{name: "no section for the agent", reason: "invalid_params", has: "profile claude-only has no codex section", params: map[string]any{"task": "x", "agent": "codex", "profile": "claude-only"}},
		{name: "env_key not set", reason: "invalid_params", has: "profile other needs secret OTHER_KEY, which is not set on this target", params: map[string]any{"task": "x", "agent": "codex", "profile": "other"}},
		{name: "_FROM not set", reason: "invalid_params", has: "profile other needs secret OTHER_KEY, which is not set on this target", params: map[string]any{"task": "x", "agent": "claude", "profile": "other"}},
	}
	for _, c := range cases {
		e := delegateFail(t, ts.ctl, c.params)
		if e == nil {
			t.Fatalf("%s: answered a job", c.name)
		}
		if e.Code != wire.CodeInvalidParams || e.Data.Reason != c.reason || e.Data.Detail != "profile" || !strings.Contains(e.Message, c.has) || strings.Contains(e.Message, secretSentinel) {
			t.Fatalf("%s: %+v", c.name, e)
		}
	}
	// No secret store at all: the profile that needs one is refused the
	// same way, by name.
	ts.s.opt.Secrets = nil
	e := delegateFail(t, ts.ctl, map[string]any{"task": "x", "agent": "codex", "profile": "gateway"})
	if e == nil || e.Code != wire.CodeInvalidParams || e.Data.Reason != "invalid_params" || e.Data.Detail != "profile" || !strings.Contains(e.Message, "profile gateway needs secret LLAM_KEY") {
		t.Fatalf("no store: %+v", e)
	}
	if js, _ := ts.s.opt.Jobs.Jobs(""); len(js) != 0 {
		t.Fatalf("jobs %v", js)
	}
	if fa.started() != 0 {
		t.Fatal("an agent started for a refused job")
	}
	// Each refusal followed an allowed policy decision, as the agent's
	// does; nothing carries the value the target holds.
	allowed := 0
	for _, row := range auditRows(t, ts.home) {
		if row.Kind == "decision" && row.Op == wire.OpDelegate && row.Outcome == "allowed" {
			allowed++
		}
	}
	if allowed != len(cases)+1 {
		t.Fatalf("%d allowed decisions for %d refusals", allowed, len(cases)+1)
	}
	for _, tr := range append(auditFiles(t, ts.home), log.String()) {
		if strings.Contains(tr, secretSentinel) {
			t.Fatal("the secret value reached the audit chain or the log")
		}
	}
}

// policy.delegate.defaultProfile applies to a call that names no profile
// when the default is on this node and covers the agent (as the default
// agent applies to a call that names none), and the plan records it. A
// profile the call names wins. The default does not apply when it does not
// cover the agent or is not on this node, and one naming a secret this
// target lacks refuses the call before a job exists.
func TestDelegateDefaultProfileAppliesWhenItCoversTheAgent(t *testing.T) {
	fa := &fakeAdapter{name: "codex", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	fc := &fakeAdapter{name: "claude", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newDelegateServer(t, identity.Chain{}, profileRules(), fa, func(c *config.Config) {
		c.AgentProfiles = map[string]config.Profile{"gateway": gatewayProfile(), "claude-only": {Claude: gatewayProfile().Claude}}
		c.Policy.Delegate.DefaultProfile = "gateway"
	})
	ts.s.opt.Agents.Register(fc)
	log := withSecrets(ts, memSecrets{"LLAM_KEY": secretSentinel})
	planProfile := func(j wire.Job) string {
		t.Helper()
		sp, ok, err := ts.s.opt.Jobs.Plan(j.PlanID)
		if err != nil || !ok || sp.Plan.Delegate == nil {
			t.Fatalf("stored plan (%v %v)", ok, err)
		}
		return sp.Plan.Delegate.Profile
	}
	// No profile named: the default covers codex and applies.
	j := waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "codex"}).JobID)
	if s := fa.last(); j.State != wire.JobCompleted || s.Profile != "gateway" || !slices.Contains(s.Args, "model_provider=gw") || s.Env["LLAM_KEY"] != secretSentinel {
		t.Fatalf("codex under the default: %s profile %q args %q env keys %v", j.State, s.Profile, s.Args, envKeys(s.Env))
	}
	if planProfile(j) != "gateway" {
		t.Fatalf("plan profile %q", planProfile(j))
	}
	// And claude, which it covers too.
	j = waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "claude"}).JobID)
	if s := fc.last(); j.State != wire.JobCompleted || s.Profile != "gateway" || len(s.Args) != 0 || s.Env["ANTHROPIC_MODEL"] != "claude-sonnet-5" || s.Env["ANTHROPIC_AUTH_TOKEN"] != secretSentinel {
		t.Fatalf("claude under the default: %s profile %q args %q env keys %v", j.State, s.Profile, s.Args, envKeys(s.Env))
	}
	assertNoSecretValue(t, ts, j, log)
	// A profile the call names wins over the default.
	j = waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "claude", "profile": "claude-only"}).JobID)
	if s := fc.last(); s.Profile != "claude-only" || s.Env["ANTHROPIC_MODEL"] != "claude-sonnet-5" || len(s.Args) != 0 {
		t.Fatalf("named profile: %q env keys %v", s.Profile, envKeys(s.Env))
	}
	if planProfile(j) != "claude-only" {
		t.Fatalf("plan profile %q", planProfile(j))
	}
	// A default that does not cover the agent does not apply to it.
	ts.s.opt.Config.Policy.Delegate.DefaultProfile = "claude-only"
	j = waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "codex"}).JobID)
	if s := fa.last(); j.State != wire.JobCompleted || s.Profile != "" || len(s.Args) != 0 || len(s.Env) != 0 || planProfile(j) != "" {
		t.Fatalf("codex under a claude-only default: %s profile %q args %q env keys %v plan %q", j.State, s.Profile, s.Args, envKeys(s.Env), planProfile(j))
	}
	// A default that is not on this node does not apply (and is not
	// profile_unknown: the call named none).
	ts.s.opt.Config.Policy.Delegate.DefaultProfile = "nope"
	j = waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "codex"}).JobID)
	if s := fa.last(); j.State != wire.JobCompleted || s.Profile != "" || planProfile(j) != "" {
		t.Fatalf("codex under a missing default: %s profile %q", j.State, s.Profile)
	}
	// A default naming a secret this target lacks refuses the call.
	ts.s.opt.Config.Policy.Delegate.DefaultProfile = "gateway"
	ts.s.opt.Secrets = nil
	e := delegateFail(t, ts.ctl, map[string]any{"task": "x", "agent": "codex"})
	if e == nil || e.Code != wire.CodeInvalidParams || e.Data.Reason != "invalid_params" || !strings.Contains(e.Message, "profile gateway needs secret LLAM_KEY") {
		t.Fatalf("default without its secret: %+v", e)
	}
	if fa.started() != 3 || fc.started() != 2 {
		t.Fatalf("started codex %d claude %d", fa.started(), fc.started())
	}
}

// The machine default (agent_default.json) wins over
// policy.delegate.defaultProfile when it names a profile on this node that
// covers the agent, an overlay profile included; an agent it does not
// cover runs under the file's default. A machine default naming a profile
// that is gone is one log line, by name, and the file's default holds.
func TestDelegateDefaultProfilePrefersTheMachineDefault(t *testing.T) {
	fa := &fakeAdapter{name: "codex", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	fc := &fakeAdapter{name: "claude", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newProfileServer(t, identity.Chain{}, profileRules(), fa, func(c *config.Config) {
		c.AgentProfiles = map[string]config.Profile{"gateway": gatewayProfile(), "claude-only": {Claude: gatewayProfile().Claude}}
		c.Policy.Delegate.DefaultProfile = "gateway"
	})
	ts.s.opt.Agents.Register(fc)
	log := withSecrets(ts, memSecrets{"LLAM_KEY": secretSentinel})
	planProfile := func(j wire.Job) string {
		t.Helper()
		sp, ok, err := ts.s.opt.Jobs.Plan(j.PlanID)
		if err != nil || !ok || sp.Plan.Delegate == nil {
			t.Fatalf("stored plan (%v %v)", ok, err)
		}
		return sp.Plan.Delegate.Profile
	}
	defaultFile := filepath.Join(ts.home, agentDefaultFile)
	setDefault := func(body string) {
		t.Helper()
		if err := os.WriteFile(defaultFile, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Without a machine default the file's applies.
	j := waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "codex"}).JobID)
	if planProfile(j) != "gateway" || fa.last().Profile != "gateway" {
		t.Fatalf("file default: plan %q session %q", planProfile(j), fa.last().Profile)
	}
	// A machine default naming an overlay profile: read on each use, so
	// it applies without a restart, and only to the agent it covers.
	if _, e := profileSet(t, ts.ctl, map[string]any{"name": "fast", "spec": map[string]any{"codex": map[string]any{"model": "m"}}}); e != nil {
		t.Fatal(e)
	}
	setDefault(`{"profile":"fast"}`)
	j = waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "codex"}).JobID)
	if s := fa.last(); planProfile(j) != "fast" || s.Profile != "fast" || strings.Join(s.Args, " ") != "-c model=m" || len(s.Env) != 0 {
		t.Fatalf("machine default: plan %q session %q args %q env keys %v", planProfile(j), s.Profile, s.Args, envKeys(s.Env))
	}
	j = waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "claude"}).JobID)
	if s := fc.last(); planProfile(j) != "gateway" || s.Profile != "gateway" || s.Env["ANTHROPIC_MODEL"] != "claude-sonnet-5" {
		t.Fatalf("claude under a codex-only machine default: plan %q session %q env keys %v", planProfile(j), s.Profile, envKeys(s.Env))
	}
	// A machine default naming a profile that is gone: the file's default
	// holds, and the daemon says so once, by name, however many calls come.
	setDefault(`{"profile":"gone"}`)
	for i := 0; i < 2; i++ {
		j = waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "codex"}).JobID)
		if planProfile(j) != "gateway" || fa.last().Profile != "gateway" {
			t.Fatalf("missing machine default: plan %q session %q", planProfile(j), fa.last().Profile)
		}
	}
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(log.String()), "\n") {
		if strings.Contains(l, "machine default") {
			lines = append(lines, l)
		}
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "profile=gone") {
		t.Fatalf("%d log lines about the machine default: %q", len(lines), lines)
	}
	// Five decisions and the one mutation of profile.set.
	rows := auditRows(t, ts.home)
	mutations := 0
	for _, r := range rows {
		if r.Kind == "policy_mutation" && r.Op == "profile.set" && r.Detail == "profile fast" {
			mutations++
		}
	}
	if len(rows) != 6 || mutations != 1 {
		t.Fatalf("audit rows %d, mutations %d", len(rows), mutations)
	}
	// A profile the call names still wins over both defaults.
	j = waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "claude", "profile": "claude-only"}).JobID)
	if planProfile(j) != "claude-only" {
		t.Fatalf("named profile: %q", planProfile(j))
	}
	assertNoSecretValue(t, ts, j, log)
}
