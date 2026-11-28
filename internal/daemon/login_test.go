package daemon

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// scriptRunner is a runner that stands in for a vendor's login CLI: it
// prints its lines, then holds until released (or until ctx ends) and
// answers its exit code. It records the plan it was asked to run.
type scriptRunner struct {
	lines      []string
	code       int
	hold       bool
	printed    chan struct{}
	printedOne sync.Once
	release    chan struct{}
	mu         sync.Mutex
	plan       wire.ExecPlan
	calls      int
}

func (r *scriptRunner) run(ctx context.Context, x wire.ExecPlan, o exec.Options) (exec.Result, error) {
	r.mu.Lock()
	r.calls++
	r.plan = x
	r.mu.Unlock()
	for _, l := range r.lines {
		if o.Stdout != nil {
			_, _ = io.WriteString(o.Stdout, l+"\n")
		}
		o.Lines(l)
	}
	if r.printed != nil {
		r.printedOne.Do(func() { close(r.printed) })
	}
	if r.hold {
		select {
		case <-r.release:
		case <-ctx.Done():
			return exec.Result{ExitCode: -1, FailReason: "canceled"}, ctx.Err()
		}
	}
	return exec.Result{ExitCode: r.code, Duration: time.Millisecond}, nil
}

func (r *scriptRunner) ran() (wire.ExecPlan, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.plan, r.calls
}

// loginRPC is reeve.agent.login's job, or the refusal.
func loginRPC(t *testing.T, ts execSrv, network bool, params map[string]any) (wire.Job, *wire.Error) {
	t.Helper()
	h := ts.ctl
	if network {
		h = ts.h
	}
	_, resp := rpc(t, h, "", methodAgentLogin, params, nil)
	if resp.Error != nil {
		return wire.Job{}, resp.Error
	}
	var j wire.Job
	if err := json.Unmarshal(okResult(t, resp), &j); err != nil {
		t.Fatal(err)
	}
	return j, nil
}

// codexDeviceLines is what several published guides show `codex login
// --device-auth` printing: the code first, on a line that says so, then
// the URL on a line of its own, then the code again with its expiry.
var codexDeviceLines = []string{
	"Welcome to Codex [v0.144.6]",
	"OpenAI's command-line coding agent",
	"",
	"Follow these steps to sign in with ChatGPT using device code ABCD-EFGHI:",
	"1. Open this link in your browser and sign in to your account",
	"https://auth.openai.com/codex/device",
	"2. Enter this one-time code (expires in 15 minutes)",
	"ABCD-EFGHI",
	"Continue only if you started this login in Codex.",
}

// The parse: the first URL, the code on a line that speaks of one or
// standing alone, the expiry in minutes or seconds; one event only, and
// only once both are known.
func TestDeviceAuthParsesTheURLAndTheCodeOnce(t *testing.T) {
	d := &deviceAuth{agent: agentCodex}
	ready := 0
	for _, l := range []string{"noise HTTP-HEADER-X here", "Enter code XYZW-12345 soon", "see https://auth.openai.com/codex/device.", "expires in 90 seconds", "code ABCD-EFGH", "https://other.example/x"} {
		if d.feed(l) {
			ready++
		}
	}
	// Ready from the third line on; the first URL and the first code are
	// kept, the expiry is read after them.
	p, ok := d.payload()
	if ready != 4 || !ok || p != (wire.AuthRequiredPayload{Agent: "codex", URL: "https://auth.openai.com/codex/device", Code: "XYZW-12345", Prompt: authPrompt, ExpiresInSec: 90}) {
		t.Fatalf("ready %d payload %+v %v", ready, p, ok)
	}
	// The codex order: the code on its "device code" line, then the URL,
	// then the expiry.
	d = &deviceAuth{agent: agentCodex}
	for _, l := range codexDeviceLines {
		d.feed(l)
	}
	payload, _ := d.payload()
	if payload.Code != "ABCD-EFGHI" || payload.URL != "https://auth.openai.com/codex/device" || payload.ExpiresInSec != 900 {
		t.Fatalf("payload %+v", payload)
	}
	if !strings.Contains(d.text(), "Continue only if") {
		t.Fatalf("text %q", d.text())
	}
	// No code, no event.
	d = &deviceAuth{agent: agentCodex}
	if d.feed("https://auth.openai.com/codex/device") {
		t.Fatal("an event without a code")
	}
}

// The codex login: the job is detached, the CLI's lines are log.line
// events, the URL and the code travel as ONE auth.required event after
// them, the job is auth-required until the CLI exits 0, then completed,
// and the card shows the login (probed again, signed again).
func TestAgentLoginCodexEmitsAuthRequiredThenCompletes(t *testing.T) {
	r := &scriptRunner{lines: codexDeviceLines, code: 0, hold: true, printed: make(chan struct{}), release: make(chan struct{})}
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), r.run, time.Minute)
	ad := &probeAdapter{name: agentCodex, st: agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthLoginRequired}}
	register(ts, ad)
	j, e := loginRPC(t, ts, false, map[string]any{"agent": agentCodex})
	if e != nil {
		t.Fatal(e)
	}
	if j.Op != wire.OpLogin || j.Target != "win11-pro" || j.Principal != "local" || j.Deadline.Sub(j.CreatedAt) != loginCeiling {
		t.Fatalf("job %+v", j)
	}
	select {
	case <-r.printed:
	case <-time.After(10 * time.Second):
		t.Fatal("the CLI never printed")
	}
	waitState(t, ts, j.JobID, wire.JobAuthRequired)
	auths, logs := 0, 0
	var lastLogSeq, authSeq uint64
	for _, ev := range events(t, ts, j.JobID) {
		switch ev.Kind {
		case wire.EvAuthRequired:
			auths++
			authSeq = ev.Seq
			var p wire.AuthRequiredPayload
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
				t.Fatal(err)
			}
			if p.Agent != "codex" || p.URL != "https://auth.openai.com/codex/device" || p.Code != "ABCD-EFGHI" || p.Prompt != authPrompt || p.ExpiresInSec != 900 {
				t.Fatalf("auth.required %+v", p)
			}
		case wire.EvLogLine:
			logs++
			lastLogSeq = ev.Seq
		}
	}
	if auths != 1 || logs != len(codexDeviceLines) || lastLogSeq > authSeq {
		t.Fatalf("auth %d logs %d lastLog %d auth %d", auths, logs, lastLogSeq, authSeq)
	}
	plan, calls := r.ran()
	if calls != 1 || plan.Cmd != "codex login --device-auth" || plan.Cwd != "home://" || !plan.Egress || plan.TimeoutSec != 600 {
		t.Fatalf("runner plan %+v calls %d", plan, calls)
	}
	// The human completes the login; the CLI exits 0; the card follows.
	ad.setStatus(agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthReady})
	close(r.release)
	j = waitTerminal(t, ts, j.JobID)
	if j.State != wire.JobCompleted || j.Result == nil || !strings.Contains(j.Result.FinalMessage, "Continue only if") {
		t.Fatalf("job %+v result %+v", j, j.Result)
	}
	if a := waitCardAgent(t, ts, agentCodex, card.AuthOK); a.Version != "0.144.6" {
		t.Fatalf("card %+v", a)
	}
}

// A CLI that exits non-zero fails the job with reason login and its last
// lines as the text; the card is probed again and says what it says.
func TestAgentLoginCodexFailsWithTheCLILastLines(t *testing.T) {
	r := &scriptRunner{lines: []string{"device code ABCD-EFGH:", "https://auth.openai.com/codex/device", "device code login is not enabled for this Codex server"}, code: 1}
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), r.run, time.Minute)
	register(ts, &probeAdapter{name: agentCodex, st: agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthLoginRequired}})
	j, e := loginRPC(t, ts, false, map[string]any{"agent": agentCodex})
	if e != nil {
		t.Fatal(e)
	}
	j = waitTerminal(t, ts, j.JobID)
	if j.State != wire.JobFailed {
		t.Fatalf("job %+v", j)
	}
	last := events(t, ts, j.JobID)
	var pp phasePayload
	if err := json.Unmarshal(last[len(last)-1].Payload, &pp); err != nil || pp.Phase != wire.JobFailed || pp.Reason != reasonLogin || pp.ExitCode == nil || *pp.ExitCode != 1 {
		t.Fatalf("terminal phase %+v %v", pp, err)
	}
	if j.Result == nil || !strings.HasSuffix(j.Result.FinalMessage, "device code login is not enabled for this Codex server") {
		t.Fatalf("text %+v", j.Result)
	}
}

// The ceiling ends the job failed with reason timeout.
func TestAgentLoginCodexCeilingIsATimeout(t *testing.T) {
	old := loginCeiling
	loginCeiling = 200 * time.Millisecond
	t.Cleanup(func() { loginCeiling = old })
	r := &scriptRunner{hold: true, release: make(chan struct{})}
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), r.run, time.Minute)
	register(ts, &probeAdapter{name: agentCodex, st: agents.Status{Installed: true, Auth: agents.AuthLoginRequired}})
	j, e := loginRPC(t, ts, false, map[string]any{"agent": agentCodex})
	if e != nil {
		t.Fatal(e)
	}
	j = waitTerminal(t, ts, j.JobID)
	if j.State != wire.JobFailed {
		t.Fatalf("job %+v", j)
	}
	evs := events(t, ts, j.JobID)
	var pp phasePayload
	if err := json.Unmarshal(evs[len(evs)-1].Payload, &pp); err != nil || pp.Reason != reasonTimeout {
		t.Fatalf("terminal phase %+v", pp)
	}
}

// Claude Code's login needs a pasted code on stdin: the job ends at once,
// failed with reason interactive, the text names the vendor's own way,
// and nothing ran.
func TestAgentLoginClaudeIsRefusedWithTheSetupTokenFinding(t *testing.T) {
	fr := &fakeRunner{}
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), fr.run, time.Minute)
	register(ts, &probeAdapter{name: agentClaude, st: agents.Status{Installed: true, Auth: agents.AuthLoginRequired}})
	j, e := loginRPC(t, ts, false, map[string]any{"agent": agentClaude})
	if e != nil {
		t.Fatal(e)
	}
	if j.State != wire.JobFailed || j.Result == nil {
		t.Fatalf("job %+v", j)
	}
	text := j.Result.FinalMessage
	for _, want := range []string{"claude setup-token", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN_FROM", "reeve secret set", "Remote Control"} {
		if !strings.Contains(text, want) {
			t.Fatalf("text lacks %q: %q", want, text)
		}
	}
	if fr.calls != 0 {
		t.Fatal("something ran for a login that needs a terminal")
	}
	// One event, the terminal phase, carrying the finding: nothing ran, so
	// there is no log line to print it a second time.
	evs := events(t, ts, j.JobID)
	if len(evs) != 1 {
		t.Fatalf("%d events, want the terminal phase alone", len(evs))
	}
	var pp phasePayload
	if err := json.Unmarshal(evs[0].Payload, &pp); err != nil || pp.Reason != reasonInteractive || pp.Phase != wire.JobFailed ||
		!strings.Contains(pp.StdoutTail, "claude setup-token") {
		t.Fatalf("terminal phase %+v", pp)
	}
	rows := auditRows(t, ts.home)
	if len(rows) == 0 || rows[len(rows)-1].Op != wire.OpLogin || rows[len(rows)-1].Outcome != "failed" {
		t.Fatalf("audit %+v", rows)
	}
}

// The refusals and the gate: an unknown agent, another target, an agent
// not installed, a paired principal without the delegate surface, and
// the owner and a paired principal with it.
func TestAgentLoginRefusalsAndGate(t *testing.T) {
	fr := &fakeRunner{result: exec.Result{ExitCode: 0}}
	ts := newAssistServer(t, surfaceResolver{subject: "pair:ed19:aaaa", surfaces: []string{"exec"}}, setupRules("allow", "on-risk"), fr.run, time.Minute)
	register(ts, &probeAdapter{name: agentCodex, st: agents.Status{Installed: true, Auth: agents.AuthLoginRequired}}, &probeAdapter{name: agentClaude, st: agents.Status{Auth: agents.AuthUnknown}})
	_, e := loginRPC(t, ts, false, map[string]any{"agent": "ghost"})
	if e == nil || e.Code != wire.CodeInvalidParams || e.Data.Detail != "agent" {
		t.Fatalf("unknown agent: %+v", e)
	}
	_, e = loginRPC(t, ts, false, map[string]any{"agent": agentCodex, "target": "mac-studio"})
	if e == nil || e.Code != wire.CodeInvalidParams || e.Data.Detail != "target" {
		t.Fatalf("other target: %+v", e)
	}
	_, e = loginRPC(t, ts, false, map[string]any{"agent": agentClaude})
	if e == nil || e.Code != wire.CodeInvalidParams || !strings.Contains(e.Message, "not installed") || !strings.Contains(e.Message, "reeve setup claude") {
		t.Fatalf("not installed: %+v", e)
	}
	// claude is registered and not installed: the install comes first.
	_, e = loginRPC(t, ts, true, map[string]any{"agent": agentCodex})
	// The reason is surface.exec as it is for every job gate.
	if e == nil || e.Code != wire.CodePolicyDenied || e.Data.Reason != "surface.exec" || !strings.Contains(e.Message, "delegate") {
		t.Fatalf("paired without delegate: %+v data %+v", e, e.Data)
	}
	delegate := newAssistServer(t, surfaceResolver{subject: "pair:ed19:aaaa", surfaces: []string{"delegate"}}, setupRules("allow", "on-risk"), fr.run, time.Minute)
	register(delegate, &probeAdapter{name: agentCodex, st: agents.Status{Installed: true, Auth: agents.AuthLoginRequired}})
	j, e := loginRPC(t, delegate, true, map[string]any{"agent": agentCodex})
	if e != nil || j.JobID == "" || j.Principal != "pair:ed19:aaaa" {
		t.Fatalf("paired with delegate: %+v %+v", j, e)
	}
	waitTerminal(t, delegate, j.JobID)
	stranger := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), fr.run, time.Minute)
	_, resp := rpc(t, stranger.h, "", methodAgentLogin, map[string]any{"agent": agentCodex}, nil)
	if e := wantError(t, resp, nil); e.Code != wire.CodePrincipalUnknown {
		t.Fatalf("stranger: %+v", e)
	}
	bare := newServerWith(t, identity.Chain{})
	_, resp = rpc(t, bare.ctl, "", methodAgentLogin, map[string]any{"agent": agentCodex}, nil)
	if e := wantError(t, resp, nil); e.Code != wire.CodeMethodNotFound {
		t.Fatalf("no store: %+v", e)
	}
}

// Cancel while the CLI waits for the human: the job ends canceled, as a
// job waiting in auth-required does.
func TestAgentLoginCancelEndsCanceled(t *testing.T) {
	r := &scriptRunner{lines: codexDeviceLines, hold: true, printed: make(chan struct{}), release: make(chan struct{})}
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), r.run, time.Minute)
	register(ts, &probeAdapter{name: agentCodex, st: agents.Status{Installed: true, Auth: agents.AuthLoginRequired}})
	j, e := loginRPC(t, ts, false, map[string]any{"agent": agentCodex})
	if e != nil {
		t.Fatal(e)
	}
	<-r.printed
	waitState(t, ts, j.JobID, wire.JobAuthRequired)
	_, resp := rpc(t, ts.ctl, "", "reeve.jobs.cancel", map[string]any{"jobId": j.JobID}, nil)
	if resp.Error != nil {
		t.Fatal(resp.Error)
	}
	j = waitTerminal(t, ts, j.JobID)
	if j.State != wire.JobCanceled {
		t.Fatalf("job %+v", j)
	}
}
