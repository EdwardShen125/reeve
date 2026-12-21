package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// configureRPC is reeve.agent.configure as the owner over the control
// face: the job as answered.
func configureRPC(t *testing.T, h http.Handler, params map[string]any) wire.Job {
	t.Helper()
	_, resp := rpc(t, h, "", methodAgentConfigure, params, nil)
	var j wire.Job
	if err := json.Unmarshal(okResult(t, resp), &j); err != nil {
		t.Fatal(err)
	}
	return j
}

// configureFail is reeve.agent.configure when the call must be refused.
func configureFail(t *testing.T, h http.Handler, params map[string]any) *wire.Error {
	t.Helper()
	_, resp := rpc(t, h, "", methodAgentConfigure, params, nil)
	return wantError(t, resp, nil)
}

// readDefault is the machine default on disk: the document and the bytes.
func readDefault(t *testing.T, home string) (agentDefaultDoc, []byte) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(home, agentDefaultFile))
	if err != nil {
		t.Fatal(err)
	}
	var d agentDefaultDoc
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatalf("agent_default.json %s: %v", raw, err)
	}
	return d, raw
}

// configurePhases are the job.phase payloads of the job, in order.
func configurePhases(t *testing.T, evs []wire.Event) []configurePhasePayload {
	t.Helper()
	var out []configurePhasePayload
	for _, e := range evs {
		if e.Kind != wire.EvJobPhase {
			continue
		}
		var p configurePhasePayload
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			t.Fatalf("job.phase %s: %v", e.Payload, err)
		}
		out = append(out, p)
	}
	return out
}

// describeCard is reeve.describe's card as the owner sees it.
func describeCard(t *testing.T, h http.Handler) wire.Card {
	t.Helper()
	_, resp := rpc(t, h, "", "reeve.describe", nil, nil)
	var c wire.Card
	if err := json.Unmarshal(okResult(t, resp), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// cardAgent is the card's entry for the agent.
func cardAgent(t *testing.T, c wire.Card, name string) wire.AgentInfo {
	t.Helper()
	for _, a := range c.Agents {
		if a.Name == name {
			return a
		}
	}
	t.Fatalf("no agent %s on the card", name)
	return wire.AgentInfo{}
}

// a two-vendor card, as a daemon with codex and claude probed has it.
func twoVendorCard(now time.Time) wire.Card {
	c := builtCard(now)
	c.Agents = append(c.Agents, wire.AgentInfo{Name: "claude", Version: "2.1", Auth: "ok"})
	return c
}

// bothAgents registers codex and claude fakes on the server, both
// installed and ready, and answers them.
func bothAgents(ts execSrv) (codex, claude *fakeAdapter) {
	codex = &fakeAdapter{name: agentCodex, status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	claude = &fakeAdapter{name: agentClaude, status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts.s.opt.Agents.Register(claude)
	return codex, claude
}

// The owner's configure with verify: the job answers working in
// finalizing, one minimal model call per covered agent runs under the
// compiled profile (the secret in the session's environment and nowhere
// else), every permission request is refused without a request on the job,
// the scratch directory goes once each call answered, the switch is
// written 0600 with who and when, the card serves the new default at
// once, a delegate that names no profile compiles it, and the audit chain
// has the row.
func TestAgentConfigureVerifiesThenSwitchesTheDefault(t *testing.T) {
	fa := &fakeAdapter{name: agentCodex, status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newProfileServer(t, identity.Chain{}, profileRules(), fa, func(c *config.Config) {
		fileProfileConfig(c)
		c.Policy.Delegate.DefaultProfile = "claude-only"
	})
	_, fc := bothAgents(ts)
	ts.s.SetCard(twoVendorCard(time.Now().UTC()))
	log := withSecrets(ts, memSecrets{"LLAM_KEY": secretSentinel})
	release := make(chan struct{})
	answers := make(chan wire.ApprovalOutcome, 2)
	script := func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error) {
		if _, err := os.Stat(s.Worktree); err != nil {
			return agents.Result{}, err
		}
		sink.Event(ctx, wire.EvAgentMessage, map[string]any{"text": "OK"})
		out, err := sink.RequestApproval(ctx, wire.ApprovalRequest{
			Kind: "command", Title: "run a tool",
			Options: []wire.ApprovalOption{{OptionID: "allow-once", Kind: wire.ApprovalKindAllowOnce}, {OptionID: "reject-once", Kind: wire.ApprovalKindRejectOnce}},
		})
		if err != nil {
			return agents.Result{}, err
		}
		answers <- out
		<-release
		return agents.Result{Message: "OK", Usage: wire.Usage{InputTokens: 10, OutputTokens: 2}}, nil
	}
	fa.script, fc.script = script, script
	before := time.Now().UTC()
	j := configureRPC(t, ts.ctl, map[string]any{"profile": "gateway", "target": "win11-pro"})
	if j.State != wire.JobWorking || j.Phase != phaseFinalizing || j.Op != wire.OpConfigure || j.Principal != "local" {
		t.Fatalf("answered %s/%s op %q principal %q", j.State, j.Phase, j.Op, j.Principal)
	}
	waitFor(t, "the first verify call", func() bool { return fa.started() == 1 })
	if jj := getJob(t, ts, j.JobID); jj.State != wire.JobWorking || jj.Phase != phaseFinalizing {
		t.Fatalf("while verifying: %s/%s", jj.State, jj.Phase)
	}
	if list, _ := ts.s.opt.Jobs.Approvals(j.JobID); len(list) != 0 {
		t.Fatal("a verify call put an approval on the job")
	}
	close(release)
	j = waitTerminal(t, ts, j.JobID)
	if j.State != wire.JobCompleted {
		t.Fatalf("%s %+v", j.State, j.Result)
	}
	// Two calls, each refused without a request, codex then claude.
	for i := 0; i < 2; i++ {
		select {
		case out := <-answers:
			if out.Outcome != wire.ApprovalSelected || out.OptionID != "reject-once" {
				t.Fatalf("the verify call was answered %+v", out)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the verify call's permission request was not answered")
		}
	}
	if fa.started() != 1 || fc.started() != 1 {
		t.Fatalf("started codex %d claude %d", fa.started(), fc.started())
	}
	// The sessions: the compiled profile, the task, the ceiling, the
	// scratch directory under the data root.
	sc, sl := fa.last(), fc.last()
	if sc.Profile != "gateway" || sc.Task != "Reply with exactly: OK" || sc.Timeout != verifyTimeout || sl.Profile != "gateway" || len(sl.Args) != 0 {
		t.Fatalf("verify sessions: codex profile %q task %q timeout %s; claude profile %q args %q", sc.Profile, sc.Task, sc.Timeout, sl.Profile, sl.Args)
	}
	if !strings.Contains(strings.Join(sc.Args, " "), "model_providers.gw.env_key=LLAM_KEY") || sc.Env["LLAM_KEY"] != secretSentinel {
		t.Fatalf("codex args %q env keys %v", sc.Args, envKeys(sc.Env))
	}
	if sl.Env["ANTHROPIC_AUTH_TOKEN"] != secretSentinel || sl.Env["ANTHROPIC_MODEL"] != "claude-sonnet-5" {
		t.Fatalf("claude env keys %v", envKeys(sl.Env))
	}
	want := filepath.Join(realPath(t, ts.home), runDir, "verify-"+j.JobID)
	if sc.Worktree != want || sl.Worktree != want {
		t.Fatalf("worktrees %q %q", sc.Worktree, sl.Worktree)
	}
	if _, err := os.Stat(want); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the verify directory stayed behind: %v", err)
	}
	// The events: finalizing, the agent's messages, usage, then the
	// terminal summary.
	evs := events(t, ts, j.JobID)
	kinds := kindsOf(evs)
	if kinds[0] != wire.EvJobPhase || strings.Count(strings.Join(kinds, "|"), wire.EvAgentMessage) != 2 || strings.Contains(strings.Join(kinds, "|"), wire.EvApprovalRequested) {
		t.Fatalf("kinds %v", kinds)
	}
	phases := configurePhases(t, evs)
	if len(phases) != 2 || phases[0].Phase != "finalizing" || phases[1].Phase != wire.JobCompleted || phases[1].Reason != "" {
		t.Fatalf("phases %+v", phases)
	}
	if last := phases[1]; last.Detail != "profile gateway is the default for codex, claude" || last.Summary == nil || last.Summary.FinalMessage != last.Detail ||
		last.Summary.Usage == nil || last.Summary.Usage.InputTokens != 20 || last.Summary.Usage.OutputTokens != 4 || last.DurationMs == nil {
		t.Fatalf("terminal %+v", last)
	}
	if j.Result == nil || j.Result.FinalMessage != phases[1].Detail || j.Usage == nil || j.Usage.InputTokens != 20 {
		t.Fatalf("job result %+v usage %+v", j.Result, j.Usage)
	}
	// The switch on disk.
	doc, raw := readDefault(t, ts.home)
	if doc.Profile != "gateway" || doc.SetBy != "owner" || doc.SetAt.Before(before) || doc.SetAt.After(time.Now().UTC()) {
		t.Fatalf("agent_default.json %s", raw)
	}
	if fi, err := os.Stat(filepath.Join(ts.home, agentDefaultFile)); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi, err)
	}
	// The card at once, signed; a delegate that names no profile compiles
	// the new default (the fakes ask nothing more).
	fa.script, fc.script = nil, nil
	c := describeCard(t, ts.ctl)
	if a := cardAgent(t, c, agentCodex); a.Profile != "gateway" || a.Model != "gpt-6.1-sol" || a.Endpoint != "llm.internal" {
		t.Fatalf("card codex %+v", a)
	}
	if a := cardAgent(t, c, agentClaude); a.Profile != "gateway" || a.Model != "claude-sonnet-5" || a.Endpoint != "llm.internal" {
		t.Fatalf("card claude %+v", a)
	}
	if err := card.Verify(c, ts.pub); err != nil {
		t.Fatalf("the card does not verify: %v", err)
	}
	dj := waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": agentClaude}).JobID)
	if s := fc.last(); dj.State != wire.JobCompleted || s.Profile != "gateway" || s.Task != "x" || s.Env["ANTHROPIC_AUTH_TOKEN"] != secretSentinel {
		t.Fatalf("delegate under the new default: %s profile %q env keys %v", dj.State, s.Profile, envKeys(s.Env))
	}
	// The audit row, and the value nowhere.
	var found int
	for _, r := range auditRows(t, ts.home) {
		if r.Kind == "policy_mutation" && r.Op == wire.OpConfigure {
			found++
			if r.Outcome != "allowed" || r.Detail != "profile gateway" || r.Principal != "local" || r.Target != "win11-pro" {
				t.Fatalf("audit row %+v", r)
			}
		}
	}
	if found != 1 {
		t.Fatalf("%d configure rows", found)
	}
	assertNoSecretValue(t, ts, j, log)
}

// A verify call that fails ends the job failed with reason verify and the
// agent's name before the vendor's text (a value the vendor echoed is
// scrubbed), on the terminal event and on the job; the previous default
// is untouched: the same bytes, the same card. The audit row says failed.
func TestAgentConfigureFailedVerifyKeepsThePreviousDefault(t *testing.T) {
	fa := &fakeAdapter{name: agentCodex, status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newProfileServer(t, identity.Chain{}, profileRules(), fa, fileProfileConfig)
	_, fc := bothAgents(ts)
	ts.s.SetCard(twoVendorCard(time.Now().UTC()))
	log := withSecrets(ts, memSecrets{"LLAM_KEY": secretSentinel})
	// A default to keep: claude-only, switched without a verify.
	if j := waitTerminal(t, ts, configureRPC(t, ts.ctl, map[string]any{"profile": "claude-only", "verify": false}).JobID); j.State != wire.JobCompleted {
		t.Fatalf("first switch: %s", j.State)
	}
	before, rawBefore := readDefault(t, ts.home)
	cardBefore := describeCard(t, ts.ctl)
	if a := cardAgent(t, cardBefore, agentClaude); a.Profile != "claude-only" {
		t.Fatalf("card before %+v", a)
	}
	// Claude's vendor error, with the key echoed in it and long.
	vendor := "401 from llm.internal: the key " + secretSentinel + " was refused; " + strings.Repeat("see the provider's logs; ", 20)
	fc.script = func(context.Context, agents.Session, agents.Sink) (agents.Result, error) {
		return agents.Result{Usage: wire.Usage{InputTokens: 3}}, &agents.TurnError{Agent: agentClaude, Status: "failed", Message: vendor}
	}
	j := waitTerminal(t, ts, configureRPC(t, ts.ctl, map[string]any{"profile": "gateway"}).JobID)
	if j.State != wire.JobFailed {
		t.Fatalf("%s", j.State)
	}
	text := agentClaude + ": " + (&agents.TurnError{Agent: agentClaude, Status: "failed", Message: vendor}).Error()
	text = strings.ReplaceAll(text, secretSentinel, "[redacted]")
	phases := configurePhases(t, events(t, ts, j.JobID))
	if len(phases) != 2 || phases[1].Phase != wire.JobFailed || phases[1].Reason != "verify" || phases[1].Detail != text {
		t.Fatalf("phases %+v", phases)
	}
	if phases[1].Summary == nil || phases[1].Summary.Usage == nil || phases[1].Summary.Usage.InputTokens != 3 || j.Usage == nil || j.Usage.InputTokens != 3 {
		t.Fatalf("usage: event %+v job %+v", phases[1].Summary.Usage, j.Usage)
	}
	if j.Result == nil || j.Result.FinalMessage != text {
		t.Fatalf("job result %+v", j.Result)
	}
	if fa.started() != 1 || fc.started() != 1 {
		t.Fatalf("started codex %d claude %d", fa.started(), fc.started())
	}
	// Nothing moved.
	if after, rawAfter := readDefault(t, ts.home); after.Profile != before.Profile || string(rawAfter) != string(rawBefore) {
		t.Fatalf("the default was rewritten: %s", rawAfter)
	}
	if c := describeCard(t, ts.ctl); c.Sig.Value != cardBefore.Sig.Value {
		t.Fatal("the card was re-signed over a default that did not change")
	}
	var failed bool
	for _, r := range auditRows(t, ts.home) {
		if r.Kind == "policy_mutation" && r.Op == wire.OpConfigure && r.Outcome == "failed" {
			failed = true
			want := "profile gateway: " + cutAt(text, auditDetailMax)
			if r.Detail != want || len(r.Detail) > len("profile gateway: ")+auditDetailMax {
				t.Fatalf("failed row %q", r.Detail)
			}
		}
	}
	if !failed {
		t.Fatal("no failed row")
	}
	assertNoSecretValue(t, ts, j, log)
}

// An agent whose configuration its vendor refuses is not asked to verify:
// the job ends failed with reason agent and the vendor's text, nothing
// starts, and the previous default is untouched. Not reason verify (no
// call ran) and not auth_required (no login would change it).
func TestAgentConfigureOverAConfigTheVendorRefusesRunsNothing(t *testing.T) {
	vendor := "Error loading configuration: config.toml:10:12: `wire_api = \"chat\"` is no longer supported. How to fix: set `wire_api = \"responses\"` in your provider config."
	fa := &fakeAdapter{name: agentCodex, status: agents.Status{Installed: true, Auth: agents.AuthConfigRefused, Provider: "zai", Detail: vendor}}
	ts := newProfileServer(t, identity.Chain{}, profileRules(), fa, fileProfileConfig)
	_, fc := bothAgents(ts)
	ts.s.SetCard(twoVendorCard(time.Now().UTC()))
	_ = withSecrets(ts, memSecrets{"LLAM_KEY": secretSentinel})
	if j := waitTerminal(t, ts, configureRPC(t, ts.ctl, map[string]any{"profile": "claude-only", "verify": false}).JobID); j.State != wire.JobCompleted {
		t.Fatalf("first switch: %s", j.State)
	}
	before, rawBefore := readDefault(t, ts.home)
	j := waitTerminal(t, ts, configureRPC(t, ts.ctl, map[string]any{"profile": "gateway"}).JobID)
	if j.State != wire.JobFailed {
		t.Fatalf("%s", j.State)
	}
	phases := configurePhases(t, events(t, ts, j.JobID))
	if len(phases) != 2 || phases[1].Phase != wire.JobFailed || phases[1].Reason != reasonAgent || phases[1].Detail != "codex cannot run as configured: "+vendor {
		t.Fatalf("phases %+v", phases)
	}
	if fa.started() != 0 || fc.started() != 0 {
		t.Fatalf("started codex %d claude %d", fa.started(), fc.started())
	}
	if after, rawAfter := readDefault(t, ts.home); after.Profile != before.Profile || string(rawAfter) != string(rawBefore) {
		t.Fatalf("the default was rewritten: %s", rawAfter)
	}
}

// verify:false runs nothing: no Detect, no call; the switch is committed
// and the card says so.
func TestAgentConfigureWithoutVerifyRunsNothing(t *testing.T) {
	fa := &fakeAdapter{name: agentCodex, status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newProfileServer(t, identity.Chain{}, profileRules(), fa, fileProfileConfig)
	_, fc := bothAgents(ts)
	withSecrets(ts, memSecrets{"LLAM_KEY": secretSentinel})
	for _, params := range []map[string]any{{"profile": "gateway", "verify": false}, {"profile": "gateway", "verify": false, "target": ts.s.Card().NodeID}} {
		j := waitTerminal(t, ts, configureRPC(t, ts.ctl, params).JobID)
		if j.State != wire.JobCompleted || fa.started() != 0 || fc.started() != 0 {
			t.Fatalf("%s started codex %d claude %d", j.State, fa.started(), fc.started())
		}
		phases := configurePhases(t, events(t, ts, j.JobID))
		if len(phases) != 2 || phases[0].Phase != phaseFinalizing || phases[1].Phase != wire.JobCompleted {
			t.Fatalf("phases %+v", phases)
		}
		if doc, _ := readDefault(t, ts.home); doc.Profile != "gateway" {
			t.Fatalf("default %+v", doc)
		}
	}
	if a := cardAgent(t, describeCard(t, ts.ctl), agentCodex); a.Profile != "gateway" {
		t.Fatalf("card codex %+v", a)
	}
}

// Every refusal before a job exists: another node's target, no profile,
// a profile this node does not hold (profile_unknown), a secret this
// target lacks (invalid_params by name, never a value); nothing started,
// nothing stored. A profile for an agent that is not installed is a job
// that ends failed with reason agent, in the doctor's words.
func TestAgentConfigureRefusalsStoreNoJob(t *testing.T) {
	fa := &fakeAdapter{name: agentCodex, status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newProfileServer(t, identity.Chain{}, profileRules(), fa, func(c *config.Config) {
		fileProfileConfig(c)
		c.AgentProfiles["fast"] = config.Profile{Codex: &config.CodexProfile{Model: "m"}}
		c.AgentProfiles["ghostly"] = config.Profile{Claude: &config.ClaudeProfile{Env: map[string]string{"ANTHROPIC_API_KEY_FROM": "GHOST_KEY"}}}
	})
	log := withSecrets(ts, memSecrets{"LLAM_KEY": secretSentinel})
	cases := []struct {
		name, reason, detail, has string
		params                    map[string]any
	}{
		{"another target", "invalid_params", "target", "route it through the proxy", map[string]any{"profile": "gateway", "target": "mac-studio"}},
		{"no profile", "invalid_params", "profile", "profile is required", map[string]any{}},
		{"unknown profile", "profile_unknown", "profile", `profile "nope" is not defined on this target`, map[string]any{"profile": "nope"}},
		{"secret not set", "invalid_params", "profile", "profile ghostly needs secret GHOST_KEY, which is not set on this target", map[string]any{"profile": "ghostly"}},
	}
	for _, c := range cases {
		e := configureFail(t, ts.ctl, c.params)
		if e == nil {
			t.Fatalf("%s: answered a job", c.name)
		}
		if e.Code != wire.CodeInvalidParams || e.Data.Reason != c.reason || e.Data.Detail != c.detail || !strings.Contains(e.Message, c.has) {
			t.Fatalf("%s: %+v", c.name, e)
		}
	}
	// The secret store gone: the profile that needs one is refused by name.
	ts.s.opt.Secrets = nil
	if e := configureFail(t, ts.ctl, map[string]any{"profile": "gateway"}); e == nil || !strings.Contains(e.Message, "profile gateway needs secret LLAM_KEY") {
		t.Fatalf("no store: %+v", e)
	}
	if js, _ := ts.s.opt.Jobs.Jobs(""); len(js) != 0 || fa.started() != 0 {
		t.Fatalf("jobs %d started %d", len(js), fa.started())
	}
	// Codex not installed: a job, failed with reason agent.
	ts.s.opt.Agents = &agents.Registry{}
	ts.s.opt.Agents.Register(&fakeAdapter{name: agentCodex, status: agents.Status{Installed: false}})
	j := waitTerminal(t, ts, configureRPC(t, ts.ctl, map[string]any{"profile": "fast"}).JobID)
	phases := configurePhases(t, events(t, ts, j.JobID))
	if j.State != wire.JobFailed || len(phases) != 2 || phases[1].Reason != "agent" || phases[1].Detail != "codex is not installed on this node" || j.Result.FinalMessage != phases[1].Detail {
		t.Fatalf("%s phases %+v result %+v", j.State, phases, j.Result)
	}
	if _, err := os.Stat(filepath.Join(ts.home, agentDefaultFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a failed job wrote the default: %v", err)
	}
	// A profile for both vendors, claude alone installed: verified for
	// claude, committed, and the log says what was skipped.
	fc := &fakeAdapter{name: agentClaude, status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts.s.opt.Agents.Register(fc)
	ts.s.opt.Secrets = memSecrets{"LLAM_KEY": secretSentinel}
	j = waitTerminal(t, ts, configureRPC(t, ts.ctl, map[string]any{"profile": "gateway"}).JobID)
	if j.State != wire.JobCompleted || fc.started() != 1 || j.Result.FinalMessage != "profile gateway is the default for codex, claude" {
		t.Fatalf("%s started %d result %+v", j.State, fc.started(), j.Result)
	}
	var noted bool
	for _, l := range logLines(events(t, ts, j.JobID), "codex is not installed on this node") {
		noted = noted || strings.Contains(l, "verified for claude only")
	}
	if !noted {
		t.Fatal("the skipped agent is not on the job's log")
	}
	assertNoSecretValue(t, ts, j, log)
}

// pairConfigureSrv is a paired-principal fixture with a codex fake, a
// secretless profile and the card projected over them.
func pairConfigureSrv(t *testing.T, opt func(*config.Config)) pairSrv {
	t.Helper()
	srv := newPairSrv(t, opt)
	reg := &agents.Registry{}
	reg.Register(&fakeAdapter{name: agentCodex, status: agents.Status{Installed: true, Auth: agents.AuthReady}})
	srv.s.opt.Agents = reg
	srv.s.opt.Config.AgentProfiles = map[string]config.Profile{"fast": {Codex: &config.CodexProfile{Model: "m"}}}
	srv.s.SetCard(srv.s.Card())
	return srv
}

// The gate on the TLS face: a peer without the delegate surface is
// refused with delegate's refusal; with it, under configure owner, with
// configure.owner and a denied row; under approval the job goes
// auth-required on one configure request the owner decides: allowed runs
// it under the peer's name, a rejection ends it failed policy_denied, a
// cancel while pending ends it canceled with the request cancelled.
func TestAgentConfigureGateOnThePairedFace(t *testing.T) {
	ownerOnly := pairConfigureSrv(t, func(c *config.Config) { c.Policy.Configure = config.ConfigureOwner })
	approval := pairConfigureSrv(t, func(c *config.Config) { c.Policy.Configure = config.ConfigureApproval })
	params := map[string]any{"profile": "fast"}
	var we *wire.Error
	pair := func(srv pairSrv, surfaces []string) (caller, *rpcclient.Client) {
		t.Helper()
		a := newCaller(t)
		id := a.request(t, srv.url, surfaces)
		if _, err := approve(t, srv, id, surfaces, false); err != nil {
			t.Fatal(err)
		}
		token, _, err := a.poll(t, srv.url, id)
		if err != nil {
			t.Fatal(err)
		}
		return a, a.client(t, srv.url, token)
	}
	// Without the surface.
	_, c := pair(ownerOnly, []string{"exec"})
	err := c.Call(context.Background(), methodAgentConfigure, params, nil)
	if !errors.As(err, &we) || we.Code != wire.CodePolicyDenied || we.Data.Reason != "surface.exec" || !strings.Contains(err.Error(), "delegate is not a surface granted to") {
		t.Fatalf("without the surface: %v", err)
	}
	// With the surface, under owner.
	a, c := pair(ownerOnly, []string{"delegate"})
	err = c.Call(context.Background(), methodAgentConfigure, params, nil)
	if !errors.As(err, &we) || we.Code != wire.CodePolicyDenied || we.Data.Rule != "configure.owner" {
		t.Fatalf("under configure owner: %v", err)
	}
	var denied bool
	for _, r := range auditRows(t, ownerOnly.home) {
		if r.Kind == "policy_mutation" && r.Op == wire.OpConfigure && r.Outcome == "denied" && r.Principal == a.nodeID && r.Detail == "profile fast" {
			denied = true
		}
	}
	if !denied {
		t.Fatal("no denied row under configure owner")
	}
	if js, _ := ownerOnly.s.opt.Jobs.Jobs(""); len(js) != 0 {
		t.Fatalf("jobs %d", len(js))
	}
	// With the surface, under approval: a job, auth-required at once on
	// one configure request naming the profile and the node.
	a, c = pair(approval, []string{"delegate"})
	var j wire.Job
	if err := c.Call(context.Background(), methodAgentConfigure, params, &j); err != nil {
		t.Fatal(err)
	}
	if j.State != wire.JobAuthRequired || j.Principal != a.nodeID || j.Phase != "" {
		t.Fatalf("answered %s/%s principal %q", j.State, j.Phase, j.Principal)
	}
	pending := func(j wire.Job) wire.ApprovalRequest {
		t.Helper()
		resp, err := call(t, approval.ctl, "reeve.approvals.list", map[string]any{"jobId": j.JobID})
		if err != nil {
			t.Fatal(err)
		}
		var list []approvalView
		if err := json.Unmarshal(mustOK(t, resp, err), &list); err != nil || len(list) != 1 {
			t.Fatalf("approvals %v %s", err, mustOK(t, resp, err))
		}
		return list[0].Request
	}
	req := pending(j)
	if req.Kind != kindConfigure || req.PlanID != j.PlanID || req.Title != "make profile fast the default for codex on target" ||
		len(req.Options) != 2 || req.Options[0].OptionID != "allow-once" || req.Options[1].OptionID != "reject-once" {
		t.Fatalf("request %+v", req)
	}
	decide := func(j wire.Job, req wire.ApprovalRequest, o wire.ApprovalOutcome) {
		t.Helper()
		if _, err := call(t, approval.ctl, "reeve.approvals.decide", map[string]any{"jobId": j.JobID, "requestId": req.RequestID, "outcome": o}); err != nil {
			t.Fatal(err)
		}
	}
	decide(j, req, wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow-once"})
	j = waitTerminal(t, approvalPair(approval), j.JobID)
	if j.State != wire.JobCompleted {
		t.Fatalf("after allow: %s %+v", j.State, j.Result)
	}
	if doc, _ := readDefault(t, approval.home); doc.Profile != "fast" || doc.SetBy != a.nodeID {
		t.Fatalf("default %+v", doc)
	}
	if kinds := kindsOf(events(t, approvalPair(approval), j.JobID)); strings.Join(kinds, "|") != strings.Join([]string{wire.EvJobPhase, wire.EvApprovalRequested, wire.EvApprovalResolved, wire.EvJobPhase, wire.EvUsageReport, wire.EvJobPhase}, "|") {
		t.Fatalf("kinds %v", kinds)
	}
	if phases := configurePhases(t, events(t, approvalPair(approval), j.JobID)); len(phases) != 3 || phases[0].Phase != wire.JobSubmitted || phases[1].Phase != "finalizing" || phases[2].Phase != wire.JobCompleted {
		t.Fatalf("phases %+v", phases)
	}
	// A rejection: failed policy_denied, the default untouched.
	rawBefore, _ := os.ReadFile(filepath.Join(approval.home, agentDefaultFile))
	if err := c.Call(context.Background(), methodAgentConfigure, params, &j); err != nil {
		t.Fatal(err)
	}
	decide(j, pending(j), wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "reject-once"})
	j = waitTerminal(t, approvalPair(approval), j.JobID)
	if phases := configurePhases(t, events(t, approvalPair(approval), j.JobID)); j.State != wire.JobFailed || phases[len(phases)-1].Reason != "policy_denied" {
		t.Fatalf("after reject: %s phases %+v", j.State, phases)
	}
	if raw, _ := os.ReadFile(filepath.Join(approval.home, agentDefaultFile)); string(raw) != string(rawBefore) {
		t.Fatal("a rejected switch rewrote the default")
	}
	// A cancel while pending: canceled, the request cancelled.
	if err := c.Call(context.Background(), methodAgentConfigure, params, &j); err != nil {
		t.Fatal(err)
	}
	var canceled wire.Job
	if err := c.Call(context.Background(), "reeve.jobs.cancel", map[string]any{"jobId": j.JobID}, &canceled); err != nil {
		t.Fatal(err)
	}
	if canceled.State != wire.JobCanceled {
		t.Fatalf("after cancel: %s", canceled.State)
	}
	resolved := false
	for _, e := range events(t, approvalPair(approval), j.JobID) {
		if e.Kind == wire.EvApprovalResolved && strings.Contains(string(e.Payload), `"outcome":"cancelled"`) && strings.Contains(string(e.Payload), `"kind":"canceled"`) {
			resolved = true
		}
	}
	if !resolved {
		t.Fatal("the pending request was not cancelled")
	}
	if phases := configurePhases(t, events(t, approvalPair(approval), j.JobID)); phases[len(phases)-1].Reason != "canceled" {
		t.Fatalf("phases %+v", phases)
	}
	// The audit chain: the approvals as the approvals path writes them,
	// and one policy_mutation row per job by its outcome.
	var outcomes []string
	for _, r := range auditRows(t, approval.home) {
		if r.Kind == "policy_mutation" && r.Op == wire.OpConfigure && r.Principal == a.nodeID {
			outcomes = append(outcomes, r.Outcome)
		}
	}
	if strings.Join(outcomes, ",") != "allowed,denied,denied" {
		t.Fatalf("mutation rows %v", outcomes)
	}
}

// approvalPair is a pairSrv as the execSrv helpers read a job and its
// events over the control face.
func approvalPair(srv pairSrv) execSrv {
	return execSrv{testSrv: testSrv{s: srv.s, ctl: srv.ctl}, home: srv.home}
}

// Configuring the profile already in default re-verifies, rewrites the
// same content with a new setAt, and answers completed.
func TestAgentConfigureIsIdempotent(t *testing.T) {
	fa := &fakeAdapter{name: agentCodex, status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newProfileServer(t, identity.Chain{}, profileRules(), fa, func(c *config.Config) {
		c.AgentProfiles = map[string]config.Profile{"fast": {Codex: &config.CodexProfile{Model: "m"}}}
	})
	first := waitTerminal(t, ts, configureRPC(t, ts.ctl, map[string]any{"profile": "fast"}).JobID)
	d1, _ := readDefault(t, ts.home)
	clock := &fakeClock{t: d1.SetAt.Add(time.Hour)}
	ts.s.opt.Now = clock.Now
	second := waitTerminal(t, ts, configureRPC(t, ts.ctl, map[string]any{"profile": "fast"}).JobID)
	d2, raw := readDefault(t, ts.home)
	if first.State != wire.JobCompleted || second.State != wire.JobCompleted || fa.started() != 2 {
		t.Fatalf("%s %s started %d", first.State, second.State, fa.started())
	}
	if d2.Profile != "fast" || d2.SetBy != "owner" || !d2.SetAt.Equal(clock.Now()) || !strings.Contains(string(raw), `"setAt":"`) {
		t.Fatalf("rewritten %s", raw)
	}
	if a := cardAgent(t, describeCard(t, ts.ctl), agentCodex); a.Profile != "fast" || a.Model != "m" {
		t.Fatalf("card codex %+v", a)
	}
}

// The default is a file: a daemon opened again over the home applies it
// on its card and to a delegate. A configure job the last daemon left
// non-terminal is failed daemon restarted by the store's own rule, with
// its event.
func TestAgentConfigureSurvivesARestartAndAPendingJobIsFailed(t *testing.T) {
	fa := &fakeAdapter{name: agentCodex, status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newProfileServer(t, identity.Chain{}, profileRules(), fa, func(c *config.Config) {
		fileProfileConfig(c)
		c.Policy.Delegate.DefaultProfile = "claude-only"
	})
	_, fc := bothAgents(ts)
	withSecrets(ts, memSecrets{"LLAM_KEY": secretSentinel})
	if j := waitTerminal(t, ts, configureRPC(t, ts.ctl, map[string]any{"profile": "gateway"}).JobID); j.State != wire.JobCompleted {
		t.Fatalf("%s", j.State)
	}
	cfg := config.Default()
	cfg.Node.Name = "win11-pro"
	fileProfileConfig(cfg)
	cfg.Policy.Delegate.DefaultProfile = "claude-only"
	s2 := New(Options{
		Config: cfg, Key: ts.priv, Card: twoVendorCard(time.Now().UTC()), Version: "0.0.0-test", Methods: testMethods,
		Capabilities: []string{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Home: ts.home,
	})
	ctl2 := s2.ControlHandler()
	_, resp := rpc(t, ctl2, "", "reeve.describe", nil, nil)
	var c wire.Card
	if err := json.Unmarshal(okResult(t, resp), &c); err != nil {
		t.Fatal(err)
	}
	if a := cardAgent(t, c, agentCodex); a.Profile != "gateway" || a.Model != "gpt-6.1-sol" || a.Endpoint != "llm.internal" || s2.defaultProfileName() != "gateway" {
		t.Fatalf("reopened: %+v default %q", a, s2.defaultProfileName())
	}
	// A job still verifying when the daemon goes away: the next start
	// fails it, like every other job.
	release := make(chan struct{})
	fc.script = func(context.Context, agents.Session, agents.Sink) (agents.Result, error) {
		<-release
		return agents.Result{}, errors.New("the daemon went away")
	}
	j := configureRPC(t, ts.ctl, map[string]any{"profile": "claude-only"})
	waitFor(t, "the verify call", func() bool { return fc.started() == 2 })
	if err := ts.s.opt.Jobs.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := jobs.Open(ts.home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	jj, ok, err := st.Job(j.JobID)
	if err != nil || !ok || jj.State != wire.JobFailed {
		t.Fatalf("reopened job (%v %v): %+v", ok, err, jj)
	}
	evs, _ := st.Events(j.JobID, 0, 0)
	last := terminalPhase(t, evs)
	var pp phaseSummary
	if err := json.Unmarshal(last.Payload, &pp); err != nil || pp.Phase != wire.JobFailed || pp.Reason != "daemon restarted" {
		t.Fatalf("terminal phase %s", last.Payload)
	}
	close(release)
}

// hello advertises agent.configure with the profile methods, by a daemon
// with an agent and a job store; without either, none of them, and the
// method answers method_not_found.
func TestHelloAdvertisesAgentConfigure(t *testing.T) {
	fa := &fakeAdapter{name: agentCodex, status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, with := range []struct {
		agent bool
		jobs  bool
	}{{true, true}, {false, true}, {true, false}} {
		store, err := jobs.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		reg := &agents.Registry{}
		if with.agent {
			reg.Register(fa)
		}
		opt := Options{
			Config: &config.Config{Node: config.Node{Name: "win11-pro"}}, Key: priv, Card: builtCard(time.Now().UTC()), Version: "0.0.0-test",
			Methods: testMethods, Capabilities: []string{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Agents: reg,
		}
		if with.jobs {
			opt.Jobs = store
		}
		s := New(opt)
		_, resp := rpc(t, s.ControlHandler(), "", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
		var hello wire.HelloResult
		if err := resultInto(t, resp, &hello); err != nil {
			t.Fatal(err)
		}
		if got := slices.Contains(hello.ServerInfo.Methods, methodAgentConfigure); got != (with.agent && with.jobs) {
			t.Fatalf("agent %v jobs %v: advertised %v", with.agent, with.jobs, got)
		}
		if !with.jobs {
			if e := configureFail(t, s.ControlHandler(), map[string]any{"profile": "x"}); e.Code != wire.CodeMethodNotFound {
				t.Fatalf("without a store: %+v", e)
			}
		}
	}
}

// A caller the network face resolves to nobody is refused before any
// gate: principal_unknown, nothing stored.
func TestAgentConfigureNeedsAPrincipal(t *testing.T) {
	fa := &fakeAdapter{name: agentCodex, status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newProfileServer(t, identity.Chain{}, profileRules(), fa, fileProfileConfig)
	_, resp := rpc(t, ts.h, "10.0.0.9:1", methodAgentConfigure, map[string]any{"profile": "gateway"}, nil)
	if e := wantError(t, resp, nil); e.Code != wire.CodePrincipalUnknown {
		t.Fatalf("%+v", e)
	}
	if js, _ := ts.s.opt.Jobs.Jobs(""); len(js) != 0 {
		t.Fatalf("jobs %d", len(js))
	}
}
