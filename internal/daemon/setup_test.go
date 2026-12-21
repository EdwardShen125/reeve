package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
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
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// newAssistServer is a daemon built the way serve builds one, so hello
// advertises what the store enables: a job store, an audit chain and a
// data root under one temp home, a policy, the fake runner, and the
// registry (empty: the test registers what it needs).
func newAssistServer(t *testing.T, res identity.Resolver, r policy.Rules, run Runner, window time.Duration) execSrv {
	t.Helper()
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
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Node: config.Node{Name: "win11-pro"}, Listen: "127.0.0.1:4747", Network: config.Network{TLS: config.TLSAuto}}
	cfg.Policy.ApprovalWindowSec = int(window / time.Second)
	s := New(Options{
		Config: cfg, Resolver: res, Key: priv, Card: builtCard(time.Now().UTC()),
		Version: "0.0.0-test", Methods: testMethods, Capabilities: []string{},
		Log:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		Home: home, Jobs: store, Policy: policy.New(r), Runner: run, Audit: aud, ApprovalWindow: window,
		Agents: &agents.Registry{},
	})
	return execSrv{testSrv: testSrv{s: s, h: s.Handler(), ctl: s.ControlHandler(), pub: priv.Public().(ed25519.PublicKey), priv: priv}, home: home}
}

// recordingRunner is the fake runner, remembering the last plan it ran.
type recordingRunner struct {
	fakeRunner
	mu   sync.Mutex
	last wire.ExecPlan
}

func (r *recordingRunner) run(ctx context.Context, x wire.ExecPlan, o exec.Options) (exec.Result, error) {
	r.mu.Lock()
	r.last = x
	r.mu.Unlock()
	return r.fakeRunner.run(ctx, x, o)
}

func (r *recordingRunner) ran() wire.ExecPlan {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}

// setupRules allows home:// for the installer and asks nothing of a
// pre-approved command; the test sets egress and execApproval.
func setupRules(egress, approval string, allow ...string) policy.Rules {
	return policy.Rules{Repos: []string{"home://"}, CommandsAllow: allow, MaxSec: 3600, Egress: egress, ExecApproval: approval}
}

// probeAdapter is a registry adapter whose Detect answers a status the
// test may change between calls, and counts the calls.
type probeAdapter struct {
	name    string
	mu      sync.Mutex
	st      agents.Status
	detects atomic.Int32
}

func (p *probeAdapter) Name() string { return p.name }

func (p *probeAdapter) Detect(context.Context, agents.Env) (agents.Status, error) {
	p.detects.Add(1)
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.st, nil
}

func (p *probeAdapter) Start(context.Context, agents.Session, agents.Sink) (agents.Run, error) {
	return nil, errors.New("not used")
}

func (p *probeAdapter) setStatus(st agents.Status) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.st = st
}

// register adds the adapters to the server's registry.
func register(ts execSrv, ads ...agents.Adapter) {
	ts.s.opt.Agents = &agents.Registry{}
	for _, a := range ads {
		ts.s.opt.Agents.Register(a)
	}
}

// setupRPC is reeve.setup.prepare's plan, or the refusal.
func setupRPC(t *testing.T, h http.Handler, params map[string]any) (wire.Plan, *wire.Error) {
	t.Helper()
	_, resp := rpc(t, h, "", methodSetupPrepare, params, nil)
	if resp.Error != nil {
		return wire.Plan{}, resp.Error
	}
	var p wire.Plan
	if err := json.Unmarshal(okResult(t, resp), &p); err != nil {
		t.Fatal(err)
	}
	return p, nil
}

// platform pins the installer choice for a test: the OS and the programs
// on the PATH.
func platform(t *testing.T, goos string, onPath ...string) {
	t.Helper()
	oldGOOS, oldLook := setupGOOS, setupLookPath
	setupGOOS = goos
	setupLookPath = func(string) (string, error) { return "", errors.New("not found") }
	for _, name := range onPath {
		setupLookPath = func(name string) func(string) (string, error) {
			return func(n string) (string, error) {
				if n == name {
					return "/" + name, nil
				}
				return "", errors.New("not found")
			}
		}(name)
	}
	t.Cleanup(func() { setupGOOS, setupLookPath = oldGOOS, oldLook })
}

// The platform picks exactly one of the vendor's installers, and the plan
// is the vendor's line, verbatim, through a shell only when the line is a
// pipeline (the runner has none), under home://, 900 s, egress on, with
// approval always required as the install kind.
func TestSetupPreparePicksTheVendorsInstallerForThePlatform(t *testing.T) {
	codexSh := `sh -c 'curl -fsSL https://chatgpt.com/codex/install.sh | sh'`
	claudeSh := `sh -c 'curl -fsSL https://claude.ai/install.sh | bash'`
	cases := []struct {
		goos, agent, want string
		path              []string
	}{
		{"darwin", "codex", "brew install --cask codex", []string{"brew"}},
		{"darwin", "claude", claudeSh, nil},
		{"windows", "codex", `powershell -ExecutionPolicy ByPass -c "irm https://chatgpt.com/codex/install.ps1 | iex"`, nil},
		{"windows", "claude", "winget install -e --id Anthropic.ClaudeCode", []string{"winget"}},
		{"linux", "codex", codexSh, []string{"brew", "winget"}},
	}
	for _, c := range cases {
		// The command pre-approved and egress allowed: nothing but the
		// install kind may remain.
		ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk", c.want), (&fakeRunner{}).run, time.Minute)
		register(ts, &probeAdapter{name: agentCodex}, &probeAdapter{name: agentClaude})
		platform(t, c.goos, c.path...)
		p, e := setupRPC(t, ts.ctl, map[string]any{"agent": c.agent})
		if e != nil {
			t.Fatalf("%s %s: %+v", c.goos, c.agent, e)
		}
		x := p.Exec
		if p.Op != "exec" || p.Target != "win11-pro" || x == nil || x.Cmd != c.want || x.Cwd != "home://" || x.TimeoutSec != 900 || !x.Egress || x.Env != nil || x.Stdin != nil {
			t.Fatalf("%s %s: plan %+v exec %+v", c.goos, c.agent, p, x)
		}
		if !p.NeedsApproval || strings.Join(p.ApprovalKinds, ",") != "install" {
			t.Fatalf("%s %s: approval %+v", c.goos, c.agent, p.ApprovalKinds)
		}
		if p.Setup == nil || p.Setup.Agent != c.agent {
			t.Fatalf("%s %s: setup %+v", c.goos, c.agent, p.Setup)
		}
		// The detail shows the vendor's line, the cmd is what the runner
		// executes (the line through a shell when it is a pipeline).
		vendor := strings.TrimSuffix(strings.TrimPrefix(c.want, "sh -c '"), "'")
		if !strings.Contains(p.Summary, "install "+c.agent+" on "+c.goos+"/") || !strings.Contains(p.Detail, c.goos+"/") || !strings.Contains(p.Detail, vendor) {
			t.Fatalf("%s %s: summary %q detail %q", c.goos, c.agent, p.Summary, p.Detail)
		}
		// The other installers are named, each the vendor's line.
		for _, other := range vendorLines(c.agent) {
			if !strings.Contains(p.Detail, other) {
				t.Fatalf("%s %s: detail lacks %s: %q", c.goos, c.agent, other, p.Detail)
			}
		}
		if d, err := p.Digest(); err != nil || d != p.Hash {
			t.Fatalf("%s %s: hash %v", c.goos, c.agent, err)
		}
	}
}

// vendorLines is the agent's four official lines.
func vendorLines(agent string) []string {
	var out []string
	for _, i := range installers[agent].all() {
		out = append(out, i.vendor)
	}
	return out
}

// Approval is always required: a policy that would pre-approve the
// command and allow egress still leaves the install kind; ask adds egress
// and command as it does for an exec; a deny is a refusal with the rule.
func TestSetupPrepareAlwaysNeedsApproval(t *testing.T) {
	cases := []struct {
		name  string
		rules policy.Rules
		want  []string
		rule  string
	}{
		{"allow", setupRules("allow", "on-risk", "brew install --cask *"), []string{"install"}, ""},
		{"egress ask", setupRules("ask", "on-risk", "brew install --cask *"), []string{"install", "egress"}, ""},
		{"always asks", setupRules("allow", "always", "brew install --cask *"), []string{"install", "command"}, ""},
		{"on-risk", setupRules("ask", "on-risk"), []string{"install", "command", "egress"}, ""},
		{"egress deny", setupRules("deny", "on-risk", "brew install --cask *"), nil, "egress"},
		{"commands.deny", setupRules("allow", "never", "brew install --cask *"), nil, "commands.deny"},
	}
	for _, c := range cases {
		r := c.rules
		if c.rule == "commands.deny" {
			r.CommandsDeny = []string{"brew *"}
		}
		ts := newAssistServer(t, identity.Chain{}, r, (&fakeRunner{}).run, time.Minute)
		register(ts, &probeAdapter{name: agentCodex})
		platform(t, "darwin", "brew")
		p, e := setupRPC(t, ts.ctl, map[string]any{"agent": agentCodex})
		if c.rule != "" {
			if e == nil || e.Code != wire.CodePolicyDenied || e.Data.Rule != c.rule {
				t.Fatalf("%s: %+v", c.name, e)
			}
			continue
		}
		if e != nil {
			t.Fatalf("%s: %+v", c.name, e)
		}
		if !p.NeedsApproval || !slices.Equal(p.ApprovalKinds, c.want) {
			t.Fatalf("%s: needsApproval %v kinds %v, want %v", c.name, p.NeedsApproval, p.ApprovalKinds, c.want)
		}
	}
}

// An owner who narrowed repos.allow to a source tree still installs the
// agent: the installer's home:// is the daemon's choice, not a root the
// policy is asked for, so the plan comes back with its kinds and not as
// policy denied (a narrower list once made `setup` unusable on a target).
func TestSetupPrepareIsAskedNoRoot(t *testing.T) {
	r := setupRules("allow", "on-risk", "brew install --cask *")
	r.Repos = []string{"home://src"}
	ts := newAssistServer(t, identity.Chain{}, r, (&fakeRunner{}).run, time.Minute)
	register(ts, &probeAdapter{name: agentCodex})
	platform(t, "darwin", "brew")
	p, e := setupRPC(t, ts.ctl, map[string]any{"agent": agentCodex})
	if e != nil || !p.NeedsApproval || !slices.Equal(p.ApprovalKinds, []string{"install"}) {
		t.Fatalf("under [home://src]: %+v kinds %v", e, p.ApprovalKinds)
	}
}

// A pipeline is a shell control character under the exec rules: on a
// platform whose installer is the script, the plan is refused by
// commands.shell until the owner allows that exact line.
func TestSetupPrepareRunsTheExecRulesOnAScriptInstaller(t *testing.T) {
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	register(ts, &probeAdapter{name: agentCodex})
	platform(t, "linux")
	_, e := setupRPC(t, ts.ctl, map[string]any{"agent": agentCodex})
	if e == nil || e.Data.Rule != "commands.shell" {
		t.Fatalf("a pipeline rides on no allow list: %+v", e)
	}
	ts.s.opt.Policy = policy.New(setupRules("allow", "on-risk", `sh -c 'curl -fsSL https://chatgpt.com/codex/install.sh | sh'`))
	p, e := setupRPC(t, ts.ctl, map[string]any{"agent": agentCodex})
	if e != nil || strings.Join(p.ApprovalKinds, ",") != "install" {
		t.Fatalf("the exact line allowed: %+v %+v", p, e)
	}
}

// The refusals before any plan: an agent the registry does not know, a
// target that is another node, and a paired principal without the exec
// surface, which the policy's gate 2 refuses as it does an exec.
func TestSetupPrepareRefusals(t *testing.T) {
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	register(ts, &probeAdapter{name: agentCodex})
	platform(t, "darwin", "brew")
	_, e := setupRPC(t, ts.ctl, map[string]any{"agent": "ghost"})
	if e == nil || e.Code != wire.CodeInvalidParams || e.Data.Reason != "invalid_params" || e.Data.Detail != "agent" || !strings.Contains(e.Message, "codex") {
		t.Fatalf("unknown agent: %+v", e)
	}
	_, e = setupRPC(t, ts.ctl, map[string]any{"agent": agentCodex, "target": "mac-studio"})
	if e == nil || e.Code != wire.CodeInvalidParams || e.Data.Detail != "target" {
		t.Fatalf("other target: %+v", e)
	}
	paired := newAssistServer(t, pairResolver{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	register(paired, &probeAdapter{name: agentCodex})
	_, e = setupRPC(t, paired.h, map[string]any{"agent": agentCodex})
	if e == nil || e.Code != wire.CodePolicyDenied || e.Data.Rule != "surface.exec" {
		t.Fatalf("paired without exec: %+v", e)
	}
	_, e = setupRPC(t, paired.ctl, map[string]any{"agent": agentCodex})
	if e != nil {
		t.Fatalf("the owner over the control face: %+v", e)
	}
	// Without a job store the method is not found; doctor still is.
	bare := newServerWith(t, identity.Chain{})
	_, resp := rpc(t, bare.ctl, "", methodSetupPrepare, map[string]any{"agent": agentCodex}, nil)
	if e := wantError(t, resp, nil); e.Code != wire.CodeMethodNotFound {
		t.Fatalf("no store: %+v", e)
	}
}

// exec.run of a setup plan asks an install approval whose title names the
// agent and the command; approved, the installer runs, the job completes,
// and the card shows the agent installed (probed again, signed again).
func TestSetupRunAsksInstallThenReprobesTheCard(t *testing.T) {
	fr := &recordingRunner{fakeRunner: fakeRunner{result: exec.Result{ExitCode: 0}}}
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk", "brew install --cask *"), fr.run, time.Minute)
	ad := &probeAdapter{name: agentCodex, st: agents.Status{Auth: agents.AuthUnknown}}
	register(ts, ad)
	platform(t, "darwin", "brew")
	before := ad.detects.Load()
	p, e := setupRPC(t, ts.ctl, map[string]any{"agent": agentCodex})
	if e != nil {
		t.Fatal(e)
	}
	j := runOK(t, ts, p.PlanID)
	j = waitState(t, ts, j.JobID, wire.JobAuthRequired)
	list, err := ts.s.opt.Jobs.Approvals(j.JobID)
	if err != nil || len(list) != 1 {
		t.Fatalf("approvals %v %v", list, err)
	}
	req := list[0].Approval.Request
	if req.Kind != "install" || req.PlanID != p.PlanID || !strings.Contains(req.Title, "codex") || !strings.Contains(req.Title, "brew install --cask codex") || !strings.Contains(req.Description, "Homebrew") {
		t.Fatalf("request %+v", req)
	}
	if !strings.Contains(string(req.Subject), `"kind":"install"`) || !strings.Contains(string(req.Subject), "brew install --cask codex") {
		t.Fatalf("subject %s", req.Subject)
	}
	if fr.calls != 0 || ad.detects.Load() != before {
		t.Fatal("something ran before the approval")
	}
	// The installer "ran": codex is now installed and not logged in.
	ad.setStatus(agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthLoginRequired})
	decide(t, ts, j.JobID, req.RequestID, "allow-once")
	j = waitTerminal(t, ts, j.JobID)
	if j.State != wire.JobCompleted || fr.calls != 1 || fr.ran().Cmd != "brew install --cask codex" || fr.ran().Cwd != "home://" {
		t.Fatalf("job %+v calls %d plan %+v", j, fr.calls, fr.ran())
	}
	c := waitCardAgent(t, ts, agentCodex, card.AuthExpired)
	if c.Version != "0.144.6" || c.Auth != card.AuthExpired || ad.detects.Load() != before+1 {
		t.Fatalf("card %+v detects %d", c, ad.detects.Load())
	}
	if k := agentCapability(describeCard(t, ts.ctl)); k == nil || k.Version != "0.144.6" || k.Status != "degraded" || k.Auth != card.AuthExpired {
		t.Fatalf("capability %+v", k)
	}
	if err := card.Verify(describeCard(t, ts.ctl), ts.pub); err != nil {
		t.Fatalf("re-signed card does not verify: %v", err)
	}
	rows := auditRows(t, ts.home)
	if !slices.ContainsFunc(rows, func(r audit.Row) bool { return r.Op == methodSetupPrepare && r.Outcome == "allowed" }) || !slices.ContainsFunc(rows, func(r audit.Row) bool { return r.Kind == "approval" && r.Rule == "install" }) {
		t.Fatalf("audit rows %+v", rows)
	}
}

// Rejected, the installer never runs and the card is as it was: the
// re-probe finds the agent still missing.
func TestSetupRunRejectedLeavesTheCardAlone(t *testing.T) {
	fr := &fakeRunner{result: exec.Result{ExitCode: 0}}
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), fr.run, time.Minute)
	ad := &probeAdapter{name: agentClaude, st: agents.Status{Auth: agents.AuthUnknown}}
	register(ts, ad)
	platform(t, "darwin", "brew")
	p, e := setupRPC(t, ts.ctl, map[string]any{"agent": agentClaude})
	if e != nil {
		t.Fatal(e)
	}
	j := waitState(t, ts, runOK(t, ts, p.PlanID).JobID, wire.JobAuthRequired)
	list, _ := ts.s.opt.Jobs.Approvals(j.JobID)
	decide(t, ts, j.JobID, list[0].Approval.Request.RequestID, "reject-once")
	j = waitTerminal(t, ts, j.JobID)
	if j.State != wire.JobRejected || j.Phase != "" || fr.calls != 0 {
		t.Fatalf("job %+v calls %d", j, fr.calls)
	}
	waitDetects(t, ad, 1)
	if c := describeCard(t, ts.ctl); slices.ContainsFunc(c.Agents, func(a wire.AgentInfo) bool { return a.Name == agentClaude }) {
		t.Fatal("a rejected install put the agent on the card")
	}
}

// hello advertises the three methods with a store, and doctor without one.
func TestHelloAdvertisesTheAssistMethods(t *testing.T) {
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	_, resp := rpc(t, ts.ctl, "", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
	var out wire.HelloResult
	if err := resultInto(t, resp, &out); err != nil {
		t.Fatal(err)
	}
	for _, m := range assistMethods {
		if !slices.Contains(out.ServerInfo.Methods, m) {
			t.Fatalf("hello lacks %s: %v", m, out.ServerInfo.Methods)
		}
	}
	bare := newServerWith(t, identity.Chain{})
	_, resp = rpc(t, bare.ctl, "", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
	if err := resultInto(t, resp, &out); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(out.ServerInfo.Methods, methodDoctor) || slices.Contains(out.ServerInfo.Methods, methodSetupPrepare) || slices.Contains(out.ServerInfo.Methods, methodAgentLogin) {
		t.Fatalf("without a store: %v", out.ServerInfo.Methods)
	}
}

// decide is approvals.decide with an option id, as the owner.
func decide(t *testing.T, ts execSrv, jobID, requestID, option string) {
	t.Helper()
	_, resp := rpc(t, ts.ctl, "", "reeve.approvals.decide", map[string]any{"jobId": jobID, "requestId": requestID, "outcome": map[string]any{"outcome": "selected", "optionId": option}}, nil)
	if resp.Error != nil {
		t.Fatalf("decide: %+v", resp.Error)
	}
}

// waitCardAgent polls describe until the agent is on the card with the
// auth state the test expects (the built card carries its own entry, so
// the re-probe's is awaited by what it says, not by the name alone).
func waitCardAgent(t *testing.T, ts execSrv, name, auth string) wire.AgentInfo {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		c := describeCard(t, ts.ctl)
		for _, a := range c.Agents {
			if a.Name == name && a.Auth == auth {
				return a
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("agent %s never reached the card as %s: %+v", name, auth, c.Agents)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitDetects polls until the adapter was probed n times.
func waitDetects(t *testing.T, ad *probeAdapter, n int32) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for ad.detects.Load() < n {
		if time.Now().After(deadline) {
			t.Fatalf("detects %d, wanted %d", ad.detects.Load(), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// closedPort is a TCP port nothing listens on.
func closedPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}
