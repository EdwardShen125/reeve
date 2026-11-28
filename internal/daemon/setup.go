package daemon

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"slices"
	"strings"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// Setup assistance (PROTOCOL section 8.7): reeve.setup.prepare builds the
// plan that installs a vendor's agent on this node with the vendor's own
// installer, verbatim, and the daemon re-probes the agent once the job
// ends. The plan is an exec plan like any other: the policy's gate 2 reads
// its command, cwd and egress under the exec rules (a deny is a refusal
// with the rule, ask adds command and egress to the kinds), and approval
// is always required on top, as the install kind: the policy may not lower
// it. Reeve hosts no binaries of its own.
//
// The installers are the vendors' own lines. Verified read-only on
// 2026-11-28, nothing executed:
//
//	curl -sSIL https://chatgpt.com/codex/install.sh   -> 200, redirected to releases.openai.com/codex/install.sh
//	curl -sSIL https://chatgpt.com/codex/install.ps1  -> 200, redirected to releases.openai.com/codex/install.ps1
//	curl -sSIL https://claude.ai/install.sh           -> 200, redirected to downloads.claude.ai/claude-code-releases/bootstrap.sh
//	curl -sSIL https://claude.ai/install.ps1          -> 200, redirected to downloads.claude.ai/claude-code-releases/bootstrap.ps1
//	brew info --cask codex, brew info --cask claude-code -> both casks exist (codex 0.172.0, claude-code 2.1.325)
//
// The documented lines: openai/codex's README gives `curl -fsSL
// https://chatgpt.com/codex/install.sh | sh` for Mac and Linux and
// `powershell -ExecutionPolicy ByPass -c "irm https://chatgpt.com/codex/install.ps1
// | iex"` for Windows; code.claude.com's quickstart gives `curl -fsSL
// claude.ai/install.sh | bash` (here with the https:// the redirect
// answers), `irm claude.ai/install.ps1 | iex` for Windows PowerShell, and
// names `brew install --cask claude-code` and `winget install
// Anthropic.ClaudeCode`. The WinGet id for Codex, OpenAI.Codex, is the
// one the winget repository lists; it was not queried here.
//
// The daemon's runner starts a process with no shell (ARCHITECTURE section
// 5), so a line that is a pipeline travels as `sh -c '<line>'` or
// `powershell -c "<line>"`: the vendor's words verbatim as the shell's
// script, which is the only way they run as written. A package manager's
// line needs no shell and goes as it is.

const (
	// methodSetupPrepare is the RPC's name.
	methodSetupPrepare = "reeve.setup.prepare"
	// setupTimeoutSec is the installer's ceiling: a download on a slow
	// link, then the vendor's own install steps.
	setupTimeoutSec = 900
)

// installer is one vendor installer: the vendor's line as a human types
// it, what the daemon's runner executes, and how the plan's detail names
// it.
type installer struct {
	vendor string
	cmd    string
	note   string
}

// plain is an installer that needs no shell: the plan runs the line as it
// is.
func plain(line, note string) installer { return installer{vendor: line, cmd: line, note: note} }

// piped is an installer that is a pipeline: the plan runs the vendor's
// line through a shell, verbatim, since the runner has none.
func piped(line, shell, note string) installer {
	return installer{vendor: line, cmd: shell + " -c '" + line + "'", note: note}
}

// vendorInstallers are an agent's official installers by platform, the
// one the plan uses chosen at prepare time.
type vendorInstallers struct {
	sh, ps1, brew, winget installer
}

// all lists the installers in the order the plan's detail names them.
func (v vendorInstallers) all() []installer {
	return []installer{v.sh, v.ps1, v.brew, v.winget}
}

var installers = map[string]vendorInstallers{
	agentCodex: {
		sh:     piped("curl -fsSL https://chatgpt.com/codex/install.sh | sh", "sh", "the vendor's install script"),
		ps1:    plain(`powershell -ExecutionPolicy ByPass -c "irm https://chatgpt.com/codex/install.ps1 | iex"`, "the vendor's PowerShell installer"),
		brew:   plain("brew install --cask codex", "Homebrew"),
		winget: plain("winget install -e --id OpenAI.Codex", "WinGet"),
	},
	agentClaude: {
		sh:     piped("curl -fsSL https://claude.ai/install.sh | bash", "sh", "the vendor's install script"),
		ps1:    plain(`powershell -c "irm https://claude.ai/install.ps1 | iex"`, "the vendor's PowerShell installer"),
		brew:   plain("brew install --cask claude-code", "Homebrew"),
		winget: plain("winget install -e --id Anthropic.ClaudeCode", "WinGet"),
	},
}

// The platform facts the choice of installer reads; variables for the
// tests. brew is looked up on the daemon's PATH, which is the PATH the
// installer runs with.
var (
	setupGOOS     = runtime.GOOS
	setupLookPath = exec.LookPath
)

// pick is the one installer for the platform: macOS with brew on the PATH
// takes the cask, else the install script; Windows with winget takes it,
// else the PowerShell installer; every other system the install script.
func (v vendorInstallers) pick(goos string, onPath func(string) bool) installer {
	switch goos {
	case "darwin":
		if onPath("brew") {
			return v.brew
		}
	case "windows":
		if onPath("winget") {
			return v.winget
		}
		return v.ps1
	}
	return v.sh
}

// onPath reports whether name is on the daemon's PATH.
func onPath(name string) bool {
	_, err := setupLookPath(name)
	return err == nil
}

// installFix is the doctor's fix for a missing agent: the vendor's
// installer for this platform, and the reeve command that runs it through
// the gates. "" for an agent reeve has no installer for.
func installFix(agent string) string {
	v, ok := installers[agent]
	if !ok {
		return ""
	}
	return v.pick(setupGOOS, onPath).vendor + ", or: reeve setup " + agent
}

// setupPrepare is reeve.setup.prepare: the target and the agent are
// settled first, then the plan goes through the policy exactly as an
// exec.prepare's does, and approval is required whatever the policy said.
func (s *Server) setupPrepare(principal wire.Principal, target, agent string) (wire.Plan, *wire.Error) {
	if s.opt.Jobs == nil {
		return wire.Plan{}, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "this daemon runs no jobs")
	}
	if e := s.profileTarget(target); e != nil {
		return wire.Plan{}, e
	}
	if s.opt.Agents == nil || s.opt.Agents.Get(agent) == nil {
		return wire.Plan{}, invalidParam("agent", "agent %q is not one this node knows (%s)", agent, strings.Join(knownAgents(s.opt.Agents), ", "))
	}
	v, ok := installers[agent]
	if !ok {
		return wire.Plan{}, invalidParam("agent", "reeve knows no official installer for %q; install it by the vendor's own instructions", agent)
	}
	pick := v.pick(setupGOOS, onPath)
	name := s.opt.Config.Node.Name
	platform := setupGOOS + "/" + runtime.GOARCH
	x := wire.ExecPlan{Cmd: pick.cmd, Cwd: "home://", TimeoutSec: setupTimeoutSec, Egress: true}
	plan := wire.Plan{
		Op: wire.OpExec, Target: name, Exec: &x, Setup: &wire.SetupPlan{Agent: agent},
		Summary: "install " + agent + " on " + platform,
		Detail: fmt.Sprintf("Install %s on %s with %s: %s. Other official installers: %s. Reeve hosts no binaries of its own; the daemon re-probes %s when the job ends.",
			agent, platform, pick.note, pick.vendor, otherInstallers(v, pick.cmd), agent),
	}
	d := s.opt.Policy.Evaluate(principal, plan)
	s.auditDecision(principal, methodSetupPrepare, pick.vendor, d)
	if !d.Allowed {
		return wire.Plan{}, toWireError(d.Err(""))
	}
	// Approval always (PROTOCOL section 8.7): the install kind is the
	// policy's to add to, never to leave out.
	plan.NeedsApproval = true
	plan.ApprovalKinds = append([]string{policy.KindInstall}, d.ApprovalKinds...)
	plan.PlanID = newID("p")
	h, err := plan.Digest()
	if err != nil {
		return wire.Plan{}, s.internal(err)
	}
	plan.Hash = h
	if err := s.opt.Jobs.PutPlan(jobs.StoredPlan{Plan: plan, Principal: principal}); err != nil {
		return wire.Plan{}, s.internal(err)
	}
	return plan, nil
}

// otherInstallers names the installers not chosen, as the vendor's lines.
func otherInstallers(v vendorInstallers, chosen string) string {
	var lines []string
	for _, i := range v.all() {
		if i.cmd != chosen {
			lines = append(lines, i.vendor)
		}
	}
	return strings.Join(lines, "; ")
}

// knownAgents lists the registry's agents, sorted, for a refusal's text.
func knownAgents(r *agents.Registry) []string {
	if r == nil {
		return nil
	}
	return r.Names()
}

// afterRun is what the daemon does once an exec job ended, whatever way it
// ended: an install plan's agent is probed again, so the card shows the
// result of the installer (PROTOCOL section 8.7). A job that failed
// re-probes too: the card says what Detect answers now, which for a failed
// installer is what it said before.
func (s *Server) afterRun(plan wire.Plan) {
	if plan.Setup == nil {
		return
	}
	s.reprobe(plan.Setup.Agent)
}

// reprobe runs the agent's Detect and puts its answer on the card, signed
// again. A Detect that failed or says not installed leaves the card as it
// is: the probe's own rule (cmd/reeve/agents.go), so a card never loses an
// entry over a vendor CLI that could not be asked.
func (s *Server) reprobe(agent string) {
	if s.opt.Agents == nil {
		return
	}
	adapter := s.opt.Agents.Get(agent)
	if adapter == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), detectTimeout)
	defer cancel()
	st, err := adapter.Detect(ctx)
	if err != nil {
		s.opt.Log.Warn("agent re-probe", "agent", agent, "err", err.Error())
		return
	}
	if !st.Installed {
		s.opt.Log.Info("agent re-probe", "agent", agent, "state", "not installed; the card is unchanged")
		return
	}
	c := s.Card()
	c.Sig, c.Stale = nil, false
	// The live card's slices are read by describe and hello without a
	// lock: the re-probe works on its own copy.
	c.Agents, c.Capabilities = slices.Clone(c.Agents), slices.Clone(c.Capabilities)
	c = withAgentStatus(c, agent, st)
	s.SetCard(c)
}

// cardAuth is an adapter's auth state in the card's vocabulary (PROTOCOL
// section 5: ok | expired | unknown): logged in is ok, a login needed is
// expired, anything else unknown.
func cardAuth(auth string) string {
	switch auth {
	case agents.AuthReady, card.AuthOK:
		return card.AuthOK
	case agents.AuthLoginRequired, card.AuthExpired:
		return card.AuthExpired
	}
	return card.AuthUnknown
}

// withAgentStatus puts Detect's answer for agent on the card: its agents[]
// entry (version, auth) and its agent.* capability, consistent with each
// other as the protocol requires, appended when the card lacked them.
func withAgentStatus(c wire.Card, agent string, st agents.Status) wire.Card {
	auth := cardAuth(st.Auth)
	// The owner's shape: SetCard projects the facts again before signing.
	entry := wire.AgentInfo{Name: agent, Version: st.Version, Auth: auth}.WithFacts()
	if i := slices.IndexFunc(c.Agents, func(a wire.AgentInfo) bool { return a.Name == agent }); i >= 0 {
		entry.Profile, entry.Model, entry.Endpoint = c.Agents[i].Profile, c.Agents[i].Model, c.Agents[i].Endpoint
		c.Agents[i] = entry
	} else {
		c.Agents = append(c.Agents, entry)
		slices.SortFunc(c.Agents, func(a, b wire.AgentInfo) int { return strings.Compare(a.Name, b.Name) })
	}
	id := card.CapPrefix + "agent." + agent
	capability := wire.Capability{ID: id, Version: st.Version, Status: card.AgentStatus(auth), Auth: auth}.WithFacts()
	if i := slices.IndexFunc(c.Capabilities, func(k wire.Capability) bool { return k.ID == id }); i >= 0 {
		capability.Detail = c.Capabilities[i].Detail
		capability.Profile, capability.Model, capability.Endpoint = c.Capabilities[i].Profile, c.Capabilities[i].Model, c.Capabilities[i].Endpoint
		c.Capabilities[i] = capability
	} else {
		c.Capabilities = append(c.Capabilities, capability)
	}
	return c
}
