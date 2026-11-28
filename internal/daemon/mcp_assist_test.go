package daemon

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// The daemon's own MCP face carries doctor, setup and agent_login through
// the RPC handlers' own path: the findings, the install plan asking with
// its install request, and the login job as it ends.
func TestMCPDoctorSetupAndLoginOnTheDaemonsOwnFace(t *testing.T) {
	fr := &recordingRunner{fakeRunner: fakeRunner{result: exec.Result{ExitCode: 0}}}
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk", "brew install --cask *"), fr.run, time.Minute)
	register(ts,
		&probeAdapter{name: agentCodex, st: agents.Status{Installed: false}},
		&probeAdapter{name: agentClaude, st: agents.Status{Installed: true, Auth: agents.AuthReady}})
	platform(t, "darwin", "brew")
	cs := mcpClient(t, ts.ctl)

	res, raw, text := callTool(t, cs, mcpface.ToolDoctor, map[string]any{"target": ""})
	if res.IsError {
		t.Fatalf("doctor: %s", text)
	}
	var out struct {
		Findings []mcpface.Finding `json:"findings"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("findings: %v (%s)", err, raw)
	}
	var missing *mcpface.Finding
	for i := range out.Findings {
		if out.Findings[i].Subject == "agent.codex" && out.Findings[i].State == "missing" {
			missing = &out.Findings[i]
		}
	}
	if missing == nil || !strings.Contains(missing.Fix, "brew install --cask codex") {
		t.Fatalf("findings %+v", out.Findings)
	}

	res, raw, text = callTool(t, cs, mcpface.ToolSetup, map[string]any{"target": "", "agent": "codex"})
	if res.IsError {
		t.Fatalf("setup: %s", text)
	}
	var er mcpface.SetupApprovalRequired
	if err := json.Unmarshal(raw, &er); err != nil {
		t.Fatalf("setup answered %s (%v)", raw, err)
	}
	if er.Status != mcpface.StatusApprovalRequired || er.Request.Kind != "install" ||
		!strings.Contains(er.Request.Title, "brew install --cask codex") || er.Plan.Exec.Cmd != "brew install --cask codex" {
		t.Fatalf("setup answered %+v", er)
	}

	res, raw, text = callTool(t, cs, mcpface.ToolAgentLogin, map[string]any{"target": "", "agent": "claude"})
	if res.IsError {
		t.Fatalf("agent_login: %s", text)
	}
	var j wire.Job
	if err := json.Unmarshal(raw, &j); err != nil || j.JobID == "" {
		t.Fatalf("login job %s (%v)", raw, err)
	}
	if got := waitTerminal(t, ts, j.JobID); got.State != wire.JobFailed {
		t.Fatalf("login ended %s", got.State)
	}
	evs, _ := ts.s.opt.Jobs.Events(j.JobID, 0, 0)
	var pp phaseSummary
	if err := json.Unmarshal(terminalPhase(t, evs).Payload, &pp); err != nil || pp.Reason != "interactive" {
		t.Fatalf("terminal phase %s", terminalPhase(t, evs).Payload)
	}
}
