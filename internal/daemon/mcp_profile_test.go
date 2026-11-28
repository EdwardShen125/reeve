package daemon

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// The daemon's own MCP face carries profile_set and agent_configure through
// the RPC handlers' own path (the gates included, for the owner here): the
// card after the write, the job as it ends. A spec carrying a literal secret
// is refused by the face before anything reaches the store.
func TestMCPProfileSetAndAgentConfigure(t *testing.T) {
	fa := &fakeAdapter{name: agentCodex, status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newProfileServer(t, identity.Chain{}, profileRules(), fa, fileProfileConfig)
	cs := mcpClient(t, ts.ctl)
	node := ts.s.Card().NodeID

	res, raw, text := callTool(t, cs, mcpface.ToolProfileSet, map[string]any{
		"target": node, "name": "via-mcp", "spec": map[string]any{"codex": map[string]any{"model": "gpt-via-mcp"}},
	})
	if res.IsError {
		t.Fatalf("profile_set: %s", text)
	}
	var card wire.Card
	if err := json.Unmarshal(raw, &card); err != nil {
		t.Fatalf("card: %v (%s)", err, raw)
	}
	if a := cardAgent(t, card, agentCodex); a.Profile != "" || a.Model != "" {
		t.Fatalf("the card projects a default nobody set: %+v", a)
	}
	var listed struct {
		Result struct {
			Profiles []profileEntry `json:"profiles"`
		} `json:"result"`
	}
	rec, _ := rpc(t, ts.ctl, "127.0.0.1:1", "reeve.profile.list", nil, nil)
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatalf("profile.list: %v (%s)", err, rec.Body.String())
	}
	// The file's two (claude-only, gateway) then the one set over RPC, sorted.
	if ps := listed.Result.Profiles; len(ps) != 3 || ps[2].Name != "via-mcp" || ps[2].Origin != "set" {
		t.Fatalf("profiles %+v", ps)
	}

	res, raw, text = callTool(t, cs, mcpface.ToolAgentConfigure, map[string]any{
		"target": node, "profile": "via-mcp", "verify": false,
	})
	if res.IsError {
		t.Fatalf("agent_configure: %s", text)
	}
	var j wire.Job
	if err := json.Unmarshal(raw, &j); err != nil || j.JobID == "" || j.Op != wire.OpConfigure {
		t.Fatalf("job %s (%v)", raw, err)
	}
	if got := waitTerminal(t, ts, j.JobID); got.State != wire.JobCompleted || fa.started() != 0 {
		t.Fatalf("job ended %s after %d starts", got.State, fa.started())
	}
	if a := cardAgent(t, describeCard(t, ts.ctl), agentCodex); a.Profile != "via-mcp" || a.Model != "gpt-via-mcp" {
		t.Fatalf("card codex %+v", a)
	}

	res, _, text = callTool(t, cs, mcpface.ToolProfileSet, map[string]any{
		"target": node, "name": "leak", "spec": map[string]any{"claude": map[string]any{"env": map[string]any{"ANTHROPIC_AUTH_TOKEN": "sk-literal-sentinel"}}},
	})
	if !res.IsError || !strings.Contains(text, "ANTHROPIC_AUTH_TOKEN") || strings.Contains(text, "sk-literal") {
		t.Fatalf("a literal secret got %q (isError=%v)", text, res.IsError)
	}
}
