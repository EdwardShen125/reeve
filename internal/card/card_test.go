package card

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/probe"
	"github.com/EdwardShen125/reeve/internal/wire"
)

var facts = probe.Facts{
	Hostname:   "win11-pro",
	OS:         "windows",
	Arch:       "amd64",
	Shell:      "powershell",
	CPUModel:   "Ryzen 9 7950X",
	Cores:      16,
	MemGiB:     64,
	Toolchains: map[string]string{"dotnet": "9.0.3"},
	Agents:     []wire.AgentInfo{{Name: "codex", Version: "0.62.0", Auth: "unknown"}},
	Load1m:     0.12,
}

func TestBuildProducesUnsignedCard(t *testing.T) {
	now := time.Unix(0, 0).UTC()
	c := Build(BuildInput{
		NodeID:           "ed19:9c1a7f04",
		Name:             "win11-pro",
		Facts:            facts,
		DelegateAllow:    []string{"codex"},
		TransferMaxBytes: 10 << 30,
		Now:              now,
	})
	if c.Schema != wire.CardSchema || c.NodeID != "ed19:9c1a7f04" || c.Name != "win11-pro" {
		t.Errorf("identity %+v", c)
	}
	if c.OS != "windows" || c.Arch != "amd64" || c.Shell != "powershell" || c.MemGiB != 64 || c.CPU.Model != "Ryzen 9 7950X" || c.CPU.Cores != 16 {
		t.Errorf("hardware %+v %+v", c.OS, c.CPU)
	}
	caps := map[string]wire.Capability{}
	for _, cap := range c.Capabilities {
		caps[cap.ID] = cap
	}
	if shell := caps["dev.reeve/cap/shell"]; shell.Status != "ok" {
		t.Errorf("shell %+v", shell)
	}
	if dn := caps["dev.reeve/cap/toolchain.dotnet"]; dn.Version != "9.0.3" || dn.Status != "ok" {
		t.Errorf("dotnet %+v", dn)
	}
	if ag := caps["dev.reeve/cap/agent.codex"]; ag.Version != "0.62.0" || ag.Auth != "unknown" || ag.Status != "unavailable" {
		t.Errorf("agent.codex %+v", ag)
	}
	if _, ok := caps["dev.reeve/cap/toolchain.go"]; ok {
		t.Error("a toolchain that was not found got a capability")
	}
	if len(c.Toolchains) != 1 || c.Toolchains["dotnet"] != "9.0.3" || len(c.Agents) != 1 || c.Agents[0].Name != "codex" {
		t.Errorf("toolchains/agents %+v %+v", c.Toolchains, c.Agents)
	}
	if c.Presence.State != "unknown" || c.Load.CPU1m != 0.12 || c.Link.Kind != "direct" || c.Link.RTTms == nil || *c.Link.RTTms != 0 {
		t.Errorf("presence/load/link %+v %+v %+v", c.Presence, c.Load, c.Link)
	}
	// ARCHITECTURE section 8: there is no exec handler yet, so the card says
	// exec:false; delegate is exactly policy.delegate.allow.
	if c.Policy.Exec || len(c.Policy.Delegate) != 1 || c.Policy.Delegate[0] != "codex" || c.Policy.TransferMaxBytes != 10<<30 {
		t.Errorf("policy %+v", c.Policy)
	}
	if !c.ProbedAt.Equal(now) || !c.ExpiresAt.Equal(now.Add(wire.CardTTL)) || c.Stale || c.Trimmed || c.Sig != nil {
		t.Errorf("timing/signature %+v %v %v %v", c.ProbedAt, c.ExpiresAt, c.Stale, c.Sig)
	}
	d1, _ := c.Digest()
	c2 := Build(BuildInput{NodeID: "ed19:9c1a7f04", Name: "win11-pro", Facts: facts, DelegateAllow: []string{"codex"}, TransferMaxBytes: 10 << 30, Now: now})
	if d2, _ := c2.Digest(); d2 != d1 {
		t.Fatal("digest is not deterministic")
	}
}

// delegate on the card is what a delegate may name: policy.delegate.allow
// when it names agents, and every agent on the card when it names none —
// the shipped policy — so a reader of the card (a proxy's place filter on
// policy.delegate, an older orchestrator) never has to know that an empty
// list means every agent. With neither, it is [] and not null.
func TestBuildDelegateIsTheAllowListOrEveryAgent(t *testing.T) {
	f := facts
	f.Agents = append(append([]wire.AgentInfo(nil), facts.Agents...), wire.AgentInfo{Name: "claude", Version: "2.1.296", Auth: "unknown"})
	c := Build(BuildInput{NodeID: "ed19:x", Name: "m", Facts: f, TransferMaxBytes: 1, Now: time.Unix(0, 0).UTC()})
	if len(c.Policy.Delegate) != 2 || c.Policy.Delegate[0] != "claude" || c.Policy.Delegate[1] != "codex" {
		t.Fatalf("an empty allow list must list every agent, sorted, got %#v", c.Policy.Delegate)
	}
	if b, _ := json.Marshal(c.Policy); !strings.Contains(string(b), `"delegate":["claude","codex"]`) {
		t.Fatalf("the agents were not sent as the delegate list: %s", b)
	}
	// A list is copied as it is, order kept, whatever the card holds.
	c = Build(BuildInput{NodeID: "ed19:x", Name: "m", Facts: f, DelegateAllow: []string{"codex"}, TransferMaxBytes: 1, Now: time.Unix(0, 0).UTC()})
	if len(c.Policy.Delegate) != 1 || c.Policy.Delegate[0] != "codex" {
		t.Fatalf("delegate %+v", c.Policy.Delegate)
	}
	c = Build(BuildInput{NodeID: "ed19:x", Name: "m", Facts: probe.Facts{}, TransferMaxBytes: 1, Now: time.Unix(0, 0).UTC()})
	if c.Policy.Delegate == nil || len(c.Policy.Delegate) != 0 {
		t.Fatalf("no agents and no list must give an empty delegate array, got %#v", c.Policy.Delegate)
	}
	if b, _ := json.Marshal(c.Policy); !strings.Contains(string(b), `"delegate":[]`) {
		t.Fatalf("an empty list was not sent as []: %s", b)
	}
}

// memUsed is not measured yet; it must stay absent, not read as 0.
func TestBuildLeavesMemUsedUnknown(t *testing.T) {
	c := Build(BuildInput{NodeID: "ed19:x", Name: "m", Facts: facts, TransferMaxBytes: 1, Now: time.Unix(0, 0).UTC()})
	if c.Load.MemUsed != nil {
		t.Fatalf("memUsed was filled in as a measurement: %v", *c.Load.MemUsed)
	}
	b, _ := json.Marshal(c.Load)
	if want := `{"cpu1m":0.12}`; string(b) != want {
		t.Fatalf("load %s want %s", b, want)
	}
}

// PROTOCOL section 5: status is ok | degraded | unavailable | denied. An auth
// state the daemon does not know is unavailable, never a word outside the enum.
func TestAgentStatusStaysInTheProtocolEnum(t *testing.T) {
	for auth, want := range map[string]string{"ok": "ok", "expired": "degraded", "unknown": "unavailable", "": "unavailable", "bogus": "unavailable"} {
		if got := AgentStatus(auth); got != want {
			t.Errorf("auth %q: got %q want %q", auth, got, want)
		}
	}
}

func TestBuildMarksExpiredAgentsDegraded(t *testing.T) {
	f := facts
	f.Agents = []wire.AgentInfo{{Name: "claude", Version: "2.1.296", Auth: "expired"}}
	c := Build(BuildInput{NodeID: "ed19:x", Name: "m", Facts: f, TransferMaxBytes: 1, Now: time.Unix(0, 0).UTC()})
	for _, cap := range c.Capabilities {
		if cap.ID == "dev.reeve/cap/agent.claude" {
			if cap.Status != "degraded" || cap.Auth != "expired" {
				t.Fatalf("got %+v", cap)
			}
			return
		}
	}
	t.Fatal("no agent capability")
}
