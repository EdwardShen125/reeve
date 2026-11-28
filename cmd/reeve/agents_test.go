package main

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/probe"
	"github.com/EdwardShen125/reeve/internal/wire"
)

type fakeAgent struct {
	name   string
	status agents.Status
	err    error
}

func (f fakeAgent) Name() string { return f.name }
func (f fakeAgent) Detect(context.Context) (agents.Status, error) {
	return f.status, f.err
}

func (f fakeAgent) Start(context.Context, agents.Session, agents.Sink) (agents.Run, error) {
	return nil, errors.New("not in this test")
}

var _ agents.Adapter = fakeAgent{}

// The card's agents carry what Detect answers (the login state above
// all); an adapter that is not installed leaves the probe's entry as it
// was, and adds nothing when the probe found none.
func TestDetectAgentsRefinesTheCardsAgents(t *testing.T) {
	var reg agents.Registry
	reg.Register(fakeAgent{"codex", agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthReady}, nil})
	reg.Register(fakeAgent{"claude", agents.Status{}, nil})
	reg.Register(fakeAgent{"acp:x", agents.Status{}, errors.New("spawn: no such file")})
	facts := probe.Facts{Agents: []wire.AgentInfo{
		{Name: "claude", Version: "2.1.296", Auth: agents.AuthUnknown},
		{Name: "codex", Version: "0.144.6", Auth: agents.AuthUnknown},
	}}
	got := detectAgents(context.Background(), &reg, facts)
	want := []wire.AgentInfo{
		{Name: "claude", Version: "2.1.296", Auth: agents.AuthUnknown},
		{Name: "codex", Version: "0.144.6", Auth: agents.AuthReady},
	}
	if !slices.Equal(got.Agents, want) {
		t.Fatalf("agents %+v, want %+v", got.Agents, want)
	}
	// A login the agent needs is on the card too.
	reg.Register(fakeAgent{"codex", agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthLoginRequired}, nil})
	got = detectAgents(context.Background(), &reg, probe.Facts{Agents: []wire.AgentInfo{{Name: "codex"}}})
	if len(got.Agents) != 1 || got.Agents[0].Auth != agents.AuthLoginRequired || got.Agents[0].Version != "0.144.6" {
		t.Fatalf("login-required: %+v", got.Agents)
	}
	// Nothing installed, nothing probed: no agents, and no nil slice.
	got = detectAgents(context.Background(), &agents.Registry{}, probe.Facts{})
	if got.Agents == nil || len(got.Agents) != 0 {
		t.Fatalf("no agents: %#v", got.Agents)
	}
	// This build's registry names the Codex and the Claude adapters.
	if names := agentRegistry().Names(); !slices.Equal(names, []string{"claude", "codex"}) {
		t.Fatalf("registered %v", names)
	}
}
