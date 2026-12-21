package main

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/probe"
	"github.com/EdwardShen125/reeve/internal/secrets"
	"github.com/EdwardShen125/reeve/internal/wire"
)

type fakeAgent struct {
	name   string
	status agents.Status
	err    error
}

func (f fakeAgent) Name() string { return f.name }
func (f fakeAgent) Detect(context.Context, agents.Env) (agents.Status, error) {
	return f.status, f.err
}

func (f fakeAgent) Start(context.Context, agents.Session, agents.Sink) (agents.Run, error) {
	return nil, errors.New("not in this test")
}

var _ agents.Adapter = fakeAgent{}

// The card's agents carry what Detect answers in the card's own words —
// ok for a credential a delegate can use, expired for a login or a key it
// lacks — and the provider the agent talks to; an adapter that is not
// installed leaves the probe's entry as it was, and adds nothing when the
// probe found none.
func TestDetectAgentsRefinesTheCardsAgents(t *testing.T) {
	var reg agents.Registry
	reg.Register(fakeAgent{"codex", agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthReady, Provider: "zai"}, nil})
	reg.Register(fakeAgent{"claude", agents.Status{}, nil})
	reg.Register(fakeAgent{"acp:x", agents.Status{}, errors.New("spawn: no such file")})
	facts := probe.Facts{Agents: []wire.AgentInfo{
		{Name: "claude", Version: "2.1.296", Auth: card.AuthUnknown},
		{Name: "codex", Version: "0.144.6", Auth: card.AuthUnknown},
	}}
	got := detectAgents(context.Background(), &reg, facts, nil, nil)
	want := []wire.AgentInfo{
		{Name: "claude", Version: "2.1.296", Auth: card.AuthUnknown},
		{Name: "codex", Version: "0.144.6", Auth: card.AuthOK, Provider: "zai"},
	}
	if !slices.Equal(got.Agents, want) {
		t.Fatalf("agents %+v, want %+v", got.Agents, want)
	}
	// A login the agent needs is on the card too, as expired.
	reg.Register(fakeAgent{"codex", agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthLoginRequired}, nil})
	got = detectAgents(context.Background(), &reg, probe.Facts{Agents: []wire.AgentInfo{{Name: "codex"}}}, nil, nil)
	if len(got.Agents) != 1 || got.Agents[0].Auth != card.AuthExpired || got.Agents[0].Version != "0.144.6" {
		t.Fatalf("login-required: %+v", got.Agents)
	}
	// A provider's key the environment lacks reads the same.
	reg.Register(fakeAgent{"codex", agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthSecretMissing}, nil})
	got = detectAgents(context.Background(), &reg, probe.Facts{}, nil, nil)
	if len(got.Agents) != 1 || got.Agents[0].Auth != card.AuthExpired {
		t.Fatalf("secret-missing: %+v", got.Agents)
	}
	reg.Register(fakeAgent{"codex", agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthReady, Provider: "zai"}, nil})
	// Nothing installed, nothing probed: no agents, and no nil slice.
	got = detectAgents(context.Background(), &agents.Registry{}, probe.Facts{}, nil, nil)
	if got.Agents == nil || len(got.Agents) != 0 {
		t.Fatalf("no agents: %#v", got.Agents)
	}
	// This build's registry names the Codex and the Claude adapters.
	if names := agentRegistry().Names(); !slices.Equal(names, []string{"claude", "codex"}) {
		t.Fatalf("registered %v", names)
	}
}

// mapSecrets is a store that holds what a test put in it.
type mapSecrets map[string]string

func (m mapSecrets) Get(name string) (string, error) {
	if v, ok := m[name]; ok {
		return v, nil
	}
	return "", secrets.ErrNoSuchSecret
}
func (m mapSecrets) Set(name, value string) error { m[name] = value; return nil }
func (m mapSecrets) Delete(name string) error     { delete(m, name); return nil }
func (m mapSecrets) Names() ([]string, error) {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out, nil
}

// keyedAgent reads its credential from a variable it names, as the real
// adapters do, and answers Detect from the environment it was detected in.
type keyedAgent struct {
	fakeAgent
	seen agents.Env
}

func (k *keyedAgent) Keys(agents.Env) []string { return []string{"PROBE_KEY"} }

func (k *keyedAgent) Detect(_ context.Context, env agents.Env) (agents.Status, error) {
	k.seen = env
	st := agents.Status{Installed: true, Version: "1.0.0", Auth: agents.AuthSecretMissing, Provider: "third", EnvKey: "PROBE_KEY"}
	if env["PROBE_KEY"] != "" {
		st.Auth = agents.AuthReady
	}
	return st, nil
}

// The first card is built where a delegate would run too: a key held under
// the agent's name, or named by a profile, is in the environment Detect
// reads, so the card says ok over a node a delegate can use and expired
// over one it cannot.
func TestDetectAgentsReadsTheCredentialFromTheStore(t *testing.T) {
	t.Setenv("PROBE_KEY", "")
	k := &keyedAgent{fakeAgent: fakeAgent{name: "codex"}}
	var reg agents.Registry
	reg.Register(k)
	got := detectAgents(context.Background(), &reg, probe.Facts{}, nil, mapSecrets{"PROBE_KEY": "held"})
	if len(got.Agents) != 1 || got.Agents[0].Auth != card.AuthOK || got.Agents[0].Provider != "third" || k.seen["PROBE_KEY"] != "held" {
		t.Fatalf("with the held key: %+v saw %q", got.Agents, k.seen["PROBE_KEY"])
	}
	got = detectAgents(context.Background(), &reg, probe.Facts{}, nil, nil)
	if len(got.Agents) != 1 || got.Agents[0].Auth != card.AuthExpired {
		t.Fatalf("without it: %+v", got.Agents)
	}
	// A profile naming the key compiles into the same environment.
	profiles := map[string]config.Profile{"zai": {Codex: &config.CodexProfile{Provider: &config.Provider{ID: "third", BaseURL: "https://example.test/v1", EnvKey: "PROBE_KEY"}}}}
	got = detectAgents(context.Background(), &reg, probe.Facts{}, profiles, mapSecrets{"PROBE_KEY": "by-profile"})
	if len(got.Agents) != 1 || got.Agents[0].Auth != card.AuthOK || k.seen["PROBE_KEY"] != "by-profile" {
		t.Fatalf("by profile: %+v saw %q", got.Agents, k.seen["PROBE_KEY"])
	}
}
