package main

import (
	"context"
	"slices"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/agents/claude"
	"github.com/EdwardShen125/reeve/internal/agents/codex"
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/daemon"
	"github.com/EdwardShen125/reeve/internal/probe"
	"github.com/EdwardShen125/reeve/internal/secrets"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// agentRegistry is the adapters this build can hand a task to.
func agentRegistry() *agents.Registry {
	r := &agents.Registry{}
	r.Register(&codex.Adapter{})
	r.Register(&claude.Adapter{})
	return r
}

// detectAgents refines a probe's agent facts with what the adapters'
// Detect answers, since a probe reads a version and nothing more: the
// card then says whether the agent has a credential a delegate can use
// and who it talks to, which is what a delegate decision needs. Detect
// runs in the environment a delegate run would get (daemon.DetectEnv),
// which the profiles and the secret store shape. An adapter that is not
// installed (or cannot be asked) leaves the probe's entry as it is, or
// nothing.
func detectAgents(ctx context.Context, reg *agents.Registry, facts probe.Facts, profiles map[string]config.Profile, store secrets.Store) probe.Facts {
	byName := map[string]wire.AgentInfo{}
	for _, a := range facts.Agents {
		byName[a.Name] = a
	}
	for _, name := range reg.Names() {
		adapter := reg.Get(name)
		st, err := adapter.Detect(ctx, daemon.DetectEnv(profiles, store, name, adapter))
		if err != nil || !st.Installed {
			continue
		}
		byName[name] = wire.AgentInfo{Name: name, Version: st.Version, Auth: card.AuthOf(st.Auth), Provider: st.Provider}
	}
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	slices.Sort(names)
	facts.Agents = make([]wire.AgentInfo, 0, len(names))
	for _, n := range names {
		facts.Agents = append(facts.Agents, byName[n])
	}
	return facts
}
