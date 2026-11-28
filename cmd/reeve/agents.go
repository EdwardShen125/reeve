package main

import (
	"context"
	"slices"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/agents/claude"
	"github.com/EdwardShen125/reeve/internal/agents/codex"
	"github.com/EdwardShen125/reeve/internal/probe"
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
// card then says whether the agent is logged in, which is what a delegate
// decision needs. An adapter that is not installed (or cannot be asked)
// leaves the probe's entry as it is, or nothing.
func detectAgents(ctx context.Context, reg *agents.Registry, facts probe.Facts) probe.Facts {
	byName := map[string]wire.AgentInfo{}
	for _, a := range facts.Agents {
		byName[a.Name] = a
	}
	for _, name := range reg.Names() {
		st, err := reg.Get(name).Detect(ctx)
		if err != nil || !st.Installed {
			continue
		}
		byName[name] = wire.AgentInfo{Name: name, Version: st.Version, Auth: st.Auth}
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
