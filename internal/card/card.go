// Package card turns probed facts into the wire Card and applies the tiers:
// full for a resolved principal, trimmed for everyone else.
package card

import (
	"time"

	"github.com/EdwardShen125/reeve/internal/probe"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// CapPrefix namespaces every capability id.
const CapPrefix = "dev.reeve/cap/"

// Auth states as the card spells them.
const (
	AuthOK      = "ok"
	AuthExpired = "expired"
	AuthUnknown = "unknown"
)

// BuildInput is what Build needs beyond the facts.
type BuildInput struct {
	NodeID           string
	Name             string
	Facts            probe.Facts
	DelegateAllow    []string // policy.delegate.allow; empty means every installed agent
	TransferMaxBytes int64
	Now              time.Time
}

// Build produces an unsigned card. Signing is M1 and covers Digest().
func Build(in BuildInput) wire.Card {
	f := in.Facts
	delegate := in.DelegateAllow
	if len(delegate) == 0 {
		for _, a := range f.Agents {
			delegate = append(delegate, a.Name)
		}
	}
	if delegate == nil {
		delegate = []string{}
	}
	zero := 0
	c := wire.Card{
		Schema:       wire.CardSchema,
		NodeID:       in.NodeID,
		Name:         in.Name,
		OS:           f.OS,
		Arch:         f.Arch,
		Shell:        f.Shell,
		CPU:          wire.CPU{Model: f.CPUModel, Cores: f.Cores},
		MemGiB:       f.MemGiB,
		GPUs:         []wire.GPU{},
		Capabilities: []wire.Capability{{ID: CapPrefix + "shell", Status: "ok"}},
		Toolchains:   map[string]string{},
		Agents:       []wire.AgentInfo{},
		Presence:     wire.Presence{State: "unknown"},
		Load:         wire.Load{CPU1m: f.Load1m, MemUsed: 0},
		Link:         wire.Link{Kind: "direct", RTTms: &zero},
		Policy:       wire.CardPolicy{Exec: true, Delegate: delegate, TransferMaxBytes: in.TransferMaxBytes},
		ProbedAt:     in.Now,
		ExpiresAt:    in.Now.Add(wire.CardTTL),
	}
	for _, name := range f.SortedToolchains() {
		c.Toolchains[name] = f.Toolchains[name]
		c.Capabilities = append(c.Capabilities, wire.Capability{ID: CapPrefix + "toolchain." + name, Version: f.Toolchains[name], Status: "ok"})
	}
	for _, a := range f.Agents {
		c.Agents = append(c.Agents, a)
		c.Capabilities = append(c.Capabilities, wire.Capability{ID: CapPrefix + "agent." + a.Name, Version: a.Version, Status: AgentStatus(a.Auth), Auth: a.Auth})
	}
	return c
}

// AgentStatus maps an agent's auth state to its capability status.
func AgentStatus(auth string) string {
	switch auth {
	case AuthOK:
		return "ok"
	case AuthExpired:
		return "degraded"
	default:
		return "unknown"
	}
}

// Trim removes what only a principal may see: profiles, models, endpoints.
func Trim(c wire.Card) wire.Card {
	for i := range c.Capabilities {
		c.Capabilities[i].Profile, c.Capabilities[i].Model, c.Capabilities[i].Endpoint = "", "", ""
	}
	for i := range c.Agents {
		c.Agents[i].Profile, c.Agents[i].Model, c.Agents[i].Endpoint = "", "", ""
	}
	c.Trimmed = true
	return c
}
