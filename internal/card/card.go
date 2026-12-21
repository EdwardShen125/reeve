// Package card turns probed facts into the wire Card and applies the tiers:
// full for the owner, re-signed without profile for a principal, a trimmed
// TrimmedCard for everyone else.
package card

import (
	"time"

	"github.com/EdwardShen125/reeve/internal/agents"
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
	DelegateAllow    []string // policy.delegate.allow, copied onto the card as-is; empty means no agent may be delegated to
	TransferMaxBytes int64
	Now              time.Time
}

// Build produces an unsigned card; Sign (sign.go) signs DigestBytes of it.
// The card is conservative (ARCHITECTURE section 8): exec is false until an
// exec handler exists, and delegate is exactly policy.delegate.allow.
func Build(in BuildInput) wire.Card {
	f := in.Facts
	delegate := in.DelegateAllow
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
		Load:         wire.Load{CPU1m: f.Load1m}, // MemUsed stays nil: not measured
		Link:         wire.Link{Kind: "direct", RTTms: &zero},
		Policy:       wire.CardPolicy{Exec: false, Delegate: delegate, TransferMaxBytes: in.TransferMaxBytes},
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

// AgentStatus maps an agent's auth state to its capability status, which is
// always one of the PROTOCOL section 5 values ok | degraded | unavailable |
// denied: an auth state this daemon does not know is unavailable.
func AgentStatus(auth string) string {
	switch auth {
	case AuthOK:
		return "ok"
	case AuthExpired:
		return "degraded"
	default:
		return "unavailable"
	}
}

// AuthOf puts an adapter's auth state (internal/agents: ready,
// login-required, secret-missing, unknown) in the card's vocabulary: a
// credential a delegate can use is ok, a login or a provider's key it
// lacks is expired — not usable, which is what a placer reads — and the
// rest unknown. The card never carries the adapters' words, so two cards
// of one node, probed at start and re-probed after a login, read alike.
func AuthOf(adapterAuth string) string {
	switch adapterAuth {
	case agents.AuthReady, AuthOK:
		return AuthOK
	case agents.AuthLoginRequired, agents.AuthSecretMissing, agents.AuthConfigRefused, AuthExpired:
		// Not usable as it is: a login, a key or a configuration it
		// lacks, which is what expired means on the card — doctor names
		// which.
		return AuthExpired
	}
	return AuthUnknown
}
