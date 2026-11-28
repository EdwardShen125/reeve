package mcpx

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

var (
	_ mcpface.ProfileSetBackend = (*Backend)(nil)
	_ mcpface.ConfigureBackend  = (*Backend)(nil)
)

// ProfileSet is reeve.profile.set (PROTOCOL section 8.6): one call to
// the daemon of the node the target names, resolved as Exec resolves it
// (empty or this node: the local daemon, with the target left out; another
// node: its daemon over TLS, for which the call is local too, so the
// target is not sent there either). The spec crosses as it is: the face
// has already refused a literal under a secret-looking key, and the
// daemon checks the same rule when it stores the profile. The card is
// the target's as it is afterwards.
func (b *Backend) ProfileSet(ctx context.Context, _ wire.Principal, target, name string, spec json.RawMessage) (*wire.Card, error) {
	c, err := b.transferTarget(ctx, target)
	if err != nil {
		return nil, err
	}
	if c != b.client {
		target = ""
	}
	var card wire.Card
	if err := b.callOn(ctx, c, "reeve.profile.set", struct {
		Target string          `json:"target,omitempty"`
		Name   string          `json:"name"`
		Spec   json.RawMessage `json:"spec"`
	}{target, name, spec}, &card); err != nil {
		return nil, err
	}
	return &card, nil
}

// AgentConfigure is reeve.agent.configure: the node the target names
// switches its default profile, verifying first unless verify is false.
// The Job comes back as the daemon answered it and is remembered with
// its node, so job_events follows it there. Nothing of the job is
// waited for here: the end state is the orchestrator's to read.
func (b *Backend) AgentConfigure(ctx context.Context, _ wire.Principal, target, profile string, verify bool) (*wire.Job, error) {
	c, err := b.transferTarget(ctx, target)
	if err != nil {
		return nil, err
	}
	if c != b.client {
		target = ""
	}
	var job wire.Job
	if err := b.callOn(ctx, c, "reeve.agent.configure", struct {
		Target  string `json:"target,omitempty"`
		Profile string `json:"profile"`
		Verify  bool   `json:"verify"`
	}{target, profile, verify}, &job); err != nil {
		return nil, err
	}
	b.remember(job.JobID, c)
	return &job, nil
}

// hello is the daemon behind c as its hello says, for a client that
// speaks to it directly; the proxy's own client needs nothing signed.
func (b *Backend) hello(ctx context.Context, c *rpcclient.Client) (wire.HelloResult, error) {
	var hello wire.HelloResult
	err := b.callOn(ctx, c, "reeve.hello", wire.HelloParams{ProtocolVersion: wire.ProtocolVersion}, &hello)
	return hello, err
}

// Face is the backend the proxy's face is built over: b, behind only the
// profile halves the daemon's hello advertises
// (mcpface.OptionalToolNames), so a daemon that does not serve
// reeve.profile.set or reeve.agent.configure does not have the tool
// listed for it. Every other half is b's as it is. hello is asked once,
// here, when the face is built; a daemon that cannot be asked is not read
// as "does not offer": the proxy then keeps every half, so a daemon that
// is down when the proxy starts is named in each answer once a tool is
// called, as for every tool, and the tools are there when it comes up.
func (b *Backend) Face(ctx context.Context) mcpface.Backend {
	hello, err := b.hello(ctx, b.client)
	if err != nil {
		b.log.Warn("hello", "target", b.client.Target(), "err", err.Error())
		return gatedBackend{baseBackend{b, b, b}, b, b}
	}
	profileSet := slices.Contains(hello.ServerInfo.Methods, mcpface.OptionalToolNames[mcpface.ToolProfileSet])
	configure := slices.Contains(hello.ServerInfo.Methods, mcpface.OptionalToolNames[mcpface.ToolAgentConfigure])
	switch {
	case profileSet && configure:
		return gatedBackend{baseBackend{b, b, b}, b, b}
	case profileSet:
		return profileOnlyBackend{baseBackend{b, b, b}, b}
	case configure:
		return configureOnlyBackend{baseBackend{b, b, b}, b}
	}
	return baseBackend{b, b, b}
}

// The gated backends expose exactly the halves their daemon advertises:
// the embedded interfaces carry b's methods for the base face, delegate
// and the transfers, and only the type that names a profile half has
// that half's method, so the face lists exactly what the daemon serves.
type baseBackend struct {
	mcpface.Backend
	mcpface.DelegateBackend
	mcpface.TransferBackend
}

type profileOnlyBackend struct {
	baseBackend
	mcpface.ProfileSetBackend
}

type configureOnlyBackend struct {
	baseBackend
	mcpface.ConfigureBackend
}

type gatedBackend struct {
	baseBackend
	mcpface.ProfileSetBackend
	mcpface.ConfigureBackend
}
