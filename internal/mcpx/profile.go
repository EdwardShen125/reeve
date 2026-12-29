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
	c, _, err := b.transferTarget(ctx, target)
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
// its node, so job_events follows it there, and the local daemon is told,
// as for every job on another node. Nothing of the job is waited for
// here: the end state is the orchestrator's to read.
func (b *Backend) AgentConfigure(ctx context.Context, _ wire.Principal, target, profile string, verify bool) (*wire.Job, error) {
	c, nodeID, err := b.transferTarget(ctx, target)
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
	b.remember(ctx, job.JobID, c, nodeID)
	return &job, nil
}

// hello is the daemon behind c as its hello says, for a client that
// speaks to it directly; the proxy's own client needs nothing signed.
func (b *Backend) hello(ctx context.Context, c *rpcclient.Client) (wire.HelloResult, error) {
	var hello wire.HelloResult
	err := b.callOn(ctx, c, "reeve.hello", wire.HelloParams{ProtocolVersion: wire.ProtocolVersion}, &hello)
	return hello, err
}

// Face is the backend the proxy's face is built over: b, behind a word on
// which of the tools listed only over a Backend with their half the daemon
// serves (mcpface.Optional): each tool is listed when the daemon's hello
// advertises the RPC behind it (mcpface.OptionalToolNames); setup needs
// reeve.exec.run behind it too, since it runs its install plan as the
// exec tool does, and upgrade needs reeve.upgrade.run behind its prepare. Every half is b's as it is; a daemon that does not
// serve one has the tool not listed, and a call to it refused by name.
// hello is asked once, here, when the face is built; a daemon that cannot
// be asked is not read as "does not offer": the proxy then keeps every
// half, so a daemon that is down when the proxy starts is named in each
// answer once a tool is called, as for every tool, and the tools are
// there when it comes up.
func (b *Backend) Face(ctx context.Context) mcpface.Backend {
	hello, err := b.hello(ctx, b.client)
	if err != nil {
		b.log.Warn("hello", "target", b.client.Target(), "err", err.Error())
		return &gatedBackend{Backend: b, served: func(string) bool { return true }}
	}
	methods := hello.ServerInfo.Methods
	served := make(map[string]bool, len(mcpface.OptionalToolNames))
	for tool, rpc := range mcpface.OptionalToolNames {
		served[tool] = slices.Contains(methods, rpc)
	}
	served[mcpface.ToolSetup] = served[mcpface.ToolSetup] && slices.Contains(methods, "reeve.exec.run")
	served[mcpface.ToolUpgrade] = served[mcpface.ToolUpgrade] && slices.Contains(methods, "reeve.upgrade.run")
	return &gatedBackend{Backend: b, served: func(tool string) bool { return served[tool] }}
}

// gatedBackend is the Backend behind the daemon's word: every half the
// proxy has, listed by the face only as Serves says.
type gatedBackend struct {
	*Backend
	served func(tool string) bool
}

func (g *gatedBackend) Serves(tool string) bool { return g.served(tool) }
