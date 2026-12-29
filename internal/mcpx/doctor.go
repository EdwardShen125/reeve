package mcpx

import (
	"context"

	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

var (
	_ mcpface.DoctorBackend = (*Backend)(nil)
	_ mcpface.SetupBackend  = (*Backend)(nil)
	_ mcpface.PlanRunner    = (*Backend)(nil)
	_ mcpface.LoginBackend  = (*Backend)(nil)
)

// localTarget is the target to send the daemon c reaches: for this node's
// daemon it is the caller's target as given (its own name, or empty); for
// another node's daemon the call is local, so the target is left out.
func localTarget(b *Backend, c *rpcclient.Client, target string) string {
	if c != b.client {
		return ""
	}
	return target
}

// Doctor is reeve.doctor (PROTOCOL section 8.7): one call to the daemon
// of the node the target names, resolved as Exec resolves it. The
// findings come back as the daemon lists them; the proxy adds nothing.
func (b *Backend) Doctor(ctx context.Context, _ wire.Principal, target string) ([]mcpface.Finding, error) {
	c, _, err := b.transferTarget(ctx, target)
	if err != nil {
		return nil, err
	}
	var r struct {
		Findings []mcpface.Finding `json:"findings"`
	}
	if err := b.callOn(ctx, c, "reeve.doctor", struct {
		Target string `json:"target,omitempty"`
	}{localTarget(b, c, target)}, &r); err != nil {
		return nil, err
	}
	return r.Findings, nil
}

// SetupPrepare is reeve.setup.prepare: the install plan for agent on the
// node the target names, resolved as Exec resolves it. Only the plan
// comes back: running it is RunPlan's, with the plan's id, so the daemon's
// installer and its approval kinds are what run and what the human sees.
func (b *Backend) SetupPrepare(ctx context.Context, _ wire.Principal, target, agent string) (*wire.Plan, error) {
	c, _, err := b.transferTarget(ctx, target)
	if err != nil {
		return nil, err
	}
	var plan wire.Plan
	if err := b.callOn(ctx, c, "reeve.setup.prepare", struct {
		Target string `json:"target,omitempty"`
		Agent  string `json:"agent"`
	}{localTarget(b, c, target), agent}, &plan); err != nil {
		return nil, err
	}
	return &plan, nil
}

// RunPlan is reeve.exec.run of a plan prepared already, on the node the
// target names (the one it was prepared for), answered as Exec answers
// its own plan: the job as run returned it when the plan needs no
// approval, else once the job is auth-required with the request nobody
// has decided, or terminal if the policy recheck at run ended it.
func (b *Backend) RunPlan(ctx context.Context, _ wire.Principal, target string, plan wire.Plan) (mcpface.ExecResult, error) {
	c, nodeID, err := b.transferTarget(ctx, target)
	if err != nil {
		return mcpface.ExecResult{}, err
	}
	return b.runPlan(ctx, c, nodeID, plan)
}

// AgentLogin is reeve.agent.login: the vendor's login started as a
// detached job on the node the target names, remembered with its node so
// job_events follows it there, and told to the local daemon as every
// job on another node is. The job is awaited as a plan that needs
// approval is: Codex's login pauses in auth-required once its URL and
// code are out, and the face reads them off the events of the job as it
// is answered here; Claude Code's login fails at once and comes back
// terminal.
func (b *Backend) AgentLogin(ctx context.Context, _ wire.Principal, target, agent string) (*wire.Job, error) {
	c, nodeID, err := b.transferTarget(ctx, target)
	if err != nil {
		return nil, err
	}
	var job wire.Job
	if err := b.callOn(ctx, c, "reeve.agent.login", struct {
		Target string `json:"target,omitempty"`
		Agent  string `json:"agent"`
	}{localTarget(b, c, target), agent}, &job); err != nil {
		return nil, err
	}
	b.remember(ctx, job.JobID, c, nodeID)
	switch job.State {
	case wire.JobSubmitted, wire.JobWorking:
		job = b.awaitPause(ctx, job.JobID, job)
	}
	return &job, nil
}
