package mcpx

import (
	"context"

	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/wire"
)

var _ mcpface.DelegateBackend = (*Backend)(nil)

// Delegate is reeve.delegate (PROTOCOL section 8.2): one call to the
// daemon of the node the target names, resolved as Exec resolves it; for
// another node's daemon the job is local, so the target is not sent, and
// only the non-empty fields cross, as Exec sends its params. There is no
// approval up front: the Job comes back as the daemon answered it, and is
// remembered with its node so job_events and approve follow it there. The
// agent's own permission requests surface on the job later.
func (b *Backend) Delegate(ctx context.Context, _ wire.Principal, req mcpface.DelegateRequest) (wire.Job, error) {
	c, err := b.transferTarget(ctx, req.Target)
	if err != nil {
		return wire.Job{}, err
	}
	target := req.Target
	if c != b.client {
		target = ""
	}
	var job wire.Job
	if err := b.callOn(ctx, c, "reeve.delegate", struct {
		Target     string `json:"target,omitempty"`
		Task       string `json:"task"`
		Agent      string `json:"agent,omitempty"`
		Profile    string `json:"profile,omitempty"`
		Repo       string `json:"repo,omitempty"`
		Sync       string `json:"sync,omitempty"`
		SessionID  string `json:"sessionId,omitempty"`
		TimeoutSec int    `json:"timeoutSec,omitempty"`
	}{target, req.Task, req.Agent, req.Profile, req.Repo, req.Sync, req.SessionID, req.TimeoutSec}, &job); err != nil {
		return wire.Job{}, err
	}
	b.remember(job.JobID, c)
	return job, nil
}
