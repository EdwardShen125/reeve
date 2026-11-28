package mcpface

import (
	"context"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// DelegateBackend is the optional half of a Backend that hands a task to
// the agent installed on the target (PROTOCOL section 8.2). A face over a
// Backend without it offers no delegate tool.
type DelegateBackend interface {
	// Delegate starts a delegate job on the target and answers the job as
	// it is when the call returns: working, in its syncing phase, unless
	// the target refused it (a *wire.Error). There is no approval up
	// front; the agent's own permission requests come back as
	// approval_required on the job.
	Delegate(ctx context.Context, p wire.Principal, req DelegateRequest) (wire.Job, error)
}

// DelegateRequest is the delegate tool's input, spelled as the schema
// spells it (PROTOCOL section 12): an empty Agent is the target's default,
// Sync is wip, head or none, SessionID continues a vendor session.
type DelegateRequest struct {
	Target     string `json:"target"`
	Task       string `json:"task"`
	Agent      string `json:"agent,omitempty"`
	Profile    string `json:"profile,omitempty"`
	Repo       string `json:"repo,omitempty"`
	Sync       string `json:"sync,omitempty"`
	SessionID  string `json:"sessionId,omitempty"`
	TimeoutSec int    `json:"timeoutSec,omitempty"`
}
