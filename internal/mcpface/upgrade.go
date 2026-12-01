package mcpface

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// The upgrade tools (PROTOCOL section 8.9, M6): upgrade moves the reeve
// of a node to a release, as a plan a human always approves (the signed
// manifest resolved under the pinned key, the asset, the binary), run as
// a job that swaps the binary and hands over to the new process;
// upgrade_rollback puts the previous binary back. Each is registered only
// over a Backend with its half, as the setup tools are.

const (
	// ToolUpgrade is the upgrade tool's name. It is not in ToolNames: a
	// face lists it only when its backend has the half.
	ToolUpgrade = "upgrade"
	// ToolUpgradeRollback is the rollback tool's name, listed as upgrade is.
	ToolUpgradeRollback = "upgrade_rollback"
)

// UpgradeBackend is the optional half of a Backend that upgrades the reeve
// of the node target names (reeve.upgrade.prepare, then reeve.upgrade.run
// {planId} as Exec runs the plan it prepared itself): the Job, or
// approval_required once the job paused for the upgrade approval, which
// is always required. A nil plan or job is never an answer.
type UpgradeBackend interface {
	UpgradePrepare(ctx context.Context, p wire.Principal, target, version string) (*wire.Plan, error)
	UpgradeRun(ctx context.Context, p wire.Principal, target string, plan wire.Plan) (ExecResult, error)
}

// UpgradeRollbackBackend is the optional half of a Backend that puts the
// previous binary back on the node target names and restarts as it
// (reeve.upgrade.rollback): the owner's, over the control endpoint, with
// no approval. A nil result is never an answer.
type UpgradeRollbackBackend interface {
	UpgradeRollback(ctx context.Context, p wire.Principal, target string) (*wire.UpgradeRollbackResult, error)
}

// UpgradeApprovalRequired is the upgrade result while the job waits for a
// human: the whole plan, so the orchestrator shows the version, the asset
// and the binary, and the request to answer with approve.
type UpgradeApprovalRequired struct {
	Status  string               `json:"status"`
	JobID   string               `json:"jobId"`
	Plan    wire.Plan            `json:"plan"`
	Request wire.ApprovalRequest `json:"request"`
}

var upgradeTool = &mcp.Tool{
	Name:        ToolUpgrade,
	Description: "Upgrade reeve itself on a node (PROTOCOL section 8.9): the node resolves the release (version, or the latest) from a manifest signed under the key pinned in its binary, and the plan carries the version, the asset for its os/arch with its sha256, and the binary it replaces. A human always approves: the answer is {status:\"approval_required\", jobId, plan, request}; render them to the user, answer with approve only with their choice, then read the job with job_events. The job downloads and verifies the archive, checks the new binary's version, swaps it in keeping the previous one as reeve.prev, and the daemon restarts as the new binary, which must answer hello with the new version before the job completes; otherwise the previous binary is put back and keeps running. Any failure is upgrade_failed (-32011) and the job says why. Loop over targets to upgrade a fleet.",
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(true), IdempotentHint: false, OpenWorldHint: boolPtr(true)},
	InputSchema: schema(map[string]any{
		"target":  stringProperty("node name or node id"),
		"version": stringProperty("the version to move to; empty takes the latest release"),
	}, "target"),
}

// UpgradeRequest is the upgrade tool's input, spelled as the schema spells it.
type UpgradeRequest struct {
	Target  string `json:"target"`
	Version string `json:"version,omitempty"`
}

var upgradeRollbackTool = &mcp.Tool{
	Name:        ToolUpgradeRollback,
	Description: "Put the previous reeve binary back on a node (PROTOCOL section 8.9) and restart the daemon as it: what `reeve upgrade --rollback` does. The owner's call, over the control endpoint; no approval. Answers {binary, previous, restarting}. Nothing to roll back to is upgrade_failed (-32011).",
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(true), IdempotentHint: false, OpenWorldHint: boolPtr(false)},
	InputSchema: schema(map[string]any{
		"target": stringProperty("node name or node id"),
	}, "target"),
}

// UpgradeRollbackRequest is the upgrade_rollback tool's input, spelled as
// the schema spells it.
type UpgradeRollbackRequest struct {
	Target string `json:"target"`
}

// upgrade is the upgrade tool: the plan prepared by the backend's upgrade
// half, then run through the same half exactly as the exec tool runs its
// own plan, in one call. The answer is approval_required with the whole
// plan and the request when the job paused (approval is always required
// for an upgrade), else the Job.
func (f *face) upgrade(ctx context.Context, _ *mcp.CallToolRequest, in UpgradeRequest) (*mcp.CallToolResult, any, error) {
	p, err := caller(ctx)
	if err != nil {
		return failure(err)
	}
	ub, ok := f.backend.(UpgradeBackend)
	if !ok {
		return failure(notShipped(ToolUpgrade))
	}
	plan, err := ub.UpgradePrepare(ctx, p, in.Target, in.Version)
	if err != nil {
		return failure(err)
	}
	if plan == nil || plan.PlanID == "" {
		return failure(wire.NewError(wire.CodeInternalError, "internal_error", "the daemon returned no plan"))
	}
	res, err := ub.UpgradeRun(ctx, p, in.Target, *plan)
	if err != nil {
		return failure(err)
	}
	if res.Job == nil || res.Job.JobID == "" {
		return failure(wire.NewError(wire.CodeInternalError, "internal_error", "the daemon returned no job"))
	}
	if res.Approval != nil {
		return object(UpgradeApprovalRequired{Status: StatusApprovalRequired, JobID: res.Job.JobID, Plan: *plan, Request: *res.Approval})
	}
	return object(*res.Job)
}

// upgradeRollback is the upgrade_rollback tool: the rollback's result.
func (f *face) upgradeRollback(ctx context.Context, _ *mcp.CallToolRequest, in UpgradeRollbackRequest) (*mcp.CallToolResult, any, error) {
	p, err := caller(ctx)
	if err != nil {
		return failure(err)
	}
	rb, ok := f.backend.(UpgradeRollbackBackend)
	if !ok {
		return failure(notShipped(ToolUpgradeRollback))
	}
	r, err := rb.UpgradeRollback(ctx, p, in.Target)
	if err != nil {
		return failure(err)
	}
	if r == nil {
		return failure(wire.NewError(wire.CodeInternalError, "internal_error", "the daemon returned no rollback result"))
	}
	return object(*r)
}
