package mcpx

import (
	"context"

	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

var (
	_ mcpface.UpgradeBackend         = (*Backend)(nil)
	_ mcpface.UpgradeRollbackBackend = (*Backend)(nil)
)

// UpgradePrepare is reeve.upgrade.prepare (PROTOCOL section 8.9): the
// self-update plan for the node the target names, to version (empty: the
// latest), resolved as Exec resolves the target. The daemon resolves and
// verifies the signed manifest itself, so what comes back is its plan:
// the version, the asset and the binary, under the approval kinds it asks
// for, the upgrade kind always among them.
func (b *Backend) UpgradePrepare(ctx context.Context, _ wire.Principal, target, version string) (*wire.Plan, error) {
	c, _, err := b.transferTarget(ctx, target)
	if err != nil {
		return nil, err
	}
	var plan wire.Plan
	if err := b.callOn(ctx, c, "reeve.upgrade.prepare", wire.UpgradePrepareParams{
		Target: localTarget(b, c, target), Version: version,
	}, &plan); err != nil {
		return nil, err
	}
	return &plan, nil
}

// UpgradeRun is reeve.upgrade.run of the plan prepared already, on the
// node the target names (the one it was prepared for), answered as Exec
// answers its own plan: the job as run returned it, else once the job is
// auth-required with the request nobody has decided. The job's stream
// breaks where the daemon restarts; job_events resumes it by the last id.
func (b *Backend) UpgradeRun(ctx context.Context, _ wire.Principal, target string, plan wire.Plan) (mcpface.ExecResult, error) {
	c, nodeID, err := b.transferTarget(ctx, target)
	if err != nil {
		return mcpface.ExecResult{}, err
	}
	return b.runUpgradePlan(ctx, c, nodeID, plan)
}

// runUpgradePlan is runPlan for an upgrade plan: reeve.upgrade.run, the
// job remembered with its node as every remote job is, then the pause
// for the approval read as the exec tool reads it. An upgrade plan
// always needs the approval, so the pause is always awaited.
func (b *Backend) runUpgradePlan(ctx context.Context, c *rpcclient.Client, nodeID string, plan wire.Plan) (mcpface.ExecResult, error) {
	var job wire.Job
	if err := b.callOn(ctx, c, "reeve.upgrade.run", wire.UpgradeRunParams{PlanID: plan.PlanID}, &job); err != nil {
		return mcpface.ExecResult{}, err
	}
	b.remember(ctx, job.JobID, c, nodeID)
	job = b.awaitPause(ctx, job.JobID, job)
	var req *wire.ApprovalRequest
	if job.State == wire.JobAuthRequired {
		req = b.pendingRequest(ctx, job.JobID)
	}
	return mcpface.ExecResult{Job: &job, Approval: req}, nil
}

// UpgradeRollback is reeve.upgrade.rollback on the node the target names:
// the previous binary put back and the daemon restarting as it. The
// daemon gates it to the owner on the control endpoint, so through the
// proxy only this node's daemon answers it (over the control endpoint);
// for another node the daemon answers method_not_found, as the secret
// methods do.
func (b *Backend) UpgradeRollback(ctx context.Context, _ wire.Principal, target string) (*wire.UpgradeRollbackResult, error) {
	c, _, err := b.transferTarget(ctx, target)
	if err != nil {
		return nil, err
	}
	var r wire.UpgradeRollbackResult
	if err := b.callOn(ctx, c, "reeve.upgrade.rollback", wire.UpgradeRollbackParams{Target: localTarget(b, c, target)}, &r); err != nil {
		return nil, err
	}
	return &r, nil
}
