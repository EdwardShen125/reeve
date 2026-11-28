package rpcclient

import (
	"context"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// UpgradePrepare is reeve.upgrade.prepare (PROTOCOL section 8.9): the
// self-update plan for the node target names, to version (empty: the
// latest release the manifest publishes). The daemon resolves the signed
// manifest under its pinned key; the plan carries the version, the asset
// for its os/arch with its sha256 and the manifest hash, and needs the
// upgrade approval always.
func (c *Client) UpgradePrepare(ctx context.Context, target, version string) (*wire.Plan, error) {
	var plan wire.Plan
	if err := c.Call(ctx, "reeve.upgrade.prepare", wire.UpgradePrepareParams{Target: target, Version: version}, &plan); err != nil {
		return nil, err
	}
	return &plan, nil
}

// UpgradeRun is reeve.upgrade.run of the plan prepared already, by its
// id, on the daemon that prepared it: the Job as run returned it,
// submitted or auth-required once it paused for the upgrade approval. The
// job's event stream breaks where the daemon restarts as the new binary;
// Stream resumes it by the last event id until the job is terminal.
func (c *Client) UpgradeRun(ctx context.Context, planID string) (*wire.Job, error) {
	var job wire.Job
	if err := c.Call(ctx, "reeve.upgrade.run", wire.UpgradeRunParams{PlanID: planID}, &job); err != nil {
		return nil, err
	}
	return &job, nil
}

// UpgradeRollback is reeve.upgrade.rollback on the node target names: the
// previous binary put back and the daemon restarting as it. The daemon
// answers it to the owner over the control endpoint only, so a client on
// the network face gets method_not_found.
func (c *Client) UpgradeRollback(ctx context.Context, target string) (*wire.UpgradeRollbackResult, error) {
	var r wire.UpgradeRollbackResult
	if err := c.Call(ctx, "reeve.upgrade.rollback", wire.UpgradeRollbackParams{Target: target}, &r); err != nil {
		return nil, err
	}
	return &r, nil
}
