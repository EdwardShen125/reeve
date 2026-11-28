package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/daemon"
	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

func init() { extraCommands = append(extraCommands, newUpgradeCmd) }

// `reeve upgrade [VERSION]` upgrades reeve itself on a node (PROTOCOL
// section 8.9): the node resolves the release from a manifest signed under
// the key pinned in its binary, a human approves, and the job downloads,
// verifies and swaps the binary, and the daemon restarts as the new one,
// which must answer hello with the new version before the job completes;
// otherwise the previous binary is put back. `reeve upgrade --rollback`
// puts the previous binary back by hand.
func newUpgradeCmd() *cobra.Command {
	var home, target string
	var wait, noWait, rollback bool
	cmd := &cobra.Command{
		Use:   "upgrade [VERSION]",
		Short: "Upgrade reeve itself on a node to a release (the latest by default), or roll the previous binary back",
		Long: "Upgrade reeve itself on a node (PROTOCOL section 8.9): the node resolves the release from a manifest signed under the\n" +
			"key pinned in its binary, the plan names the version, the asset and the binary, a human approves it (`reeve approve`),\n" +
			"and the job downloads and verifies the archive, checks the new binary's version, swaps it in keeping the previous one as\n" +
			"reeve.prev, and the daemon restarts as the new binary, which must answer hello with the new version before the job\n" +
			"completes; if it does not, the previous binary is put back and keeps running. Any failure ends the job upgrade_failed.\n" +
			"\n" +
			"With --rollback, the previous binary is put back and the daemon restarts as it: the owner's call, no approval.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if rollback {
				if len(args) == 1 || cmd.Flags().Changed("wait") || cmd.Flags().Changed("no-wait") {
					return fmt.Errorf("--rollback takes no VERSION and no --wait or --no-wait")
				}
				return upgradeRollback(cmd, target, home)
			}
			version := ""
			if len(args) == 1 {
				version = args[0]
			}
			return upgradeReeve(cmd, version, target, home, noWait || !wait)
		},
	}
	f := cmd.Flags()
	f.StringVar(&target, "target", "", "node name or node id to upgrade (default: this machine)")
	f.StringVar(&home, "home", "", "data root whose daemon upgrades itself (default $REEVE_HOME or ~/reeve)")
	f.BoolVar(&wait, "wait", true, "wait for the job's end, across the restart (default)")
	f.BoolVar(&noWait, "no-wait", false, "return after the job id")
	f.BoolVar(&rollback, "rollback", false, "put the previous binary back instead of upgrading")
	return cmd
}

// upgradeReeve prepares and runs the self-update as the upgrade tool
// does: the plan's line, the approval line, the job's events as exec's
// (the approval request with the `reeve approve` line from another
// terminal, or the prompt on a terminal), and the end state. The stream
// survives the daemon's restart: a call that fails while the job is not
// terminal is retried, since the daemon is restarting as the new binary.
func upgradeReeve(cmd *cobra.Command, version, target, home string, noWait bool) error {
	c, root, err := clientFor(target, home)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	plan, err := c.UpgradePrepare(ctx, target, version)
	if err != nil {
		return explain(err, root)
	}
	out := cmd.OutOrStdout()
	if plan == nil || plan.PlanID == "" || plan.Upgrade == nil {
		return errors.New("the daemon returned no upgrade plan")
	}
	x := plan.Upgrade
	fmt.Fprintf(out, "plan %s  upgrade reeve to %s on %s  %s → %s\n", fleet.Sanitize(plan.PlanID), fleet.Sanitize(x.Version), fleet.Sanitize(nodeName(plan.Target)), fleet.Sanitize(x.Asset.Name), fleet.Sanitize(x.Binary))
	if plan.NeedsApproval {
		fmt.Fprintf(out, "needs approval: %s\n", fleet.Sanitize(joinKinds(plan.ApprovalKinds)))
	}
	job, err := c.UpgradeRun(ctx, plan.PlanID)
	if err != nil {
		return explain(err, root)
	}
	if job == nil || job.JobID == "" {
		return errors.New("the daemon returned no job")
	}
	if noWait {
		fmt.Fprintf(out, "job %s  %s  %s\n", fleet.Sanitize(job.JobID), fleet.Sanitize(job.State), fleet.Sanitize(job.Phase))
		fmt.Fprintln(out, "  the upgrade needs approval: see `reeve approvals`, answer with `reeve approve`, follow with `reeve job`")
		return nil
	}
	return streamUpgrade(cmd, c, root, *job)
}

func joinKinds(kinds []string) string {
	out := ""
	for i, k := range kinds {
		if i > 0 {
			out += ", "
		}
		out += k
	}
	return out
}

// upgradeRollback is `reeve upgrade --rollback`: the previous binary put
// back and the daemon restarting as it. The answer goes out before the
// daemon stops, so it is printed as it comes.
func upgradeRollback(cmd *cobra.Command, target, home string) error {
	c, root, err := clientFor(target, home)
	if err != nil {
		return err
	}
	r, err := c.UpgradeRollback(cmd.Context(), target)
	if err != nil {
		return explain(err, root)
	}
	if r == nil {
		return errors.New("the daemon returned no rollback result")
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "rolled back: %s → %s", fleet.Sanitize(r.Previous), fleet.Sanitize(r.Binary))
	if r.Restarting {
		fmt.Fprintln(out, "  the daemon is restarting as the previous binary")
	} else {
		fmt.Fprintln(out)
	}
	return nil
}

// streamUpgrade is streamJob for an upgrade job: the phases with their
// detail, the approval request, the end state, and a daemon that goes
// away and comes back as the new binary. A call that fails while the job
// is not terminal is retried for reconnectWait in all: the old daemon
// closes its endpoints to let the new one take them.
var reconnectWait = daemon.HandoffTimeout + 30*time.Second

func streamUpgrade(cmd *cobra.Command, c *rpcclient.Client, root string, job wire.Job) error {
	out := cmd.OutOrStdout()
	ctx := cmd.Context()
	var cursor uint64
	prompted, reconnected := false, false
	var lastPhase upgradePhase
	for {
		var r eventsResult
		err := c.Call(ctx, "reeve.jobs.events", map[string]any{"jobId": job.JobID, "cursor": cursor, "waitMs": 1000}, &r)
		if err != nil {
			// The restart: the daemon is gone for a moment and comes back
			// as the new binary. Only while the job is still open.
			var werr *wire.Error
			if errors.As(err, &werr) || ctx.Err() != nil {
				return explain(err, root)
			}
			if !reconnected {
				reconnected = true
				fmt.Fprintln(out, "▸ reconnecting: the daemon is restarting as the new binary")
			}
			deadline := time.Now().Add(reconnectWait)
			for {
				if ctx.Err() != nil || time.Now().After(deadline) {
					return fmt.Errorf("the daemon did not come back after the restart (job %s); is `reeve serve` running?: %w", job.JobID, err)
				}
				time.Sleep(500 * time.Millisecond)
				var j wire.Job
				if c.Call(ctx, "reeve.jobs.get", map[string]any{"jobId": job.JobID}, &j) == nil {
					if terminal(j.State) {
						return finishUpgrade(out, c, ctx, job.JobID, j)
					}
					break
				}
			}
			continue
		}
		for _, e := range r.Events {
			cursor = e.Seq
			switch e.Kind {
			case wire.EvApprovalRequested:
				var req wire.ApprovalRequest
				_ = json.Unmarshal(e.Payload, &req)
				fmt.Fprintf(out, "approval requested: %s  (%s)\n", req.Title, req.Kind)
				if !prompted && isTerminal(os.Stdin) {
					prompted = true
					if err := promptDecide(ctx, c, out, job.JobID, req); err != nil {
						return err
					}
					continue
				}
				fmt.Fprintf(out, "  approve from another terminal: reeve approve %s %s --option allow-once\n", job.JobID, req.RequestID)
			case wire.EvApprovalResolved:
				var a struct {
					Kind string `json:"kind"`
				}
				_ = json.Unmarshal(e.Payload, &a)
				fmt.Fprintf(out, "approval resolved: %s\n", a.Kind)
			case wire.EvJobPhase:
				_ = json.Unmarshal(e.Payload, &lastPhase)
				if !terminal(lastPhase.Phase) {
					line := "▸ " + lastPhase.Phase
					if lastPhase.Detail != "" {
						line += "  " + lastPhase.Detail
					}
					fmt.Fprintln(out, fleet.Sanitize(line))
				}
			}
		}
		if terminal(r.State) {
			var j wire.Job
			if err := c.Call(ctx, "reeve.jobs.get", map[string]any{"jobId": job.JobID}, &j); err != nil {
				j = job
				j.State = r.State
			}
			return finishUpgrade(out, c, ctx, job.JobID, j)
		}
	}
}

// upgradePhase is the job.phase payload of an upgrade job as the CLI
// reads it: the phase words with what the step is doing.
type upgradePhase struct {
	Phase      string `json:"phase"`
	Detail     string `json:"detail,omitempty"`
	Reason     string `json:"reason,omitempty"`
	DurationMs *int64 `json:"durationMs,omitempty"`
}

// finishUpgrade prints the terminal line with the job's text, and turns
// a non-completed job into the verb's error.
func finishUpgrade(out io.Writer, c *rpcclient.Client, ctx context.Context, id string, j wire.Job) error {
	text := ""
	if j.Result != nil {
		text = j.Result.FinalMessage
	}
	if text != "" {
		fmt.Fprintln(out, fleet.Sanitize(text))
	}
	switch {
	case j.State == wire.JobCompleted:
		fmt.Fprintf(out, "job %s  %s\n", id, j.State)
		return nil
	case j.Result != nil && j.Result.FinalMessage != "":
		return fmt.Errorf("job %s %s: %s", id, j.State, j.Result.FinalMessage)
	default:
		return fmt.Errorf("job %s %s", id, j.State)
	}
}
