package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

func init() {
	extraCommands = append(extraCommands, newAgentCmd)
}

// `reeve agent` is the CLI's view of an agent's runtime on a node
// (PROTOCOL section 8.6): configure its default profile, and log it into
// its vendor (8.7). The subcommands are registered from their own files
// through init (agentCommands), as the root's are.
func newAgentCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "agent",
		Short: "Change how a node's agents run, and log them in",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(newAgentConfigureCmd())
	for _, add := range agentCommands {
		cmd.AddCommand(add())
	}
	return cmd
}

// agentCommands are the agent verb's other subcommands, registered from
// their own files through init, so a file per verb stays a file per
// command (ARCHITECTURE section 4).
var agentCommands []func() *cobra.Command

// configurePhase is the job.phase event payload of a configure job: at a
// terminal state it is the summary, with the reason (verify when the
// model call under the new profile failed) and the vendor's error text.
type configurePhase struct {
	Phase      string `json:"phase"`
	Reason     string `json:"reason,omitempty"`
	Error      string `json:"error,omitempty"`
	Detail     string `json:"detail,omitempty"`
	StderrTail string `json:"stderrTail,omitempty"`
	DurationMs *int64 `json:"durationMs,omitempty"`
}

// errorText is the vendor's error text on a failed verify, from the
// terminal phase and then the job: the first that is not empty.
func (p configurePhase) errorText() string {
	for _, s := range []string{p.Error, p.Detail, p.StderrTail} {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

// `reeve agent configure PROFILE` makes a profile the default the node's
// agent runs with, through reeve.agent.configure; unless --no-verify, the
// node runs one minimal model call under it first. The verb prints the
// job id, then (unless --no-wait) waits for the job's end and prints its
// state, and the vendor's error text when the verify failed; the exit is
// non-zero when the job did not complete. Nothing here prints a secret:
// a profile names them.
func newAgentConfigureCmd() *cobra.Command {
	var home, target string
	var noVerify, wait, noWait bool
	cmd := &cobra.Command{
		Use:   "configure <profile>",
		Short: "Make a profile the default a node's agent runs with, verifying it first",
		Long: "Make a profile the default a node's agent runs with (PROTOCOL section 8.6).\n" +
			"Unless --no-verify, the node runs one minimal model call under the profile first; when it\n" +
			"fails the previous default stays and the job ends failed with the vendor's error.\n" +
			"The verb prints the job id and waits for its end; --no-wait returns after the job id.\n" +
			"A policy mutation: approval per policy.configure on the node.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			profile := args[0]
			if profile == "" {
				return errors.New("give the profile to make the default")
			}
			c, root, err := clientFor("", home)
			if err != nil {
				return err
			}
			job, err := c.AgentConfigure(cmd.Context(), target, profile, !noVerify)
			if err != nil {
				return explain(err, root)
			}
			if job == nil || job.JobID == "" {
				return errors.New("the daemon returned no job")
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "job %s  %s  %s  profile %s\n", fleet.Sanitize(job.JobID), fleet.Sanitize(job.State), fleet.Sanitize(job.Phase), fleet.Sanitize(profile))
			if noWait || !wait {
				return nil
			}
			return waitConfigureJob(cmd, c, root, *job)
		},
	}
	f := cmd.Flags()
	f.StringVar(&home, "home", "", "data root whose daemon to ask (default $REEVE_HOME or ~/reeve)")
	f.StringVar(&target, "target", "", "node name or node id to configure (default: this machine)")
	f.BoolVar(&noVerify, "no-verify", false, "switch without the model call under the new profile first")
	f.BoolVar(&wait, "wait", true, "wait for the job's end and print its state (default)")
	f.BoolVar(&noWait, "no-wait", false, "return after printing the job id")
	return cmd
}

// waitConfigureJob polls jobs.events until the job is terminal, printing
// each phase as it lands, then prints the end state and, for a job that
// did not complete, the vendor's error text from the terminal phase or
// the job; the verb's exit is the job's (non-zero unless completed).
func waitConfigureJob(cmd *cobra.Command, c *rpcclient.Client, root string, job wire.Job) error {
	out := cmd.OutOrStdout()
	ctx := cmd.Context()
	var cursor uint64
	var last configurePhase
	for {
		var r eventsResult
		if err := c.Call(ctx, "reeve.jobs.events", map[string]any{"jobId": job.JobID, "cursor": cursor, "waitMs": 1000}, &r); err != nil {
			return explain(err, root)
		}
		for _, e := range r.Events {
			cursor = e.Seq
			if e.Kind != wire.EvJobPhase {
				continue
			}
			var p configurePhase
			_ = json.Unmarshal(e.Payload, &p)
			if !terminal(p.Phase) {
				fmt.Fprintf(out, "▸ %s\n", fleet.Sanitize(p.Phase))
			}
			last = p
		}
		if !terminal(r.State) {
			continue
		}
		text := last.errorText()
		if text == "" {
			if j, err := getJob(ctx, c, job.JobID); err == nil && j.Result != nil {
				text = j.Result.FinalMessage
			}
		}
		line := fmt.Sprintf("job %s  %s", fleet.Sanitize(job.JobID), fleet.Sanitize(r.State))
		if last.Reason != "" {
			line += "  " + fleet.Sanitize(last.Reason)
		}
		fmt.Fprintf(out, "%s  %dms\n", line, deref(last.DurationMs))
		if r.State == wire.JobCompleted {
			return nil
		}
		if text != "" {
			fmt.Fprintln(out, fleet.Sanitize(text))
		}
		reason := last.Reason
		if reason == "" {
			reason = r.State
		}
		return fmt.Errorf("job %s %s: %s", job.JobID, r.State, reason)
	}
}

// getJob is reeve.jobs.get for one job.
func getJob(ctx context.Context, c *rpcclient.Client, jobID string) (wire.Job, error) {
	var j wire.Job
	err := c.Call(ctx, "reeve.jobs.get", map[string]any{"jobId": jobID}, &j)
	return j, err
}
