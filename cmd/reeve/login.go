package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

func init() { agentCommands = append(agentCommands, newAgentLoginCmd) }

// `reeve agent login AGENT` logs the agent into its vendor on a node
// through reeve.agent.login (PROTOCOL section 8.7): the job id is
// printed, then the URL to open and the code to enter the moment the
// job's auth.required event lands (Codex's device login, completed from
// any device), and the verb waits for the job's end. Claude Code's login
// needs a browser and a pasted code, so its job fails at once: the
// vendor's text on the job is printed verbatim and the exit is non-zero,
// as for any job that did not complete. Nothing here reads the token:
// it lands in the vendor's own storage on the node.
func newAgentLoginCmd() *cobra.Command {
	var home, target string
	cmd := &cobra.Command{
		Use:   "login <agent>",
		Short: "Log an agent into its vendor on a node, printing the URL and code to complete it",
		Long: "Log an agent into its vendor on a node (PROTOCOL section 8.7): the node runs the vendor's login as a\n" +
			"detached job. The verb prints the job id, then the URL to open and the code to enter as soon as the\n" +
			"job's auth.required event lands (Codex: `codex login --device-auth`), and waits for the job's end.\n" +
			"Claude Code's login needs a browser and a pasted code, so the job fails at once and its text names\n" +
			"`claude setup-token`; the exit is non-zero. The token lands in the vendor's own storage on the node.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			agent := args[0]
			if agent == "" {
				return errors.New("give the agent to log in: codex or claude")
			}
			c, root, err := clientFor("", home)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			job, err := c.AgentLogin(ctx, target, agent)
			if err != nil {
				return explain(err, root)
			}
			if job == nil || job.JobID == "" {
				return errors.New("the daemon returned no job")
			}
			out := cmd.OutOrStdout()
			if job.Phase != "" {
				fmt.Fprintf(out, "job %s  %s  %s  login %s\n", fleet.Sanitize(job.JobID), fleet.Sanitize(job.State), fleet.Sanitize(job.Phase), fleet.Sanitize(agent))
			} else {
				fmt.Fprintf(out, "job %s  %s  login %s\n", fleet.Sanitize(job.JobID), fleet.Sanitize(job.State), fleet.Sanitize(agent))
			}
			// The URL and the code print as the job's auth.required event
			// lands, from the first page of events on.
			return waitLoginJob(cmd, c, root, *job)
		},
	}
	f := cmd.Flags()
	f.StringVar(&home, "home", "", "data root whose daemon to ask (default $REEVE_HOME or ~/reeve)")
	f.StringVar(&target, "target", "", "node name or node id to log in on (default: this machine)")
	return cmd
}

// waitLoginJob polls jobs.events until the job is terminal: each
// auth.required event prints its URL and code as it lands, log lines
// print as they are, and at the end the state line, then the job's
// failure text verbatim (the terminal phase's error, detail or stderr
// tail, else the job's final message) when the job did not complete.
// The verb's exit is non-zero unless the job completed.
func waitLoginJob(cmd *cobra.Command, c *rpcclient.Client, root string, job wire.Job) error {
	out := cmd.OutOrStdout()
	ctx := cmd.Context()
	var cursor uint64
	var last configurePhase
	seen := map[string]bool{}
	for {
		var r eventsResult
		if err := c.Call(ctx, "reeve.jobs.events", map[string]any{"jobId": job.JobID, "cursor": cursor, "waitMs": 1000}, &r); err != nil {
			return explain(err, root)
		}
		for _, e := range r.Events {
			cursor = e.Seq
			switch e.Kind {
			case wire.EvAuthRequired:
				var a wire.AuthRequiredPayload
				if json.Unmarshal(e.Payload, &a) == nil && a.URL != "" && !seen[a.Code+a.URL] {
					seen[a.Code+a.URL] = true
					fmt.Fprintln(out, fleet.Sanitize(mcpface.LoginLine(a)))
				}
			case wire.EvLogLine:
				var l struct {
					Line string `json:"line"`
				}
				_ = json.Unmarshal(e.Payload, &l)
				fmt.Fprintln(out, fleet.Sanitize(l.Line))
			case wire.EvJobPhase:
				_ = json.Unmarshal(e.Payload, &last)
				if !terminal(last.Phase) {
					fmt.Fprintf(out, "▸ %s\n", fleet.Sanitize(last.Phase))
				}
			}
		}
		if !terminal(r.State) {
			continue
		}
		line := fmt.Sprintf("job %s  %s", fleet.Sanitize(job.JobID), fleet.Sanitize(r.State))
		if last.Reason != "" {
			line += "  " + fleet.Sanitize(last.Reason)
		}
		fmt.Fprintf(out, "%s  %dms\n", line, deref(last.DurationMs))
		if r.State == wire.JobCompleted {
			return nil
		}
		text := loginFailureText(ctx, c, last, job.JobID)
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

// loginFailureText is the job's failure text: the terminal phase's
// error, detail or stderr tail (the first that is not empty), else the
// job's final message. It is printed verbatim: the vendor's words say
// what to do on a machine with a browser.
func loginFailureText(ctx context.Context, c *rpcclient.Client, last configurePhase, jobID string) string {
	if text := last.errorText(); text != "" {
		return text
	}
	j, err := getJob(ctx, c, jobID)
	if err != nil || j.Result == nil {
		return ""
	}
	return j.Result.FinalMessage
}
