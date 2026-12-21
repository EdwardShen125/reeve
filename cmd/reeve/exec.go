package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// approvalView mirrors the daemon's approvals.list entry.
type approvalView struct {
	JobID   string               `json:"jobId"`
	Request wire.ApprovalRequest `json:"request"`
	Decided bool                 `json:"decided"`
}

// phase is the job.phase event payload; at a terminal state it is the
// summary.
type phase struct {
	Phase      string `json:"phase"`
	Reason     string `json:"reason,omitempty"`
	ExitCode   *int   `json:"exitCode,omitempty"`
	DurationMs *int64 `json:"durationMs,omitempty"`
	StdoutTail string `json:"stdoutTail,omitempty"`
	StderrTail string `json:"stderrTail,omitempty"`
}

type eventsResult struct {
	Events     []wire.Event `json:"events"`
	NextCursor uint64       `json:"nextCursor"`
	State      string       `json:"state"`
}

// `reeve exec` prepares a command on this machine's daemon, says whether a
// human must approve it, runs the stored plan and streams its output; the
// verb's exit is the job's. When the plan needs approval and a terminal is
// attached, the human is asked here; otherwise the verb prints how to
// approve from another terminal and waits, within the approval window.
func newExecCmd() *cobra.Command {
	var home, cwd string
	var env []string
	var timeoutSec int
	var egress, shell bool
	cmd := &cobra.Command{
		Use:   "exec [flags] -- <command>",
		Short: "Run a command on this machine through its daemon, after the policy gates",
		Long: "Run a command on this machine through its daemon, after the policy gates.\n" +
			"<command> is the words after --, each kept whole, or one quoted command line:\n" +
			"  reeve exec -- go test ./...\n" +
			"  reeve exec \"sh -c 'exit 3'\"\n" +
			"The verb streams the job's events and exits with the job's exit code; a command\n" +
			"that needs a human waits for `reeve approve` from another terminal.",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return fmt.Errorf("give the command after --")
			}
			// The shell already split the command line; quote each
			// argument so the daemon splits it the same way. One
			// argument with whitespace in it is a command line the
			// shell was asked to keep whole (reeve exec "go test ./..."),
			// and the daemon splits that.
			command := exec.JoinArgs(args)
			if len(args) == 1 && strings.ContainsAny(args[0], " \t") {
				command = args[0]
			}
			c, root, err := clientFor("", home)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			envMap := map[string]string{}
			for _, kv := range env {
				k, v, ok := strings.Cut(kv, "=")
				if !ok {
					return fmt.Errorf("--env %q is not KEY=VALUE", kv)
				}
				envMap[k] = v
			}
			var plan wire.Plan
			if err := c.Call(cmd.Context(), "reeve.exec.prepare", map[string]any{"cmd": command, "cwd": cwd, "env": envMap, "timeoutSec": timeoutSec, "egress": egress, "shell": shell}, &plan); err != nil {
				return explain(err, root)
			}
			fmt.Fprintf(out, "plan %s  %s\n  in %s\n", plan.PlanID, command, cwd)
			if plan.NeedsApproval {
				fmt.Fprintf(out, "needs approval: %s\n", strings.Join(plan.ApprovalKinds, ", "))
			}
			var job wire.Job
			if err := c.Call(cmd.Context(), "reeve.exec.run", map[string]any{"planId": plan.PlanID}, &job); err != nil {
				return explain(err, root)
			}
			return streamJob(cmd, c, root, job, plan.NeedsApproval)
		},
	}
	f := cmd.Flags()
	f.StringVar(&home, "home", "", "data root whose daemon to ask (default $REEVE_HOME or ~/reeve)")
	f.StringVar(&cwd, "cwd", "", "working directory (home:// is the user's home)")
	f.StringSliceVar(&env, "env", nil, "KEY=VALUE for the child (repeatable)")
	f.IntVar(&timeoutSec, "timeout-sec", 0, "kill the command after this many seconds")
	f.BoolVar(&egress, "egress", false, "the command needs network egress")
	f.BoolVar(&shell, "shell", false, "hand the line to the platform shell whole (cmd.exe on Windows, /bin/sh elsewhere): a shell builtin, a pipe or an &&; under execApproval on-risk or always such a line asks unless commands.allow names it exactly")
	return cmd
}

// streamJob prints a job's events as they land and ends with its state.
func streamJob(cmd *cobra.Command, c *rpcclient.Client, root string, job wire.Job, asked bool) error {
	out := cmd.OutOrStdout()
	ctx := cmd.Context()
	var cursor uint64
	prompted := false
	// The terminal phase event and the terminal state are read in
	// different calls; the event may land one batch before the state does.
	var lastPhase phase
	for {
		var r eventsResult
		if err := c.Call(ctx, "reeve.jobs.events", map[string]any{"jobId": job.JobID, "cursor": cursor, "waitMs": 1000}, &r); err != nil {
			return explain(err, root)
		}
		for _, e := range r.Events {
			cursor = e.Seq
			switch e.Kind {
			case wire.EvLogLine:
				var l struct {
					Line string `json:"line"`
				}
				_ = json.Unmarshal(e.Payload, &l)
				fmt.Fprintln(out, l.Line)
			case wire.EvApprovalRequested:
				var req wire.ApprovalRequest
				_ = json.Unmarshal(e.Payload, &req)
				fmt.Fprintf(out, "approval requested: %s  (%s)\n", req.Title, req.Kind)
				if asked && !prompted && isTerminal(os.Stdin) {
					prompted = true
					if err := promptDecide(ctx, c, out, job.JobID, req); err != nil {
						return err
					}
					continue
				}
				fmt.Fprintf(out, "  approve from another terminal: reeve approve %s %s --option allow-once\n", job.JobID, req.RequestID)
			case wire.EvApprovalResolved:
				var r struct {
					Kind string `json:"kind"`
				}
				_ = json.Unmarshal(e.Payload, &r)
				fmt.Fprintf(out, "approval resolved: %s\n", r.Kind)
			case wire.EvJobPhase:
				_ = json.Unmarshal(e.Payload, &lastPhase)
				if !terminal(lastPhase.Phase) {
					fmt.Fprintf(out, "▸ %s\n", lastPhase.Phase)
				}
			}
		}
		if terminal(r.State) {
			return finish(out, job.JobID, r.State, lastPhase)
		}
	}
}

// finish prints the terminal line and turns a non-completed job into the
// verb's error, with the job's exit code when there is one.
func finish(out io.Writer, id, state string, p phase) error {
	switch {
	case state == wire.JobCompleted:
		fmt.Fprintf(out, "job %s  %s  exit 0  %dms\n", id, state, deref(p.DurationMs))
		return nil
	case p.ExitCode != nil && *p.ExitCode >= 0:
		fmt.Fprintf(out, "job %s  %s  exit %d  %dms\n", id, state, *p.ExitCode, deref(p.DurationMs))
		return &exitError{code: *p.ExitCode, err: fmt.Errorf("job %s %s: exit %d", id, state, *p.ExitCode)}
	default:
		fmt.Fprintf(out, "job %s  %s  %s\n", id, state, p.Reason)
		return fmt.Errorf("job %s %s: %s", id, state, p.Reason)
	}
}

func deref(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

func terminal(state string) bool {
	switch state {
	case wire.JobCompleted, wire.JobFailed, wire.JobCanceled, wire.JobRejected:
		return true
	}
	return false
}

// isTerminal asks the tty, not the file mode: /dev/null is a character
// device too, and reading EOF from it would read as "no".
func isTerminal(f *os.File) bool {
	return term.IsTerminal(int(f.Fd()))
}

// promptDecide asks the human at the terminal for one request: y allows
// once, anything else rejects.
func promptDecide(ctx context.Context, c *rpcclient.Client, out io.Writer, jobID string, req wire.ApprovalRequest) error {
	fmt.Fprintf(out, "Allow? [y/N] ")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	option := "reject-once"
	if y := strings.ToLower(strings.TrimSpace(line)); y == "y" || y == "yes" {
		option = "allow-once"
	}
	return decide(c, ctx, jobID, req.RequestID, option)
}

func decide(c *rpcclient.Client, ctx context.Context, jobID, requestID, option string) error {
	o := wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: option}
	if option == "cancel" {
		o = wire.ApprovalOutcome{Outcome: wire.ApprovalCancelled}
	}
	var j wire.Job
	err := c.Call(ctx, "reeve.approvals.decide", map[string]any{"jobId": jobID, "requestId": requestID, "outcome": o}, &j)
	if err == nil {
		return nil
	}
	return err
}

// `reeve jobs [state]` lists jobs, newest first.
func newJobsCmd() *cobra.Command {
	var home string
	cmd := &cobra.Command{
		Use:   "jobs [state]",
		Short: "List this daemon's jobs, newest first",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, root, err := clientFor("", home)
			if err != nil {
				return err
			}
			var js []wire.Job
			if err := c.Call(cmd.Context(), "reeve.jobs.list", map[string]any{"state": arg(args)}, &js); err != nil {
				return explain(err, root)
			}
			w := cmd.OutOrStdout()
			for _, j := range js {
				fmt.Fprintf(w, "%s  %s  %s  %s  %s\n", j.JobID, j.Op, j.State, j.PlanID, j.CreatedAt.Format("2006-01-02T15:04:05Z07:00"))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "data root whose daemon to ask (default $REEVE_HOME or ~/reeve)")
	return cmd
}

// `reeve job <id> [--events]` prints a job record, and its events as JSON
// lines when asked; --target reads the job on a paired node's daemon.
func newJobCmd() *cobra.Command {
	var home, target string
	var withEvents bool
	cmd := &cobra.Command{
		Use:   "job <jobId>",
		Short: "Print a job record; --events prints its events",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, root, err := clientForNode(target, home)
			if err != nil {
				return err
			}
			var j wire.Job
			if err := c.Call(cmd.Context(), "reeve.jobs.get", map[string]any{"jobId": args[0]}, &j); err != nil {
				return explain(err, root)
			}
			out := cmd.OutOrStdout()
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			if err := enc.Encode(j); err != nil {
				return err
			}
			if withEvents {
				enc.SetIndent("", "")
				// Pages, until the log is read: one answer is bounded.
				var cursor uint64
				for {
					var r eventsResult
					if err := c.Call(cmd.Context(), "reeve.jobs.events", map[string]any{"jobId": args[0], "cursor": cursor}, &r); err != nil {
						return explain(err, root)
					}
					if len(r.Events) == 0 {
						break
					}
					for _, e := range r.Events {
						if err := enc.Encode(e); err != nil {
							return err
						}
					}
					if r.NextCursor <= cursor {
						return fmt.Errorf("the daemon's event cursor did not move past %d", cursor)
					}
					cursor = r.NextCursor
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", dataRootFlag)
	cmd.Flags().StringVar(&target, "target", "", nodeTargetFlag)
	cmd.Flags().BoolVar(&withEvents, "events", false, "also print the job's events, one JSON line each")
	return cmd
}

// `reeve approvals` lists requests waiting for a human, here or on a paired
// node.
func newApprovalsCmd() *cobra.Command {
	var home, target string
	cmd := &cobra.Command{
		Use:   "approvals",
		Short: "List approval requests waiting for a human",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, root, err := clientForNode(target, home)
			if err != nil {
				return err
			}
			var list []approvalView
			if err := c.Call(cmd.Context(), "reeve.approvals.list", map[string]any{}, &list); err != nil {
				return explain(err, root)
			}
			w := cmd.OutOrStdout()
			for _, a := range list {
				var opts []string
				for _, o := range a.Request.Options {
					opts = append(opts, o.OptionID)
				}
				fmt.Fprintf(w, "%s  %s  %s  %s  options: %s\n", a.JobID, a.Request.RequestID, a.Request.Kind, a.Request.Title, strings.Join(opts, ", "))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", dataRootFlag)
	cmd.Flags().StringVar(&target, "target", "", nodeTargetFlag)
	return cmd
}

// `reeve approve <jobId> <requestId> --option <optionId>` answers a
// request with one of the options it offered; `--option cancel` cancels;
// --target decides on a paired node's daemon.
func newApproveCmd() *cobra.Command {
	var home, option, target string
	cmd := &cobra.Command{
		Use:   "approve <jobId> <requestId>",
		Short: "Answer an approval request with one of its offered options",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if option == "" {
				return errors.New("give --option, one of the offered optionIds (see `reeve approvals`), or cancel")
			}
			c, root, err := clientForNode(target, home)
			if err != nil {
				return err
			}
			o := wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: option}
			if option == "cancel" {
				o = wire.ApprovalOutcome{Outcome: wire.ApprovalCancelled}
			}
			var j wire.Job
			if err := c.Call(cmd.Context(), "reeve.approvals.decide", map[string]any{"jobId": args[0], "requestId": args[1], "outcome": o}, &j); err != nil {
				return explain(err, root)
			}
			// The job moves on its own time; what the human needs to know
			// is that the answer landed.
			fmt.Fprintf(cmd.OutOrStdout(), "job %s  request %s  decided: %s  job %s\n", j.JobID, args[1], option, j.State)
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", dataRootFlag)
	cmd.Flags().StringVar(&target, "target", "", nodeTargetFlag)
	cmd.Flags().StringVar(&option, "option", "", "an offered optionId, or cancel")
	return cmd
}
