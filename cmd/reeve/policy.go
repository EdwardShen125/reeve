package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// policyRules is the node policy as the engine reads it.
func policyRules(p config.Policy) policy.Rules {
	return policy.Rules{
		Repos:         p.Repos.Allow,
		CommandsAllow: p.Commands.Allow,
		CommandsDeny:  p.Commands.Deny,
		DelegateAllow: p.Delegate.Allow,
		MaxSec:        p.Durations.MaxSec,
		Egress:        p.Egress,
		ExecApproval:  p.ExecApproval,
	}
}

// `reeve policy explain` evaluates a would-be plan against the configured
// rules the way the daemon will, as the owner: allowed without approval,
// allowed once a human approves (and what they approve), or denied with the
// rule to edit. No daemon needed: the rules are a file.
func newPolicyCmd() *cobra.Command {
	var home, cmdLine, cwd, agent, repo string
	var timeoutSec int
	var egress, shell bool
	explain := &cobra.Command{
		Use:   "explain",
		Short: "Say what the policy would do with a command or a delegate plan",
		Long: `Say what the policy would do with a command or a delegate plan.

  --cmd "go test ./..." --cwd home://src/api [--timeout-sec 600] [--egress] [--shell]
  --delegate codex --repo home://src/api`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, _, err := loadConfig(home)
			if err != nil {
				return err
			}
			plan := wire.Plan{Op: "exec", Target: cfg.Node.Name}
			switch {
			case agent != "":
				plan.Op = "delegate"
				plan.Delegate = &wire.DelegatePlan{Agent: agent, Repo: repo}
			case cmdLine != "":
				plan.Exec = &wire.ExecPlan{Cmd: cmdLine, Cwd: cwd, TimeoutSec: timeoutSec, Egress: egress, Shell: shell}
			default:
				return fmt.Errorf("give --cmd or --delegate")
			}
			out := cmd.OutOrStdout()
			if plan.Op == "delegate" {
				fmt.Fprintf(out, "plan: delegate %q to %s\n", repo, agent)
			} else {
				fmt.Fprintf(out, "plan: exec %q in %s\n", cmdLine, cwd)
			}
			d := policy.New(policyRules(cfg.Policy)).Evaluate(identity.Owner, plan)
			if !d.Allowed {
				return fmt.Errorf("policy denied: %s: %s", d.Rule, d.Detail)
			}
			if d.NeedsApproval {
				fmt.Fprintf(out, "verdict: needs approval: %s\n", strings.Join(d.ApprovalKinds, ", "))
				return nil
			}
			fmt.Fprintln(out, "verdict: allowed (no approval needed)")
			return nil
		},
	}
	f := explain.Flags()
	f.StringVar(&home, "home", "", "data root (default $REEVE_HOME or ~/reeve)")
	f.StringVar(&cmdLine, "cmd", "", "the command to evaluate")
	f.StringVar(&cwd, "cwd", "", "working directory (home:// is the user's home)")
	f.IntVar(&timeoutSec, "timeout-sec", 0, "timeout the plan would ask for")
	f.BoolVar(&egress, "egress", false, "the plan needs network egress")
	f.BoolVar(&shell, "shell", false, "the plan hands its line to the platform shell whole")
	f.StringVar(&agent, "delegate", "", "evaluate a delegate plan for this agent")
	f.StringVar(&repo, "repo", "", "repository the delegate plan names")
	policyCmd := &cobra.Command{
		Use:   "policy",
		Short: "The four gates: explain a verdict, write the policy out",
	}
	policyCmd.AddCommand(explain, newPolicyInitCmd(&home))
	return policyCmd
}

// shippedPolicy is what `policy init` writes: the shipped policy spelled
// out as a file, so an owner who wants to fence the node in starts from
// what is in force — nothing changes by the file existing. commands.allow
// is left empty on purpose: a file's list adds to the shipped probes.
const shippedPolicy = `# reeve's policy for this node, written out as the shipped defaults spell
# it; nothing changes by this file existing. Edit it to fence the node in.
# repos.allow and delegate.allow replace their defaults; commands.allow adds
# to the shipped read-only probes, and commands.deny takes out of either.
policy:
  repos: { allow: ["*"] }   # every directory; e.g. [home://src] for ~/src only
  commands: { allow: [] }   # pre-approved under execApproval on-risk; e.g. ["dotnet build*", "npm test*"]
  delegate: { allow: [] }   # empty: every agent on this node; e.g. [codex]
  execApproval: allow       # allow = nothing asks; never = allow list only | on-risk = the rest asks | always
  egress: allow             # allow | ask | deny
`

// `reeve policy init` writes the shipped policy to <home>/config/reeve.yaml
// once: a fresh node needs no policy file to exec, set up or delegate, and
// the file is where an owner narrows that, so it starts from what is in
// force. A file that exists is never touched.
func newPolicyInitCmd(home *string) *cobra.Command {
	c := &cobra.Command{
		Use:   "init",
		Short: "Write the shipped policy to reeve.yaml, once, as the start of a narrower one",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			root := *home
			if root == "" {
				var err error
				if root, err = config.Home(); err != nil {
					return err
				}
			}
			out := cmd.OutOrStdout()
			path := filepath.Join(root, "config", "reeve.yaml")
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				return err
			}
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- under the owner's own data root, the file never followed a symlink (O_EXCL)
			if errors.Is(err, fs.ErrExist) {
				fmt.Fprintf(out, "%s exists; not overwritten\n", path)
				return nil
			}
			if err != nil {
				return err
			}
			_, werr := f.WriteString(shippedPolicy)
			cerr := f.Close()
			if werr != nil {
				return werr
			}
			if cerr != nil {
				return cerr
			}
			fmt.Fprintf(out, "wrote %s: the shipped policy, written out; edit it to fence the node in\n", path)
			return nil
		},
	}
	c.Flags().StringVar(home, "home", "", "data root (default $REEVE_HOME or ~/reeve)")
	return c
}
