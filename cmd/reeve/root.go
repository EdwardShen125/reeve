// Command reeve is the one binary. It ships serve, probe, hello, list,
// version, exec, jobs, job, approvals, approve, policy explain and audit
// verify; the proxy, the approve bridge and the rest arrive with their
// milestones. One file per verb (ARCHITECTURE section 4); this file holds
// main, the root command, config loading and the client the one-shot verbs
// share.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
)

// version is set with -ldflags "-X main.version=...".
var version = "0.0.0-dev"

func main() {
	root := newRootCmd(os.Stdout)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "reeve:", err)
		// The exec verb's exit is the job's (ARCHITECTURE section 4);
		// anything else is exit 1.
		var xe *exitError
		if errors.As(err, &xe) {
			os.Exit(xe.code)
		}
		os.Exit(1)
	}
}

// exitError is a failed job with a known exit code: the verb's exit is
// the job's, which main reads off the error.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }

func (e *exitError) Unwrap() error { return e.err }

func newRootCmd(out io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:           "reeve",
		Short:         "Device layer for AI agents on machines you own.",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(out)
	root.SetVersionTemplate("reeve {{.Version}}\n")
	root.AddCommand(newServeCmd(), newProbeCmd(), newHelloCmd(), newListCmd(), newExecCmd(), newJobsCmd(), newJobCmd(), newApprovalsCmd(), newApproveCmd(), newAuditCmd(), newPolicyCmd(), newVersionCmd())
	for _, add := range extraCommands {
		root.AddCommand(add())
	}
	return root
}

// extraCommands are verbs registered from their own files through init,
// so a file per verb stays a file per command (ARCHITECTURE section 4).
var extraCommands []func() *cobra.Command

// logger is the daemon's logger: JSON on stderr (ARCHITECTURE section 2), so
// another machine's agent can read it.
func logger(level string) *slog.Logger {
	var lv slog.Level
	if err := lv.UnmarshalText([]byte(level)); err != nil {
		lv = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: lv}))
}

// loadConfig resolves the data root (the --home flag, else $REEVE_HOME, else
// ~/reeve) and reads reeve.yaml under it. The root comes back with the
// configuration because the node key and every other path hang off it. The
// process environment is never modified: a --home flag applies to this run
// only.
func loadConfig(home string) (*config.Config, string, error) {
	root := home
	var err error
	if root == "" {
		if root, err = config.Home(); err != nil {
			return nil, "", err
		}
	}
	cfg, err := config.LoadFrom(root)
	if err != nil {
		return nil, "", err
	}
	return cfg, root, nil
}

// configHome is the data root when no --home was given: $REEVE_HOME, else
// ~/reeve. A verb that only reads files, like audit verify, needs nothing else.
func configHome() (string, error) {
	return config.Home()
}

// clientFor is the client a one-shot verb uses: an explicit target (a URL,
// or unix:///path / pipe:<name>) when one is given, else the daemon serving
// the data root over its control endpoint, where this user is the owner.
// The data root comes back for explain.
func clientFor(target, home string) (*rpcclient.Client, string, error) {
	if target != "" {
		c, err := rpcclient.New(target)
		return c, "", err
	}
	root := home
	var err error
	if root == "" {
		if root, err = config.Home(); err != nil {
			return nil, "", err
		}
	}
	c, err := rpcclient.Control(root)
	return c, root, err
}

// clientForNode is clientFor for a verb whose --target names a paired
// node rather than an address: the job verbs (list, read, approve) read
// and decide on another machine's daemon over the network face, with the
// pairing's credential, as an owner must. explain has nothing to explain
// there: a pairing that is missing says so before anything is dialed, and
// the node's own errors pass through.
func clientForNode(target, home string) (*rpcclient.Client, string, error) {
	if target == "" {
		return clientFor("", home)
	}
	c, err := pairedClient(target, home)
	return c, "", err
}

// explain turns a transport failure against the control endpoint into "no
// daemon", with the way out; a daemon's own error answer passes through as
// the protocol error it is.
func explain(err error, root string) error {
	var d *rpcclient.DialError
	if errors.As(err, &d) && root != "" {
		return fmt.Errorf("no daemon is serving %s (is `reeve serve` running?): %w", root, err)
	}
	return err
}
