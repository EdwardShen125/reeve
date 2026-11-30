package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/service"
)

func init() {
	extraCommands = append(extraCommands, newServiceCmd)
}

// The three verbs of internal/service, as variables for the tests.
var (
	serviceInstall   = service.Install
	serviceUninstall = service.Uninstall
	serviceStatus    = service.Status
)

// The flags the verbs share.
const (
	serviceHomeFlag   = "data root the service's daemon serves (default $REEVE_HOME or ~/reeve); created when missing"
	serviceListenFlag = "listen address for the service's daemon (default from <home>/config/reeve.yaml, as `reeve serve` reads it)"
)

// The exit codes of `reeve service status`, like systemctl's is-active:
// 1 registered and not running, 3 not registered.
const (
	serviceExitNotRunning = 1
	serviceExitAbsent     = 3
)

// `reeve service` registers the daemon with the user's service manager
// (PROTOCOL section 8.9, "Running as a service"), so nobody starts
// `reeve serve` by hand: a LaunchAgent on macOS, a systemd user unit on
// Linux, a Scheduled Task at logon on Windows, per user and without an
// administrator. The service runs this reeve, by absolute path, as
// `serve --home <root>`. With no verb it prints this usage.
func newServiceCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "service",
		Short: "Run the daemon as a service of your user: install, uninstall, status",
		Long: "Run the daemon as a service of your user, so nobody starts `reeve serve` by hand (PROTOCOL section 8.9).\n" +
			"Per user, no administrator: a LaunchAgent on macOS, a systemd user unit on Linux, a Scheduled Task at logon on Windows.\n" +
			"The service runs this reeve, by absolute path, as `serve --home <root>`; the manager restarts it when it exits.\n\n" +
			"  reeve service install [--home H] [--listen ADDR]   write the unit and start the daemon\n" +
			"  reeve service uninstall [--home H]                 stop it and remove the unit (nothing registered: not registered, exit 0)\n" +
			"  reeve service status [--home H]                    running (pid N, since ...) | registered, not running | not registered; exit 0 | 1 | 3",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Usage() },
	}
	cmd.AddCommand(newServiceInstallCmd(), newServiceUninstallCmd(), newServiceStatusCmd())
	return cmd
}

// `reeve service install` writes the unit and starts the daemon: the
// lines are the manager, then the status, then the unit's file.
func newServiceInstallCmd() *cobra.Command {
	var home, listen string
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Register the daemon with your service manager and start it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			d, err := serviceDefinition(home, listen)
			if err != nil {
				return err
			}
			r, err := serviceInstall(d)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "installed (%s)\n", r.Note)
			fmt.Fprintln(w, serviceLine(r))
			printUnit(w, r)
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", serviceHomeFlag)
	cmd.Flags().StringVar(&listen, "listen", "", serviceListenFlag)
	return cmd
}

// `reeve service uninstall` stops the daemon and removes the unit; the
// line is what it did, `not registered` when there was nothing.
func newServiceUninstallCmd() *cobra.Command {
	var home string
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Stop the daemon and remove it from your service manager",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			d, err := serviceDefinition(home, "")
			if err != nil {
				return err
			}
			r, err := serviceUninstall(d)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), r.Note)
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", serviceHomeFlag)
	return cmd
}

// `reeve service status` prints one line and starts nothing: `running
// (pid N, since ...)`, `registered, not running` (exit 1) or `not
// registered` (exit 3), the way out on stderr for the two that are not
// running.
func newServiceStatusCmd() *cobra.Command {
	var home string
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Say whether the daemon runs under your service manager (exit 0, 1 or 3)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			d, err := serviceDefinition(home, "")
			if err != nil {
				return err
			}
			r, err := serviceStatus(d)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), serviceLine(r))
			switch {
			case r.Running:
				return nil
			case r.Registered:
				return &exitError{code: serviceExitNotRunning, err: errors.New("the daemon is registered and not running; `reeve service install` starts it")}
			default:
				return &exitError{code: serviceExitAbsent, err: errors.New("the daemon is not registered as a service; `reeve service install` registers it")}
			}
		},
	}
	cmd.Flags().StringVar(&home, "home", "", serviceHomeFlag)
	return cmd
}

// serviceDefinition is the service the verbs act on: this reeve, by its
// absolute path with symlinks resolved (never a name off the PATH, which
// the manager's PATH may not hold), the data root given or the default
// ($REEVE_HOME else ~/reeve), absolute since the manager's working
// directory is not this one, and the listen address when given.
func serviceDefinition(home, listen string) (service.Definition, error) {
	binary, err := os.Executable()
	if err != nil {
		return service.Definition{}, fmt.Errorf("finding the reeve to run as a service: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(binary); err == nil {
		binary = resolved
	}
	if home == "" {
		if home, err = config.Home(); err != nil {
			return service.Definition{}, err
		}
	}
	home, err = filepath.Abs(home)
	if err != nil {
		return service.Definition{}, fmt.Errorf("the data root %q: %w", home, err)
	}
	return service.Definition{Binary: binary, Home: home, Listen: listen}, nil
}

// serviceLine is the one line a result is: running with the pid and the
// time when the manager gives them, registered and not running, or not
// registered.
func serviceLine(r service.Result) string {
	switch {
	case !r.Registered:
		return "not registered"
	case !r.Running:
		return "registered, not running"
	case r.PID > 0 && r.Since != "":
		return fmt.Sprintf("running (pid %d, since %s)", r.PID, r.Since)
	case r.PID > 0:
		return fmt.Sprintf("running (pid %d)", r.PID)
	default:
		return "running"
	}
}

// printUnit prints the unit's file when the manager keeps one.
func printUnit(w io.Writer, r service.Result) {
	if r.Path != "" {
		fmt.Fprintf(w, "unit: %s\n", r.Path)
	}
}
