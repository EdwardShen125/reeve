package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/service"
)

func init() {
	extraCommands = append(extraCommands, newServiceCmd)
}

// The three verbs of internal/service and the stop before two of them, as
// variables for the tests.
var (
	serviceInstall   = service.Install
	serviceUninstall = service.Uninstall
	serviceStatus    = service.Status
	stopDaemon       = stopDaemonOverControl
)

// stopWait is how long the stop waits for the daemon to go: its shutdown
// is within 10 s (ARCHITECTURE section 6), the rest is for the endpoint
// to follow.
var stopWait = 12 * time.Second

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
// administrator (on Windows the firewall rule for a listener other
// machines reach is the one step that needs one, and the verb prints the
// lines when it is not elevated). The service runs this reeve, by
// absolute path, as `serve --home <root>`. Install and uninstall stop a
// daemon already serving the root first, over the control endpoint, so
// the manager's start never races a second daemon for the address. With
// no verb it prints this usage.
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

// `reeve service install` stops a daemon already serving the root, then
// writes the unit and starts the daemon: the lines are the manager, then
// the status, then the unit's file, then what the install leaves for the
// owner.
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
			if err := stopDaemon(d.Home); err != nil {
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
			printMore(w, r)
			return nil
		},
	}
	cmd.Flags().StringVar(&home, "home", "", serviceHomeFlag)
	cmd.Flags().StringVar(&listen, "listen", "", serviceListenFlag)
	return cmd
}

// `reeve service uninstall` stops the daemon, then removes the unit; the
// line is what it did, `not registered` when there was nothing, then
// what is left for the owner.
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
			if err := stopDaemon(d.Home); err != nil {
				return err
			}
			r, err := serviceUninstall(d)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			fmt.Fprintln(w, r.Note)
			printMore(w, r)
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
	def := service.Definition{Binary: binary, Home: home, Listen: listen}
	// On Windows the task starts the daemon through the machine's console
	// host, so no console window opens at logon or at a restart
	// (internal/service/taskdefinition.go); nowhere else is there a
	// SystemRoot to look under.
	if runtime.GOOS == "windows" {
		def.Conhost = service.ConsoleHost(os.Getenv("SystemRoot"))
	}
	return def, nil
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

// printMore prints what the install left for the owner, its lines as
// they are.
func printMore(w io.Writer, r service.Result) {
	if r.More != "" {
		fmt.Fprint(w, r.More)
	}
}

// stopDaemonOverControl asks the daemon serving home to stop over the
// control endpoint (reeve.stop) and waits for the endpoint to go, so
// the manager's start finds the address free and there is never a second
// daemon racing the first for it: one started by an earlier install, by
// hand, or left by a self-update's handoff. A daemon that is not there is
// nothing to do. One that cannot be stopped is an error naming the way
// out, and the verb ends there: the manager would start a second daemon
// onto a held address, which exits at once and reads as not running.
func stopDaemonOverControl(home string) error {
	if !control.Alive(home) {
		return nil
	}
	c, err := rpcclient.Control(home)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), stopWait)
	defer cancel()
	stopping, err := c.Stop(ctx)
	if err != nil {
		return fmt.Errorf("the daemon serving %s could not be stopped (%v); stop it by hand and run this again", home, err)
	}
	if !stopping {
		return fmt.Errorf("the daemon serving %s does not stop on request; stop it by hand and run this again", home)
	}
	deadline := time.Now().Add(stopWait)
	for control.Alive(home) {
		if time.Now().After(deadline) {
			return fmt.Errorf("the daemon serving %s did not stop within %s; stop it by hand and run this again", home, stopWait)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil
}
