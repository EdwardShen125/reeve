//go:build !windows

package daemon

// The detached start of the daemon a self-update hands over to (PROTOCOL
// section 8.9), on unix: the new binary starts in its own session, so it
// neither dies with the old daemon's process group when the terminal
// closes (SIGHUP) nor takes its signals, and it is not in the exec
// runner's kill-on-close group. Its output goes to the upgrade log.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

func init() { startDetached = startDetachedUnix }

// AddrInUse is whether a listener's error is the address being taken: a
// daemon a self-update started waits on it (cmd/reeve serve).
func AddrInUse(err error) bool { return errors.Is(err, syscall.EADDRINUSE) }

func startDetachedUnix(sp Spawn) error {
	cmd := exec.Command(sp.Path, sp.Args...) // #nosec G204 -- the daemon's own binary path, from the plan
	cmd.Env = append(os.Environ(), sp.Env...)
	cmd.Stdin = nil
	if out, err := sp.logFile(); err == nil {
		defer func() { _ = out.Close() }()
		cmd.Stdout, cmd.Stderr = out, out
	} else {
		cmd.Stdout, cmd.Stderr = nil, nil
	}
	// Setsid: a session leader of its own, in a process group of its own,
	// with no controlling terminal; the old daemon's exit is no signal to
	// it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", sp.Path, err)
	}
	// Reap it if it ends before this process does; otherwise init does.
	go func() { _ = cmd.Wait() }()
	return nil
}
