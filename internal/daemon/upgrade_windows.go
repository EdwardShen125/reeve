//go:build windows

package daemon

// The detached start of the daemon a self-update hands over to (PROTOCOL
// section 8.9), on Windows: the new binary starts in a new process group,
// so a Ctrl+C on the old daemon's console is not delivered to it, and in
// no job object of this process's making, so nothing closes on the old
// daemon's exit that would kill it. (A job object with kill-on-close
// around the old daemon itself, by whatever started it, is inherited by
// every child unless breakaway is allowed; a service or a plain start
// from Explorer has none.) Its output goes to the upgrade log.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

func init() { startDetached = startDetachedWindows }

// AddrInUse is whether a listener's error is the address being taken: on
// Windows the bind answers WSAEADDRINUSE, which syscall.EADDRINUSE (a
// pseudo errno there) does not match. A daemon a self-update started
// waits on it (cmd/reeve serve).
func AddrInUse(err error) bool {
	return errors.Is(err, windows.WSAEADDRINUSE) || errors.Is(err, syscall.EADDRINUSE)
}

func startDetachedWindows(sp Spawn) error {
	cmd := exec.Command(sp.Path, sp.Args...) // #nosec G204 -- the daemon's own binary path, from the plan
	cmd.Env = append(os.Environ(), sp.Env...)
	cmd.Stdin = nil
	if out, err := sp.logFile(); err == nil {
		defer func() { _ = out.Close() }()
		cmd.Stdout, cmd.Stderr = out, out
	} else {
		cmd.Stdout, cmd.Stderr = nil, nil
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", sp.Path, err)
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
