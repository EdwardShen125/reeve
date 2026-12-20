//go:build windows

package daemon

// The detached start of the daemon a self-update hands over to (PROTOCOL
// section 8.9), on Windows: the new binary starts in a new process group,
// so a Ctrl+C on the old daemon's console is not delivered to it, and
// outside every job object the old daemon runs in (CREATE_BREAKAWAY_FROM_JOB),
// so nothing closes on the old daemon's exit that would kill it. A job
// object with kill-on-close around the old daemon is inherited by every
// child unless breakaway is allowed, and a Task Scheduler task's action
// runs in one the scheduler tears down when that process exits, taking
// every process still in it (another daemon's run on a real machine found
// its restart child killed that way, leaving no daemon). Outside a job
// the flag has no effect. A job that forbids breakaway fails the start
// with access denied, which upgrade.run answers by putting the previous
// binary back and going on serving: better than a child that dies with
// its parent. Under a task this reeve registered (service.json names
// schtasks) the handoff spawns nothing at all: managed() leaves the
// marker, and the task's repetition makes the next start. Its output
// goes to the upgrade log.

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

// creationFlags are the Start's: a new process group, and breakaway from
// the parent's job object (a var for a test to read).
var creationFlags = uint32(syscall.CREATE_NEW_PROCESS_GROUP) | windows.CREATE_BREAKAWAY_FROM_JOB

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
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: creationFlags}
	if err := cmd.Start(); err != nil {
		if errors.Is(err, syscall.ERROR_ACCESS_DENIED) {
			return fmt.Errorf("start %s: the job object this daemon runs in forbids breakaway (a Task Scheduler task an older reeve registered, or a service's job); re-run `reeve service install`: %w", sp.Path, err)
		}
		return fmt.Errorf("start %s: %w", sp.Path, err)
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
