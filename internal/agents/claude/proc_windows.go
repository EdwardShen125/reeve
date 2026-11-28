//go:build windows

package claude

import (
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// killer owns how a process tree dies on Windows: the child is placed in a
// job object with kill-on-close, and kill terminates the job, so
// grandchildren die with it (the same pattern as internal/exec). The
// assignment happens right after Start; a child that spawns a grandchild
// in its first microseconds could in theory slip out before that.
type killer struct {
	cmd  *exec.Cmd
	job  windows.Handle
	proc windows.Handle
}

func prepare(cmd *exec.Cmd) (*killer, error) {
	// No console window flashes for a child started from a terminal-less
	// daemon (ARCHITECTURE section 7).
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return &killer{cmd: cmd}, nil
}

func (k *killer) started() error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return fmt.Errorf("claude: job object: %w", err)
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	// #nosec G103 -- the Win32 API takes the limits struct by pointer; info outlives the call.
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		_ = windows.CloseHandle(job)
		return fmt.Errorf("claude: job limits: %w", err)
	}
	// #nosec G115 -- a Windows process id is a DWORD and os.Process.Pid is positive for a started process.
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(k.cmd.Process.Pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return fmt.Errorf("claude: open process: %w", err)
	}
	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		_ = windows.CloseHandle(proc)
		_ = windows.CloseHandle(job)
		return fmt.Errorf("claude: assign job: %w", err)
	}
	k.job, k.proc = job, proc
	return nil
}

// close releases the handles once the process has exited; closing the job
// with kill-on-close kills anything left in it, which is what we want
// after Wait anyway.
func (k *killer) close() {
	if k.proc != 0 {
		_ = windows.CloseHandle(k.proc)
	}
	if k.job != 0 {
		_ = windows.CloseHandle(k.job)
	}
}

func (k *killer) kill() error {
	if k.job != 0 {
		if err := windows.TerminateJobObject(k.job, 1); err == nil {
			return nil
		}
	}
	if k.cmd.Process != nil {
		return k.cmd.Process.Kill()
	}
	return nil
}

// shutdown has no gentle form on Windows: the job is terminated.
func (k *killer) shutdown() error { return k.kill() }
