//go:build windows

package claude

import (
	"fmt"
	"os/exec"
	"syscall"
	"time"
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

// close terminates whatever is left in the job once the process has
// exited, waits until the job holds no process, and only then releases
// the handles. Kill-on-close alone is asynchronous: a grandchild (the
// bridge) can outlive the close call by a moment, still holding its
// working directory, and the caller removes that directory as soon as
// Wait answers.
func (k *killer) close() {
	if k.job != 0 {
		_ = windows.TerminateJobObject(k.job, 1)
		k.drain()
	}
	if k.proc != 0 {
		_ = windows.CloseHandle(k.proc)
	}
	if k.job != 0 {
		_ = windows.CloseHandle(k.job)
	}
}

// jobAccounting is JOBOBJECT_BASIC_ACCOUNTING_INFORMATION (winnt.h), which
// x/sys/windows does not declare: four LARGE_INTEGERs, then five DWORDs.
type jobAccounting struct {
	TotalUserTime             int64
	TotalKernelTime           int64
	ThisPeriodTotalUserTime   int64
	ThisPeriodTotalKernelTime int64
	TotalPageFaultCount       uint32
	TotalProcesses            uint32
	ActiveProcesses           uint32
	TotalTerminatedProcesses  uint32
}

// drain waits, for a few seconds, until the job has no active process.
func (k *killer) drain() {
	deadline := time.Now().Add(5 * time.Second)
	for {
		var info jobAccounting
		// #nosec G103 -- the Win32 API takes the accounting struct by pointer; info outlives the call.
		err := windows.QueryInformationJobObject(k.job, windows.JobObjectBasicAccountingInformation,
			uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil)
		if err != nil || info.ActiveProcesses == 0 || time.Now().After(deadline) {
			return
		}
		time.Sleep(20 * time.Millisecond)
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
