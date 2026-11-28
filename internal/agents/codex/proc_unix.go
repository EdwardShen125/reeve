//go:build !windows

package codex

import (
	"os/exec"
	"syscall"
)

// killer owns how a process tree dies on unix: the child starts its own
// process group, and kill signals the group, so grandchildren die with it
// (the same pattern as internal/exec).
type killer struct{ cmd *exec.Cmd }

func prepare(cmd *exec.Cmd) (*killer, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return &killer{cmd: cmd}, nil
}

func (k *killer) started() error { return nil }

// close is what the Windows job's kill-on-close does on unix: once the
// leader has exited, anything it left in its process group (a grandchild
// holding the pipes) is killed too, so nothing outlives the run.
func (k *killer) close() {
	if p := k.cmd.Process; p != nil {
		_ = syscall.Kill(-p.Pid, syscall.SIGKILL)
	}
}

func (k *killer) kill() error {
	p := k.cmd.Process
	if p == nil {
		return nil
	}
	if err := syscall.Kill(-p.Pid, syscall.SIGKILL); err != nil {
		// Not a group leader any more (or never was): the process itself.
		return syscall.Kill(p.Pid, syscall.SIGKILL)
	}
	return nil
}
