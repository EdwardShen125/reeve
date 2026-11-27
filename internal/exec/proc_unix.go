//go:build !windows

package exec

import (
	"os/exec"
	"syscall"
)

// killer owns how a process tree dies on unix: the child starts its own
// process group, and kill signals the group, so grandchildren die with it.
type killer struct{ cmd *exec.Cmd }

func prepare(cmd *exec.Cmd) (*killer, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return &killer{cmd: cmd}, nil
}

func (k *killer) started() error { return nil }

func (k *killer) close() {}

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
