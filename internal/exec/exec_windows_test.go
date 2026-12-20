//go:build windows

package exec

import (
	"context"
	"strings"
	"testing"
)

// On Windows the shell a plan with shell: true gets is cmd.exe, so its
// builtins run as they are spelled: ver needs no cmd /c in front of it,
// and an && is cmd's to parse. (The /bin/sh side is the unix file's
// test; neither skips, so the matrix has no hole on either OS.)
func TestRunGivesAShellLineToCmd(t *testing.T) {
	p := plan("ver", 10)
	p.Shell, p.Env = true, nil
	res, err := Run(context.Background(), p, Options{})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.StdoutTail, "Windows") {
		t.Fatalf("ver through cmd.exe: %+v %v", res, err)
	}
	p.Cmd = "echo one && echo two"
	if res, err = Run(context.Background(), p, Options{}); err != nil || res.ExitCode != 0 || !strings.Contains(res.StdoutTail, "one") || !strings.Contains(res.StdoutTail, "two") {
		t.Fatalf("&& through cmd.exe: %+v %v", res, err)
	}
	p.Cmd = "exit 3"
	if res, err = Run(context.Background(), p, Options{}); err != nil || res.ExitCode != 3 {
		t.Fatalf("cmd's exit code: %+v %v", res, err)
	}
}
