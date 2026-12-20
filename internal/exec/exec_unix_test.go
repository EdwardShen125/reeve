//go:build !windows

package exec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A child that exits 0 but leaves a grandchild holding the pipes is a
// success: Wait's ErrWaitDelay is the pipes outliving the process, not a
// runner failure, and Run still returns once the pipes are let go.
func TestAChildThatExitsZeroBehindAGrandchildIsASuccess(t *testing.T) {
	pidfile := filepath.Join(t.TempDir(), "pid")
	t.Setenv("REEVE_HELPER_PIDFILE", pidfile)
	start := time.Now()
	res, err := Run(context.Background(), plan(helper("orphan"), 30), Options{})
	if err != nil || res.ExitCode != 0 || res.TimedOut {
		t.Fatalf("%+v %v", res, err)
	}
	// WaitDelay is 2 s: that is what bounded the wait, and no more.
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("the run took %v", took)
	}
	pid := waitForPid(t, pidfile)
	// Whatever is left of the tree must not outlive the run by much.
	deadline := time.Now().Add(3 * time.Second)
	for {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("grandchild %d outlived the run (kill 0: %v)", pid, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// waitForPid polls the helper's pid file until it holds a pid: an absent
// file, or one a moment from being complete, means not yet.
func waitForPid(t *testing.T, pidfile string) int {
	t.Helper()
	for range 150 {
		if b, err := os.ReadFile(pidfile); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 {
				return pid
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the grandchild never started")
	return 0
}

func TestCancelKillsTheWholeTree(t *testing.T) {
	pidfile := filepath.Join(t.TempDir(), "pid")
	t.Setenv("REEVE_HELPER_PIDFILE", pidfile)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := Run(ctx, plan(helper("tree"), 60), Options{})
		done <- err
	}()
	pid := waitForPid(t, pidfile)
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a cancelled run reported success")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("cancel did not end the run")
	}
	// The grandchild must be gone too, not reparented and still sleeping.
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("grandchild %d survived the cancel (kill 0: %v)", pid, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// A shell plan hands the line to the platform shell whole — here /bin/sh,
// so an && and a pipe are the shell's to parse and both sides run, and
// the shell's exit code is the job's. (cmd.exe's side is the Windows
// file's test; neither skips, so the matrix has no hole on either OS.)
func TestRunGivesAShellLineToTheShell(t *testing.T) {
	p := plan("printf one && printf two", 10)
	p.Shell, p.Env = true, nil
	res, err := Run(context.Background(), p, Options{})
	if err != nil || res.ExitCode != 0 || res.StdoutTail != "onetwo" {
		t.Fatalf("&& through the shell: %+v %v", res, err)
	}
	p.Cmd = "printf one | tr a-z A-Z"
	if res, err = Run(context.Background(), p, Options{}); err != nil || res.ExitCode != 0 || res.StdoutTail != "ONE" {
		t.Fatalf("a pipe through the shell: %+v %v", res, err)
	}
	p.Cmd = "exit 3"
	if res, err = Run(context.Background(), p, Options{}); err != nil || res.ExitCode != 3 {
		t.Fatalf("the shell's exit code: %+v %v", res, err)
	}
}
