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
	b, err := os.ReadFile(pidfile)
	if err != nil {
		t.Fatal("the grandchild never started")
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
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

func TestCancelKillsTheWholeTree(t *testing.T) {
	pidfile := filepath.Join(t.TempDir(), "pid")
	t.Setenv("REEVE_HELPER_PIDFILE", pidfile)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := Run(ctx, plan(helper("tree"), 60), Options{})
		done <- err
	}()
	var pid int
	for range 100 {
		if b, err := os.ReadFile(pidfile); err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if pid == 0 {
		t.Fatal("the grandchild never started")
	}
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
