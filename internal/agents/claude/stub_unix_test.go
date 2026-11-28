//go:build !windows

package claude

import (
	"syscall"
	"time"
)

// gone polls until pid no longer exists (ESRCH), as after a SIGKILL of
// the whole process group.
func gone(pid int) bool {
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := syscall.Kill(pid, 0)
		if err == syscall.ESRCH {
			return true
		}
		if err == nil && time.Now().After(deadline) {
			return false
		}
		if err != nil && time.Now().After(deadline) {
			return true // no such process, or not ours to signal: not alive as ours
		}
		time.Sleep(20 * time.Millisecond)
	}
}
