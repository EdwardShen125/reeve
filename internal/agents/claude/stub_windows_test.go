//go:build windows

package claude

import (
	"time"

	"golang.org/x/sys/windows"
)

// gone polls until pid no longer exists or has exited, as after a
// TerminateJobObject of the whole job.
func gone(pid int) bool {
	deadline := time.Now().Add(5 * time.Second)
	for {
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
		if err != nil {
			return true
		}
		var code uint32
		err = windows.GetExitCodeProcess(h, &code)
		_ = windows.CloseHandle(h)
		if err != nil || code != 259 { // STILL_ACTIVE
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
}
