//go:build windows

package probe

import (
	"context"
	"strconv"
	"strings"
)

// Windows facts come from the registry and CIM; there is no load average.
// Windows parity is an M6 item, so this is the smallest honest version. reg
// query and PowerShell are subprocesses: each runs under ctx with a wait
// delay, and a call that misses the deadline leaves its fact unknown.
func platformFacts(ctx context.Context, f *Facts) {
	if out, err := commandOutput(ctx, "reg", "query", `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0`, "/v", "ProcessorNameString"); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if k, v, ok := strings.Cut(line, "REG_SZ"); ok && strings.TrimSpace(k) == "ProcessorNameString" {
				f.CPUModel = strings.TrimSpace(v)
			}
		}
	}
	if out, err := commandOutput(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command",
		"[int]((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB)"); err == nil {
		if gib, err := strconv.Atoi(strings.TrimSpace(string(out))); err == nil {
			f.MemGiB = gib
		}
	}
}
