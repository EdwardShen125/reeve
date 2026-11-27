//go:build windows

package probe

import (
	"os/exec"
	"strconv"
	"strings"
)

// Windows facts come from the registry and CIM; there is no load average.
// Windows parity is an M6 item, so this is the smallest honest version.
func platformFacts(f *Facts) {
	if out, err := exec.Command("reg", "query", `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0`, "/v", "ProcessorNameString").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if k, v, ok := strings.Cut(line, "REG_SZ"); ok && strings.TrimSpace(k) == "ProcessorNameString" {
				f.CPUModel = strings.TrimSpace(v)
			}
		}
	}
	if out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"[int]((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB)").Output(); err == nil {
		if gib, err := strconv.Atoi(strings.TrimSpace(string(out))); err == nil {
			f.MemGiB = gib
		}
	}
}
