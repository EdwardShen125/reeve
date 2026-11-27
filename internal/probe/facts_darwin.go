//go:build darwin

package probe

import (
	"encoding/binary"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

func platformFacts(f *Facts) {
	if v, err := syscall.Sysctl("machdep.cpu.brand_string"); err == nil {
		f.CPUModel = v
	}
	// hw.memsize comes back as raw little-endian bytes with the trailing NUL
	// trimmed (7 bytes for 16 GiB), so pad before reading a uint64.
	if v, err := syscall.Sysctl("hw.memsize"); err == nil && 0 < len(v) && len(v) <= 8 {
		b := append([]byte(v), make([]byte, 8-len(v))...)
		f.MemGiB = int(binary.LittleEndian.Uint64(b) >> 30)
	}
	// darwin's syscall package has no Getloadavg; sysctl prints "{ 0.52 0.48 0.45 }".
	if out, err := exec.Command("sysctl", "-n", "vm.loadavg").Output(); err == nil {
		if fields := strings.Fields(string(out)); len(fields) >= 2 {
			f.Load1m, _ = strconv.ParseFloat(fields[1], 64)
		}
	}
}
