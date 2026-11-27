//go:build linux

package probe

import (
	"bufio"
	"context"
	"os"
	"strconv"
	"strings"
)

// platformFacts reads /proc. Linux facts are plain files, so there is no
// subprocess to bound; ctx is honored by the signature every platform shares.
func platformFacts(_ context.Context, f *Facts) {
	if cpu, err := os.Open("/proc/cpuinfo"); err == nil {
		sc := bufio.NewScanner(cpu)
		for sc.Scan() {
			if k, v, ok := strings.Cut(sc.Text(), ":"); ok && strings.TrimSpace(k) == "model name" {
				f.CPUModel = strings.TrimSpace(v)
				break
			}
		}
		_ = cpu.Close()
	}
	if mem, err := os.Open("/proc/meminfo"); err == nil {
		sc := bufio.NewScanner(mem)
		for sc.Scan() {
			k, v, _ := strings.Cut(sc.Text(), ":")
			if strings.TrimSpace(k) == "MemTotal" {
				fields := strings.Fields(v)
				if len(fields) == 2 {
					if kb, err := strconv.ParseInt(fields[0], 10, 64); err == nil {
						f.MemGiB = int(kb >> 20)
					}
				}
				break
			}
		}
		_ = mem.Close()
	}
	// "/proc/loadavg": "0.52 0.48 0.45 1/123 4567".
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		if fields := strings.Fields(string(b)); len(fields) >= 1 {
			f.Load1m, _ = strconv.ParseFloat(fields[0], 64)
		}
	}
}
