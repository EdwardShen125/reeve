// Package probe gathers the facts a card states. Every external command has a
// deadline; a tool that does not answer in time is reported as absent, never
// as present.
package probe

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// Facts is what the probe learned about this machine.
type Facts struct {
	Hostname   string
	OS         string // windows | macos | linux
	Arch       string
	Shell      string
	CPUModel   string
	Cores      int
	MemGiB     int
	Toolchains map[string]string
	Agents     []wire.AgentInfo
	Load1m     float64
}

// Options tunes Collect. The func fields exist so tests never spawn processes.
type Options struct {
	Toolchains []string      // command names; default DefaultToolchains
	Agents     []string      // command names; default DefaultAgents
	Timeout    time.Duration // per command; default DefaultTimeout
	LookPath   func(string) (string, error)
	Run        func(ctx context.Context, name string) (string, error)
}

// Defaults.
var (
	DefaultToolchains = []string{"git", "go", "node", "dotnet", "docker"}
	DefaultAgents     = []string{"codex", "claude"}
	DefaultTimeout    = 5 * time.Second
)

// Collect runs the probes in order. Order is fixed so a card built from the
// facts digests the same on every run of the same machine state.
func Collect(ctx context.Context, opts Options) Facts {
	if len(opts.Toolchains) == 0 {
		opts.Toolchains = DefaultToolchains
	}
	if len(opts.Agents) == 0 {
		opts.Agents = DefaultAgents
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	look, run := opts.LookPath, opts.Run
	if look == nil {
		look = exec.LookPath
	}
	if run == nil {
		run = runVersion
	}
	f := Facts{Cores: runtime.NumCPU(), Toolchains: map[string]string{}, Agents: []wire.AgentInfo{}}
	f.Hostname, _ = os.Hostname()
	f.OS, f.Arch, f.Shell = osName(runtime.GOOS), runtime.GOARCH, shell(look)
	platformFacts(&f)
	for _, name := range opts.Toolchains {
		if v := version(ctx, look, run, name, opts.Timeout); v != "" {
			f.Toolchains[name] = v
		}
	}
	for _, name := range opts.Agents {
		if v := version(ctx, look, run, name, opts.Timeout); v != "" {
			f.Agents = append(f.Agents, wire.AgentInfo{Name: name, Version: v, Auth: "unknown"})
		}
	}
	return f
}

func version(ctx context.Context, look func(string) (string, error), run func(context.Context, string) (string, error), name string, timeout time.Duration) string {
	if _, err := look(name); err != nil {
		return ""
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := run(cctx, name)
	if err != nil {
		return ""
	}
	return ParseVersion(out)
}

// versionArgs is how a tool is asked for its version. "go --version" is not a
// command, so the one exception is spelled out.
func versionArgs(name string) []string {
	if name == "go" {
		return []string{"version"}
	}
	return []string{"--version"}
}

func runVersion(ctx context.Context, name string) (string, error) {
	// #nosec G204 -- name is one of the fixed tool names in DefaultToolchains / DefaultAgents.
	out, err := exec.CommandContext(ctx, name, versionArgs(name)...).CombinedOutput()
	return string(out), err
}

var versionRe = regexp.MustCompile(`\d+(?:\.\d+)+`)

// ParseVersion reads a version off the first line of a --version answer.
// "go version go1.26.9 darwin/arm64" is 1.26.9; "v22.11.0" is 22.11.0.
func ParseVersion(out string) string {
	return versionRe.FindString(strings.SplitN(out, "\n", 2)[0])
}

func osName(goos string) string {
	if goos == "darwin" {
		return "macos"
	}
	return goos
}

func shell(look func(string) (string, error)) string {
	if runtime.GOOS == "windows" {
		for _, n := range []string{"pwsh", "powershell"} {
			if _, err := look(n); err == nil {
				return "powershell"
			}
		}
		return "cmd"
	}
	if s := os.Getenv("SHELL"); s != "" {
		return filepath.Base(s)
	}
	return "sh"
}

// SortedToolchains returns the names in a stable order for card building.
func (f Facts) SortedToolchains() []string {
	names := make([]string, 0, len(f.Toolchains))
	for n := range f.Toolchains {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
