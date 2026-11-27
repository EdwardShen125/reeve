// Package probe gathers the facts a card states. Every external command has a
// deadline; a tool that does not answer in time is reported as absent, never
// as present.
package probe

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// PlatformTimeout bounds the platform fact probes as a group: the sysctl
// calls on darwin, reg query and PowerShell on Windows. PowerShell's first
// start can be slow, so a fact that misses it is left unknown, not guessed.
const PlatformTimeout = 5 * time.Second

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

// toolNameRe is the only shape a tool name may have. A tool name is a
// command that is looked up on PATH and run, so it is a plain word: no
// separators, no shell syntax, no leading dash.
var toolNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// Collect runs the probes and returns what they learned. The platform facts
// run first under PlatformTimeout; the tool probes run concurrently after
// that, each under opts.Timeout, and land in the configured order so a card
// built from the facts digests the same on every run of the same machine
// state. The error is non-nil when ctx ended before the probe finished: the
// facts are then partial and a caller must keep its last complete card
// rather than build one from them.
func Collect(ctx context.Context, opts Options) (Facts, error) {
	if len(opts.Toolchains) == 0 {
		opts.Toolchains = DefaultToolchains
	}
	if len(opts.Agents) == 0 {
		opts.Agents = DefaultAgents
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if err := checkToolNames("toolchain", opts.Toolchains); err != nil {
		return Facts{}, err
	}
	if err := checkToolNames("agent", opts.Agents); err != nil {
		return Facts{}, err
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
	pctx, cancel := context.WithTimeout(ctx, PlatformTimeout)
	platformFacts(pctx, &f)
	cancel()

	// Each tool may take up to opts.Timeout, and run one after the other
	// seven would outlast the refresh budget, so they run concurrently. The
	// results are written by index, so the order never depends on which
	// probe finished first.
	chainVersions := make([]string, len(opts.Toolchains))
	agentVersions := make([]string, len(opts.Agents))
	var wg sync.WaitGroup
	for i, name := range opts.Toolchains {
		wg.Add(1)
		go func() {
			defer wg.Done()
			chainVersions[i] = version(ctx, look, run, name, opts.Timeout)
		}()
	}
	for i, name := range opts.Agents {
		wg.Add(1)
		go func() {
			defer wg.Done()
			agentVersions[i] = version(ctx, look, run, name, opts.Timeout)
		}()
	}
	wg.Wait()
	for i, v := range chainVersions {
		if v != "" {
			f.Toolchains[opts.Toolchains[i]] = v
		}
	}
	for i, v := range agentVersions {
		if v != "" {
			f.Agents = append(f.Agents, wire.AgentInfo{Name: opts.Agents[i], Version: v, Auth: "unknown"})
		}
	}
	if err := ctx.Err(); err != nil {
		return f, fmt.Errorf("probe: %w", err)
	}
	return f, nil
}

// checkToolNames refuses a name that is not a plain command word, before
// anything looks it up or runs it.
func checkToolNames(kind string, names []string) error {
	for _, name := range names {
		if !toolNameRe.MatchString(name) {
			return fmt.Errorf("probe: %s tool name %q is not [A-Za-z0-9_.-]+", kind, name)
		}
	}
	return nil
}

// version is a tool's version, or "" when it is absent, failed to answer or
// missed its deadline. An absent tool is never reported as present.
func version(ctx context.Context, look func(string) (string, error), run func(context.Context, string) (string, error), name string, timeout time.Duration) string {
	if !toolNameRe.MatchString(name) {
		return ""
	}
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

// waitDelay bounds how long a command may linger after its context ends or
// its pipes close: a tool that spawned a child holding the pipe must not
// hold up the probe with it.
const waitDelay = time.Second

func runVersion(ctx context.Context, name string) (string, error) {
	// #nosec G204 -- Collect refuses a name that is not [A-Za-z0-9_.-]+ before it gets here.
	cmd := exec.CommandContext(ctx, name, versionArgs(name)...)
	cmd.WaitDelay = waitDelay
	out, err := cmd.CombinedOutput()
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
