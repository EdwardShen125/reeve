package probe

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

func TestParseVersion(t *testing.T) {
	cases := map[string]string{
		"git version 2.39.5 (Apple Git-138)\n": "2.39.5",
		"go version go1.26.9 darwin/arm64":     "1.26.9",
		"v22.11.0\n":                           "22.11.0",
		"codex-cli 0.144.6":                    "0.144.6",
		"2.1.296 (Claude Code)":                "2.1.296",
		"9.0.304":                              "9.0.304",
		"no numbers here":                      "",
		"":                                     "",
	}
	for in, want := range cases {
		if got := ParseVersion(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestCollectReportsOnlyWhatAnswers(t *testing.T) {
	opts := Options{
		Toolchains: []string{"git", "go"},
		Agents:     []string{"codex", "claude"},
		LookPath: func(name string) (string, error) {
			if name == "go" {
				return "", exec.ErrNotFound
			}
			return "/usr/bin/" + name, nil
		},
		Run: func(_ context.Context, name string) (string, error) {
			switch name {
			case "git":
				return "git version 2.39.5", nil
			case "codex":
				return "codex-cli 0.144.6", nil
			}
			return "", errors.New("exit status 1")
		},
	}
	f, err := Collect(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Toolchains) != 1 || f.Toolchains["git"] != "2.39.5" {
		t.Errorf("toolchains %+v", f.Toolchains)
	}
	if len(f.Agents) != 1 || f.Agents[0] != (wire.AgentInfo{Name: "codex", Version: "0.144.6", Auth: "unknown"}) {
		t.Errorf("agents %+v", f.Agents)
	}
	if f.Cores <= 0 || f.OS == "" || f.Arch == "" || f.Hostname == "" {
		t.Errorf("facts %+v", f)
	}
}

// A cancelled probe is an error, never a partial set of facts that would
// replace a complete card.
func TestCollectCancelledContextReturnsAnError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Collect(ctx, Options{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}

	// The same holds when the context ends while the tools are running, even
	// though every command then answers with the same error.
	ctx, cancel = context.WithCancel(context.Background())
	opts := Options{
		Toolchains: []string{"git"},
		LookPath:   func(string) (string, error) { return "/x/git", nil },
		Run: func(cctx context.Context, _ string) (string, error) {
			cancel()
			<-cctx.Done()
			return "git version 2.39.5", nil
		},
	}
	_, err = Collect(ctx, opts)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("context ended mid-probe: got %v, want context.Canceled", err)
	}
}

// A tool that never finishes is absent, never present, and does not hold up
// the probe past its deadline, whichever list it is on.
func TestCollectSkipsCommandsThatMissTheDeadline(t *testing.T) {
	opts := Options{
		Toolchains: []string{"slow", "git"},
		Agents:     []string{"slow-agent", "codex"},
		Timeout:    50 * time.Millisecond,
		LookPath:   func(string) (string, error) { return "/bin/x", nil },
	}
	// Concurrency is proven by a barrier, not by the clock: each slow probe
	// signals that it has entered and then waits for the other one. Run one
	// after the other, the first would hold the floor until its deadline and
	// the second would never find a partner; the barrier is met only when
	// both probes are inside at once, on any scheduler and at any speed.
	// (Collect runs the real platform facts first, which costs a few
	// milliseconds of sysctl on macOS and hundreds of reg query and
	// PowerShell on Windows: a wall-clock bound would measure that instead.)
	var (
		mu      sync.Mutex
		entered int
		partner = make(chan struct{})
		met     atomic.Bool
	)
	slow := func(ctx context.Context) (string, error) {
		mu.Lock()
		entered++
		if entered == 2 {
			close(partner)
		}
		mu.Unlock()
		select {
		case <-partner:
			met.Store(true)
			<-ctx.Done() // a real hang stays until its deadline
		case <-ctx.Done():
			mu.Lock()
			entered-- // left without a partner: not inside any more
			mu.Unlock()
		}
		return "", ctx.Err()
	}
	opts.Run = func(ctx context.Context, name string) (string, error) {
		switch name {
		case "git":
			return "git version 2.39.5", nil
		case "codex":
			return "codex-cli 0.144.6", nil
		}
		return slow(ctx)
	}
	f, err := Collect(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !met.Load() {
		t.Fatal("the probes ran one after the other: the two slow probes were never inside at once")
	}
	if _, ok := f.Toolchains["slow"]; ok {
		t.Fatal("a toolchain that never answered was reported")
	}
	for _, a := range f.Agents {
		if a.Name == "slow-agent" {
			t.Fatalf("an agent that never answered was reported: %+v", a)
		}
	}
	if f.Toolchains["git"] != "2.39.5" || len(f.Agents) != 1 || f.Agents[0].Name != "codex" {
		t.Fatalf("the tools that answered were lost: %+v %+v", f.Toolchains, f.Agents)
	}
}

// Output order is the configured order, whatever order the probes finish in.
func TestCollectOutputOrderIsDeterministic(t *testing.T) {
	tools := []string{"a-first", "b-second", "c-third", "d-fourth", "e-fifth"}
	agents := []string{"codex", "claude", "aider", "gemini"}
	opts := Options{
		Toolchains: tools,
		Agents:     agents,
		Timeout:    5 * time.Second,
		LookPath:   func(string) (string, error) { return "/x", nil },
		Run: func(_ context.Context, name string) (string, error) {
			// The first name waits the longest, so the probes finish in
			// reverse order.
			for i, n := range append(append([]string{}, tools...), agents...) {
				if n == name {
					time.Sleep(time.Duration(len(tools)+len(agents)-i) * 3 * time.Millisecond)
				}
			}
			return name + " 1.2.3", nil
		},
	}
	for range 5 {
		f, err := Collect(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if got := f.SortedToolchains(); len(got) != len(tools) {
			t.Fatalf("toolchains %v", got)
		}
		if len(f.Agents) != len(agents) {
			t.Fatalf("agents %+v", f.Agents)
		}
		for i, a := range f.Agents {
			if a.Name != agents[i] || a.Version != "1.2.3" {
				t.Fatalf("agent %d is %s, want %s (configured order %v)", i, a.Name, agents[i], agents)
			}
		}
	}
}

// A tool name is a command: anything outside [A-Za-z0-9_.-] is refused
// before anything is looked up or run.
func TestCollectRejectsInvalidToolNames(t *testing.T) {
	for _, name := range []string{"git; rm -rf /", "../bin/git", "git --version", "git|cat", "git$(id)", "", "git\n", "gït", "a/b", "git\x00", "x y"} {
		var calls atomic.Int32
		opts := Options{
			Toolchains: []string{"git", name},
			LookPath:   func(string) (string, error) { calls.Add(1); return "/x", nil },
			Run:        func(context.Context, string) (string, error) { calls.Add(1); return "", nil },
		}
		_, err := Collect(context.Background(), opts)
		if err == nil || !strings.Contains(err.Error(), "tool name") {
			t.Errorf("%q: accepted (%v)", name, err)
		}
		if n := calls.Load(); n != 0 {
			t.Errorf("%q: LookPath or Run was called %d times", name, n)
		}
		opts.Toolchains, opts.Agents = nil, []string{name}
		if _, err := Collect(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "tool name") {
			t.Errorf("agent %q: accepted (%v)", name, err)
		}
	}
	// The documented names all pass.
	for _, name := range append(append([]string{}, DefaultToolchains...), DefaultAgents...) {
		if err := checkToolNames("toolchains", []string{name}); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
}

func TestCollectDefaultsCoverTheDocumentedToolchains(t *testing.T) {
	// The collector probes concurrently, so the recording needs a lock.
	var (
		mu   sync.Mutex
		seen = map[string]int{}
	)
	opts := Options{
		LookPath: func(string) (string, error) { return "/x", nil },
		Run: func(_ context.Context, name string) (string, error) {
			mu.Lock()
			seen[name]++
			mu.Unlock()
			return "", errors.New("no")
		},
	}
	if _, err := Collect(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"git": true, "go": true, "node": true, "dotnet": true, "docker": true, "codex": true, "claude": true}
	mu.Lock()
	defer mu.Unlock()
	for name, count := range seen {
		delete(want, name)
		if count != 1 {
			t.Errorf("%s probed %d times", name, count)
		}
	}
	if len(want) != 0 {
		t.Fatalf("not probed: %v", want)
	}
}

// "go --version" is not a command; the toolchain table has to know that.
func TestVersionArgs(t *testing.T) {
	if got := versionArgs("go"); len(got) != 1 || got[0] != "version" {
		t.Errorf("go: %v", got)
	}
	if got := versionArgs("git"); len(got) != 1 || got[0] != "--version" {
		t.Errorf("git: %v", got)
	}
}
