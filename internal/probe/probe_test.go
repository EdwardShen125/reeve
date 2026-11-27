package probe

import (
	"context"
	"errors"
	"os/exec"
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
	f := Collect(context.Background(), opts)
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

func TestCollectSkipsCommandsThatMissTheDeadline(t *testing.T) {
	opts := Options{
		Toolchains: []string{"slow"},
		Timeout:    50 * time.Millisecond,
		LookPath:   func(string) (string, error) { return "/bin/slow", nil },
		Run: func(ctx context.Context, _ string) (string, error) {
			<-ctx.Done()
			return "", ctx.Err()
		},
	}
	started := time.Now()
	f := Collect(context.Background(), opts)
	if _, ok := f.Toolchains["slow"]; ok {
		t.Fatal("a command that never answered was reported")
	}
	if time.Since(started) > 2*time.Second {
		t.Fatal("the deadline was not enforced")
	}
}

func TestCollectDefaultsCoverTheDocumentedToolchains(t *testing.T) {
	var seen []string
	opts := Options{
		LookPath: func(string) (string, error) { return "/x", nil },
		Run: func(_ context.Context, name string) (string, error) {
			seen = append(seen, name)
			return "", errors.New("no")
		},
	}
	Collect(context.Background(), opts)
	want := map[string]bool{"git": true, "go": true, "node": true, "dotnet": true, "docker": true, "codex": true, "claude": true}
	for _, n := range seen {
		delete(want, n)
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
