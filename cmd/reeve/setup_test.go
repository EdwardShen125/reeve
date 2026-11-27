package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// stubCLIs puts a `claude` and a `codex` shell script into a directory that
// becomes the whole PATH, so the real CLIs on this machine are unreachable
// and nothing here can register into their configuration. Each stub
// records its argv to $REEVE_SETUP_LOG, one line per call with every
// argument after a |, answers `mcp get` with $REEVE_SETUP_GET_EXIT (1, not
// registered, unless set) and `mcp add` with $REEVE_SETUP_ADD_EXIT.
func stubCLIs(t *testing.T, names ...string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stubs are shell scripts")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "argv.log")
	for _, name := range names {
		script := "#!/bin/sh\n" +
			"{ printf '%s' " + name + `; for a in "$@"; do printf '|%s' "$a"; done; printf '\n'; } >> "$REEVE_SETUP_LOG"` + "\n" +
			`if [ "$1" = mcp ] && [ "$2" = get ]; then exit "${REEVE_SETUP_GET_EXIT:-1}"; fi` + "\n" +
			`if [ "$1" = mcp ] && [ "$2" = add ]; then echo "stub add failed" >&2; exit "${REEVE_SETUP_ADD_EXIT:-0}"; fi` + "\n" +
			"exit 0\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	t.Setenv("REEVE_SETUP_LOG", log)
	// The guard: every stub resolves to the directory and nothing else does.
	for _, name := range []string{"claude", "codex"} {
		path, err := exec.LookPath(name)
		if slices.Contains(names, name) && (err != nil || filepath.Dir(path) != dir) {
			t.Fatalf("%s does not resolve to the stub (%q, %v): refusing to run setup", name, path, err)
		}
		if !slices.Contains(names, name) && err == nil {
			t.Fatalf("a real %s is reachable at %s: refusing to run setup", name, path)
		}
	}
	return log
}

func readLog(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("no CLI was run: %v", err)
	}
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if l != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

// reevePath is what setup must register: this binary, by absolute path.
func reevePath(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

// `reeve setup` registers into the Claude Code and Codex it finds through
// their own CLIs, naming this binary's absolute path and the data root;
// it asks each CLI first whether reeve is already there.
func TestSetupRegistersThroughTheVendorCLIs(t *testing.T) {
	home := t.TempDir()
	log := stubCLIs(t, "claude", "codex")
	out, err := runRoot(t, "setup", "--home", home)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"claude: registered", "codex: registered"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	want := []string{
		"claude|mcp|get|reeve",
		"claude|mcp|add|--scope|user|reeve|--|" + reevePath(t) + "|mcp|serve|--home|" + home,
		"codex|mcp|get|reeve",
		"codex|mcp|add|reeve|--|" + reevePath(t) + "|mcp|serve|--home|" + home,
	}
	if got := readLog(t, log); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("argv:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// The lines print the exact command.
	for _, want := range []string{
		"claude mcp add --scope user reeve -- " + reevePath(t) + " mcp serve --home " + home,
		"codex mcp add reeve -- " + reevePath(t) + " mcp serve --home " + home,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

// A relative --home is registered by its absolute path.
func TestSetupRegistersAnAbsoluteHome(t *testing.T) {
	base := t.TempDir()
	t.Chdir(base)
	if err := os.MkdirAll("data", 0o700); err != nil {
		t.Fatal(err)
	}
	log := stubCLIs(t, "claude")
	if _, err := runRoot(t, "setup", "--home", "data"); err != nil {
		t.Fatal(err)
	}
	want := "claude|mcp|add|--scope|user|reeve|--|" + reevePath(t) + "|mcp|serve|--home|" + filepath.Join(base, "data")
	if got := readLog(t, log); got[len(got)-1] != want {
		t.Fatalf("argv %q, want %q", got[len(got)-1], want)
	}
}

// --dry-run prints the commands and runs nothing.
func TestSetupDryRunRunsNothing(t *testing.T) {
	home := t.TempDir()
	log := stubCLIs(t, "claude", "codex")
	out, err := runRoot(t, "setup", "--home", home, "--dry-run")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := os.Stat(log); !os.IsNotExist(err) {
		t.Fatalf("a CLI ran under --dry-run:\n%s", strings.Join(readLog(t, log), "\n"))
	}
	for _, want := range []string{
		"claude: dry-run: claude mcp add --scope user reeve -- " + reevePath(t) + " mcp serve --home " + home,
		"codex: dry-run: codex mcp add reeve -- " + reevePath(t) + " mcp serve --home " + home,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

// A CLI that is not installed is reported not found, with the vendor's
// install command; the other one is still registered.
func TestSetupReportsAMissingCLI(t *testing.T) {
	stubCLIs(t, "claude")
	out, err := runRoot(t, "setup", "--home", t.TempDir())
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "codex: not found: ") {
		t.Fatalf("output lacks the not found line:\n%s", out)
	}
	// The hint is the vendor's installer for this platform (PROTOCOL 8.7).
	hintFor := func(out, cli string) string {
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, cli+": not found: ") {
				return l
			}
		}
		return ""
	}
	hints := map[string][]string{"claude": {"claude.ai/install"}, "codex": {"chatgpt.com/codex/install"}}
	if runtime.GOOS == "windows" {
		hints["claude"] = append(hints["claude"], "install.ps1", "winget install Anthropic.ClaudeCode")
		hints["codex"] = append(hints["codex"], "install.ps1", "winget install -e --id OpenAI.Codex")
	} else {
		hints["claude"] = append(hints["claude"], "install.sh", "brew install --cask claude-code")
		hints["codex"] = append(hints["codex"], "install.sh", "brew install --cask codex")
	}
	log := stubCLIs(t, "claude")
	out, err = runRoot(t, "setup", "--home", t.TempDir())
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if hint := hintFor(out, "codex"); hint == "" {
		t.Fatalf("output lacks the not found line:\n%s", out)
	} else {
		for _, want := range hints["codex"] {
			if !strings.Contains(hint, want) {
				t.Errorf("the codex hint lacks %q: %s", want, hint)
			}
		}
	}
	if strings.Contains(out, "codex: registered") || !strings.Contains(out, "claude: registered") {
		t.Fatalf("output:\n%s", out)
	}
	if len(readLog(t, log)) != 2 {
		t.Fatalf("claude's calls: %v", readLog(t, log))
	}
	// And the other way round: claude's hint names its installer.
	stubCLIs(t, "codex")
	out, err = runRoot(t, "setup", "--home", t.TempDir())
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if hint := hintFor(out, "claude"); hint == "" {
		t.Fatalf("output:\n%s", out)
	} else {
		for _, want := range hints["claude"] {
			if !strings.Contains(hint, want) {
				t.Errorf("the claude hint lacks %q: %s", want, hint)
			}
		}
	}
}

// A reeve the CLI already knows is left alone and reported.
func TestSetupReportsAlreadyRegistered(t *testing.T) {
	log := stubCLIs(t, "claude", "codex")
	t.Setenv("REEVE_SETUP_GET_EXIT", "0")
	out, err := runRoot(t, "setup", "--home", t.TempDir())
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"claude: already registered", "codex: already registered"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if got := readLog(t, log); strings.Join(got, "\n") != "claude|mcp|get|reeve\ncodex|mcp|get|reeve" {
		t.Fatalf("argv: %v", got)
	}
}

// --scope project is Claude Code's; codex has the one level, its own
// config, and is skipped by name rather than registered elsewhere.
func TestSetupScopeProject(t *testing.T) {
	log := stubCLIs(t, "claude", "codex")
	out, err := runRoot(t, "setup", "--home", t.TempDir(), "--scope", "project")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := "claude|mcp|add|--scope|project|reeve|--|"
	lines := readLog(t, log)
	if len(lines) != 2 || !strings.HasPrefix(lines[1], want) {
		t.Fatalf("argv: %v, want the add to start %q", lines, want)
	}
	if !strings.Contains(out, "codex: skipped") || !strings.Contains(out, "claude: registered") {
		t.Fatalf("output:\n%s", out)
	}
	if _, err := runRoot(t, "setup", "--home", t.TempDir(), "--scope", "team"); err == nil || !strings.Contains(err.Error(), "scope") {
		t.Fatalf("an unknown scope was accepted: %v", err)
	}
}

// A CLI whose add fails is reported with its own words, the next one still
// runs, and the verb fails naming each.
func TestSetupReportsAFailedRegistration(t *testing.T) {
	stubCLIs(t, "claude", "codex")
	t.Setenv("REEVE_SETUP_ADD_EXIT", "2")
	out, err := runRoot(t, "setup", "--home", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "claude") || !strings.Contains(err.Error(), "codex") {
		t.Fatalf("a failed registration succeeded: %v\n%s", err, out)
	}
	// Both lines are there, so codex ran after claude failed: one failure
	// does not stop the next CLI.
	for _, want := range []string{"claude: failed: exit status 2: stub add failed", "codex: failed: exit status 2: stub add failed"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}
