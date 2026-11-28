package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/wire"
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

// installPlan is the plan reeve.setup.prepare answers for codex.
var installPlan = wire.Plan{PlanID: "p-inst", Hash: "sha256:9f2c", Op: wire.OpExec, Target: "testbox", Exec: &wire.ExecPlan{Cmd: "brew install --cask codex", Egress: true}, NeedsApproval: true, ApprovalKinds: []string{"install"}, Summary: "Install Codex on darwin/arm64"}

// installRequest is the approval the install job pauses on.
var installRequest = wire.ApprovalRequest{RequestID: "q-inst", Kind: "install", PlanID: "p-inst", Title: "Install Codex", Options: []wire.ApprovalOption{{OptionID: "allow-once", Name: "Allow once", Kind: wire.ApprovalKindAllowOnce}, {OptionID: "reject-once", Name: "Reject", Kind: wire.ApprovalKindRejectOnce}}}

// installedCard is the node's card once the install is over.
var installedCard = wire.Card{Schema: wire.CardSchema, NodeID: "ed19:9c1a7f04", Name: "testbox", Agents: []wire.AgentInfo{{Name: "codex", Version: "0.62.0", Auth: "ok", Profile: "gateway", Model: "gpt-6.1-sol", Endpoint: "llm.internal"}, {Name: "claude", Version: "2.1.4", Auth: "expired"}}}

// setupAgentDaemon answers the RPCs behind `reeve setup AGENT`: the plan,
// exec.run by id, the events page by page (the approval request, the
// phases, then the terminal one in state end with the given phase
// payload), and the card afterwards. The events come one per call so the
// verb has to poll.
func setupAgentDaemon(t *testing.T, end, lastPayload string) *fakeRPCDaemon {
	t.Helper()
	return startFakeRPCDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.setup.prepare":
			if params["agent"] != "codex" {
				return nil, wire.Errf(wire.CodeInvalidParams, "agent", `unknown agent %q on this node`, params["agent"])
			}
			if target, sent := params["target"]; sent && target != "mac-studio" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "setup.prepare %v", params)
			}
			return installPlan, nil
		case "reeve.exec.run":
			if params["planId"] != "p-inst" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "exec.run %v", params)
			}
			return wire.Job{JobID: "j-inst", Op: wire.OpSetup, State: wire.JobSubmitted, PlanID: "p-inst"}, nil
		case "reeve.jobs.events":
			if params["jobId"] != "j-inst" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
			}
			cursor, _ := params["cursor"].(float64)
			switch int(cursor) {
			case 0:
				return map[string]any{"events": []wire.Event{{Seq: 1, Kind: wire.EvApprovalRequested, Payload: mustJSON(installRequest)}}, "nextCursor": 1, "state": wire.JobWorking}, nil
			case 1:
				return map[string]any{"events": []wire.Event{phaseEvent(2, `{"phase":"running"}`)}, "nextCursor": 2, "state": wire.JobWorking}, nil
			default:
				return map[string]any{"events": []wire.Event{phaseEvent(3, lastPayload)}, "nextCursor": 3, "state": end}, nil
			}
		case "reeve.describe":
			if target, sent := params["target"]; sent && target != "" && target != "mac-studio" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "describe %v", params)
			}
			return installedCard, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
}

func mustJSON(v any) []byte {
	raw, _ := json.Marshal(v)
	return raw
}

// `reeve setup AGENT` prepares the install plan through the daemon,
// prints its command and that approval is needed, runs the plan by its
// id, streams the job (the approval request with the `reeve approve`
// line, the phases, the end state) and prints the card's line for the
// agent; the exit is the job's. --no-wait returns after the job id, and
// --target goes to the daemon.
func TestSetupAgentInstallsThroughTheDaemonAndPrintsTheEnd(t *testing.T) {
	f := setupAgentDaemon(t, wire.JobCompleted, `{"phase":"completed","durationMs":1200}`)
	out, err := runRoot(t, "setup", "codex", "--home", f.home)
	if err != nil {
		t.Fatalf("setup codex: %v\n%s", err, out)
	}
	for _, want := range []string{
		"plan p-inst  brew install --cask codex  install codex on this machine",
		"needs approval: install",
		"approval requested: Install Codex  (install)",
		"approve from another terminal: reeve approve j-inst q-inst --option allow-once",
		"▸ running",
		"job j-inst  completed  exit 0  1200ms",
		"codex  version 0.62.0  auth ok  profile gateway  model gpt-6.1-sol  endpoint llm.internal",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "claude  version") {
		t.Errorf("another agent's line is printed:\n%s", out)
	}
	if want := []string{"reeve.setup.prepare", "reeve.exec.run", "reeve.jobs.events", "reeve.jobs.events", "reeve.jobs.events", "reeve.describe"}; strings.Join(f.methods(), ",") != strings.Join(want, ",") {
		t.Fatalf("calls %v, want %v", f.methods(), want)
	}
	if p := f.last("reeve.setup.prepare"); p["target"] != nil || p["agent"] != "codex" {
		t.Fatalf("setup.prepare params %v", p)
	}
	// A denied approval ends the job rejected: a non-zero exit, the
	// state on the output, and still the card's line.
	f = setupAgentDaemon(t, wire.JobRejected, `{"phase":"rejected","reason":"the human refused"}`)
	out, err = runRoot(t, "setup", "codex", "--home", f.home, "--target", "mac-studio")
	if err == nil || !strings.Contains(err.Error(), "job j-inst rejected") {
		t.Fatalf("a refused install exited with %v", err)
	}
	for _, want := range []string{"install codex on mac-studio", "job j-inst  rejected  the human refused"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if p := f.last("reeve.setup.prepare"); p["target"] != "mac-studio" {
		t.Fatalf("setup.prepare params %v", p)
	}
	if p := f.last("reeve.describe"); p["target"] != "mac-studio" {
		t.Fatalf("describe params %v", p)
	}
	// --no-wait: the plan and the job id, no events read.
	f = setupAgentDaemon(t, wire.JobCompleted, `{"phase":"completed"}`)
	out, err = runRoot(t, "setup", "codex", "--no-wait", "--home", f.home)
	if err != nil {
		t.Fatalf("setup codex --no-wait: %v\n%s", err, out)
	}
	lines := nonEmptyLines(out)
	if len(lines) != 4 || !strings.Contains(lines[2], "job j-inst  submitted") || !strings.Contains(lines[3], "reeve approvals") {
		t.Fatalf("--no-wait printed:\n%s", out)
	}
	if want := []string{"reeve.setup.prepare", "reeve.exec.run"}; strings.Join(f.methods(), ",") != strings.Join(want, ",") {
		t.Fatalf("--no-wait calls %v, want %v", f.methods(), want)
	}
}

// The agent is the daemon's to know: an unknown one is its refusal, the
// verb exits non-zero with the text and no plan is run; the registration
// flags are refused with an agent, and the job flags without one; with
// no daemon the way out is named.
func TestSetupAgentRefusals(t *testing.T) {
	f := setupAgentDaemon(t, wire.JobCompleted, `{"phase":"completed"}`)
	out, err := runRoot(t, "setup", "gemini", "--home", f.home)
	if err == nil || !strings.Contains(err.Error(), `unknown agent "gemini"`) || out != "" {
		t.Fatalf("an unknown agent: %v %q", err, out)
	}
	if methods := f.methods(); len(methods) != 1 || methods[0] != "reeve.setup.prepare" {
		t.Fatalf("calls %v", methods)
	}
	if _, err = runRoot(t, "setup", "codex", "--dry-run", "--home", f.home); err == nil || !strings.Contains(err.Error(), "--dry-run") {
		t.Fatalf("--dry-run with an agent: %v", err)
	}
	if _, err = runRoot(t, "setup", "codex", "--scope", "project", "--home", f.home); err == nil || !strings.Contains(err.Error(), "--scope") {
		t.Fatalf("--scope with an agent: %v", err)
	}
	if _, err = runRoot(t, "setup", "--no-wait", "--home", t.TempDir()); err == nil || !strings.Contains(err.Error(), "--wait") {
		t.Fatalf("--no-wait without an agent: %v", err)
	}
	if _, err = runRoot(t, "setup", "codex", "--home", shortHome(t)); err == nil || !strings.Contains(err.Error(), "no daemon is serving") {
		t.Fatalf("no daemon: %v", err)
	}
	refused := wire.NewError(wire.CodePolicyDenied, "policy_denied", "policy denied: commands.allow")
	f2 := startFakeRPCDaemon(t, func(string, map[string]any) (any, *wire.Error) { return nil, refused })
	if _, err = runRoot(t, "setup", "codex", "--home", f2.home); err == nil || !strings.Contains(err.Error(), "commands.allow") {
		t.Fatalf("the daemon's refusal: %v", err)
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
