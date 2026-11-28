package main

import (
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// loginAuth is the auth.required event of a Codex login: the device
// login is waiting for the human.
var loginAuth = wire.Event{Seq: 1, Kind: wire.EvAuthRequired, Payload: mustJSON(wire.AuthRequiredPayload{Agent: "codex", URL: "https://github.com/login/device", Code: "ABCD-1234", Prompt: "You are logging in to Codex.", ExpiresInSec: 900})}

// claudeFailure is Claude Code's refusal on the node: its login needs a
// browser and a pasted code, so the job fails at once with the vendor's
// text on the terminal phase.
var claudeFailure = `{"phase":"failed","reason":"interactive","error":"Claude Code's login needs a browser: run ` + "`claude setup-token`" + ` on a machine with one, then paste the token here"}`

// loginDaemon answers reeve.agent.login with the job in the state given
// (auth-required for codex, failed for claude, as the daemon answers
// them) and the job's events page by page: codex's journal has the
// auth.required event then the completed phase; claude's has the failure
// phase and the job is over on the first page.
func loginDaemon(t *testing.T, end string) *fakeRPCDaemon {
	t.Helper()
	return startFakeRPCDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.agent.login":
			if params["agent"] == "gemini" {
				return nil, wire.Errf(wire.CodeInvalidParams, "agent", `unknown agent "gemini" on this node`)
			}
			if target, sent := params["target"]; sent && target != "mac-studio" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "agent.login %v", params)
			}
			return wire.Job{JobID: "j-lg", Op: wire.OpLogin, State: end, Target: "testbox"}, nil
		case "reeve.jobs.events":
			if params["jobId"] != "j-lg" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
			}
			cursor, _ := params["cursor"].(float64)
			if end == wire.JobFailed {
				return map[string]any{"events": []wire.Event{phaseEvent(1, claudeFailure)}, "nextCursor": 1, "state": wire.JobFailed}, nil
			}
			if int(cursor) == 0 {
				return map[string]any{"events": []wire.Event{loginAuth}, "nextCursor": 1, "state": wire.JobWorking}, nil
			}
			return map[string]any{"events": []wire.Event{phaseEvent(2, `{"phase":"completed","durationMs":1200}`)}, "nextCursor": 2, "state": wire.JobCompleted}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
}

// `reeve agent login codex` prints the job id, the URL and the code as
// soon as the auth.required event lands (once, however many pages repeat
// it), then waits and prints the end; claude's interactive refusal ends
// the job failed, the vendor's text verbatim and a non-zero exit; the
// target goes to the daemon, an unknown agent is its refusal.
func TestAgentLoginPrintsTheURLAndCodeThenWaitsForTheEnd(t *testing.T) {
	// Codex: paused for the human, the URL and the code printed once.
	f := loginDaemon(t, wire.JobAuthRequired)
	out, err := runRoot(t, "agent", "login", "codex", "--home", f.home)
	if err != nil {
		t.Fatalf("login codex: %v\n%s", err, out)
	}
	for _, want := range []string{
		"job j-lg  auth-required  login codex", "Login for codex: open https://github.com/login/device and enter the code ABCD-1234 (expires in 900s). You are logging in to Codex.",
		"job j-lg  completed  1200ms",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "ABCD-1234"); n != 1 {
		t.Fatalf("the code is printed %d times:\n%s", n, out)
	}
	if p := f.last("reeve.agent.login"); p["target"] != nil || p["agent"] != "codex" {
		t.Fatalf("agent.login params %v", p)
	}
	if want := []string{"reeve.agent.login", "reeve.jobs.events", "reeve.jobs.events"}; strings.Join(f.methods(), ",") != strings.Join(want, ",") {
		t.Fatalf("calls %v, want %v", f.methods(), want)
	}
	// Claude: failed at once, the vendor's text verbatim, non-zero.
	f = loginDaemon(t, wire.JobFailed)
	out, err = runRoot(t, "agent", "login", "claude", "--home", f.home)
	if err == nil || !strings.Contains(err.Error(), "job j-lg failed: interactive") {
		t.Fatalf("claude's refusal exited with %v", err)
	}
	for _, want := range []string{"job j-lg  failed  interactive", "Claude Code's login needs a browser", "`claude setup-token`"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "ABCD-1234") {
		t.Errorf("a URL and code for claude:\n%s", out)
	}
	// --target goes to the daemon.
	f = loginDaemon(t, wire.JobAuthRequired)
	if out, err = runRoot(t, "agent", "login", "codex", "--home", f.home, "--target", "mac-studio"); err != nil {
		t.Fatalf("login --target: %v\n%s", err, out)
	}
	if p := f.last("reeve.agent.login"); p["target"] != "mac-studio" {
		t.Fatalf("agent.login params %v", p)
	}
	// Refusals: unknown agent, no daemon, no agent given.
	if _, err = runRoot(t, "agent", "login", "gemini", "--home", loginDaemon(t, wire.JobFailed).home); err == nil || !strings.Contains(err.Error(), `unknown agent "gemini"`) {
		t.Fatalf("an unknown agent: %v", err)
	}
	if _, err = runRoot(t, "agent", "login", "codex", "--home", shortHome(t)); err == nil || !strings.Contains(err.Error(), "no daemon is serving") {
		t.Fatalf("no daemon: %v", err)
	}
	if _, err = runRoot(t, "agent", "login", "--home", f.home); err == nil || !strings.Contains(err.Error(), "accepts 1 arg") {
		t.Fatalf("no agent: %v", err)
	}
}
