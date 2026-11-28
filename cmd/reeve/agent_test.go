package main

import (
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// phaseEvent is a job.phase event with the payload.
func phaseEvent(seq uint64, payload string) wire.Event {
	return wire.Event{Seq: seq, Kind: wire.EvJobPhase, Payload: []byte(payload)}
}

// configureDaemon answers reeve.agent.configure with a job and its
// events with the given phases, the last one terminal in state end; the
// events come one phase per call so the verb has to poll.
func configureDaemon(t *testing.T, end string, phases ...string) *fakeRPCDaemon {
	t.Helper()
	return startFakeRPCDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.agent.configure":
			if params["profile"] != "gateway" || params["target"] != nil {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
			}
			return wire.Job{JobID: "j-cfg", Op: "agent.configure", State: wire.JobWorking, Phase: "verifying"}, nil
		case "reeve.jobs.events":
			if params["jobId"] != "j-cfg" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
			}
			cursor, _ := params["cursor"].(float64)
			i := int(cursor)
			state := wire.JobWorking
			if i == len(phases)-1 {
				state = end
			}
			payload := `{"phase":"` + phases[i] + `","durationMs":1200}`
			if i == len(phases)-1 && end != wire.JobCompleted {
				payload = `{"phase":"` + phases[i] + `","reason":"verify","error":"401 invalid x-api-key: the vendor's text","durationMs":1200}`
			}
			return map[string]any{"events": []wire.Event{phaseEvent(uint64(i+1), payload)}, "nextCursor": i + 1, "state": state}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
}

// `reeve agent configure PROFILE` prints the job id, polls the job until
// its end and prints the state; a failed verify is a non-zero exit with
// the vendor's error text on the output; verify is on unless
// --no-verify, and --no-wait returns after the job id.
func TestAgentConfigureWaitsForTheJobAndPrintsItsEnd(t *testing.T) {
	// Completed.
	f := configureDaemon(t, wire.JobCompleted, "finalizing", "completed")
	out, err := runRoot(t, "agent", "configure", "gateway", "--home", f.home)
	if err != nil {
		t.Fatalf("configure: %v\n%s", err, out)
	}
	for _, want := range []string{"job j-cfg  working", "profile gateway", "▸ finalizing", "job j-cfg  completed  1200ms"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if p := f.last("reeve.agent.configure"); p["verify"] != true {
		t.Fatalf("verify defaulted to %v", p["verify"])
	}
	if len(f.methods()) < 3 {
		t.Fatalf("the verb did not poll the events: %v", f.methods())
	}
	// Failed verify: the state and the vendor's text are printed, and the
	// exit is non-zero (an error) naming the reason.
	f = configureDaemon(t, wire.JobFailed, "finalizing", "failed")
	out, err = runRoot(t, "agent", "configure", "gateway", "--home", f.home)
	if err == nil || !strings.Contains(err.Error(), "job j-cfg failed: verify") {
		t.Fatalf("a failed verify exited with %v", err)
	}
	for _, want := range []string{"job j-cfg  failed  verify", "401 invalid x-api-key: the vendor's text"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	// --no-verify sends false; --no-wait returns after the job id without
	// polling.
	f = configureDaemon(t, wire.JobCompleted, "completed")
	out, err = runRoot(t, "agent", "configure", "gateway", "--no-verify", "--no-wait", "--home", f.home)
	if err != nil {
		t.Fatalf("configure --no-wait: %v", err)
	}
	if lines := nonEmptyLines(out); len(lines) != 1 || !strings.Contains(lines[0], "job j-cfg") {
		t.Fatalf("--no-wait printed more than the job id:\n%s", out)
	}
	if p := f.last("reeve.agent.configure"); p["verify"] != false {
		t.Fatalf("--no-verify sent %v", p["verify"])
	}
	if methods := f.methods(); len(methods) != 1 {
		t.Fatalf("--no-wait polled: %v", methods)
	}
	// --target goes to the daemon as given.
	f = startFakeRPCDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		if method != "reeve.agent.configure" || params["target"] != "mac-studio" || params["verify"] != true {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
		}
		return wire.Job{JobID: "j-cfg", State: wire.JobWorking}, nil
	})
	if _, err = runRoot(t, "agent", "configure", "gateway", "--target", "mac-studio", "--no-wait", "--home", f.home); err != nil {
		t.Fatalf("--target: %v", err)
	}
}

// A profile the node does not have is the daemon's profile_unknown, the
// verb exits non-zero with its text, and no job is polled.
func TestAgentConfigureUnknownProfileExitsNonZero(t *testing.T) {
	unknown := wire.NewError(wire.CodeInvalidParams, "profile_unknown", `no profile "nope" on testbox`)
	f := startFakeRPCDaemon(t, func(string, map[string]any) (any, *wire.Error) { return nil, unknown })
	out, err := runRoot(t, "agent", "configure", "nope", "--home", f.home)
	if err == nil || !strings.Contains(err.Error(), `no profile "nope" on testbox`) {
		t.Fatalf("unknown profile: %v", err)
	}
	if out != "" || len(f.methods()) != 1 {
		t.Fatalf("output %q, calls %v", out, f.methods())
	}
	if _, err = runRoot(t, "agent", "configure", "", "--home", f.home); err == nil {
		t.Fatal("an empty profile was accepted")
	}
	if _, err = runRoot(t, "agent", "configure", "gateway", "--home", f.home, "--bogus"); err == nil {
		t.Fatal("an unknown flag was accepted")
	}
}
