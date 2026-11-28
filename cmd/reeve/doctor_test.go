package main

import (
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// doctorDaemon answers reeve.doctor with findings and nothing else.
func doctorDaemon(t *testing.T, findings any, refuse *wire.Error) *fakeRPCDaemon {
	t.Helper()
	return startFakeRPCDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		if method != "reeve.doctor" {
			return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
		}
		if refuse != nil {
			return nil, refuse
		}
		if params["target"] == "nowhere" {
			return nil, wire.NewError(wire.CodeTargetUnavailable, "target_unavailable", `unknown target "nowhere"`)
		}
		return map[string]any{"findings": findings}, nil
	})
}

// `reeve doctor` prints one line per finding, subject, state and fix,
// and nothing to report for a node with no findings; the target goes to
// the daemon as given.
func TestDoctorPrintsOneLinePerFinding(t *testing.T) {
	f := doctorDaemon(t, []map[string]any{
		{"subject": "codex", "state": "missing", "fix": "brew install --cask codex"},
		{"subject": "claude", "state": "auth expired", "fix": "reeve agent login claude"},
		{"subject": "network", "state": "no tls"},
	}, nil)
	out, err := runRoot(t, "doctor", "--home", f.home)
	if err != nil {
		t.Fatalf("doctor: %v\n%s", err, out)
	}
	lines := nonEmptyLines(out)
	if len(lines) != 3 {
		t.Fatalf("%d lines, want 3:\n%s", len(lines), out)
	}
	for i, want := range []string{"codex  missing  brew install --cask codex", "claude  auth expired  reeve agent login claude", "network  no tls"} {
		if lines[i] != want {
			t.Errorf("line %d %q, want %q", i, lines[i], want)
		}
	}
	if p := f.last("reeve.doctor"); p["target"] != nil {
		t.Fatalf("an empty target was sent: %v", p)
	}
	if out, err = runRoot(t, "doctor", "--home", f.home, "--target", "mac-studio"); err != nil {
		t.Fatalf("doctor --target: %v\n%s", err, out)
	}
	if p := f.last("reeve.doctor"); p["target"] != "mac-studio" {
		t.Fatalf("target %v", p)
	}
	// Nothing to report, an unknown target, and no daemon.
	empty := doctorDaemon(t, []any{}, nil)
	if out, err = runRoot(t, "doctor", "--home", empty.home); err != nil || strings.TrimSpace(out) != "nothing to report" {
		t.Fatalf("no findings: %q %v", out, err)
	}
	refused := wire.NewError(wire.CodeTargetUnavailable, "target_unavailable", "a target the daemon does not know")
	if out, err = runRoot(t, "doctor", "--home", doctorDaemon(t, nil, refused).home); err == nil || !strings.Contains(err.Error(), "a target the daemon does not know") || out != "" {
		t.Fatalf("the daemon's refusal: %v %q", err, out)
	}
	if _, err = runRoot(t, "doctor", "--home", shortHome(t)); err == nil || !strings.Contains(err.Error(), "no daemon is serving") {
		t.Fatalf("no daemon: %v", err)
	}
}
