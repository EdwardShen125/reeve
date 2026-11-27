package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writePolicyHome writes a data root whose reeve.yaml allows one root and one
// command prefix, everything else default (execApproval on-risk).
func writePolicyHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	yaml := "policy:\n  repos: { allow: [home://src/*] }\n  commands: { allow: [\"go test*\"] }\n"
	if err := os.WriteFile(filepath.Join(home, "config", "reeve.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}

// `reeve policy explain` evaluates a would-be plan against the configured
// rules as the owner would be, without a daemon: allowed without approval,
// allowed pending approval, or denied naming the rule.
func TestPolicyExplainEvaluatesAPlanAgainstTheConfiguredRules(t *testing.T) {
	home := writePolicyHome(t)

	out, err := runRoot(t, "policy", "explain", "--home", home, "--cmd", "go test ./...", "--cwd", "home://src/api")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "allowed") || !strings.Contains(out, "no approval needed") {
		t.Fatalf("pre-approved command: %q", out)
	}

	out, err = runRoot(t, "policy", "explain", "--home", home, "--cmd", "./scripts/release.sh", "--cwd", "home://src")
	if err != nil {
		t.Fatalf("on-risk command outside the allow list should ask, not fail: %v", err)
	}
	if !strings.Contains(out, "needs approval: command") {
		t.Fatalf("on-risk command: %q", out)
	}

	_, err = runRoot(t, "policy", "explain", "--home", home, "--cmd", "go test", "--cwd", "home://private")
	if err == nil || !strings.Contains(err.Error(), "policy denied: repos.allow") || !strings.Contains(err.Error(), "home://private") {
		t.Fatalf("a root outside the allow list is not explained as denied: %v", err)
	}

	// The plan's timeout is --timeout-sec, and it is the plan's.
	out, err = runRoot(t, "policy", "explain", "--home", home, "--cmd", "go test ./...", "--cwd", "home://src/api", "--timeout-sec", "600")
	if err != nil || !strings.Contains(out, "allowed") {
		t.Fatalf("--timeout-sec: %v\n%s", err, out)
	}
	_, err = runRoot(t, "policy", "explain", "--home", home, "--cmd", "go test", "--timeoutSec", "600")
	if err == nil || !strings.Contains(err.Error(), "unknown flag: --timeoutSec") {
		t.Fatalf("the old spelling still parses: %v", err)
	}
}
