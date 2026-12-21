package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writePolicyHome writes a data root whose reeve.yaml allows one root and
// one command prefix under execApproval on-risk, so a pre-approved command
// runs and the rest asks; everything else default.
func writePolicyHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	yaml := "policy:\n  repos: { allow: [home://src/*] }\n  commands: { allow: [\"go test*\"] }\n  execApproval: on-risk\n"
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

	// A delegate plan with no delegate.allow in the file: every agent, so
	// codex is allowed and only the repository is asked about.
	out, err = runRoot(t, "policy", "explain", "--home", home, "--delegate", "codex", "--repo", "home://src/api")
	if err != nil || !strings.Contains(out, "allowed (no approval needed)") {
		t.Fatalf("delegate with no list: %v\n%s", err, out)
	}
	_, err = runRoot(t, "policy", "explain", "--home", home, "--delegate", "codex", "--repo", "home://private")
	if err == nil || !strings.Contains(err.Error(), "policy denied: repos.allow") {
		t.Fatalf("a delegate repository outside the roots is not explained as denied: %v", err)
	}
}

// A home with no reeve.yaml is the shipped policy: every command, shell
// line and egress plan runs with no human asked — the pairing is the gate —
// and only a plan the owner fenced (here nothing) is denied.
func TestPolicyExplainOfAFreshNodeAsksForNothing(t *testing.T) {
	home := t.TempDir()
	for _, args := range [][]string{
		{"--cmd", "make build", "--cwd", "home://src"},
		{"--cmd", "ver && dir", "--cwd", "home://", "--shell"},
		{"--cmd", "go test ./...", "--cwd", "home://src", "--egress"},
	} {
		out, err := runRoot(t, append([]string{"policy", "explain", "--home", home}, args...)...)
		if err != nil || !strings.Contains(out, "allowed (no approval needed)") {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
	}
}

// `reeve policy init` writes the shipped policy out as a file, once, so an
// owner who wants to fence the node in starts from what is in force; what
// it writes loads as the same policy, and a file that exists is never
// touched.
func TestPolicyInitWritesTheShippedPolicyOnce(t *testing.T) {
	home := t.TempDir()
	out, err := runRoot(t, "policy", "init", "--home", home)
	if err != nil || !strings.Contains(out, "wrote") {
		t.Fatalf("init: %v\n%s", err, out)
	}
	path := filepath.Join(home, "config", "reeve.yaml")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`repos: { allow: ["*"] }`, "delegate:", "commands:", "execApproval: allow", "egress: allow"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the file lacks %q:\n%s", want, b)
		}
	}
	// The file's mode is a Unix question; policy_unix_test.go asks it.
	cfg, _, err := loadConfig(home)
	if err != nil {
		t.Fatalf("the written file does not load: %v", err)
	}
	if len(cfg.Policy.Repos.Allow) != 1 || cfg.Policy.Repos.Allow[0] != "*" || len(cfg.Policy.Delegate.Allow) != 0 || cfg.Policy.ExecApproval != "allow" || cfg.Policy.Egress != "allow" {
		t.Fatalf("the written file is not the shipped policy: repos %v delegate %v approval %q egress %q", cfg.Policy.Repos.Allow, cfg.Policy.Delegate.Allow, cfg.Policy.ExecApproval, cfg.Policy.Egress)
	}
	// Existing file: said so, and left alone.
	edited := "policy:\n  repos: { allow: [home://src] }\n"
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = runRoot(t, "policy", "init", "--home", home)
	if err != nil || !strings.Contains(out, "exists") {
		t.Fatalf("second init: %v\n%s", err, out)
	}
	if b, _ = os.ReadFile(path); string(b) != edited {
		t.Fatalf("the existing file was rewritten: %s", b)
	}
}
