package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, body string) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("REEVE_HOME", home)
	path := filepath.Join(home, "config", "reeve.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadWithoutFileUsesDefaults(t *testing.T) {
	t.Setenv("REEVE_HOME", t.TempDir())
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":4747" {
		t.Errorf("listen %q", c.Listen)
	}
	if c.Policy.ApprovalWindowSec != 600 || c.Policy.Configure != "approval" || c.Policy.ExecApproval != "on-risk" {
		t.Errorf("policy defaults %+v", c.Policy)
	}
	if c.Policy.Transfer.MaxBytes != 10<<30 || c.Policy.Transfer.ConfirmBytes != 50<<20 {
		t.Errorf("transfer defaults %+v", c.Policy.Transfer)
	}
	if c.Network.Trusted || c.Network.TLS != "auto" || c.Node.Name == "" {
		t.Errorf("node/network defaults %+v %+v", c.Node, c.Network)
	}
}

func TestLoadRejectsUnknownKeys(t *testing.T) {
	path := write(t, "lstn: \":1\"\n")
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "lstn") {
		t.Fatalf("unknown key accepted: %v", err)
	}
	path = write(t, "policy:\n  delegate:\n    defaultt: codex\n")
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "defaultt") {
		t.Fatalf("nested unknown key accepted: %v", err)
	}
}

func TestLoadExplicitMissingFileErrors(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "reeve.yaml")); err == nil {
		t.Fatal("missing explicit file accepted")
	}
}

func TestLoadKeepsDefaultsForUnsetFields(t *testing.T) {
	path := write(t, "listen: \":5000\"\nnode:\n  name: win11-pro\npolicy:\n  approvalWindowSec: 1200\n  delegate:\n    default: codex\n    defaultProfile: gateway\n  transfer:\n    maxBytes: 2GiB\n    denyGlobs: [\"**/.env*\"]\n")
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":5000" || c.Node.Name != "win11-pro" || c.Policy.ApprovalWindowSec != 1200 || c.Policy.Configure != "approval" {
		t.Fatalf("got %+v", c)
	}
	if c.Policy.Delegate.Default != "codex" || c.Policy.Delegate.DefaultProfile != "gateway" {
		t.Fatalf("delegate %+v", c.Policy.Delegate)
	}
	if c.Policy.Transfer.MaxBytes != 2<<30 || c.Policy.Transfer.ConfirmBytes != 50<<20 || len(c.Policy.Transfer.DenyGlobs) != 1 {
		t.Fatalf("transfer %+v", c.Policy.Transfer)
	}
}

func TestLoadRejectsBadEnums(t *testing.T) {
	for _, body := range []string{
		"policy:\n  execApproval: yolo\n",
		"policy:\n  configure: nobody\n",
		"policy:\n  presence: sometimes\n",
		"network:\n  tls: maybe\n",
	} {
		if _, err := Load(write(t, body)); err == nil {
			t.Errorf("accepted %q", body)
		}
	}
}

func TestHomeHonorsEnv(t *testing.T) {
	t.Setenv("REEVE_HOME", "/tmp/reeve-x")
	if Home() != "/tmp/reeve-x" {
		t.Fatalf("home %q", Home())
	}
}
