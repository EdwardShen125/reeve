package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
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

// defaultsAre documents what a configuration with nothing set looks like.
func defaultsAre(t *testing.T, c *Config) {
	t.Helper()
	if c.Listen != "127.0.0.1:4747" {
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

func TestDefaultListensOnLoopback(t *testing.T) {
	// ":4747" would bind every interface in plaintext while TLS does not
	// exist; the default must be loopback until M2.
	if got := Default().Listen; got != "127.0.0.1:4747" {
		t.Fatalf("Default().Listen %q", got)
	}
	t.Setenv("REEVE_HOME", t.TempDir())
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	defaultsAre(t, c)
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

// LoadFrom reads the file under a data root the caller names, so a --home
// flag needs no environment mutation.
func TestLoadFromUsesTheGivenHome(t *testing.T) {
	t.Setenv("REEVE_HOME", filepath.Join(t.TempDir(), "elsewhere"))
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "config", "reeve.yaml"), []byte("listen: \"127.0.0.1:5001\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadFrom(home)
	if err != nil || c.Listen != "127.0.0.1:5001" {
		t.Fatalf("got %+v, %v", c, err)
	}
	// A data root without a file is the defaults, not an error.
	c, err = LoadFrom(filepath.Join(home, "fresh"))
	if err != nil {
		t.Fatal(err)
	}
	defaultsAre(t, c)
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

// THREAT_MODEL lists the approval window as landed: a non-positive one would
// expire every approval at once.
func TestLoadRejectsNonPositiveApprovalWindow(t *testing.T) {
	for _, body := range []string{"policy:\n  approvalWindowSec: 0\n", "policy:\n  approvalWindowSec: -1\n"} {
		if _, err := Load(write(t, body)); err == nil || !strings.Contains(err.Error(), "approvalWindowSec") {
			t.Errorf("accepted %q (%v)", body, err)
		}
	}
	if c, err := Load(write(t, "policy:\n  approvalWindowSec: 60\n")); err != nil || c.Policy.ApprovalWindowSec != 60 {
		t.Fatalf("a positive window: %+v %v", c, err)
	}
}

// An empty or comment-only file has no settings: that is the defaults, not
// io.EOF.
func TestLoadEmptyFileGivesDefaults(t *testing.T) {
	for name, body := range map[string]string{"empty": "", "comment-only": "# nothing configured yet\n# listen: \":9000\"\n", "blank": "\n\n", "document-start": "---\n"} {
		t.Run(name, func(t *testing.T) {
			c, err := Load(write(t, body))
			if err != nil {
				t.Fatalf("%q: %v", body, err)
			}
			defaultsAre(t, c)
		})
	}
	if _, err := Load(write(t, "listen: \":1\"\n---\nlisten: \":2\"\n")); err == nil {
		t.Fatal("two documents accepted")
	}
}

func TestHomeHonorsEnv(t *testing.T) {
	t.Setenv("REEVE_HOME", "/tmp/reeve-x")
	if h, err := Home(); err != nil || h != "/tmp/reeve-x" {
		t.Fatalf("home %q, %v", h, err)
	}
	t.Setenv("REEVE_HOME", "")
	home, err := Home()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(home) != "reeve" || filepath.Dir(home) == "" {
		t.Fatalf("home %q is not <user home>/reeve", home)
	}
	if p, err := Path(); err != nil || p != filepath.Join(home, "config", "reeve.yaml") {
		t.Fatalf("path %q, %v", p, err)
	}
}

// Without REEVE_HOME and without a user home, Home is an error that names
// the fix; falling back to "." would put the node key in whatever directory
// the daemon happened to start in.
func TestHomeWithoutUserHomeIsAnError(t *testing.T) {
	t.Setenv("REEVE_HOME", "")
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", "")
	} else {
		t.Setenv("HOME", "")
	}
	_, err := Home()
	if err == nil {
		if runtime.GOOS == "windows" {
			t.Skip("this Windows host resolves a home directory without USERPROFILE")
		}
		t.Fatal("Home succeeded without a user home")
	}
	if !strings.Contains(err.Error(), "REEVE_HOME") {
		t.Fatalf("the error does not say to set REEVE_HOME: %v", err)
	}
	if _, err := Path(); err == nil {
		t.Fatal("Path succeeded without a user home")
	}
	t.Setenv("REEVE_HOME", t.TempDir())
	if _, err := Home(); err != nil {
		t.Fatalf("REEVE_HOME must be enough on its own: %v", err)
	}
	// Load through the default location fails the same way.
	t.Setenv("REEVE_HOME", "")
	if runtime.GOOS != "windows" {
		t.Setenv("HOME", "")
	}
	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "REEVE_HOME") {
		t.Fatalf("Load without a user home: %v", err)
	}
}

func TestByteSizeErrorsCarryTheConfigPrefix(t *testing.T) {
	for _, in := range []string{"10Widgets", "-5GB", "GiB", "1.5 XB"} {
		var b ByteSize
		err := yaml.Unmarshal([]byte(in), &b)
		if err == nil || !strings.HasPrefix(err.Error(), "config: ") {
			t.Errorf("%q: got %v", in, err)
		}
	}
	_, err := Load(write(t, "policy:\n  transfer:\n    maxBytes: 10Widgets\n"))
	if err == nil || !strings.HasPrefix(err.Error(), "config: ") || !strings.Contains(err.Error(), "10Widgets") {
		t.Fatalf("through Load: %v", err)
	}
}

func TestByteSizeParses(t *testing.T) {
	for in, want := range map[string]ByteSize{"10GiB": 10 << 30, "50MiB": 50 << 20, "1.5GB": 1500000000, "1.5GiB": 1610612736, "1024": 1024, "1kb": 1000, "2K": 2000, "3B": 3} {
		var b ByteSize
		if err := yaml.Unmarshal([]byte(in), &b); err != nil || b != want {
			t.Errorf("%q: got %d, %v; want %d", in, b, err, want)
		}
	}
}

// sectionSign is U+00A7, written by code point so this file stays free of it.
const sectionSign = "\u00a7"

func TestSectionSignsAreGoneFromGoComments(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal(files, err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), sectionSign) {
			t.Errorf("%s still spells a section reference with a section sign", f)
		}
	}
}
