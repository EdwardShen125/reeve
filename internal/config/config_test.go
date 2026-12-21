package config

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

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
	if c.Policy.ApprovalWindowSec != 600 || c.Policy.Configure != "approval" || c.Policy.ExecApproval != "allow" || c.Policy.Egress != "allow" {
		t.Errorf("policy defaults %+v", c.Policy)
	}
	if c.Policy.Transfer.MaxBytes != 10<<30 || c.Policy.Transfer.ConfirmBytes != 50<<20 {
		t.Errorf("transfer defaults %+v", c.Policy.Transfer)
	}
	if c.Policy.Transfer.PullTTL != Duration(24*time.Hour) || c.Policy.Transfer.StoreMaxBytes != 20<<30 || c.Policy.Transfer.MaxFiles != 4096 {
		t.Errorf("transfer retention defaults %+v", c.Policy.Transfer)
	}
	if c.Network.Trusted || c.Network.TLS != "auto" || c.Node.Name == "" {
		t.Errorf("node/network defaults %+v %+v", c.Node, c.Network)
	}
	if c.Secrets.Backend != SecretsAuto {
		t.Errorf("secrets defaults %+v", c.Secrets)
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
	path := write(t, "listen: \":5000\"\nnode:\n  name: win11-pro\nagent_profiles:\n  gateway: { claude: { model: m } }\npolicy:\n  approvalWindowSec: 1200\n  delegate:\n    default: codex\n    defaultProfile: gateway\n  transfer:\n    maxBytes: 2GiB\n    denyGlobs: [\"**/.env*\"]\n")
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
	// The shipped policy: every directory open to an exec, a pull and a
	// setup, and the read-only probes pre-approved; the rest asks.
	if r := c.Policy.Repos.Allow; len(r) != 1 || r[0] != "*" {
		t.Fatalf("repos.allow %+v, want the shipped *", r)
	}
	if a := c.Policy.Commands.Allow; !slices.Equal(a, []string{"git status*", "git log*", "git diff*", "ls*", "dir*", "ver", "whoami*", "go version*", "dotnet --version*", "node --version*"}) {
		t.Fatalf("commands.allow %+v", a)
	}
}

// An owner fences a machine in by writing the lists: an explicit empty
// repos.allow allows nothing (PROTOCOL section 15), while commands.allow
// is additive — the file's entries come after the shipped probes and
// commands.deny is what takes one of those out — so one pre-approved
// command never costs the defaults.
func TestAnExplicitEmptyListStaysEmpty(t *testing.T) {
	path := write(t, "policy:\n  repos:\n    allow: []\n  commands:\n    allow: []\n")
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Policy.Repos.Allow) != 0 {
		t.Fatalf("repos %+v, want none", c.Policy.Repos.Allow)
	}
	if a := c.Policy.Commands.Allow; !slices.Equal(a, defaultCommandsAllow) {
		t.Fatalf("commands.allow %+v, want the shipped probes", a)
	}
	// A file's own entries follow the shipped ones; deny is the owner's
	// way out of a default.
	path = write(t, "policy:\n  repos:\n    allow: [home://src]\n  commands:\n    allow: [\"go test*\"]\n    deny: [\"git diff*\"]\n")
	c, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if r := c.Policy.Repos.Allow; len(r) != 1 || r[0] != "home://src" {
		t.Fatalf("repos.allow %+v, want the file's list alone", r)
	}
	a := c.Policy.Commands.Allow
	if len(a) != len(defaultCommandsAllow)+1 || a[len(a)-1] != "go test*" {
		t.Fatalf("commands.allow %+v", a)
	}
	if d := Default(); len(d.Policy.Repos.Allow) != 1 || len(d.Policy.Commands.Allow) == 0 {
		t.Fatalf("Default: repos %+v commands %+v", d.Policy.Repos.Allow, d.Policy.Commands.Allow)
	}
	// Two loads never share one slice: a daemon editing its rules must
	// not edit the default.
	x, y := Default(), Default()
	x.Policy.Repos.Allow[0] = "home://"
	if y.Policy.Repos.Allow[0] != "*" {
		t.Fatalf("Default shares its slice: %+v", y.Policy.Repos.Allow)
	}
}

// upgrade.manifestURL defaults to the project's latest release, is read
// from the file when set (https anywhere, http on loopback only, no
// credentials), and a value the fetch would refuse is refused here, by
// the key's name.
func TestUpgradeManifestURLDefaultsAndIsValidated(t *testing.T) {
	if c, err := Load(write(t, "")); err != nil || c.Upgrade.ManifestURL != DefaultManifestURL {
		t.Fatalf("default manifest url: %+v %v", c.Upgrade, err)
	}
	path := write(t, "upgrade:\n  manifestURL: http://127.0.0.1:8/release/manifest.json\n")
	c, err := Load(path)
	if err != nil || c.Upgrade.ManifestURL != "http://127.0.0.1:8/release/manifest.json" {
		t.Fatalf("manifest url from file: %+v %v", c.Upgrade, err)
	}
	for bad, want := range map[string]string{
		"upgrade:\n  manifestURL: http://releases.internal/manifest.json\n":          "loopback",
		"upgrade:\n  manifestURL: ftp://releases.internal/manifest.json\n":           "scheme",
		"upgrade:\n  manifestURL: https://user:pw@releases.internal/manifest.json\n": "credentials",
		"upgrade:\n  manifestURL: https:///manifest.json\n":                          "host",
	} {
		if _, err := Load(write(t, bad)); err == nil || !strings.HasPrefix(err.Error(), "config: upgrade.") || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want a config: upgrade. error naming %q", bad, err, want)
		}
	}
	// An unknown key under upgrade is refused like any other.
	if _, err := Load(write(t, "upgrade:\n  url: x\n")); err == nil || !strings.Contains(err.Error(), "field url not found in type config.Upgrade") {
		t.Errorf("unknown key under upgrade: %v", err)
	}
	// A Config built by hand with no url gets the default, not a refusal.
	c = &Config{Listen: "127.0.0.1:4747", Network: Network{TLS: TLSAuto}, Identity: Identity{Tailscale: TailscaleAuto}, Secrets: Secrets{Backend: SecretsAuto}, Policy: Default().Policy}
	if err := c.defaultsAndValidate(); err != nil || c.Upgrade.ManifestURL != DefaultManifestURL {
		t.Fatalf("hand-built config: %+v %v", c.Upgrade, err)
	}
}

// upgrade.check (PROTOCOL section 8.9) says whether doctor looks for a newer
// release: unset means true, an older file and a zero-value Config read as
// true, and the file's false is the only way to turn it off. A value that
// is not a bool is refused by the key's name.
func TestUpgradeCheckDefaultsTrue(t *testing.T) {
	if c, err := Load(write(t, "")); err != nil || !c.Upgrade.CheckEnabled() {
		t.Fatalf("default: %+v %v", c.Upgrade, err)
	}
	for body, want := range map[string]bool{
		"upgrade:\n  check: false\n": false,
		"upgrade:\n  check: true\n":  true,
		"upgrade:\n  check: false\n  manifestURL: https://releases.internal/manifest.json\n": false,
	} {
		c, err := Load(write(t, body))
		if err != nil {
			t.Fatalf("%q: %v", body, err)
		}
		if c.Upgrade.CheckEnabled() != want {
			t.Errorf("%q: CheckEnabled() = %v, want %v", body, c.Upgrade.CheckEnabled(), want)
		}
	}
	// A zero value and the documented default both read as true.
	if !(Upgrade{}).CheckEnabled() || !Default().Upgrade.CheckEnabled() {
		t.Fatal("a zero-value upgrade reads as false")
	}
	// A non-bool is the strict decoder's refusal: the line and the type.
	if _, err := Load(write(t, "upgrade:\n  check: maybe\n")); err == nil || !strings.Contains(err.Error(), "line 2") || !strings.Contains(err.Error(), "bool") {
		t.Errorf("a non-bool check: %v", err)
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

// policy.transfer's retention keys (PROTOCOL section 15): pullTTL is how
// long a pull's snapshot stays for a resumed download, storeMaxBytes caps
// the snapshots the store holds, maxFiles caps the files one pull names.
// Each is read from the file with its unit, defaults when unset, and a
// zero or negative value is refused by the key's name.
func TestTransferRetentionKeys(t *testing.T) {
	c, err := Load(write(t, "policy:\n  transfer:\n    pullTTL: 6h\n    storeMaxBytes: 5GiB\n    maxFiles: 100\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Policy.Transfer.PullTTL != Duration(6*time.Hour) || c.Policy.Transfer.StoreMaxBytes != 5<<30 || c.Policy.Transfer.MaxFiles != 100 {
		t.Fatalf("transfer retention from file: %+v", c.Policy.Transfer)
	}
	for body, key := range map[string]string{
		"policy:\n  transfer:\n    pullTTL: 0s\n":      "duration", // the Duration parser's refusal, as pendingTTL's
		"policy:\n  transfer:\n    pullTTL: 3600\n":    "duration",
		"policy:\n  transfer:\n    storeMaxBytes: 0\n": "storeMaxBytes",
		"policy:\n  transfer:\n    maxFiles: 0\n":      "maxFiles",
		"policy:\n  transfer:\n    maxFiles: -1\n":     "maxFiles",
	} {
		if _, err := Load(write(t, body)); err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("accepted %q (%v), want an error naming %s", body, err, key)
		}
	}
	// A Config built by hand with a zero value is refused at validation.
	hand := Default()
	hand.Policy.Transfer.StoreMaxBytes = 0
	if err := hand.defaultsAndValidate(); err == nil || !strings.Contains(err.Error(), "storeMaxBytes") {
		t.Errorf("hand-built config with no storeMaxBytes: %v", err)
	}
}

// secrets.backend is where the store keeps values (PROTOCOL 8.6): auto by
// default, and one of auto, keychain, file, with nothing else under the
// section.
func TestSecretsBackend(t *testing.T) {
	for body, want := range map[string]string{
		"":                                SecretsAuto,
		"secrets:\n  backend: file\n":     SecretsFile,
		"secrets:\n  backend: keychain\n": SecretsKeychain,
		"secrets:\n  backend: auto\n":     SecretsAuto,
		"secrets: {}\n":                   SecretsAuto,
	} {
		c, err := Load(write(t, body))
		if err != nil {
			t.Fatalf("%q: %v", body, err)
		}
		if c.Secrets.Backend != want {
			t.Errorf("%q: backend %q, want %q", body, c.Secrets.Backend, want)
		}
	}
	for _, body := range []string{
		"secrets:\n  backend: keyring\n",
		"secrets:\n  backend: \"\"\n",
		"secrets:\n  backend: AUTO\n",
	} {
		_, err := Load(write(t, body))
		if err == nil || !strings.Contains(err.Error(), "secrets.backend") {
			t.Errorf("accepted %q (%v)", body, err)
		}
	}
	// Nothing else lives under the section.
	if _, err := Load(write(t, "secrets:\n  vault: x\n")); err == nil || !strings.Contains(err.Error(), "vault") {
		t.Fatalf("an unknown key under secrets: %v", err)
	}
	_, err := Load(write(t, "secrets:\n  backend: keyring\n"))
	if err == nil || !strings.Contains(err.Error(), "secrets.backend: \"keyring\" is not one of auto, keychain, file") {
		t.Fatalf("the refusal text: %v", err)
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

// The sample of PROTOCOL 8.6 loads as written: a profile names secrets and
// never holds one, wire_api defaults to responses, configure defaults to
// approval.
func TestProfileSampleLoads(t *testing.T) {
	path := write(t, `agent_profiles:
  gateway:
    codex:  { model: gpt-6.1-sol,
              provider: { id: gw, base_url: https://llm.internal, env_key: LLAM_KEY, wire_api: responses },
              extra: { model_reasoning_effort: high } }
    claude: { model: claude-sonnet-5,
              env: { ANTHROPIC_BASE_URL: https://llm.internal, ANTHROPIC_AUTH_TOKEN_FROM: LLAM_KEY, ANTHROPIC_CUSTOM_HEADERS: "x-tenant: a" } }
policy:
  delegate:  { default: codex, defaultProfile: gateway }
  configure: approval
`)
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	gw := c.AgentProfiles["gateway"]
	if gw.Codex == nil || gw.Claude == nil || gw.Codex.Model != "gpt-6.1-sol" || gw.Claude.Model != "claude-sonnet-5" {
		t.Fatalf("gateway: %+v", gw)
	}
	p := gw.Codex.Provider
	if p == nil || p.ID != "gw" || p.BaseURL != "https://llm.internal" || p.EnvKey != "LLAM_KEY" || p.WireAPI != "responses" {
		t.Fatalf("provider: %+v", p)
	}
	if gw.Codex.Extra["model_reasoning_effort"] != "high" {
		t.Fatalf("extra: %+v", gw.Codex.Extra)
	}
	if gw.Claude.Env["ANTHROPIC_AUTH_TOKEN_FROM"] != "LLAM_KEY" || gw.Claude.Env["ANTHROPIC_BASE_URL"] != "https://llm.internal" {
		t.Fatalf("claude env: %+v", gw.Claude.Env)
	}
	if c.Policy.Delegate.DefaultProfile != "gateway" || c.Policy.Configure != "approval" {
		t.Fatalf("policy: %+v", c.Policy.Delegate)
	}
	// wire_api defaults to responses when left out.
	path = write(t, "agent_profiles:\n  p: { codex: { provider: { id: a, base_url: http://127.0.0.1:8080 } } }\n")
	c, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.AgentProfiles["p"].Codex.Provider.WireAPI; got != "responses" {
		t.Fatalf("wire_api default: %q", got)
	}
	if c.Policy.Configure != "approval" {
		t.Fatalf("configure default: %q", c.Policy.Configure)
	}
	if _, err := Load(write(t, "policy: { configure: owner }\n")); err != nil {
		t.Fatalf("configure owner: %v", err)
	}
	if _, err := Load(write(t, "policy: { configure: everyone }\n")); err == nil || !strings.Contains(err.Error(), "policy.configure") {
		t.Fatalf("configure everyone: %v", err)
	}
}

// A profile name is 1..40 chars of [A-Za-z0-9_.-].
func TestProfileNameIsValidated(t *testing.T) {
	for _, bad := range []string{"with space", "a/b", "a:b", strings.Repeat("n", 41), "名"} {
		if _, err := Load(write(t, "agent_profiles: { \""+bad+"\": { codex: { model: m } } }\n")); err == nil || !strings.Contains(err.Error(), "agent_profiles.") {
			t.Errorf("profile %q: %v", bad, err)
		}
	}
	if _, err := Load(write(t, "agent_profiles: { a.b-c_d: { codex: { model: m } } }\n")); err != nil {
		t.Fatalf("dotted profile: %v", err)
	}
}

func TestProfileNamesAnAgent(t *testing.T) {
	if _, err := Load(write(t, "agent_profiles: { empty: {} }\n")); err == nil || !strings.Contains(err.Error(), "agent_profiles.empty") {
		t.Fatalf("profile with neither agent: %v", err)
	}
}

func TestProfileProviderIsValidated(t *testing.T) {
	base := "agent_profiles:\n  p: { codex: { provider: { %s } } }\n"
	for _, tc := range []struct{ fields, want string }{
		{"base_url: https://x, wire_api: responses", "provider.id"},
		{"id: a.b, base_url: https://x", "provider.id"},
		{"id: " + strings.Repeat("n", 41) + ", base_url: https://x", "provider.id"},
		{"id: a", "provider.base_url"},
		{"id: a, base_url: llm.internal", "provider.base_url"},
		{"id: a, base_url: ftp://llm.internal", "provider.base_url"},
		{"id: a, base_url: https://", "provider.base_url"},
		{"id: a, base_url: https://x, wire_api: bogus", "provider.wire_api"},
		// Codex removed `chat` in 0.95.0, below the adapter's floor, and
		// refuses the whole config.toml over one such line: refused at
		// load, with that said.
		{"id: a, base_url: https://x, wire_api: chat", `provider.wire_api: "chat" is not responses; codex removed "chat" in 0.95.0`},
		{"id: a, base_url: https://x, env_key: 'bad name'", "provider.env_key"},
	} {
		_, err := Load(write(t, fmt.Sprintf(base, tc.fields)))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.fields, err)
		}
	}
	// A provider without a model, an explicit responses wire_api, an http
	// base URL on loopback, and no env_key are all allowed.
	if _, err := Load(write(t, "agent_profiles: { p: { codex: { provider: { id: gw-2, base_url: http://127.0.0.1:8080, wire_api: responses } } } }\n")); err != nil {
		t.Fatalf("provider without model: %v", err)
	}
}

// A key that names a secret in claude.env must be a _FROM reference to a
// secret name; the refusal names the key and the size, never the value.
func TestClaudeEnvSecretsAreReferences(t *testing.T) {
	const value = "sk-ant-api03-THIS-MUST-NEVER-BE-ECHOED-0123456789"
	for _, key := range []string{"ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY", "ANTHROPIC_APIKEY", "MY_PASSWORD", "CLIENT_SECRET", "anthropic_auth_token", "SOME_key", "OPENAI_API_KEY"} {
		_, err := Load(write(t, "agent_profiles:\n  p: { claude: { env: { "+key+": "+value+" } } }\n"))
		if err == nil || !strings.Contains(err.Error(), "claude.env."+key) {
			t.Errorf("%s with a literal: %v", key, err)
			continue
		}
		if strings.Contains(err.Error(), value) || strings.Contains(err.Error(), "sk-ant") {
			t.Errorf("%s: the error echoes the value: %v", key, err)
		}
	}
	for _, tc := range []struct{ key, val, want string }{
		{"ANTHROPIC_AUTH_TOKEN_FROM", "bad name", "claude.env.ANTHROPIC_AUTH_TOKEN_FROM"},
		{"ANTHROPIC_AUTH_TOKEN_FROM", "", "claude.env.ANTHROPIC_AUTH_TOKEN_FROM"},
		{"FOO_FROM", "not a secret name", "claude.env.FOO_FROM"},
		{"ANTHROPIC_BASE_URL", "has\nnewline", "claude.env.ANTHROPIC_BASE_URL"},
		{"ANTHROPIC_BASE_URL", "nul\x00byte", "claude.env.ANTHROPIC_BASE_URL"},
		{"ANTHROPIC_CUSTOM_HEADERS", strings.Repeat("h", 4097), "claude.env.ANTHROPIC_CUSTOM_HEADERS"},
		{"lower-case", "v", "claude.env"},
	} {
		_, err := Load(write(t, "agent_profiles:\n  p: { claude: { env: { '"+tc.key+"': "+strconv.Quote(tc.val)+" } } }\n"))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.key, err)
		}
		if tc.val != "" && strings.Contains(err.Error(), strings.Repeat("h", 4097)) {
			t.Errorf("%s: the error echoes the value", tc.key)
		}
	}
	// Literal keys at the limit, and references under any secret-looking
	// name, are fine.
	ok := "agent_profiles:\n  p: { claude: { env: { ANTHROPIC_BASE_URL: https://x, ANTHROPIC_CUSTOM_HEADERS: '" + strings.Repeat("h", 4096) + "', ANTHROPIC_AUTH_TOKEN_FROM: LLAM_KEY, MY_PASSWORD_FROM: pw, X_API_KEY_FROM: k } } }\n"
	if _, err := Load(write(t, ok)); err != nil {
		t.Fatalf("a valid claude env: %v", err)
	}
}

// codex.extra holds literal --config pairs; a key that names a secret is
// an error outright, since Codex takes secrets from provider.env_key only.
func TestCodexExtraRefusesSecrets(t *testing.T) {
	const value = "sk-live-0123456789-NEVER-ECHO"
	for _, key := range []string{"env_key", "api_key", "model_providers.gw.api_key", "experimental_bearer_token", "PASSWORD", "client_secret", "openai_apikey"} {
		_, err := Load(write(t, "agent_profiles:\n  p: { codex: { extra: { "+key+": "+value+" } } }\n"))
		if err == nil || !strings.Contains(err.Error(), "codex.extra."+key) {
			t.Errorf("%s: %v", key, err)
			continue
		}
		if strings.Contains(err.Error(), value) || strings.Contains(err.Error(), "sk-live") {
			t.Errorf("%s: the error echoes the value: %v", key, err)
		}
	}
	for _, tc := range []struct{ key, val, want string }{
		{"with space", "v", "codex.extra"},
		{"a/b", "v", "codex.extra"},
		{"model", "two\nlines", "codex.extra.model"},
		{"model", strings.Repeat("v", 4097), "codex.extra.model"},
		{"approval_policy", "never", "codex.extra.approval_policy=never"},
		{"sandbox_mode", "danger-full-access", "codex.extra.sandbox_mode=danger-full-access"},
	} {
		_, err := Load(write(t, "agent_profiles:\n  p: { codex: { extra: { '"+tc.key+"': "+strconv.Quote(tc.val)+" } } }\n"))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.key, err)
		}
	}
	// The gates' other values are the vendor's to choose.
	for _, tc := range []struct{ key, val string }{{"approval_policy", "on-request"}, {"sandbox_mode", "workspace-write"}} {
		if _, err := Load(write(t, "agent_profiles:\n  p: { codex: { extra: { "+tc.key+": "+tc.val+" } } }\n")); err != nil {
			t.Errorf("%s=%s: %v", tc.key, tc.val, err)
		}
	}
	if _, err := Load(write(t, "agent_profiles:\n  p: { codex: { extra: { model_reasoning_effort: high, model_providers.gw.name: GW } } }\n")); err != nil {
		t.Fatalf("a valid extra: %v", err)
	}
}

// policy.delegate.defaultProfile names a profile the file defines.
func TestDefaultProfileMustExist(t *testing.T) {
	if _, err := Load(write(t, "policy: { delegate: { defaultProfile: gateway } }\n")); err == nil || !strings.Contains(err.Error(), "defaultProfile") || !strings.Contains(err.Error(), "gateway") {
		t.Fatalf("a defaultProfile without the profile: %v", err)
	}
	if _, err := Load(write(t, "agent_profiles: { gateway: { codex: { model: m } } }\npolicy: { delegate: { defaultProfile: gateway } }\n")); err != nil {
		t.Fatalf("a defined defaultProfile: %v", err)
	}
	if _, err := Load(write(t, "policy: { delegate: { defaultProfile: \"\" } }\n")); err != nil {
		t.Fatalf("an empty defaultProfile: %v", err)
	}
}

// No profile key carries a value: the decoder refuses an unknown key, so a
// value typed where a name belongs is an error before validation runs.
func TestProfileRefusesUnknownKeys(t *testing.T) {
	for _, body := range []string{
		"agent_profiles: { p: { codex: { model: m, api_key: sk-1 } } }\n",
		"agent_profiles: { p: { codex: { config: { model: m } } } }\n",
		"agent_profiles: { p: { codex: { provider: { id: a, base_url: https://x, token: sk-1 } } } }\n",
		"agent_profiles: { p: { codex: { model: m, reasoning_effort: high } } }\n",
	} {
		if _, err := Load(write(t, body)); err == nil {
			t.Errorf("accepted %q", body)
		}
	}
}
