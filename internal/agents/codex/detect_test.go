package codex

import (
	"context"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/agents"
)

// The zhipu config.toml a real node ran with: a third-party provider whose
// key the app-server reads from the environment, so the vendor's own login
// is beside the point (the config under testdata/ is the same text).
const zaiConfig = `model_provider = "zai"
model = "glm-5"

[model_providers.zai]
name = "Z.ai"
base_url = "https://open.bigmodel.cn/api/codex/v1"
env_key = "ZAI_API_KEY"
wire_api = "responses"
`

// probeEnv is the environment a test hands Detect: the process's own, plus
// an empty CODEX_HOME so the developer's real ~/.codex/config.toml never
// decides a test, and the extra entries.
func probeEnv(t *testing.T, extra map[string]string) agents.Env {
	t.Helper()
	env := agents.Env{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	if _, ok := extra["CODEX_HOME"]; !ok {
		env["CODEX_HOME"] = t.TempDir()
	}
	for k, v := range extra {
		env[k] = v
	}
	return env
}

// withConfig writes a config.toml into a fresh CODEX_HOME and answers the
// environment naming it.
func withConfig(t *testing.T, text string, extra map[string]string) agents.Env {
	t.Helper()
	home := t.TempDir()
	if err := os.WriteFile(home+string(os.PathSeparator)+"config.toml", []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if extra == nil {
		extra = map[string]string{}
	}
	extra["CODEX_HOME"] = home
	return probeEnv(t, extra)
}

// The bug this pins: a node whose codex talks to a third-party provider was
// reported as needing a ChatGPT login, because the only credential Detect
// read was `codex login status` — which answers "Not logged in" on such a
// node whatever the environment holds. The provider's key is the credential
// there, and `codex login status` is not consulted.
func TestDetectReadsAThirdPartyProviderAndItsKey(t *testing.T) {
	_ = stubbed(t, "")
	// The real CLI's answer on that node: not logged in, exit 1.
	t.Setenv("REEVE_CODEX_STUB_LOGIN", "1")

	env := withConfig(t, zaiConfig, map[string]string{"ZAI_API_KEY": "probe"})
	st, err := (Adapter{}).Detect(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Installed || st.Version != "0.144.6" || st.Auth != agents.AuthReady || st.Provider != "zai" || st.EnvKey != "ZAI_API_KEY" || st.Detail == "" {
		t.Fatalf("provider with its key: %+v", st)
	}

	// The same node without the key in the environment: not a login, a
	// missing secret, and the detail names the variable.
	env = withConfig(t, zaiConfig, nil)
	st, err = (Adapter{}).Detect(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if st.Auth != agents.AuthSecretMissing || st.Provider != "zai" || st.EnvKey != "ZAI_API_KEY" || !strings.Contains(st.Detail, "ZAI_API_KEY") {
		t.Fatalf("provider without its key: %+v", st)
	}

	// The key is also read from a profile the daemon compiled into the
	// environment; the empty value is no key.
	env = withConfig(t, zaiConfig, map[string]string{"ZAI_API_KEY": ""})
	if st, _ = (Adapter{}).Detect(context.Background(), env); st.Auth != agents.AuthSecretMissing {
		t.Fatalf("empty key: %+v", st)
	}
}

// A provider with no env_key needs no credential at all: an OpenAI-compatible
// endpoint that takes none.
func TestDetectIsReadyForAProviderThatNeedsNoKey(t *testing.T) {
	_ = stubbed(t, "")
	t.Setenv("REEVE_CODEX_STUB_LOGIN", "1")
	env := withConfig(t, "model_provider = \"local\"\n\n[model_providers.local]\nname = \"Local\"\nbase_url = \"http://127.0.0.1:8080/v1\"\n", nil)
	st, err := (Adapter{}).Detect(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if st.Auth != agents.AuthReady || st.Provider != "local" || st.EnvKey != "" {
		t.Fatalf("provider without env_key: %+v", st)
	}
}

// The hazard this pins, probed on codex-cli 0.179.0: a config.toml with one
// line the vendor no longer takes — a leftover table with `wire_api =
// "chat"`, removed in 0.95.0 — is refused by every command that loads it,
// while the app-server itself only logs "Invalid configuration; using
// defaults" and starts on the vendor's defaults. A delegate would run
// against the wrong provider, or none, over a node Detect would otherwise
// have called ready: the provider it names is defined and its key is in
// the environment. The vendor's own load of the file decides, and its
// text is the detail, on one line.
func TestDetectReportsAConfigTheVendorRefuses(t *testing.T) {
	_ = stubbed(t, "")
	// What `codex login status` printed on that node, before its login answer.
	t.Setenv("REEVE_CODEX_STUB_CONFIG_ERROR", "`wire_api = \"chat\"` is no longer supported.")

	env := withConfig(t, zaiConfig+"\n[model_providers.old]\nname = \"old\"\nbase_url = \"https://x.test/v1\"\nwire_api = \"chat\"\n", map[string]string{"ZAI_API_KEY": "probe"})
	st, err := (Adapter{}).Detect(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if st.Auth != agents.AuthConfigRefused || st.Provider != "zai" || st.EnvKey != "" || st.ViaLogin {
		t.Fatalf("refused config: %+v", st)
	}
	for _, want := range []string{"config.toml", "`wire_api = \"chat\"` is no longer supported.", "How to fix:", "discussions/7782"} {
		if !strings.Contains(st.Detail, want) {
			t.Errorf("detail lacks %q: %q", want, st.Detail)
		}
	}
	if strings.Contains(st.Detail, "\n") {
		t.Errorf("detail is not one line: %q", st.Detail)
	}

	// A provider the file names and defines nowhere is the same refusal
	// in the vendor's words — not reeve's guess at them.
	t.Setenv("REEVE_CODEX_STUB_CONFIG_ERROR", "Model provider `ghost` not found")
	env = withConfig(t, "model_provider = \"ghost\"\n", nil)
	if st, _ = (Adapter{}).Detect(context.Background(), env); st.Auth != agents.AuthConfigRefused || st.Provider != "ghost" || !strings.Contains(st.Detail, "Model provider `ghost` not found") {
		t.Fatalf("undefined provider: %+v", st)
	}
}

// A provider codex builds in — ollama, lmstudio — has no table in the
// file, and the vendor loads the config and runs with it. The file's
// silence is not a refusal; the vendor's own answer is the verdict.
func TestDetectLetsTheVendorVouchForABuiltInProvider(t *testing.T) {
	_ = stubbed(t, "")
	t.Setenv("REEVE_CODEX_STUB_LOGIN", "1")
	env := withConfig(t, "model_provider = \"ollama\"\n", nil)
	st, err := (Adapter{}).Detect(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if st.Auth != agents.AuthReady || st.Provider != "ollama" || st.EnvKey != "" {
		t.Fatalf("built-in provider: %+v", st)
	}
}

// The OpenAI API key user: no ChatGPT login, OPENAI_API_KEY in the
// environment codex reads at request time. Not a login either.
func TestDetectCountsAnAPIKeyInTheEnvironment(t *testing.T) {
	_ = stubbed(t, "")
	t.Setenv("REEVE_CODEX_STUB_LOGIN", "1")
	env := probeEnv(t, map[string]string{"OPENAI_API_KEY": "probe", "ZAI_API_KEY": ""})
	st, err := (Adapter{}).Detect(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if st.Auth != agents.AuthReady || st.Provider != "openai" || st.EnvKey != "OPENAI_API_KEY" || !strings.Contains(st.Detail, "OPENAI_API_KEY") {
		t.Fatalf("API key in the environment: %+v", st)
	}
	// Without it, the login is the way, as before.
	env = probeEnv(t, nil)
	if st, _ = (Adapter{}).Detect(context.Background(), env); st.Auth != agents.AuthLoginRequired || st.Provider != "openai" || st.EnvKey != "" {
		t.Fatalf("no key, no login: %+v", st)
	}
	// A login answers ready before the key is looked at.
	t.Setenv("REEVE_CODEX_STUB_LOGIN", "0")
	if st, _ = (Adapter{}).Detect(context.Background(), probeEnv(t, nil)); st.Auth != agents.AuthReady || st.EnvKey != "" {
		t.Fatalf("logged in: %+v", st)
	}
}

// The home is CODEX_HOME when the environment names it, and ~/.codex
// otherwise, as the vendor resolves it.
func TestDetectFindsTheConfigWhereCodexDoes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("HOME is not how the vendor resolves its home on Windows; the daemon's environment names CODEX_HOME")
	}
	_ = stubbed(t, "")
	t.Setenv("REEVE_CODEX_STUB_LOGIN", "1")
	home := t.TempDir()
	if err := os.MkdirAll(home+string(os.PathSeparator)+".codex", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(home+string(os.PathSeparator)+".codex"+string(os.PathSeparator)+"config.toml", []byte(zaiConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	env := probeEnv(t, map[string]string{"HOME": home, "CODEX_HOME": "", "ZAI_API_KEY": "probe"})
	st, err := (Adapter{}).Detect(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if st.Auth != agents.AuthReady || st.Provider != "zai" {
		t.Fatalf("~/.codex/config.toml: %+v", st)
	}
}

// Keys are the names a held secret may be passed under without a profile
// naming it: OPENAI_API_KEY, and the provider the config names.
func TestKeysNameTheProviderKey(t *testing.T) {
	env := withConfig(t, zaiConfig, nil)
	if got, want := (Adapter{}).Keys(env), []string{"OPENAI_API_KEY", "ZAI_API_KEY"}; strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("Keys = %v, want %v", got, want)
	}
	env = probeEnv(t, nil)
	if got, want := (Adapter{}).Keys(env), []string{"OPENAI_API_KEY"}; len(got) != 1 || got[0] != want[0] {
		t.Fatalf("Keys with the vendor's provider = %v, want %v", got, want)
	}
}

// readProviderConfig reads the two facts of codex's TOML Detect needs and
// no more: the top-level model_provider, and the env_key of the table it
// names. A line it cannot read is skipped, not an error — codex validates
// the file itself when it starts. defined is false only for a provider the
// file names and does not define: a config codex refuses to start with.
func TestProviderConfigReadsTheTwoFacts(t *testing.T) {
	cases := []struct {
		name, text, provider, envKey string
		defined                      bool
	}{
		{"empty", "", "openai", "", true},
		{"the vendor's own", "model_provider = \"openai\"\n", "openai", "", true},
		{"third party", zaiConfig, "zai", "ZAI_API_KEY", true},
		{"quoted table name", "model_provider = \"z.ai\"\n\n[model_providers.\"z.ai\"]\nenv_key = \"ZAI_KEY\"\n", "z.ai", "ZAI_KEY", true},
		{"single quotes", "model_provider = 'zai'\nmodel = 'x'\n", "zai", "", false},
		{"dotted key", "model_providers.zai.env_key = \"ZAI_API_KEY\"\nmodel_provider = \"zai\"\n", "zai", "ZAI_API_KEY", true},
		{"a table before the key is not top level", "[profiles.x]\nmodel_provider = \"zai\"\n", "openai", "", true},
		{"a later table keeps the key", "model_provider = \"zai\"\n[model_providers.zai]\nname = \"Z\"\nenv_key = \"ZAI_API_KEY\"\n[profiles.p]\nmodel = \"m\"\n", "zai", "ZAI_API_KEY", true},
		{"comment and spaces", "  # who\n  model_provider = \"zai\"   # why\n", "zai", "", false},
		{"env_key in another table", "model_provider = \"zai\"\n[model_providers.other]\nenv_key = \"OTHER\"\n", "zai", "", false},
		{"multi-line strings are not read", "model_provider = \"\"\"\nzai\"\"\"\n", "openai", "", true},
		{"a multi-line string's lines are not keys", "instructions = \"\"\"\nmodel_provider = \"zai\"\n\"\"\"\n", "openai", "", true},
		{"escaped basic string", "model_provider = \"z\\u0061i\"\n[model_providers.zai]\nenv_key = \"ZAI_API_KEY\"\n", "zai", "ZAI_API_KEY", true},
	}
	for _, c := range cases {
		pc := readProviderConfig(strings.NewReader(c.text), "openai")
		if pc.provider != c.provider || pc.envKey != c.envKey || pc.defined != c.defined {
			t.Errorf("%s: got {provider %q envKey %q defined %v}, want {%q %q %v}", c.name, pc.provider, pc.envKey, pc.defined, c.provider, c.envKey, c.defined)
		}
	}
}
