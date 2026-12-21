package daemon

import (
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/secrets"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// failingSecrets is a store that cannot be read at all.
type failingSecrets struct{ err error }

func (f failingSecrets) Get(string) (string, error) { return "", f.err }

func (failingSecrets) Set(string, string) error { return nil }

func (failingSecrets) Delete(string) error { return nil }

func (failingSecrets) Names() ([]string, error) { return nil, nil }

// compileProfile case by case: what each section becomes and in what order,
// the wire_api default, a _FROM entry over a literal of the same name, and
// every refusal, which names a secret and never a value.
func TestCompileProfile(t *testing.T) {
	provider := func(id, url, key, wireAPI string) *config.Provider {
		return &config.Provider{ID: id, BaseURL: url, EnvKey: key, WireAPI: wireAPI}
	}
	holdsOther := memSecrets{"OTHER": secretSentinel}
	cases := []struct {
		name, agent string
		p           config.Profile
		store       secrets.Store
		args        []string
		env         map[string]string
		code        int
		reason, has string
	}{
		{
			name: "codex model only", agent: "codex", store: memSecrets{},
			p:    config.Profile{Codex: &config.CodexProfile{Model: "m"}},
			args: []string{"-c", "model=m"}, env: map[string]string{},
		},
		{
			name: "codex provider, wire_api responses by default", agent: "codex", store: memSecrets{"K": secretSentinel},
			p:    config.Profile{Codex: &config.CodexProfile{Provider: provider("gw", "https://x.test", "K", "")}},
			args: []string{"-c", "model_provider=gw", "-c", "model_providers.gw.name=gw", "-c", "model_providers.gw.base_url=https://x.test", "-c", "model_providers.gw.wire_api=responses", "-c", "model_providers.gw.env_key=K"},
			env:  map[string]string{"K": secretSentinel},
		},
		{
			name: "codex provider, responses named, no secret", agent: "codex", store: nil,
			p:    config.Profile{Codex: &config.CodexProfile{Provider: provider("gw", "https://x.test", "", "responses")}},
			args: []string{"-c", "model_provider=gw", "-c", "model_providers.gw.name=gw", "-c", "model_providers.gw.base_url=https://x.test", "-c", "model_providers.gw.wire_api=responses"},
			env:  map[string]string{},
		},
		{
			name: "codex extras in key order", agent: "codex", store: memSecrets{},
			p:    config.Profile{Codex: &config.CodexProfile{Model: "m", Extra: map[string]string{"b.y": "2", "a.z": "1", "features.x": "true"}}},
			args: []string{"-c", "model=m", "-c", "a.z=1", "-c", "b.y=2", "-c", "features.x=true"},
			env:  map[string]string{},
		},
		{
			name: "codex wire_api other", agent: "codex", store: memSecrets{},
			p:    config.Profile{Codex: &config.CodexProfile{Provider: provider("gw", "https://x.test", "", "grpc")}},
			code: wire.CodeInvalidParams, reason: "invalid_params", has: `profile gw: provider wire_api "grpc" is not responses; codex removed "chat" in 0.95.0`,
		},
		{
			// The value the tutorials still carry; codex 0.95.0 removed it
			// and refuses the config over it, so no delegate could run it.
			name: "codex wire_api chat", agent: "codex", store: memSecrets{},
			p:    config.Profile{Codex: &config.CodexProfile{Provider: provider("gw", "https://x.test", "", "chat")}},
			code: wire.CodeInvalidParams, reason: "invalid_params", has: `profile gw: provider wire_api "chat" is not responses; codex removed "chat" in 0.95.0`,
		},
		{
			name: "codex provider without base_url", agent: "codex", store: memSecrets{},
			p:    config.Profile{Codex: &config.CodexProfile{Provider: provider("gw", "", "", "")}},
			code: wire.CodeInvalidParams, reason: "invalid_params", has: "profile gw: provider needs id and base_url",
		},
		{
			name: "codex env_key not set", agent: "codex", store: holdsOther,
			p:    config.Profile{Codex: &config.CodexProfile{Provider: provider("gw", "https://x.test", "K", "")}},
			code: wire.CodeInvalidParams, reason: "invalid_params", has: "profile gw needs secret K, which is not set on this target",
		},
		{
			name: "codex no store", agent: "codex", store: nil,
			p:    config.Profile{Codex: &config.CodexProfile{Provider: provider("gw", "https://x.test", "K", "")}},
			code: wire.CodeInvalidParams, reason: "invalid_params", has: "profile gw needs secret K, which is not set on this target",
		},
		{
			name: "codex store unreadable", agent: "codex", store: failingSecrets{err: errors.New("keychain locked")},
			p:    config.Profile{Codex: &config.CodexProfile{Provider: provider("gw", "https://x.test", "K", "")}},
			code: wire.CodeInternalError, reason: "internal_error", has: "profile gw: secret K could not be read: keychain locked",
		},
		{
			name: "claude", agent: "claude", store: memSecrets{"K": secretSentinel},
			p:   config.Profile{Claude: &config.ClaudeProfile{Model: "c", Env: map[string]string{"ANTHROPIC_API_KEY": "literal", "ANTHROPIC_AUTH_TOKEN_FROM": "K", "ANTHROPIC_BASE_URL": "https://x.test"}}},
			env: map[string]string{"ANTHROPIC_MODEL": "c", "ANTHROPIC_API_KEY": "literal", "ANTHROPIC_AUTH_TOKEN": secretSentinel, "ANTHROPIC_BASE_URL": "https://x.test"},
		},
		{
			name: "claude _FROM over a literal of the same name", agent: "claude", store: memSecrets{"K": secretSentinel},
			p:   config.Profile{Claude: &config.ClaudeProfile{Env: map[string]string{"ANTHROPIC_AUTH_TOKEN": "stale", "ANTHROPIC_AUTH_TOKEN_FROM": "K"}}},
			env: map[string]string{"ANTHROPIC_AUTH_TOKEN": secretSentinel},
		},
		{
			name: "claude secret not set", agent: "claude", store: holdsOther,
			p:    config.Profile{Claude: &config.ClaudeProfile{Env: map[string]string{"ANTHROPIC_API_KEY_FROM": "K"}}},
			code: wire.CodeInvalidParams, reason: "invalid_params", has: "profile gw needs secret K, which is not set on this target",
		},
		{
			name: "claude _FROM names no variable", agent: "claude", store: memSecrets{"K": secretSentinel},
			p:    config.Profile{Claude: &config.ClaudeProfile{Env: map[string]string{"_FROM": "K"}}},
			code: wire.CodeInvalidParams, reason: "invalid_params", has: "profile gw: env _FROM names no variable",
		},
		{
			name: "no codex section", agent: "codex", store: memSecrets{"K": secretSentinel},
			p:    config.Profile{Claude: gatewayProfile().Claude},
			code: wire.CodeInvalidParams, reason: "invalid_params", has: "profile gw has no codex section",
		},
		{
			name: "no claude section", agent: "claude", store: memSecrets{"K": secretSentinel},
			p:    config.Profile{Codex: gatewayProfile().Codex},
			code: wire.CodeInvalidParams, reason: "invalid_params", has: "profile gw has no claude section",
		},
		{
			name: "another agent", agent: "fake", store: memSecrets{"K": secretSentinel},
			p:    gatewayProfile(),
			code: wire.CodeInvalidParams, reason: "invalid_params", has: "profile gw has no fake section",
		},
	}
	for _, c := range cases {
		args, env, err := compileProfile("gw", c.p, c.agent, c.store)
		if c.code == 0 {
			if err != nil {
				t.Fatalf("%s: %+v", c.name, err)
			}
			if strings.Join(args, " ") != strings.Join(c.args, " ") {
				t.Fatalf("%s: args %q", c.name, args)
			}
			if !maps.Equal(env, c.env) {
				t.Fatalf("%s: env keys %v", c.name, envKeys(env))
			}
			continue
		}
		if err == nil || err.Code != c.code || err.Data.Reason != c.reason || !strings.Contains(err.Message, c.has) || strings.Contains(err.Message, secretSentinel) {
			t.Fatalf("%s: %+v", c.name, err)
		}
		if c.reason == "invalid_params" && err.Data.Detail != "profile" {
			t.Fatalf("%s: detail %q", c.name, err.Data.Detail)
		}
	}
}
