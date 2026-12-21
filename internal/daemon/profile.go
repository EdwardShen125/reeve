package daemon

import (
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/secrets"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// A profile (PROTOCOL section 8.6) is a named set of runtime overrides the
// target keeps in reeve.yaml (agent_profiles). compileProfile turns one into
// what an agents.Session carries for one agent, at reeve.delegate time and
// before any job exists: Codex gets `-c key=value` arguments and the secret
// its provider names in its environment; Claude Code gets environment
// variables. The vendor's own configuration files are never written, and a
// value never leaves the daemon's memory for the child's environment: the
// plan carries the profile's name, nothing logs Args or Env, and every error
// here names a secret and never its value.
//
// Verified read-only on the installed Codex 0.144.6 (`codex app-server
// --help`): `-c, --config <key=value>` is app-server's own option, so the
// pairs go after the subcommand, which is where the adapter appends
// Session.Args (`codex app-server <args>`); a dotted key overrides a nested
// value and the value is parsed as TOML, falling back to the raw string (so
// `-c model=gpt-6.1-sol` is the string, and an extra may carry a TOML value
// such as a list). `--profile` is not an app-server option (`codex
// app-server --profile x` answers "unexpected argument '--profile' found"):
// it is the top-level `-p, --profile <CONFIG_PROFILE_V2>`, which layers
// $CODEX_HOME/<name>.config.toml over the base config and must precede the
// subcommand, where the adapter's seam cannot reach, so the compiler emits
// no `--profile`.

// The agents a profile's sections are written for, as a delegate plan
// names them.
const (
	agentCodex  = "codex"
	agentClaude = "claude"
)

// compiledProfile is a profile as compiled for one agent: the Args and Env
// of an agents.Session. Env holds secret values: it is handed to the
// adapter and never logged, stored or printed.
type compiledProfile struct {
	args []string
	env  map[string]string
}

// profileCovers reports whether p has a section for the agent.
func profileCovers(p config.Profile, agent string) bool {
	return agent == agentCodex && p.Codex != nil || agent == agentClaude && p.Claude != nil
}

// compileProfile compiles the profile name for agent. A profile without a
// section for the agent is invalid_params ("profile %s has no %s section"),
// and so is a secret it names that this target does not hold ("profile %s
// needs secret %s, which is not set on this target", by name; a daemon with
// no secret store holds none). A store that cannot be read is internal_error.
// Claude Code never gets args: its overrides are environment only.
func compileProfile(name string, p config.Profile, agent string, store secrets.Store) ([]string, map[string]string, *wire.Error) {
	switch {
	case agent == agentCodex && p.Codex != nil:
		return compileCodex(name, p.Codex, store)
	case agent == agentClaude && p.Claude != nil:
		return compileClaude(name, p.Claude, store)
	}
	return nil, nil, noSection(name, agent)
}

// compileCodex is the codex section as `-c key=value` pairs: the model, the
// provider as an inline model_providers.<id> table (model_provider selects
// it; wire_api responses when the config left it out, as the config's own
// validation fills it — the one protocol codex speaks, `chat` being
// removed in 0.95.0), then the extras in key order (model_reasoning_effort
// and the like travel there). A provider's env_key is passed through by
// name and its value put in the environment, which is where Codex reads it.
func compileCodex(name string, p *config.CodexProfile, store secrets.Store) ([]string, map[string]string, *wire.Error) {
	var args []string
	env := map[string]string{}
	add := func(kv string) { args = append(args, "-c", kv) }
	if p.Model != "" {
		add("model=" + p.Model)
	}
	if pr := p.Provider; pr != nil {
		if pr.ID == "" || pr.BaseURL == "" {
			return nil, nil, invalidParam("profile", "profile %s: provider needs id and base_url", name)
		}
		wireAPI := pr.WireAPI
		if wireAPI == "" {
			wireAPI = "responses"
		}
		if wireAPI != "responses" {
			return nil, nil, invalidParam("profile", "profile %s: provider wire_api %q is not responses; codex removed \"chat\" in 0.95.0", name, wireAPI)
		}
		add("model_provider=" + pr.ID)
		add("model_providers." + pr.ID + ".name=" + pr.ID)
		add("model_providers." + pr.ID + ".base_url=" + pr.BaseURL)
		add("model_providers." + pr.ID + ".wire_api=" + wireAPI)
		if pr.EnvKey != "" {
			add("model_providers." + pr.ID + ".env_key=" + pr.EnvKey)
			v, werr := secretFor(name, pr.EnvKey, store)
			if werr != nil {
				return nil, nil, werr
			}
			env[pr.EnvKey] = v
		}
	}
	for _, k := range slices.Sorted(maps.Keys(p.Extra)) {
		add(k + "=" + p.Extra[k])
	}
	return args, env, nil
}

// compileClaude is the claude section as environment: the model as
// ANTHROPIC_MODEL, every env entry as written, and every `NAME_FROM` entry
// resolved from the store into NAME. A `_FROM` entry wins over a literal of
// the same name, whichever way the YAML lists them.
func compileClaude(name string, p *config.ClaudeProfile, store secrets.Store) ([]string, map[string]string, *wire.Error) {
	env := map[string]string{}
	if p.Model != "" {
		env["ANTHROPIC_MODEL"] = p.Model
	}
	for _, k := range slices.Sorted(maps.Keys(p.Env)) {
		if base, ok := strings.CutSuffix(k, "_FROM"); ok {
			if base == "" {
				return nil, nil, invalidParam("profile", "profile %s: env _FROM names no variable", name)
			}
			v, werr := secretFor(name, p.Env[k], store)
			if werr != nil {
				return nil, nil, werr
			}
			env[base] = v
			continue
		}
		env[k] = p.Env[k]
	}
	return nil, env, nil
}

// secretFor reads the secret the profile names: invalid_params naming it
// when this target holds no value, internal_error when the store cannot be
// read. The errors carry the name only.
func secretFor(name, secret string, store secrets.Store) (string, *wire.Error) {
	if store == nil {
		return "", needsSecret(name, secret)
	}
	v, err := store.Get(secret)
	switch {
	case errors.Is(err, secrets.ErrNoSuchSecret):
		return "", needsSecret(name, secret)
	case err != nil:
		return "", wire.Errf(wire.CodeInternalError, "internal_error", "profile %s: secret %s could not be read: %v", name, secret, err)
	case v == "":
		return "", needsSecret(name, secret)
	}
	return v, nil
}

// noSection is the refusal for a profile that does not cover the agent.
func noSection(name, agent string) *wire.Error {
	return invalidParam("profile", "profile %s has no %s section", name, agent)
}

// needsSecret is the refusal for a secret the profile names that this
// target does not hold: the name, never a value.
func needsSecret(name, secret string) *wire.Error {
	return invalidParam("profile", "profile %s needs secret %s, which is not set on this target", name, secret)
}

// agentDefault is the machine default (PROTOCOL section 8.6): the profile
// agent.configure switched this machine to, kept by a later milestone in
// <data home>/agent_default.json as {"profile": name}. It is read on each
// use, since the switch is written after a verified call and the daemon
// does not restart for it. "" when there is none, when there is no data
// root, or when it cannot be read; that is logged once. The name is all
// the file holds, so the log carries a name and nothing else.
func (s *Server) agentDefault() string {
	if s.opt.Home == "" {
		return ""
	}
	path := filepath.Join(s.dataHome(), agentDefaultFile)
	// #nosec G304 -- the daemon's own file under the data root.
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	if err != nil {
		s.noteOnce("agent default", "the machine default could not be read", "file", path, "err", err.Error())
		return ""
	}
	var d struct {
		Profile string `json:"profile"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		s.noteOnce("agent default", "the machine default does not parse", "file", path)
		return ""
	}
	return d.Profile
}

// noteOnce logs msg once per key: a condition met on every use (a machine
// default naming a profile that is gone) is one line in the log, not one
// per call.
func (s *Server) noteOnce(key, msg string, args ...any) {
	if _, loaded := s.notes.LoadOrStore(key, struct{}{}); loaded {
		return
	}
	s.opt.Log.Warn(msg, args...)
}
