package daemon

import (
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/secrets"
)

// The credential of an agent is whatever a delegate run would use: the
// vendor's own login, a provider's key or an API key in the environment.
// Detect is run in that environment, so doctor, agent.login and the card
// judge what a delegate would meet — not the vendor's login alone, which
// on a node whose codex talks to a third-party provider reads "Not logged
// in" over a node that runs as it is.
//
// The environment is built here, from three sources, an earlier one
// winning for a variable both name: the daemon's own environment, every
// profile's compiled env for the agent (secrets resolved; a profile that
// does not compile adds nothing — doctor names its missing secret
// separately), and the held secrets under the names the agent reads its
// credential from. The last is what makes `reeve secret set <name>` the
// whole fix for a provider's key: a secret named as the agent reads it
// needs no profile to name it, and flows to the run as to Detect.

// DetectEnv is the environment a delegate run of agent would get, for a
// daemon with these profiles and this secret store (either may be nil).
// It is what Detect runs in, wherever Detect is run: the daemon's and the
// prober's at start, which builds the first card.
func DetectEnv(profiles map[string]config.Profile, store secrets.Store, agent string, adapter agents.Adapter) agents.Env {
	env := agents.Env{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	for _, name := range slices.Sorted(maps.Keys(profiles)) {
		p := profiles[name]
		if !profileCovers(p, agent) {
			continue
		}
		if _, penv, werr := compileProfile(name, p, agent, store); werr == nil {
			for k, v := range penv {
				if env[k] == "" {
					env[k] = v
				}
			}
		}
	}
	PassHeldSecrets(store, adapter, env)
	return env
}

// PassHeldSecrets adds to env the held secrets under the names the adapter
// reads a credential from (agents.Keying), for a variable the environment
// does not have. Keys is asked with the process's environment under env,
// since what the agent reads may depend on its own configuration, which
// the environment names (CODEX_HOME).
func PassHeldSecrets(store secrets.Store, adapter agents.Adapter, env map[string]string) {
	keying, ok := adapter.(agents.Keying)
	if !ok || store == nil || env == nil {
		return
	}
	look := agents.Env{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			look[k] = v
		}
	}
	for k, v := range env {
		look[k] = v
	}
	for _, key := range keying.Keys(look) {
		// An empty value is no value: the store's goes under it.
		if env[key] != "" {
			continue
		}
		if v, err := store.Get(key); err == nil && v != "" {
			env[key] = v
		}
	}
}

// delegateEnv is the environment a delegate run of agent would get on this
// daemon.
func (s *Server) delegateEnv(agent string, adapter agents.Adapter) agents.Env {
	return DetectEnv(s.Profiles(), s.opt.Secrets, agent, adapter)
}

// secretMissingFix is the finding for an agent whose provider needs a key
// the environment does not have: the one command that supplies it, and the
// other place it can live, then what it is for.
func secretMissingFix(agent string, st agents.Status) string {
	return "reeve secret set " + st.EnvKey + ", or put " + st.EnvKey + " in the daemon's environment: " + agent + "'s provider " + st.Provider + " reads its key from it, and needs no ChatGPT login"
}

// agentNeedsNoLogin reports whether agent.login would be pointless or
// wrong for the status Detect answered, with the refusal's text: a missing
// key is fixed by the key, and a provider, an API key or a cloud provider
// that is the way in makes the vendor's login beside the point.
func agentNeedsNoLogin(agent string, st agents.Status) (string, bool) {
	switch {
	case st.Auth == agents.AuthSecretMissing:
		return agent + " needs " + st.EnvKey + ", not a login: " + st.Detail, true
	case st.Auth == agents.AuthConfigRefused:
		// The vendor refuses the node's configuration; the app-server a
		// login would start runs on the vendor's defaults, and a login
		// stored there changes nothing the owner configured.
		return agent + " cannot run as configured, and a login does not change that: " + st.Detail, true
	case st.Auth == agents.AuthReady && !st.ViaLogin && (st.Provider != "" || st.EnvKey != ""):
		// An adapter that said what the credential is; one that only said
		// ready (an ACP agent) keeps the job and its own finding.
		who := "a credential in the environment"
		if st.Provider != "" {
			who = "provider " + st.Provider
		}
		return agent + " talks to " + who + ", which needs no " + vendorLoginName(agent) + "; a delegate runs as it is", true
	}
	return "", false
}

// unusableText is the line a job's log and a verify outcome carry for an
// installed agent that cannot run as it is — the key it needs, the login
// it needs, or the configuration its vendor refuses — and unusableReason
// the fail reason: a credential gap is auth_required; a refused
// configuration is the agent's own state, as a missing one is.
func unusableText(agent string, st agents.Status) string {
	switch st.Auth {
	case agents.AuthConfigRefused:
		return agent + " cannot run as configured: " + st.Detail
	case agents.AuthSecretMissing:
		return agent + " needs " + st.EnvKey + ", not a login: " + st.Detail
	}
	return agent + " needs a login: " + st.Detail
}

func unusableReason(st agents.Status) string {
	if st.Auth == agents.AuthConfigRefused {
		return reasonAgent
	}
	return reasonAuth
}

// vendorLoginName is the vendor's own login, by hearsay: ChatGPT for
// codex, a Claude subscription for claude.
func vendorLoginName(agent string) string {
	if agent == agentClaude {
		return "Claude login"
	}
	return "ChatGPT login"
}
