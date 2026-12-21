package codex

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/EdwardShen125/reeve/internal/agents"
)

// The codex-cli versions the adapter speaks to. MinVersion is the floor:
// the app-server protocol the adapter drives (thread/start, turn/start,
// the item approval requests) is as the schema under schema/ spells it
// from there. There is no ceiling. A version with a newer minor than
// VerifiedVersion is used with a note: the approval requests are read
// strictly — a method the adapter does not know, or params that do not
// decode, is a protocol error that ends the turn and approves nothing
// (adapter.go, buildApproval) — which is the guard a ceiling stood in
// for, and 0.144.6 → 0.179.0 changed nothing the adapter reads (every
// difference in the schema is additive; schema/README.md).
const (
	MinVersion      = "0.144.0"
	VerifiedVersion = "0.179.0" // the newest the schema bundle was generated from
)

// Detect never starts a turn: it reads the user's config.toml, then runs
// the vendor's own version and login commands in env — the environment a
// delegate run would get — each bounded by ctx. The credential question
// is answered the way codex answers it at request time, not the way
// `codex login status` does: that command reads auth.json alone, and so
// answers "Not logged in" on a node whose model_provider is a third
// party's with its key in the environment, and on one with only
// OPENAI_API_KEY set — nodes where a delegate runs as it is. It runs on
// every node all the same, for what else it does: it loads the config.toml
// a delegate's app-server loads, and says when the vendor refuses it —
// which the app-server itself does not, it logs "Invalid configuration;
// using defaults" and starts on the vendor's defaults, not the owner's
// provider.
func (a Adapter) Detect(ctx context.Context, env agents.Env) (agents.Status, error) {
	out, err := a.run(ctx, env, "--version")
	if err != nil {
		if ctx.Err() != nil {
			return agents.Status{}, ctx.Err()
		}
		// Not installed, or not runnable; the reason is the detail.
		return agents.Status{Auth: agents.AuthUnknown, Detail: "codex: " + err.Error()}, nil
	}
	ver, ok := parseVersion(out)
	if !ok {
		return agents.Status{Auth: agents.AuthUnknown, Detail: fmt.Sprintf("codex --version printed %q, not codex-cli X.Y.Z", strings.TrimSpace(out))}, nil
	}
	if !supported(ver) {
		return agents.Status{
			Version: ver,
			Auth:    agents.AuthUnknown,
			Detail:  fmt.Sprintf("codex-cli %s is older than the app-server protocol the adapter speaks (>= %s); upgrade codex", ver, MinVersion),
		}, nil
	}
	st := agents.Status{Installed: true, Version: ver, Auth: agents.AuthUnknown, Provider: openaiProvider}
	if newerMinor(ver, VerifiedVersion) {
		st.Note = fmt.Sprintf("codex-cli %s is newer than the adapter's verified %s; delegate runs and reads approval requests strictly, and one of an unknown shape ends the turn", ver, VerifiedVersion)
	}
	pc := a.providerConfig(env)
	st.Provider = pc.provider
	out, err = a.run(ctx, env, "login", "status")
	if ctx.Err() != nil {
		return agents.Status{}, ctx.Err()
	}
	if refused, text := configRefused(out); refused {
		// The vendor refuses the config — a line it no longer takes, a
		// provider it cannot find; a delegate's app-server would start on
		// the vendor's defaults and run against the wrong provider, or
		// none. The vendor's own text names the line. Whether the file
		// defines the provider is the vendor's to say too: it builds some
		// in (ollama, lmstudio), which no table in the file names.
		st.Auth = agents.AuthConfigRefused
		st.Detail = text
		return st, nil
	}
	if pc.provider != openaiProvider {
		// The vendor's login is beside the point here: the provider's
		// key, read from the environment at request time, is the
		// credential, and a provider with no env_key needs none.
		st.EnvKey = pc.envKey
		switch {
		case pc.envKey == "":
			st.Auth = agents.AuthReady
			st.Detail = "provider " + pc.provider + ", which needs no key"
		case env[pc.envKey] != "":
			st.Auth = agents.AuthReady
			st.Detail = "provider " + pc.provider + "; its key is in " + pc.envKey
		default:
			st.Auth = agents.AuthSecretMissing
			st.Detail = "provider " + pc.provider + " reads its key from " + pc.envKey + ", which the environment does not have; reeve secret set " + pc.envKey + ", or the variable in the daemon's environment"
		}
		return st, nil
	}
	text := strings.TrimSpace(out)
	switch {
	case err == nil:
		// Logged in, or an API key in auth.json: either is a credential
		// the vendor's own storage holds, and the line itself is not
		// repeated — it may hold a key prefix.
		st.Auth, st.ViaLogin = agents.AuthReady, true
	case env["OPENAI_API_KEY"] != "":
		// Codex reads OPENAI_API_KEY at request time when auth.json holds
		// nothing; `login status` does not look at the environment.
		st.Auth = agents.AuthReady
		st.EnvKey = "OPENAI_API_KEY"
		st.Detail = "OPENAI_API_KEY in the environment"
	case exitStatus(err) >= 0:
		st.Auth = agents.AuthLoginRequired
		if text == "" {
			text = "run `codex login`"
		}
		st.Detail = text
	default:
		st.Detail = "codex login status: " + err.Error()
	}
	return st, nil
}

// configRefused reads `codex login status`'s output for a config.toml the
// vendor refuses to load, which it reports before it answers the login
// question ("Error loading configuration: <file>:<line>:<col>: ..." on
// 0.179.0, "Error loading config.toml: ..." before), and answers the
// vendor's text as one line: the error, its fix, where to read more.
func configRefused(out string) (bool, string) {
	lines := strings.Split(out, "\n")
	if len(lines) == 0 || !strings.HasPrefix(strings.TrimSpace(lines[0]), "Error loading config") {
		return false, ""
	}
	var keep []string
	for _, l := range lines {
		if l = strings.TrimSpace(l); l != "" {
			keep = append(keep, l)
		}
	}
	return true, strings.Join(keep, " ")
}

// run runs one short codex command to completion in env, with ctx as its
// ceiling, and returns its combined output.
func (a Adapter) run(ctx context.Context, env agents.Env, args ...string) (string, error) {
	// #nosec G204 -- the binary is the adapter's own name and the args are the vendor's fixed version and login commands.
	cmd := exec.CommandContext(ctx, a.binary(), args...)
	cmd.Env = env.List()
	k, err := prepare(cmd)
	if err != nil {
		return "", err
	}
	cmd.Cancel = k.kill
	out, err := cmd.CombinedOutput()
	if k.cmd.Process != nil {
		k.close()
	}
	return string(out), err
}

// exitStatus answers the exit code of an exited process, or -1 when err
// is not a process exit.
func exitStatus(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

var versionRe = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)`)

// parseVersion reads `codex-cli X.Y.Z` and answers "X.Y.Z".
func parseVersion(out string) (string, bool) {
	for _, line := range strings.Split(out, "\n") {
		for _, f := range strings.Fields(line) {
			if v, ok := semver(f); ok {
				return v, true
			}
		}
	}
	return "", false
}

// semver normalizes X.Y.Z (optionally prefixed with v and followed by a
// pre-release or build suffix) to "X.Y.Z".
func semver(s string) (string, bool) {
	m := versionRe.FindStringSubmatch(s)
	if m == nil {
		return "", false
	}
	parts := make([]int, 3)
	for i := range parts {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return "", false
		}
		parts[i] = n
	}
	return fmt.Sprintf("%d.%d.%d", parts[0], parts[1], parts[2]), true
}

func compareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := range pa {
		x, _ := strconv.Atoi(pa[i])
		y, _ := strconv.Atoi(pb[i])
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// supported reports whether X.Y.Z is at or above MinVersion: the only
// refusal. Older versions predate the protocol the adapter speaks.
func supported(v string) bool {
	return compareVersions(v, MinVersion) >= 0
}

// newerMinor reports whether v's major.minor is newer than verified's: a
// newer patch of the verified minor speaks the same protocol, a newer
// minor is used with a note.
func newerMinor(v, verified string) bool {
	pv, ps := strings.Split(v, "."), strings.Split(verified, ".")
	for i := 0; i < 2 && i < len(pv) && i < len(ps); i++ {
		x, _ := strconv.Atoi(pv[i])
		y, _ := strconv.Atoi(ps[i])
		if x != y {
			return x > y
		}
	}
	return false
}
