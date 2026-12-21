package claude

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/EdwardShen125/reeve/internal/agents"
)

// The Claude Code versions the stream-json shapes and the prompt tool wire
// were verified against (README.md). MinVersion is the floor; there is no
// ceiling. A version with a newer minor than VerifiedVersion is used with
// a note: the permission prompts come through reeve's own bridge tool, an
// outcome that is not approval denies, and a line that is not a
// stream-json message ends the turn (adapter.go) — the guard a ceiling
// stood in for.
const (
	MinVersion      = "2.1.0"
	VerifiedVersion = "2.1.296" // the version a real delegate job ran on
)

// Detect never starts a turn: it runs the vendor's own version and auth
// status commands in env — the environment a delegate run would get —
// each bounded by ctx. The credential question is the vendor's to answer:
// `claude auth status` reads its settings.json and its environment, and
// knows an API key, a gateway's auth token or a cloud provider there is a
// login. It only sees what a delegate would see when it runs in env, the
// profile's variables and the held secrets included.
func (a Adapter) Detect(ctx context.Context, env agents.Env) (agents.Status, error) {
	out, err := a.run(ctx, env, "--version")
	if err != nil {
		if ctx.Err() != nil {
			return agents.Status{}, ctx.Err()
		}
		// Not installed, or not runnable; the reason is the detail.
		return agents.Status{Auth: agents.AuthUnknown, Detail: AdapterName + ": " + err.Error()}, nil
	}
	ver, ok := parseVersion(out)
	if !ok {
		return agents.Status{Auth: agents.AuthUnknown, Detail: fmt.Sprintf("claude --version printed %q, not X.Y.Z (Claude Code)", strings.TrimSpace(out))}, nil
	}
	if !supported(ver) {
		return agents.Status{
			Version: ver,
			Auth:    agents.AuthUnknown,
			Detail:  fmt.Sprintf("Claude Code %s is older than the stream-json output and the prompt tool the adapter speaks (>= %s); upgrade claude", ver, MinVersion),
		}, nil
	}
	st := agents.Status{Installed: true, Version: ver, Auth: agents.AuthUnknown}
	if newerMinor(ver, VerifiedVersion) {
		st.Note = fmt.Sprintf("Claude Code %s is newer than the adapter's verified %s; delegate runs, and a permission prompt or message the adapter cannot read is denied or ends the turn", ver, VerifiedVersion)
	}
	// `claude auth status --json` exits 0 whether or not it is logged in;
	// the answer is its loggedIn field.
	out, err = a.run(ctx, env, "auth", "status", "--json")
	if ctx.Err() != nil {
		return agents.Status{}, ctx.Err()
	}
	var auth authStatus
	// The JSON is trusted whatever the exit code: Claude Code 2.1 answers
	// a logged-out `auth status --json` with {loggedIn:false} and exit 1,
	// and an exit code alone would read as "cannot tell".
	jerr := json.Unmarshal([]byte(out), &auth)
	switch {
	case jerr == nil && auth.LoggedIn:
		st.Auth = agents.AuthReady
		st.Provider = auth.APIProvider
		if auth.AuthMethod != "" {
			st.Detail = "logged in via " + auth.AuthMethod
		}
		// Which variable the credential came from, when one of the three
		// is in the environment: the name a held secret would be under.
		// The vendor's login is the way in only when none of that is: it
		// reports a gateway's auth token as oauth_token, the method a
		// subscription's token has, so the environment decides.
		for _, k := range (Adapter{}).Keys(env) {
			if env[k] != "" {
				st.EnvKey = k
				break
			}
		}
		st.ViaLogin = st.EnvKey != "ANTHROPIC_API_KEY" && st.EnvKey != "ANTHROPIC_AUTH_TOKEN" && auth.AuthMethod != "api_key" && auth.AuthMethod != "third_party"
	case jerr == nil:
		st.Auth = agents.AuthLoginRequired
		st.Provider = auth.APIProvider
		st.Detail = "not logged in; run `claude auth login`"
	case err == nil:
		st.Detail = truncate("claude auth status: " + strings.TrimSpace(out))
	case exitStatus(err) >= 0:
		// An older CLI without `auth status`, or one that cannot read its
		// own credentials: the detail is what it said.
		st.Detail = truncate("claude auth status: " + strings.TrimSpace(out))
	default:
		st.Detail = "claude auth status: " + err.Error()
	}
	return st, nil
}

// Keys are the environment variables Claude Code reads a credential from:
// the vendor's API key, a gateway's auth token and the long-lived token
// `claude setup-token` writes. A held secret under one of them is passed
// to a run without a profile naming it.
func (a Adapter) Keys(agents.Env) []string {
	return []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"}
}

// authStatus is `claude auth status --json`.
type authStatus struct {
	LoggedIn    bool   `json:"loggedIn"`
	AuthMethod  string `json:"authMethod"`
	APIProvider string `json:"apiProvider"`
}

// run runs one short claude command to completion in env, with ctx as its
// ceiling, and returns its combined output.
func (a Adapter) run(ctx context.Context, env agents.Env, args ...string) (string, error) {
	// #nosec G204 -- the binary is the adapter's own name and the args are the vendor's fixed version and auth status commands.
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

// parseVersion reads `X.Y.Z (Claude Code)` and answers "X.Y.Z": the first
// field of the output that is a semver.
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
// refusal. Older versions predate the output format the adapter reads.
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
