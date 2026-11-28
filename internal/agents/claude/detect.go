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
// were verified against (README.md). The range is half-open and bounded at
// the minor: a newer patch of a supported minor speaks the same protocol, a
// newer minor may not.
const (
	MinVersion = "2.1.0"
	MaxVersion = "2.2.0" // exclusive
)

// Detect never starts a turn: it runs the vendor's own version and auth
// status commands, each bounded by ctx.
func (a Adapter) Detect(ctx context.Context) (agents.Status, error) {
	out, err := a.run(ctx, "--version")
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
	if !inRange(ver) {
		return agents.Status{
			Version: ver,
			Auth:    agents.AuthUnknown,
			Detail:  fmt.Sprintf("Claude Code %s is outside the pinned range >= %s and < %s; re-verify internal/agents/claude against the new version", ver, MinVersion, MaxVersion),
		}, nil
	}
	st := agents.Status{Installed: true, Version: ver, Auth: agents.AuthUnknown}
	// `claude auth status --json` exits 0 whether or not it is logged in;
	// the answer is its loggedIn field.
	out, err = a.run(ctx, "auth", "status", "--json")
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
		if auth.AuthMethod != "" {
			st.Detail = "logged in via " + auth.AuthMethod
		}
	case jerr == nil:
		st.Auth = agents.AuthLoginRequired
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

// authStatus is `claude auth status --json`.
type authStatus struct {
	LoggedIn    bool   `json:"loggedIn"`
	AuthMethod  string `json:"authMethod"`
	APIProvider string `json:"apiProvider"`
}

// run runs one short claude command to completion with ctx as its ceiling
// and returns its combined output.
func (a Adapter) run(ctx context.Context, args ...string) (string, error) {
	// #nosec G204 -- the binary is the adapter's own name and the args are the vendor's fixed version and auth status commands.
	cmd := exec.CommandContext(ctx, a.binary(), args...)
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

// inRange reports whether X.Y.Z is within [MinVersion, MaxVersion).
func inRange(v string) bool {
	return compareVersions(v, MinVersion) >= 0 && compareVersions(v, MaxVersion) < 0
}
