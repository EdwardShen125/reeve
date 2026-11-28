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

// The codex-cli versions the pinned schema was generated against. The
// range is half-open and bounded at the minor: a newer patch of a
// supported minor speaks the same protocol, a newer minor may not.
const (
	MinVersion = "0.144.0"
	MaxVersion = "0.145.0" // exclusive
)

// Detect never starts a turn: it runs the vendor's own version and login
// commands, each bounded by ctx.
func (a Adapter) Detect(ctx context.Context) (agents.Status, error) {
	out, err := a.run(ctx, "--version")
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
	if !inRange(ver) {
		return agents.Status{
			Version: ver,
			Auth:    agents.AuthUnknown,
			Detail:  fmt.Sprintf("codex-cli %s is outside the pinned range >= %s and < %s; regenerate internal/agents/codex/schema", ver, MinVersion, MaxVersion),
		}, nil
	}
	st := agents.Status{Installed: true, Version: ver, Auth: agents.AuthUnknown}
	out, err = a.run(ctx, "login", "status")
	text := strings.TrimSpace(out)
	switch {
	case err == nil:
		st.Auth = agents.AuthReady
	case ctx.Err() != nil:
		return agents.Status{}, ctx.Err()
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

// run runs one short codex command to completion with ctx as its ceiling
// and returns its combined output.
func (a Adapter) run(ctx context.Context, args ...string) (string, error) {
	// #nosec G204 -- the binary is the adapter's own name and the args are the vendor's fixed version and login commands.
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

// inRange reports whether X.Y.Z is within [MinVersion, MaxVersion).
func inRange(v string) bool {
	return compareVersions(v, MinVersion) >= 0 && compareVersions(v, MaxVersion) < 0
}
