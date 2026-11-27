//go:build darwin || windows

package probe

import (
	"context"
	"os/exec"
)

// commandOutput runs a fixed system command for a platform fact and returns
// its stdout. The command is killed when ctx ends, and not waited for beyond
// waitDelay after that; the caller treats any error as an unknown fact.
func commandOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	// #nosec G204 -- name is one of the fixed system commands in the platform files, never input.
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = waitDelay
	return cmd.Output()
}
