//go:build windows

package claude

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// pipePrefix names the bridge pipe, the way internal/control names the
// control endpoint: \\.\pipe\reeve-bridge-<sid>-<tag>, the tag being eight
// random hex characters of this run, so two runs never collide.
const pipePrefix = `\\.\pipe\reeve-bridge-`

// listenSocket opens the named pipe the bridge dials, with an ACL for the
// current user, SYSTEM and Administrators only. dir is the run's own
// directory, which holds the config; the pipe needs nothing on disk.
func listenSocket(dir string) (net.Listener, string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, "", fmt.Errorf("claude: pipe tag: %w", err)
	}
	p := pipePrefix + userSID() + "-" + hex.EncodeToString(b[:])
	sddl := fmt.Sprintf("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;%s)", userSID())
	ln, err := winio.ListenPipe(p, &winio.PipeConfig{SecurityDescriptor: sddl})
	if err != nil {
		return nil, "", fmt.Errorf("claude: listen pipe: %w", err)
	}
	return ln, p, nil
}

// dialSocket reaches the adapter's pipe; the bridge's side.
func dialSocket(ctx context.Context, socket string) (net.Conn, error) {
	c, err := winio.DialPipeContext(ctx, socket)
	if err != nil {
		return nil, fmt.Errorf("claude: dial pipe: %w", err)
	}
	return c, nil
}

// dialTimeout bounds the bridge's dial, so an adapter that is gone is
// refused at once rather than after the approval window.
const dialTimeout = 5 * time.Second

// userSID is the current process token's user sid, hyphenated and safe in
// a pipe name where a domain account's backslash is not.
func userSID() string {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || u == nil || u.User.Sid == nil {
		return "unknown"
	}
	return u.User.Sid.String()
}
