//go:build windows

package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// PipePrefix names the control pipe after the user and the data root it
// serves: \\.\pipe\reeve-<sid>-<tag>, the tag being eight hex characters
// of the normalized root's sha256. One daemon per user per data root, as
// on Unix where every root has its own socket, so --home means the same
// thing on every platform and two roots never collide on the pipe.
const PipePrefix = `\\.\pipe\reeve-`

func path(home string) string {
	return PipePrefix + userSID() + "-" + homeTag(home)
}

// homeTag is the eight hex characters that tell two data roots apart in a
// pipe name. The root is lowercased and made absolute first, so the same
// directory reached through different spellings is the same pipe.
func homeTag(home string) string {
	if abs, err := filepath.Abs(home); err == nil {
		home = abs
	}
	sum := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(home))))
	return hex.EncodeToString(sum[:4])
}

// userSID is the current process token's user sid, hyphenated and safe in a
// pipe name where a domain account's backslash is not.
func userSID() string {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || u == nil || u.User.Sid == nil {
		return "unknown"
	}
	return u.User.Sid.String()
}

func dialContext(ctx context.Context, home string) (net.Conn, error) {
	c, err := winio.DialPipeContext(ctx, path(home))
	if err != nil {
		return nil, fmt.Errorf("control: dial pipe: %w", err)
	}
	return c, nil
}

// listen creates the first instance of the pipe with an ACL for the current
// user, SYSTEM and Administrators only. A name that is already taken is a
// running daemon: the first-instance flag makes that an access-denied
// error. A daemon that crashed frees the name with its handles, and the
// http.Server that serves the listener closes every connection it accepts,
// so a taken name is never a leftover.
func listen(home string) (net.Listener, error) {
	p := path(home)
	sddl := fmt.Sprintf("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;%s)", userSID())
	ln, err := winio.ListenPipe(p, &winio.PipeConfig{SecurityDescriptor: sddl})
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return nil, fmt.Errorf("%w: %s", ErrRunning, p)
		}
		return nil, fmt.Errorf("control: listen pipe: %w", err)
	}
	return ln, nil
}

// Owner reports whether the peer at the other end is this process's user.
// On Windows the answer is the pipe ACL's: it admitted the current user,
// SYSTEM and Administrators and nobody else, and a connection that got in
// is therefore the owner's (an administrator owns the machine anyway).
func Owner(net.Conn) bool { return true }
