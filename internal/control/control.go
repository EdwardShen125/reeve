// Package control is the loopback control endpoint: the one path on which the
// local user is the owner (DESIGN FR6, ARCHITECTURE section 3). The daemon
// listens on it beside the network listener; the CLI, the approval bridge and
// nothing else talk to it. Its authentication is filesystem permission: a
// 0700 directory holding a 0600 unix socket, or a named pipe whose ACL admits
// the current user, SYSTEM and Administrators only, plus a peer-credential
// check on unix so that a connection that somehow got in is still refused.
package control

import (
	"context"
	"errors"
	"net"
	"time"
)

// ErrRunning is returned by Listen when another daemon owns the endpoint.
var ErrRunning = errors.New("control: another daemon already owns the control endpoint")

// PipePrefix names the Windows control pipe: \\\\.\\pipe\\reeve-<sid>-<tag>,
// the tag being eight hex characters of the normalized root's sha256. One
// daemon per user per data root, as on Unix where every root has its own
// socket, so --home means the same thing on every platform and two roots
// never collide on the pipe. Clients name an unreachable target with it.
const PipePrefix = `\\.\pipe\reeve-`

// Path is the control endpoint under a reeve data root: run/control.sock on
// unix (ARCHITECTURE section 6) and, on Windows, PipePrefix plus the user
// sid and the root's tag. A sid rather than a username: pipe names cannot
// carry the backslash of a domain account, and a sid is unique across
// domains.
func Path(home string) string {
	return path(home)
}

// Listen opens the control endpoint for a daemon. The parent directory is
// created 0700, the endpoint is 0600 (unix) or, on Windows, a named pipe
// whose ACL admits the owner, SYSTEM and Administrators.
// A socket file left by a daemon that died is taken over; a live one is
// ErrRunning, and the listener behind it is left alone.
func Listen(home string) (net.Listener, error) {
	return listen(home)
}

// DialContext connects a client (the CLI) to the control endpoint.
func DialContext(ctx context.Context, home string) (net.Conn, error) {
	return dialContext(ctx, home)
}

// aliveTimeout bounds Alive's dial: the endpoint is local, and a listener
// that is there accepts at once.
const aliveTimeout = 250 * time.Millisecond

// Alive reports whether a daemon holds the control endpoint under home: a
// connection the endpoint accepts is a listener behind it, and the
// endpoint goes with its process. Nothing is sent on the connection. It
// is the liveness `reeve service` waits for: a manager's own word
// (launchctl, systemctl, schtasks) says what the manager believes about
// its unit, this says whether a daemon is there to answer.
func Alive(home string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), aliveTimeout)
	defer cancel()
	c, err := dialContext(ctx, home)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// isOwner is the unix peer-credential decision on its own, so it can be
// tested without a second user: an unknown uid (-1) is never the owner.
func isOwner(peer, me int) bool {
	return peer >= 0 && peer == me
}
