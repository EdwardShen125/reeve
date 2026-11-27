//go:build !windows

package control

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"time"
)

func path(home string) string {
	return filepath.Join(home, "run", "control.sock")
}

// dialContext reaches the daemon over the unix socket.
func dialContext(ctx context.Context, home string) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", path(home))
	if err != nil {
		return nil, fmt.Errorf("control: dial %s: %w", path(home), err)
	}
	return c, nil
}

// listen opens the unix socket. Go creates it with the umask's permission, so
// the directory is made 0700 first: even a briefly world-readable socket is
// unreachable inside it. The socket is then set to 0600.
func listen(home string) (net.Listener, error) {
	p := path(home)
	if len(p) > maxSocketPath {
		return nil, fmt.Errorf("control: socket path %s is too long for this platform (%d bytes, max %d); set REEVE_HOME to a shorter data root", p, len(p), maxSocketPath)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, fmt.Errorf("control: %w", err)
	}
	// #nosec G302 -- a directory needs the owner's exec bit to be enterable; 0700 is the minimum that keeps others out.
	if err := os.Chmod(filepath.Dir(p), 0o700); err != nil {
		return nil, fmt.Errorf("control: %w", err)
	}
	if err := takeOver(p); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", p)
	if err != nil {
		return nil, fmt.Errorf("control: listen %s: %w", p, err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("control: chmod %s: %w", p, err)
	}
	return ln, nil
}

// takeOver clears the way for listen: nothing to do when no file exists, a
// dead socket is removed, a socket someone answers on is a running daemon,
// and anything else at the path (a regular file, a directory) is not the
// daemon's to remove.
func takeOver(p string) error {
	info, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("control: %w", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("control: %s exists and is not a socket", p)
	}
	c, err := net.DialTimeout("unix", p, 250*time.Millisecond)
	if err == nil {
		_ = c.Close()
		return fmt.Errorf("%w: %s", ErrRunning, p)
	}
	if err := os.Remove(p); err != nil {
		return fmt.Errorf("control: remove stale %s: %w", p, err)
	}
	return nil
}

// Owner reports whether the peer at the other end is this process's user:
// the uid the kernel attached to the connection, not anything the peer says.
func Owner(c net.Conn) bool {
	uid, ok := peerUID(c)
	return ok && isOwner(int(uid), os.Getuid())
}

// peerUID reads the peer credentials of a unix connection.
func peerUID(c net.Conn) (uint32, bool) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, false
	}
	var uid uint32
	var gerr error
	if err := raw.Control(func(fd uintptr) { uid, gerr = socketPeerUID(int(fd)) }); err != nil {
		return 0, false
	}
	// -1 (all bits set) is how the kernel says it does not know the peer.
	if gerr != nil || uid == ^uint32(0) {
		return 0, false
	}
	return uid, true
}
