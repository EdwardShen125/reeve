//go:build !windows

package claude

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"
)

// maxSocketPath is sun_path minus the NUL on macOS (104), the smallest of
// the unix platforms reeve runs on; Linux allows 107.
const maxSocketPath = 103

// socketName is the bridge socket under the run's directory.
const socketName = "approve.sock"

// listenSocket opens the socket the bridge dials, under the run's 0700
// directory; the socket itself is 0600.
func listenSocket(dir string) (net.Listener, string, error) {
	p := filepath.Join(dir, socketName)
	if len(p) > maxSocketPath {
		return nil, "", fmt.Errorf("claude: socket path %s is too long for this platform (%d bytes, max %d); set TMPDIR to a shorter directory", p, len(p), maxSocketPath)
	}
	ln, err := net.Listen("unix", p)
	if err != nil {
		return nil, "", fmt.Errorf("claude: listen %s: %w", p, err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		_ = ln.Close()
		return nil, "", fmt.Errorf("claude: chmod %s: %w", p, err)
	}
	return ln, p, nil
}

// dialSocket reaches the adapter's socket; the bridge's side.
func dialSocket(ctx context.Context, socket string) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, fmt.Errorf("claude: dial %s: %w", socket, err)
	}
	return c, nil
}

// dialTimeout bounds the bridge's dial, so an adapter that is gone is
// refused at once rather than after the approval window.
const dialTimeout = 5 * time.Second
