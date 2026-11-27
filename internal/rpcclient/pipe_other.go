//go:build !windows

package rpcclient

import (
	"context"
	"errors"
	"net"
)

// controlScheme is how the control endpoint is named on this platform: the
// unix socket, unix:///path.
const controlScheme = "unix://"

func dialPipe(context.Context, string) (net.Conn, error) {
	return nil, errors.New("rpcclient: named pipes exist on Windows only")
}
