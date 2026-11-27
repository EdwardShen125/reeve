//go:build windows

package rpcclient

import (
	"context"
	"fmt"
	"net"

	"github.com/Microsoft/go-winio"
)

// controlScheme is how the control endpoint is named on this platform: the
// named pipe, pipe:<name>.
const controlScheme = "pipe:"

func dialPipe(ctx context.Context, name string) (net.Conn, error) {
	c, err := winio.DialPipeContext(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("rpcclient: pipe %s: %w", name, err)
	}
	return c, nil
}
