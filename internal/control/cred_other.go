//go:build !darwin && !linux && !windows

package control

import "errors"

// maxSocketPath is the common sun_path minus the NUL.
const maxSocketPath = 103

// socketPeerUID: this platform has no peer-credential query wired up yet, so
// no connection counts as the owner's; the daemon refuses it. The binary
// ships for darwin, linux and windows, where the real answers live.
func socketPeerUID(int) (uint32, error) {
	return 0, errors.New("control: peer credentials are not available on this platform")
}
