//go:build darwin

package control

import "golang.org/x/sys/unix"

// maxSocketPath is sun_path minus the NUL on macOS: 104 bytes.
const maxSocketPath = 103

// socketPeerUID is the peer's uid on macOS: LOCAL_PEERCRED (level SOL_LOCAL,
// option 1) returns an xucred whose Uid is the peer's, or -1 when unknown.
func socketPeerUID(fd int) (uint32, error) {
	cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return 0, err
	}
	return cred.Uid, nil
}
