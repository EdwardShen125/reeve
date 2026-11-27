//go:build linux

package control

import "golang.org/x/sys/unix"

// maxSocketPath is sun_path minus the NUL on Linux: 108 bytes.
const maxSocketPath = 107

// socketPeerUID is the peer's uid on Linux: SO_PEERCRED returns a ucred the
// kernel filled in when the connection was made; Uid is the peer's.
func socketPeerUID(fd int) (uint32, error) {
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return 0, err
	}
	return cred.Uid, nil
}
