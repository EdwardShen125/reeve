//go:build !darwin && !linux && !windows

package secrets

import "errors"

// platformKeychain: this platform has no OS keychain reeve knows, so auto
// takes the sealed files and keychain is a startup error.
func platformKeychain() (keychain, error) {
	return nil, &unavailableError{err: errors.New("this platform has no OS keychain")}
}
