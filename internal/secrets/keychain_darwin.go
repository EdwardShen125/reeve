//go:build darwin

package secrets

import (
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
)

// securityKeychain is the login keychain through the security command:
// one generic password per value under the service reeve, the account the
// digest; the name is never given to the tool and the value never reaches
// argv. `add-generic-password -w` as the last option reads the value from
// stdin (it asks for it twice); `find-generic-password -g` prints it as
// 0x-hex unless it is printable, when it is quoted (lossily: a quote is
// not escaped) and `-w` prints it verbatim with one trailing newline.
//
// The prompt reads one line of at most 128 bytes and may store less than
// it was given: a longer line is cut, a mismatched pair stores nothing,
// both with exit 0. So Accepts refuses what the tool cannot carry, and Put
// reads the item back and removes anything that is not the value.
type securityKeychain struct {
	path string
	run  run
}

const (
	// securityService is the keychain item's service.
	securityService = "reeve"
	// securityMax is the -w prompt's line.
	securityMax = 128
	// securityFound is the exit code for errSecItemNotFound (-25300 mod
	// 256): the keychain answered and holds no such item.
	securityFound = 44
)

// platformKeychain is the login keychain through security.
func platformKeychain() (keychain, error) {
	kc, err := newSecurityKeychain(execRun)
	if err != nil {
		return nil, err
	}
	return kc, kc.probe()
}

// newSecurityKeychain finds security on PATH.
func newSecurityKeychain(run run) (*securityKeychain, error) {
	path, err := exec.LookPath("security")
	if err != nil {
		return nil, &unavailableError{err: fmt.Errorf("security is not on PATH: %w", err)}
	}
	return &securityKeychain{path: path, run: run}, nil
}

// probe asks for an item nothing can hold (the digest of no name): not
// found means the keychain answered; anything else is a keychain that
// cannot be used (locked, no session).
func (k *securityKeychain) probe() error {
	_, exit, stderr, err := k.run([]string{k.path, "find-generic-password", "-s", securityService, "-a", digest("", ""), "-g"}, nil)
	if exit == 0 || exit == securityFound {
		return nil
	}
	return toolExit("security", digest("", ""), "find-generic-password", stderr, exit, err)
}

// Accepts: one line of at most securityMax bytes.
func (k *securityKeychain) Accepts(v string) error {
	if len(v) > securityMax {
		return declined(len(v), securityMax, "bytes")
	}
	if strings.ContainsAny(v, "\r\n") {
		return fmt.Errorf("the value carries a line break, which the macOS keychain's command-line tool cannot hold (%w)", ErrBadValue)
	}
	return nil
}

// Get: -g says the form (the tool prints the password line on stderr, the
// attributes on stdout); hex decodes to the bytes, a quoted value is read
// again with -w.
func (k *securityKeychain) Get(d string) (string, error) {
	argv := []string{k.path, "find-generic-password", "-s", securityService, "-a", d, "-g"}
	out, exit, stderr, err := k.run(argv, nil)
	if exit == securityFound {
		return "", ErrNoSuchSecret
	}
	if exit != 0 {
		return "", toolExit("security", d, "find-generic-password", stderr, exit, err)
	}
	form, hexPart := passwordLine(out)
	if form == passwordNone {
		form, hexPart = passwordLine(stderr)
	}
	switch form {
	case passwordHex:
		b, derr := hex.DecodeString(hexPart)
		if derr != nil {
			return "", fmt.Errorf("keychain item %s: %w: %s is not hex", d, ErrKeychainMismatch, hexPart)
		}
		return string(b), nil
	case passwordQuoted:
		out, exit, stderr, err = k.run([]string{k.path, "find-generic-password", "-s", securityService, "-a", d, "-w"}, nil)
		if exit != 0 {
			return "", toolExit("security", d, "find-generic-password", stderr, exit, err)
		}
		return strings.TrimSuffix(string(out), "\n"), nil
	}
	// An empty password line: a write that did not take.
	return "", fmt.Errorf("keychain item %s: %w: it holds no value", d, ErrKeychainMismatch)
}

// passwordForm is how `find-generic-password -g` printed the password.
type passwordForm int

const (
	passwordNone passwordForm = iota
	passwordQuoted
	passwordHex
)

// passwordLine reads the "password:" line of -g's output: the hex form's
// digits, or which form it was.
func passwordLine(out []byte) (passwordForm, string) {
	for _, line := range strings.Split(string(out), "\n") {
		rest, ok := strings.CutPrefix(line, "password:")
		if !ok {
			continue
		}
		rest = strings.TrimSpace(rest)
		switch {
		case rest == "":
			return passwordNone, ""
		case strings.HasPrefix(rest, "0x"):
			h, _, _ := strings.Cut(rest[2:], " ")
			return passwordHex, h
		default:
			return passwordQuoted, ""
		}
	}
	return passwordNone, ""
}

// Put hands the value to the prompt form on stdin, then reads the item
// back: anything but the value removes the item and is a mismatch.
func (k *securityKeychain) Put(d, v string) error {
	_, exit, stderr, err := k.run([]string{k.path, "add-generic-password", "-U", "-s", securityService, "-a", d, "-w"}, []byte(v+"\n"+v+"\n"))
	if exit != 0 {
		return toolExit("security", d, "add-generic-password", stderr, exit, err)
	}
	got, err := k.Get(d)
	if err != nil {
		_ = k.Remove(d)
		return fmt.Errorf("keychain item %s: %w: %v", d, ErrKeychainMismatch, err)
	}
	if got != v {
		_ = k.Remove(d)
		return fmt.Errorf("keychain item %s: %w", d, ErrKeychainMismatch)
	}
	return nil
}

// Remove deletes the item; not found is ErrNoSuchSecret.
func (k *securityKeychain) Remove(d string) error {
	_, exit, stderr, err := k.run([]string{k.path, "delete-generic-password", "-s", securityService, "-a", d}, nil)
	if exit == securityFound {
		return ErrNoSuchSecret
	}
	if exit != 0 {
		return toolExit("security", d, "delete-generic-password", stderr, exit, err)
	}
	return nil
}

var _ keychain = (*securityKeychain)(nil)
