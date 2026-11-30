//go:build linux

package secrets

import (
	"bytes"
	"fmt"
	"os/exec"
)

// secretToolKeychain is the Secret Service (gnome-keyring, KWallet) through
// secret-tool: one item per value with the attributes service=reeve and
// account=<digest>, the label reeve; the name is never given to the tool.
// `store` reads the value from stdin whole (any bytes, UTF-8), `lookup`
// prints it back byte for byte, `clear` removes it.
//
// secret-tool answers 1 both for an item it does not hold and for a
// service it could not reach, and prints its reason in the latter case
// only; stderr tells them apart.
type secretToolKeychain struct {
	path string
	run  run
}

const (
	secretToolService = "reeve"
	secretToolLabel   = "reeve"
)

// platformKeychain is the Secret Service through secret-tool, when the
// tool is installed and a session answers.
func platformKeychain() (keychain, error) {
	kc, err := newSecretToolKeychain(execRun)
	if err != nil {
		return nil, err
	}
	return kc, kc.probe()
}

// newSecretToolKeychain finds secret-tool on PATH.
func newSecretToolKeychain(run run) (*secretToolKeychain, error) {
	path, err := exec.LookPath("secret-tool")
	if err != nil {
		return nil, &unavailableError{err: fmt.Errorf("secret-tool is not on PATH: %w", err)}
	}
	return &secretToolKeychain{path: path, run: run}, nil
}

// probe looks up an item nothing can hold: found or not found (exit 0 or
// 1 with nothing on stderr) means a session answered; anything else is
// the platform without a usable Secret Service.
func (k *secretToolKeychain) probe() error {
	_, exit, stderr, err := k.run(k.argv("lookup", digest("", "")), nil)
	if exit == 0 || (exit == 1 && len(bytes.TrimSpace(stderr)) == 0) {
		return nil
	}
	return toolExit("secret-tool", digest("", ""), "lookup", stderr, exit, err)
}

// Accepts: the store holds the store's own limit; secret-tool reads stdin
// whole.
func (k *secretToolKeychain) Accepts(string) error { return nil }

// Get is `lookup`: the value verbatim.
func (k *secretToolKeychain) Get(d string) (string, error) {
	out, exit, stderr, err := k.run(k.argv("lookup", d), nil)
	switch {
	case exit == 0:
		return string(out), nil
	case exit == 1 && len(bytes.TrimSpace(stderr)) == 0:
		return "", ErrNoSuchSecret
	}
	return "", toolExit("secret-tool", d, "lookup", stderr, exit, err)
}

// Put is `store` with the value on stdin.
func (k *secretToolKeychain) Put(d, v string) error {
	_, exit, stderr, err := k.run([]string{k.path, "store", "--label=" + secretToolLabel, "--service=" + secretToolService, "--account=" + d}, []byte(v))
	if exit != 0 {
		return toolExit("secret-tool", d, "store", stderr, exit, err)
	}
	return nil
}

// Remove is `clear`: nothing to clear is success.
func (k *secretToolKeychain) Remove(d string) error {
	_, exit, stderr, err := k.run(k.argv("clear", d), nil)
	if exit != 0 {
		return toolExit("secret-tool", d, "clear", stderr, exit, err)
	}
	return nil
}

// argv is the tool's verb for a digest.
func (k *secretToolKeychain) argv(verb, d string) []string {
	return []string{k.path, verb, "--service=" + secretToolService, "--account=" + d}
}

var _ keychain = (*secretToolKeychain)(nil)
