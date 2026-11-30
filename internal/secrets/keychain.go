package secrets

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// Backend is where a value lives: reeve.yaml's secrets.backend.
type Backend string

const (
	// BackendAuto is the OS keychain where the platform has one, the
	// sealed files elsewhere; the default.
	BackendAuto Backend = "auto"
	// BackendKeychain is the OS keychain only: OpenWith fails without one.
	BackendKeychain Backend = "keychain"
	// BackendFile is the sealed files under <home>/secrets.
	BackendFile Backend = "file"
)

// Options is how OpenWith places values.
type Options struct {
	// Backend is secrets.backend; empty is auto.
	Backend Backend
	// NodeID binds every keychain item to this node: the item's name is
	// a digest of it and the secret's name.
	NodeID string
}

// keychain is the platform's credential store behind one identity per
// value: the digest. No implementation sees the name, and none keeps or
// logs the value; an error names the digest and the platform's own reason,
// which cannot carry either (the tool was given neither).
type keychain interface {
	// Get returns the value under digest: ErrNoSuchSecret when the store
	// holds none, anything else when the store could not be reached or
	// answered something that is not a value.
	Get(digest string) (string, error)
	// Put stores value under digest, replacing what was there.
	Put(digest, value string) error
	// Remove deletes digest: ErrNoSuchSecret when the store holds none.
	Remove(digest string) error
	// Accepts reports whether the store can hold value: nil, or an
	// ErrBadValue naming the platform's limit, never the value.
	Accepts(value string) error
}

var (
	// ErrKeychainUnavailable is the platform's credential store not
	// answering: no session, a locked keychain, the tool missing. Wrapped
	// in *UnavailableError for a value the index places there.
	ErrKeychainUnavailable = errors.New("secrets: the OS keychain is unavailable")
	// ErrKeychainMismatch is a store that did not hold what it was given:
	// the item was removed, and nothing was written elsewhere.
	ErrKeychainMismatch = errors.New("secrets: the OS keychain stored something other than the value it was given")
)

// UnavailableError is a value the index records under the OS keychain
// that the keychain did not return. Not ErrNoSuchSecret: the value is set
// and cannot be reached, so nobody overwrites it helpfully. The text names
// the digest and the keychain's reason, never the name or a value; Name is
// for the caller that wants it.
type UnavailableError struct {
	Name   string
	Digest string
	Err    error
}

func (e *UnavailableError) Error() string {
	return "the OS keychain item " + e.Digest + " did not answer: " + e.Err.Error()
}

func (e *UnavailableError) Unwrap() error { return e.Err }

// unavailableError is a keychain's own failure: the digest and the
// platform's reason.
type unavailableError struct {
	digest string
	err    error
}

func (e *unavailableError) Error() string {
	return "keychain item " + e.digest + ": the OS keychain is unavailable: " + e.err.Error()
}

func (e *unavailableError) Unwrap() []error { return []error{ErrKeychainUnavailable, e.err} }

// digest is the keychain item's identity for name under nodeID: hex
// sha256 over the two with a separator, so neither is in the keychain in
// the clear and no pair of them concatenates into another. The empty name
// is reserved for the probe.
func digest(nodeID, name string) string {
	sum := sha256.Sum256([]byte(nodeID + "/" + name))
	return hex.EncodeToString(sum[:])
}

// declined is Accepts' refusal for a value of n units over the limit: the
// size and the limit, never the value.
func declined(n, max int, unit string) error {
	return fmt.Errorf("the value is %d %s, over the OS keychain's %d-%s limit on this platform (%w)", n, unit, max, unit, ErrBadValue)
}

// resolveBackend picks the keychain for the configured choice: file never
// asks the platform, keychain is an error naming the key without one, and
// auto takes the files without a word.
func resolveBackend(choice Backend, probe func() (keychain, error)) (keychain, error) {
	switch choice {
	case BackendFile:
		return nil, nil
	case BackendAuto:
		kc, err := probe()
		if err != nil {
			return nil, nil
		}
		return kc, nil
	case BackendKeychain:
		kc, err := probe()
		if err != nil {
			return nil, fmt.Errorf("secrets.backend: keychain, and this machine has no usable OS keychain: %w", err)
		}
		return kc, nil
	}
	return nil, fmt.Errorf("secrets.backend: %q is not one of auto, keychain, file", string(choice))
}

// run is one command of the platform's tool: argv never carries the value
// (stdin does), exit is the exit code (-1 when the process did not run),
// and stderr is the tool's own text.
type run func(argv []string, stdin []byte) (stdout []byte, exit int, stderr []byte, err error)

// execRun is run over a real process.
func execRun(argv []string, stdin []byte) ([]byte, int, []byte, error) {
	// #nosec G204 -- the tool is the platform's own, found by LookPath at Open, and the value travels on stdin.
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	exit := -1
	if cmd.ProcessState != nil {
		exit = cmd.ProcessState.ExitCode()
	}
	return out.Bytes(), exit, errOut.Bytes(), err
}

// excerpt is the tool's stderr as one line, for an error text: the tool
// was given neither the name nor the value, so its text carries neither.
func excerpt(stderr []byte) string {
	lines := strings.Split(strings.TrimSpace(string(stderr)), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	if len(last) > 200 {
		last = last[:200] + "…"
	}
	if last == "" {
		return "no output"
	}
	return last
}

// toolExit is the error for a run that did not do what was asked: the
// digest, the subcommand, the exit and the tool's last line, wrapping
// ErrKeychainUnavailable.
func toolExit(tool, digest, sub string, stderr []byte, exit int, err error) error {
	if err != nil {
		return &unavailableError{digest: digest, err: fmt.Errorf("%s %s: %w", tool, sub, err)}
	}
	return &unavailableError{digest: digest, err: fmt.Errorf("%s %s exited %d: %s", tool, sub, exit, excerpt(stderr))}
}
