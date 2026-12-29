// Package identity resolves a caller into a principal and keeps the node key.
// A resolver that returns ok=false is saying "not mine", not "denied": denial
// is the daemon's decision when no resolver claims the caller.
package identity

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// Resolver maps a request to a principal. It takes the whole request, not
// the address: a network identity reads the peer address or a TLS client
// certificate, a pairing reads the bearer token and the RFC 9421 signature.
type Resolver interface {
	Resolve(r *http.Request) (wire.Principal, bool, error)
}

// Owner is the principal of whoever reached the daemon over the control
// endpoint: the local user (DESIGN FR6 lists the control socket first among
// the owner principals). owner.nodes and owner.logins join it in M2.
var Owner = wire.Principal{Subject: "local", Kind: "local", Source: "control", Owner: true}

type principalKey struct{}

// WithOwner marks a request that arrived on the control endpoint. It returns
// a new request and leaves the caller's alone.
func WithOwner(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), principalKey{}, Owner))
}

// FromContext is the principal the listener attached to the request, if any.
// A request on the network listener carries none: there the resolvers decide.
func FromContext(ctx context.Context) (wire.Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(wire.Principal)
	return p, ok
}

// Chain asks each resolver in order; the first claim wins.
type Chain []Resolver

// Resolve implements Resolver.
func (c Chain) Resolve(r *http.Request) (wire.Principal, bool, error) {
	for _, res := range c {
		p, ok, err := res.Resolve(r)
		if err != nil || ok {
			return p, ok, err
		}
	}
	return wire.Principal{}, false, nil
}

// EnsureNodeKey loads <home>/identity/node.key, creating it on first use.
// A damaged file is an error, never a silent regeneration: a new key is a
// new node id, and every pairing would break with nothing to point at.
//
// Creation is safe against two daemons starting at once on one data root.
// Each generates a candidate, writes it to a private temp file in the key's
// directory and publishes it with os.Link, which succeeds for the first
// starter only (ErrExist for the rest); where hard links are not supported,
// an O_EXCL create takes its place. The answer is then always re-read from
// disk, so a starter that lost the race never returns its own candidate.
func EnsureNodeKey(home string) (ed25519.PrivateKey, error) {
	path := filepath.Join(home, "identity", "node.key")
	key, err := readNodeKey(path)
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	_, candidate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("identity: generate: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("identity: %w", err)
	}
	// On any failure the candidate is discarded with the error: a key that
	// is not on disk is not this node's identity.
	if err := publish(path, encodeKey(candidate)); err != nil {
		return nil, err
	}
	return readPublishedKey(path)
}

// ReadNodeKey is the key EnsureNodeKey would answer, read only: the key at
// <home>/identity/node.key with ok, and nothing created — a home with no
// key comes back ok false, without so much as the directory (the one-shot
// verbs that only want to know this machine's node id use it, where
// EnsureNodeKey would make a new identity as a side effect). A damaged file
// is the error EnsureNodeKey refuses it with, never a silent "none".
func ReadNodeKey(home string) (ed25519.PrivateKey, bool, error) {
	key, err := readNodeKey(filepath.Join(home, "identity", "node.key"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return key, true, nil
}

// readPublishedKey is the key at path after this process published one. On
// the O_EXCL fallback the winner's copy is not atomic, so a starter that
// lost the race may read the file while the winner is still writing it and
// see a short or empty file: that is waited for, briefly. A file that stays
// unparsable is reported as what it then is, a damaged key.
func readPublishedKey(path string) (ed25519.PrivateKey, error) {
	return readPublished(path, readNodeKey)
}

// readPublished is the key at path after this process published one. On
// the O_EXCL fallback the winner's copy is not atomic, so a starter that
// lost the race may read the file while the winner is still writing it and
// see a short or empty file: that is waited for, briefly. A file that stays
// unparsable is reported as what it then is, a damaged key.
func readPublished[T any](path string, read func(string) (T, error)) (T, error) {
	var zero, v T
	var err error
	for range 50 {
		if v, err = read(path); err == nil {
			return v, nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return zero, err
}

// readNodeKey is the key at path. A file that is not an ed25519 private key
// is an error; a missing one is fs.ErrNotExist, wrapped.
func readNodeKey(path string) (ed25519.PrivateKey, error) {
	// #nosec G304 -- the path is the user's own reeve data root / node key location.
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("identity: %s: %w", path, err)
	}
	key, perr := parseKey(raw)
	if perr != nil {
		return nil, fmt.Errorf("identity: %s: %w; move it aside to generate a new identity (pairings will not survive)", path, perr)
	}
	return key, nil
}

// link is os.Link; a test swaps it to exercise publish's fallback, since
// no filesystem at hand refuses hard links.
var link = os.Link

// publish makes data the key at path, exactly once across concurrent
// starters: the first publish wins and the others see ErrExist, which is not
// an error here, since the winner's key is the one to re-read.
func publish(path string, data []byte) error {
	// CreateTemp makes the file 0600, and only this starter knows its name.
	tmp, err := os.CreateTemp(filepath.Dir(path), ".node.key-*")
	if err != nil {
		return fmt.Errorf("identity: %s: %w", path, err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // a no-op once path holds the key
	if err := writeSyncClose(tmp, data); err != nil {
		return fmt.Errorf("identity: %s: %w", tmpName, err)
	}
	err = link(tmpName, path)
	switch {
	case err == nil, errors.Is(err, fs.ErrExist):
		return nil
	}
	// Anything else is most likely a filesystem without hard links (FAT,
	// exFAT, some network shares). O_EXCL is atomic too; the copy is not,
	// so a failure removes the partial file.
	if ferr := createExclusive(path, data); ferr != nil && !errors.Is(ferr, fs.ErrExist) {
		return fmt.Errorf("identity: %s: %w", path, errors.Join(err, ferr))
	}
	return nil
}

// createExclusive is publish's fallback: create path with O_EXCL, which
// fails with ErrExist instead of opening another starter's key, and copy the
// bytes in.
func createExclusive(path string, data []byte) error {
	// #nosec G304 -- the path is the user's own reeve data root / node key location.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := writeSyncClose(f, data); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// writeSyncClose writes data, flushes it to the disk and closes f. The key
// must survive a crash right after, or the next start would find a corrupt
// file and refuse it.
func writeSyncClose(f *os.File, data []byte) error {
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func encodeKey(k ed25519.PrivateKey) []byte {
	return []byte(base64.RawURLEncoding.EncodeToString(k) + "\n")
}

func parseKey(raw []byte) (ed25519.PrivateKey, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(b) != ed25519.PrivateKeySize {
		return nil, errors.New("not an ed25519 private key")
	}
	return ed25519.PrivateKey(b), nil
}

// NodeID is ed19: plus the first 8 bytes of the public key (PROTOCOL section 8.8).
func NodeID(pub crypto.PublicKey) string {
	p, ok := pub.(ed25519.PublicKey)
	if !ok || len(p) != ed25519.PublicKeySize {
		return ""
	}
	return "ed19:" + hex.EncodeToString(p[:8])
}
