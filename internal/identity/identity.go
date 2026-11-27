// Package identity resolves a caller into a principal and keeps the node key.
// A resolver that returns ok=false is saying "not mine", not "denied": denial
// is the daemon's decision when no resolver claims the caller.
package identity

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// Resolver maps a remote address to a principal.
type Resolver interface {
	Resolve(remoteAddr string) (wire.Principal, bool, error)
}

// Loopback treats a connection from this machine as the owner. It has the
// same trust as the control socket: any local process can reach either.
type Loopback struct{}

// Resolve implements Resolver.
func (Loopback) Resolve(remoteAddr string) (wire.Principal, bool, error) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return wire.Principal{}, false, nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return wire.Principal{}, false, nil
	}
	return wire.Principal{Subject: "local", Kind: "local", Source: "loopback", Owner: true}, true, nil
}

// Chain asks each resolver in order; the first claim wins.
type Chain []Resolver

// Resolve implements Resolver.
func (c Chain) Resolve(remoteAddr string) (wire.Principal, bool, error) {
	for _, r := range c {
		p, ok, err := r.Resolve(remoteAddr)
		if err != nil || ok {
			return p, ok, err
		}
	}
	return wire.Principal{}, false, nil
}

// EnsureNodeKey loads <home>/identity/node.key, creating it on first use.
// A damaged file is an error, never a silent regeneration: a new key is a
// new node id, and every pairing would break with nothing to point at.
func EnsureNodeKey(home string) (ed25519.PrivateKey, error) {
	path := filepath.Join(home, "identity", "node.key")
	// #nosec G304 -- the path is the user's own reeve.yaml / node key location.
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		key, perr := parseKey(raw)
		if perr != nil {
			return nil, fmt.Errorf("identity: %s: %w; move it aside to generate a new identity (pairings will not survive)", path, perr)
		}
		return key, nil
	case !errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("identity: %s: %w", path, err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("identity: generate: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("identity: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, encodeKey(key), 0o600); err != nil {
		return nil, fmt.Errorf("identity: %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return nil, fmt.Errorf("identity: %s: %w", path, err)
	}
	return key, nil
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

// NodeID is ed19: plus the first 8 bytes of the public key (PROTOCOL §8.8).
func NodeID(pub crypto.PublicKey) string {
	p, ok := pub.(ed25519.PublicKey)
	if !ok || len(p) != ed25519.PublicKeySize {
		return ""
	}
	return "ed19:" + hex.EncodeToString(p[:8])
}
