package identity

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// encKeyLen is the size of an X25519 private key as stored.
const encKeyLen = 32

// EnsureEncKey loads <home>/identity/enc.key, creating it on first use:
// this machine's X25519 key (PROTOCOL section 8.8), the one a pairing
// token is sealed to. It is written the way node.key is: 0600 under a 0700
// directory, published atomically so two starters end on one key, and a
// damaged file is an error, never a silent regeneration: the tokens sealed
// to the old key would be unreadable with nothing to point at.
func EnsureEncKey(home string) (priv, pub []byte, err error) {
	path := filepath.Join(home, "identity", "enc.key")
	if priv, err = readEncKey(path); err == nil {
		return priv, publicOf(priv), nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, err
	}
	candidate, gerr := ecdh.X25519().GenerateKey(rand.Reader)
	if gerr != nil {
		return nil, nil, fmt.Errorf("identity: generate x25519: %w", gerr)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, fmt.Errorf("identity: %w", err)
	}
	if err := publish(path, encodeEncKey(candidate.Bytes())); err != nil {
		return nil, nil, err
	}
	if priv, err = readPublished(path, readEncKey); err != nil {
		return nil, nil, err
	}
	return priv, publicOf(priv), nil
}

// publicOf is the X25519 public key of an X25519 private key.
func publicOf(priv []byte) []byte {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil
	}
	return k.PublicKey().Bytes()
}

// readEncKey is the X25519 private key at path. A file that is not one is
// an error; a missing one is fs.ErrNotExist, wrapped.
func readEncKey(path string) ([]byte, error) {
	// #nosec G304 -- the path is the user's own reeve data root / enc key location.
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("identity: %s: %w", path, err)
	}
	b, derr := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(raw)))
	_, perr := ecdh.X25519().NewPrivateKey(b)
	if derr != nil || len(b) != encKeyLen || perr != nil {
		return nil, fmt.Errorf("identity: %s: not an x25519 private key; move it aside to generate a new one (sealed tokens will not open)", path)
	}
	return b, nil
}

func encodeEncKey(priv []byte) []byte {
	return []byte(base64.RawURLEncoding.EncodeToString(priv) + "\n")
}

// Pairing is one credential the caller keeps for a server it paired with.
type Pairing struct {
	// URL is the server's RPC base URL.
	URL string `json:"url"`
	// Token is the bearer token, sealed on the wire and opened at home.
	Token string `json:"token"`
	// Name is the server's node name, for humans.
	Name string `json:"name,omitempty"`
	// Surfaces are what the server granted.
	Surfaces []string `json:"surfaces,omitempty"`
	// PairedAt is when the token was delivered.
	PairedAt time.Time `json:"pairedAt"`
}

// PairingsFile is <home>/identity/pairings.json: the credentials keyed by
// server node id. It is a plain 0600 file because the proxy (M3) and the
// one-shot verbs need the token without a prompt; the OS keychain replaces
// it in M5, as `reeve.pair.<server nodeId>`.
type PairingsFile map[string]Pairing

// PairingsPath is where the pairings live under a data root.
func PairingsPath(home string) string {
	return filepath.Join(home, "identity", "pairings.json")
}

// ReadPairings reads the pairings file. A missing file is an empty file,
// not an error: a first `reeve pair request` starts with none. A damaged
// file is an error rather than an empty map, which would silently drop
// pairings the owner approved.
func ReadPairings(home string) (PairingsFile, error) {
	// #nosec G304 -- the path is the user's own reeve data root / pairings location.
	raw, err := os.ReadFile(PairingsPath(home))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return PairingsFile{}, nil
		}
		return nil, fmt.Errorf("identity: %s: %w", PairingsPath(home), err)
	}
	return parsePairings(raw, PairingsPath(home))
}

func parsePairings(raw []byte, path string) (PairingsFile, error) {
	var m PairingsFile
	if len(strings.TrimSpace(string(raw))) == 0 {
		return PairingsFile{}, nil
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("identity: %s: not a pairings file: %w", path, err)
	}
	if m == nil {
		m = PairingsFile{}
	}
	return m, nil
}

// WritePairings writes the pairings file atomically: the JSON goes to a
// 0600 temp file in the identity directory, is fsynced, and is renamed
// over the old one, so a crash never leaves a half-written file and the
// mode is never wider than 0600.
func WritePairings(home string, m PairingsFile) error {
	path := PairingsPath(home)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("identity: pairings: %w", err)
	}
	raw = append(raw, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pairings-*.json")
	if err != nil {
		return fmt.Errorf("identity: %s: %w", path, err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // a no-op once path holds the file
	if err := writeSyncClose(tmp, raw); err != nil {
		return fmt.Errorf("identity: %s: %w", tmpName, err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return fmt.Errorf("identity: %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("identity: %s: %w", path, err)
	}
	return syncDir(filepath.Dir(path))
}

// syncDir flushes the directory entry of a renamed file, so the new
// pairings file is the one found after a crash.
func syncDir(dir string) error {
	// #nosec G304 -- the directory is the user's own reeve identity directory.
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("identity: %s: %w", dir, err)
	}
	if runtime.GOOS == "windows" {
		// A directory handle cannot be flushed there (Access is denied);
		// the rename itself is atomic on NTFS.
		return d.Close()
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return fmt.Errorf("identity: %s: %w", dir, err)
	}
	return d.Close()
}
