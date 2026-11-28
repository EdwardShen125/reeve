// Package secrets is the node's secret store: the values a profile names
// (PROTOCOL section 8.6, `env_key` and `*_FROM`), encrypted at rest under
// <data root>/secrets, one file per name. The encryption key is HKDF-SHA256
// of the node's X25519 enc key (identity/enc.key), so a copied secrets
// directory is unreadable without the identity directory.
//
// Nothing here logs, and no error carries a value: errors name the name.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// MaxValueLen is the largest value a secret may hold (64 KiB).
const MaxValueLen = 64 << 10

// keyInfo is the HKDF info that binds the derived key to this store.
const keyInfo = "reeve/secrets/v1"

// nonceLen is the random nonce that leads every file. AES-GCM takes a nonce
// of any length (NIST SP 800-38D); 32 random bytes leave no birthday bound
// to reason about.
const nonceLen = 32

// indexFile holds the names, sealed under the same key: a file is named by
// the hash of its name, so without it Names could not list anything. The
// names are therefore not on disk in the clear either.
const indexFile = "names.bin"

// ErrNoSuchSecret is a name the store does not hold.
var ErrNoSuchSecret = errors.New("secrets: no such secret")

// ErrBadName and ErrBadValue are a request the store refuses before it
// touches the disk: a name that is not a secret name, a value it will not
// hold. Every validation error wraps one of them, so a caller can tell a
// bad request from a store failure without reading the message.
var (
	ErrBadName  = errors.New("not a secret name (1..120 chars of [A-Za-z0-9_.-])")
	ErrBadValue = errors.New("not a value the store holds")
)

// ErrIndexUnreadable is a name index that does not open under this store's
// key; Get still works by name, but Names cannot say what the store holds.
var ErrIndexUnreadable = errors.New("secrets: the name index is unreadable: it was written under another key")

// UnreadableError is a file that does not open under this store's key: it
// was written under another key, or tampered with, or renamed to a name it
// was not sealed to (the name is the AAD). Distinct from ErrNoSuchSecret
// so a caller never "helpfully" overwrites it.
type UnreadableError struct {
	Name string
}

func (e *UnreadableError) Error() string {
	return "secret " + e.Name + " is unreadable: it was written under another key"
}

// Store holds named secrets. Every method is safe for concurrent use.
type Store interface {
	Get(name string) (string, error)
	Set(name, value string) error
	Delete(name string) error
	Names() ([]string, error)
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,120}$`)

// ValidName reports whether name is a secret name: 1..120 chars of
// [A-Za-z0-9_.-], uppercase by convention.
func ValidName(name string) bool {
	return nameRe.MatchString(name)
}

// DeriveKey is the store's AES-256 key: HKDF-SHA256 over the node's enc key
// with this store's info string, 32 bytes.
func DeriveKey(encKey []byte) []byte {
	return hkdfSHA256(encKey, nil, []byte(keyInfo), 32)
}

// hkdfSHA256 is RFC 5869 extract-and-expand over HMAC-SHA256; an empty salt
// is the RFC's zero salt.
func hkdfSHA256(ikm, salt, info []byte, n int) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	ext := hmac.New(sha256.New, salt)
	ext.Write(ikm)
	prk := ext.Sum(nil)
	var okm, prev []byte
	for i := byte(1); len(okm) < n; i++ {
		h := hmac.New(sha256.New, prk)
		h.Write(prev)
		h.Write(info)
		h.Write([]byte{i})
		prev = h.Sum(nil)
		okm = append(okm, prev...)
	}
	return okm[:n]
}

// Open opens the store under dir, creating it 0700. key is the 32-byte
// AES-256 key (DeriveKey of the node's enc key).
func Open(dir string, key []byte) (Store, error) {
	if len(key) != 32 {
		return nil, errors.New("secrets: the store key must be 32 bytes")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("secrets: %s: %w", dir, err)
	}
	if runtime.GOOS != "windows" {
		// #nosec G302 -- 0700 is the minimum that keeps others out of the directory.
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, fmt.Errorf("secrets: %s: %w", dir, err)
		}
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("secrets: %w", err)
	}
	aead, err := cipher.NewGCMWithNonceSize(block, nonceLen)
	if err != nil {
		return nil, fmt.Errorf("secrets: %w", err)
	}
	return &fileStore{dir: dir, aead: aead}, nil
}

// fileStore is Store over one directory. Each secret is
// hex(sha256(name)) + ".bin", 0600: nonceLen random bytes then the AES-256-GCM
// seal of the UTF-8 value with the name as AAD. The name is on disk only as
// its hash, and inside the sealed index.
type fileStore struct {
	dir  string
	aead cipher.AEAD
	// mu serializes the index's read-modify-write behind Set and Delete.
	mu sync.Mutex
}

// Get returns the value of name.
func (s *fileStore) Get(name string) (string, error) {
	if !ValidName(name) {
		return "", nameError(name)
	}
	raw, err := os.ReadFile(s.path(name))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("secret %s: %w", name, ErrNoSuchSecret)
		}
		return "", fmt.Errorf("secret %s: %w", name, err)
	}
	plain, ok := s.open(raw, []byte(name))
	if !ok || !utf8.Valid(plain) {
		return "", &UnreadableError{Name: name}
	}
	return string(plain), nil
}

// Set stores value under name, replacing what was there, atomically: the
// seal goes to a temp file in the directory, is fsynced, and is renamed
// over the old one, so a crash never leaves a half-written secret. The name
// index follows the same way.
func (s *fileStore) Set(name, value string) error {
	if !ValidName(name) {
		return nameError(name)
	}
	if err := validateValue(name, value); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.write(s.path(name), []byte(value), []byte(name)); err != nil {
		return fmt.Errorf("secret %s: %w", name, err)
	}
	names, err := s.indexNames()
	if err != nil {
		return err
	}
	if !slices.Contains(names, name) {
		names = append(names, name)
		slices.Sort(names)
	}
	return s.writeIndex(names)
}

// Delete removes name; a name the store does not hold is ErrNoSuchSecret.
func (s *fileStore) Delete(name string) error {
	if !ValidName(name) {
		return nameError(name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(s.path(name)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("secret %s: %w", name, ErrNoSuchSecret)
		}
		return fmt.Errorf("secret %s: %w", name, err)
	}
	names, err := s.indexNames()
	if err != nil {
		return err
	}
	return s.writeIndex(slices.DeleteFunc(names, func(n string) bool { return n == name }))
}

// Names lists the secrets the store holds, sorted: the sealed index, less
// the names whose file is gone.
func (s *fileStore) Names() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	names, err := s.indexNames()
	if err != nil {
		return nil, err
	}
	var held []string
	for _, n := range names {
		if _, err := os.Stat(s.path(n)); err == nil {
			held = append(held, n)
		}
	}
	return held, nil
}

// indexNames reads the sealed index. A missing one is an empty store; one
// that does not open is ErrIndexUnreadable, never an empty list that would
// quietly orphan every file.
func (s *fileStore) indexNames() ([]string, error) {
	raw, err := os.ReadFile(filepath.Join(s.dir, indexFile))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("secrets: %s: %w", s.dir, err)
	}
	plain, ok := s.open(raw, []byte(indexFile))
	if !ok {
		return nil, ErrIndexUnreadable
	}
	var names []string
	if err := json.Unmarshal(plain, &names); err != nil {
		return nil, ErrIndexUnreadable
	}
	return names, nil
}

// writeIndex seals the sorted names into the index, atomically.
func (s *fileStore) writeIndex(names []string) error {
	raw, err := json.Marshal(names)
	if err != nil {
		return fmt.Errorf("secrets: %w", err)
	}
	if err := s.write(filepath.Join(s.dir, indexFile), raw, []byte(indexFile)); err != nil {
		return fmt.Errorf("secrets: %w", err)
	}
	return nil
}

// open is AEAD open over the file layout: nonceLen random bytes then the
// seal. Too short to hold a nonce and a tag is unreadable as well.
func (s *fileStore) open(raw, aad []byte) ([]byte, bool) {
	if len(raw) < nonceLen+s.aead.Overhead() {
		return nil, false
	}
	plain, err := s.aead.Open(nil, raw[:nonceLen], raw[nonceLen:], aad)
	if err != nil {
		return nil, false
	}
	return plain, true
}

// write seals plain under aad and publishes it atomically at path, 0600.
func (s *fileStore) write(path string, plain, aad []byte) error {
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, ".secret-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // a no-op once the rename took it
	if err := writeSyncClose(tmp, s.aead.Seal(nonce, nonce, plain, aad)); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tmpName, 0o600); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	return s.syncDir()
}

// path is the file of name.
func (s *fileStore) path(name string) string {
	return filepath.Join(s.dir, fileName(name))
}

// fileName is hex(sha256(name)) + ".bin": the name never lands on disk.
func fileName(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:]) + ".bin"
}

// writeSyncClose writes raw and flushes it to the disk.
func writeSyncClose(f *os.File, raw []byte) error {
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// syncDir flushes the directory entry of a renamed file, so the new file is
// the one found after a crash.
func (s *fileStore) syncDir() error {
	if runtime.GOOS == "windows" {
		// A directory handle cannot be flushed there; the rename itself is
		// atomic on NTFS.
		return nil
	}
	d, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return err
	}
	return d.Close()
}

// nameError refuses a name that is not a secret name; it carries the name
// only.
func nameError(name string) error {
	return fmt.Errorf("secrets: name %q: %w", name, ErrBadName)
}

// validateValue refuses a value the store will not hold. The message names
// the secret and the size, never the value.
func validateValue(name, value string) error {
	if value == "" {
		return fmt.Errorf("secrets: %s: the value is empty (%w)", name, ErrBadValue)
	}
	if len(value) > MaxValueLen {
		return fmt.Errorf("secrets: %s: the value is %d bytes, over the %d-byte limit (%w)", name, len(value), MaxValueLen, ErrBadValue)
	}
	if strings.ContainsRune(value, 0) {
		return fmt.Errorf("secrets: %s: the value carries a NUL byte (%w)", name, ErrBadValue)
	}
	return nil
}
