// Package secrets is the node's secret store: the values a profile names
// (PROTOCOL section 8.6, `env_key` and `*_FROM`), in the platform's OS
// keychain where there is one and the sealed files under
// <data root>/secrets for the rest. The sealed index under that directory
// says, per name, which of the two holds the value, so a mixed store reads
// each value from where it was written and nothing moves by itself. The
// file key is HKDF-SHA256 of the node's X25519 enc key (identity/
// enc.key), so a copied secrets directory is unreadable without the
// identity directory; a keychain item is a digest of the node id and the
// name, so neither is in the keychain in the clear.
//
// Nothing here logs, and no error carries a value.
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

// indexFile holds the names and where each value is, sealed under the same
// key: a file is named by the hash of its name, so without it Names could
// not list anything. The names are therefore not on disk in the clear
// either, and Names never asks the keychain.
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

// Open opens the store under dir with every value a sealed file, creating
// it 0700. key is the 32-byte AES-256 key (DeriveKey of the node's enc
// key). This is the file backend alone, for a caller that wants no
// keychain (the daemon's own tests); serve chooses through OpenWith.
func Open(dir string, key []byte) (Store, error) {
	return openWith(dir, key, nil, BackendFile, "")
}

// OpenWith opens the store under dir with new values in the platform's OS
// keychain when opt.Backend is auto or keychain and the platform has one
// (the login keychain on macOS, Credential Manager on Windows, the Secret
// Service on Linux), and in sealed files otherwise; a value the keychain
// cannot hold goes to the files under auto and is refused under keychain.
// The sealed index records the backend per name, so a value is always read
// from where it was written. opt.NodeID binds the keychain items to this
// node. keychain without a keychain on this machine is an error naming the
// config key; auto and file never are.
func OpenWith(dir string, key []byte, opt Options) (Store, error) {
	choice := opt.Backend
	if choice == "" {
		choice = BackendAuto
	}
	kc, err := resolveBackend(choice, platformKeychain)
	if err != nil {
		return nil, err
	}
	return openWith(dir, key, kc, choice, opt.NodeID)
}

// openWith is the constructor over a chosen keychain (nil: files only) and
// the configured choice, which decides what a new name the keychain
// declines gets.
func openWith(dir string, key []byte, kc keychain, choice Backend, nodeID string) (Store, error) {
	if len(key) != 32 {
		return nil, errors.New("secrets: the store key must be 32 bytes")
	}
	if kc != nil && nodeID == "" {
		return nil, errors.New("secrets: the keychain backend needs the node id its items are bound to")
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
	return &store{dir: dir, aead: aead, kc: kc, choice: choice, node: nodeID}, nil
}

// store is Store over one directory and, when there is one, the platform's
// keychain. A file value is hex(sha256(name)) + ".bin", 0600: nonceLen
// random bytes then the AES-256-GCM seal of the UTF-8 value with the name
// as AAD. A keychain value is the item under the digest of the node id and
// the name. The name is on disk only as its hash, and inside the sealed
// index with its backend.
type store struct {
	dir  string
	aead cipher.AEAD
	// kc is the keychain new values go to; nil when every value is a file.
	kc keychain
	// choice is secrets.backend: under keychain a new value the keychain
	// declines is refused; under auto it goes to the files.
	choice Backend
	// node is the node id the keychain items are bound to.
	node string
	// mu serializes the index's read-modify-write behind Set and Delete.
	mu sync.Mutex
}

// Backend is where a new value goes.
func (s *store) Backend() Backend {
	if s.kc == nil {
		return BackendFile
	}
	return BackendKeychain
}

// Get returns the value of name, from the backend the index records: a
// name the index places in the keychain is never read from a file under
// the same hash, and a keychain that cannot be reached is
// *UnavailableError, not a fallback. An index that cannot be read leaves
// the backend unknown, so the keychain is asked first and then the files.
func (s *store) Get(name string) (string, error) {
	if !ValidName(name) {
		return "", nameError(name)
	}
	entries, ierr := s.index()
	if s.kc == nil {
		// A file-only store refuses a name the index places in the
		// keychain: the value is there, not here.
		if ierr == nil && entries[name] == BackendKeychain {
			return "", s.withoutKeychain(name)
		}
		return s.getFile(name)
	}
	if ierr == nil && entries[name] != BackendKeychain {
		return s.getFile(name)
	}
	if ierr != nil && !errors.Is(ierr, ErrIndexUnreadable) {
		return "", ierr
	}
	v, err := s.fromKeychain(name)
	if err == nil || !errors.Is(err, ErrNoSuchSecret) {
		return v, err
	}
	// The item is gone. With the index unreadable the files may still
	// hold it; with the index saying keychain it reads as not set, so
	// doctor says so and `set` writes it again.
	if ierr == nil {
		return "", fmt.Errorf("secret %s: %w", name, ErrNoSuchSecret)
	}
	return s.getFile(name)
}

// fromKeychain reads name's item; a missing item is ErrNoSuchSecret naming
// the name, anything else is *UnavailableError.
func (s *store) fromKeychain(name string) (string, error) {
	v, err := s.kc.Get(s.digest(name))
	if err != nil {
		return "", s.keychainError(name, err)
	}
	return v, nil
}

// Set stores value under name, replacing what was there. A new name goes
// to the store's backend, except that under auto a value the keychain
// cannot hold goes to the files; a name the index already records keeps
// its backend, so nothing is moved by a re-set, and a keychain name whose
// new value the keychain declines is refused (rm, then set, moves it).
// The write is atomic: the value goes to its backend first, then the
// index follows, so a crash never leaves an index naming a value that was
// not written. An index that cannot be read is never overwritten.
func (s *store) Set(name, value string) error {
	if !ValidName(name) {
		return nameError(name)
	}
	if err := validateValue(name, value); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.index()
	if err != nil {
		return err
	}
	where := entries[name]
	if where != BackendFile && where != BackendKeychain {
		where = ""
	}
	switch {
	case where == BackendKeychain && s.kc == nil:
		return s.withoutKeychain(name)
	case where == BackendKeychain:
		if err := s.kc.Accepts(value); err != nil {
			return fmt.Errorf("secrets: %s: %w", name, err)
		}
		if err := s.kc.Put(s.digest(name), value); err != nil {
			return s.keychainError(name, err)
		}
	case where == "" && s.kc != nil:
		if err := s.kc.Accepts(value); err == nil {
			if err := s.kc.Put(s.digest(name), value); err != nil {
				return s.keychainError(name, err)
			}
			where = BackendKeychain
		} else if s.choice == BackendKeychain {
			return fmt.Errorf("secrets: %s: %w", name, err)
		}
	}
	if where != BackendKeychain {
		if err := s.writeFile(name, []byte(value)); err != nil {
			return fmt.Errorf("secret %s: %w", name, err)
		}
		where = BackendFile
	}
	entries[name] = where
	return s.writeIndex(entries)
}

// Delete removes name from the backend the index records, then the index;
// a name the store does not hold is ErrNoSuchSecret. An entry whose
// keychain item is gone is cleared and still answers ErrNoSuchSecret; a
// keychain that cannot be reached keeps the entry (the value may be
// there). A name the index does not list clears a keychain item under its
// digest too, so the orphan of a failed Set cannot linger.
func (s *store) Delete(name string) error {
	if !ValidName(name) {
		return nameError(name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.index()
	if err != nil {
		return err
	}
	if entries[name] == BackendKeychain {
		if s.kc == nil {
			return s.withoutKeychain(name)
		}
		err := s.kc.Remove(s.digest(name))
		if err != nil && !errors.Is(err, ErrNoSuchSecret) {
			return s.keychainError(name, err)
		}
		delete(entries, name)
		if err := s.writeIndex(entries); err != nil {
			return err
		}
		if err != nil {
			// The item was gone: the entry is cleared, and the answer is
			// what a missing file answers.
			return fmt.Errorf("secret %s: %w", name, ErrNoSuchSecret)
		}
		return nil
	}
	if err := os.Remove(s.path(name)); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("secret %s: %w", name, err)
		}
		if s.kc != nil {
			if kerr := s.kc.Remove(s.digest(name)); kerr != nil && !errors.Is(kerr, ErrNoSuchSecret) {
				return s.keychainError(name, kerr)
			}
		}
		return fmt.Errorf("secret %s: %w", name, ErrNoSuchSecret)
	}
	delete(entries, name)
	return s.writeIndex(entries)
}

// Names lists the secrets the store holds, sorted: the sealed index, less
// the file names whose file is gone. A keychain name is listed without
// asking the keychain.
func (s *store) Names() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.index()
	if err != nil {
		return nil, err
	}
	var held []string
	for n, where := range entries {
		if where == BackendFile {
			if _, err := os.Stat(s.path(n)); err != nil {
				continue
			}
		}
		held = append(held, n)
	}
	slices.Sort(held)
	return held, nil
}

// index reads the sealed index: name to backend. A missing one is an empty
// store; one that does not open, or that names a backend this build does
// not know, is ErrIndexUnreadable, never an empty list that would quietly
// orphan every value. An index written before the keychain (M5.2: a JSON
// array of names) is every name under the files.
func (s *store) index() (map[string]Backend, error) {
	raw, err := os.ReadFile(filepath.Join(s.dir, indexFile))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return map[string]Backend{}, nil
		}
		return nil, fmt.Errorf("secrets: %s: %w", s.dir, err)
	}
	plain, ok := s.open(raw, []byte(indexFile))
	if !ok {
		return nil, ErrIndexUnreadable
	}
	if len(plain) > 0 && plain[0] == '[' {
		var names []string
		if err := json.Unmarshal(plain, &names); err != nil {
			return nil, ErrIndexUnreadable
		}
		entries := make(map[string]Backend, len(names))
		for _, n := range names {
			entries[n] = BackendFile
		}
		return entries, nil
	}
	entries := map[string]Backend{}
	if err := json.Unmarshal(plain, &entries); err != nil {
		return nil, ErrIndexUnreadable
	}
	for _, where := range entries {
		if where != BackendFile && where != BackendKeychain {
			return nil, fmt.Errorf("%w: it names the backend %q", ErrIndexUnreadable, where)
		}
	}
	return entries, nil
}

// writeIndex seals the entries into the index, atomically.
func (s *store) writeIndex(entries map[string]Backend) error {
	if entries == nil {
		entries = map[string]Backend{}
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		return fmt.Errorf("secrets: %w", err)
	}
	if err := s.write(filepath.Join(s.dir, indexFile), raw, []byte(indexFile)); err != nil {
		return fmt.Errorf("secrets: %w", err)
	}
	return nil
}

// digest is name's keychain item under this node.
func (s *store) digest(name string) string {
	return digest(s.node, name)
}

// keychainError turns a keychain failure on name into the store's: a
// missing item is ErrNoSuchSecret naming the name, anything else is
// *UnavailableError, whose text names the digest and the keychain's own
// reason (neither the name nor a value).
func (s *store) keychainError(name string, err error) error {
	if errors.Is(err, ErrNoSuchSecret) {
		return fmt.Errorf("secret %s: %w", name, ErrNoSuchSecret)
	}
	return &UnavailableError{Name: name, Digest: s.digest(name), Err: err}
}

// withoutKeychain is the file-only store's answer for a name the index
// places in the keychain.
func (s *store) withoutKeychain(name string) error {
	return &UnavailableError{Name: name, Digest: s.digest(name), Err: fmt.Errorf("this store was opened without the keychain (%w)", ErrKeychainUnavailable)}
}

// getFile reads name's sealed file; a missing file is ErrNoSuchSecret.
func (s *store) getFile(name string) (string, error) {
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

// writeFile seals value under name's hash, atomically.
func (s *store) writeFile(name string, value []byte) error {
	return s.write(s.path(name), value, []byte(name))
}

// open is AEAD open over the file layout: nonceLen random bytes then the
// seal. Too short to hold a nonce and a tag is unreadable as well.
func (s *store) open(raw, aad []byte) ([]byte, bool) {
	if len(raw) < nonceLen+s.aead.Overhead() {
		return nil, false
	}
	plain, err := s.aead.Open(nil, raw[:nonceLen], raw[nonceLen:], aad)
	if err != nil {
		return nil, false
	}
	return plain, true
}

// seal is AEAD seal over the file layout: nonceLen random bytes then the
// seal of plain under aad.
func (s *store) seal(plain, aad []byte) ([]byte, error) {
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, plain, aad), nil
}

// write seals plain under aad and publishes it atomically at path, 0600:
// the seal goes to a temp file in the directory, is fsynced, and is
// renamed over the old one, so a crash never leaves a half-written secret.
func (s *store) write(path string, plain, aad []byte) error {
	raw, err := s.seal(plain, aad)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, ".secret-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // a no-op once the rename took it
	if err := writeSyncClose(tmp, raw); err != nil {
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
func (s *store) path(name string) string {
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
func (s *store) syncDir() error {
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
