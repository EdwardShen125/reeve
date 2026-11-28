package secrets

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func testKey() []byte { return bytes.Repeat([]byte{7}, 32) }

func open(t *testing.T, dir string, key []byte) Store {
	t.Helper()
	s, err := Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func fileOf(dir, name string) string {
	sum := sha256.Sum256([]byte(name))
	return filepath.Join(dir, hex.EncodeToString(sum[:])+".bin")
}

func TestSetGetRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, testKey())
	if err := s.Set("LLAM_KEY", "sk-live-123\nsecond line"); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get("LLAM_KEY")
	if err != nil || got != "sk-live-123\nsecond line" {
		t.Fatalf("Get = %q, %v", got, err)
	}
}

func TestGetMissingIsErrNoSuchSecret(t *testing.T) {
	s := open(t, t.TempDir(), testKey())
	_, err := s.Get("NOPE")
	if !errors.Is(err, ErrNoSuchSecret) {
		t.Fatalf("Get of a missing secret: %v", err)
	}
	if !strings.Contains(err.Error(), "NOPE") {
		t.Fatalf("error does not name the secret: %v", err)
	}
}

func TestSetOverwrites(t *testing.T) {
	s := open(t, t.TempDir(), testKey())
	for _, v := range []string{"first", "second-value-is-longer"} {
		if err := s.Set("K", v); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := s.Get("K"); got != "second-value-is-longer" {
		t.Fatalf("Get = %q", got)
	}
}

func TestDelete(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, testKey())
	if err := s.Set("A", "1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("A"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("A"); !errors.Is(err, ErrNoSuchSecret) {
		t.Fatalf("Get after delete: %v", err)
	}
	if _, err := os.Stat(fileOf(dir, "A")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file survived delete: %v", err)
	}
	if err := s.Delete("A"); !errors.Is(err, ErrNoSuchSecret) {
		t.Fatalf("delete of a missing secret: %v", err)
	}
}

func TestNamesSorted(t *testing.T) {
	s := open(t, t.TempDir(), testKey())
	for _, n := range []string{"zeta", "Alpha", "mid.dle", "_under"} {
		if err := s.Set(n, "v"); err != nil {
			t.Fatal(err)
		}
	}
	names, err := s.Names()
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"Alpha", "_under", "mid.dle", "zeta"}; !slices.Equal(names, want) {
		t.Fatalf("Names = %v, want %v", names, want)
	}
}

func TestCiphertextHidesValueAndName(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, testKey())
	if err := s.Set("LLAM_KEY", "sk-live-abcdef0123456789"); err != nil {
		t.Fatal(err)
	}
	// Every file in the directory (the secret's and the name index) hides
	// both, and none is named after the secret.
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("entries: %v %v", entries, err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), "LLAM") {
			t.Fatalf("file is named after the secret: %s", e.Name())
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte("sk-live-abcdef0123456789")) || bytes.Contains(raw, []byte("LLAM_KEY")) {
			t.Fatalf("%s carries the value or the name in the clear", e.Name())
		}
	}
	raw, err := os.ReadFile(fileOf(dir, "LLAM_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	// The same value under two names does not produce the same bytes.
	if err := s.Set("OTHER", "sk-live-abcdef0123456789"); err != nil {
		t.Fatal(err)
	}
	other, _ := os.ReadFile(fileOf(dir, "OTHER"))
	if bytes.Equal(raw, other) {
		t.Fatal("two files with one value are byte-identical")
	}
}

func TestTamperedByteFails(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, testKey())
	if err := s.Set("K", "value"); err != nil {
		t.Fatal(err)
	}
	p := fileOf(dir, "K")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = s.Get("K")
	var u *UnreadableError
	if !errors.As(err, &u) || u.Name != "K" {
		t.Fatalf("Get of a tampered file: %v", err)
	}
	if errors.Is(err, ErrNoSuchSecret) {
		t.Fatal("a tampered file reads as missing")
	}
	if err.Error() != "secret K is unreadable: it was written under another key" {
		t.Fatalf("error text: %q", err.Error())
	}
}

func TestStoreUnderAnotherKeyFails(t *testing.T) {
	dir := t.TempDir()
	if err := open(t, dir, testKey()).Set("K", "value"); err != nil {
		t.Fatal(err)
	}
	other := bytes.Repeat([]byte{9}, 32)
	s := open(t, dir, other)
	_, err := s.Get("K")
	var u *UnreadableError
	if !errors.As(err, &u) {
		t.Fatalf("Get under another key: %v", err)
	}
}

// The name is the AAD: a file copied under another name's hash does not
// open as that other secret.
func TestNameIsBoundIntoTheCiphertext(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, testKey())
	if err := s.Set("A", "value-of-a"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(fileOf(dir, "A"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileOf(dir, "B"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Get("B"); err == nil {
		t.Fatalf("A's file opened as B: %q", got)
	}
}

func TestPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}
	dir := filepath.Join(t.TempDir(), "secrets")
	s := open(t, dir, testKey())
	if err := s.Set("K", "value"); err != nil {
		t.Fatal(err)
	}
	di, err := os.Stat(dir)
	if err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode: %v %v", di.Mode().Perm(), err)
	}
	fi, err := os.Stat(fileOf(dir, "K"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode: %v %v", fi.Mode().Perm(), err)
	}
}

func TestSetIsAtomic(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, testKey())
	for _, n := range []string{"A", "B", "A"} {
		if err := s.Set(n, "v"); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Two secrets and the name index; nothing else, so no temp file was
	// left behind by any of the three writes.
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if len(names) != 3 {
		t.Fatalf("temp file left behind: %v", names)
	}
	for _, n := range names {
		if strings.HasPrefix(n, ".secret-") {
			t.Fatalf("temp file left behind: %v", names)
		}
	}
	if names, err := s.Names(); err != nil || !slices.Equal(names, []string{"A", "B"}) {
		t.Fatalf("Names = %v, %v", names, err)
	}
}

func TestValidation(t *testing.T) {
	s := open(t, t.TempDir(), testKey())
	badNames := []string{"", "with space", "with/slash", "a\nb", strings.Repeat("x", 121), "名前"}
	for _, n := range badNames {
		if err := s.Set(n, "v"); err == nil || !strings.Contains(err.Error(), "name") {
			t.Fatalf("Set with name %q: %v", n, err)
		}
		if _, err := s.Get(n); err == nil || !strings.Contains(err.Error(), "name") {
			t.Fatalf("Get with name %q: %v", n, err)
		}
		if err := s.Delete(n); err == nil || !strings.Contains(err.Error(), "name") {
			t.Fatalf("Delete with name %q: %v", n, err)
		}
	}
	secret := "the-value-that-must-not-be-echoed"
	for _, v := range []string{"", "a\x00b", strings.Repeat("x", MaxValueLen+1)} {
		err := s.Set("GOOD_NAME", v)
		if err == nil {
			t.Fatalf("Set accepted a value of %d bytes", len(v))
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "xxxx") {
			t.Fatalf("error echoes the value: %v", err)
		}
		if !strings.Contains(err.Error(), "GOOD_NAME") {
			t.Fatalf("error does not name the secret: %v", err)
		}
	}
	if err := s.Set("AT_LIMIT", strings.Repeat("x", MaxValueLen)); err != nil {
		t.Fatalf("a value of exactly the limit: %v", err)
	}
	// A name is not re-validated as a secret-looking word: the store takes any valid name.
	if err := s.Set("a.b-c_d", "v"); err != nil {
		t.Fatalf("dotted name: %v", err)
	}
}

func TestOpenRefusesAShortKey(t *testing.T) {
	if _, err := Open(t.TempDir(), []byte("short")); err == nil {
		t.Fatal("a key that is not 32 bytes opened a store")
	}
}

func TestValidName(t *testing.T) {
	for _, ok := range []string{"A", "LLAM_KEY", "a.b-c_d", strings.Repeat("n", 120)} {
		if !ValidName(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "a b", "a/b", strings.Repeat("n", 121), "é"} {
		if ValidName(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

// RFC 5869 appendix A, test case 1: the extract-and-expand over SHA-256
// (IKM 0x0b x 22, salt 0x00..0x0c, L = 42).
func TestHKDFRFC5869(t *testing.T) {
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	salt := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c}
	info := []byte{0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9}
	want := "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
	got := hex.EncodeToString(hkdfSHA256(ikm, salt, info, 42))
	if got != want {
		t.Fatalf("OKM = %s, want %s", got, want)
	}
}

func TestDeriveKey(t *testing.T) {
	k := DeriveKey(testKey())
	if len(k) != 32 {
		t.Fatalf("derived key is %d bytes", len(k))
	}
	if bytes.Equal(k, testKey()) {
		t.Fatal("the derived key is the enc key")
	}
	if !bytes.Equal(k, DeriveKey(testKey())) {
		t.Fatal("DeriveKey is not deterministic")
	}
	// The info string is bound in: another purpose yields another key.
	if bytes.Equal(k, hkdfSHA256(testKey(), nil, []byte("reeve/secrets/v2"), 32)) {
		t.Fatal("the info string is not bound in")
	}
}
