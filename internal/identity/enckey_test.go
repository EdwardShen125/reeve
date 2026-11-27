package identity

import (
	"bytes"
	"crypto/ecdh"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// EnsureEncKey creates the key once, 0600 under a 0700 directory, and
// answers the same key on every later call; the public key derives from it.
func TestEnsureEncKeyCreatesOnceAndKeepsIt(t *testing.T) {
	home := t.TempDir()
	priv, pub, err := EnsureEncKey(home)
	if err != nil {
		t.Fatal(err)
	}
	if len(priv) != encKeyLen || len(pub) != 32 {
		t.Fatalf("keys %d %d", len(priv), len(pub))
	}
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil || !bytes.Equal(k.PublicKey().Bytes(), pub) {
		t.Fatalf("public does not derive from private: %v", err)
	}
	priv2, pub2, err := EnsureEncKey(home)
	if err != nil || !bytes.Equal(priv, priv2) || !bytes.Equal(pub, pub2) {
		t.Fatalf("second call answered another key: %v", err)
	}
	if runtime.GOOS != "windows" {
		assertMode(t, filepath.Join(home, "identity"), 0o700)
		assertMode(t, filepath.Join(home, "identity", "enc.key"), 0o600)
	}
	// Nothing else was left behind: no temp file survived the publish.
	entries, _ := os.ReadDir(filepath.Join(home, "identity"))
	if len(entries) != 1 {
		t.Fatalf("identity dir holds %d entries", len(entries))
	}
}

// A corrupt enc.key is an error, never a regeneration: the sealed tokens
// would be unreadable with nothing to point at.
func TestEnsureEncKeyRefusesACorruptFile(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "identity"), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "identity", "enc.key")
	for _, raw := range []string{"", "not base64!!", "AAAA", "c2hvcnQ=\n"} {
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := EnsureEncKey(home)
		if err == nil || !strings.Contains(err.Error(), "not an x25519 private key") {
			t.Fatalf("%q: accepted or misreported: %v", raw, err)
		}
		b, _ := os.ReadFile(path)
		if string(b) != raw {
			t.Fatalf("%q: the file was rewritten", raw)
		}
	}
}

// Two starters on one fresh data root end on one key.
func TestEnsureEncKeyConcurrentStartsAgree(t *testing.T) {
	home := t.TempDir()
	var wg sync.WaitGroup
	pubs := make([][]byte, 4)
	errs := make([]error, 4)
	for i := range pubs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, pubs[i], errs[i] = EnsureEncKey(home)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
		if !bytes.Equal(pubs[i], pubs[0]) {
			t.Fatalf("start %d produced another key", i)
		}
	}
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	if fi.Mode().Perm() != want {
		t.Fatalf("%s is %o, want %o", path, fi.Mode().Perm(), want)
	}
}

// The pairings file is a 0600 file under identity/, written atomically, and
// read back whole; a missing file is empty and a damaged one is an error.
func TestPairingsFileRoundTrip(t *testing.T) {
	home := t.TempDir()
	m, err := ReadPairings(home)
	if err != nil || len(m) != 0 {
		t.Fatalf("missing file: %v %v", m, err)
	}
	m = PairingsFile{
		"ed19:0123456789abcdef": {URL: "http://target:4747", Token: "t-ok", Name: "target", Surfaces: []string{"exec"}, PairedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)},
	}
	if err := WritePairings(home, m); err != nil {
		t.Fatal(err)
	}
	assertMode(t, filepath.Join(home, "identity"), 0o700)
	path := PairingsPath(home)
	assertMode(t, path, 0o600)
	back, err := ReadPairings(home)
	if err != nil {
		t.Fatal(err)
	}
	if got := back["ed19:0123456789abcdef"]; got.Token != "t-ok" || got.URL != "http://target:4747" || got.Name != "target" || len(got.Surfaces) != 1 || !got.PairedAt.Equal(m["ed19:0123456789abcdef"].PairedAt) {
		t.Fatalf("round trip: %+v", got)
	}
	// No temp file was left behind, and the token is in the file only.
	entries, _ := os.ReadDir(filepath.Join(home, "identity"))
	if len(entries) != 1 {
		t.Fatalf("identity dir holds %d entries", len(entries))
	}
	// An overwrite replaces the file atomically: the mode stays 0600.
	m["ed19:0123456789abcdef"] = Pairing{URL: "http://target:4747", Token: "t-new"}
	if err := WritePairings(home, m); err != nil {
		t.Fatal(err)
	}
	assertMode(t, path, 0o600)
	if back, _ := ReadPairings(home); back["ed19:0123456789abcdef"].Token != "t-new" {
		t.Fatalf("overwrite: %+v", back)
	}
	// A damaged file is an error, never an empty map that would drop
	// pairings the owner approved.
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPairings(home); err == nil {
		t.Fatal("a damaged file read as empty")
	}
	// An empty file is empty, not damaged.
	if err := os.WriteFile(path, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if m, err := ReadPairings(home); err != nil || len(m) != 0 {
		t.Fatalf("empty file: %v %v", m, err)
	}
}
