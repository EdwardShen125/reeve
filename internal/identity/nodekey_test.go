package identity

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"testing"
)

// TestEnsureNodeKeyConcurrentStartsAgreeOnOneKey starts two daemons on one
// fresh data root at once, many times: both must end with the same key, and
// that key must be the one on disk. The loser must never answer with a key
// it generated and then had overwritten.
func TestEnsureNodeKeyConcurrentStartsAgreeOnOneKey(t *testing.T) {
	const starts, iterations = 2, 100
	root := t.TempDir()
	for i := range iterations {
		home := filepath.Join(root, strconv.Itoa(i))
		keys := make([]ed25519.PrivateKey, starts)
		errs := make([]error, starts)
		var wg sync.WaitGroup
		for g := range starts {
			wg.Add(1)
			go func() {
				defer wg.Done()
				k, err := EnsureNodeKey(home)
				errs[g] = err
				if err == nil {
					keys[g] = k
				}
			}()
		}
		wg.Wait()
		for g, err := range errs {
			if err != nil {
				t.Fatalf("iteration %d, start %d: %v", i, g, err)
			}
		}
		if !keys[0].Equal(keys[1]) {
			t.Fatalf("iteration %d: two starts produced two keys", i)
		}
		onDisk, err := parseKey(mustRead(t, filepath.Join(home, "identity", "node.key")))
		if err != nil {
			t.Fatalf("iteration %d: on disk: %v", i, err)
		}
		if !onDisk.Equal(keys[0]) {
			t.Fatalf("iteration %d: the answer is not the key on disk", i)
		}
	}
}

// Where hard links are not supported (FAT, exFAT, some network shares) the
// O_EXCL create publishes instead, with the same one-key guarantee under
// concurrent starts and the same 0600 mode.
func TestEnsureNodeKeyFallsBackWhenHardLinksFail(t *testing.T) {
	unsupported := errors.New("link: operation not supported on this filesystem")
	link = func(_, _ string) error { return unsupported }
	t.Cleanup(func() { link = os.Link })

	root := t.TempDir()
	for i := range 30 {
		home := filepath.Join(root, strconv.Itoa(i))
		var (
			wg   sync.WaitGroup
			keys = make([]ed25519.PrivateKey, 2)
			errs = make([]error, 2)
		)
		for g := range keys {
			wg.Add(1)
			go func() {
				defer wg.Done()
				keys[g], errs[g] = EnsureNodeKey(home)
			}()
		}
		wg.Wait()
		for g, err := range errs {
			if err != nil {
				t.Fatalf("iteration %d, start %d: %v", i, g, err)
			}
		}
		if !keys[0].Equal(keys[1]) {
			t.Fatalf("iteration %d: two keys from the fallback", i)
		}
		onDisk, err := parseKey(mustRead(t, filepath.Join(home, "identity", "node.key")))
		if err != nil || !onDisk.Equal(keys[0]) {
			t.Fatalf("iteration %d: on disk %v", i, err)
		}
		entries, err := os.ReadDir(filepath.Join(home, "identity"))
		if err != nil || len(entries) != 1 || entries[0].Name() != "node.key" {
			t.Fatalf("iteration %d: identity dir after the fallback: %v %v", i, entries, err)
		}
	}

	// A publish that cannot create the file is an error, and the candidate
	// is discarded with it. (Root writes into a 0500 directory regardless.)
	// Windows ignores the mode and protects the directory with an ACL, so
	// the premise cannot be built there.
	if os.Geteuid() == 0 || runtime.GOOS == "windows" {
		return
	}
	home := filepath.Join(root, "unwritable")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, "identity"), 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(home, "identity"), 0o700) })
	if _, err := EnsureNodeKey(home); err == nil {
		t.Fatal("EnsureNodeKey succeeded although the identity directory is not writable")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The identity directory is the key's first line of defence: 0700 on every
// Unix. Go reports 0666 for every mode on Windows, where the profile ACL
// protects it instead.
func TestIdentityDirectoryIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits are not reported on Windows")
	}
	home := t.TempDir()
	if _, err := EnsureNodeKey(home); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(home, "identity"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("identity dir mode %v, want 0700", fi.Mode().Perm())
	}
	// Publishing leaves no temp file behind.
	entries, err := os.ReadDir(filepath.Join(home, "identity"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "node.key" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("identity dir holds %v, want only node.key", names)
	}
}
