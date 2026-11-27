package identity

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLoopbackResolver(t *testing.T) {
	r := Loopback{}
	for _, addr := range []string{"127.0.0.1:5000", "127.0.0.1:1", "[::1]:44"} {
		p, ok, err := r.Resolve(addr)
		if err != nil || !ok {
			t.Fatalf("%s: ok=%v err=%v", addr, ok, err)
		}
		if p.Subject != "local" || p.Kind != "local" || !p.Owner || p.Source != "loopback" {
			t.Errorf("%s: got %+v", addr, p)
		}
	}
	for _, addr := range []string{"192.0.2.1:1234", "[2001:db8::1]:4747", "garbage", ""} {
		if _, ok, err := r.Resolve(addr); ok || err != nil {
			t.Errorf("%s: ok=%v err=%v, want not resolved", addr, ok, err)
		}
	}
}

func TestChainStopsAtFirstMatch(t *testing.T) {
	c := Chain{Loopback{}}
	if _, ok, _ := c.Resolve("127.0.0.1:1"); !ok {
		t.Fatal("chain lost the match")
	}
	if _, ok, _ := c.Resolve("10.0.0.2:1"); ok {
		t.Fatal("chain matched a non-loopback address")
	}
	empty := Chain{}
	if _, ok, _ := empty.Resolve("127.0.0.1:1"); ok {
		t.Fatal("empty chain matched")
	}
}

func TestEnsureNodeKeyIsStableAndPrivate(t *testing.T) {
	home := t.TempDir()
	k1, err := EnsureNodeKey(home)
	if err != nil {
		t.Fatal(err)
	}
	id1 := NodeID(k1.Public())
	if !strings.HasPrefix(id1, "ed19:") || len(id1) != len("ed19:")+16 {
		t.Fatalf("node id %q", id1)
	}
	k2, err := EnsureNodeKey(home)
	if err != nil {
		t.Fatal(err)
	}
	if NodeID(k2.Public()) != id1 || !k2.Equal(k1) {
		t.Fatal("key changed between calls")
	}
	path := filepath.Join(home, "identity", "node.key")
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Go reports 0666 for every file on Windows; there the key is protected by
	// the profile ACL, not a mode bit. The 0600 claim is Unix-only.
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", fi.Mode().Perm())
	}
	// A corrupt key must be an error, never a silent regeneration: a new key
	// is a new node id, and every pairing would break with no explanation.
	if err := os.WriteFile(path, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureNodeKey(home); err == nil {
		t.Fatal("corrupt key file accepted")
	}
}
