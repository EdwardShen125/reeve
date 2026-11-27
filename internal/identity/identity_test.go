package identity

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/wire"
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

// fixedResolver answers every address with p when claim is set, and counts
// its calls.
type fixedResolver struct {
	p     wire.Principal
	claim bool
	calls *int
}

func (f fixedResolver) Resolve(string) (wire.Principal, bool, error) {
	*f.calls++
	return f.p, f.claim, nil
}

// The first resolver that claims the caller wins: a second one that would
// answer differently for the same address is never consulted, and an error
// stops the chain instead of falling through to the next resolver.
func TestChainStopsAtFirstMatch(t *testing.T) {
	first, second := wire.Principal{Subject: "first", Kind: "network", Source: "tailscale"}, wire.Principal{Subject: "second", Kind: "paired", Source: "pairing", Owner: true}
	var firstCalls, secondCalls int
	chain := Chain{
		fixedResolver{p: first, claim: true, calls: &firstCalls},
		fixedResolver{p: second, claim: true, calls: &secondCalls},
	}
	p, ok, err := chain.Resolve("10.0.0.2:1")
	if err != nil || !ok || p != first {
		t.Fatalf("got ok=%v err=%v %+v, want the first resolver's answer", ok, err, p)
	}
	if firstCalls != 1 || secondCalls != 0 {
		t.Fatalf("calls: first %d, second %d; the chain went past the first match", firstCalls, secondCalls)
	}

	// A resolver that does not claim the caller is "not mine": the chain
	// moves on and the next answer is the one that counts.
	var passCalls int
	chain = Chain{
		fixedResolver{p: first, calls: &passCalls},
		fixedResolver{p: second, claim: true, calls: &secondCalls},
	}
	secondCalls = 0
	if p, ok, _ = chain.Resolve("10.0.0.2:1"); !ok || p != second {
		t.Fatalf("got ok=%v %+v, want the second resolver's answer", ok, p)
	}
	if passCalls != 1 || secondCalls != 1 {
		t.Fatalf("calls: pass %d, second %d", passCalls, secondCalls)
	}

	// An error is never an allow and never a fall-through.
	chain = Chain{Loopback{}, failingResolver{}, fixedResolver{p: second, claim: true, calls: &secondCalls}}
	if _, ok, err := chain.Resolve("127.0.0.1:1"); err != nil || !ok {
		t.Fatalf("loopback through the chain: ok=%v err=%v", ok, err)
	}
	if _, ok, err := chain.Resolve("10.0.0.2:1"); err == nil || ok {
		t.Fatalf("an error fell through to a later resolver: ok=%v err=%v", ok, err)
	}

	empty := Chain{}
	if _, ok, _ := empty.Resolve("127.0.0.1:1"); ok {
		t.Fatal("empty chain matched")
	}
}

type failingResolver struct{}

func (failingResolver) Resolve(string) (wire.Principal, bool, error) {
	return wire.Principal{}, false, errors.New("whois unreachable")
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
