package identity

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// The owner is whoever reached the daemon over the control endpoint: the
// control handler marks the request, and FromContext is how the daemon reads
// it back. A request that arrived on any other listener carries nothing, and
// marking never changes the request the caller handed in.
func TestOwnerTravelsInTheRequestContext(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/v1/rpc", nil)
	if _, ok := FromContext(r.Context()); ok {
		t.Fatal("an unmarked request carried a principal")
	}
	marked := WithOwner(r)
	p, ok := FromContext(marked.Context())
	// Principal carries a slice (Surfaces), so it is compared deeply.
	if !ok || !reflect.DeepEqual(p, Owner) {
		t.Fatalf("got ok=%v %+v, want the owner %+v", ok, p, Owner)
	}
	if !p.Owner || p.Source != "control" || p.Kind != "local" {
		t.Fatalf("owner principal shape: %+v", p)
	}
	if _, ok := FromContext(r.Context()); ok {
		t.Fatal("WithOwner changed the caller's request")
	}
}

// fixedResolver answers every request with p when claim is set, counts its
// calls, and remembers the request so a test can prove the resolver saw it.
type fixedResolver struct {
	p     wire.Principal
	claim bool
	calls *int
	seen  **http.Request
}

func (f fixedResolver) Resolve(r *http.Request) (wire.Principal, bool, error) {
	*f.calls++
	if f.seen != nil {
		*f.seen = r
	}
	return f.p, f.claim, nil
}

// The first resolver that claims the caller wins: a second one that would
// answer differently for the same request is never consulted, and an error
// stops the chain instead of falling through to the next resolver.
func TestChainStopsAtFirstMatch(t *testing.T) {
	first, second := wire.Principal{Subject: "first", Kind: "network", Source: "tailscale"}, wire.Principal{Subject: "second", Kind: "paired", Source: "pairing", Owner: true}
	var firstCalls, secondCalls int
	var seen *http.Request
	chain := Chain{
		fixedResolver{p: first, claim: true, calls: &firstCalls, seen: &seen},
		fixedResolver{p: second, claim: true, calls: &secondCalls},
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/rpc", nil)
	p, ok, err := chain.Resolve(r)
	if err != nil || !ok || !reflect.DeepEqual(p, first) {
		t.Fatalf("got ok=%v err=%v %+v, want the first resolver's answer", ok, err, p)
	}
	if firstCalls != 1 || secondCalls != 0 {
		t.Fatalf("calls: first %d, second %d; the chain went past the first match", firstCalls, secondCalls)
	}
	if seen != r {
		t.Fatal("the resolver did not receive the request")
	}

	// A resolver that does not claim the caller is "not mine": the chain
	// moves on and the next answer is the one that counts.
	var passCalls int
	chain = Chain{
		fixedResolver{p: first, calls: &passCalls},
		fixedResolver{p: second, claim: true, calls: &secondCalls},
	}
	secondCalls = 0
	if p, ok, _ = chain.Resolve(r); !ok || !reflect.DeepEqual(p, second) {
		t.Fatalf("got ok=%v %+v, want the second resolver's answer", ok, p)
	}
	if passCalls != 1 || secondCalls != 1 {
		t.Fatalf("calls: pass %d, second %d", passCalls, secondCalls)
	}

	// An error is never an allow and never a fall-through.
	var laterCalls int
	chain = Chain{failingResolver{}, fixedResolver{p: second, claim: true, calls: &laterCalls}}
	if _, ok, err := chain.Resolve(r); err == nil || ok {
		t.Fatalf("an error fell through to a later resolver: ok=%v err=%v", ok, err)
	}
	if laterCalls != 0 {
		t.Fatal("a later resolver ran after an error")
	}

	empty := Chain{}
	if _, ok, _ := empty.Resolve(r); ok {
		t.Fatal("empty chain matched")
	}
}

type failingResolver struct{}

func (failingResolver) Resolve(*http.Request) (wire.Principal, bool, error) {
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
