package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// fakeSource is the approved pairings: one node with a token.
type fakeSource struct {
	pairs []Paired
	err   error
	mu    sync.Mutex
	touch []string
}

func (f *fakeSource) Pairings() ([]Paired, error) { return f.pairs, f.err }

func (f *fakeSource) Touch(nodeID string, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.touch = append(f.touch, nodeID)
	return nil
}

func (f *fakeSource) touches() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.touch)
}

// fakeVerifier stands in for pairing.Verifier (which imports this package,
// so a test here cannot): it checks the plumbing the resolver is
// responsible for, the key it was handed, the body, and a per-request
// nonce, and records what it was asked.
type fakeVerifier struct {
	mu    sync.Mutex
	seen  map[string]bool
	calls int
	last  ed25519.PublicKey
}

var errFake = errors.New("fake verifier: refused")

func (v *fakeVerifier) Verify(r *http.Request, body []byte, signingKey ed25519.PublicKey) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.calls++
	v.last = signingKey
	if r.Header.Get("Signature") == "" {
		return errFake
	}
	if id := SignatureKeyID(r); id != NodeID(signingKey) {
		return errFake
	}
	sum := sha256.Sum256(body)
	if r.Header.Get("Content-Digest") != "sha-256=: "+base64.StdEncoding.EncodeToString(sum[:])+" :" {
		return errFake
	}
	nonce := r.Header.Get("Test-Nonce")
	if nonce == "" || v.seen[nonce] {
		return errFake
	}
	if v.seen == nil {
		v.seen = map[string]bool{}
	}
	v.seen[nonce] = true
	return nil
}

var nonceCounter int

// signHeaders is what a paired client's signature looks like to the
// resolver: a Content-Digest over the body, a keyid and a fresh nonce.
func signHeaders(r *http.Request, key ed25519.PublicKey, body []byte) {
	sum := sha256.Sum256(body)
	r.Header.Set("Content-Digest", "sha-256=: "+base64.StdEncoding.EncodeToString(sum[:])+" :")
	r.Header.Set("Signature", "sig1=:AAAA:")
	r.Header.Set("Signature-Input", `sig1=("@method");keyid="`+NodeID(key)+`"`)
	nonceCounter++
	r.Header.Set("Test-Nonce", time.Now().Format(time.RFC3339Nano)+"/"+string(rune(nonceCounter)))
}

func pairedRequest(t *testing.T, token string, key ed25519.PrivateKey, body string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "http://target/v1/rpc", strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if key != nil {
		signHeaders(r, key.Public().(ed25519.PublicKey), []byte(body))
	}
	return r
}

func withHeader(r *http.Request, k, v string) *http.Request {
	r.Header.Set(k, v)
	return r
}

func withBody(r *http.Request, body string) *http.Request {
	r.Body = io.NopCloser(strings.NewReader(body))
	r.ContentLength = int64(len(body))
	return r
}

func resolverWith(src *fakeSource, v *fakeVerifier, owners func() []string) *PairingResolver {
	return NewPairingResolver(PairingOptions{Source: src, Verifier: v, OwnerNodes: owners})
}

func TestPairingResolverResolvesATokenWithAValidSignature(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	sum := sha256.Sum256([]byte("the-token"))
	src := &fakeSource{pairs: []Paired{{NodeID: NodeID(pub), SigningKey: pub, TokenSHA256: sum, Surfaces: []string{"exec"}}}}
	v := &fakeVerifier{}
	r := resolverWith(src, v, func() []string { return nil })
	body := `{"jsonrpc":"2.0"}`
	req := pairedRequest(t, "the-token", key, body)
	p, ok, err := r.Resolve(req)
	if err != nil || !ok {
		t.Fatalf("not resolved: %v", err)
	}
	if p.Subject != NodeID(pub) || p.Kind != "paired" || p.Source != "pairing" || p.Owner || len(p.Surfaces) != 1 {
		t.Fatalf("principal %+v", p)
	}
	if !bytes.Equal(v.last, pub) || src.touches() != 1 {
		t.Fatalf("verified with %x, touched %d times", v.last, src.touches())
	}
	// The body is back on the request, whole.
	restored, _ := io.ReadAll(req.Body)
	if string(restored) != body || req.ContentLength != int64(len(body)) {
		t.Fatalf("body after resolve: %q (%d)", restored, req.ContentLength)
	}
	// The pairing's own owner bit makes an owner.
	src.pairs[0].Owner = true
	if p, ok, _ := r.Resolve(pairedRequest(t, "the-token", key, body)); !ok || !p.Owner {
		t.Fatalf("owner pairing: %+v", p)
	}
	// So does owner.nodes, read at each resolution.
	src.pairs[0].Owner = false
	if p, ok, _ := r.Resolve(pairedRequest(t, "the-token", key, body)); ok && p.Owner {
		t.Fatalf("owner bit cleared but still owner: %+v", p)
	}
	r = resolverWith(src, v, func() []string { return []string{NodeID(pub)} })
	if p, ok, _ := r.Resolve(pairedRequest(t, "the-token", key, body)); !ok || !p.Owner {
		t.Fatalf("owner.nodes: %+v", p)
	}
}

// Every failure is "not resolved" with no error: no bearer, a wrong token,
// a missing signature, a signature under another key, a changed body, a
// replay, and a body over MaxBody. Only a store fault is an error.
func TestPairingResolverNeverFallsThrough(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, other, _ := ed25519.GenerateKey(rand.Reader)
	_ = otherPub
	src := &fakeSource{pairs: []Paired{{NodeID: NodeID(pub), SigningKey: pub, TokenSHA256: sha256.Sum256([]byte("the-token"))}}}
	v := &fakeVerifier{}
	r := resolverWith(src, v, nil)
	body := `{"jsonrpc":"2.0"}`
	cases := []struct {
		name string
		req  *http.Request
	}{
		{"no bearer", pairedRequest(t, "", key, body)},
		{"basic auth", withHeader(pairedRequest(t, "", key, body), "Authorization", "Basic abc")},
		{"empty bearer", withHeader(pairedRequest(t, "", key, body), "Authorization", "Bearer ")},
		{"wrong token", pairedRequest(t, "another-token", key, body)},
		{"no signature", pairedRequest(t, "the-token", nil, body)},
		{"another key", pairedRequest(t, "the-token", other, body)},
		{"changed body", withBody(pairedRequest(t, "the-token", key, body), `{"jsonrpc":"2.0","x":1}`)},
		{"over MaxBody", withBody(pairedRequest(t, "the-token", key, body), strings.Repeat(" ", wire.MaxBody+1))},
	}
	for _, c := range cases {
		p, ok, err := r.Resolve(c.req)
		if err != nil || ok {
			t.Errorf("%s: resolved %+v (%v)", c.name, p, err)
		}
	}
	// A replay: the same signed headers twice, the second is not resolved.
	req := pairedRequest(t, "the-token", key, body)
	if _, ok, _ := r.Resolve(req); !ok {
		t.Fatal("first copy not resolved")
	}
	replay := pairedRequest(t, "the-token", key, body)
	replay.Header = req.Header.Clone()
	if _, ok, _ := r.Resolve(replay); ok {
		t.Fatal("a replay resolved")
	}
	if src.touches() != 1 {
		t.Fatalf("a refused request touched the pairing: %d", src.touches())
	}
	// Nil source or verifier resolves nobody.
	if _, ok, _ := NewPairingResolver(PairingOptions{}).Resolve(pairedRequest(t, "the-token", key, body)); ok {
		t.Fatal("resolved without a source")
	}
	// A store fault is an error, not a silent refusal.
	src.err = errors.New("bolt")
	if _, _, err := r.Resolve(pairedRequest(t, "the-token", key, body)); err == nil {
		t.Fatal("a store fault was swallowed")
	}
}

func TestBearerToken(t *testing.T) {
	for _, c := range []struct {
		h    string
		want string
		ok   bool
	}{
		{"Bearer abc", "abc", true},
		{"bearer abc", "abc", true},
		{"Bearer   abc  ", "abc", true},
		{"Bearer a b", "", false},
		{"Bearer", "", false},
		{"Basic abc", "", false},
		{"", "", false},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Authorization", c.h)
		got, ok := BearerToken(r)
		if got != c.want || ok != c.ok {
			t.Errorf("%q: %q %v", c.h, got, ok)
		}
	}
}

func TestSignatureKeyID(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	r := pairedRequest(t, "", key, "{}")
	if got := SignatureKeyID(r); got != NodeID(pub) {
		t.Fatalf("keyid %q", got)
	}
	r = httptest.NewRequest(http.MethodPost, "/", nil)
	if SignatureKeyID(r) != "" {
		t.Fatal("a request without a signature has a keyid")
	}
	r.Header.Set("Signature-Input", "not a dictionary")
	if SignatureKeyID(r) != "" {
		t.Fatal("a broken Signature-Input has a keyid")
	}
}

func TestReadAndRestoreOnABodylessRequest(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if body, ok := readAndRestore(r); !ok || body != nil {
		t.Fatalf("%q %v", body, ok)
	}
	r = httptest.NewRequest(http.MethodGet, "/", bytes.NewReader(nil))
	if body, ok := readAndRestore(r); !ok || len(body) != 0 {
		t.Fatalf("%q %v", body, ok)
	}
}
