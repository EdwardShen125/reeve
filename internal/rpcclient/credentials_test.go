package rpcclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/EdwardShen125/reeve/internal/pairing"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// recordingServer answers every RPC with an empty result and keeps the
// headers it saw, in order.
type recordingServer struct {
	mu   sync.Mutex
	seen []http.Header
}

func (s *recordingServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.seen = append(s.seen, r.Header.Clone())
	s.mu.Unlock()
	w.Header().Set("Reeve-Protocol-Version", wire.ProtocolVersion)
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte(`{}`))
		return
	}
	var req struct {
		ID json.RawMessage `json:"id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{}}`))
}

func (s *recordingServer) last() http.Header {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen[len(s.seen)-1]
}

// A client with credentials signs every call and carries the bearer, with
// keyid equal to the key's node id; a key without a token signs and
// carries no Authorization (a pairing request or poll); a client without
// credentials never signs, which is the control endpoint's.
func TestCredentialsSignEveryRequest(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordingServer{}
	ts := httptest.NewServer(rec)
	t.Cleanup(ts.Close)

	c, err := New(ts.URL, Credentials{Token: "the-token", Key: key})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Call(context.Background(), "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil); err != nil {
		t.Fatal(err)
	}
	hdr := rec.last()
	id := pairing.KeyID(key.Public().(ed25519.PublicKey))
	if hdr.Get("Authorization") != "Bearer the-token" || hdr.Get("Signature") == "" || hdr.Get("Signature-Input") == "" || hdr.Get("Content-Digest") == "" {
		t.Fatalf("headers %v", hdr)
	}
	if !strings.Contains(hdr.Get("Signature-Input"), `keyid="`+id+`"`) || !strings.Contains(hdr.Get("Signature-Input"), `nonce="`) {
		t.Fatalf("signature input %s", hdr.Get("Signature-Input"))
	}
	first := hdr.Get("Signature")

	c2, err := New(ts.URL, Credentials{Key: key})
	if err != nil {
		t.Fatal(err)
	}
	if err := c2.Call(context.Background(), "reeve.pair.request", map[string]any{}, nil); err != nil {
		t.Fatal(err)
	}
	hdr = rec.last()
	if hdr.Get("Authorization") != "" || hdr.Get("Signature") == "" || hdr.Get("Signature") == first {
		t.Fatalf("tokenless headers %v", hdr)
	}
	// GET is signed too.
	if err := c2.Get(context.Background(), "/v1/card", new(map[string]any)); err != nil {
		t.Fatal(err)
	}
	if rec.last().Get("Signature") == "" {
		t.Fatal("GET not signed")
	}

	plain, err := New(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := plain.Call(context.Background(), "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil); err != nil {
		t.Fatal(err)
	}
	hdr = rec.last()
	if hdr.Get("Authorization") != "" || hdr.Get("Signature") != "" || hdr.Get("Signature-Input") != "" {
		t.Fatalf("a credential-less client signed: %v", hdr)
	}
	// Two credentials, or a key of the wrong size, are refused at New.
	if _, err := New(ts.URL, Credentials{}, Credentials{}); err == nil {
		t.Fatal("two credentials accepted")
	}
	if _, err := New(ts.URL, Credentials{Key: ed25519.PrivateKey(make([]byte, 10))}); err == nil {
		t.Fatal("a short key accepted")
	}
}

// The control-endpoint client never carries credentials.
func TestControlClientNeverSigns(t *testing.T) {
	c := serveControl(t)
	if c.has {
		t.Fatal("the control client carries credentials")
	}
	var p wire.Principal
	if err := c.Call(context.Background(), "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, &p); err != nil {
		t.Fatal(err)
	}
}
