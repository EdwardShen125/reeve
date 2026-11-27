package rpcclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/pairing"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// tlsDaemon is a daemon over TLS with a self-signed leaf whose key is the
// node key (identity.IssueCert), answering each signed request with whether
// its signature verified under caller, the way the daemon's pairing
// verifier does: it derives the @target-uri scheme from the TLS state.
type tlsDaemon struct {
	key    ed25519.PrivateKey
	caller ed25519.PublicKey
	url    string
	server *httptest.Server
}

func startTLSDaemon(t *testing.T, caller ed25519.PublicKey, validity time.Duration) *tlsDaemon {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pem, err := identity.IssueCert(key, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Now(), validity)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := identity.Certificate(pem, key)
	if err != nil {
		t.Fatal(err)
	}
	d := &tlsDaemon{key: key, caller: caller}
	d.server = httptest.NewUnstartedServer(http.HandlerFunc(d.serve))
	d.server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	d.server.StartTLS()
	t.Cleanup(d.server.Close)
	d.url = d.server.URL
	return d
}

func (d *tlsDaemon) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	w.Header().Set("Reeve-Protocol-Version", wire.ProtocolVersion)
	signed := false
	if r.Header.Get("Signature-Input") != "" && r.TLS != nil {
		signed = pairing.NewVerifier(time.Now, pairing.DefaultWindow, pairing.DefaultWindow).Verify(r, raw, d.caller) == nil
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": "x", "result": map[string]any{"signed": signed, "tls": r.TLS != nil, "sig": r.Header.Get("Signature-Input") != ""}})
}

func (d *tlsDaemon) nodeID() string { return identity.NodeID(d.key.Public()) }

func callerKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

type signedResult struct {
	Signed bool `json:"signed"`
	TLS    bool `json:"tls"`
	Sig    bool `json:"sig"`
}

func hello(c *Client) (bool, error) {
	var out signedResult
	err := c.Call(context.Background(), "reeve.hello", map[string]any{}, &out)
	return out.Signed, err
}

// A client pinned to the server's node id passes over TLS and its
// signature verifies at the daemon; one pinned to another node id fails
// with both ids named; a server whose certificate expired is refused; the
// first contact accepts the self-signed leaf.
func TestClientPinsTheServerNodeID(t *testing.T) {
	caller := callerKey(t)
	d := startTLSDaemon(t, caller.Public().(ed25519.PublicKey), identity.CertValidity)

	c, err := New(d.url, Credentials{Key: caller, NodeID: d.nodeID()})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := hello(c); err != nil || !ok {
		t.Fatalf("pinned to the right node id: %v signed=%v", err, ok)
	}

	other := identity.NodeID(callerKey(t).Public())
	c, _ = New(d.url, Credentials{Key: caller, NodeID: other})
	_, err = hello(c)
	if err == nil || !strings.Contains(err.Error(), other) || !strings.Contains(err.Error(), d.nodeID()) {
		t.Fatalf("pinned to another node id: %v", err)
	}
	if !strings.Contains(err.Error(), "presented node") {
		t.Fatalf("the refusal does not name what happened: %v", err)
	}

	// First contact: the self-signed check alone; the signature still
	// verifies because @target-uri is https.
	c, _ = New(d.url, Credentials{Key: caller, InsecureFirstContact: true})
	if ok, err := hello(c); err != nil || !ok {
		t.Fatalf("first contact: %v signed=%v", err, ok)
	}

	// An expired leaf is refused by the pin and by the first contact.
	expired := startTLSDaemon(t, caller.Public().(ed25519.PublicKey), -time.Hour)
	c, _ = New(expired.url, Credentials{Key: caller, NodeID: expired.nodeID()})
	if _, err := hello(c); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired leaf with the pin: %v", err)
	}
	c, _ = New(expired.url, Credentials{Key: caller, InsecureFirstContact: true})
	if _, err := hello(c); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired leaf at first contact: %v", err)
	}

	// A signature under a key the daemon does not hold does not pass,
	// which is what proves the verifier above was really checking.
	stranger := callerKey(t)
	c, _ = New(d.url, Credentials{Key: stranger, InsecureFirstContact: true})
	if ok, err := hello(c); err != nil || ok {
		t.Fatalf("a stranger's signature verified: %v signed=%v", err, ok)
	}
}

// A pin or the first-contact flag on a plaintext target, or both at once,
// is refused when the client is built; a plain https client still works
// the default way and reports nothing answering as a DialError.
func TestClientTLSRefusals(t *testing.T) {
	for _, creds := range []Credentials{
		{NodeID: "ed19:0123456789abcdef"},
		{InsecureFirstContact: true},
	} {
		_, err := New("http://127.0.0.1:4747", creds)
		if err == nil || !strings.Contains(err.Error(), "https") {
			t.Errorf("http target with %+v: %v", creds, err)
		}
	}
	_, err := New("https://127.0.0.1:4747", Credentials{NodeID: "ed19:0123456789abcdef", InsecureFirstContact: true})
	if err == nil || !strings.Contains(err.Error(), "not both") {
		t.Errorf("a pin and the first-contact flag together: %v", err)
	}
	c, err := New("https://127.0.0.1:4747", Credentials{})
	if err != nil {
		t.Fatalf("a plain https client: %v", err)
	}
	var de *DialError
	if err := c.Call(context.Background(), "reeve.hello", nil, nil); !errors.As(err, &de) {
		t.Errorf("nothing answering is a DialError: %v", err)
	}
}
