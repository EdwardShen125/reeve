package rpcclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// seenCall is one request the capturing server received.
type seenCall struct {
	method string
	key    string
	header http.Header
}

// captureServer answers every JSON-RPC call with an empty object and
// records the method and the Idempotency-Key each arrived with.
func captureServer(t *testing.T) (*httptest.Server, func() []seenCall) {
	t.Helper()
	seen := make(chan seenCall, 64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(raw, &req)
		seen <- seenCall{method: req.Method, key: r.Header.Get("Idempotency-Key"), header: r.Header.Clone()}
		w.Header().Set("Reeve-Protocol-Version", wire.ProtocolVersion)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":"x","result":{}}`)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []seenCall {
		var out []seenCall
		for {
			select {
			case c := <-seen:
				out = append(out, c)
			default:
				return out
			}
		}
	}
}

// Call sends a fresh Idempotency-Key on exactly the methods that need one
// (PROTOCOL section 4), and none on any other; CallWithKey sends the
// caller's key on those methods, so a retry reuses it, and none elsewhere.
func TestCallSendsAFreshIdempotencyKeyOnTheMutatingMethodsOnly(t *testing.T) {
	srv, seen := captureServer(t)
	c, err := New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, m := range IdempotentMethods {
		if err := c.Call(ctx, m, map[string]any{}, &map[string]any{}); err != nil {
			t.Fatal(err)
		}
		if err := c.Call(ctx, m, map[string]any{}, &map[string]any{}); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range []string{"reeve.hello", "reeve.describe", "reeve.jobs.get", "reeve.exec.prepare", "reeve.transfer.manifest", "reeve.resources.list"} {
		if err := c.Call(ctx, m, map[string]any{}, &map[string]any{}); err != nil {
			t.Fatal(err)
		}
	}
	calls := seen()
	if len(calls) != 2*len(IdempotentMethods)+6 {
		t.Fatalf("%d calls seen", len(calls))
	}
	keys := map[string]bool{}
	for _, call := range calls {
		mutating := slices.Contains(IdempotentMethods, call.method)
		switch {
		case mutating && len(call.key) != 32:
			t.Fatalf("%s: key %q", call.method, call.key)
		case mutating:
			if _, err := hex.DecodeString(call.key); err != nil {
				t.Fatalf("%s: key %q is not hex", call.method, call.key)
			}
			if keys[call.key] {
				t.Fatalf("%s: Call reused the key %q", call.method, call.key)
			}
			keys[call.key] = true
		case call.key != "":
			t.Fatalf("%s carried an Idempotency-Key %q", call.method, call.key)
		}
	}
	// CallWithKey sends the caller's key, verbatim, as often as called.
	const mine = "k-the-callers-own-key-0001"
	for range 2 {
		if err := c.CallWithKey(ctx, mine, "reeve.exec.run", map[string]any{}, &map[string]any{}); err != nil {
			t.Fatal(err)
		}
	}
	// An empty key is Call's: minted.
	if err := c.CallWithKey(ctx, "", "reeve.exec.run", map[string]any{}, &map[string]any{}); err != nil {
		t.Fatal(err)
	}
	// A key on a method that needs none is not sent.
	if err := c.CallWithKey(ctx, mine, "reeve.hello", map[string]any{}, &map[string]any{}); err != nil {
		t.Fatal(err)
	}
	calls = seen()
	if len(calls) != 4 {
		t.Fatalf("%d calls seen", len(calls))
	}
	if calls[0].key != mine || calls[1].key != mine {
		t.Fatalf("CallWithKey sent %q then %q", calls[0].key, calls[1].key)
	}
	if calls[2].key == "" || calls[2].key == mine {
		t.Fatalf("an empty key was not minted: %q", calls[2].key)
	}
	if calls[3].key != "" {
		t.Fatalf("hello carried %q", calls[3].key)
	}
}

// A credentialed client's Idempotency-Key is not a signed component: the
// request still carries the RFC 9421 signature and the bearer, and the key
// rides beside them.
func TestTheIdempotencyKeyRidesBesideTheSignature(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv, seen := captureServer(t)
	c, err := New(srv.URL, Credentials{Token: "tok", Key: key})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.CallWithKey(ctx, "k-signed-0001", "reeve.delegate", map[string]any{}, &map[string]any{}); err != nil {
		t.Fatal(err)
	}
	calls := seen()
	if len(calls) != 1 || calls[0].key != "k-signed-0001" {
		t.Fatalf("calls %+v", calls)
	}
	h := calls[0].header
	if h.Get("Authorization") != "Bearer tok" || h.Get("Signature") == "" || h.Get("Signature-Input") == "" {
		t.Fatalf("the credentialed call did not sign: %v", h)
	}
	if strings.Contains(h.Get("Signature-Input"), "idempotency") {
		t.Fatalf("the key was signed: %s", h.Get("Signature-Input"))
	}
}

// A minted key is what the daemon takes: 32 hex characters, a fresh one
// every time.
func TestNewIdempotencyKeyMintsFreshHexKeys(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		k, err := NewIdempotencyKey()
		if err != nil {
			t.Fatal(err)
		}
		if len(k) != 32 {
			t.Fatalf("key %q is %d characters", k, len(k))
		}
		if _, err := hex.DecodeString(k); err != nil {
			t.Fatalf("key %q is not hex", k)
		}
		if seen[k] {
			t.Fatalf("key %q minted twice", k)
		}
		seen[k] = true
	}
}

// IdempotentMethods is the spec's list, each name spelled as the protocol
// table spells it (PROTOCOL section 7).
func TestIdempotentMethodsAreTheSpecsFour(t *testing.T) {
	want := []string{"reeve.exec.run", "reeve.delegate", "reeve.approvals.decide", "reeve.transfer.finalize"}
	if strings.Join(IdempotentMethods, ",") != strings.Join(want, ",") {
		t.Fatalf("%v", IdempotentMethods)
	}
}
