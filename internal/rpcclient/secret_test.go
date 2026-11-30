package rpcclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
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

// recordedRPC is a daemon that answers every call with answer and keeps the
// raw requests: method, path, headers and body, as they arrived.
type recordedRPC struct {
	mu       sync.Mutex
	requests []recordedRequest
	answer   func(req wire.Request) (any, *wire.Error)
}

type recordedRequest struct {
	Method string
	Path   string
	Header http.Header
	Body   string
}

func (f *recordedRPC) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var req wire.Request
	_ = json.Unmarshal(raw, &req)
	f.mu.Lock()
	f.requests = append(f.requests, recordedRequest{Method: r.Method, Path: r.URL.Path, Header: r.Header.Clone(), Body: string(raw)})
	answer := f.answer
	f.mu.Unlock()
	result, werr := answer(req)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Reeve-Protocol-Version", wire.ProtocolVersion)
	_ = writeResponse(w, &wire.Response{JSONRPC: "2.0", ID: req.ID, Result: result, Error: werr})
}

func writeResponse(w http.ResponseWriter, resp *wire.Response) error {
	b, err := wire.EncodeResponse(resp)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func (f *recordedRPC) all() []recordedRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedRequest(nil), f.requests...)
}

// startRecorded serves answer and returns a client for it, with creds when
// given.
func startRecorded(t *testing.T, answer func(req wire.Request) (any, *wire.Error), creds ...Credentials) (*Client, *recordedRPC) {
	t.Helper()
	f := &recordedRPC{answer: answer}
	ts := httptest.NewServer(f)
	t.Cleanup(ts.Close)
	c, err := New(ts.URL, creds...)
	if err != nil {
		t.Fatal(err)
	}
	return c, f
}

const secretToken = "s3cr3t-token-value-123"

var setAt = time.Date(2026, 11, 30, 4, 5, 6, 0, time.UTC)

// secretAnswer is a daemon's answer to the three methods, as the daemon
// spells them.
func secretAnswer(req wire.Request) (any, *wire.Error) {
	switch req.Method {
	case "reeve.secret.set":
		return map[string]any{"name": "LLAM_KEY", "setAt": setAt.Format(time.RFC3339)}, nil
	case "reeve.secret.delete":
		return map[string]any{"name": "LLAM_KEY"}, nil
	case "reeve.secret.list":
		return map[string]any{"names": []string{"LLAM_KEY"}}, nil
	}
	return nil, wire.NewError(wire.CodeMethodNotFound, "method_not_found", "method not found")
}

// SecretSet carries the value in the X-Reeve-Secret header alone: the body
// is the name and nothing else, no Idempotency-Key is sent, the answer's
// setAt decodes, and nothing on the wire holds the value verbatim.
func TestSecretSetCarriesTheHeaderAndNeverABody(t *testing.T) {
	c, f := startRecorded(t, secretAnswer)
	res, err := c.SecretSet(context.Background(), "LLAM_KEY", secretToken)
	if err != nil {
		t.Fatal(err)
	}
	if res.Name != "LLAM_KEY" || !res.SetAt.Equal(setAt) {
		t.Fatalf("answer: %+v", res)
	}
	reqs := f.all()
	if len(reqs) != 1 {
		t.Fatalf("%d requests", len(reqs))
	}
	r := reqs[0]
	if r.Method != http.MethodPost || r.Path != "/v1/rpc" {
		t.Fatalf("%s %s", r.Method, r.Path)
	}
	if values := r.Header.Values(wire.SecretHeader); len(values) != 1 || values[0] != wire.EncodeSecret(secretToken) {
		t.Fatalf("header %q", values)
	}
	if r.Body != `{"jsonrpc":"2.0","id":"reeve.secret.set","method":"reeve.secret.set","params":{"name":"LLAM_KEY"}}` {
		t.Fatalf("body %s", r.Body)
	}
	for _, leak := range []string{secretToken, "value", wire.EncodeSecret(secretToken), "Idempotency-Key"} {
		if strings.Contains(r.Body, leak) {
			t.Fatalf("%q reached the body", leak)
		}
	}
	if r.Header.Get("Idempotency-Key") != "" {
		t.Fatal("an Idempotency-Key was sent")
	}
	// A value HTTP cannot carry verbatim still arrives whole: a line
	// break, padding, a tab.
	for _, v := range []string{"first\nsecond", "  padded  ", "tab\there", "b64:looks-encoded", strings.Repeat("k", 64<<10)} {
		if _, err := c.SecretSet(context.Background(), "K", v); err != nil {
			t.Fatalf("%q: %v", v, err)
		}
		last := f.all()[len(f.all())-1]
		got, err := wire.DecodeSecret(last.Header.Get(wire.SecretHeader))
		if err != nil || got != v || strings.Contains(last.Body, v) {
			t.Fatalf("%q went as %q (%d bytes), %v", v, got, len(got), err)
		}
		if last.Body != `{"jsonrpc":"2.0","id":"reeve.secret.set","method":"reeve.secret.set","params":{"name":"K"}}` {
			t.Fatalf("body %s", last.Body)
		}
	}
}

// With credentials the request is signed and carries the bearer, and the
// secret header is still the value: the signed components are section 3's
// four, so the header is not among them (over https, TLS is its integrity).
func TestSecretSetIsSignedWithTheHeaderOutsideTheSignature(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c, f := startRecorded(t, secretAnswer, Credentials{Token: "t-0", Key: key})
	if _, err := c.SecretSet(context.Background(), "LLAM_KEY", secretToken); err != nil {
		t.Fatal(err)
	}
	r := f.all()[0]
	sig := r.Header.Get("Signature-Input")
	if r.Header.Get("Authorization") != "Bearer t-0" || !strings.Contains(sig, `"reeve-protocol-version"`) || !strings.Contains(sig, `"content-digest"`) {
		t.Fatalf("not signed: %q %q", r.Header.Get("Authorization"), sig)
	}
	if strings.Contains(strings.ToLower(sig), "x-reeve-secret") {
		t.Fatalf("the secret header is signed: %q", sig)
	}
	if values := r.Header.Values(wire.SecretHeader); len(values) != 1 || values[0] != wire.EncodeSecret(secretToken) {
		t.Fatalf("header %q", values)
	}
}

// A daemon's refusal comes back as the *wire.Error it is, and the error
// text does not carry the value.
func TestSecretSetReturnsTheDaemonsError(t *testing.T) {
	c, _ := startRecorded(t, func(wire.Request) (any, *wire.Error) {
		return nil, wire.NewError(wire.CodeInvalidParams, "invalid_params", "the X-Reeve-Secret header is absent")
	})
	_, err := c.SecretSet(context.Background(), "LLAM_KEY", secretToken)
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodeInvalidParams || err.Error() != "the X-Reeve-Secret header is absent" {
		t.Fatalf("%v", err)
	}
}

// delete sends the name and list sends {}, and neither sends the header.
func TestSecretDeleteAndListShapes(t *testing.T) {
	c, f := startRecorded(t, secretAnswer)
	name, err := c.SecretDelete(context.Background(), "LLAM_KEY")
	if err != nil || name != "LLAM_KEY" {
		t.Fatalf("delete: %q %v", name, err)
	}
	names, err := c.SecretList(context.Background())
	if err != nil || len(names) != 1 || names[0] != "LLAM_KEY" {
		t.Fatalf("list: %v %v", names, err)
	}
	reqs := f.all()
	if reqs[0].Body != `{"jsonrpc":"2.0","id":"reeve.secret.delete","method":"reeve.secret.delete","params":{"name":"LLAM_KEY"}}` {
		t.Fatalf("delete body %s", reqs[0].Body)
	}
	if reqs[1].Body != `{"jsonrpc":"2.0","id":"reeve.secret.list","method":"reeve.secret.list","params":{}}` {
		t.Fatalf("list body %s", reqs[1].Body)
	}
	for _, r := range reqs {
		if r.Header.Get(wire.SecretHeader) != "" || r.Header.Get("Idempotency-Key") != "" {
			t.Fatalf("%s carries %q", r.Body, r.Header)
		}
	}
	// An empty list is empty, not nil.
	c, _ = startRecorded(t, func(wire.Request) (any, *wire.Error) { return map[string]any{"names": []string{}}, nil })
	if names, err := c.SecretList(context.Background()); err != nil || names == nil || len(names) != 0 {
		t.Fatalf("empty list: %v %v", names, err)
	}
}
