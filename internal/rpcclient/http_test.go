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
	"testing"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// Do is do for the binary endpoints: the version header goes out, a
// credentialed client signs the body and carries the bearer, and the
// caller's content type and headers arrive as given.
func TestDoSignsAndCarriesTheCallersHeaders(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan http.Header, 1)
	body := []byte("0123456789")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if string(raw) != string(body) {
			t.Errorf("body %q", raw)
		}
		seen <- r.Header.Clone()
		w.Header().Set("Reeve-Protocol-Version", wire.ProtocolVersion)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, Credentials{Token: "tok", Key: key})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(context.Background(), http.MethodPut, "/v1/transfer/t-1/chunk/0", body, "application/octet-stream", map[string]string{"X-Reeve-Chunk-Sha256": "ab"})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status %d", resp.StatusCode)
	}
	h := <-seen
	if h.Get("Content-Type") != "application/octet-stream" || h.Get("X-Reeve-Chunk-Sha256") != "ab" || h.Get("Reeve-Protocol-Version") != wire.ProtocolVersion {
		t.Fatalf("headers %v", h)
	}
	if h.Get("Authorization") != "Bearer tok" || h.Get("Signature") == "" || h.Get("Content-Digest") == "" {
		t.Fatalf("a credentialed Do did not sign: %v", h)
	}
}

// A server without the version header is not a reeve daemon: refused.
func TestDoRefusesAnAnswerWithoutTheVersionHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(context.Background(), http.MethodGet, "/v1/transfer/t-1/file?path=a", nil, "", nil)
	if err == nil || resp != nil {
		t.Fatalf("an answer without the version header was accepted: %v %v", resp, err)
	}
}

// An error answer is a JSON-RPC error body under an HTTP status; Do hands
// the response to the caller, who decodes it.
func TestDoHandsTheErrorBodyToTheCaller(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Reeve-Protocol-Version", wire.ProtocolVersion)
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(wire.Response{Error: wire.NewError(wire.CodeTransferFailed, "chunk_hash", "chunk 0 does not match")})
	}))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(context.Background(), http.MethodPut, "/v1/transfer/t-1/chunk/0", []byte("x"), "application/octet-stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var rpc wire.Response
	if err := json.NewDecoder(resp.Body).Decode(&rpc); err != nil || rpc.Error == nil || rpc.Error.Data.Reason != "chunk_hash" {
		t.Fatalf("error body: %+v %v", rpc.Error, err)
	}
}

// A transport failure is a DialError, as for Call.
func TestDoNamesATransportFailure(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	c, err := New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	srv.Close()
	_, err = c.Do(context.Background(), http.MethodGet, "/v1/transfer/t-1/file", nil, "", nil)
	var de *DialError
	if !errors.As(err, &de) {
		t.Fatalf("a closed server is not a DialError: %v", err)
	}
}
