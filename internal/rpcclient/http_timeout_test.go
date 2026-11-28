package rpcclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// A body is not cut by the client's round-trip timeout, which covers a
// whole request: a slow answer Do takes whole, where Call would give up.
func TestDoIsNotBoundByTheRoundTripTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.Header().Set("Reeve-Protocol-Version", wire.ProtocolVersion)
		_, _ = w.Write([]byte("slow"))
	}))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	c.http.Timeout = 100 * time.Millisecond
	if err := c.Call(context.Background(), "reeve.hello", nil, &map[string]any{}); err == nil {
		t.Fatal("Call waited past its own timeout")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := c.Do(ctx, http.MethodGet, "/", nil, "", nil)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
}
