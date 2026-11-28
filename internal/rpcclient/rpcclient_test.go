package rpcclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/daemon"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// serveControl starts a real daemon on the control endpoint under home and
// returns the client the CLI would build for it. This is the path the
// one-shot verbs take: owner over the control endpoint, never over TCP.
func serveControl(t *testing.T) *Client {
	t.Helper()
	home := t.TempDir()
	if runtime.GOOS != "windows" {
		// A unix socket path is capped at 104 bytes on macOS; t.TempDir's is
		// longer. /tmp keeps the real daemon path short, as ~/reeve does.
		var err error
		if home, err = os.MkdirTemp("/tmp", "reeve-rpc-"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(home) })
	}
	ln, err := control.Listen(home)
	if err != nil {
		t.Fatal(err)
	}
	srv := daemon.New(daemon.Options{
		Config:       config.Default(),
		Card:         card.Build(card.BuildInput{NodeID: "ed19:9c1a7f04", Name: "win11-pro", Now: time.Now().UTC()}),
		Version:      "0.0.0-test",
		Methods:      []string{"reeve.hello", "reeve.describe", "reeve.fleet"},
		Capabilities: []string{},
		Resolver:     identity.Chain{},
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	httpSrv := daemon.NewHTTPServer(srv.ControlHandler())
	go func() { _ = httpSrv.Serve(ln) }()
	t.Cleanup(func() { _ = httpSrv.Close() })

	c, err := Control(home)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCallOverTheControlEndpointIsTheOwner(t *testing.T) {
	c := serveControl(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var out wire.HelloResult
	if err := c.Call(ctx, "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, &out); err != nil {
		t.Fatal(err)
	}
	if !out.Principal.Owner || out.Principal.Source != "control" {
		t.Fatalf("principal over the control endpoint: %+v", out.Principal)
	}
	if out.ServerInfo.NodeID != "ed19:9c1a7f04" {
		t.Fatalf("serverInfo %+v", out.ServerInfo)
	}
	var cards []wire.Card
	if err := c.Call(ctx, "reeve.fleet", nil, &cards); err != nil {
		t.Fatal(err)
	}
	if len(cards) != 1 || cards[0].NodeID != "ed19:9c1a7f04" {
		t.Fatalf("fleet %+v", cards)
	}
}

func TestGetFetchesTheOwnersCard(t *testing.T) {
	c := serveControl(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var got wire.Card
	if err := c.Get(ctx, "/v1/card", &got); err != nil {
		t.Fatal(err)
	}
	if got.Trimmed || got.Name != "win11-pro" {
		t.Fatalf("card %+v", got)
	}
}

// A daemon's error answer comes back as the protocol error itself, reason
// included, so a verb can act on the reason rather than parse a string.
func TestAnRPCErrorIsReturnedAsTheWireError(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Reeve-Protocol-Version", wire.ProtocolVersion)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"reeve.describe","error":{"code":-32001,"message":"no principal","data":{"reason":"principal_unknown"}}}`))
	})
	ts := httptest.NewServer(h)
	defer ts.Close()
	c, err := New(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	err = c.Call(context.Background(), "reeve.describe", nil, nil)
	var rpcErr *wire.Error
	if !errors.As(err, &rpcErr) || rpcErr.Code != wire.CodePrincipalUnknown || rpcErr.Data.Reason != "principal_unknown" {
		t.Fatalf("got %v (%T)", err, err)
	}
}

// An answer larger than MaxAnswer is named, not reported as a truncated
// JSON: the daemon bounds its pages, so this means a peer that is not one.
func TestAnAnswerOverMaxAnswerIsNamed(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Reeve-Protocol-Version", wire.ProtocolVersion)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":"reeve.describe","result":"`))
		w.Write([]byte(strings.Repeat("x", int(MaxAnswer)+16)))
		_, _ = w.Write([]byte(`"}`))
	})
	ts := httptest.NewServer(h)
	defer ts.Close()
	c, err := New(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	err = c.Call(context.Background(), "reeve.describe", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "exceeds MaxAnswer") {
		t.Fatalf("got %v", err)
	}
}

// A full page of an artifact travels whole: a page is 1 MiB, base64 on
// the wire, which is past wire.MaxBody, the bound on what a caller may
// send the daemon. The bound on an answer is MaxAnswer, above it.
func TestAFullArtifactPageFitsAnAnswer(t *testing.T) {
	raw := []byte(strings.Repeat("p", mcpface.InlineMax))
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Reeve-Protocol-Version", wire.ProtocolVersion)
		w.Header().Set("Content-Type", "application/json")
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "reeve.resources.read", "result": mcpface.ArtifactPage{
			Size: mcpface.InlineMax, Offset: 0, SHA256: "sha256:aa", MIMEType: "text/plain", Blob: raw,
		}})
		if len(b) <= int(wire.MaxBody) {
			t.Errorf("the answer is %d bytes, not past MaxBody", len(b))
		}
		_, _ = w.Write(b)
	})
	ts := httptest.NewServer(h)
	defer ts.Close()
	c, err := New(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	var page mcpface.ArtifactPage
	if err := c.Call(context.Background(), "reeve.resources.read", nil, &page); err != nil {
		t.Fatalf("a full page: %v", err)
	}
	if !bytes.Equal(page.Blob, raw) {
		t.Fatalf("the page came back as %d bytes", len(page.Blob))
	}
}

// Every answer carries the protocol version header; an answer without it
// is not a reeve daemon and must not be read as one.
func TestAnAnswerWithoutTheProtocolHeaderIsRefused(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer ts.Close()
	c, err := New(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	err = c.Call(context.Background(), "reeve.hello", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "Reeve-Protocol-Version") {
		t.Fatalf("an answer without the protocol header was accepted: %v", err)
	}
}

func TestNewRejectsAnUnknownScheme(t *testing.T) {
	for _, target := range []string{"ftp://x", "127.0.0.1:4747", "unix://relative/path"} {
		if _, err := New(target); err == nil {
			t.Errorf("%q accepted", target)
		}
	}
}

func TestControlTargetRoundTripsThroughNew(t *testing.T) {
	home := "/tmp/reeve-x"
	want, err := Control(home)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(want.Target(), controlScheme) {
		t.Fatalf("control target %q does not start with %q", want.Target(), controlScheme)
	}
	again, err := New(want.Target())
	if err != nil || again.Target() != want.Target() {
		t.Fatalf("round trip: %v %q", err, again.Target())
	}
}

// A transport failure is told apart from a daemon's answer, so a verb can
// say "no daemon is running" for the first and show the protocol error for
// the second.
func TestAnUnreachableTargetIsADialError(t *testing.T) {
	c, err := New("unix:///tmp/reeve-nobody-here/control.sock")
	if err != nil {
		t.Fatal(err)
	}
	err = c.Call(context.Background(), "reeve.hello", nil, nil)
	var d *DialError
	if !errors.As(err, &d) || d.Target != c.Target() {
		t.Fatalf("got %v (%T)", err, err)
	}
}
