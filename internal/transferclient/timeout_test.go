package transferclient_test

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/transferclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// The allowance for a body has a floor, grows with the body at a slow
// link's pace, and never passes the ceiling.
func TestBodyDeadlineIsFlooredScaledAndCapped(t *testing.T) {
	if got := transferclient.BodyDeadline(1); got != 2*time.Minute {
		t.Fatalf("a small body gets %v", got)
	}
	// 300 MiB at 50 KiB/s is 100 minutes: over the ceiling.
	if got := transferclient.BodyDeadline(300 << 20); got != time.Hour {
		t.Fatalf("a huge body gets %v", got)
	}
	// 150 MiB is 50 minutes: between the two.
	if got := transferclient.BodyDeadline(150 << 20); got <= 2*time.Minute || got >= time.Hour {
		t.Fatalf("a large body gets %v", got)
	}
}

// A body that outlives its allowance ends the pull with the timeout
// reason, promptly, and as a transfer failure rather than an unreachable
// daemon; with no byte received, nothing lands and no partial is left
// under dest.
func TestASlowDownloadEndsAsTimeout(t *testing.T) {
	f := newFakeTarget(t)
	body := strings.Repeat("x", 4096)
	f.answer = func(method string, _ map[string]any) (any, *wire.Error) {
		if method != "reeve.transfer.pull" {
			return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "%s", method)
		}
		return pullAnswer(
			[]wire.ManifestFile{{Path: "out/a.txt", Size: int64(len(body)), SHA256: digest([]byte(body)), Mode: 0o644}},
			[]map[string]any{{"path": "out/a.txt", "size": len(body), "sha256": digest([]byte(body)), "url": "/v1/transfer/t-fake/file?path=out%2Fa.txt"}},
		), nil
	}
	f.get = func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(2 * time.Second)
		_, _ = w.Write([]byte(body))
	}
	c := f.client(t)
	c.BodyTimeout = func(int64) time.Duration { return 150 * time.Millisecond }
	dest := t.TempDir()
	start := time.Now()
	_, err := c.Pull(context.Background(), transferclient.PullSource{JobID: "j-1", Glob: "**/*"}, dest)
	if took := time.Since(start); took > time.Second {
		t.Fatalf("a 150 ms allowance took %v", took)
	}
	if code, why := reason(err); code != wire.CodeTransferFailed || why != "timeout" {
		t.Fatalf("a slow body ended as %d %s: %v", code, why, err)
	}
	entries, _ := os.ReadDir(filepath.Join(dest, "out"))
	if len(entries) != 0 {
		t.Fatalf("a timed-out pull left %v", entries)
	}
}

// An upload the target does not take in time is the timeout reason too,
// not an unreachable daemon.
func TestASlowUploadEndsAsTimeout(t *testing.T) {
	f := newFakeTarget(t)
	src := t.TempDir()
	writeFile(t, src+"/a.txt", "aaaaaaaa", 0o644)
	var manifest any
	answer := func(state string, missing []int) map[string]any {
		return map[string]any{
			"txId": "t-fake", "state": state, "needsConfirm": false, "uploadBase": "/v1/transfer/t-fake/chunk/",
			"manifestHash": "sha256:" + strings.Repeat("a", 64), "manifest": manifest, "missing": missing,
		}
	}
	f.answer = func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.transfer.manifest":
			// The target's manifest is the one the proxy walked.
			manifest = params["manifest"]
			return answer("receiving", []int{0}), nil
		case "reeve.transfer.status":
			return answer("receiving", []int{0}), nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "%s", method)
	}
	// The target never takes the chunk: it waits until the client gives up,
	// and would answer only after a ceiling far above the test's, so a
	// loaded machine cannot mistake the one for the other.
	f.get = func(w http.ResponseWriter, r *http.Request) {
		// Drained, so the server watches the connection and the request's
		// context ends when the client gives up.
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-time.After(10 * time.Second):
		case <-r.Context().Done():
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"received":[0]}`))
	}
	c := f.client(t)
	c.BodyTimeout = func(int64) time.Duration { return 150 * time.Millisecond }
	start := time.Now()
	_, err := c.Push(context.Background(), src, nil, "", "")
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("a 150 ms allowance took %v", took)
	}
	if code, why := reason(err); code != wire.CodeTransferFailed || why != "timeout" {
		t.Fatalf("a slow upload ended as %d %s: %v", code, why, err)
	}
}
