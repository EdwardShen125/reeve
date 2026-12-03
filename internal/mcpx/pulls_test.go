package mcpx

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/transferclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// The registry keeps a pull by its txId once the manifest named it, so
// a call by txId finds it; an ended pull is kept an hour and then swept,
// an unended one is never swept, and a txId pulled again replaces its
// entry. Every channel closes once, and the state reads back whole.
func TestPullsRegistrySweepsTheEnded(t *testing.T) {
	p := newPulls()
	now := time.Now()
	ctx := context.Background()

	old := p.start(nil, ctx)
	if p.get("t-old") != nil {
		t.Fatal("a pull is keyed before its manifest named a txId")
	}
	old.remember("t-old", true,
		[]wire.ManifestFile{{Path: "out/a.txt", Size: 3, SHA256: "sha256:aa", Mode: 0o644}, {Path: "out/b.txt", Size: 5, SHA256: "sha256:bb"}},
		[]transferclient.FileURL{{Path: "out/b.txt", URL: "/v1/transfer/t-old/file?path=out%2Fb.txt"}, {Path: "out/a.txt", URL: "/v1/transfer/t-old/file?path=out%2Fa.txt"}})
	if p.get("t-old") != old {
		t.Fatal("a remembered pull is not found by its txId")
	}
	// The manifest's files carry their urls whatever the order the urls
	// came in, and the progress of a path lands on its file alone.
	old.tick(transferclient.PullProgress{Path: "out/b.txt", Done: 2, Total: 5})
	old.tick(transferclient.PullProgress{Path: "out/zzz", Done: 9, Total: 9})
	txID, snapshot, files, err, ended := old.snapshot()
	want := []mcpface.PullFile{
		{Path: "out/a.txt", Size: 3, SHA256: "sha256:aa", Mode: 0o644, URL: "/v1/transfer/t-old/file?path=out%2Fa.txt"},
		{Path: "out/b.txt", Size: 5, SHA256: "sha256:bb", Downloaded: 2, URL: "/v1/transfer/t-old/file?path=out%2Fb.txt"},
	}
	if txID != "t-old" || !snapshot || ended || err != nil || !reflect.DeepEqual(files, want) {
		t.Fatalf("a running pull: %q %v %v %v %+v", txID, snapshot, err, ended, files)
	}
	// A snapshot is a copy: the tick that follows does not change it.
	old.tick(transferclient.PullProgress{Path: "out/b.txt", Done: 4, Total: 5})
	if files[1].Downloaded != 2 {
		t.Fatalf("a snapshot changed under its reader: %+v", files[1])
	}
	// Waiting for the manifest alone returns at once: it is known.
	old.waitFor(ctx, time.Second, true)
	select {
	case <-old.known:
	default:
		t.Fatal("known is not closed once the manifest named the txId")
	}
	// A running pull is not ended by a wait.
	if _, _, _, _, ended = old.snapshot(); ended {
		t.Fatal("a wait ended the pull")
	}

	old.end(transferclient.PullResult{TxID: "t-old", Snapshot: true}, nil)
	old.mu.Lock()
	old.endedAt = now.Add(-2 * time.Hour)
	old.mu.Unlock()

	recent := p.start(nil, ctx)
	recent.remember("t-recent", false, nil, nil)
	failure := wire.NewError(wire.CodeTransferFailed, "http_status", "the target answered status 500")
	recent.end(transferclient.PullResult{}, failure)
	recent.mu.Lock()
	recent.endedAt = now.Add(-10 * time.Minute)
	recent.mu.Unlock()

	running := p.start(nil, ctx)
	running.remember("t-running", true, nil, nil)

	// A pull of a txId already present replaces the old entry: a fresh
	// pull resumes from the partials, and the old one is forgotten.
	first := p.start(nil, ctx)
	first.remember("t-again", true, nil, nil)
	second := p.start(nil, ctx)
	second.remember("t-again", true, nil, nil)
	if p.get("t-again") != second {
		t.Fatal("a txId pulled again did not replace its entry")
	}

	p.sweep(now)
	if p.get("t-old") != nil {
		t.Fatal("a pull that ended two hours ago is still remembered")
	}
	if p.get("t-recent") == nil || p.get("t-running") == nil || p.get("t-again") != second {
		t.Fatalf("a recent, a running or a replaced pull was swept")
	}

	// An ended pull reads back ended with its error, and ending it again
	// closes nothing twice.
	recent.end(transferclient.PullResult{}, nil)
	if _, _, _, err, ended = recent.snapshot(); !ended || !errors.Is(err, failure) {
		t.Fatalf("an ended pull: %v %v", err, ended)
	}
	recent.waitFor(ctx, time.Second, false)
	select {
	case <-recent.done:
	default:
		t.Fatal("done is not closed once the pull ended")
	}
	// A pull that landed counts every file downloaded whole, whatever
	// its last tick said; ending it again is harmless.
	if _, _, files, err, ended = old.snapshot(); !ended || err != nil || !landed(files) {
		t.Fatalf("a landed pull: %v %v %+v", err, ended, files)
	}
	old.end(transferclient.PullResult{}, nil)
	select {
	case <-old.done:
	default:
		t.Fatal("done is not closed after a second end")
	}
	// A wait on a running pull is bounded by its duration, not its end.
	start := time.Now()
	running.waitFor(ctx, 20*time.Millisecond, false)
	if time.Since(start) > time.Second {
		t.Fatal("the wait on a running pull outlived its bound")
	}
	// A wait of zero waits for nothing, and a pull that never ran is not
	// ended.
	third := p.start(nil, ctx)
	third.waitFor(ctx, 0, true)
	if _, _, _, _, ended = third.snapshot(); ended {
		t.Fatal("a pull that never ran is ended")
	}
}

// landed reports whether every file counts as downloaded whole.
func landed(files []mcpface.PullFile) bool {
	for _, f := range files {
		if f.Downloaded != f.Size {
			return false
		}
	}
	return true
}
