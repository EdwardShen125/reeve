package mcpx

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/transferclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// A pull the proxy runs outlives the call that asked for it, so every
// one is remembered here until an hour after it ended: a call by txId
// finds it whatever the proxy's calls did in between. The lock order is
// the registry's, then the entry's, and nothing waits under either.

const (
	// pullMemory is how long an ended pull stays remembered, so a call
	// by txId answers done or failed after the fact.
	pullMemory = time.Hour
	// pullTick is the least time between two progress notifications.
	pullTick = 500 * time.Millisecond
	// pullKnownWait bounds the wait of a call that asked for the
	// manifest alone: the manifest, or the end, within this.
	pullKnownWait = 10 * time.Second
)

// pull is one pull the proxy runs: its node's client, its files'
// progress and its end. The txId is known once the target answered the
// manifest. work is the context the download runs and reports progress
// on: the call's values, without its cancellation.
type pull struct {
	pulls  *pulls
	work   context.Context
	client *rpcclient.Client

	mu          sync.Mutex
	txID        string
	snapshotted bool
	files       []mcpface.PullFile
	ended       bool
	err         error
	endedAt     time.Time
	lastTick    time.Time
	knownOnce   sync.Once
	doneOnce    sync.Once
	known       chan struct{} // closed once the manifest named the txId
	done        chan struct{} // closed once the pull ended
}

// pulls is the proxy's registry of pulls, keyed by txId once known.
type pulls struct {
	mu   sync.Mutex
	byID map[string]*pull
}

// pullsOf is b's registry, made by New with the Backend.
func (b *Backend) pullsOf() *pulls {
	return b.pulls
}

// newPulls is an empty registry.
func newPulls() *pulls {
	return &pulls{byID: make(map[string]*pull)}
}

// start is a new pull over c, downloading and reporting progress on
// work. The pulls that ended more than an hour ago are forgotten first.
// The entry is keyed once its manifest names the txId.
func (p *pulls) start(c *rpcclient.Client, work context.Context) *pull {
	p.sweep(time.Now())
	return &pull{pulls: p, work: work, client: c, known: make(chan struct{}), done: make(chan struct{})}
}

// remember is the transferclient's Manifest hook: the target answered
// the pull, and the entry is keyed by the txId it named. A txId already
// present is replaced: a fresh pull of the same source resumes from the
// partials, and the old entry is forgotten.
func (e *pull) remember(txID string, snapshot bool, files []wire.ManifestFile, urls []transferclient.FileURL) {
	p := e.pulls
	if txID != "" {
		p.mu.Lock()
		p.byID[txID] = e
		p.mu.Unlock()
	}
	byPath := make(map[string]string, len(urls))
	for _, u := range urls {
		byPath[u.Path] = u.URL
	}
	e.mu.Lock()
	e.txID, e.snapshotted = txID, snapshot
	e.files = make([]mcpface.PullFile, len(files))
	for i, f := range files {
		e.files[i] = mcpface.PullFile{Path: f.Path, Size: f.Size, SHA256: f.SHA256, Mode: f.Mode, URL: byPath[f.Path]}
	}
	e.mu.Unlock()
	e.knownOnce.Do(func() { close(e.known) })
}

// tick is the transferclient's Progress hook: the bytes of pr.Path
// landed so far are recorded, and the pull's bytes so far are reported
// to the caller at most once per pullTick, and once everything landed
// whatever the clock says: a final tick is what a client waits for.
func (e *pull) tick(pr transferclient.PullProgress) {
	e.mu.Lock()
	if i := slices.IndexFunc(e.files, func(f mcpface.PullFile) bool { return f.Path == pr.Path }); i >= 0 {
		e.files[i].Downloaded = pr.Done
	}
	var done, total int64
	for _, f := range e.files {
		done += f.Downloaded
		total += f.Size
	}
	final := len(e.files) > 0 && done >= total
	due := final || e.lastTick.IsZero() || time.Since(e.lastTick) >= pullTick
	if due {
		e.lastTick = time.Now()
	}
	e.mu.Unlock()
	if due {
		mcpface.NotifyProgress(e.work, done, total, pr.Path)
	}
}

// end is the download goroutine's last word: the pull ended, with res
// when every file landed or with the error that stopped it. A pull that
// landed counts every file downloaded whole, whatever its last tick
// said; the first end is the pull's, and the done side closes once.
func (e *pull) end(res transferclient.PullResult, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ended {
		return
	}
	if err == nil {
		for i := range e.files {
			e.files[i].Downloaded = e.files[i].Size
		}
	}
	e.err = err
	e.endedAt = time.Now()
	e.ended = true
	e.doneOnce.Do(func() { close(e.done) })
}

// waitFor waits for the pull's end up to d, or with untilKnown for the
// manifest alone; the caller's context ending ends the wait, never the
// pull. A d of zero waits for nothing.
func (e *pull) waitFor(ctx context.Context, d time.Duration, untilKnown bool) {
	if d <= 0 {
		return
	}
	known := e.known
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		select {
		case <-e.done:
			return
		case <-known:
			if untilKnown {
				return
			}
			known = nil
		case <-timer.C:
			return
		case <-ctx.Done():
			return
		}
	}
}

// snapshot is the pull's state as it stands: the txId and the files once
// the manifest named them, the error that ended it, and whether it ended.
func (e *pull) snapshot() (txID string, snapshot bool, files []mcpface.PullFile, err error, ended bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.txID, e.snapshotted, slices.Clone(e.files), e.err, e.ended
}

// get is the pull txID names, or nil when this proxy holds none.
func (p *pulls) get(txID string) *pull {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.byID[txID]
}

// sweep forgets the pulls that ended pullMemory or more before now.
func (p *pulls) sweep(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, e := range p.byID {
		e.mu.Lock()
		old := e.ended && now.Sub(e.endedAt) >= pullMemory
		e.mu.Unlock()
		if old {
			delete(p.byID, id)
		}
	}
}
