// Package fleet keeps the cards of the nodes this daemon can reach through the
// static list (PROTOCOL §8.2, depth 1). mDNS and overlay peers feed the same
// cache when they land. A peer that cannot be reached keeps its last card,
// which goes stale by its own clock; nothing is ever dropped for being quiet.
package fleet

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// FetchTimeout bounds one peer fetch.
const FetchTimeout = 2 * time.Second

// RetryDelay is how soon a failed refresh is tried again, so a peer that was
// down at start is noticed in seconds rather than on the next slow tick.
const RetryDelay = 2 * time.Second

// Options wires the cache.
type Options struct {
	// Peers are discovery.static entries: host:port or a URL base.
	Peers []string
	// Keys returns the pinned key for a node id (pairing, M2). A signed card
	// from a node without a pinned key is kept with its signature removed: an
	// unverifiable signature is passed on to nobody.
	Keys   func(nodeID string) (ed25519.PublicKey, bool)
	Client *http.Client
	Now    func() time.Time
	Log    *slog.Logger
}

// Fleet is the depth-1 cache.
type Fleet struct {
	opt     Options
	mu      sync.RWMutex
	entries map[string]entry
}

type entry struct {
	card      wire.Card
	fetchedAt time.Time
}

// New builds the cache; nil fields get defaults.
func New(opt Options) *Fleet {
	if opt.Client == nil {
		opt.Client = &http.Client{Timeout: FetchTimeout}
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.Keys == nil {
		opt.Keys = func(string) (ed25519.PublicKey, bool) { return nil, false }
	}
	return &Fleet{opt: opt, entries: map[string]entry{}}
}

// BaseURL turns a static-list entry into a URL base.
func BaseURL(peer string) string {
	peer = strings.TrimRight(strings.TrimSpace(peer), "/")
	if !strings.Contains(peer, "://") {
		return "http://" + peer
	}
	return peer
}

// Refresh fetches every peer's card in parallel. Failures are joined and
// returned; the cache keeps whatever it had.
func (f *Fleet) Refresh(ctx context.Context) error {
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	for _, peer := range f.opt.Peers {
		wg.Add(1)
		go func(peer string) {
			defer wg.Done()
			c, err := f.fetch(ctx, peer)
			if err != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s: %w", peer, err))
				mu.Unlock()
				return
			}
			f.Put(c, f.opt.Now())
		}(peer)
	}
	wg.Wait()
	return errors.Join(errs...)
}

func (f *Fleet) fetch(ctx context.Context, peer string) (wire.Card, error) {
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, BaseURL(peer)+"/v1/card", nil)
	if err != nil {
		return wire.Card{}, err
	}
	req.Header.Set("Reeve-Protocol-Version", wire.ProtocolVersion)
	resp, err := f.opt.Client.Do(req)
	if err != nil {
		return wire.Card{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return wire.Card{}, fmt.Errorf("status %d", resp.StatusCode)
	}
	var c wire.Card
	if err := json.NewDecoder(io.LimitReader(resp.Body, wire.MaxBody)).Decode(&c); err != nil {
		return wire.Card{}, err
	}
	if c.Schema != wire.CardSchema || c.NodeID == "" || c.Name == "" {
		return wire.Card{}, errors.New("not a reeve card")
	}
	if c.Sig != nil {
		pub, ok := f.opt.Keys(c.NodeID)
		if !ok {
			c.Sig = nil
		} else if err := card.Verify(c, pub); err != nil {
			return wire.Card{}, fmt.Errorf("signature: %w", err)
		}
	}
	return c, nil
}

// Put stores a card fetched at the given time.
func (f *Fleet) Put(c wire.Card, at time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries[c.NodeID] = entry{card: c, fetchedAt: at}
}

// Cards returns the cached cards by name with the stale hint applied.
func (f *Fleet) Cards() []wire.Card {
	f.mu.RLock()
	defer f.mu.RUnlock()
	now := f.opt.Now()
	out := make([]wire.Card, 0, len(f.entries))
	for _, e := range f.entries {
		out = append(out, e.serve(now))
	}
	slices.SortFunc(out, func(a, b wire.Card) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Lookup finds a card by name or node id, with the stale hint applied.
func (f *Fleet) Lookup(target string) (wire.Card, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	for _, e := range f.entries {
		if e.card.Name == target || e.card.NodeID == target {
			return e.serve(f.opt.Now()), true
		}
	}
	return wire.Card{}, false
}

// serve applies the stale hint: past expiresAt, or past one TTL since the
// fetch for a card that carries no expiry (a trimmed projection).
func (e entry) serve(now time.Time) wire.Card {
	expiry := e.card.ExpiresAt
	if expiry.IsZero() {
		expiry = e.fetchedAt.Add(wire.CardTTL)
	}
	if now.After(expiry) {
		return card.WithStale(e.card, true)
	}
	return e.card
}

// Run refreshes at once, then on interval while healthy and RetryDelay while
// any peer is failing, until ctx ends.
func (f *Fleet) Run(ctx context.Context, interval time.Duration) {
	delay := time.Duration(0)
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		err := f.Refresh(ctx)
		delay = nextDelay(err, interval)
		// One warning when the fleet starts failing, debug while it stays that
		// way: a peer that is off for the night must not fill the log.
		switch {
		case err != nil && !failing:
			f.opt.Log.Warn("fleet refresh failing; retrying", "err", err.Error())
		case err != nil:
			f.opt.Log.Debug("fleet refresh still failing", "err", err.Error())
		case failing:
			f.opt.Log.Info("fleet recovered")
		}
		failing = err != nil
	}
}

// nextDelay is the wait after a refresh: the slow interval when every peer
// answered, the short retry while some did not.
func nextDelay(err error, interval time.Duration) time.Duration {
	if err == nil {
		return interval
	}
	if interval < RetryDelay {
		return interval
	}
	return RetryDelay
}
