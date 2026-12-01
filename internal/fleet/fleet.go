// Package fleet keeps the cards of the nodes this daemon can reach: the
// static list and the nodes mDNS shows (PROTOCOL section 10, depth 1). A
// peer that cannot be reached keeps its last card, which goes stale by its
// own clock; nothing is ever dropped for being quiet.
package fleet

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// FetchTimeout bounds one peer fetch.
const FetchTimeout = 2 * time.Second

// RetryDelay is how soon a failed refresh is tried again, so a peer that was
// down at start is noticed in seconds rather than on the next slow tick.
const RetryDelay = 2 * time.Second

// nodeIDRe is the only node id a card may carry: ed19: plus the first 8
// bytes of the public key in lowercase hex (PROTOCOL section 5).
var nodeIDRe = regexp.MustCompile(`^ed19:[0-9a-f]{16}$`)

// Options wires the cache.
type Options struct {
	// Peers are discovery.static entries: host:port or a URL base.
	Peers []string
	// Keys returns the pinned key for a node id (pairing, M2). A signed card
	// is cached only when it verifies against that key.
	Keys func(nodeID string) (ed25519.PublicKey, bool)
	// Self is this node's node id and SelfName its name. A peer card that
	// claims either is refused: a static entry that resolves to this machine
	// is a misconfiguration, and anything else is an attack.
	Self     string
	SelfName string
	Client   *http.Client
	Now      func() time.Time
	Log      *slog.Logger
}

// Fleet is the depth-1 cache. Entries are keyed by the peer's address (the
// BaseURL of its static-list entry), never by the node id the card claims:
// a peer can only ever replace what that same address served before.
type Fleet struct {
	opt     Options
	mu      sync.RWMutex
	entries map[string]entry
	// discovered are the mDNS peers: address to the node id the record
	// pinned it to. Discovered peers refresh with the rest, but one that
	// fails is retried on the slow cadence and never counts as the fleet
	// failing: a laptop that left the LAN is not a misconfiguration.
	discovered map[string]string
	// discoveredFailing names the discovered peers already warned about,
	// so a peer that stays away is logged once.
	discoveredFailing map[string]bool
	// clients are the pinned HTTP clients by node id.
	clients map[string]*http.Client
	// kick asks Run for a refresh now: a peer that just appeared is
	// fetched at once, not on the next tick.
	kick chan struct{}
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
	return &Fleet{
		opt:               opt,
		entries:           map[string]entry{},
		discovered:        map[string]string{},
		discoveredFailing: map[string]bool{},
		clients:           map[string]*http.Client{},
		kick:              make(chan struct{}, 1),
	}
}

// Add registers a peer found on the network (mDNS), under its address and
// pinned to the node id its record carried: the card is fetched over TLS
// against that id and cached only when it names the same node. Reports
// whether the address was new. Adding the same peer again is a no-op.
func (f *Fleet) Add(peer, nodeID string) bool {
	if !nodeIDRe.MatchString(nodeID) {
		return false
	}
	addr := BaseURL(peer)
	f.mu.Lock()
	_, known := f.discovered[addr]
	if !known {
		f.discovered[addr] = nodeID
	}
	f.mu.Unlock()
	if known {
		return false
	}
	select {
	case f.kick <- struct{}{}:
	default:
	}
	return true
}

// Peers lists every configured and discovered address, sorted.
func (f *Fleet) Peers() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := slices.Clone(f.opt.Peers)
	for addr := range f.discovered {
		out = append(out, addr)
	}
	for i, p := range out {
		out[i] = BaseURL(p)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Addr is the address a target (name or node id) was cached under, so a
// pair request can name a node it found through discovery instead of a URL.
func (f *Fleet) Addr(target string) (string, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	for _, addr := range slices.Sorted(maps.Keys(f.entries)) {
		e := f.entries[addr]
		if e.card.Name == target || e.card.NodeID == target {
			return addr, true
		}
	}
	return "", false
}

// pinnedClient fetches from a node whose id is known: standard verification
// is off because the leaf is self-signed, and VerifyConnection is the check
// (identity.VerifyPeer, pinned to the id).
func (f *Fleet) pinnedClient(nodeID string) *http.Client {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c, ok := f.clients[nodeID]; ok {
		return c
	}
	c := &http.Client{
		Timeout: FetchTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, // #nosec G402 -- VerifyConnection is the verification
				VerifyConnection: identity.VerifyPeer(nodeID)},
		},
	}
	f.clients[nodeID] = c
	return c
}

// BaseURL turns a static-list entry into a URL base.
func BaseURL(peer string) string {
	peer = strings.TrimRight(strings.TrimSpace(peer), "/")
	if !strings.Contains(peer, "://") {
		return "http://" + peer
	}
	return peer
}

// Refresh fetches every peer's card in parallel: the static list with the
// configured client, the discovered peers with clients pinned to the node id
// their record carried. Static failures are joined, in address order so the
// log reads the same whichever fetch finished first, and returned, which is
// what puts Run on the fast retry; the cache keeps whatever it had. A
// discovered peer that fails is logged (once per outage) and not returned:
// it is retried on the next slow tick, and its last card goes stale.
func (f *Fleet) Refresh(ctx context.Context) error {
	type failure struct {
		addr, peer string
		err        error
	}
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		failures []failure
	)
	f.mu.RLock()
	discovered := maps.Clone(f.discovered)
	f.mu.RUnlock()
	for _, peer := range f.opt.Peers {
		wg.Add(1)
		go func(peer string) {
			defer wg.Done()
			c, err := f.fetch(ctx, peer)
			if err == nil {
				err = f.Put(peer, c, f.opt.Now())
			}
			if err != nil {
				mu.Lock()
				failures = append(failures, failure{BaseURL(peer), peer, err})
				mu.Unlock()
			}
		}(peer)
	}
	for addr, pin := range discovered {
		wg.Add(1)
		go func(addr, pin string) {
			defer wg.Done()
			if err := f.refreshDiscovered(ctx, addr, pin); err != nil {
				f.noteDiscoveredFailure(addr, err)
			}
		}(addr, pin)
	}
	wg.Wait()
	slices.SortFunc(failures, func(a, b failure) int { return strings.Compare(a.addr, b.addr) })
	errs := make([]error, len(failures))
	for i, fl := range failures {
		errs[i] = fmt.Errorf("%s: %w", fl.peer, fl.err)
	}
	return errors.Join(errs...)
}

// refreshDiscovered fetches a discovered peer's card with the client pinned
// to its node id and caches it only when the card names that node: the
// record, the TLS leaf and the card must agree, so an mDNS record pointing
// at another machine is refused here.
func (f *Fleet) refreshDiscovered(ctx context.Context, addr, pin string) error {
	c, err := f.fetchWith(ctx, f.pinnedClient(pin), addr)
	if err != nil {
		return err
	}
	if c.NodeID != pin {
		return fmt.Errorf("card names %s, the record said %s", c.NodeID, pin)
	}
	accepted, err := f.accept(c)
	if err != nil {
		return err
	}
	f.mu.Lock()
	recovered := f.discoveredFailing[addr]
	delete(f.discoveredFailing, addr)
	f.mu.Unlock()
	if recovered {
		f.opt.Log.Info("fleet: a discovered peer answers again", "peer", addr)
	}
	return f.put(addr, accepted, f.opt.Now())
}

// noteDiscoveredFailure warns once per outage and logs at debug while it
// lasts; recovered clears it.
func (f *Fleet) noteDiscoveredFailure(addr string, err error) {
	f.mu.Lock()
	known := f.discoveredFailing[addr]
	f.discoveredFailing[addr] = true
	f.mu.Unlock()
	if !known {
		f.opt.Log.Warn("fleet: a discovered peer is not answering; keeping its last card", "peer", addr, "err", err.Error())
		return
	}
	f.opt.Log.Debug("fleet: a discovered peer is still not answering", "peer", addr, "err", err.Error())
}

// fetch gets a peer's card. Only transport and decoding errors happen here;
// whether the card may be cached is Put's decision.
func (f *Fleet) fetch(ctx context.Context, peer string) (wire.Card, error) {
	return f.fetchWith(ctx, f.opt.Client, peer)
}

func (f *Fleet) fetchWith(ctx context.Context, client *http.Client, peer string) (wire.Card, error) {
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, BaseURL(peer)+"/v1/card", nil)
	if err != nil {
		return wire.Card{}, err
	}
	req.Header.Set("Reeve-Protocol-Version", wire.ProtocolVersion)
	resp, err := client.Do(req)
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
	return c, nil
}

// Put is the cache boundary: it applies the acceptance rule to c, a card
// fetched from the peer at address peer (a static-list entry), and stores it
// under that address, replacing what the address served before. A card is
// accepted only when it is (a) trimmed with no signature, or (b) signed and
// verifying against the key Keys pins for its node id. Anything else is an
// error and nothing is cached: no signature is stripped to make a card fit.
func (f *Fleet) Put(peer string, c wire.Card, at time.Time) error {
	accepted, err := f.accept(c)
	if err != nil {
		return err
	}
	return f.put(peer, accepted, at)
}

// put stores an accepted card under the peer's address.
func (f *Fleet) put(peer string, accepted wire.Card, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries[BaseURL(peer)] = entry{card: accepted, fetchedAt: at}
	return nil
}

// accept is the cache boundary rule.
func (f *Fleet) accept(c wire.Card) (wire.Card, error) {
	if c.Schema != wire.CardSchema || c.Name == "" {
		return wire.Card{}, errors.New("not a reeve card")
	}
	if !nodeIDRe.MatchString(c.NodeID) {
		return wire.Card{}, fmt.Errorf("node id %q is not ed19: plus 16 lowercase hex digits", c.NodeID)
	}
	for _, self := range []string{f.opt.Self, f.opt.SelfName} {
		if self != "" && (c.NodeID == self || c.Name == self) {
			return wire.Card{}, fmt.Errorf("claims %q, which is this node", self)
		}
	}
	if c.Sig == nil {
		if !c.Trimmed {
			return wire.Card{}, errors.New("an unsigned card that is not trimmed")
		}
		return trimmedCard(c), nil
	}
	pub, ok := f.opt.Keys(c.NodeID)
	if !ok {
		return wire.Card{}, errors.New("signed by a key that is not pinned")
	}
	if err := card.Verify(c, pub); err != nil {
		return wire.Card{}, fmt.Errorf("signature: %w", err)
	}
	if hasControl(c) {
		return wire.Card{}, errors.New("carries a control character, and sanitizing a signed card would break its signature")
	}
	c.Stale = false // a serving hint this cache computes from its own clock
	return c, nil
}

// trimmedCard reduces an unsigned trimmed card to exactly the projection's
// fields, sanitized. A peer may send anything alongside trimmed:true; none
// of it is cached, and presence collapses to busy | unavailable as the
// projection defines (active is busy, everything else unavailable).
func trimmedCard(c wire.Card) wire.Card {
	state := "unavailable"
	if c.Presence.State == "active" {
		state = "busy"
	}
	return wire.Card{
		Schema:   wire.CardSchema,
		NodeID:   c.NodeID,
		Name:     Sanitize(c.Name),
		OS:       Sanitize(c.OS),
		Presence: wire.Presence{State: state},
		Trimmed:  true,
	}
}

// controlChars is every byte Sanitize replaces: the C0 controls (tab, line
// feed and carriage return included) and DEL.
var controlChars = func() string {
	var b strings.Builder
	for i := range byte(0x20) {
		b.WriteByte(i)
	}
	b.WriteByte(0x7f)
	return b.String()
}()

func isControl(b byte) bool { return b < 0x20 || b == 0x7f }

// Sanitize replaces every control character (below 0x20, and 0x7f) in a
// peer-supplied string with '?'. A peer's name, version or profile reaches
// this machine's terminal through list; an escape sequence or a newline in
// one must not. Every other byte is left alone.
func Sanitize(s string) string {
	if !strings.ContainsAny(s, controlChars) {
		return s
	}
	b := []byte(s)
	for i := range b {
		if isControl(b[i]) {
			b[i] = '?'
		}
	}
	return string(b)
}

// hasControl reports whether any string a peer put on c carries a control
// character. wire.Card's strings are listed one by one; a field added there
// must be added here (TestHasControlSeesEveryStringOfACard fails otherwise).
func hasControl(c wire.Card) bool {
	strs := []string{c.Schema, c.NodeID, c.Name, c.OS, c.Arch, c.Shell, c.CPU.Model, c.Presence.State, c.Link.Kind}
	if c.Sig != nil {
		strs = append(strs, c.Sig.Alg, c.Sig.KeyID, c.Sig.Value)
	}
	for _, g := range c.GPUs {
		strs = append(strs, g.Name)
	}
	for _, k := range c.Capabilities {
		strs = append(strs, k.ID, k.Version, k.Status, k.Auth, k.Detail, k.Profile, k.Model, k.Endpoint)
	}
	for k, v := range c.Toolchains {
		strs = append(strs, k, v)
	}
	for _, a := range c.Agents {
		strs = append(strs, a.Name, a.Version, a.Auth, a.Profile, a.Model, a.Endpoint)
	}
	return slices.ContainsFunc(strs, func(s string) bool { return strings.ContainsAny(s, controlChars) })
}

// Cards returns the cached cards by name with the stale hint applied. Peers
// that claim the same name each keep their entry; the order among them is
// the address order.
func (f *Fleet) Cards() []wire.Card {
	f.mu.RLock()
	defer f.mu.RUnlock()
	now := f.opt.Now()
	out := make([]wire.Card, 0, len(f.entries))
	for _, addr := range slices.Sorted(maps.Keys(f.entries)) {
		out = append(out, f.entries[addr].serve(now))
	}
	slices.SortStableFunc(out, func(a, b wire.Card) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Lookup finds a card by name or node id, with the stale hint applied.
// Peers are visited in sorted address order and the first match wins, so the
// answer never depends on map order: two peers claiming the same name (or
// node id) resolve to the one with the lowest address, by byte order of the
// base URL.
func (f *Fleet) Lookup(target string) (wire.Card, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	for _, addr := range slices.Sorted(maps.Keys(f.entries)) {
		e := f.entries[addr]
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
	t := time.NewTimer(0)
	defer t.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-f.kick:
			if !t.Stop() {
				// A tick was already due: drain it, the kick refresh covers it.
				select {
				case <-t.C:
				default:
				}
			}
		case <-t.C:
		}
		err := f.Refresh(ctx)
		// t.C was just drained, so Reset is safe here.
		t.Reset(nextDelay(err, interval))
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
