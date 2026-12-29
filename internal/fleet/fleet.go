// Package fleet keeps the cards of the nodes this daemon can reach: the
// static list (plaintext entries, and https entries pinned to a node id) and
// the nodes mDNS shows (PROTOCOL section 10, depth 1). A peer that cannot be
// reached keeps its last card, which goes stale by its own clock; nothing
// is ever dropped for being quiet.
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
	// Peers are discovery.static entries: host:port, an http URL base, or
	// an https URL base with the node id it is pinned to after `#`
	// (ParsePeer).
	Peers []string
	// Paired returns the address → node id of every node this machine
	// holds a pairing credential for (identity/pairings.json), read at
	// each refresh: a pairing that just landed is a peer without a
	// restart, pinned to the id its credential is keyed by. Unlike a
	// record the network sent it is never forgotten while it is away —
	// the owner vouched for it — and a static entry naming the same
	// address is the one fetched.
	Paired func() map[string]string
	// PairedFetch returns the full card of a paired node, fetched with
	// the pairing credential, and the key the TLS leaf presented — the
	// fleet verifies the card's signature against it. nil keeps the
	// trimmed fetch: an anonymous GET, which every node answers with the
	// trimmed projection however it is asked.
	PairedFetch func(ctx context.Context, addr, nodeID string) (wire.Card, ed25519.PublicKey, error)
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
	opt Options
	mu  sync.RWMutex
	// refreshing serializes Refresh: Run's tick and the owner's nudge
	// (reeve.fleet.refresh) never fetch in the same instant.
	refreshing sync.Mutex
	entries    map[string]entry
	// discovered are the mDNS peers: address to the node id the record
	// pinned it to and when it was added. Discovered peers refresh with
	// the rest, but one that fails is retried on the slow cadence and
	// never counts as the fleet failing: a laptop that left the LAN is not
	// a misconfiguration. One that never answered is forgotten after a
	// TTL, so a forged record costs one dial, not one per tick forever.
	discovered map[string]discoveredPeer
	// discoveredFailing names the discovered peers already warned about,
	// so a peer that stays away is logged once.
	discoveredFailing map[string]bool
	// pairedFullFailing names the paired peers whose full-card fetch
	// already warned, so one that stays on the trimmed fallback is logged
	// once per outage; a full card again clears it.
	pairedFullFailing map[string]bool
	// clients are the pinned HTTP clients by node id.
	clients map[string]*http.Client
	// kick asks Run for a refresh now: a peer that just appeared is
	// fetched at once, not on the next tick.
	kick chan struct{}
	// fullWarned says the limit warning went out.
	fullWarned bool
}

type entry struct {
	card      wire.Card
	fetchedAt time.Time
}

// discoveredPeer is what the cache keeps about an mDNS peer besides its
// pin: when it was added, and whether any card fetch from it ever
// succeeded (a peer that never did is forgotten after one TTL).
type discoveredPeer struct {
	pin      string
	addedAt  time.Time
	answered bool
}

// MaxDiscovered bounds the peers the network may add: a record is
// unauthenticated, so the set it feeds must be bounded.
const MaxDiscovered = 64

// claimsError is accept's refusal of a card that names this node: for a
// discovered peer it means the record is this machine's own (or a
// spoof of it), and the peer is forgotten rather than retried.
type claimsError struct{ self string }

func (e *claimsError) Error() string { return fmt.Sprintf("claims %q, which is this node", e.self) }

// Peer is what the owner's CLI learns from Resolve: the address (a URL
// base, as in Peers) a node was cached under, and what its card says.
type Peer struct {
	Addr   string
	NodeID string
	Name   string
	Stale  bool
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
		discovered:        map[string]discoveredPeer{},
		discoveredFailing: map[string]bool{},
		pairedFullFailing: map[string]bool{},
		clients:           map[string]*http.Client{},
		kick:              make(chan struct{}, 1),
	}
}

// Add registers a peer found on the network (mDNS), under its address and
// pinned to the node id its record carried: the card is fetched over TLS
// against that id and cached only when it names the same node. Reports
// whether the address was new. Adding the same peer again is a no-op, and
// past MaxDiscovered the record is dropped with one warning.
func (f *Fleet) Add(peer, nodeID string) bool {
	if !nodeIDRe.MatchString(nodeID) {
		return false
	}
	addr := BaseURL(peer)
	f.mu.Lock()
	_, known := f.discovered[addr]
	warn := false
	if !known && len(f.discovered) >= MaxDiscovered {
		warn, f.fullWarned = !f.fullWarned, true
		known = true // not taken
	} else if !known {
		f.discovered[addr] = discoveredPeer{pin: nodeID, addedAt: f.opt.Now()}
	}
	f.mu.Unlock()
	if warn {
		f.opt.Log.Warn("fleet: the discovered-peer limit is reached; ignoring further records", "limit", MaxDiscovered)
	}
	if known {
		return false
	}
	select {
	case f.kick <- struct{}{}:
	default:
	}
	return true
}

// Peers lists every configured, discovered and paired address, sorted (the
// start-up line and the tests read it).
func (f *Fleet) Peers() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := slices.Clone(f.opt.Peers)
	for addr := range f.discovered {
		out = append(out, addr)
	}
	for addr := range f.pairedPeers() {
		out = append(out, addr)
	}
	for i, p := range out {
		out[i] = BaseURL(p)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// pairedPeers is what Paired answers as address → pin, less the addresses
// a static entry names (that entry is the one fetched) and less a
// malformed address or pin, which is left out rather than dialed.
func (f *Fleet) pairedPeers() map[string]string {
	if f.opt.Paired == nil {
		return nil
	}
	src := f.opt.Paired()
	if len(src) == 0 {
		return nil
	}
	static := make(map[string]bool, len(f.opt.Peers))
	for _, p := range f.opt.Peers {
		static[BaseURL(p)] = true
	}
	out := make(map[string]string, len(src))
	for addr, pin := range src {
		addr = BaseURL(addr)
		if static[addr] || !nodeIDRe.MatchString(pin) || (!strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://")) {
			continue
		}
		out[addr] = pin
	}
	return out
}

// Resolve lists the cached nodes a target names, by name or node id, in
// address order, with the stale hint applied: what `pair --to` by name
// needs. Two may share a name (an mDNS name is unauthenticated), so the
// caller refuses an ambiguous answer instead of taking the first; a node
// id is always unambiguous.
func (f *Fleet) Resolve(target string) []Peer {
	f.mu.RLock()
	defer f.mu.RUnlock()
	now := f.opt.Now()
	var out []Peer
	for _, addr := range slices.Sorted(maps.Keys(f.entries)) {
		e := f.entries[addr]
		if e.card.Name != target && e.card.NodeID != target {
			continue
		}
		c := e.serve(now)
		out = append(out, Peer{Addr: addr, NodeID: c.NodeID, Name: c.Name, Stale: c.Stale})
	}
	return out
}

// forget drops a discovered peer from the refresh set; its card, if any,
// stays and goes stale by its own clock.
func (f *Fleet) forget(addr string) {
	f.mu.Lock()
	pin := f.discovered[addr].pin
	delete(f.discovered, addr)
	delete(f.discoveredFailing, addr)
	delete(f.pairedFullFailing, addr)
	if pin != "" {
		if c, ok := f.clients[pin]; ok {
			c.CloseIdleConnections()
			delete(f.clients, pin)
		}
	}
	f.mu.Unlock()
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

// BaseURL turns a static-list entry into the address the peer is fetched
// from: the URL base without the node id an https entry pins itself to
// after `#`. ParsePeer is the one that judges an entry; this only strips.
func BaseURL(peer string) string {
	addr, _, _ := strings.Cut(strings.TrimSpace(peer), "#")
	addr = strings.TrimRight(addr, "/")
	if !strings.Contains(addr, "://") {
		return "http://" + addr
	}
	return addr
}

// ParsePeer splits a static-list entry into the address the peer is fetched
// from and the node id it is pinned to. An entry is host:port, an http URL
// base, or an https URL base followed by `#` and the node id its certificate
// must derive. The pin is a fact about the caller and never reaches the wire,
// which is what a URL fragment is. An https entry without a pin is refused,
// because the system roots say nothing about a reeve leaf; a pin on a
// plaintext entry is refused, because there is no leaf to check it against.
func ParsePeer(peer string) (addr, pin string, err error) {
	entry := strings.TrimSpace(peer)
	rest, frag, hasPin := strings.Cut(entry, "#")
	addr = strings.TrimRight(rest, "/")
	if !hasPin {
		if strings.HasPrefix(addr, "https://") {
			return "", "", fmt.Errorf("%q is https and names no node id: an https entry carries the node id after #", entry)
		}
		if !strings.Contains(addr, "://") {
			addr = "http://" + addr
		}
		return addr, "", nil
	}
	if !strings.HasPrefix(addr, "https://") {
		return "", "", fmt.Errorf("%q names a node id but is not an https entry: only https carries a pin", entry)
	}
	if !nodeIDRe.MatchString(frag) {
		return "", "", fmt.Errorf("%q: %q is not a node id (ed19: plus 16 lowercase hex digits)", entry, frag)
	}
	return addr, frag, nil
}

// Refresh fetches every peer's card in parallel: the static list (a
// plaintext entry over the configured client, an https entry over TLS
// pinned to its node id), the discovered peers with clients pinned to the
// node id their record carried, and the paired nodes with their pairing
// credential for the full card (PairedFetch), the trimmed one otherwise.
// Static failures, a malformed entry among
// them, are joined, in address order so the log reads the same whichever
// fetch finished first, and returned, which is what puts Run on the fast
// retry; the cache keeps whatever it had. A discovered peer that fails is
// logged (once per outage) and not returned: it is retried on the next slow
// tick, and its last card goes stale.
func (f *Fleet) Refresh(ctx context.Context) error {
	f.refreshing.Lock()
	defer f.refreshing.Unlock()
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
			c, err := f.refreshStatic(ctx, peer)
			if err == nil {
				err = f.put(peer, c, f.opt.Now())
			}
			if err != nil {
				mu.Lock()
				failures = append(failures, failure{BaseURL(peer), peer, err})
				mu.Unlock()
			}
		}(peer)
	}
	for addr, dp := range discovered {
		wg.Add(1)
		go func(addr string, dp discoveredPeer) {
			defer wg.Done()
			err := f.refreshDiscovered(ctx, addr, dp)
			var claims *claimsError
			switch {
			case err == nil:
			case errors.As(err, &claims):
				// The record names this node: it came from this machine
				// (multicast loops back) or imitates it. Not a peer.
				f.opt.Log.Info("fleet: a discovered record names this node; ignoring it", "peer", addr, "err", err.Error())
				f.forget(addr)
			default:
				f.noteDiscoveredFailure(addr, err)
			}
		}(addr, dp)
	}
	for addr, pin := range f.pairedPeers() {
		wg.Add(1)
		go func(addr, pin string) {
			defer wg.Done()
			// A pairing is a peer the owner vouched for: fetched with
			// its credential for the full card, pinned to its node id
			// for the trimmed one when that is not to be had, kept while
			// it is away (never expired like a record's), and its outage
			// is noted like a discovered peer's, once.
			accepted, err := f.fetchPaired(ctx, addr, pin)
			if err != nil {
				var claims *claimsError
				if errors.As(err, &claims) {
					f.opt.Log.Info("fleet: a paired node's card names this node; ignoring it", "peer", addr, "err", err.Error())
					return
				}
				f.noteDiscoveredFailure(addr, err)
				return
			}
			f.answeredAgain(addr)
			if err := f.put(addr, accepted, f.opt.Now()); err != nil {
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
// at another machine is refused here. A peer that has never answered and
// is older than a TTL is forgotten.
func (f *Fleet) refreshDiscovered(ctx context.Context, addr string, dp discoveredPeer) error {
	accepted, err := f.fetchPinned(ctx, addr, dp.pin)
	if err != nil {
		if f.expire(addr, dp) {
			return nil // forgotten, not an outage
		}
		return err
	}
	f.mu.Lock()
	if d, ok := f.discovered[addr]; ok {
		d.answered = true
		f.discovered[addr] = d
	}
	f.mu.Unlock()
	f.answeredAgain(addr)
	return f.put(addr, accepted, f.opt.Now())
}

// answeredAgain clears a peer's outage note and logs its recovery once:
// a discovered peer's or a paired node's.
func (f *Fleet) answeredAgain(addr string) {
	f.mu.Lock()
	recovered := f.discoveredFailing[addr]
	delete(f.discoveredFailing, addr)
	f.mu.Unlock()
	if recovered {
		f.opt.Log.Info("fleet: a peer answers again", "peer", addr)
	}
}

// expire forgets a discovered peer that has never answered once it is a
// TTL old, and says whether it did: a record nobody vouches for gets one
// TTL of dials, no more.
func (f *Fleet) expire(addr string, dp discoveredPeer) bool {
	if dp.answered || f.opt.Now().Sub(dp.addedAt) <= wire.CardTTL {
		return false
	}
	f.forget(addr)
	f.opt.Log.Debug("fleet: a discovered peer never answered; forgotten", "peer", addr)
	return true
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

// refreshStatic fetches a static-list entry's card and returns it accepted:
// over the configured client for a plaintext entry, over TLS pinned to the
// entry's node id for an https one. A malformed entry is an error, so the
// owner hears about it on every refresh instead of finding a silent skip.
func (f *Fleet) refreshStatic(ctx context.Context, peer string) (wire.Card, error) {
	addr, pin, err := ParsePeer(peer)
	if err != nil {
		return wire.Card{}, err
	}
	if pin == "" {
		c, err := f.fetchWith(ctx, f.opt.Client, addr)
		if err != nil {
			return wire.Card{}, err
		}
		return f.accept(c)
	}
	return f.fetchPinned(ctx, addr, pin)
}

// fetchPinned fetches a card over TLS pinned to nodeID and returns it
// accepted only when it names that node: the pin, the leaf and the card
// must agree, whether the pin came from a record or from the owner's list.
func (f *Fleet) fetchPinned(ctx context.Context, addr, nodeID string) (wire.Card, error) {
	c, err := f.fetchWith(ctx, f.pinnedClient(nodeID), addr)
	if err != nil {
		return wire.Card{}, err
	}
	if c.NodeID != nodeID {
		return wire.Card{}, fmt.Errorf("card names %s, the pin is %s", c.NodeID, nodeID)
	}
	return f.accept(c)
}

// fetchPaired is a paired node's card, full when it can be had: PairedFetch
// asks with the pairing credential and the answer is accepted against the
// key the TLS leaf presented, so a paired node's list line carries its arch,
// shell, agents and presence instead of the trimmed projection. A failure
// of that — no fetcher, a node that refused the credential, answered an
// unsigned card or another node's — falls back to the trimmed fetch every
// node answers, noted once per outage. A node that is down fails both: that
// is the peer's own outage, logged once by the caller, and no full-card
// outage is noted for it, so its return is not announced as a recovered
// full card either.
func (f *Fleet) fetchPaired(ctx context.Context, addr, pin string) (wire.Card, error) {
	if f.opt.PairedFetch == nil {
		return f.fetchPinned(ctx, addr, pin)
	}
	accepted, fullErr := f.pairedFull(ctx, addr, pin)
	if fullErr == nil {
		return accepted, nil
	}
	trimmed, err := f.fetchPinned(ctx, addr, pin)
	if err != nil {
		return wire.Card{}, err
	}
	f.notePairedFullFailure(addr, fullErr)
	return trimmed, nil
}

// pairedFull is PairedFetch's answer accepted: the card must name the node
// the pairing is for, be signed (an unsigned answer is the stranger's
// projection, which the trimmed fetch gets anyway), and verify against the
// key the fetch handed over rather than one Keys pins.
func (f *Fleet) pairedFull(ctx context.Context, addr, pin string) (wire.Card, error) {
	c, pub, err := f.opt.PairedFetch(ctx, addr, pin)
	if err != nil {
		return wire.Card{}, err
	}
	if c.NodeID != pin {
		return wire.Card{}, fmt.Errorf("card names %s, the pairing is %s", c.NodeID, pin)
	}
	if c.Sig == nil {
		return wire.Card{}, errors.New("the card is unsigned")
	}
	accepted, err := f.acceptWith(c, pub)
	if err != nil {
		return wire.Card{}, err
	}
	f.answeredFullAgain(addr)
	return accepted, nil
}

// notePairedFullFailure warns once per outage that a paired node is shown
// trimmed and logs at debug while it lasts; answeredFullAgain clears it.
func (f *Fleet) notePairedFullFailure(addr string, err error) {
	f.mu.Lock()
	known := f.pairedFullFailing[addr]
	f.pairedFullFailing[addr] = true
	f.mu.Unlock()
	if !known {
		f.opt.Log.Warn("fleet: a paired node's full card is not to be had; fetching the trimmed one", "peer", addr, "err", err.Error())
		return
	}
	f.opt.Log.Debug("fleet: a paired node's full card is still not to be had", "peer", addr, "err", err.Error())
}

// answeredFullAgain clears a paired peer's full-card outage note and logs
// its recovery once.
func (f *Fleet) answeredFullAgain(addr string) {
	f.mu.Lock()
	known := f.pairedFullFailing[addr]
	delete(f.pairedFullFailing, addr)
	f.mu.Unlock()
	if known {
		f.opt.Log.Info("fleet: a paired node answers its full card again", "peer", addr)
	}
}

// fetchWith is fetch with the client the caller pins.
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

// accept is the cache boundary rule, with the key Keys pins for the card's
// node id; acceptWith is the rule itself.
func (f *Fleet) accept(c wire.Card) (wire.Card, error) {
	pub, _ := f.opt.Keys(c.NodeID)
	return f.acceptWith(c, pub)
}

// acceptWith is the cache boundary rule for a card a signed one must verify
// against pub: the key Keys pins, or for a paired node's full card the key
// its TLS leaf presented. An unsigned card is taken only when it is trimmed,
// and reduced to exactly that; a signed card that verifies must carry no
// control character, since sanitizing it would break its signature.
func (f *Fleet) acceptWith(c wire.Card, pub ed25519.PublicKey) (wire.Card, error) {
	if c.Schema != wire.CardSchema || c.Name == "" {
		return wire.Card{}, errors.New("not a reeve card")
	}
	if !nodeIDRe.MatchString(c.NodeID) {
		return wire.Card{}, fmt.Errorf("node id %q is not ed19: plus 16 lowercase hex digits", c.NodeID)
	}
	for _, self := range []string{f.opt.Self, f.opt.SelfName} {
		if self != "" && (c.NodeID == self || c.Name == self) {
			return wire.Card{}, &claimsError{self: self}
		}
	}
	if c.Sig == nil {
		if !c.Trimmed {
			return wire.Card{}, errors.New("an unsigned card that is not trimmed")
		}
		return trimmedCard(c), nil
	}
	if len(pub) != ed25519.PublicKeySize {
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
		strs = append(strs, a.Name, a.Version, a.Auth, a.Provider, a.Profile, a.Model, a.Endpoint)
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
