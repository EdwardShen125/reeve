package daemon

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// paired is a caller the owner approved with surfaces, holding its token.
func paired(t *testing.T, srv pairSrv, surfaces ...string) (caller, string) {
	t.Helper()
	a := newCaller(t)
	id := a.request(t, srv.url, surfaces)
	if _, err := approve(t, srv, id, surfaces, false); err != nil {
		t.Fatal(err)
	}
	token, _, err := a.poll(t, srv.url, id)
	if err != nil {
		t.Fatal(err)
	}
	return a, token
}

// ctlCall is the owner's RPC over the control face: the result raw, or
// the error.
func ctlCall(t *testing.T, h http.Handler, method string, params any) (json.RawMessage, *wire.Error) {
	t.Helper()
	resp, err := call(t, h, method, params)
	if err != nil {
		return nil, resp.Error
	}
	return mustOK(t, resp, err), nil
}

// peerCall is a paired caller's RPC: the result raw, or the error.
func peerCall(t *testing.T, a caller, srv pairSrv, token, method string, params any) (json.RawMessage, *wire.Error) {
	t.Helper()
	var raw json.RawMessage
	err := a.client(t, srv.url, token).Call(context.Background(), method, params, &raw)
	var we *wire.Error
	if !errors.As(err, &we) {
		if err == nil {
			return raw, nil
		}
		t.Fatalf("%s: %v", method, err)
	}
	return nil, we
}

// verifiedCard is reeve.describe of this node as the owner sees it, with
// the signature checked against the node key.
func verifiedCard(t *testing.T, srv pairSrv) wire.Card {
	t.Helper()
	raw, e := ctlCall(t, srv.ctl, "reeve.describe", nil)
	if e != nil {
		t.Fatal(e)
	}
	var c wire.Card
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if err := card.Verify(c, srv.s.opt.Key.Public().(ed25519.PublicKey)); err != nil {
		t.Fatalf("the owner's card does not verify: %v", err)
	}
	return c
}

func leaseNames(c wire.Card) []string {
	var out []string
	for _, l := range c.Leases {
		out = append(out, l.Resource)
	}
	return out
}

func liveHolders(t *testing.T, srv pairSrv) map[string]string {
	t.Helper()
	live, err := srv.s.opt.Jobs.LiveLeases(srv.now.Now())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, l := range live {
		out[l.Resource] = l.Holder
	}
	return out
}

// leaseAudit is the lease rows of the audit chain as op:outcome.
func leaseAudit(t *testing.T, srv pairSrv) []string {
	t.Helper()
	var out []string
	for _, r := range auditRows(t, srv.home) {
		if r.Kind == "lease" {
			out = append(out, r.Op+":"+r.Outcome)
		}
	}
	return out
}

func acquire(t *testing.T, h http.Handler, resource string, ttlSec int) (wire.Lease, *wire.Error) {
	t.Helper()
	raw, e := ctlCall(t, h, "reeve.lease.acquire", map[string]any{"resource": resource, "ttlSec": ttlSec})
	if e != nil {
		return wire.Lease{}, e
	}
	var l wire.Lease
	if err := json.Unmarshal(raw, &l); err != nil {
		t.Fatal(err)
	}
	return l, nil
}

func release(t *testing.T, h http.Handler, resource string) (wire.Lease, *wire.Error) {
	t.Helper()
	raw, e := ctlCall(t, h, "reeve.lease.release", map[string]any{"resource": resource})
	if e != nil {
		return wire.Lease{}, e
	}
	var l wire.Lease
	if err := json.Unmarshal(raw, &l); err != nil {
		t.Fatal(err)
	}
	return l, nil
}

func rfc3339(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// atSecond moves the fake clock to the whole second it is in and answers
// it, so an expiry compared with now + ttl is exact: a lease's expiry is
// rounded up to the next second, and a fake clock seeded with time.Now()
// is not on one.
func atSecond(now *fakeClock) time.Time {
	now.Advance(-time.Duration(now.Now().Nanosecond()))
	return now.Now()
}

// The owner acquires and releases over the control endpoint: the answer
// names the resource and the expiry (now + ttl, RFC 3339 UTC), the store
// holds it under the caller's subject, the card carries it signed and
// drops it signed, a second release is idempotent, and every call left
// an audit row of kind lease. No Idempotency-Key: the methods are not
// section 4's.
func TestLeaseAcquireAndReleaseAsTheOwner(t *testing.T) {
	srv := newPairSrv(t, nil)
	if slices.Contains(idempotentMethods, "reeve.lease.acquire") || slices.Contains(idempotentMethods, "reeve.lease.release") {
		t.Fatal("a lease method was made idempotent")
	}
	now := atSecond(srv.now)
	l, e := acquire(t, srv.ctl, "gpu:0", 60)
	if e != nil {
		t.Fatal(e)
	}
	if l.Resource != "gpu:0" || !l.ExpiresAt.Equal(now.Add(time.Minute)) || l.ExpiresAt.Nanosecond() != 0 {
		t.Fatalf("acquire: %+v", l)
	}
	if raw, _ := json.Marshal(l); !strings.Contains(string(raw), `"expiresAt":"`+rfc3339(now.Add(time.Minute))+`"`) {
		t.Fatalf("expiresAt on the wire: %s", raw)
	}
	if h := liveHolders(t, srv); h["gpu:0"] != "local" {
		t.Fatalf("the store holds %+v", h)
	}
	c := verifiedCard(t, srv)
	if !slices.Equal(leaseNames(c), []string{"gpu:0"}) || !c.Leases[0].ExpiresAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("the card after acquire: %+v", c.Leases)
	}
	// The wire carries what and until when, never who.
	raw := mustMarshal(t, c)
	if !strings.Contains(string(raw), `"leases":[{"resource":"gpu:0","expiresAt":"`+rfc3339(now.Add(time.Minute))+`"}]`) || strings.Contains(string(raw), "holder") {
		t.Fatalf("leases on the wire: %s", raw)
	}
	// The fleet view, which place reads, carries it too.
	var cards []wire.Card
	if raw, e := ctlCall(t, srv.ctl, "reeve.fleet", nil); e != nil {
		t.Fatal(e)
	} else if err := json.Unmarshal(raw, &cards); err != nil || len(cards) != 1 || !slices.Equal(leaseNames(cards[0]), []string{"gpu:0"}) {
		t.Fatalf("fleet: %s (%v)", raw, err)
	}
	// Release: the answer names the resource, the store and the card
	// are free again, and the card still verifies.
	if l, e := release(t, srv.ctl, "gpu:0"); e != nil || l.Resource != "gpu:0" || !l.ExpiresAt.IsZero() {
		t.Fatalf("release: %+v %v", l, e)
	}
	if h := liveHolders(t, srv); len(h) != 0 {
		t.Fatalf("the store after release: %+v", h)
	}
	if c := verifiedCard(t, srv); c.Leases != nil || strings.Contains(string(mustMarshal(t, c)), "leases") {
		t.Fatalf("the card after release still carries %+v", c.Leases)
	}
	// A second release of a free resource is idempotent.
	if _, e := release(t, srv.ctl, "gpu:0"); e != nil {
		t.Fatalf("release of a free resource: %v", e)
	}
	// Every call left a row: kind lease, the resource in the detail.
	rows := leaseAudit(t, srv)
	if !slices.Equal(rows, []string{"lease.acquire:acquired", "lease.release:released", "lease.release:released"}) {
		t.Fatalf("lease audit rows %v", rows)
	}
	var detail string
	for _, r := range auditRows(t, srv.home) {
		if r.Kind == "lease" && r.Op == "lease.acquire" {
			detail = r.Detail
		}
	}
	if !strings.Contains(detail, "gpu:0") || !strings.Contains(detail, rfc3339(now.Add(time.Minute))) {
		t.Fatalf("acquire detail %q", detail)
	}
}

// resource is 1..120 characters of [A-Za-z0-9_.:/-] and ttlSec 1..86400;
// anything else is -32602 with the reason naming the parameter.
func TestLeaseParamsAreValidated(t *testing.T) {
	srv := newPairSrv(t, nil)
	long := strings.Repeat("r", 120)
	for _, c := range []struct {
		params map[string]any
		reason string
	}{
		{map[string]any{"ttlSec": 60}, "resource"},
		{map[string]any{"resource": "", "ttlSec": 60}, "resource"},
		{map[string]any{"resource": "gpu 0", "ttlSec": 60}, "resource"},
		{map[string]any{"resource": "gpu:0\n", "ttlSec": 60}, "resource"},
		{map[string]any{"resource": "gpu*0", "ttlSec": 60}, "resource"},
		{map[string]any{"resource": long + "r", "ttlSec": 60}, "resource"},
		{map[string]any{"resource": "gpu:0"}, "ttl"},
		{map[string]any{"resource": "gpu:0", "ttlSec": 0}, "ttl"},
		{map[string]any{"resource": "gpu:0", "ttlSec": -1}, "ttl"},
		{map[string]any{"resource": "gpu:0", "ttlSec": 86401}, "ttl"},
		{map[string]any{"resource": "gpu:0", "ttlSec": "60"}, "invalid_params"},
	} {
		_, e := ctlCall(t, srv.ctl, "reeve.lease.acquire", c.params)
		if e == nil || e.Code != wire.CodeInvalidParams || e.Data.Reason != c.reason {
			t.Fatalf("%v: %+v, want -32602 %s", c.params, e, c.reason)
		}
	}
	// A release without a resource is invalid too.
	if _, e := release(t, srv.ctl, ""); e == nil || e.Code != wire.CodeInvalidParams || e.Data.Reason != "resource" {
		t.Fatalf("release without a resource: %+v", e)
	}
	// The bounds themselves are accepted, and nothing was written by the
	// refusals above.
	if h := liveHolders(t, srv); len(h) != 0 {
		t.Fatalf("a refused acquire wrote %+v", h)
	}
	for _, c := range []struct {
		resource string
		ttl      int
	}{{long, 1}, {"gpu:0", 86400}} {
		if _, e := acquire(t, srv.ctl, c.resource, c.ttl); e != nil {
			t.Fatalf("%s ttl %d: %v", c.resource, c.ttl, e)
		}
	}
}

// A resource held by another principal is busy: -32013 lease_busy with
// the resource and the expiry named and the holder's identity absent;
// the holder re-acquires to extend; the owner meets the same answer on
// a peer's lease.
func TestLeaseBusyNamesTheResourceAndTheExpiry(t *testing.T) {
	srv := newPairSrv(t, nil)
	now := atSecond(srv.now)
	if _, e := acquire(t, srv.ctl, "gpu:0", 60); e != nil {
		t.Fatal(e)
	}
	a, token := paired(t, srv, "exec")
	_, e := peerCall(t, a, srv, token, "reeve.lease.acquire", map[string]any{"resource": "gpu:0", "ttlSec": 30})
	if e == nil || e.Code != wire.CodeLeaseBusy || e.Data.Reason != "lease_busy" {
		t.Fatalf("a second principal on a held resource: %+v", e)
	}
	if !strings.Contains(e.Message, "gpu:0") || !strings.Contains(e.Message, rfc3339(now.Add(time.Minute))) || strings.Contains(e.Message, "local") {
		t.Fatalf("busy message %q", e.Message)
	}
	if h := liveHolders(t, srv); h["gpu:0"] != "local" {
		t.Fatalf("the refused acquire changed the holder: %+v", h)
	}
	// The peer holds another resource, and the owner is refused on it
	// the same way, without the peer's identity in the text.
	if raw, e := peerCall(t, a, srv, token, "reeve.lease.acquire", map[string]any{"resource": "display", "ttlSec": 60}); e != nil {
		t.Fatal(e)
	} else {
		var l wire.Lease
		if err := json.Unmarshal(raw, &l); err != nil || l.Resource != "display" {
			t.Fatalf("peer acquire: %s (%v)", raw, err)
		}
	}
	if h := liveHolders(t, srv); h["display"] != a.nodeID {
		t.Fatalf("the peer's lease is held by %+v", h)
	}
	_, e = acquire(t, srv.ctl, "display", 30)
	if e == nil || e.Code != wire.CodeLeaseBusy || !strings.Contains(e.Message, "display") || strings.Contains(e.Message, a.nodeID) {
		t.Fatalf("the owner on the peer's lease: %+v", e)
	}
	// The holder extends: from now, with the new ttl.
	srv.now.Advance(10 * time.Second)
	raw, e := peerCall(t, a, srv, token, "reeve.lease.acquire", map[string]any{"resource": "display", "ttlSec": 120})
	if e != nil {
		t.Fatal(e)
	}
	var l wire.Lease
	if err := json.Unmarshal(raw, &l); err != nil || !l.ExpiresAt.Equal(now.Add(130*time.Second)) {
		t.Fatalf("extend: %s (%v)", raw, err)
	}
	if c := verifiedCard(t, srv); !slices.Equal(leaseNames(c), []string{"display", "gpu:0"}) {
		t.Fatalf("the card carries %+v", c.Leases)
	}
}

// A paired peer acquires for itself, under its own subject, and cannot
// release the owner's lease: -32002 policy_denied with rule
// lease.holder, the resource named, the lease untouched and a denied
// audit row. The owner releases anyone's. A peer's release of a free
// resource is idempotent like the owner's.
func TestLeasePeerCannotReleaseAnotherPrincipalsLease(t *testing.T) {
	srv := newPairSrv(t, nil)
	if _, e := acquire(t, srv.ctl, "display", 60); e != nil {
		t.Fatal(e)
	}
	a, token := paired(t, srv, "exec")
	_, e := peerCall(t, a, srv, token, "reeve.lease.release", map[string]any{"resource": "display"})
	if e == nil || e.Code != wire.CodePolicyDenied || e.Data.Reason != "policy_denied" || e.Data.Rule != "lease.holder" {
		t.Fatalf("a peer's release of the owner's lease: %+v", e)
	}
	if !strings.Contains(e.Message, "display") || !strings.Contains(e.Data.Detail, "display") || strings.Contains(e.Message, "local") {
		t.Fatalf("refused release: %q / %q", e.Message, e.Data.Detail)
	}
	if h := liveHolders(t, srv); h["display"] != "local" {
		t.Fatalf("the refused release changed the holder: %+v", h)
	}
	if rows := leaseAudit(t, srv); !slices.Equal(rows, []string{"lease.acquire:acquired", "lease.release:denied"}) {
		t.Fatalf("lease audit rows %v", rows)
	}
	// The owner releases it.
	if _, e := release(t, srv.ctl, "display"); e != nil {
		t.Fatal(e)
	}
	// The peer's own lease, under its own subject; the owner releases it.
	if raw, e := peerCall(t, a, srv, token, "reeve.lease.acquire", map[string]any{"resource": "gpu:0", "ttlSec": 60}); e != nil {
		t.Fatal(e)
	} else if l, _ := json.Marshal(raw); !strings.Contains(string(l), `"resource":"gpu:0"`) {
		t.Fatalf("peer acquire: %s", raw)
	}
	if h := liveHolders(t, srv); h["gpu:0"] != a.nodeID {
		t.Fatalf("the peer's lease is held by %+v", h)
	}
	if _, e := release(t, srv.ctl, "gpu:0"); e != nil {
		t.Fatalf("the owner's release of the peer's lease: %v", e)
	}
	// A free resource releases for anyone.
	if _, e := peerCall(t, a, srv, token, "reeve.lease.release", map[string]any{"resource": "gpu:0"}); e != nil {
		t.Fatalf("a peer's release of a free resource: %v", e)
	}
	if h := liveHolders(t, srv); len(h) != 0 {
		t.Fatalf("after the releases: %+v", h)
	}
}

// hello advertises both lease methods on a daemon with a store, and
// neither on one without: there is nothing to keep a lease in.
func TestLeaseHelloAdvertisesTheMethods(t *testing.T) {
	srv := newPairSrv(t, nil)
	a, token := paired(t, srv, "exec")
	raw, e := peerCall(t, a, srv, token, "reeve.hello", wire.HelloParams{ProtocolVersion: "1"})
	if e != nil {
		t.Fatal(e)
	}
	var h wire.HelloResult
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"reeve.lease.acquire", "reeve.lease.release"} {
		if !slices.Contains(h.ServerInfo.Methods, m) {
			t.Errorf("methods lack %s: %v", m, h.ServerInfo.Methods)
		}
	}
	if raw, e := ctlCall(t, srv.ctl, "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}); e != nil {
		t.Fatal(e)
	} else if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(h.ServerInfo.Methods, "reeve.lease.acquire") || !slices.Contains(h.ServerInfo.Methods, "reeve.lease.release") {
		t.Fatalf("the owner's hello lacks the lease methods: %v", h.ServerInfo.Methods)
	}
	// Without a store the methods do not exist.
	ts := newServerWith(t, identity.Chain{})
	for _, m := range []string{"reeve.lease.acquire", "reeve.lease.release"} {
		if _, e := ctlCall(t, ts.ctl, m, map[string]any{"resource": "gpu:0", "ttlSec": 60}); e == nil || e.Code != wire.CodeMethodNotFound {
			t.Fatalf("%s without a store: %+v", m, e)
		}
	}
	// And an unresolved caller is principal_unknown before the dispatch.
	if _, resp := rpc(t, srv.s.Handler(), "127.0.0.1:9", "reeve.lease.acquire", map[string]any{"resource": "gpu:0", "ttlSec": 60}, nil); resp.Error == nil || resp.Error.Code != wire.CodePrincipalUnknown {
		t.Fatalf("a stranger's acquire: %+v", resp.Error)
	}
}

// Expiry is judged on the daemon's clock, with no sleep: a 1 s lease is
// live a millisecond before its expiry and gone at it, so a peer's
// acquire is busy before and succeeds after, and the card then carries
// the peer's lease.
func TestLeaseExpiryIsJudgedOnTheClock(t *testing.T) {
	srv := newPairSrv(t, nil)
	atSecond(srv.now)
	if _, e := acquire(t, srv.ctl, "gpu:0", 1); e != nil {
		t.Fatal(e)
	}
	a, token := paired(t, srv, "exec")
	srv.now.Advance(999 * time.Millisecond)
	if _, e := peerCall(t, a, srv, token, "reeve.lease.acquire", map[string]any{"resource": "gpu:0", "ttlSec": 30}); e == nil || e.Code != wire.CodeLeaseBusy {
		t.Fatalf("a millisecond before the expiry: %+v", e)
	}
	srv.now.Advance(time.Millisecond)
	raw, e := peerCall(t, a, srv, token, "reeve.lease.acquire", map[string]any{"resource": "gpu:0", "ttlSec": 30})
	if e != nil {
		t.Fatalf("at the expiry: %v", e)
	}
	var l wire.Lease
	if err := json.Unmarshal(raw, &l); err != nil || !l.ExpiresAt.Equal(srv.now.Now().Add(30*time.Second)) {
		t.Fatalf("the take-over: %s (%v)", raw, err)
	}
	if h := liveHolders(t, srv); h["gpu:0"] != a.nodeID {
		t.Fatalf("after the expiry the holder is %+v", h)
	}
	if c := verifiedCard(t, srv); !slices.Equal(leaseNames(c), []string{"gpu:0"}) || !c.Leases[0].ExpiresAt.Equal(l.ExpiresAt) {
		t.Fatalf("the card after the take-over: %+v", c.Leases)
	}
	// The owner's release of the expired holder's lease is a free one.
	srv.now.Advance(30 * time.Second)
	if _, e := release(t, srv.ctl, "gpu:0"); e != nil {
		t.Fatal(e)
	}
	if h := liveHolders(t, srv); len(h) != 0 {
		t.Fatalf("after the release: %+v", h)
	}
}

// An expired lease leaves the card on the TTL loop's next probe, which
// also deletes the record; nothing else re-signs the card in between.
func TestLeaseLeavesTheCardOnTheNextProbe(t *testing.T) {
	srv := newPairSrv(t, nil)
	base := atSecond(srv.now)
	calls := make(chan struct{}, 1)
	srv.s.opt.Probe = func(context.Context) (wire.Card, error) {
		// Announce a probe without ever blocking the loop on the test.
		select {
		case calls <- struct{}{}:
		default:
		}
		return builtCard(base), nil
	}
	srv.s.opt.RefreshInterval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.s.Run(ctx) }()
	if _, e := acquire(t, srv.ctl, "gpu:0", 1); e != nil {
		t.Fatal(e)
	}
	waitFor(t, "the card to carry the lease", func() bool { return len(verifiedCard(t, srv).Leases) == 1 })
	srv.now.Advance(time.Second)
	// The card still says gpu:0 until the next probe reads the store.
	if c := verifiedCard(t, srv); len(c.Leases) != 1 {
		t.Fatalf("the card dropped the lease before a probe: %+v", c.Leases)
	}
	waitFor(t, "the next probe to drop the expired lease", func() bool { return len(verifiedCard(t, srv).Leases) == 0 })
	<-calls
	if h := liveHolders(t, srv); len(h) != 0 {
		t.Fatalf("the probe left the expired record: %+v", h)
	}
	// A probe after a lease changes keeps carrying the live one.
	if _, e := acquire(t, srv.ctl, "display", 60); e != nil {
		t.Fatal(e)
	}
	waitFor(t, "the card to carry display", func() bool { return slices.Equal(leaseNames(verifiedCard(t, srv)), []string{"display"}) })
}

// The card carries the leases in the owner's tier and in the peer tier
// (a paired principal's card keeps them: they are not secrets), both
// signed and verifying; the stranger's trimmed card has its fixed key
// set and never a lease.
func TestLeaseCardCarriesLeasesInEveryTier(t *testing.T) {
	srv := newPairSrv(t, nil)
	if _, e := acquire(t, srv.ctl, "gpu:0", 60); e != nil {
		t.Fatal(e)
	}
	pub := srv.s.opt.Key.Public().(ed25519.PublicKey)
	owner := verifiedCard(t, srv)
	if !slices.Equal(leaseNames(owner), []string{"gpu:0"}) {
		t.Fatalf("owner tier: %+v", owner.Leases)
	}
	a, token := paired(t, srv, "exec")
	raw, e := peerCall(t, a, srv, token, "reeve.describe", nil)
	if e != nil {
		t.Fatal(e)
	}
	var peer wire.Card
	if err := json.Unmarshal(raw, &peer); err != nil {
		t.Fatal(err)
	}
	if peer.Trimmed || peer.Sig == nil || !slices.Equal(leaseNames(peer), []string{"gpu:0"}) || !peer.Leases[0].ExpiresAt.Equal(owner.Leases[0].ExpiresAt) {
		t.Fatalf("peer tier: %+v", peer.Leases)
	}
	if err := card.Verify(peer, pub); err != nil {
		t.Fatalf("the peer tier's card does not verify: %v", err)
	}
	if peer.Sig.Value == owner.Sig.Value {
		t.Fatal("the peer tier reuses the owner's signature")
	}
	// A stranger gets the trimmed card: its fixed key set, never a lease.
	if rec := get(t, srv.s.Handler(), "/v1/card", "127.0.0.9:1"); rec.Code != 200 || strings.Contains(rec.Body.String(), "leases") || !strings.Contains(rec.Body.String(), `"trimmed":true`) {
		t.Fatalf("stranger card: %d %s", rec.Code, rec.Body.String())
	}
	// A release drops it from every tier, signed.
	if _, e := release(t, srv.ctl, "gpu:0"); e != nil {
		t.Fatal(e)
	}
	verifiedCard(t, srv)
	raw, e = peerCall(t, a, srv, token, "reeve.describe", nil)
	if e != nil {
		t.Fatal(e)
	}
	var after wire.Card
	if err := json.Unmarshal(raw, &after); err != nil || after.Leases != nil {
		t.Fatalf("peer tier after the release: %s (%v)", raw, err)
	}
	peer = after
	if err := card.Verify(peer, pub); err != nil {
		t.Fatalf("the peer tier's card after the release does not verify: %v", err)
	}
}

// reeve.place honors the leases as the filter field `leases` over the
// dispatcher: ne picks the node free of the resource, contains and
// exists pick the holder.
func TestLeasePlacesByTheFilterField(t *testing.T) {
	srv := newPairSrv(t, nil)
	place := func(op string, v any) []string {
		t.Helper()
		raw, e := ctlCall(t, srv.ctl, "reeve.place", map[string]any{"filter": map[string]any{
			"all": []map[string]any{{"field": "leases", "op": op, "value": v}},
		}})
		if e != nil {
			t.Fatal(e)
		}
		var res struct {
			Targets []struct {
				Card wire.Card `json:"card"`
			} `json:"targets"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, p := range res.Targets {
			out = append(out, p.Card.Name)
		}
		return out
	}
	self := []string{"target"}
	if got := place("ne", "gpu:0"); !slices.Equal(got, self) {
		t.Fatalf("free of gpu:0 while free: %v", got)
	}
	if got := place("exists", nil); len(got) != 0 {
		t.Fatalf("exists while free: %v", got)
	}
	if _, e := acquire(t, srv.ctl, "gpu:0", 60); e != nil {
		t.Fatal(e)
	}
	if got := place("ne", "gpu:0"); len(got) != 0 {
		t.Fatalf("free of gpu:0 while held: %v", got)
	}
	if got := place("contains", "gpu:0"); !slices.Equal(got, self) {
		t.Fatalf("contains gpu:0 while held: %v", got)
	}
	if got := place("exists", nil); !slices.Equal(got, self) {
		t.Fatalf("exists while held: %v", got)
	}
	if got := place("ne", "display"); !slices.Equal(got, self) {
		t.Fatalf("free of display while gpu:0 is held: %v", got)
	}
	if _, e := release(t, srv.ctl, "gpu:0"); e != nil {
		t.Fatal(e)
	}
	if got := place("ne", "gpu:0"); !slices.Equal(got, self) {
		t.Fatalf("free of gpu:0 after the release: %v", got)
	}
}
