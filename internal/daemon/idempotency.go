package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// idempotentMethods are the RPC methods an Idempotency-Key is REQUIRED on
// (PROTOCOL section 4): the ones that start or settle work (a job, an
// approval, a landing), where a client's retry must not run the request
// twice. The client holds the same list (rpcclient.IdempotentMethods); a
// test keeps the two equal.
var idempotentMethods = []string{
	"reeve.exec.run", "reeve.delegate", "reeve.approvals.decide", "reeve.transfer.finalize",
}

// idempotencyHeader is the envelope's header (PROTOCOL section 4).
const idempotencyHeader = "Idempotency-Key"

// The key's bounds, decided here because the spec gives none: 8 to 128
// visible ASCII characters (0x21 to 0x7e). No space and no tab: HTTP
// trims and folds whitespace around a field value, so a key holding one
// could arrive changed and be another key.
const (
	idempotencyKeyMin = 8
	idempotencyKeyMax = 128
)

// idempotencyKey reads the header for method. Absent or blank is
// idempotency_key_required; anything but 8 to 128 visible ASCII
// characters, or the header more than once, is idempotency_key_invalid.
// Both are -32602 (invalid_params) and answer before anything is stored.
func idempotencyKey(h http.Header, method string) (string, *wire.Error) {
	if n := len(h.Values(idempotencyHeader)); n > 1 {
		return "", wire.Errf(wire.CodeInvalidParams, "idempotency_key_invalid", "Idempotency-Key is sent %d times on %s; a request carries one", n, method)
	}
	key := h.Get(idempotencyHeader)
	if strings.TrimSpace(key) == "" {
		return "", wire.Errf(wire.CodeInvalidParams, "idempotency_key_required", "Idempotency-Key is required on %s", method)
	}
	if !validIdempotencyKey(key) {
		return "", wire.Errf(wire.CodeInvalidParams, "idempotency_key_invalid", "Idempotency-Key must be 8 to 128 visible ASCII characters; the one on %s is not", method)
	}
	return key, nil
}

// validIdempotencyKey reports whether key is within the bounds.
func validIdempotencyKey(key string) bool {
	if len(key) < idempotencyKeyMin || len(key) > idempotencyKeyMax {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e {
			return false
		}
	}
	return true
}

// idemScope is the key's scope as the store's bucket key (PROTOCOL section
// 5: a request body is hashed for idempotency keys, scoped to the method
// and the principal): sha256 over the method, the principal's subject and
// the key as sent. The bucket therefore holds a digest, never the key, and
// the same key is another record for another method or another principal.
func idemScope(method string, p wire.Principal, key string) []byte {
	sum := sha256.Sum256([]byte(method + "\x00" + p.Subject + "\x00" + key))
	return sum[:]
}

// idemBodyHash is sha256(JCS(params)) in the protocol's spelling, the
// body an Idempotency-Key is tied to (PROTOCOL section 5). Absent params
// are the empty object: DecodeParams reads both the same way. _meta is
// part of params and therefore of the body: a retry resends the same
// params, _meta included. A value that cannot be canonicalized (an
// integer beyond 2^53) is refused, as every hash input is, rather than
// hashed as a rounded number.
func idemBodyHash(params json.RawMessage) (string, error) {
	if len(bytes.TrimSpace(params)) == 0 {
		params = []byte("{}")
	}
	c, err := wire.CanonicalJSON(params)
	if err != nil {
		return "", err
	}
	return wire.HashBytes(c), nil
}

// idemRegistry is the daemon's memory of the keys whose request is in
// flight in this process, keyed by scope. It is what makes a second
// request with the same key wait for the first instead of finding the
// record reserved and taking it over. It is empty after a restart, which
// is how a record left new by a daemon that died is recognized (see
// beginIdempotency). The zero value is ready.
type idemRegistry struct {
	mu   sync.Mutex
	held map[string]*idemHold
}

// idemHold is one request's hold on a scope; done closes when it ended.
type idemHold struct {
	done chan struct{}
}

// enter takes the hold on scope, or answers the one in the way: the caller
// then waits on its done and tries again. A hold is taken before the
// store is touched, so a record found new always belongs to the hold's
// holder or to nobody.
func (r *idemRegistry) enter(scope []byte) (hold, inTheWay *idemHold) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if h, ok := r.held[string(scope)]; ok {
		return nil, h
	}
	h := &idemHold{done: make(chan struct{})}
	if r.held == nil {
		r.held = map[string]*idemHold{}
	}
	r.held[string(scope)] = h
	return h, nil
}

// leave ends the hold: its waiters wake, and the scope is free. A hold
// ends exactly once; finish and abandon both clear the claim's reference
// before returning.
func (r *idemRegistry) leave(scope []byte, h *idemHold) {
	r.mu.Lock()
	delete(r.held, string(scope))
	r.mu.Unlock()
	close(h.done)
}

// idemClaim is the dispatcher's hold on a key for one request.
type idemClaim struct {
	s     *Server
	scope []byte
	hash  string
	hold  *idemHold
	// replay is the stored answer when the key was answered for this body
	// already: the dispatcher answers it and runs nothing. Such a claim
	// holds nothing.
	replay json.RawMessage
}

// beginIdempotency is the dispatcher's idempotency gate (PROTOCOL section
// 4), run once the principal is resolved and before any dispatch:
//
//   - a method that needs no key: nothing (nil), and the dispatch answers as
//     it did;
//   - a missing or malformed key: -32602, and nothing is stored, whatever
//     this daemon serves;
//   - a daemon with no store to keep a record in: nothing (nil) once the key
//     is read, and the dispatch answers method_not_found as it did;
//   - the key answered for this body already: claim.replay is the stored
//     result, and the request does not run (no job store write, no runner,
//     no audit row, no card);
//   - the same key for another body: -32602 idempotency_conflict;
//   - otherwise the claim is held until finish, and a request with the
//     same key arriving meanwhile waits for it, bounded by its
//     _meta.timeoutSec and its context (idempotency_inflight when it runs
//     out: a retry with the same key resolves it).
//
// A record found new with nobody in this process holding the key was left
// by a daemon that died mid-request: it is released and the retry runs.
func (s *Server) beginIdempotency(r *http.Request, req *wire.Request, p wire.Principal) (*idemClaim, *wire.Error) {
	if !slices.Contains(idempotentMethods, req.Method) {
		return nil, nil
	}
	key, rpcErr := idempotencyKey(r.Header, req.Method)
	if rpcErr != nil {
		return nil, rpcErr
	}
	if s.opt.Jobs == nil {
		return nil, nil
	}
	hash, err := idemBodyHash(req.Params)
	if err != nil {
		return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "params cannot be canonicalized for the Idempotency-Key: %v", err)
	}
	scope := idemScope(req.Method, p, key)
	// A waiter's patience is the request's own budget, counted from here.
	var wait time.Duration
	if meta, e := wire.DecodeMeta(req); e == nil && meta.TimeoutSec > 0 {
		wait = time.Duration(meta.TimeoutSec) * time.Second
	}
	for {
		hold, inTheWay := s.idem.enter(scope)
		if inTheWay != nil {
			if rpcErr := s.waitIdempotency(r.Context(), wait, inTheWay, req.Method); rpcErr != nil {
				return nil, rpcErr
			}
			continue
		}
		rec, status, err := s.opt.Jobs.ReserveIdempotency(scope, hash)
		switch {
		case err != nil:
			s.idem.leave(scope, hold)
			return nil, s.internal(err)
		case status == jobs.IdemReserved:
			return &idemClaim{s: s, scope: scope, hash: hash, hold: hold}, nil
		case status == jobs.IdemConflict:
			s.idem.leave(scope, hold)
			return nil, wire.Errf(wire.CodeInvalidParams, "idempotency_conflict", "Idempotency-Key was already used for another body on %s", req.Method)
		case status == jobs.IdemReplay:
			s.idem.leave(scope, hold)
			return &idemClaim{s: s, replay: rec.Result}, nil
		default:
			// jobs.IdemInflight: a record for this body with no result and
			// no holder in this process. Its holder died with an earlier
			// daemon; the record is released and the loop reserves anew.
			s.log.Warn("idempotency", "method", req.Method, "err", "a key left in flight by an earlier daemon was taken over")
			if err := s.opt.Jobs.ReleaseIdempotency(scope, hash); err != nil {
				s.idem.leave(scope, hold)
				return nil, s.internal(err)
			}
			s.idem.leave(scope, hold)
		}
	}
}

// waitIdempotency waits for the hold in the way to end: at most wait (0
// means until the request's context ends), then idempotency_inflight, the
// one answer that tells the caller to retry with the same key.
func (s *Server) waitIdempotency(ctx context.Context, wait time.Duration, h *idemHold, method string) *wire.Error {
	select {
	case <-h.done:
		return nil
	default:
	}
	var timeout <-chan time.Time
	if wait > 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case <-h.done:
		return nil
	case <-timeout:
		return wire.Errf(wire.CodeIdempotencyInflight, "idempotency_inflight", "an earlier request with this Idempotency-Key on %s is still in flight; retry with the same key", method)
	case <-ctx.Done():
		return wire.NewError(wire.CodeInternalError, "internal_error", "the request was canceled")
	}
}

// finish ends the claim after the dispatch. A success is kept as the key's
// answer; an error releases the key (an error is never cached: a policy
// denial today may be allowed tomorrow, and a transient failure must be
// retryable). The hold ends either way. A replay, or a method that needed
// no key, holds nothing and does nothing.
func (c *idemClaim) finish(result any, rpcErr *wire.Error) {
	if c == nil || c.hold == nil {
		return
	}
	if rpcErr == nil {
		if err := c.s.opt.Jobs.CompleteIdempotency(c.scope, c.hash, result); err != nil {
			c.s.log.Warn("idempotency", "err", err.Error())
		}
	} else if err := c.s.opt.Jobs.ReleaseIdempotency(c.scope, c.hash); err != nil {
		c.s.log.Warn("idempotency", "err", err.Error())
	}
	c.s.idem.leave(c.scope, c.hold)
	c.hold = nil
}

// abandon is finish for a dispatch that never returned (a panic in a
// handler): the key is released, not left in flight, and the waiters wake.
// The dispatcher defers it; after finish it does nothing.
func (c *idemClaim) abandon() {
	if c == nil || c.hold == nil {
		return
	}
	if err := c.s.opt.Jobs.ReleaseIdempotency(c.scope, c.hash); err != nil {
		c.s.log.Warn("idempotency", "err", err.Error())
	}
	c.s.idem.leave(c.scope, c.hold)
	c.hold = nil
}
