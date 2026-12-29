package daemon

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// The lease methods (PROTOCOL section 7, section 10): advisory and per
// node, for any resolved principal, the owner or a paired peer, and the
// holder is the caller's subject. They go with the job store, which holds
// the leases in state.db, and are advertised in hello with it; a daemon
// without a store answers method_not_found. Neither is one of section 4's
// idempotent methods: an acquire is answered by the store's state and a
// release of a free resource is idempotent already. No CLI verb and no
// MCP tool: an orchestrator reaches them over RPC.
const (
	methodLeaseAcquire = "reeve.lease.acquire"
	methodLeaseRelease = "reeve.lease.release"
)

var leaseMethods = []string{methodLeaseAcquire, methodLeaseRelease}

func isLeaseMethod(method string) bool { return slices.Contains(leaseMethods, method) }

// The bounds, decided here because the spec gives none: a resource is a
// name such as gpu:0 or display, 1 to 120 characters of ASCII letters,
// digits and _ . : / -; a ttl is one second to a day.
const (
	leaseResourceMax = 120
	leaseTTLSecMax   = 86400
)

// leaseAcquireResult is reeve.lease.acquire's answer: the resource and
// until when, RFC 3339 UTC to the second.
type leaseAcquireResult struct {
	Resource  string    `json:"resource"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// leaseReleaseResult is reeve.lease.release's answer.
type leaseReleaseResult struct {
	Resource string `json:"resource"`
}

// handleLeaseMethod is the lease methods' dispatch. The gate is the
// dispatcher's: a resolved principal, whatever its surfaces (PROTOCOL
// section 10 lets a peer call lease.*); the holder rule is inside
// release. Without a store there is nothing to keep a lease in.
func (s *Server) handleLeaseMethod(req *wire.Request, p wire.Principal) (any, *wire.Error) {
	if s.opt.Jobs == nil {
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", req.Method)
	}
	switch req.Method {
	case methodLeaseAcquire:
		return s.leaseAcquire(req, p)
	case methodLeaseRelease:
		return s.leaseRelease(req, p)
	}
	return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", req.Method)
}

// leaseAcquire is reeve.lease.acquire {resource, ttlSec}: the caller
// holds the resource until now + ttlSec, or extends its own lease from
// now. A resource another principal holds live is -32013 lease_busy
// naming the resource and the expiry, never the holder. resource and
// ttlSec outside their bounds are -32602 with the reason naming the
// parameter. The card is re-signed at once with the lease on it.
func (s *Server) leaseAcquire(req *wire.Request, p wire.Principal) (any, *wire.Error) {
	var params struct {
		Resource string `json:"resource"`
		TTLSec   int    `json:"ttlSec"`
	}
	if e := wire.DecodeParams(req, &params); e != nil {
		return nil, e
	}
	if !validLeaseResource(params.Resource) {
		return nil, wire.Errf(wire.CodeInvalidParams, "resource", "resource must be 1 to %d characters of [A-Za-z0-9_.:/-], a name such as gpu:0 or display; %q is not", leaseResourceMax, params.Resource)
	}
	if params.TTLSec < 1 || params.TTLSec > leaseTTLSecMax {
		return nil, wire.Errf(wire.CodeInvalidParams, "ttl", "ttlSec must be 1 to %d, a day at most; %d is not", leaseTTLSecMax, params.TTLSec)
	}
	l, err := s.opt.Jobs.AcquireLease(params.Resource, p.Subject, time.Duration(params.TTLSec)*time.Second, s.opt.Now())
	var busy *jobs.BusyLease
	if errors.As(err, &busy) {
		return nil, leaseBusy(busy)
	}
	if err != nil {
		return nil, s.internal(err)
	}
	s.auditLease(p, "lease.acquire", "acquired", "", fmt.Sprintf("%s until %s (ttl %ds)", l.Resource, l.ExpiresAt.Format(time.RFC3339), params.TTLSec))
	s.refreshCard()
	return leaseAcquireResult(l.Card()), nil
}

// leaseRelease is reeve.lease.release {resource}: the holder's release,
// and the owner's of anyone's lease. A free resource is idempotent: the
// same answer, no error. From anyone else on a live lease it is -32002
// policy_denied with rule lease.holder, the resource and the expiry in
// the text and never the holder. The card is re-signed at once: a
// release also drops an expired lease the read noticed.
func (s *Server) leaseRelease(req *wire.Request, p wire.Principal) (any, *wire.Error) {
	var params struct {
		Resource string `json:"resource"`
	}
	if e := wire.DecodeParams(req, &params); e != nil {
		return nil, e
	}
	if !validLeaseResource(params.Resource) {
		return nil, wire.Errf(wire.CodeInvalidParams, "resource", "resource must be 1 to %d characters of [A-Za-z0-9_.:/-], a name such as gpu:0 or display; %q is not", leaseResourceMax, params.Resource)
	}
	var (
		l    jobs.Lease
		held bool
		err  error
	)
	if p.Owner {
		l, held, err = s.opt.Jobs.DropLease(params.Resource, s.opt.Now())
	} else {
		l, held, err = s.opt.Jobs.ReleaseLease(params.Resource, p.Subject, s.opt.Now())
	}
	var busy *jobs.BusyLease
	if errors.As(err, &busy) {
		s.auditLease(p, "lease.release", "denied", "lease.holder", busy.Resource+" is leased by another principal")
		return nil, leaseNotHeld(busy)
	}
	if err != nil {
		return nil, s.internal(err)
	}
	detail := params.Resource
	switch {
	case !held:
		detail += " (not held)"
	case l.Holder != p.Subject:
		// The owner's release of a peer's lease: the audit is the
		// owner's record and names the holder.
		detail += " (held by " + l.Holder + ")"
	}
	s.auditLease(p, "lease.release", "released", "", detail)
	s.refreshCard()
	return leaseReleaseResult{Resource: params.Resource}, nil
}

// leaseBusy is the acquire's busy answer: the resource and the expiry, never
// the holder (PROTOCOL section 10), and what to do: wait, or a release by
// the holder or the owner.
func leaseBusy(busy *jobs.BusyLease) *wire.Error {
	return wire.Errf(wire.CodeLeaseBusy, "lease_busy", "%s is leased until %s; wait for it to expire, or have its holder or the owner release it (reeve.lease.release)", busy.Resource, busy.ExpiresAt.Format(time.RFC3339))
}

// leaseNotHeld is the release's refusal for a principal that is neither
// the holder nor the owner: the policy_denied shape with rule
// lease.holder, as jobs.cancel on another principal's job carries
// job.principal. The detail names the resource and the expiry, never the
// holder, and the message adds the way out.
func leaseNotHeld(busy *jobs.BusyLease) *wire.Error {
	return policyDenied("lease.holder", fmt.Sprintf("%s is leased by another principal until %s", busy.Resource, busy.ExpiresAt.Format(time.RFC3339)))
}

// validLeaseResource reports whether resource is a name: 1 to 120
// characters of ASCII letters, digits and _ . : / -. Byte-wise, so a
// multibyte character is refused.
func validLeaseResource(resource string) bool {
	if len(resource) == 0 || len(resource) > leaseResourceMax {
		return false
	}
	for i := 0; i < len(resource); i++ {
		c := resource[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '_' || c == '.' || c == ':' || c == '/' || c == '-':
		default:
			return false
		}
	}
	return true
}

// liveLeases is what the store holds at now, as the card carries it. A
// store that cannot be read logs the error and keeps the card's current
// leases: what was true stays stated rather than a signed "none".
func (s *Server) liveLeases(current []wire.Lease) []wire.Lease {
	if s.opt.Jobs == nil {
		return current
	}
	ls, err := s.opt.Jobs.LiveLeases(s.opt.Now())
	if err != nil {
		s.opt.Log.Error("leases", "err", err.Error())
		return current
	}
	out := make([]wire.Lease, 0, len(ls))
	for _, l := range ls {
		out = append(out, l.Card())
	}
	return out
}

// refreshCard is the card after a lease changed: SetCard reads the live
// leases and signs again, so the owner's card and every tier's
// projection carry the change at once, not at the next probe. The live
// card's slices are read by describe and hello without a lock, so this
// works on its own copy.
func (s *Server) refreshCard() {
	c := s.Card()
	c.Agents, c.Capabilities = slices.Clone(c.Agents), slices.Clone(c.Capabilities)
	s.SetCard(c)
}

// auditLease records an acquire or a release in the audit chain: kind
// lease, the op as the method, outcome acquired | released | denied, and
// the resource with the ttl or the expiry in the detail. The holder of a
// lease the owner released is named there: the audit is the owner's.
func (s *Server) auditLease(p wire.Principal, op, outcome, rule, detail string) {
	if s.opt.Audit == nil {
		return
	}
	if _, err := s.opt.Audit.Append(audit.Row{
		Kind: "lease", Op: op, Principal: p.Subject, OnBehalfOf: p.OnBehalfOf,
		Target: s.opt.Config.Node.Name, Outcome: outcome, Rule: rule, Detail: detail,
	}); err != nil {
		s.opt.Log.Error("audit", "err", err)
	}
}
