package daemon

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/pairing"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// The pairing methods (PROTOCOL section 8.8), answered once a store is
// wired in: the two the caller uses without a principal, and the owner's
// five over the control endpoint (reeve.pairings lists the store, an
// addition of this implementation for the CLI).
var pairMethods = []string{
	"reeve.pair.request", "reeve.pair.poll",
	"reeve.pending.list", "reeve.pending.approve", "reeve.pending.deny",
	"reeve.pairings", "reeve.revoke",
}

// pairingCapability is hello.capabilities' name for pairing.
const pairingCapability = "pairing"

// anonymousPairMethods are answered before the principal check: the
// signature inside them is what the method verifies, and a caller that is
// not paired yet has no principal to resolve.
func anonymousPairMethod(method string) bool {
	return method == "reeve.pair.request" || method == "reeve.pair.poll"
}

// ownerPairMethod reports whether the method is the owner's pairing
// surface: pending.*, pairings and revoke are owner-only whatever a
// pairing granted (PROTOCOL section 7).
func ownerPairMethod(method string) bool {
	switch method {
	case "reeve.pending.list", "reeve.pending.approve", "reeve.pending.deny", "reeve.pairings", "reeve.revoke":
		return true
	}
	return false
}

// pairingsList is reeve.pairings: every approved pairing by node id.
func (s *Server) pairingsList() (any, *wire.Error) {
	ps, err := s.opt.Jobs.Pairings()
	if err != nil {
		return nil, s.internal(err)
	}
	out := make([]pairingView, 0, len(ps))
	for _, p := range ps {
		out = append(out, pairingView{
			NodeID: p.NodeID, Surfaces: p.Surfaces, Owner: p.Owner, CreatedAt: p.CreatedAt, LastSeen: p.LastSeen,
		})
	}
	return out, nil
}

// pairingView is one entry of reeve.pairings; the token hash and the key
// stay in the store.
type pairingView struct {
	NodeID    string    `json:"nodeId"`
	Surfaces  []string  `json:"surfaces"`
	Owner     bool      `json:"owner"`
	CreatedAt time.Time `json:"createdAt"`
	LastSeen  time.Time `json:"lastSeen"`
}

// pairState is the pairing machinery one daemon owns: the pending requests,
// the one signature verifier (it holds the nonce memory), the approved
// tokens not yet delivered and the requests the owner denied, remembered
// until they expire.
type pairState struct {
	pending  *pairing.PendingList
	verifier *pairing.Verifier
	ttl      time.Duration
	mu       sync.Mutex
	// approved holds, by pairing id, the sealed token of an approved
	// request until the caller's poll delivers it.
	approved map[string]approvedPairing
	// denied holds, by pairing id, the requests the owner denied, until
	// the pending TTL has passed since they were first seen.
	denied map[string]pairing.Pending
}

// approvedPairing is an approved request whose token was not delivered yet.
type approvedPairing struct {
	nodeID     string
	signingKey ed25519.PublicKey
	surfaces   []string
	owner      bool
	blob       []byte
	firstSeen  time.Time
	approvedAt time.Time
}

// newPairState wires the pairing machinery; the verifier is one per daemon.
// ttl is how long a pending request waits for the owner.
func newPairState(ttl time.Duration) *pairState {
	if ttl <= 0 {
		ttl = pairing.PendingTTL
	}
	return &pairState{
		pending:  pairing.NewPendingList(),
		verifier: pairing.NewVerifier(nil, pairing.DefaultWindow, 0),
		ttl:      ttl,
		approved: map[string]approvedPairing{},
		denied:   map[string]pairing.Pending{},
	}
}

// pairStore adapts the job store's pairings to the resolver's source.
type pairStore struct{ store *jobs.Store }

func (p pairStore) Pairings() ([]identity.Paired, error) {
	ps, err := p.store.Pairings()
	if err != nil {
		return nil, err
	}
	out := make([]identity.Paired, 0, len(ps))
	for _, x := range ps {
		// A record without a 32-byte token hash or a 32-byte key never
		// authenticates anyone: it is skipped, not repaired.
		if len(x.TokenSHA256) != 32 || len(x.SigningKey) != ed25519.PublicKeySize {
			continue
		}
		var sum [32]byte
		copy(sum[:], x.TokenSHA256)
		out = append(out, identity.Paired{
			NodeID: x.NodeID, SigningKey: ed25519.PublicKey(x.SigningKey), TokenSHA256: sum,
			Owner: x.Owner, Surfaces: slices.Clone(x.Surfaces),
		})
	}
	return out, nil
}

func (p pairStore) Touch(nodeID string, now time.Time) error {
	return p.store.TouchPairing(nodeID, now)
}

// wirePairing appends the pairing resolver to the chain, as its last step
// (PROTOCOL section 3): the control endpoint's owner first, then the
// network identities, then the pairing.
func (s *Server) wirePairing() {
	s.pair = newPairState(time.Duration(s.opt.Config.Policy.Pairing.PendingTTL))
	s.opt.Resolver = identity.Chain{
		s.opt.Resolver,
		identity.NewPairingResolver(identity.PairingOptions{
			Source:     pairStore{store: s.opt.Jobs},
			Verifier:   s.pair.verifier,
			OwnerNodes: func() []string { return s.opt.Config.Owner.Nodes },
			Now:        s.opt.Now,
			Log:        s.opt.Log,
		}),
	}
}

// servePairMethod answers reeve.pair.request and reeve.pair.poll, which
// need no principal; it writes the response itself.
func (s *Server) servePairMethod(w http.ResponseWriter, r *http.Request, req *wire.Request, body []byte) {
	var result any
	var rpcErr *wire.Error
	if s.pair == nil {
		rpcErr = wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", req.Method)
	} else {
		switch req.Method {
		case "reeve.pair.request":
			rpcErr = s.pairRequest(req, r, body)
		case "reeve.pair.poll":
			result, rpcErr = s.pairPoll(req, r, body)
		}
	}
	if rpcErr != nil {
		s.log.Info("rpc", "method", req.Method, "code", rpcErr.Code, "reason", errorReason(rpcErr))
		s.writeError(w, http.StatusOK, req.ID, rpcErr)
		return
	}
	s.writeResponse(w, http.StatusOK, &wire.Response{ID: req.ID, Result: result})
}

// pairRequest records a signed pairing request as pending and answers
// -32001 with data.pending:true and the pairing id. The signature is
// verified against the body's own signingKey, so the caller proves the key
// it asks to be paired under; the id it claims must derive from it.
func (s *Server) pairRequest(req *wire.Request, r *http.Request, body []byte) *wire.Error {
	var p struct {
		NodeID        string            `json:"nodeId"`
		SigningKey    string            `json:"signingKey"`
		EncryptionKey string            `json:"encryptionKey"`
		Surfaces      []string          `json:"surfaces"`
		Owner         bool              `json:"owner"`
		ClientInfo    map[string]string `json:"clientInfo"`
	}
	if e := wire.DecodeParams(req, &p); e != nil {
		return e
	}
	signingKey, e := decodeKeyParam("signingKey", p.SigningKey, ed25519.PublicKeySize)
	if e != nil {
		return e
	}
	encryptionKey, e := decodeKeyParam("encryptionKey", p.EncryptionKey, 32)
	if e != nil {
		return e
	}
	if p.NodeID != pairing.KeyID(signingKey) {
		return paramError("nodeId", "nodeId %q is not the node id of signingKey (%s)", p.NodeID, pairing.KeyID(signingKey))
	}
	if e := validSurfaces(p.Surfaces); e != nil {
		return e
	}
	now := s.opt.Now()
	s.expirePairing(now)
	if err := s.pair.verifier.Verify(r, body, signingKey); err != nil {
		s.log.Info("pairing: request refused: " + err.Error())
		return wire.NewError(wire.CodePrincipalUnknown, "principal_unknown", "the request signature does not verify under signingKey: sign the request with the key pair whose public key is signingKey, as `reeve pair request` does")
	}
	id, err := s.pair.pending.Add(pairing.Pending{
		NodeID: p.NodeID, SigningKey: signingKey, EncryptionKey: encryptionKey,
		Surfaces: p.Surfaces, Owner: p.Owner, ClientInfo: p.ClientInfo,
	}, now)
	if err != nil {
		// The fields were validated above; what is left is a duplicate id.
		return paramError("pairingId", "%v", err)
	}
	s.log.Info("pairing: request pending", "id", id, "node", p.NodeID, "surfaces", fmt.Sprint(p.Surfaces))
	e = pendingUnknown(id)
	return e
}

// pairPoll answers the caller's poll of its request: the sealed token once
// approved, denied:true once denied, pending:true while it waits. The
// signature is verified with the record's signing key, so another node
// polling the id learns nothing, not even that it exists.
func (s *Server) pairPoll(req *wire.Request, r *http.Request, body []byte) (any, *wire.Error) {
	var p struct {
		PairingID string `json:"pairingId"`
	}
	if e := wire.DecodeParams(req, &p); e != nil {
		return nil, e
	}
	if p.PairingID == "" {
		return nil, paramError("pairingId", "pairingId is required")
	}
	now := s.opt.Now()
	s.expirePairing(now)
	if pend, ok := s.pair.pending.Get(p.PairingID); ok {
		if err := s.pair.verifier.Verify(r, body, pend.SigningKey); err != nil {
			return nil, unknownCaller(r)
		}
		return nil, pendingUnknown(p.PairingID)
	}
	s.pair.mu.Lock()
	ap, approved := s.pair.approved[p.PairingID]
	denied, wasDenied := s.pair.denied[p.PairingID]
	s.pair.mu.Unlock()
	switch {
	case approved:
		if err := s.pair.verifier.Verify(r, body, ap.signingKey); err != nil {
			return nil, unknownCaller(r)
		}
		// Delivered once: the blob leaves memory here; the pairing stays.
		s.pair.mu.Lock()
		delete(s.pair.approved, p.PairingID)
		s.pair.mu.Unlock()
		return pollResult{Token: base64.RawURLEncoding.EncodeToString(ap.blob), Surfaces: ap.surfaces}, nil
	case wasDenied:
		if err := s.pair.verifier.Verify(r, body, denied.SigningKey); err != nil {
			return nil, unknownCaller(r)
		}
		e := wire.NewError(wire.CodePrincipalUnknown, "principal_unknown", "the pairing request was denied: the owner decides; ask them to approve a new `reeve pair request`, or run the work from the owner's own session")
		e.Data.Denied, e.Data.PairingID = true, p.PairingID
		return nil, e
	}
	return nil, unknownCaller(r)
}

// pollResult is reeve.pair.poll's result once approved: the token, sealed
// to the caller's encryption key, and the surfaces the owner granted.
type pollResult struct {
	Token    string   `json:"token"`
	Surfaces []string `json:"surfaces"`
}

// pendingList is reeve.pending.list: the pending requests and the approved
// ones whose token was not delivered yet, oldest first.
func (s *Server) pendingList() (any, *wire.Error) {
	s.expirePairing(s.opt.Now())
	out := []pendingView{}
	for _, p := range s.pair.pending.All() {
		out = append(out, pendingView{
			PairingID: p.PairingID, NodeID: p.NodeID, Surfaces: p.Surfaces, Owner: p.Owner, ClientInfo: p.ClientInfo,
			FirstSeen: p.FirstSeen, State: "pending",
		})
	}
	s.pair.mu.Lock()
	for id, ap := range s.pair.approved {
		out = append(out, pendingView{
			PairingID: id, NodeID: ap.nodeID, Surfaces: ap.surfaces, Owner: ap.owner,
			FirstSeen: ap.firstSeen, State: "approved", ApprovedAt: ap.approvedAt,
		})
	}
	s.pair.mu.Unlock()
	slices.SortFunc(out, func(a, b pendingView) int { return a.FirstSeen.Compare(b.FirstSeen) })
	return out, nil
}

// pendingView is one entry of reeve.pending.list.
type pendingView struct {
	PairingID  string            `json:"pairingId"`
	NodeID     string            `json:"nodeId"`
	Surfaces   []string          `json:"surfaces"`
	ClientInfo map[string]string `json:"clientInfo,omitempty"`
	FirstSeen  time.Time         `json:"firstSeen"`
	// State is pending or approved (the token waits for the caller's poll).
	State string `json:"state"`
	// Owner is the caller's wish while pending and what the owner granted
	// once approved.
	Owner      bool      `json:"owner,omitempty"`
	ApprovedAt time.Time `json:"approvedAt,omitzero"`
}

// pairingRecord is the Pairing record the owner's methods answer with.
type pairingRecord struct {
	PairingID string   `json:"pairingId"`
	NodeID    string   `json:"nodeId"`
	Surfaces  []string `json:"surfaces"`
	Owner     bool     `json:"owner"`
	// State is approved or denied.
	State     string    `json:"state"`
	FirstSeen time.Time `json:"firstSeen"`
	DecidedAt time.Time `json:"decidedAt"`
}

// pendingApprove is reeve.pending.approve: it validates the surfaces,
// mints the token, seals it to the requester's encryption key, stores the
// pairing (node key, sha256(token), surfaces, owner) and keeps the sealed
// blob in memory until the caller's poll delivers it.
func (s *Server) pendingApprove(principal wire.Principal, req *wire.Request) (any, *wire.Error) {
	var p struct {
		PairingID string   `json:"pairingId"`
		Surfaces  []string `json:"surfaces"`
		// Owner is nil unless the owner said --owner or --no-owner: the
		// first pairing a fresh machine gets is its owner's (the person at
		// the keyboard is pairing their own machine), and a pairing after
		// that is not, unless said.
		Owner *bool `json:"owner"`
	}
	if e := wire.DecodeParams(req, &p); e != nil {
		return nil, e
	}
	if p.PairingID == "" {
		return nil, paramError("pairingId", "pairingId is required")
	}
	if len(p.Surfaces) > 0 {
		if e := validSurfaces(p.Surfaces); e != nil {
			return nil, e
		}
	}
	now := s.opt.Now()
	s.expirePairing(now)
	pend, ok := s.pair.pending.Get(p.PairingID)
	if !ok {
		s.pair.mu.Lock()
		_, approved := s.pair.approved[p.PairingID]
		s.pair.mu.Unlock()
		if approved {
			return nil, paramError("pairingId", "pairing request %s is approved already; revoke it to change it", p.PairingID)
		}
		return nil, paramError("pairingId", "no pending pairing request %s", p.PairingID)
	}
	token, sum, err := pairing.NewToken()
	if err != nil {
		return nil, s.internal(err)
	}
	blob, err := pairing.Seal(pend.EncryptionKey, []byte(token))
	if err != nil {
		return nil, s.internal(err)
	}
	// No surfaces named: what the request asked for.
	surfaces := slices.Clone(p.Surfaces)
	if len(surfaces) == 0 {
		surfaces = slices.Clone(pend.Surfaces)
	}
	owner := p.Owner != nil && *p.Owner
	if p.Owner == nil {
		owner = s.freshMachine()
	}
	if err := s.opt.Jobs.PutPairing(jobs.Pairing{
		NodeID: pend.NodeID, SigningKey: pend.SigningKey, TokenSHA256: sum[:], Surfaces: surfaces, Owner: owner,
	}); err != nil {
		return nil, s.internal(err)
	}
	s.pair.mu.Lock()
	s.pair.approved[p.PairingID] = approvedPairing{
		nodeID: pend.NodeID, signingKey: pend.SigningKey, surfaces: surfaces, owner: owner,
		blob: blob, firstSeen: pend.FirstSeen, approvedAt: now,
	}
	s.pair.mu.Unlock()
	s.pair.pending.Remove(p.PairingID)
	s.auditPairing("pending.approve", principal, pend.NodeID, "approved", fmt.Sprintf("surfaces: %s; owner: %t", strings.Join(surfaces, ", "), owner))
	return pairingRecord{PairingID: p.PairingID, NodeID: pend.NodeID, Surfaces: surfaces, Owner: owner, State: "approved", FirstSeen: pend.FirstSeen, DecidedAt: now.UTC()}, nil
}

// freshMachine reports whether no owner is known yet: no pairing with the
// owner bit and no node in owner.nodes. The first pairing such a machine
// gets is its owner's; one after that is not, unless the owner says so.
func (s *Server) freshMachine() bool {
	if s.opt.Config != nil && len(s.opt.Config.Owner.Nodes) > 0 {
		return false
	}
	ps, err := s.opt.Jobs.Pairings()
	if err != nil {
		return false
	}
	for _, p := range ps {
		if p.Owner {
			return false
		}
	}
	return true
}

// pendingDeny is reeve.pending.deny: the request is remembered as denied
// until it would have expired, so the caller's poll answers denied:true.
func (s *Server) pendingDeny(principal wire.Principal, req *wire.Request) (any, *wire.Error) {
	var p struct {
		PairingID string `json:"pairingId"`
	}
	if e := wire.DecodeParams(req, &p); e != nil {
		return nil, e
	}
	if p.PairingID == "" {
		return nil, paramError("pairingId", "pairingId is required")
	}
	now := s.opt.Now()
	s.expirePairing(now)
	pend, ok := s.pair.pending.Get(p.PairingID)
	if !ok {
		return nil, paramError("pairingId", "no pending pairing request %s", p.PairingID)
	}
	s.pair.mu.Lock()
	s.pair.denied[p.PairingID] = pend
	s.pair.mu.Unlock()
	s.pair.pending.Remove(p.PairingID)
	s.auditPairing("pending.deny", principal, pend.NodeID, "denied", strings.Join(pend.Surfaces, ", "))
	return pairingRecord{PairingID: p.PairingID, NodeID: pend.NodeID, Surfaces: pend.Surfaces, State: "denied", FirstSeen: pend.FirstSeen, DecidedAt: now.UTC()}, nil
}

// revoke is reeve.revoke: the pairing is deleted, and the token and the key
// stop working together from the next request on.
func (s *Server) revoke(principal wire.Principal, req *wire.Request) (any, *wire.Error) {
	var p struct {
		NodeID string `json:"nodeId"`
	}
	if e := wire.DecodeParams(req, &p); e != nil {
		return nil, e
	}
	if p.NodeID == "" {
		return nil, paramError("nodeId", "nodeId is required")
	}
	if err := s.opt.Jobs.DeletePairing(p.NodeID); err != nil {
		if errors.Is(err, jobs.ErrNotFound) {
			return nil, paramError("nodeId", "%s is not paired", p.NodeID)
		}
		return nil, s.internal(err)
	}
	// A token approved but not delivered yet goes with the pairing.
	s.pair.mu.Lock()
	for id, ap := range s.pair.approved {
		if ap.nodeID == p.NodeID {
			delete(s.pair.approved, id)
		}
	}
	s.pair.mu.Unlock()
	s.auditPairing("revoke", principal, p.NodeID, "revoked", "")
	return struct{}{}, nil
}

// expirePairing drops the pending requests, denied requests and undelivered
// tokens that are past their TTL: a pending request's TTL runs from when it
// was first seen, a denied one's too, and an approved token waits for its
// poll for one TTL after the approval.
func (s *Server) expirePairing(now time.Time) {
	for _, p := range s.pair.pending.All() {
		if now.Sub(p.FirstSeen) > s.pair.ttl {
			s.pair.pending.Remove(p.PairingID)
		}
	}
	s.pair.mu.Lock()
	defer s.pair.mu.Unlock()
	for id, d := range s.pair.denied {
		if now.Sub(d.FirstSeen) > s.pair.ttl {
			delete(s.pair.denied, id)
		}
	}
	for id, ap := range s.pair.approved {
		if now.Sub(ap.approvedAt) > s.pair.ttl {
			delete(s.pair.approved, id)
		}
	}
}

// noIdentity is the -32001 text for a caller that proved nothing: the
// address it came from, and the way out, which is a pairing or the owner's
// own control endpoint. It says nothing of any pending request.
const noIdentity = "no identity for %s: pair with this node first: `reeve pair request --to https://<host>:4747`, or call over the control endpoint as the owner"

// principalUnknown is the -32001 an unresolved caller gets: with
// data.pending:true and the pairing id when a request is pending for the
// key the caller signed with, else when any request is pending.
func (s *Server) principalUnknown(r *http.Request) *wire.Error {
	e := wire.Errf(wire.CodePrincipalUnknown, "principal_unknown", noIdentity, r.RemoteAddr)
	if s.pair == nil {
		return e
	}
	s.expirePairing(s.opt.Now())
	keyID := identity.SignatureKeyID(r)
	if keyID != "" {
		for _, p := range s.pair.pending.All() {
			if p.NodeID == keyID {
				e.Data.Pending, e.Data.PairingID = true, p.PairingID
				return e
			}
		}
	}
	s.pair.mu.Lock()
	anyApproved := len(s.pair.approved) > 0
	s.pair.mu.Unlock()
	if s.pair.pending.Len() > 0 || anyApproved {
		e.Data.Pending = true
	}
	return e
}

// unknownCaller is -32001 with no data: the caller proved nothing, so it is
// told nothing.
func unknownCaller(r *http.Request) *wire.Error {
	return wire.Errf(wire.CodePrincipalUnknown, "principal_unknown", noIdentity, r.RemoteAddr)
}

// pendingUnknown is -32001 with data.pending:true and the pairing id, and
// what the caller waits for: the owner's decision on this node.
func pendingUnknown(id string) *wire.Error {
	e := wire.NewError(wire.CodePrincipalUnknown, "principal_unknown", "the pairing request is pending: the owner approves it on this node with `reeve pair approve`, then poll again with `reeve pair poll`")
	e.Data.Pending, e.Data.PairingID = true, id
	return e
}

// paramError is -32602 invalid_params naming the field.
func paramError(field, format string, args ...any) *wire.Error {
	e := wire.Errf(wire.CodeInvalidParams, "invalid_params", format, args...)
	e.Data.Rule = field
	return e
}

// decodeKeyParam is a base64 public key of n bytes from the params.
func decodeKeyParam(field, s string, n int) ([]byte, *wire.Error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != n {
		return nil, paramError(field, "%s must be base64 of a %d-byte public key", field, n)
	}
	return b, nil
}

// validSurfaces refuses an empty list or a name that is not a surface.
func validSurfaces(surfaces []string) *wire.Error {
	if len(surfaces) == 0 {
		return paramError("surfaces", "surfaces must name at least one of exec, delegate, transfer")
	}
	for _, s := range surfaces {
		if !pairing.ValidSurface(s) {
			return paramError("surfaces", "surfaces: %q is not a surface (exec, delegate, transfer)", s)
		}
	}
	return nil
}

// auditPairing records an approve, deny or revoke in the audit chain: kind
// pairing, the paired node as the target, the owner as the principal.
func (s *Server) auditPairing(op string, p wire.Principal, nodeID, outcome, detail string) {
	if s.opt.Audit == nil {
		return
	}
	if _, err := s.opt.Audit.Append(audit.Row{
		Kind: "pairing", Op: op, Principal: p.Subject, OnBehalfOf: p.OnBehalfOf, Target: nodeID,
		Outcome: outcome, Detail: detail,
	}); err != nil {
		s.opt.Log.Error("audit", "err", err)
	}
}
