// Package daemon is the node's long-running process. It answers reeve.hello,
// reeve.describe, reeve.fleet and reeve.place, serves the card in the caller's tier,
// re-probes itself on the TTL cadence, publishes the well-known document and,
// over the control endpoint only, runs exec plans as jobs (reeve.exec.*,
// reeve.jobs.*, reeve.approvals.*) behind the policy gates, records every
// decision in the audit chain, holds the node's secrets (reeve.secret.*,
// the owner's, unadvertised) and its leases (reeve.lease.*, advisory, for any
// resolved principal, on the card). Everything else arrives with its milestone.
package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/secrets"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// DefaultRefreshInterval is how often the daemon re-probes itself: a third of
// the card TTL, so two refreshes can fail before a served card goes stale.
const DefaultRefreshInterval = wire.CardTTL / 3

// Options wires the server.
type Options struct {
	Config *config.Config
	// Resolver maps a request on the network listener to a principal. Nil
	// resolves nobody. With a job store, New appends the pairing resolver
	// (PROTOCOL section 8.8) as the chain's last step. The control
	// endpoint never goes through it.
	Resolver identity.Resolver
	// Key signs every card the server serves; nil serves unsigned cards.
	Key ed25519.PrivateKey
	// Card is the starting card; SetCard signs it when a key is present.
	Card wire.Card
	// Probe produces a fresh unsigned card for this machine. With a positive
	// RefreshInterval, Run calls it on that cadence; a failed or canceled
	// probe keeps the last card.
	Probe           func(ctx context.Context) (wire.Card, error)
	RefreshInterval time.Duration
	// Fleet holds the other nodes this daemon can reach; nil means none.
	Fleet   *fleet.Fleet
	Now     func() time.Time
	Version string
	// Capabilities is hello.capabilities: the fixed vocabulary of PROTOCOL
	// section 3 (mcp.tasks, mcp.mrtr, transfer.chunks, resources.artifacts,
	// a2a.face), which names features, not methods. A daemon with none of
	// them, M1 included, answers an empty list, never nil.
	Capabilities []string
	// Methods is serverInfo.methods: the RPC method names this daemon
	// answers (reeve.hello, reeve.describe, reeve.fleet in M1). It is not
	// the capabilities list.
	Methods []string
	Log     *slog.Logger
	// Home is the data root; exec jobs write their artifacts under it.
	Home string
	// Jobs stores plans, jobs, events and approvals. nil disables the
	// exec.*, jobs.* and approvals.* methods.
	Jobs *jobs.Store
	// Policy evaluates plans; required when Jobs is set.
	Policy *policy.Engine
	// Runner runs an exec plan; exec.Run when nil.
	Runner Runner
	// Agents holds the adapters reeve.delegate may hand a task to; nil
	// means no agent is installed on this node.
	Agents *agents.Registry
	// Audit receives policy decisions and approval outcomes; nil means
	// no audit rows, which a daemon with Jobs should never do.
	Audit *audit.Writer
	// ApprovalWindow is how long a plan needing approval waits before it
	// is rejected; policy.approvalWindowSec when zero.
	ApprovalWindow time.Duration
	// Secrets is the node's secret store (OpenSecrets), the values a
	// profile names (PROTOCOL section 8.6). nil answers no secret method;
	// the methods are never advertised whatever is here.
	Secrets secrets.Store
	// Profiles is the overlay of profiles set over RPC (OpenProfiles).
	// nil opens the one under Home, when there is one; a daemon with
	// neither holds the file's profiles only.
	Profiles *ProfileStore
	// UpgradeKey is the release key a self-update verifies the manifest
	// under (PROTOCOL section 8.9); empty falls back to the one pinned in
	// the build (upgrade.ReleaseKey), and with neither no upgrade is
	// prepared. UpgradeClient is the HTTP client the release is fetched
	// with; nil is the library's default under its redirect policy.
	UpgradeKey    string
	UpgradeClient *http.Client
	// UpgradeBinary is the file a self-update replaces: os.Executable()'s
	// real path when empty. UpgradeListen is the network listen address
	// the daemon was given, passed on to the new process so it takes the
	// same address; empty when the address came from the config, which the
	// new process reads again. UpgradeSpawn starts the new process; nil
	// is the detached start (upgrade_unix.go, upgrade_windows.go).
	UpgradeBinary string
	UpgradeListen string
	UpgradeSpawn  func(Spawn) error
	// ServiceManager is the manager this daemon runs under when it is
	// one that restarts it when it exits (launchd, systemd), read by
	// serve from <home>/service.json (internal/service.Record); empty
	// when none does. Under one, a self-update's handoff goes through
	// the marker file to the start the manager makes instead of a
	// process of this daemon's own (upgrade.go, spawnUpgrade).
	ServiceManager string
	// Stop is closed when the daemon asks to be stopped (RequestStop):
	// serve selects on it beside its context, and the restart of a
	// self-update goes through it. nil is never closed.
	Stop chan struct{}
}

// Server serves one node.
type Server struct {
	opt  Options
	card atomic.Pointer[wire.Card]
	// upgrading is set while an upgrade job runs on this node (8.9): the
	// restart handoff is the one path that leaves it set, since the daemon
	// stops; every other end clears it in finishUpgrade.
	upgrading atomic.Bool
	log       *slog.Logger
	mux       *http.ServeMux
	runs      runs
	// mcpHandler serves the MCP face (PROTOCOL section 12) stateless on
	// POST /v1/rpc for the requests that carry the Mcp-Method header.
	mcpHandler http.Handler
	// pair is the pairing machinery (PROTOCOL section 8.8); nil without a
	// job store, since the pairings live in it.
	pair *pairState
	// profiles is the overlay of profiles set over RPC; never nil.
	profiles *ProfileStore
	// peerCached is this node's card as a non-owner sees it, built once
	// for the owner card peerCachedSrc names; see peerCard.
	peerCached    atomic.Pointer[wire.Card]
	peerCachedSrc atomic.Pointer[wire.Card]
	// notes holds the keys of the conditions logged once (noteOnce).
	notes sync.Map
	// stopOnce makes RequestStop close opt.Stop exactly once.
	stopOnce sync.Once
	// idem is the registry of the Idempotency-Keys whose request is in
	// flight (PROTOCOL section 4); see beginIdempotency.
	idem idemRegistry
	// remembered is the allow-for-session memory (remember.go): in
	// process, never nil.
	remembered *memory
}

type wellKnown struct {
	NodeID          string            `json:"nodeId"`
	ProtocolVersion string            `json:"protocolVersion"`
	ServerVersion   string            `json:"serverVersion"`
	Endpoints       map[string]string `json:"endpoints"`
}

// New builds the server; nil fields get the documented defaults.
func New(opt Options) *Server {
	if opt.Config == nil {
		opt.Config = config.Default()
	}
	if opt.Resolver == nil {
		opt.Resolver = identity.Chain{}
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Capabilities == nil {
		opt.Capabilities = []string{}
	}
	if opt.Jobs != nil {
		if opt.Policy == nil {
			opt.Policy = policy.New(policy.Rules{Egress: opt.Config.Policy.Egress, ExecApproval: opt.Config.Policy.ExecApproval})
		}
		if opt.Runner == nil {
			opt.Runner = exec.Run
		}
		if opt.ApprovalWindow <= 0 {
			opt.ApprovalWindow = time.Duration(opt.Config.Policy.ApprovalWindowSec) * time.Second
		}
		// The pairing methods go with the store, which holds the pairings;
		// "pairing" is advertised as a capability with them.
		opt.Methods = withMethods(opt.Methods, execMethods...)
		opt.Methods = withMethods(opt.Methods, pairMethods...)
		// setup.prepare and agent.login are jobs over the store (PROTOCOL
		// section 8.7); doctor needs none and is always answered.
		opt.Methods = withMethods(opt.Methods, methodSetupPrepare, methodAgentLogin)
		// The self-update methods go with the store too (PROTOCOL
		// section 8.9): prepare keeps a plan, run a job.
		opt.Methods = withMethods(opt.Methods, upgradeMethods...)
		// So do the leases (PROTOCOL section 10): the store keeps them.
		opt.Methods = withMethods(opt.Methods, leaseMethods...)
		// Delegate is answered by an agent; with none registered there is
		// nothing to hand a task to, and hello does not offer it. A profile
		// is applied to an agent the same way, so the profile methods go
		// with it.
		if opt.Agents != nil && len(opt.Agents.Names()) > 0 {
			opt.Methods = withMethods(opt.Methods, "reeve.delegate")
			opt.Methods = withMethods(opt.Methods, profileMethods...)
			// agent.configure is a job over an agent's adapter, gated like
			// the profile methods.
			opt.Methods = withMethods(opt.Methods, methodAgentConfigure)
		}
	}
	// The overlay of profiles set over RPC is read once, here. One that
	// does not parse is a startup error naming the file: a caller that
	// opened it itself (OpenProfiles) has seen it; the daemon says so in
	// its log and answers no profile method until it is fixed.
	if opt.Profiles == nil {
		if opt.Home != "" {
			st, err := OpenProfiles(opt.Home)
			if err != nil {
				opt.Log.Error("profiles", "err", err.Error())
			}
			opt.Profiles = st
		} else {
			opt.Profiles = &ProfileStore{set: map[string]config.Profile{}}
		}
	}
	// The face is always mounted, so it is always advertised; an existing
	// capability id is kept as it is.
	opt.Capabilities = withMethods(opt.Capabilities, mcpface.Capability)
	if opt.Jobs != nil {
		opt.Capabilities = withMethods(opt.Capabilities, pairingCapability)
	}
	// reeve.place is answered by every daemon too (PROTOCOL section 7), as
	// fleet is: the fleet view in the caller's tier through the one
	// evaluator, which the proxy's place tool reaches over this RPC.
	opt.Methods = withMethods(opt.Methods, methodPlace)
	// doctor turns the card and the config into findings (PROTOCOL
	// section 8.7): every daemon answers it.
	opt.Methods = withMethods(opt.Methods, methodDoctor)
	// The transfer methods go with the data root their store lives under.
	if opt.Home != "" {
		opt.Methods = withMethods(opt.Methods, transferMethods...)
	}
	s := &Server{opt: opt, log: opt.Log, mux: http.NewServeMux(), profiles: opt.Profiles, remembered: newMemory(opt.Now)}
	if opt.Jobs != nil {
		s.wirePairing()
	}
	s.SetCard(opt.Card)
	// The MCP face is always mounted: describe and place need no job store,
	// and the tools that do answer method_not_found without one.
	_, s.mcpHandler = s.newMCP()
	s.mux.HandleFunc("POST /v1/rpc", s.handleRPC)
	s.mux.HandleFunc("GET /v1/card", s.handleCard)
	s.mux.HandleFunc("GET /.well-known/reeve.json", s.handleWellKnown)
	s.mux.HandleFunc("PUT /v1/transfer/{tx}/chunk/{n}", s.handleChunkPut)
	s.mux.HandleFunc("GET /v1/transfer/{tx}/chunk/{n}", s.handleChunkGet)
	s.mux.HandleFunc("GET /v1/transfer/{tx}/file", s.handleTransferFile)
	s.mux.HandleFunc("GET /v1/transfer/{tx}/bundle.tar", s.handleTransferBundle)
	return s
}

// NewHTTPServer is the daemon's http.Server. Reads are bounded against a
// slowloris (ReadTimeout covers headers and body) and an idle keep-alive is
// closed after IdleTimeout. WriteTimeout stays unset on purpose: an SSE
// response in M3 stays open for as long as the job runs.
func NewHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
}

// SetCard is the one way a card enters the server, so a card is signed exactly
// once, here, when a key is present. It is also where an unsigned card stops
// describing the probe and starts describing this daemon: policy.exec is
// true exactly when a job store and a runner are wired in, whatever the
// probe said, set before the signature covers it; where the agents say
// what the daemon applies at spawn (projectFacts), likewise before the
// signature; and where the node's live leases go on (liveLeases, from the
// store), so a probe's card never drops them and an expired one leaves on
// the probe that follows it. A signed card that cannot be re-signed is
// served as it came; editing it would void its signature.
func (s *Server) SetCard(c wire.Card) {
	if c.Sig == nil {
		c.Policy.Exec = s.opt.Jobs != nil && s.opt.Runner != nil
	}
	if s.opt.Config != nil {
		// What a delegate may name, spelled out for whoever reads the
		// card: the configured list, or every agent on it when the policy
		// names none. The gate reads the same config, so the two agree as
		// agents come and go.
		c.Policy.Delegate = card.Delegates(s.opt.Config.Policy.Delegate.Allow, c.Agents)
	}
	if c.Sig == nil || s.opt.Key != nil {
		s.projectFacts(&c)
		if s.opt.Jobs != nil {
			c.Leases = s.liveLeases(c.Leases)
		}
	}
	if s.opt.Key != nil {
		signed, err := card.Sign(c, s.opt.Key)
		if err != nil {
			s.log.Error("sign card", "err", err.Error())
		} else {
			c = signed
		}
	}
	s.card.Store(&c)
}

// Card is this node's card as the owner sees it.
func (s *Server) Card() wire.Card { return *s.card.Load() }

// view projects this node's card into the caller's tier and applies the stale
// hint. An unresolved caller gets the trimmed projection, which is a
// TrimmedCard rather than a Card, hence any. The stranger view carries no
// expiresAt, so stale never applies to it; a resolved principal sees
// stale:true once the card is past expiresAt.
func (s *Server) view(resolved bool, p wire.Principal) any {
	if !resolved {
		return card.StrangerView(s.Card())
	}
	return s.viewCard(p)
}

// viewCard is view for a resolved principal. The card is built and signed
// per tier: the owner's card carries profile, model and endpoint (null for
// a default); a paired principal's is the principal projection, the three
// keys absent, signed on its own (cached per owner card, since the
// signature covers the shape as much as the values).
func (s *Server) viewCard(p wire.Principal) wire.Card {
	src := s.card.Load()
	c := *src
	if !p.Owner {
		c = s.peerCard(src)
	}
	if !c.ExpiresAt.IsZero() && s.opt.Now().After(c.ExpiresAt) {
		c = card.WithStale(c, true)
	}
	return c
}

// peerCard is this node's card as a non-owner sees it, built once per
// owner card: card.Project's principal projection, which blanks the agent
// facts, with the keys absent rather than null (withoutFacts), signed with
// the node key when there is one.
func (s *Server) peerCard(src *wire.Card) wire.Card {
	if s.peerCachedSrc.Load() == src {
		if c := s.peerCached.Load(); c != nil {
			return *c
		}
	}
	c := withoutFacts(card.Project(*src, card.TierPrincipal, nil))
	if s.opt.Key != nil {
		signed, err := card.Sign(c, s.opt.Key)
		if err != nil {
			s.log.Error("sign card", "err", err.Error())
		} else {
			c = signed
		}
	}
	s.peerCached.Store(&c)
	s.peerCachedSrc.Store(src)
	return c
}

// peerView is a cached peer card as the caller may see it. The owner gets it
// as cached. Anyone else gets the principal projection: profile, model and
// endpoint dropped, and the signature dropped with them, since this daemon
// cannot re-sign another node's card and the peer's signature would not
// cover the projection anyway.
func peerView(p wire.Principal, c wire.Card) wire.Card {
	if p.Owner {
		return c
	}
	return withoutFacts(card.Project(c, card.TierPrincipal, nil))
}

// Run re-probes this machine on the refresh cadence until ctx ends. A failed
// probe, a canceled one included, keeps the last card; staleness is left to
// the card's own expiry.
func (s *Server) Run(ctx context.Context) error {
	interval := s.opt.RefreshInterval
	if interval == 0 {
		interval = DefaultRefreshInterval
	}
	if s.opt.Probe == nil || interval < 0 {
		<-ctx.Done()
		return nil
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			pctx, cancel := context.WithTimeout(ctx, interval)
			c, err := s.opt.Probe(pctx)
			cancel()
			if err != nil {
				s.log.Warn("card refresh failed; keeping the last card", "err", err.Error())
				continue
			}
			s.SetCard(c)
		}
	}
}

// Handler is the HTTP face with the protocol header and request logging.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Reeve-Protocol-Version", wire.ProtocolVersion)
		start := time.Now()
		s.mux.ServeHTTP(w, r)
		s.log.Debug("http", "method", r.Method, "path", r.URL.Path, "remote", r.RemoteAddr, "dur", time.Since(start).String())
	})
}

// ControlHandler is Handler for the control endpoint: every request that
// arrives there is the owner's (identity.Owner), before any resolver runs.
// The listener in cmd/reeve/serve.go refuses connections from another uid,
// so the mark is set only for this user.
func (s *Server) ControlHandler() http.Handler {
	inner := s.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(w, identity.WithOwner(r))
	})
}

// principal is who is calling: the owner when the request arrived on the
// control endpoint, otherwise whatever the network resolvers make of it.
func (s *Server) principal(r *http.Request) (wire.Principal, bool, error) {
	if p, ok := identity.FromContext(r.Context()); ok {
		return p, true, nil
	}
	return s.opt.Resolver.Resolve(r)
}

// serverInfo names this daemon and lists the methods it answers.
func (s *Server) serverInfo() wire.ServerInfo {
	return wire.ServerInfo{Name: "reeve", Version: s.opt.Version, NodeID: s.Card().NodeID, Methods: s.opt.Methods}
}

// supportedVersion compares the major version only (PROTOCOL section 3): a
// server rejects an unsupported major version, and a minor revision only
// adds optional fields. "1", "1.1" and "1.12" are supported; "2", "10" and
// "" are not.
func supportedVersion(v string) bool {
	major, _, _ := strings.Cut(v, ".")
	return major == wire.ProtocolVersion
}

func (s *Server) handleRPC(w http.ResponseWriter, r *http.Request) {
	if v := r.Header.Get("Reeve-Protocol-Version"); v != "" && !supportedVersion(v) {
		s.writeError(w, http.StatusOK, wire.NullID, wire.Errf(wire.CodeUnsupportedVersion, "unsupported_version", "protocol version %q is not supported", v))
		return
	}
	// Two dispatch tables on one endpoint (ARCHITECTURE section 3): the
	// Mcp-Method header marks an MCP request, which goes to the SDK whole;
	// everything else is the reeve.* RPC, decoded below.
	if r.Header.Get(mcpMethodHeader) != "" {
		s.handleMCP(w, r)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, wire.MaxBody))
	if err != nil {
		// The status travels with the envelope: writeResponse writes the
		// header exactly once, with this status.
		status, rpcErr := http.StatusBadRequest, wire.NewError(wire.CodeInvalidRequest, "invalid_request", "request body could not be read")
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			status, rpcErr = http.StatusRequestEntityTooLarge, wire.NewError(wire.CodeInvalidRequest, "invalid_request", "request body exceeds 1 MiB")
		}
		s.writeError(w, status, wire.NullID, rpcErr)
		return
	}
	// The bytes go back on the request before the principal is resolved:
	// the pairing resolver reads the body to verify Content-Digest, and
	// restores it the same way for the MCP face, which resolves before
	// the SDK reads.
	r.Body = io.NopCloser(bytes.NewReader(body))
	req, rpcErr := wire.DecodeRequest(body)
	if rpcErr != nil {
		s.writeError(w, http.StatusOK, wire.NullID, rpcErr)
		return
	}
	// reeve.pair.request and reeve.pair.poll are answered before any
	// principal is resolved: the caller is by definition not paired yet,
	// and the signature inside the request is what the method verifies.
	if anonymousPairMethod(req.Method) {
		s.servePairMethod(w, r, req, body)
		return
	}
	principal, ok, err := s.principal(r)
	if err != nil {
		s.writeError(w, http.StatusOK, req.ID, wire.NewError(wire.CodeInternalError, "internal_error", "identity resolution failed"))
		return
	}
	if !ok {
		s.writeError(w, http.StatusOK, req.ID, s.principalUnknown(r))
		return
	}
	// The Idempotency-Key gate (PROTOCOL section 4) comes between the
	// principal and the dispatch: the key is scoped to both, a bad one is
	// refused before anything is stored, and a replay is answered here
	// without reaching the job store, the runner, the audit chain or the
	// card. Methods that need no key get a nil claim and run as before.
	var claim *idemClaim
	if claim, rpcErr = s.beginIdempotency(r, req, principal); rpcErr != nil {
		s.log.Info("rpc", "method", req.Method, "principal", principal.Subject, "code", rpcErr.Code, "reason", errorReason(rpcErr))
		s.writeError(w, http.StatusOK, req.ID, rpcErr)
		return
	}
	if claim != nil && claim.replay != nil {
		s.log.Info("rpc", "method", req.Method, "principal", principal.Subject, "replay", true)
		s.writeResponse(w, http.StatusOK, &wire.Response{ID: req.ID, Result: claim.replay})
		return
	}
	// A handler that panics must not leave the key in flight.
	defer claim.abandon()
	var result any
	switch req.Method {
	case "reeve.hello":
		var p wire.HelloParams
		if rpcErr = wire.DecodeParams(req, &p); rpcErr == nil && !supportedVersion(p.ProtocolVersion) {
			rpcErr = wire.Errf(wire.CodeUnsupportedVersion, "unsupported_version", "protocol version %q is not supported", p.ProtocolVersion)
		}
		if rpcErr == nil {
			result = wire.HelloResult{ServerInfo: s.serverInfo(), Principal: principal, Capabilities: s.opt.Capabilities}
		}
	case "reeve.describe":
		var p struct {
			Target string `json:"target"`
		}
		if rpcErr = wire.DecodeParams(req, &p); rpcErr == nil {
			switch {
			case p.Target == "" || p.Target == s.opt.Config.Node.Name || p.Target == s.Card().NodeID:
				result = s.view(true, principal)
			default:
				c, ok := s.peer(p.Target)
				if !ok {
					rpcErr = wire.Errf(wire.CodeTargetUnavailable, "target_unavailable", "unknown target %q: `reeve list` names the nodes this daemon knows, by name or node id", p.Target)
				} else {
					result = peerView(principal, c)
				}
			}
		}
	case "reeve.fleet":
		var p struct {
			Depth int `json:"depth"`
		}
		// Depth is 1 at most in M1 (PROTOCOL section 15); absent or 0 means 1.
		if rpcErr = wire.DecodeParams(req, &p); rpcErr == nil && (p.Depth < 0 || p.Depth > 1) {
			rpcErr = wire.Errf(wire.CodeInvalidParams, "invalid_params", "depth %d is not supported; fleet depth is 1 at most", p.Depth)
		}
		if rpcErr == nil {
			result = s.fleet(principal)
		}
	case methodPlace:
		// reeve.place (PROTOCOL section 7): the fleet view the caller has
		// through the shared evaluator, as the daemon's own face does it.
		result, rpcErr = s.place(req, principal)
	default:
		// reeve.stop is gated inside like the secret methods: the owner
		// (the control endpoint, or a paired node approved as one) or
		// nobody, and never advertised.
		if req.Method == methodStop {
			result, rpcErr = s.handleStop(principal)
		} else if isSecretMethod(req.Method) {
			// The secret methods are gated inside: the owner (the control
			// endpoint, or a paired node approved as one) or nobody, and
			// never advertised. The headers go along: a set's value arrives
			// in one of them.
			result, rpcErr = s.handleSecretMethod(principal, req, r.Header)
		} else if req.Method == "reeve.fleet.resolve" {
			// The owner's lookup of a target's address (pair --to by name).
			result, rpcErr = s.handleResolve(principal, req)
		} else if req.Method == "reeve.fleet.refresh" {
			// The owner's nudge after a pairing landed: the paired node
			// is a peer now, not on the next tick.
			result, rpcErr = s.handleFleetRefresh(principal, req)
		} else if s.opt.Home != "" && slices.Contains(transferMethods, req.Method) {
			result, rpcErr = s.handleTransferMethod(req, principal)
		} else if isProfileMethod(req.Method) {
			// The profile methods gate inside, on both faces, and
			// need no job store.
			result, rpcErr = s.handleProfileMethod(req, principal)
		} else if req.Method == methodAgentConfigure {
			// agent.configure gates inside the same way, then is a job:
			// it answers method_not_found itself without a store.
			result, rpcErr = s.handleAgentConfigure(req, principal)
		} else if isAssistMethod(req.Method) {
			// doctor, setup.prepare and agent.login (PROTOCOL section 8.7)
			// gate inside; doctor needs no store, the other two answer
			// method_not_found themselves without one.
			result, rpcErr = s.handleAssistMethod(r.Context(), req, principal)
		} else if isUpgradeMethod(req.Method) {
			// upgrade.prepare, run and rollback (PROTOCOL section 8.9)
			// gate inside: the exec surface for the first two, the owner
			// on the control endpoint for rollback.
			result, rpcErr = s.handleUpgradeMethod(r.Context(), req, principal)
		} else if isLeaseMethod(req.Method) {
			// lease.acquire and release (PROTOCOL section 10) for any
			// resolved principal; they answer method_not_found
			// themselves without a store.
			result, rpcErr = s.handleLeaseMethod(req, principal)
		} else if req.Method == methodJobsTrack || req.Method == methodJobsWhere {
			// The owner's job-to-node record (PROTOCOL section 7): a proxy
			// that restarted follows a job by its id. Owner only, never
			// advertised; it answers method_not_found itself without a store.
			result, rpcErr = s.handleJobWhere(req, principal)
		} else if s.opt.Jobs != nil {
			result, rpcErr = s.handleJobMethod(r.Context(), req, principal)
		} else {
			rpcErr = wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", req.Method)
		}
	}
	// The key's record: kept as the answer on a success, released on an
	// error (an error is never cached). Nothing to do for a method that
	// needed no key.
	claim.finish(result, rpcErr)
	if rpcErr != nil {
		s.log.Info("rpc", "method", req.Method, "principal", principal.Subject, "code", rpcErr.Code, "reason", errorReason(rpcErr))
		s.writeError(w, http.StatusOK, req.ID, rpcErr)
		return
	}
	s.log.Info("rpc", "method", req.Method, "principal", principal.Subject)
	s.writeResponse(w, http.StatusOK, &wire.Response{ID: req.ID, Result: result})
}

// RequestStop asks the daemon's runner to stop it: Options.Stop is closed
// once, and never when none was given. A self-update's restart goes
// through it (upgrade.go), as a rollback over RPC does.
func (s *Server) RequestStop() {
	if s.opt.Stop == nil {
		return
	}
	s.stopOnce.Do(func() { close(s.opt.Stop) })
}

// Stopped is Options.Stop: closed once RequestStop was called. Nil, and
// so never ready, without one.
func (s *Server) Stopped() <-chan struct{} { return s.opt.Stop }

// withMethods adds methods to a list once.
func withMethods(methods []string, add ...string) []string {
	out := append([]string(nil), methods...)
	for _, m := range add {
		if !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	return out
}

// errorReason is an error's machine-readable reason. Data is required by the
// protocol, but an error object decoded from a peer may lack it; a log line
// must not panic over that.
func errorReason(e *wire.Error) string {
	if e == nil || e.Data == nil {
		return ""
	}
	return e.Data.Reason
}

// peer looks a target up among the cached peers.
func (s *Server) peer(target string) (wire.Card, bool) {
	if s.opt.Fleet == nil {
		return wire.Card{}, false
	}
	return s.opt.Fleet.Lookup(target)
}

// fleet is this node plus the cached peers, by name, each in the caller's tier.
func (s *Server) fleet(p wire.Principal) []wire.Card {
	cards := []wire.Card{s.viewCard(p)}
	if s.opt.Fleet != nil {
		for _, c := range s.opt.Fleet.Cards() {
			cards = append(cards, peerView(p, c))
		}
	}
	slices.SortStableFunc(cards, func(a, b wire.Card) int { return strings.Compare(a.Name, b.Name) })
	return cards
}

func (s *Server) handleCard(w http.ResponseWriter, r *http.Request) {
	p, ok, _ := s.principal(r)
	s.writeJSON(w, http.StatusOK, s.view(ok, p))
}

func (s *Server) handleWellKnown(w http.ResponseWriter, _ *http.Request) {
	// Only what is served: the event stream arrives in M3. mcp is the
	// same rpc endpoint reached with the Mcp-Method header; the chunk
	// endpoints exist only on a daemon with a home (a store).
	endpoints := map[string]string{"rpc": "/v1/rpc", "card": "/v1/card", "mcp": "/v1/rpc"}
	if s.opt.Home != "" {
		endpoints["transfer"] = "/v1/transfer/{tx}/chunk/{n}"
	}
	s.writeJSON(w, http.StatusOK, wellKnown{
		NodeID:          s.Card().NodeID,
		ProtocolVersion: wire.ProtocolVersion,
		ServerVersion:   s.opt.Version,
		Endpoints:       endpoints,
	})
}

func (s *Server) writeError(w http.ResponseWriter, status int, id json.RawMessage, e *wire.Error) {
	s.writeResponse(w, status, &wire.Response{ID: id, Error: e})
}

// writeResponse is the only place a response envelope is serialized, so every
// one of them carries jsonrpc 2.0 and the header is written exactly once,
// with the status the caller chose.
func (s *Server) writeResponse(w http.ResponseWriter, status int, resp *wire.Response) {
	b, err := wire.EncodeResponse(resp)
	if err != nil {
		s.log.Error("encode response", "err", err.Error())
		// Nothing has been written yet, so http.Error sends the one header.
		http.Error(w, `{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"encode failed","data":{"reason":"internal_error"}}}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		s.log.Warn("write", "err", err.Error())
	}
}
