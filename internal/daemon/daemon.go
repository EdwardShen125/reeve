// Package daemon is the node's long-running process. In M0/M1 it answers
// reeve.hello, reeve.describe and reeve.fleet, serves the card in the caller's
// tier, re-probes itself on the TTL cadence, and publishes the well-known
// document. Everything else arrives with its milestone.
package daemon

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// RefreshInterval is how often the daemon re-probes itself: a third of the
// card TTL, so two refreshes can fail before a served card goes stale.
const RefreshInterval = wire.CardTTL / 3

// Options wires the server.
type Options struct {
	Config *config.Config
	// Resolver maps a remote address to a principal; nil means loopback only.
	Resolver identity.Resolver
	// Key signs every card the server serves; nil serves unsigned cards.
	Key ed25519.PrivateKey
	// Card is the starting card; SetCard signs it when a key is present.
	Card wire.Card
	// Probe produces a fresh unsigned card for this machine. With a positive
	// RefreshInterval, Run calls it on that cadence.
	Probe           func(ctx context.Context) (wire.Card, error)
	RefreshInterval time.Duration
	// Fleet holds the other nodes this daemon can reach; nil means none.
	Fleet        *fleet.Fleet
	Now          func() time.Time
	Version      string
	Capabilities []string
	Log          *slog.Logger
}

// Server serves one node.
type Server struct {
	opt  Options
	card atomic.Pointer[wire.Card]
	log  *slog.Logger
	mux  *http.ServeMux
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
		opt.Resolver = identity.Chain{identity.Loopback{}}
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	s := &Server{opt: opt, log: opt.Log, mux: http.NewServeMux()}
	s.SetCard(opt.Card)
	s.mux.HandleFunc("POST /v1/rpc", s.handleRPC)
	s.mux.HandleFunc("GET /v1/card", s.handleCard)
	s.mux.HandleFunc("GET /.well-known/reeve.json", s.handleWellKnown)
	return s
}

// SetCard is the one way a card enters the server, so a card is signed exactly
// once, here, when a key is present.
func (s *Server) SetCard(c wire.Card) {
	if c.Sig == nil && s.opt.Key != nil {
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

// view projects the card into the caller's tier and applies the stale hint.
func (s *Server) view(resolved bool, p wire.Principal) wire.Card {
	c := s.Card()
	if !resolved {
		return card.Project(c, card.TierStranger, nil)
	}
	c = card.Project(c, card.TierFor(p), s.opt.Key)
	if !c.ExpiresAt.IsZero() && s.opt.Now().After(c.ExpiresAt) {
		c = card.WithStale(c, true)
	}
	return c
}

// Run re-probes this machine on the refresh cadence until ctx ends. A failed
// probe keeps the last card; staleness is left to the card's own expiry.
func (s *Server) Run(ctx context.Context) error {
	interval := s.opt.RefreshInterval
	if interval == 0 {
		interval = RefreshInterval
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

func (s *Server) serverInfo() wire.ServerInfo {
	return wire.ServerInfo{Name: "reeve", Version: s.opt.Version, NodeID: s.Card().NodeID}
}

func (s *Server) handleRPC(w http.ResponseWriter, r *http.Request) {
	if v := r.Header.Get("Reeve-Protocol-Version"); v != "" && v != wire.ProtocolVersion {
		s.writeError(w, wire.NullID, wire.Errf(wire.CodeUnsupportedVersion, "unsupported_version", "protocol version %q is not supported", v))
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, wire.MaxBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		code, rpcErr := http.StatusBadRequest, wire.NewError(wire.CodeInvalidRequest, "invalid_request", "request body could not be read")
		if errors.As(err, &tooBig) {
			code, rpcErr = http.StatusRequestEntityTooLarge, wire.NewError(wire.CodeInvalidRequest, "invalid_request", "request body exceeds 1 MiB")
		}
		w.WriteHeader(code)
		s.writeError(w, wire.NullID, rpcErr)
		return
	}
	req, rpcErr := wire.DecodeRequest(body)
	if rpcErr != nil {
		s.writeError(w, wire.NullID, rpcErr)
		return
	}
	principal, ok, err := s.opt.Resolver.Resolve(r.RemoteAddr)
	if err != nil {
		s.writeError(w, req.ID, wire.NewError(wire.CodeInternalError, "internal_error", "identity resolution failed"))
		return
	}
	if !ok {
		s.writeError(w, req.ID, wire.NewError(wire.CodePrincipalUnknown, "principal_unknown", "no identity for "+r.RemoteAddr))
		return
	}
	var result any
	switch req.Method {
	case "reeve.hello":
		var p wire.HelloParams
		if rpcErr = wire.DecodeParams(req, &p); rpcErr == nil && p.ProtocolVersion != wire.ProtocolVersion {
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
					rpcErr = wire.Errf(wire.CodeTargetUnavailable, "target_unavailable", "unknown target %q", p.Target)
				}
				result = c
			}
		}
	case "reeve.fleet":
		result = s.fleet(principal)
	default:
		rpcErr = wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", req.Method)
	}
	if rpcErr != nil {
		s.log.Info("rpc", "method", req.Method, "principal", principal.Subject, "code", rpcErr.Code, "reason", rpcErr.Data.Reason)
		s.writeError(w, req.ID, rpcErr)
		return
	}
	s.log.Info("rpc", "method", req.Method, "principal", principal.Subject)
	s.writeResponse(w, &wire.Response{ID: req.ID, Result: result})
}

// peer looks a target up among the cached peers.
func (s *Server) peer(target string) (wire.Card, bool) {
	if s.opt.Fleet == nil {
		return wire.Card{}, false
	}
	return s.opt.Fleet.Lookup(target)
}

// fleet is this node plus the cached peers, by name.
func (s *Server) fleet(p wire.Principal) []wire.Card {
	cards := []wire.Card{s.view(true, p)}
	if s.opt.Fleet != nil {
		cards = append(cards, s.opt.Fleet.Cards()...)
	}
	slices.SortFunc(cards, func(a, b wire.Card) int { return strings.Compare(a.Name, b.Name) })
	return cards
}

func (s *Server) handleCard(w http.ResponseWriter, r *http.Request) {
	p, ok, _ := s.opt.Resolver.Resolve(r.RemoteAddr)
	s.writeJSON(w, http.StatusOK, s.view(ok, p))
}

func (s *Server) handleWellKnown(w http.ResponseWriter, _ *http.Request) {
	s.writeJSON(w, http.StatusOK, wellKnown{
		NodeID:          s.Card().NodeID,
		ProtocolVersion: wire.ProtocolVersion,
		ServerVersion:   s.opt.Version,
		Endpoints:       map[string]string{"rpc": "/v1/rpc", "card": "/v1/card", "events": "/v1/events"},
	})
}

func (s *Server) writeError(w http.ResponseWriter, id json.RawMessage, e *wire.Error) {
	s.writeResponse(w, &wire.Response{ID: id, Error: e})
}

// writeResponse is the only place a response envelope is serialized, so every
// one of them carries jsonrpc 2.0.
func (s *Server) writeResponse(w http.ResponseWriter, resp *wire.Response) {
	b, err := wire.EncodeResponse(resp)
	if err != nil {
		s.log.Error("encode response", "err", err.Error())
		http.Error(w, `{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"encode failed","data":{"reason":"internal_error"}}}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		s.log.Warn("write", "err", err.Error())
	}
}
