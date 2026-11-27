// Package daemon is the node's long-running process. In M0 it answers
// reeve.hello, reeve.describe and reeve.fleet, serves the card, and publishes
// the well-known document. Everything else arrives with its milestone.
package daemon

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// Options wires the server.
type Options struct {
	Config       *config.Config
	Resolver     identity.Resolver
	Card         wire.Card
	Version      string
	Capabilities []string
	Log          *slog.Logger
}

// Server serves one node.
type Server struct {
	opt  Options
	card wire.Card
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
	s := &Server{opt: opt, card: opt.Card, log: opt.Log, mux: http.NewServeMux()}
	s.mux.HandleFunc("POST /v1/rpc", s.handleRPC)
	s.mux.HandleFunc("GET /v1/card", s.handleCard)
	s.mux.HandleFunc("GET /.well-known/reeve.json", s.handleWellKnown)
	return s
}

// Card is this node's card.
func (s *Server) Card() wire.Card { return s.card }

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
	return wire.ServerInfo{Name: "reeve", Version: s.opt.Version, NodeID: s.card.NodeID}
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
			if p.Target != "" && p.Target != s.opt.Config.Node.Name && p.Target != s.card.NodeID {
				rpcErr = wire.Errf(wire.CodeTargetUnavailable, "target_unavailable", "unknown target %q", p.Target)
			} else {
				result = s.card
			}
		}
	case "reeve.fleet":
		result = []wire.Card{s.card}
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

func (s *Server) handleCard(w http.ResponseWriter, r *http.Request) {
	c := s.card
	if _, ok, _ := s.opt.Resolver.Resolve(r.RemoteAddr); !ok {
		c = card.Trim(c)
	}
	s.writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleWellKnown(w http.ResponseWriter, _ *http.Request) {
	s.writeJSON(w, http.StatusOK, wellKnown{
		NodeID:          s.card.NodeID,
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
