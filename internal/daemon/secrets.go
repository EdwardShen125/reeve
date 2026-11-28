package daemon

import (
	"errors"
	"path/filepath"
	"slices"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/secrets"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// secretMethods are the owner's secret methods (PROTOCOL section 8.6): they
// run on the control endpoint only, are never in hello's methods or
// capabilities, and answer method_not_found to anyone but the owner, so a
// paired principal cannot even learn they exist. There is no MCP tool for
// them: tool arguments end up in orchestrator transcripts.
var secretMethods = []string{"reeve.secret.set", "reeve.secret.delete", "reeve.secret.list"}

// isSecretMethod reports whether method is one of the secret methods.
func isSecretMethod(method string) bool {
	return slices.Contains(secretMethods, method)
}

// OpenSecrets opens the node's secret store the way serve does: under
// <home>/secrets, keyed by HKDF of the node's X25519 enc key
// (identity/enc.key, created on first use), so the store is unreadable
// without the identity directory beside it. The result goes in
// Options.Secrets; a daemon without one answers no secret method.
func OpenSecrets(home string) (secrets.Store, error) {
	priv, _, err := identity.EnsureEncKey(home)
	if err != nil {
		return nil, err
	}
	return secrets.Open(filepath.Join(home, "secrets"), secrets.DeriveKey(priv))
}

type secretNameResult struct {
	Name string `json:"name"`
}

type secretListResult struct {
	Names []string `json:"names"`
}

// handleSecretMethod is the secret methods' gate and dispatch. The gate is
// first: without a store, or for anyone but the owner, the method does not
// exist as far as the answer goes. A refusal's text names the name and a
// size; the value travels from the request to the store and nowhere else.
func (s *Server) handleSecretMethod(p wire.Principal, req *wire.Request) (any, *wire.Error) {
	if s.opt.Secrets == nil || !p.Owner {
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", req.Method)
	}
	switch req.Method {
	case "reeve.secret.set":
		var params struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		}
		if e := wire.DecodeParams(req, &params); e != nil {
			return nil, e
		}
		if err := s.opt.Secrets.Set(params.Name, params.Value); err != nil {
			return nil, s.secretError(err, params.Name)
		}
		s.auditSecret(p, "secret.set", params.Name, "allowed")
		return secretNameResult{Name: params.Name}, nil
	case "reeve.secret.delete":
		var params struct {
			Name string `json:"name"`
		}
		if e := wire.DecodeParams(req, &params); e != nil {
			return nil, e
		}
		if err := s.opt.Secrets.Delete(params.Name); err != nil {
			return nil, s.secretError(err, params.Name)
		}
		s.auditSecret(p, "secret.delete", params.Name, "revoked")
		return secretNameResult{Name: params.Name}, nil
	case "reeve.secret.list":
		names, err := s.opt.Secrets.Names()
		if err != nil {
			return nil, s.secretError(err, "")
		}
		if names == nil {
			names = []string{}
		}
		return secretListResult{Names: names}, nil
	}
	return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", req.Method)
}

// secretError turns a store error into the protocol's answer. A refused
// request is invalid_params with reason name or value; anything else is the
// store's own failure, logged by its text (which carries no value) and
// answered as internal_error.
func (s *Server) secretError(err error, name string) *wire.Error {
	var unreadable *secrets.UnreadableError
	switch {
	case errors.Is(err, secrets.ErrNoSuchSecret):
		return wire.Errf(wire.CodeInvalidParams, "name", "secret %s is not set", name)
	case errors.Is(err, secrets.ErrBadName), errors.As(err, &unreadable):
		return wire.Errf(wire.CodeInvalidParams, "name", "%v", err)
	case errors.Is(err, secrets.ErrBadValue):
		return wire.Errf(wire.CodeInvalidParams, "value", "%v", err)
	}
	s.opt.Log.Error("secrets", "err", err.Error())
	return wire.NewError(wire.CodeInternalError, "internal_error", "the secret store failed")
}

// auditSecret records a set or a delete in the audit chain: kind
// policy_mutation, the owner as the principal, the secret's name in the
// detail. The value is never in the row (PROTOCOL section 16).
func (s *Server) auditSecret(p wire.Principal, op, name, outcome string) {
	if s.opt.Audit == nil {
		return
	}
	if _, err := s.opt.Audit.Append(audit.Row{
		Kind: "policy_mutation", Op: op, Principal: p.Subject, OnBehalfOf: p.OnBehalfOf,
		Target: s.opt.Config.Node.Name, Outcome: outcome, Detail: "secret " + name,
	}); err != nil {
		s.opt.Log.Error("audit", "err", err)
	}
}
