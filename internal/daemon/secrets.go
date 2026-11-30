package daemon

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"slices"
	"time"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/secrets"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// secretMethods are the owner's secret methods (PROTOCOL section 8.6): the
// owner reaches them over the control endpoint, or over TLS as a paired
// node approved with --owner or listed in owner.nodes (section 8.8); they
// are never in hello's methods or capabilities, and answer method_not_found
// to anyone but the owner, so a paired principal cannot even learn they
// exist. There is no MCP tool for them: tool arguments end up in
// orchestrator transcripts.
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

// secretSetResult is reeve.secret.set's answer: the name and when the
// daemon set it, RFC 3339 in UTC to the second. Never the value.
type secretSetResult struct {
	Name  string    `json:"name"`
	SetAt time.Time `json:"setAt"`
}

type secretListResult struct {
	Names []string `json:"names"`
}

// handleSecretMethod is the secret methods' gate and dispatch. The gate is
// first: without a store, or for anyone but the owner, the method does not
// exist as far as the answer goes. A set takes the value from the request's
// X-Reeve-Secret header and from nowhere else (secretValue); the params
// carry the name alone. A refusal's text names the name, the header and a
// size; the value travels from the header to the store and nowhere else:
// no log line, no error text, no audit row (those name the secret) and no
// idempotency record (the method is not one of section 4's).
func (s *Server) handleSecretMethod(p wire.Principal, req *wire.Request, h http.Header) (any, *wire.Error) {
	if s.opt.Secrets == nil || !p.Owner {
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", req.Method)
	}
	switch req.Method {
	case "reeve.secret.set":
		var params struct {
			Name  string          `json:"name"`
			Value json.RawMessage `json:"value"`
		}
		if e := wire.DecodeParams(req, &params); e != nil {
			return nil, e
		}
		if params.Value != nil {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "params carry a value; the value travels only in the %s header (%s and its base64url)", wire.SecretHeader, wire.SecretEncoding)
		}
		value, e := secretValue(h)
		if e != nil {
			return nil, e
		}
		setAt := s.opt.Now().UTC().Truncate(time.Second)
		if err := s.opt.Secrets.Set(params.Name, value); err != nil {
			return nil, s.secretError(err, params.Name)
		}
		s.auditSecret(p, "secret.set", params.Name, "allowed")
		return secretSetResult{Name: params.Name, SetAt: setAt}, nil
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

// secretValue is the one way a value enters the daemon: the request's
// X-Reeve-Secret header, exactly once. A duplicated header is a smuggling
// shape (whichever of the two a proxy would forward), an absent one is a
// client that has not learned the header (an M5.2 client sent the value in
// the params, which handleSecretMethod refuses by name), and one that is
// not the encoding is invalid_params, one over the store's cap is the
// store's own value refusal, both before anything is decoded. Every
// refusal names the header and a size, never what it held; the store's own
// rules then judge the value itself.
func secretValue(h http.Header) (string, *wire.Error) {
	values := h.Values(wire.SecretHeader)
	switch n := len(values); n {
	case 1:
	case 0:
		return "", wire.Errf(wire.CodeInvalidParams, "invalid_params", "the value travels in the %s header, which is absent", wire.SecretHeader)
	default:
		return "", wire.Errf(wire.CodeInvalidParams, "invalid_params", "the %s header appears %d times; send it exactly once", wire.SecretHeader, n)
	}
	raw := values[0]
	if len(raw) > len(wire.SecretEncoding)+base64.RawURLEncoding.EncodedLen(secrets.MaxValueLen) {
		return "", wire.Errf(wire.CodeInvalidParams, "value", "the value is over the %d-byte limit (the %s header, encoded, is %d bytes)", secrets.MaxValueLen, wire.SecretHeader, len(raw))
	}
	value, err := wire.DecodeSecret(raw)
	if err != nil {
		return "", wire.Errf(wire.CodeInvalidParams, "invalid_params", "%v", err)
	}
	return value, nil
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
