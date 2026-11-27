package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	sfv "github.com/dunglas/httpsfv"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// Paired is an approved pairing as the pairing resolver reads it: the
// node's signing key, the hash of the token it holds, whether it is an
// owner and the surfaces it may call.
type Paired struct {
	NodeID      string
	SigningKey  ed25519.PublicKey
	TokenSHA256 [32]byte
	Owner       bool
	Surfaces    []string
}

// PairingSource is the approved pairings the resolver looks a token up in.
type PairingSource interface {
	// Pairings lists every approved pairing.
	Pairings() ([]Paired, error)
	// Touch records that nodeID was seen at now.
	Touch(nodeID string, now time.Time) error
}

// SignatureVerifier verifies a request's RFC 9421 signature against a
// signing key. *pairing.Verifier is the implementation; the daemon owns one
// per process, since it holds the nonce memory.
type SignatureVerifier interface {
	Verify(r *http.Request, body []byte, signingKey ed25519.PublicKey) error
}

// PairingOptions wires PairingResolver.
type PairingOptions struct {
	// Source is the approved pairings. Nil resolves nobody.
	Source PairingSource
	// Verifier checks the request signature. Nil resolves nobody: a
	// bearer token alone is never enough.
	Verifier SignatureVerifier
	// OwnerNodes is config owner.nodes, read at each resolution so a
	// reloaded configuration applies at once: the paired nodes that are
	// owners.
	OwnerNodes func() []string
	// Now is the clock; time.Now when nil.
	Now func() time.Time
	// Log receives why a bearer token was refused; discarded when nil.
	Log *slog.Logger
}

// PairingResolver is the last step of the resolver chain (PROTOCOL section
// 3): a request that carries Authorization: Bearer *** resolves to the
// pairing whose token hashes to it, provided its RFC 9421 signature
// verifies under that pairing's signing key with keyid equal to the
// pairing's node id. The token authenticates the pairing and the signature
// proves the node key, so a stolen token alone is useless.
//
// The resolver reads the whole body to verify Content-Digest and puts the
// bytes back as r.Body, so the dispatcher and the MCP handler still see
// the raw body. Every failure is "not resolved" (ok false, no error):
// resolution never falls through to allow. Only a store fault is an error.
type PairingResolver struct {
	opt PairingOptions
	now func() time.Time
	log *slog.Logger
}

// NewPairingResolver makes the resolver; nil fields resolve nobody.
func NewPairingResolver(opt PairingOptions) *PairingResolver {
	r := &PairingResolver{opt: opt, now: opt.Now, log: opt.Log}
	if r.now == nil {
		r.now = time.Now
	}
	if r.log == nil {
		r.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return r
}

// Resolve implements Resolver.
func (p *PairingResolver) Resolve(r *http.Request) (wire.Principal, bool, error) {
	token, ok := BearerToken(r)
	if !ok || p.opt.Source == nil || p.opt.Verifier == nil {
		return wire.Principal{}, false, nil
	}
	body, ok := readAndRestore(r)
	if !ok {
		p.log.Info("pairing: bearer refused: body could not be read or exceeds MaxBody")
		return wire.Principal{}, false, nil
	}
	pairs, err := p.opt.Source.Pairings()
	if err != nil {
		return wire.Principal{}, false, fmt.Errorf("identity: pairings: %w", err)
	}
	sum := sha256.Sum256([]byte(token))
	i := slices.IndexFunc(pairs, func(x Paired) bool { return x.TokenSHA256 == sum })
	if i < 0 {
		p.log.Info("pairing: bearer refused: no pairing holds the token")
		return wire.Principal{}, false, nil
	}
	pair := pairs[i]
	// The verifier checks keyid against KeyID(signingKey), so the
	// signature must come from the pairing's own key.
	if err := p.opt.Verifier.Verify(r, body, pair.SigningKey); err != nil {
		p.log.Info("pairing: bearer refused: "+err.Error(), "node", pair.NodeID)
		return wire.Principal{}, false, nil
	}
	now := p.now()
	if err := p.opt.Source.Touch(pair.NodeID, now); err != nil {
		// LastSeen is bookkeeping; the principal is proven either way.
		p.log.Warn("pairing", "node", pair.NodeID, "touch", err.Error())
	}
	owner := pair.Owner
	if p.opt.OwnerNodes != nil && slices.Contains(p.opt.OwnerNodes(), pair.NodeID) {
		owner = true
	}
	return wire.Principal{
		Subject:  pair.NodeID,
		Kind:     "paired",
		Source:   "pairing",
		Owner:    owner,
		Surfaces: slices.Clone(pair.Surfaces),
	}, true, nil
}

// readAndRestore reads r.Body up to wire.MaxBody and makes it r.Body again,
// so what follows reads the same bytes. ok is false when the body could not
// be read whole or is over the limit; the bytes read are put back anyway.
func readAndRestore(r *http.Request) ([]byte, bool) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, true
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, wire.MaxBody+1))
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	if err != nil || len(body) > wire.MaxBody {
		return nil, false
	}
	return body, true
}

// BearerToken is the token of an Authorization: Bearer header. Anything
// else (no header, another scheme, an empty token) is not a bearer.
func BearerToken(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	scheme, token, _ := strings.Cut(h, " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	if token == "" || strings.ContainsAny(token, " \t") {
		return "", false
	}
	return token, true
}

// SignatureKeyID is the keyid of the request's sig1 signature input, or ""
// when there is none. It is what the daemon uses to tell a caller waiting
// on its own pairing request from a stranger.
func SignatureKeyID(r *http.Request) string {
	values := r.Header.Values("Signature-Input")
	if len(values) == 0 {
		return ""
	}
	dict, err := sfv.UnmarshalDictionary(values)
	if err != nil {
		return ""
	}
	member, ok := dict.Get("sig1")
	if !ok {
		return ""
	}
	il, ok := member.(sfv.InnerList)
	if !ok {
		return ""
	}
	v, ok := il.Params.Get("keyid")
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}
