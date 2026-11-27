package pairing

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	sfv "github.com/dunglas/httpsfv"
	httpsig "github.com/remitly-oss/httpsig-go"
	"github.com/remitly-oss/httpsig-go/key"

	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// The request signature (PROTOCOL section 3, "Request signing"): RFC 9421
// with alg ed25519 over four covered components, plus the created,
// expires and nonce parameters, with keyid equal to the signer's node id.
const (
	// ProtocolVersionHeader is the header a signature always covers.
	ProtocolVersionHeader = "Reeve-Protocol-Version"
	// SignatureLabel is the label of the one signature a reeve request carries.
	SignatureLabel = "sig1"
	// Algorithm is the only signature algorithm.
	Algorithm = "ed25519"
	// DefaultWindow is how far created and expires may be from the clock
	// (PROTOCOL section 15: 5 min, not policy-overridable).
	DefaultWindow = 5 * time.Minute
	// DigestSHA256 and DigestSHA512 are the RFC 9530 digest algorithms.
	DigestSHA256 = "sha-256"
	DigestSHA512 = "sha-512"
	// nonceBytes is the random material in a nonce: 16 bytes, base64url.
	nonceBytes = 16
)

// ProtocolVersionLower is the covered-component name of the protocol header.
const ProtocolVersionLower = "reeve-protocol-version"

// requiredComponents are the covered components every signature must have.
var requiredComponents = []string{"@method", "@target-uri", "content-digest", ProtocolVersionLower}

// Errors of verification, one per check, in the order Verify runs them.
// The daemon reports each as principal_unknown.
var (
	// ErrNoSignature: no Signature or Signature-Input header, or one that
	// does not parse, or no signature under the label sig1.
	ErrNoSignature = errors.New("pairing: no signature")
	// ErrKeyID: the signing key is not an ed25519 key, or keyid is missing
	// or is not that key's node id.
	ErrKeyID = errors.New("pairing: keyid does not name the signing key")
	// ErrAlgorithm: alg is missing or is not ed25519.
	ErrAlgorithm = errors.New("pairing: alg is not ed25519")
	// ErrTimeWindow: created or expires is missing, outside the window of
	// the verifier's clock, or already past.
	ErrTimeWindow = errors.New("pairing: created or expires outside the window")
	// ErrDigest: Content-Digest is missing, names no supported algorithm,
	// or does not match the body.
	ErrDigest = errors.New("pairing: content-digest does not match the body")
	// ErrMissingComponent: the signature does not cover a required component.
	ErrMissingComponent = errors.New("pairing: signature does not cover a required component")
	// ErrSignature: the signature does not verify over what it covers.
	ErrSignature = errors.New("pairing: signature does not verify")
	// ErrNoNonce: the signature has no nonce.
	ErrNoNonce = errors.New("pairing: signature has no nonce")
	// ErrReplay: the nonce was seen before: the request is a replay.
	ErrReplay = errors.New("pairing: nonce reused")
)

// KeyID is the node id of an ed25519 public key: the identity package's
// derivation, ed19: plus the first 8 bytes in hex. "" for a key of the
// wrong size.
func KeyID(signingKey ed25519.PublicKey) string { return identity.NodeID(signingKey) }

// Verifier verifies the RFC 9421 signature of a paired principal's
// requests. It holds the nonce cache in memory. Safe for concurrent use.
type Verifier struct {
	now    func() time.Time
	window time.Duration
	nonces *nonceCache
}

// NewVerifier makes a verifier with the given clock, clock window
// (DefaultWindow when zero) and nonce memory. A nonce is remembered for
// nonceTTL, at least the window: a signature older than the window is
// refused by the clock, so the cache need only cover the window.
func NewVerifier(now func() time.Time, window, nonceTTL time.Duration) *Verifier {
	if now == nil {
		now = time.Now
	}
	if window <= 0 {
		window = DefaultWindow
	}
	if nonceTTL < window {
		nonceTTL = window
	}
	return &Verifier{now: now, window: window, nonces: newNonceCache(nonceTTL)}
}

// Verify checks the signature on r, whose body is body, against the
// caller's signingKey. The checks run in this order, each with its own
// error: keyid is KeyID(signingKey); alg is ed25519; created and expires
// lie within the window of now; Content-Digest (RFC 9530, sha-256 or
// sha-512, padded base64) matches the body; the signature verifies over
// the required components, which must all be covered; the nonce is fresh.
// Only a request that passed everything has its nonce recorded, and the
// recording is atomic, so of two concurrent copies of one request exactly
// one passes.
func (v *Verifier) Verify(r *http.Request, body []byte, signingKey ed25519.PublicKey) error {
	keyID := KeyID(signingKey)
	if keyID == "" {
		return fmt.Errorf("%w: signing key is %d bytes, want %d", ErrKeyID, len(signingKey), ed25519.PublicKeySize)
	}
	sigInput, err := parseSignatureInput(r.Header.Values("Signature-Input"))
	if err != nil {
		return err
	}
	if r.Header.Get("Signature") == "" {
		return fmt.Errorf("%w: no Signature header", ErrNoSignature)
	}
	// 1. keyid.
	gotID, _ := paramString(sigInput.Params, "keyid")
	if gotID == "" {
		return fmt.Errorf("%w: no keyid parameter", ErrKeyID)
	}
	if gotID != keyID {
		return fmt.Errorf("%w: keyid %s, signing key is %s", ErrKeyID, gotID, keyID)
	}
	// 2. alg, then the clock.
	if alg, _ := paramString(sigInput.Params, "alg"); alg != Algorithm {
		return fmt.Errorf("%w: alg %q", ErrAlgorithm, alg)
	}
	created, okCreated := paramInt(sigInput.Params, "created")
	expires, okExpires := paramInt(sigInput.Params, "expires")
	if !okCreated || !okExpires {
		return fmt.Errorf("%w: created or expires is missing", ErrTimeWindow)
	}
	now := v.now()
	c, e := time.Unix(created, 0), time.Unix(expires, 0)
	switch {
	case c.Before(now.Add(-v.window)):
		return fmt.Errorf("%w: created %s is more than %s before now %s", ErrTimeWindow, c, v.window, now)
	case c.After(now.Add(v.window)):
		return fmt.Errorf("%w: created %s is more than %s after now %s", ErrTimeWindow, c, v.window, now)
	case e.Before(now):
		return fmt.Errorf("%w: expires %s has passed (now %s)", ErrTimeWindow, e, now)
	case e.After(now.Add(v.window)):
		return fmt.Errorf("%w: expires %s is more than %s after now %s", ErrTimeWindow, e, v.window, now)
	}
	nonce, _ := paramString(sigInput.Params, "nonce")
	if nonce == "" {
		return fmt.Errorf("%w: no nonce parameter", ErrNoNonce)
	}
	// 3. the digest, before any signature math.
	if err := verifyDigest(r.Header.Values("Content-Digest"), body); err != nil {
		return err
	}
	// 4. the covered components, then the signature over them.
	for _, name := range requiredComponents {
		if !covers(sigInput, name) {
			return fmt.Errorf("%w: %s", ErrMissingComponent, name)
		}
	}
	if err := v.verifySignature(r, body, signingKey, keyID); err != nil {
		return err
	}
	// 5. the nonce, recorded only now that everything else passed.
	if !v.nonces.take(nonceKey{keyID: keyID, nonce: nonce}, now) {
		return fmt.Errorf("%w: nonce already seen for %s", ErrReplay, keyID)
	}
	return nil
}

// verifyDigest checks every supported entry of the Content-Digest
// dictionary against the body; at least one supported entry must exist.
func verifyDigest(values []string, body []byte) error {
	if len(values) == 0 {
		return fmt.Errorf("%w: no Content-Digest header", ErrDigest)
	}
	dict, err := sfv.UnmarshalDictionary(values)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDigest, err)
	}
	checked := false
	for _, algo := range dict.Names() {
		var want []byte
		switch algo {
		case DigestSHA256:
			s := sha256.Sum256(body)
			want = s[:]
		case DigestSHA512:
			s := sha512.Sum512(body)
			want = s[:]
		default:
			continue // an algorithm we do not support is ignored
		}
		checked = true
		member, _ := dict.Get(algo)
		item, ok := member.(sfv.Item)
		if !ok {
			return fmt.Errorf("%w: %s is not a byte sequence", ErrDigest, algo)
		}
		got, ok := item.Value.([]byte)
		if !ok || subtle.ConstantTimeCompare(got, want) != 1 {
			return fmt.Errorf("%w: %s of the body differs", ErrDigest, algo)
		}
	}
	if !checked {
		return fmt.Errorf("%w: none of %v is a supported algorithm (sha-256, sha-512)", ErrDigest, dict.Names())
	}
	return nil
}

// verifySignature hands the request to httpsig-go: the signature base over
// the covered components and the ed25519 verification. The library reads
// the body itself for its own digest check, so it gets a fresh reader.
func (v *Verifier) verifySignature(r *http.Request, body []byte, signingKey ed25519.PublicKey, keyID string) error {
	rc := r.Clone(r.Context())
	rc.Body = io.NopCloser(bytes.NewReader(body))
	_, err := httpsig.Verify(rc, keyFetcher{id: keyID, pub: signingKey}, v.profile())
	if err == nil {
		return nil
	}
	return mapVerifyError(err)
}

// profile is the library's verify profile: the label, the covered
// components and parameters the protocol requires, ed25519 only. The
// clock is checked by Verify against its own clock before the library
// runs, so the library's time enforcement is off (it uses time.Now).
func (v *Verifier) profile() httpsig.VerifyProfile {
	return httpsig.VerifyProfile{
		SignatureLabel:         SignatureLabel,
		RequiredFields:         httpsig.Fields(requiredComponents...),
		RequiredMetadata:       []httpsig.Metadata{httpsig.MetaCreated, httpsig.MetaExpires, httpsig.MetaNonce, httpsig.MetaKeyID},
		AllowedAlgorithms:      []httpsig.Algorithm{httpsig.Algo_ED25519},
		DisableTimeEnforcement: true,
	}
}

// keyFetcher is the library's key lookup for one verification: the one
// signing key, under its node id.
type keyFetcher struct {
	id  string
	pub ed25519.PublicKey
}

func (f keyFetcher) FetchByKeyID(_ context.Context, _ http.Header, keyID string) (key.KeySpecer, error) {
	if keyID != f.id {
		return nil, fmt.Errorf("keyid %s is not %s", keyID, f.id)
	}
	return key.KeySpec{KeyID: f.id, Algo: httpsig.Algo_ED25519, PubKey: f.pub}, nil
}

func (f keyFetcher) Fetch(context.Context, http.Header, httpsig.MetadataProvider) (key.KeySpecer, error) {
	return nil, errors.New("a signature without keyid is not a reeve signature")
}

// mapVerifyError names the library's failures with this package's errors.
func mapVerifyError(err error) error {
	var se *httpsig.SignatureError
	if !errors.As(err, &se) {
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}
	switch se.Code {
	case httpsig.ErrNoSigWrongDigest, httpsig.ErrNoSigUnsupportedDigest, httpsig.ErrNoSigInvalidHeader:
		return fmt.Errorf("%w: %s", ErrDigest, se.Message)
	case httpsig.ErrInvalidComponent:
		return fmt.Errorf("%w: %s", ErrMissingComponent, se.Message)
	case httpsig.ErrSigKeyFetch:
		return fmt.Errorf("%w: %s", ErrKeyID, se.Message)
	case httpsig.ErrSigUnsupportedAlgorithm:
		return fmt.Errorf("%w: %s", ErrAlgorithm, se.Message)
	case httpsig.ErrSigProfile:
		// A required component or parameter the pre-checks did not catch.
		if strings.Contains(se.Message, "required field") || strings.Contains(se.Message, "required meta") {
			return fmt.Errorf("%w: %s", ErrMissingComponent, se.Message)
		}
	}
	return fmt.Errorf("%w: %s", ErrSignature, se.Message)
}

// sigInput is the parsed Signature-Input under the reeve label.
type sigInput struct {
	components []string
	Params     *sfv.Params
}

// parseSignatureInput is the Signature-Input dictionary's sig1 member.
func parseSignatureInput(values []string) (sigInput, error) {
	if len(values) == 0 || strings.Join(values, "") == "" {
		return sigInput{}, fmt.Errorf("%w: no Signature-Input header", ErrNoSignature)
	}
	dict, err := sfv.UnmarshalDictionary(values)
	if err != nil {
		return sigInput{}, fmt.Errorf("%w: %v", ErrNoSignature, err)
	}
	member, ok := dict.Get(SignatureLabel)
	if !ok {
		return sigInput{}, fmt.Errorf("%w: no signature labeled %s", ErrNoSignature, SignatureLabel)
	}
	il, ok := member.(sfv.InnerList)
	if !ok {
		return sigInput{}, fmt.Errorf("%w: %s is not an inner list", ErrNoSignature, SignatureLabel)
	}
	var in sigInput
	for _, item := range il.Items {
		name, ok := item.Value.(string)
		if !ok {
			return sigInput{}, fmt.Errorf("%w: a component identifier is not a string", ErrNoSignature)
		}
		// A component with parameters (;sf, ;key, ...) is not the plain
		// component the protocol requires: it is kept as its serialized
		// form, which never equals a bare name.
		if len(item.Params.Names()) > 0 {
			quoted, err := sfv.Marshal(item)
			if err != nil {
				return sigInput{}, fmt.Errorf("%w: %v", ErrNoSignature, err)
			}
			name = quoted
		}
		in.components = append(in.components, name)
	}
	in.Params = il.Params
	return in, nil
}

// covers reports whether the signature covers name, plain: no parameters.
func covers(in sigInput, name string) bool {
	for _, c := range in.components {
		if c == name {
			return true
		}
	}
	return false
}

func paramString(p *sfv.Params, name string) (string, bool) {
	if p == nil {
		return "", false
	}
	v, ok := p.Get(name)
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func paramInt(p *sfv.Params, name string) (int64, bool) {
	if p == nil {
		return 0, false
	}
	v, ok := p.Get(name)
	if !ok {
		return 0, false
	}
	n, ok := v.(int64)
	return n, ok
}

// nonceKey is what a nonce is scoped to: a nonce is unique per signer.
type nonceKey struct {
	keyID, nonce string
}

// nonceCache is the nonces seen, each remembered for its ttl.
type nonceCache struct {
	mu        sync.Mutex
	seen      map[nonceKey]time.Time
	ttl       time.Duration
	nextSweep time.Time
}

func newNonceCache(ttl time.Duration) *nonceCache {
	return &nonceCache{seen: map[nonceKey]time.Time{}, ttl: ttl}
}

// take records the nonce and reports whether it was fresh. Expired
// entries are swept a few times per ttl, which bounds the cache to the
// nonces of about a ttl; a signature older than the window is refused by
// the clock before it gets here.
func (c *nonceCache) take(k nonceKey, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.After(c.nextSweep) {
		for n, at := range c.seen {
			if now.Sub(at) > c.ttl {
				delete(c.seen, n)
			}
		}
		c.nextSweep = now.Add(c.ttl / 4)
	}
	if _, dup := c.seen[k]; dup {
		return false
	}
	c.seen[k] = now
	return true
}

// Sign signs a request for a paired client (the proxy): it sets
// Content-Digest (sha-512), the protocol header when absent, and the
// Signature-Input and Signature headers over @method, @target-uri,
// content-digest and reeve-protocol-version with created = now,
// expires = now + DefaultWindow, a fresh nonce (16 random bytes,
// base64url), keyid = the key's node id and alg = ed25519. The request
// carries body as its Body and ContentLength. The host is taken from the
// URL when the request has none, and an https target is marked so that
// @target-uri has the scheme the server will derive.
func Sign(req *http.Request, body []byte, key ed25519.PrivateKey, now time.Time) error {
	return SignWithDigest(req, body, key, now, DigestSHA512)
}

// SignWithDigest is Sign with the RFC 9530 digest algorithm named:
// sha-256 or sha-512.
func SignWithDigest(req *http.Request, body []byte, key ed25519.PrivateKey, now time.Time, digest string) error {
	return signRequest(req, body, key, now, digest, requiredComponents)
}

// signRequest is Sign over the given components, for the tests that
// prove a signature omitting one is refused.
func signRequest(req *http.Request, body []byte, key ed25519.PrivateKey, now time.Time, digest string, components []string) error {
	if len(key) != ed25519.PrivateKeySize {
		return fmt.Errorf("pairing: signing key is %d bytes, want %d", len(key), ed25519.PrivateKeySize)
	}
	var sum []byte
	switch digest {
	case DigestSHA256:
		s := sha256.Sum256(body)
		sum = s[:]
	case DigestSHA512:
		s := sha512.Sum512(body)
		sum = s[:]
	default:
		return fmt.Errorf("pairing: digest %q is not %s or %s", digest, DigestSHA256, DigestSHA512)
	}
	if req.Header == nil {
		req.Header = http.Header{}
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Digest", digest+"=:"+base64.StdEncoding.EncodeToString(sum)+":")
	if req.Header.Get(ProtocolVersionHeader) == "" {
		req.Header.Set(ProtocolVersionHeader, wire.ProtocolVersion)
	}
	// @target-uri is scheme://host + request-target, as the library
	// derives it on the server; a client request has neither filled in.
	if req.Host == "" {
		req.Host = req.URL.Host
	}
	if req.URL.Scheme == "https" && req.TLS == nil {
		req.TLS = &tls.ConnectionState{} // ignored by the client when sending
	}
	nonce := make([]byte, nonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("pairing: nonce: %w", err)
	}
	keyID := KeyID(key.Public().(ed25519.PublicKey))
	created := now.Unix()
	il := sfv.InnerList{Params: sfv.NewParams()}
	for _, c := range components {
		il.Items = append(il.Items, sfv.NewItem(c))
	}
	il.Params.Add("created", created)
	il.Params.Add("expires", now.Add(DefaultWindow).Unix())
	il.Params.Add("nonce", base64.RawURLEncoding.EncodeToString(nonce))
	il.Params.Add("keyid", keyID)
	il.Params.Add("alg", Algorithm)

	base, err := signatureBase(req, il)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(key, base)
	dict := sfv.NewDictionary()
	dict.Add(SignatureLabel, il)
	sigInput, err := sfv.Marshal(dict)
	if err != nil {
		return fmt.Errorf("pairing: signature-input: %w", err)
	}
	sigs := sfv.NewDictionary()
	sigs.Add(SignatureLabel, sfv.NewItem(sig))
	sigHeader, err := sfv.Marshal(sigs)
	if err != nil {
		return fmt.Errorf("pairing: signature: %w", err)
	}
	req.Header.Set("Signature-Input", sigInput)
	req.Header.Set("Signature", sigHeader)
	return nil
}

// signatureBase is the RFC 9421 base the way httpsig-go computes it: one
// line per covered component, `"name": value`, then the signature params.
// Only the derived components and header fields reeve covers are
// supported, each with at most one value.
func signatureBase(req *http.Request, il sfv.InnerList) ([]byte, error) {
	var b strings.Builder
	for _, item := range il.Items {
		name := item.Value.(string)
		value := ""
		switch name {
		case "@method":
			value = req.Method
		case "@target-uri":
			value = targetURI(req)
		case "content-digest", ProtocolVersionLower:
			if len(req.Header.Values(name)) != 1 {
				return nil, fmt.Errorf("pairing: header %s is missing or repeated", name)
			}
			value = req.Header.Get(name)
		default:
			return nil, fmt.Errorf("pairing: %s is not a component reeve signs", name)
		}
		quoted, err := sfv.Marshal(sfv.NewItem(name))
		if err != nil {
			return nil, fmt.Errorf("pairing: component %s: %w", name, err)
		}
		fmt.Fprintf(&b, "%s: %s\n", quoted, value)
	}
	params, err := sfv.Marshal(il)
	if err != nil {
		return nil, fmt.Errorf("pairing: signature params: %w", err)
	}
	fmt.Fprintf(&b, `"@signature-params": %s`, params)
	return []byte(b.String()), nil
}

// targetURI is the library's @target-uri: scheme from the TLS state,
// the Host, and the request-target.
func targetURI(req *http.Request) string {
	scheme := "http"
	if req.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + req.Host + req.URL.RequestURI()
}
