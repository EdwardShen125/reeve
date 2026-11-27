package pairing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	httpsig "github.com/remitly-oss/httpsig-go"

	"github.com/EdwardShen125/reeve/internal/wire"
)

const rpcURL = "http://win11-pro:4747/v1/rpc"

// fixedNow is the created of the PROTOCOL section 4 example.
var fixedNow = time.Unix(1_764_141_600, 0).UTC()

var body = []byte(`{"jsonrpc":"2.0","id":1,"method":"reeve.hello","params":{"protocolVersion":"1"}}`)

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

// newPost is an unsigned POST to the RPC endpoint.
func newPost(t *testing.T) *http.Request {
	t.Helper()
	r, err := http.NewRequest(http.MethodPost, rpcURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// signedPost is a request to the RPC endpoint, signed by key at now.
func signedPost(t *testing.T, key ed25519.PrivateKey, now time.Time) *http.Request {
	t.Helper()
	r, err := http.NewRequest(http.MethodPost, rpcURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set(ProtocolVersionHeader, wire.ProtocolVersion)
	if err := Sign(r, body, key, now); err != nil {
		t.Fatal(err)
	}
	return r
}

// serverView is what net/http hands the daemon for the signed request:
// the method, the target, the Host header and the headers, with a fresh
// body reader, and none of the client's URL or TLS fields.
func serverView(t *testing.T, signed *http.Request, body []byte) *http.Request {
	t.Helper()
	target := "http://" + signed.Host + signed.URL.RequestURI()
	if signed.URL.Scheme == "https" {
		target = "https://" + signed.Host + signed.URL.RequestURI()
	}
	r := httptest.NewRequest(signed.Method, target, bytes.NewReader(body))
	r.Header = signed.Header.Clone()
	r.Host = signed.Host
	if signed.URL.Scheme == "https" {
		r.TLS = &tls.ConnectionState{}
	}
	return r
}

func verifierAt(now time.Time) *Verifier {
	return NewVerifier(func() time.Time { return now }, 5*time.Minute, 5*time.Minute)
}

// nonceParam is the nonce of a Signature-Input header.
func nonceParam(t *testing.T, si string) string {
	t.Helper()
	m := regexp.MustCompile(`;nonce="([^"]*)"`).FindStringSubmatch(si)
	if m == nil {
		t.Fatalf("no nonce in %q", si)
	}
	return m[1]
}

// stripParam removes a parameter from a Signature-Input header.
func stripParam(si, name string) string {
	return regexp.MustCompile(`;`+regexp.QuoteMeta(name)+`=("(?:[^"\\]|\\.)*"|[^;]*)`).ReplaceAllString(si, "")
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func sha256Sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

func sha512Sum(b []byte) []byte { s := sha512.Sum512(b); return s[:] }

// Sign then Verify passes, with the headers the protocol names: a
// Content-Digest, a Signature-Input over the four covered components with
// created, expires, nonce, keyid and alg, and the Signature.
func TestSignThenVerifyPasses(t *testing.T) {
	key := newKey(t)
	r, err := http.NewRequest(http.MethodPost, rpcURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set(ProtocolVersionHeader, wire.ProtocolVersion)
	if err := Sign(r, body, key, fixedNow); err != nil {
		t.Fatal(err)
	}
	if r.Host != "win11-pro:4747" {
		t.Fatalf("Sign did not take the host from the URL: %q", r.Host)
	}
	got, err := io.ReadAll(r.Body)
	if err != nil || !bytes.Equal(got, body) || r.ContentLength != int64(len(body)) {
		t.Fatalf("body %q %d %v", got, r.ContentLength, err)
	}
	sum := sha512Sum(body)
	if cd := r.Header.Get("Content-Digest"); cd != "sha-512=:"+b64(sum)+":" {
		t.Fatalf("Content-Digest %q", cd)
	}
	si := r.Header.Get("Signature-Input")
	for _, want := range []string{
		`sig1=("@method" "@target-uri" "content-digest" "reeve-protocol-version")`,
		`;created=1764141600;`, `;expires=1764141900;`,
		`;nonce="`, `";keyid="` + KeyID(key.Public().(ed25519.PublicKey)) + `";`, `;alg="ed25519"`,
	} {
		if !strings.Contains(si, want) {
			t.Errorf("Signature-Input %q lacks %s", si, want)
		}
	}
	nonce := nonceParam(t, si)
	if raw, err := base64.RawURLEncoding.DecodeString(nonce); err != nil || len(raw) != 16 {
		t.Fatalf("nonce %q: %d %v", nonce, len(raw), err)
	}
	if !strings.HasPrefix(r.Header.Get("Signature"), "sig1=:") {
		t.Fatalf("Signature %q", r.Header.Get("Signature"))
	}
	// The verifier sees what the daemon sees.
	pub := key.Public().(ed25519.PublicKey)
	if err := verifierAt(fixedNow.Add(time.Minute)).Verify(serverView(t, r, body), body, pub); err != nil {
		t.Fatalf("verify: %v", err)
	}
	// A different nonce every time; Sign fills in the protocol header.
	r2 := newPost(t)
	if err := Sign(r2, nil, key, fixedNow); err != nil {
		t.Fatal(err)
	}
	if r2.Header.Get(ProtocolVersionHeader) != wire.ProtocolVersion || nonceParam(t, r2.Header.Get("Signature-Input")) == nonce {
		t.Fatalf("second sign: %v", r2.Header)
	}
	if err := verifierAt(fixedNow).Verify(serverView(t, r2, nil), nil, pub); err != nil {
		t.Fatalf("empty body: %v", err)
	}
}

// A replayed request (the same nonce) is rejected; a fresh signature with
// the same key passes.
func TestAReplayedNonceIsRejected(t *testing.T) {
	key := newKey(t)
	pub := key.Public().(ed25519.PublicKey)
	v := verifierAt(fixedNow.Add(time.Minute))
	r := signedPost(t, key, fixedNow)
	if err := v.Verify(serverView(t, r, body), body, pub); err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(serverView(t, r, body), body, pub); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay: %v", err)
	}
	// A fresh signature passes.
	if err := v.Verify(serverView(t, signedPost(t, key, fixedNow), body), body, pub); err != nil {
		t.Fatalf("fresh: %v", err)
	}
	// Another verifier has no memory of the nonce: the time window, not
	// the cache, is the bound that survives a restart.
	if err := verifierAt(fixedNow.Add(time.Minute)).Verify(serverView(t, r, body), body, pub); err != nil {
		t.Fatalf("fresh verifier: %v", err)
	}
}

// Two copies of one request racing through Verify: exactly one passes.
func TestConcurrentReplaysAdmitExactlyOne(t *testing.T) {
	key := newKey(t)
	pub := key.Public().(ed25519.PublicKey)
	v := verifierAt(fixedNow.Add(time.Minute))
	r := signedPost(t, key, fixedNow)
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := v.Verify(serverView(t, r, body), body, pub); err == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := ok.Load(); n != 1 {
		t.Fatalf("%d copies passed, want 1", n)
	}
}

// A body changed after signing, a Content-Digest that does not match, an
// unsupported digest algorithm and no digest at all are each rejected
// before any signature math; sha-256 is accepted like sha-512.
func TestADigestThatDoesNotMatchTheBodyIsRejected(t *testing.T) {
	key := newKey(t)
	pub := key.Public().(ed25519.PublicKey)
	v := verifierAt(fixedNow.Add(time.Minute))
	r := signedPost(t, key, fixedNow)
	sum := sha512Sum(body)
	changed := bytes.Clone(body)
	changed[5] = 'X'
	if err := v.Verify(serverView(t, r, changed), changed, pub); !errors.Is(err, ErrDigest) {
		t.Fatalf("changed body: %v", err)
	}
	if err := v.Verify(serverView(t, r, nil), nil, pub); !errors.Is(err, ErrDigest) {
		t.Fatalf("body dropped: %v", err)
	}
	bad := serverView(t, r, body)
	bad.Header.Set("Content-Digest", "sha-512=:AAAA:")
	if err := v.Verify(bad, body, pub); !errors.Is(err, ErrDigest) {
		t.Fatalf("digest header changed: %v", err)
	}
	bad = serverView(t, r, body)
	bad.Header.Set("Content-Digest", "sha-1="+b64(sum[:]))
	if err := v.Verify(bad, body, pub); !errors.Is(err, ErrDigest) {
		t.Fatalf("unsupported algorithm: %v", err)
	}
	bad = serverView(t, r, body)
	bad.Header.Del("Content-Digest")
	if err := v.Verify(bad, body, pub); !errors.Is(err, ErrDigest) {
		t.Fatalf("no digest: %v", err)
	}
	// The digest is padded standard base64, as RFC 9530 serializes it.
	bad = serverView(t, r, body)
	bad.Header.Set("Content-Digest", "sha-512=:"+base64.RawStdEncoding.EncodeToString(sum[:])+":")
	if err := v.Verify(bad, body, pub); !errors.Is(err, ErrDigest) {
		t.Fatalf("unpadded digest: %v", err)
	}
	// sha-256, signed with it, verifies.
	r256 := newPost(t)
	if err := SignWithDigest(r256, body, key, fixedNow, "sha-256"); err != nil {
		t.Fatal(err)
	}
	if cd := r256.Header.Get("Content-Digest"); cd != "sha-256=:"+b64(sha256Sum(body))+":" {
		t.Fatalf("Content-Digest %q", cd)
	}
	if err := v.Verify(serverView(t, r256, body), body, pub); err != nil {
		t.Fatalf("sha-256: %v", err)
	}
	if err := SignWithDigest(newPost(t), body, key, fixedNow, "sha-1"); err == nil {
		t.Fatal("sha-1 signed")
	}
}

// A created or expires outside the window of the verifier's clock is
// rejected: six minutes old fails, five does not; the far future and an
// expired signature fail too; each missing parameter is its own error.
func TestACreatedOutsideTheWindowIsRejected(t *testing.T) {
	key := newKey(t)
	pub := key.Public().(ed25519.PublicKey)
	r := signedPost(t, key, fixedNow)
	for _, c := range []struct {
		name string
		at   time.Time
		ok   bool
	}{
		{"at creation", fixedNow, true},
		{"four minutes later", fixedNow.Add(4 * time.Minute), true},
		{"five minutes later", fixedNow.Add(5 * time.Minute), true},
		{"six minutes later", fixedNow.Add(6 * time.Minute), false},
		{"a day later", fixedNow.Add(24 * time.Hour), false},
		{"six minutes before", fixedNow.Add(-6 * time.Minute), false},
	} {
		err := verifierAt(c.at).Verify(serverView(t, r, body), body, pub)
		if c.ok && err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if !c.ok && !errors.Is(err, ErrTimeWindow) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// An expires in the past, or beyond the window, is outside it.
	for _, expires := range []int64{fixedNow.Unix() - 1, fixedNow.Unix() + 6*60, fixedNow.Unix() + 60*60} {
		r := signedPost(t, key, fixedNow)
		r.Header.Set("Signature-Input", strings.Replace(r.Header.Get("Signature-Input"), ";expires=1764141900;", ";expires="+strconv.FormatInt(expires, 10)+";", 1))
		if err := verifierAt(fixedNow).Verify(serverView(t, r, body), body, pub); !errors.Is(err, ErrTimeWindow) {
			t.Errorf("expires %d: %v", expires, err)
		}
	}
	// A signature without a required parameter is refused by name.
	for _, c := range []struct {
		param string
		want  error
	}{{"created", ErrTimeWindow}, {"expires", ErrTimeWindow}, {"nonce", ErrNoNonce}, {"keyid", ErrKeyID}, {"alg", ErrAlgorithm}} {
		r := signedPost(t, key, fixedNow)
		r.Header.Set("Signature-Input", stripParam(r.Header.Get("Signature-Input"), c.param))
		if err := verifierAt(fixedNow).Verify(serverView(t, r, body), body, pub); !errors.Is(err, c.want) {
			t.Errorf("without %s: %v, want %v", c.param, err, c.want)
		}
	}
}

// The keyid must be the node id of the key the verifier verifies with,
// and alg must be ed25519.
func TestAKeyIDMismatchIsRejected(t *testing.T) {
	key := newKey(t)
	other := newKey(t)
	pub := key.Public().(ed25519.PublicKey)
	r := signedPost(t, key, fixedNow)
	if err := verifierAt(fixedNow).Verify(serverView(t, r, body), body, other.Public().(ed25519.PublicKey)); !errors.Is(err, ErrKeyID) {
		t.Fatalf("keyid mismatch: %v", err)
	}
	if err := verifierAt(fixedNow).Verify(serverView(t, r, body), body, make([]byte, 31)); !errors.Is(err, ErrKeyID) {
		t.Fatalf("bad key: %v", err)
	}
	r = signedPost(t, key, fixedNow)
	r.Header.Set("Signature-Input", strings.Replace(r.Header.Get("Signature-Input"), `;alg="ed25519"`, `;alg="hmac-sha256"`, 1))
	if err := verifierAt(fixedNow).Verify(serverView(t, r, body), body, pub); !errors.Is(err, ErrAlgorithm) {
		t.Fatalf("alg: %v", err)
	}
}

// A signature that does not cover every required component is rejected:
// one signed over three components, or a header stripped after signing.
func TestASignatureOmittingARequiredComponentIsRejected(t *testing.T) {
	key := newKey(t)
	pub := key.Public().(ed25519.PublicKey)
	v := verifierAt(fixedNow)
	r := newPost(t)
	r.Header.Set(ProtocolVersionHeader, wire.ProtocolVersion)
	if err := signRequest(r, body, key, fixedNow, DigestSHA512, []string{"@method", "@target-uri", "content-digest"}); err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(serverView(t, r, body), body, pub); !errors.Is(err, ErrMissingComponent) {
		t.Fatalf("omitted component: %v", err)
	}
	r = signedPost(t, key, fixedNow)
	bad := serverView(t, r, body)
	bad.Header.Del(ProtocolVersionHeader)
	if err := v.Verify(bad, body, pub); !errors.Is(err, ErrMissingComponent) {
		t.Fatalf("missing header: %v", err)
	}
	// A component carrying a parameter is not the plain component the
	// protocol requires, whatever the signature says.
	bad = serverView(t, r, body)
	bad.Header.Set("Signature-Input", strings.Replace(bad.Header.Get("Signature-Input"), `"reeve-protocol-version")`, `"reeve-protocol-version";sf)`, 1))
	if err := v.Verify(bad, body, pub); !errors.Is(err, ErrMissingComponent) {
		t.Fatalf("parameterized component: %v", err)
	}
	// The method changed in flight: the base is different, the signature fails.
	bad = serverView(t, r, body)
	bad.Method = http.MethodGet
	if err := v.Verify(bad, body, pub); !errors.Is(err, ErrSignature) {
		t.Fatalf("changed method: %v", err)
	}
}

// A missing signature, a garbled one, a wrong label, a bad signature and
// another key's signature are each refused with their own error.
func TestMissingOrBadSignaturesAreRejected(t *testing.T) {
	key := newKey(t)
	pub := key.Public().(ed25519.PublicKey)
	v := verifierAt(fixedNow)
	if err := v.Verify(serverView(t, newPost(t), body), body, pub); !errors.Is(err, ErrNoSignature) {
		t.Fatalf("no signature: %v", err)
	}
	r := signedPost(t, key, fixedNow)
	bad := serverView(t, r, body)
	bad.Header.Set("Signature-Input", "sig1=not a dictionary")
	if err := v.Verify(bad, body, pub); !errors.Is(err, ErrNoSignature) {
		t.Fatalf("garbled: %v", err)
	}
	bad = serverView(t, r, body)
	bad.Header.Set("Signature", "sig1=:AAAA:")
	if err := v.Verify(bad, body, pub); !errors.Is(err, ErrSignature) {
		t.Fatalf("bad signature bytes: %v", err)
	}
	bad = serverView(t, r, body)
	bad.Header.Set("Signature-Input", strings.Replace(bad.Header.Get("Signature-Input"), "sig1=", "sig2=", 1))
	if err := v.Verify(bad, body, pub); !errors.Is(err, ErrNoSignature) {
		t.Fatalf("label: %v", err)
	}
	// Signed by another key while claiming this key's keyid.
	thief := newKey(t)
	bad = serverView(t, signedPost(t, thief, fixedNow), body)
	bad.Header.Set("Signature-Input", strings.Replace(bad.Header.Get("Signature-Input"), KeyID(thief.Public().(ed25519.PublicKey)), KeyID(pub), 1))
	if err := v.Verify(bad, body, pub); !errors.Is(err, ErrSignature) {
		t.Fatalf("thief: %v", err)
	}
}

// A request httpsig-go's own client signed verifies here (it signs with
// the real clock and a padded 32-byte nonce), a request signed over https
// verifies on a TLS listener, and Sign refuses a key of the wrong size.
func TestInteropWithTheLibrarySignerAndTLS(t *testing.T) {
	key := newKey(t)
	pub := key.Public().(ed25519.PublicKey)
	r, err := http.NewRequest(http.MethodPost, rpcURL, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set(ProtocolVersionHeader, wire.ProtocolVersion)
	err = httpsig.Sign(r, httpsig.SigningProfile{
		Algorithm: httpsig.Algo_ED25519,
		Digest:    httpsig.DigestSHA512,
		Fields:    httpsig.Fields("@method", "@target-uri", "content-digest", "reeve-protocol-version"),
		Metadata:  []httpsig.Metadata{httpsig.MetaCreated, httpsig.MetaExpires, httpsig.MetaNonce, httpsig.MetaKeyID, httpsig.MetaAlgorithm},
	}, httpsig.SigningKey{Key: key, MetaKeyID: KeyID(pub)})
	if err != nil {
		t.Fatal(err)
	}
	if err := NewVerifier(time.Now, 5*time.Minute, 5*time.Minute).Verify(serverView(t, r, body), body, pub); err != nil {
		t.Fatalf("library-signed: %v", err)
	}
	// https: the library derives the scheme from req.TLS, which a client
	// request never has; Sign sets it from the URL.
	rs, err := http.NewRequest(http.MethodPost, "https://win11-pro:4747/v1/rpc", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := Sign(rs, body, key, fixedNow); err != nil {
		t.Fatal(err)
	}
	if err := verifierAt(fixedNow).Verify(serverView(t, rs, body), body, pub); err != nil {
		t.Fatalf("https: %v", err)
	}
	// Sign refuses a key that is not an ed25519 private key.
	if err := Sign(newPost(t), body, key[:31], fixedNow); err == nil {
		t.Fatal("a 31-byte key signed")
	}
}
