package upgrade

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// The caps and the timeouts of a fetch (decision 4): a manifest is a few
// KiB, an archive a few tens of MiB; both far under the caps, which exist
// so a hostile or broken server cannot fill the disk or hold the job.
const (
	DefaultMaxManifest int64 = 64 << 10
	DefaultMaxAsset    int64 = 256 << 20
	maxRedirects             = 5
	manifestTimeout          = 30 * time.Second
	assetTimeout             = 30 * time.Minute
)

// Verifier fetches a release manifest, verifies it and picks this
// platform's asset. The zero value works: Public falls back to ReleaseKey,
// Client to the default client under this package's redirect policy, and
// each cap to its default. A Client's own CheckRedirect is replaced.
type Verifier struct {
	Public      string
	Client      *http.Client
	MaxManifest int64
	MaxAsset    int64
}

// Resolve fetches manifestURL and, from its path with ".minisig" appended
// (minisign's own convention), the signature; verifies the signature under
// the key (ErrNoKey when none is pinned, before anything is fetched;
// ErrVerify when it does not hold); parses the manifest; checks version
// (empty: whatever the url publishes, the latest) and returns the manifest,
// the asset for this GOOS/GOARCH (ErrNoAsset) and the hash of the exact
// manifest bytes in the wire's spelling, sha256:<hex>, which is what a plan
// carries and a run compares against a second fetch.
func (v Verifier) Resolve(ctx context.Context, manifestURL, version string) (m Manifest, a Asset, manifestHash string, err error) {
	key := v.Public
	if key == "" {
		key = ReleaseKey
	}
	if key == "" {
		return Manifest{}, Asset{}, "", ErrNoKey
	}
	if err := checkURL(manifestURL); err != nil {
		return Manifest{}, Asset{}, "", fmt.Errorf("manifest url: %w", err)
	}
	client := fetchClient(v.Client, manifestTimeout)
	manifest, err := get(ctx, client, manifestURL, v.limit(v.MaxManifest, DefaultMaxManifest))
	if err != nil {
		return Manifest{}, Asset{}, "", fmt.Errorf("manifest: %w", err)
	}
	sig, err := get(ctx, client, signatureURL(manifestURL), v.limit(v.MaxManifest, DefaultMaxManifest))
	if err != nil {
		return Manifest{}, Asset{}, "", fmt.Errorf("manifest signature: %w", err)
	}
	if err := VerifyManifest(manifest, sig, key); err != nil {
		return Manifest{}, Asset{}, "", err
	}
	m, err = ParseManifest(manifest)
	if err != nil {
		return Manifest{}, Asset{}, "", err
	}
	if version != "" && version != m.Version {
		return Manifest{}, Asset{}, "", fmt.Errorf("%w: the release at %s is %s, not %s", ErrVersion, manifestURL, m.Version, version)
	}
	a, err = m.Asset(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return Manifest{}, Asset{}, "", err
	}
	return m, a, wire.HashBytes(manifest), nil
}

// limit is the cap in force: a positive field, else the default.
func (v Verifier) limit(set, def int64) int64 {
	if set > 0 {
		return set
	}
	return def
}

// signatureURL is where the manifest's signature lives: the same path with
// minisign's suffix, keeping any query.
func signatureURL(manifestURL string) string {
	u, err := url.Parse(manifestURL)
	if err != nil {
		return manifestURL + ".minisig"
	}
	u.Path += ".minisig"
	return u.String()
}

// get downloads rawURL whole, up to max bytes, a 200 only.
func get(ctx context.Context, client *http.Client, rawURL string, max int64) ([]byte, error) {
	if err := checkURL(rawURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", rawURL, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", rawURL, err)
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s is over the %d-byte cap", rawURL, max)
	}
	return b, nil
}

// fetchClient is the client a fetch runs on: the one given (nil: the
// default, which honors a proxy from the environment as any download
// would), a copy under this package's redirect policy, with the timeout
// when the client set none.
func fetchClient(client *http.Client, timeout time.Duration) *http.Client {
	c := http.DefaultClient
	if client != nil {
		c = client
	}
	cc := *c
	cc.CheckRedirect = redirectPolicy
	if cc.Timeout == 0 {
		cc.Timeout = timeout
	}
	return &cc
}

// redirectPolicy follows at most maxRedirects redirections, each to a url
// that passes checkURL by itself (never off https onto a non-loopback
// http), and never from https to http: the daemon's rule for fetches.
func redirectPolicy(req *http.Request, via []*http.Request) error {
	if len(via) > maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}
	if err := checkURL(req.URL.String()); err != nil {
		return fmt.Errorf("refused a redirect to %s: %w", req.URL.Redacted(), err)
	}
	if last := via[len(via)-1]; last.URL.Scheme == "https" && req.URL.Scheme != "https" {
		return errors.New("refused a redirect from https to http")
	}
	return nil
}
