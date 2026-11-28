// Package upgrade is the library half of self-update (PROTOCOL 8.9,
// THREAT_MODEL G): a signed release manifest, the asset download, the
// extraction of the one binary an archive holds, the version check of the
// new binary, the swap and the rollback. The daemon wires it into a job;
// this package never starts a process but the new binary's own `version`.
//
// The trust rule: a manifest counts only when its minisign signature
// verifies under the key pinned in the binary (ReleaseKey), an asset counts
// only when it hashes to what that manifest says, and the running binary is
// kept as `reeve.prev` until the new one has answered. Every failure leaves
// the previous binary in place.
package upgrade

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Errors the daemon maps: ErrVerify is a bad signature or hash (-32011),
// ErrNoAsset a manifest without this platform's asset, ErrNoKey a build
// (or a daemon option) with no release key pinned, ErrVersion a manifest
// that is not the version asked for. Everything else is a malformed
// manifest, a refused url or an I/O failure.
var (
	ErrVerify  = errors.New("verification failed")
	ErrNoAsset = errors.New("no asset for this platform")
	ErrNoKey   = errors.New("no release key pinned")
	ErrVersion = errors.New("version mismatch")
)

// Manifest is the release manifest (manifest.json in a release): the
// version the binaries print and one asset per os/arch, each with the
// hash of its archive. Signed bytes are the file exactly.
type Manifest struct {
	Version     string    `json:"version"`
	PublishedAt time.Time `json:"publishedAt"`
	Assets      []Asset   `json:"assets"`
}

// Asset is one release archive: a goreleaser build for one GOOS/GOARCH,
// its url, the sha256 of the archive as 64 hex digits and its size.
type Asset struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	Name   string `json:"name"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Asset is the asset for one GOOS/GOARCH, or ErrNoAsset.
func (m Manifest) Asset(osName, arch string) (Asset, error) {
	for _, a := range m.Assets {
		if a.OS == osName && a.Arch == arch {
			return a, nil
		}
	}
	return Asset{}, fmt.Errorf("%w: %s/%s", ErrNoAsset, osName, arch)
}

var (
	semverRE = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$`)
	sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	wordRE   = regexp.MustCompile(`^[a-z0-9]+$`)
)

// ParseManifest reads manifest.json strictly: an unknown field, trailing
// data or a missing field is an error, so a signed file means one thing.
// Beyond the shape: version is bare semver (what `reeve version` prints,
// never with a v), there is at least one asset, each os/arch appears once,
// each url is https (http on loopback), each sha256 is 64 lowercase hex
// digits and each size is over zero. The signature is VerifyManifest's.
func ParseManifest(b []byte) (Manifest, error) {
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return Manifest{}, errors.New("manifest: trailing data after the object")
	}
	if !semverRE.MatchString(m.Version) {
		return Manifest{}, fmt.Errorf("manifest: version %q is not semver (MAJOR.MINOR.PATCH[-prerelease][+build], without a v)", m.Version)
	}
	if len(m.Assets) == 0 {
		return Manifest{}, errors.New("manifest: no asset listed")
	}
	seen := map[string]bool{}
	for i := range m.Assets {
		a := &m.Assets[i]
		if !wordRE.MatchString(a.OS) {
			return Manifest{}, fmt.Errorf("manifest: asset %d: os %q must be a lower-case GOOS", i, a.OS)
		}
		if !wordRE.MatchString(a.Arch) {
			return Manifest{}, fmt.Errorf("manifest: asset %d: arch %q must be a lower-case GOARCH", i, a.Arch)
		}
		if seen[a.OS+"/"+a.Arch] {
			return Manifest{}, fmt.Errorf("manifest: %s/%s is listed twice", a.OS, a.Arch)
		}
		seen[a.OS+"/"+a.Arch] = true
		if err := baseName(a.Name); err != nil {
			return Manifest{}, fmt.Errorf("manifest: asset %s/%s: name %w", a.OS, a.Arch, err)
		}
		if err := checkURL(a.URL); err != nil {
			return Manifest{}, fmt.Errorf("manifest: asset %s/%s: %w", a.OS, a.Arch, err)
		}
		if !sha256RE.MatchString(a.SHA256) {
			return Manifest{}, fmt.Errorf("manifest: asset %s/%s: sha256 %q must be 64 lower-case hex digits", a.OS, a.Arch, a.SHA256)
		}
		if a.Size <= 0 {
			return Manifest{}, fmt.Errorf("manifest: asset %s/%s: size %d must be over zero", a.OS, a.Arch, a.Size)
		}
	}
	return m, nil
}

// checkURL is the fetch rule shared by the manifest and the assets (the
// daemon's own rule for plaintext): https anywhere, http only to a
// loopback address, no other scheme, a host, and no credentials in the
// url. It runs before any dial.
func checkURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("%q is not a url: %w", rawURL, err)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !loopbackHost(u.Hostname()) {
			return fmt.Errorf("http is for loopback only, and %q is not a loopback address", u.Hostname())
		}
	default:
		return fmt.Errorf("the scheme must be https (http on loopback only), not %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return errors.New("the url has no host")
	}
	if u.User != nil {
		return errors.New("the url must not carry credentials")
	}
	return nil
}

// loopbackHost is the daemon's loopbackListen for a url's host: a loopback
// IP literal, nothing resolved from a name.
func loopbackHost(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// baseName is a file name to write under dir: nothing to climb with, and
// no separator.
func baseName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, 0) {
		return fmt.Errorf("%q is not a file name", name)
	}
	if filepath.Base(name) != name {
		return fmt.Errorf("%q is not a file name", name)
	}
	return nil
}
