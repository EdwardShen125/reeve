// Package upgradetest is a release server for tests of what consumes
// internal/upgrade: an httptest server serving a manifest signed under a
// key made here, its .minisig beside it, and the archives the manifest
// names, each hashed and sized as the manifest says. The signed vectors
// in ../testdata are the real tool's; their archives do not exist, so a
// test that downloads needs a release whose archives it can hold: this
// package makes one. Production code never imports it.
package upgradetest

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/upgrade"
)

// Release is a release server: the manifest, its signature, the public key
// the signature verifies under, and a count of the requests per path.
type Release struct {
	*httptest.Server
	// Pub is the key the manifest is signed under, as upgrade.Verifier's
	// Public takes it.
	Pub string
	// Version is what the manifest says.
	Version string

	mu       sync.Mutex
	assets   map[string][]byte
	manifest []byte
	sig      []byte
	hits     map[string]*counter
}

// Archive is one archive of a release: the os and arch it is for and its
// bytes. Its name is the one the release layout spells, and the manifest's
// entry for it carries the hash and size of these bytes.
type Archive struct {
	OS, Arch string
	Body     []byte
}

// NameFor is the archive's name in a release of version: the release
// layout's spelling, which the manifest carries.
func (a Archive) NameFor(version string) string {
	ext := "tar.gz"
	if a.OS == "windows" {
		ext = "zip"
	}
	return fmt.Sprintf("reeve_%s_%s_%s.%s", version, a.OS, a.Arch, ext)
}

// NewRelease makes a release of version holding the archives, served under
// /manifest.json, /manifest.json.minisig and /<archive name>; the
// manifest's asset urls are this server's own (http on loopback, which the
// fetch rule allows), so a plan prepared against it downloads from it.
func NewRelease(t *testing.T, version string, archives []Archive) *Release {
	t.Helper()
	r := &Release{Version: version, assets: map[string][]byte{}, hits: map[string]*counter{}}
	// The server comes first: its address is in the manifest.
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { r.serveHTTP(w, req) }))
	type entry struct {
		OS     string `json:"os"`
		Arch   string `json:"arch"`
		Name   string `json:"name"`
		URL    string `json:"url"`
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	}
	var entries []entry
	for _, a := range archives {
		name := a.NameFor(version)
		sum := sha256.Sum256(a.Body)
		r.assets["/"+name] = a.Body
		entries = append(entries, entry{OS: a.OS, Arch: a.Arch, Name: name, URL: r.Server.URL + "/" + name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(a.Body))})
	}
	m := map[string]any{"version": version, "publishedAt": time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC).Format(time.RFC3339), "assets": entries}
	manifest, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	r.manifest = manifest
	pubText, priv, keyID := craftKey(t)
	r.Pub = string(pubText)
	sig := encodeSig(priv, keyID, "reeve "+version, manifest)
	r.sig = sig
	t.Cleanup(r.Close)
	return r
}

// serveHTTP is the release's face.
func (r *Release) serveHTTP(w http.ResponseWriter, req *http.Request) {
	if body, ok := r.served(req.URL.Path); ok {
		r.count(req.URL.Path).Add(1)
		_, _ = w.Write(body)
		return
	}
	switch req.URL.Path {
	case "/manifest.json":
		r.count(req.URL.Path).Add(1)
		_, _ = w.Write(r.manifest)
	case "/manifest.json.minisig":
		r.count(req.URL.Path).Add(1)
		_, _ = w.Write(r.sig)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// served is what an archive path serves now (Tamper may have changed it).
func (r *Release) served(path string) ([]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.assets[path]; !ok {
		return nil, false
	}
	if c, ok := r.hits[path]; ok {
		return c.bytes, true
	}
	return r.assets[path], true
}

// counter is a served path's hit count with its bytes.
type counter struct {
	atomic.Int64
	bytes []byte
}

func (r *Release) count(path string) *counter {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.hits[path]; ok {
		return c
	}
	c := &counter{bytes: r.assets[path]}
	r.hits[path] = c
	return c
}

// URL is the manifest's url, as a daemon's upgrade.manifestURL takes it.
func (r *Release) URL() string { return r.Server.URL + "/manifest.json" }

// Hits is how many times the path was requested.
func (r *Release) Hits(path string) int64 { return r.count(path).Load() }

// Asset is the manifest's entry for this platform, resolved under the
// release's key; a test uses it to learn the archive's name and hash.
func (r *Release) Asset(t *testing.T) upgrade.Asset {
	t.Helper()
	m, a, _, err := (upgrade.Verifier{Public: r.Pub}).Resolve(t.Context(), r.URL(), "")
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != r.Version {
		t.Fatalf("manifest says %s, want %s", m.Version, r.Version)
	}
	return a
}

// Tamper replaces the bytes served for the archive path, so a download of
// it no longer matches the manifest: the hash check's leg.
func (r *Release) Tamper(path string, body []byte) { r.count(path).bytes = body }

// craftKey makes a throwaway minisign key pair: the public key spelled as
// a .pub file, the private key, and the key id both carry.
func craftKey(t *testing.T) (pubText []byte, priv ed25519.PrivateKey, keyID [8]byte) {
	t.Helper()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(keyID[:]); err != nil {
		t.Fatal(err)
	}
	b := append([]byte("Ed"), keyID[:]...)
	b = append(b, pub...)
	return []byte("untrusted comment: minisign public key\n" + base64.StdEncoding.EncodeToString(b) + "\n"), private, keyID
}

// encodeSig spells a legacy-mode signature the way minisign -l does: the
// untrusted comment, base64("Ed" + keyid + sig), the trusted comment, and
// the global signature over the 64-byte signature plus the comment text.
func encodeSig(priv ed25519.PrivateKey, keyID [8]byte, trustedComment string, msg []byte) []byte {
	sig := ed25519.Sign(priv, msg)
	line := append([]byte("Ed"), keyID[:]...)
	line = append(line, sig...)
	global := ed25519.Sign(priv, append(sig, trustedComment...))
	var b bytes.Buffer
	b.WriteString("untrusted comment: signature from minisign secret key\n")
	b.WriteString(base64.StdEncoding.EncodeToString(line))
	b.WriteString("\ntrusted comment: " + trustedComment + "\n")
	b.WriteString(base64.StdEncoding.EncodeToString(global))
	b.WriteString("\n")
	return b.Bytes()
}

// BinaryArchive is the release archive for osName holding exactly one
// entry, the binary named reeve (reeve.exe for windows), as the release
// builds it and ExtractBinary requires it.
func BinaryArchive(t *testing.T, osName, arch string, binary []byte) Archive {
	t.Helper()
	name := "reeve"
	if osName == "windows" {
		return Archive{OS: osName, Arch: arch, Body: zipOf(t, name+".exe", binary)}
	}
	return Archive{OS: osName, Arch: arch, Body: tarGzOf(t, name, binary)}
}

// tarGzOf is a tar.gz holding the one regular file.
func tarGzOf(t *testing.T, name string, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// zipOf is a zip holding the one file.
func zipOf(t *testing.T, name string, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Vectors are the real tool's vectors from internal/upgrade/testdata:
// the manifest, its signature, and the public key, for a test that
// prepares against a manifest minisign itself signed. Their archives do
// not exist, so nothing can be downloaded from them.
func Vectors(t *testing.T) (manifest, sig, pub []byte) {
	t.Helper()
	read := func(name string) []byte {
		// #nosec G304 -- the test vectors under testdata, by their fixed names.
		b, err := os.ReadFile(filepath.Join("..", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return read("manifest.json"), read("manifest.json.minisig"), read("reeve_test.pub")
}

// ThisBinary is the running test binary's bytes: what a test puts in an
// archive as the "new reeve", since the binary re-executed under its stub
// variable is the stub (see the consuming package's TestMain).
func ThisBinary(t *testing.T) []byte {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// #nosec G304 -- the test binary itself, as os.Executable() names it.
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
