package main

// The release the install scripts install from, made the way
// `reeve release-manifest` makes one: a dist directory holding this
// platform's archive (with a stub binary in it), the manifest over it with
// the test server's urls, and the manifest's minisign signature under a key
// made here; served by an httptest server that can also answer 404 to
// everything (a private repository) or serve other bytes for a path. Shared
// by install_script_test.go (sh) and install_script_windows_test.go (ps1).

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

// installTestVersion is the version of the release the tests install, and
// what the stub binary prints for `version`.
const installTestVersion = "9.9.9"

// installRelease is a release served over httptest: the dist directory, the
// throwaway key's line the scripts pin, and a count of what was requested.
type installRelease struct {
	*httptest.Server
	// Dist holds the archive, manifest.json and manifest.json.minisig.
	Dist string
	// KeyLine is the throwaway key's line (the .pub file's second line):
	// what a script pins through REEVE_RELEASE_KEY.
	KeyLine string
	// Archive is the archive's name, the way the manifest spells it.
	Archive string

	mu      sync.Mutex
	private bool
	tamper  map[string][]byte
	hits    []string
}

// newInstallRelease makes the release holding binary as the one `reeve`
// (reeve.exe on windows) the archive carries.
func newInstallRelease(t *testing.T, binary []byte) *installRelease {
	t.Helper()
	r := &installRelease{tamper: map[string][]byte{}}
	r.Server = httptest.NewServer(http.HandlerFunc(r.serve))
	t.Cleanup(r.Close)
	r.Dist = t.TempDir()
	r.Archive = fmt.Sprintf("reeve_%s_%s_%s", installTestVersion, runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		r.Archive += ".zip"
		writeZip(t, filepath.Join(r.Dist, r.Archive), "reeve.exe", binary)
	} else {
		r.Archive += ".tar.gz"
		writeTarGz(t, filepath.Join(r.Dist, r.Archive), "reeve", binary)
	}
	// The manifest is the command's own output over the dist, its urls the
	// server's (http on loopback is the one plaintext the fetch rule allows).
	if err := releaseManifest(io.Discard, r.Dist, "", r.URL, time.Now()); err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(r.Dist, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	sig, keyLine := signInstallManifest(t, manifest)
	r.KeyLine = keyLine
	if err := os.WriteFile(filepath.Join(r.Dist, "manifest.json.minisig"), sig, 0o644); err != nil {
		t.Fatal(err)
	}
	return r
}

// serve is the release's face: the dist's files by name, 404 for the rest;
// Private answers 404 to everything, Tamper serves other bytes for a path.
func (r *installRelease) serve(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	r.hits = append(r.hits, req.URL.Path)
	private, tamper := r.private, r.tamper[req.URL.Path]
	r.mu.Unlock()
	switch {
	case private:
		w.WriteHeader(http.StatusNotFound)
		return
	case tamper != nil:
		_, _ = w.Write(tamper)
		return
	}
	b, err := os.ReadFile(filepath.Join(r.Dist, filepath.Base(req.URL.Path)))
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_, _ = w.Write(b)
}

// Private makes every path answer 404, the private repository's face.
func (r *installRelease) Private() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.private = true
}

// Tamper makes the path serve body instead of its file.
func (r *installRelease) Tamper(path string, body []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tamper == nil {
		r.tamper = map[string][]byte{}
	}
	r.tamper[path] = body
}

// Hits are the paths requested so far.
func (r *installRelease) Hits() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.hits...)
}

// signInstallManifest signs manifest the way `minisign -S` does in its
// legacy mode (`minisign -l`), under a key made here: the real tool's
// `-Vm` and upgrade.VerifyManifest both accept it (internal/upgrade's
// vectors cover the prehashed mode). The key's line comes back with it:
// what the scripts pin.
func signInstallManifest(t *testing.T, manifest []byte) (sig []byte, keyLine string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var keyID [8]byte
	if _, err := rand.Read(keyID[:]); err != nil {
		t.Fatal(err)
	}
	key := append([]byte("Ed"), keyID[:]...)
	key = append(key, pub...)
	keyLine = base64.StdEncoding.EncodeToString(key)
	comment := "reeve " + installTestVersion
	raw := ed25519.Sign(priv, manifest)
	line := append([]byte("Ed"), keyID[:]...)
	line = append(line, raw...)
	global := ed25519.Sign(priv, append(append([]byte{}, raw...), comment...))
	var b bytes.Buffer
	b.WriteString("untrusted comment: signature from minisign secret key\n")
	b.WriteString(base64.StdEncoding.EncodeToString(line))
	b.WriteString("\ntrusted comment: " + comment + "\n")
	b.WriteString(base64.StdEncoding.EncodeToString(global))
	b.WriteString("\n")
	return b.Bytes(), keyLine
}

// writeTarGz writes a tar.gz holding the one regular file, as the release
// archives do.
func writeTarGz(t *testing.T, path, name string, body []byte) {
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
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// writeZip writes a zip holding the one file.
func writeZip(t *testing.T, path, name string, body []byte) {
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
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// assertInstalled checks the binary the script left at dir/reeve (reeve.exe
// on windows): present, mode 0755 on unix, the bytes put in the archive.
func assertInstalled(t *testing.T, dir string, want []byte) {
	t.Helper()
	name := "reeve"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	path := filepath.Join(dir, name)
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the binary was not installed: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("the installed binary is %d bytes, the archive held %d", len(got), len(want))
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o755 {
			t.Fatalf("%s has mode %o, want 755", path, perm)
		}
	}
	// Nothing else was left behind: no temporary name beside the binary.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("the install directory holds %v, want the binary alone", names)
	}
}
