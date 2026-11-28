package upgrade

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// releaseServer is a release's two files over httptest: the manifest and
// its signature, each with the status a case needs, and the key the
// signature verifies under.
type releaseServer struct {
	*httptest.Server
	manifest, sig []byte
	pub           string
	statusM       int
	hits          atomic.Int64
}

func newReleaseServer(t *testing.T) *releaseServer {
	t.Helper()
	s := &releaseServer{
		manifest: testVector(t, "manifest.json"), sig: testVector(t, "manifest.json.minisig"),
		pub: string(testVector(t, "reeve_test.pub")), statusM: http.StatusOK,
	}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		switch r.URL.Path {
		case "/manifest.json":
			w.WriteHeader(s.statusM)
			_, _ = w.Write(s.manifest)
		case "/manifest.json.minisig":
			_, _ = w.Write(s.sig)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

// serveCrafted replaces the release with a manifest of the test's own,
// signed under a key made here: the throwaway key behind testdata is gone.
func (s *releaseServer) serveCrafted(t *testing.T, manifest string) {
	t.Helper()
	pubText, priv, keyID := craftKey(t)
	s.manifest, s.sig, s.pub = []byte(manifest), encodeSig(priv, keyID, "reeve 1.2.3", []byte(manifest)), string(pubText)
}

func (s *releaseServer) url() string { return s.URL + "/manifest.json" }

func TestResolveReturnsTheAssetAndTheManifestHash(t *testing.T) {
	s := newReleaseServer(t)
	v := Verifier{Public: s.pub}
	for _, version := range []string{"1.2.3", ""} {
		m, a, hash, err := v.Resolve(context.Background(), s.url(), version)
		if err != nil {
			t.Fatalf("version %q: %v", version, err)
		}
		if m.Version != "1.2.3" {
			t.Errorf("version = %q", m.Version)
		}
		want, err := m.Asset(runtime.GOOS, runtime.GOARCH)
		if err != nil {
			t.Fatal(err)
		}
		if a != want || a.OS != runtime.GOOS || a.Arch != runtime.GOARCH {
			t.Errorf("asset = %+v, want %+v", a, want)
		}
		// The hash is over the exact bytes fetched, in the wire's spelling:
		// what the plan carries and the run compares.
		if hash != wire.HashBytes(s.manifest) {
			t.Errorf("manifest hash = %s, want %s", hash, wire.HashBytes(s.manifest))
		}
	}
	if s.hits.Load() != 4 {
		t.Errorf("the server saw %d requests, want 4 (manifest and signature per resolve)", s.hits.Load())
	}
}

func TestResolveRefusesAnotherVersion(t *testing.T) {
	s := newReleaseServer(t)
	_, _, _, err := Verifier{Public: s.pub}.Resolve(context.Background(), s.url(), "1.2.4")
	if !errors.Is(err, ErrVersion) {
		t.Fatalf("err = %v, want ErrVersion", err)
	}
}

func TestResolveRefusesABadSignature(t *testing.T) {
	s := newReleaseServer(t)
	s.sig = bytesReplace(t, s.sig, "reeve 1.2.3", "reeve 9.9.9")
	_, _, _, err := Verifier{Public: s.pub}.Resolve(context.Background(), s.url(), "1.2.3")
	if !errors.Is(err, ErrVerify) {
		t.Fatalf("err = %v, want ErrVerify", err)
	}
}

func TestResolveRefusesAReleaseWithoutThisPlatform(t *testing.T) {
	s := newReleaseServer(t)
	s.serveCrafted(t, `{"version":"1.2.3","publishedAt":"2026-11-28T08:00:00Z","assets":[{"os":"plan9","arch":"mips","name":"reeve_1.2.3_plan9_mips.tar.gz","url":"https://example.com/reeve_1.2.3_plan9_mips.tar.gz","sha256":"`+strings.Repeat("ab", 32)+`","size":1}]}`)
	_, _, _, err := Verifier{Public: s.pub}.Resolve(context.Background(), s.url(), "1.2.3")
	if !errors.Is(err, ErrNoAsset) {
		t.Fatalf("err = %v, want ErrNoAsset", err)
	}
}

func TestResolveRefusesAManifestOverTheCap(t *testing.T) {
	s := newReleaseServer(t)
	_, _, _, err := Verifier{Public: s.pub, MaxManifest: 100}.Resolve(context.Background(), s.url(), "1.2.3")
	if err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("err = %v, want the cap", err)
	}
	for _, sentinel := range []error{ErrVerify, ErrNoAsset, ErrVersion, ErrNoKey} {
		if errors.Is(err, sentinel) {
			t.Errorf("a cap is not a sentinel: %v", err)
		}
	}
}

func TestResolveRefusesANonLoopbackHTTPURLBeforeDialing(t *testing.T) {
	v := Verifier{Public: string(testVector(t, "reeve_test.pub"))}
	// No server: a dial would be a network round trip; the refusal must
	// come from the rule alone and at once.
	start := time.Now()
	_, _, _, err := v.Resolve(context.Background(), "http://github.example/manifest.json", "1.2.3")
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("the refusal took %v: it dialed (%v)", elapsed, err)
	}
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("err = %v, want the loopback rule", err)
	}
	for _, bad := range []string{"ftp://example.com/manifest.json", "https:///manifest.json", "manifest.json"} {
		if _, _, _, err := v.Resolve(context.Background(), bad, ""); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestResolveWithoutAKeyIsErrNoKeyAndNeverFetches(t *testing.T) {
	s := newReleaseServer(t)
	saved := ReleaseKey
	t.Cleanup(func() { ReleaseKey = saved })
	ReleaseKey = ""
	_, _, _, err := Verifier{}.Resolve(context.Background(), s.url(), "1.2.3")
	if !errors.Is(err, ErrNoKey) {
		t.Fatalf("err = %v, want ErrNoKey", err)
	}
	if s.hits.Load() != 0 {
		t.Errorf("the server saw %d requests with no key pinned", s.hits.Load())
	}
	// ReleaseKey is the key when Public is empty, and Public wins.
	ReleaseKey = string(testVector(t, "reeve_other.pub"))
	if _, _, _, err := (Verifier{}).Resolve(context.Background(), s.url(), "1.2.3"); !errors.Is(err, ErrVerify) {
		t.Errorf("ReleaseKey = the other key: err = %v, want ErrVerify", err)
	}
	if _, _, _, err := (Verifier{Public: s.pub}).Resolve(context.Background(), s.url(), "1.2.3"); err != nil {
		t.Errorf("Public overrides ReleaseKey: %v", err)
	}
	ReleaseKey = s.pub
	if _, _, _, err := (Verifier{}).Resolve(context.Background(), s.url(), "1.2.3"); err != nil {
		t.Errorf("ReleaseKey alone: %v", err)
	}
}

func TestResolveNamesHTTPFailures(t *testing.T) {
	s := newReleaseServer(t)
	v := Verifier{Public: s.pub}
	s.statusM = http.StatusNotFound
	_, _, _, err := v.Resolve(context.Background(), s.url(), "")
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("manifest 404: err = %v", err)
	}
	s.statusM = http.StatusOK
	s.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/manifest.json" {
			_, _ = w.Write(s.manifest)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	})
	_, _, _, err = v.Resolve(context.Background(), s.url(), "")
	if err == nil || !strings.Contains(err.Error(), "manifest.json.minisig") || !strings.Contains(err.Error(), "403") {
		t.Errorf("signature 403: err = %v, want the signature's url and status", err)
	}
	// The signature is fetched from the manifest's path plus .minisig.
	s.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/1.2.3/manifest.json":
			_, _ = w.Write(s.manifest)
		case "/releases/1.2.3/manifest.json.minisig":
			_, _ = w.Write(s.sig)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	if _, _, _, err := v.Resolve(context.Background(), s.URL+"/releases/1.2.3/manifest.json", ""); err != nil {
		t.Errorf("the signature was not looked up at the manifest's path plus .minisig: %v", err)
	}
}

func TestResolveRefusesRedirectsThatLowerTheRule(t *testing.T) {
	s := newReleaseServer(t)
	// http on loopback redirecting off loopback: refused before the dial.
	off := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://github.example/manifest.json", http.StatusFound)
	}))
	defer off.Close()
	_, _, _, err := Verifier{Public: s.pub}.Resolve(context.Background(), off.URL+"/manifest.json", "")
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Errorf("redirect off loopback: err = %v, want the loopback rule", err)
	}
	// https redirecting to http on loopback: a downgrade, refused. The
	// server's TLS handshake log is silenced: the last leg of this test
	// fails a handshake on purpose.
	plain := s
	s = newReleaseServer(t)
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.url(), http.StatusFound)
	}))
	defer tls.Close()
	tls.Config.ErrorLog = log.New(io.Discard, "", 0)
	_, _, _, err = Verifier{Public: s.pub, Client: tls.Client()}.Resolve(context.Background(), tls.URL+"/manifest.json", "")
	if err == nil || !strings.Contains(err.Error(), "https to http") {
		t.Errorf("https to http: err = %v, want the downgrade refused", err)
	}
	if plain.hits.Load() != 0 {
		t.Errorf("the downgrade reached the plain server (%d requests)", plain.hits.Load())
	}
	// A redirect loop is bounded.
	loop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/manifest.json?again", http.StatusFound)
	}))
	defer loop.Close()
	if _, _, _, err := (Verifier{Public: s.pub}).Resolve(context.Background(), loop.URL+"/manifest.json", ""); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Errorf("redirect loop: err = %v, want it stopped", err)
	}
	// The client given is the one used: the TLS server's own client works,
	// the default one does not trust its certificate.
	s.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			_, _ = w.Write(s.manifest)
		case "/manifest.json.minisig":
			_, _ = w.Write(s.sig)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	if _, _, _, err := (Verifier{Public: s.pub}).Resolve(context.Background(), tls.URL+"/manifest.json", ""); err == nil {
		t.Errorf("the default client trusted an untrusted certificate, or the Client field was ignored")
	}
	// A 200 from a server that then stalls ends with the context.
	stall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer stall.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, _, _, err := (Verifier{Public: s.pub}).Resolve(ctx, stall.URL+"/manifest.json", ""); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a stalled manifest: err = %v, want the context's deadline", err)
	}
}

func bytesReplace(t *testing.T, b []byte, old, new string) []byte {
	t.Helper()
	out := strings.Replace(string(b), old, new, 1)
	if out == string(b) {
		t.Fatalf("%q not found", old)
	}
	return []byte(out)
}
