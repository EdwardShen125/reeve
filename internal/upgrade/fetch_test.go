package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// assetServer serves a body as the asset, with the hooks a case needs.
type assetServer struct {
	*httptest.Server
	body   []byte
	status int
	hits   atomic.Int64
}

func newAssetServer(t *testing.T, body []byte) *assetServer {
	t.Helper()
	s := &assetServer{body: body, status: http.StatusOK}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		w.WriteHeader(s.status)
		_, _ = w.Write(s.body)
	}))
	t.Cleanup(s.Close)
	return s
}

// asset is a manifest's line for the server's body.
func (s *assetServer) asset(name string) Asset {
	sum := sha256.Sum256(s.body)
	return Asset{OS: runtime.GOOS, Arch: runtime.GOARCH, Name: name, URL: s.URL + "/" + name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(s.body))}
}

func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestFetchAssetWritesTheArchiveUnderItsName(t *testing.T) {
	s := newAssetServer(t, []byte("the archive bytes"))
	a := s.asset("reeve_1.2.3_linux_amd64.tar.gz")
	dir := t.TempDir()
	path, err := FetchAsset(context.Background(), a, dir, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, a.Name); path != want {
		t.Errorf("path = %s, want %s", path, want)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != string(s.body) {
		t.Errorf("the file holds %q, want %q", b, s.body)
	}
	if got := dirEntries(t, dir); len(got) != 1 || got[0] != a.Name {
		t.Errorf("dir holds %v, want only %s", got, a.Name)
	}
	// A second fetch over the first lands the same file.
	if _, err := FetchAsset(context.Background(), a, dir, 1<<20, s.Client()); err != nil {
		t.Fatal(err)
	}
}

func TestFetchAssetRefusesTheWrongHashAndLeavesNothing(t *testing.T) {
	s := newAssetServer(t, []byte("the archive bytes"))
	a := s.asset("reeve_1.2.3_linux_amd64.tar.gz")
	a.SHA256 = strings.Repeat("ab", 32)
	dir := t.TempDir()
	_, err := FetchAsset(context.Background(), a, dir, 0, nil)
	if !errors.Is(err, ErrVerify) {
		t.Fatalf("err = %v, want ErrVerify", err)
	}
	if !strings.Contains(err.Error(), a.SHA256) {
		t.Errorf("err = %v, want it to name the expected hash", err)
	}
	if got := dirEntries(t, dir); len(got) != 0 {
		t.Errorf("dir holds %v after a refused fetch, want nothing", got)
	}
	// The right hash then lands the file: no partial file was left behind
	// to be renamed or to collide.
	a = s.asset("reeve_1.2.3_linux_amd64.tar.gz")
	if _, err := FetchAsset(context.Background(), a, dir, 0, nil); err != nil {
		t.Fatal(err)
	}
	if got := dirEntries(t, dir); len(got) != 1 || got[0] != a.Name {
		t.Errorf("dir holds %v, want only %s", got, a.Name)
	}
}

func TestFetchAssetRefusesASizeMismatch(t *testing.T) {
	s := newAssetServer(t, []byte("the archive bytes"))
	for _, c := range []struct {
		name string
		size int64
	}{
		{"more bytes than the manifest says", int64(len(s.body)) - 1},
		{"fewer bytes than the manifest says", int64(len(s.body)) + 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := s.asset("reeve_1.2.3_linux_amd64.tar.gz")
			a.Size = c.size
			dir := t.TempDir()
			_, err := FetchAsset(context.Background(), a, dir, 0, nil)
			if !errors.Is(err, ErrVerify) {
				t.Fatalf("err = %v, want ErrVerify", err)
			}
			if got := dirEntries(t, dir); len(got) != 0 {
				t.Errorf("dir holds %v, want nothing", got)
			}
		})
	}
}

func TestFetchAssetRefusesAnAssetOverTheCapBeforeFetching(t *testing.T) {
	s := newAssetServer(t, []byte("the archive bytes"))
	a := s.asset("reeve_1.2.3_linux_amd64.tar.gz")
	dir := t.TempDir()
	_, err := FetchAsset(context.Background(), a, dir, a.Size-1, nil)
	if err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("err = %v, want the cap", err)
	}
	if s.hits.Load() != 0 {
		t.Errorf("the server saw %d requests for an asset over the cap", s.hits.Load())
	}
	// The cap is on the wire through the manifest's number: an asset whose
	// size is over it is refused before the first request, so a server can
	// never stream more than the cap plus one byte past this point.
	big := newAssetServer(t, []byte(strings.Repeat("x", 5000)))
	a = big.asset("reeve_1.2.3_linux_amd64.tar.gz")
	if _, err := FetchAsset(context.Background(), a, t.TempDir(), a.Size-1, nil); err == nil || !strings.Contains(err.Error(), "cap") {
		t.Errorf("an asset over the cap: err = %v, want the cap", err)
	}
	if big.hits.Load() != 0 {
		t.Errorf("the server saw %d requests for an asset over the cap", big.hits.Load())
	}
}

func discardLogger() *log.Logger { return log.New(io.Discard, "", 0) }

func TestFetchAssetRefusesABadAssetWithoutDialing(t *testing.T) {
	s := newAssetServer(t, []byte("the archive bytes"))
	dir := t.TempDir()
	cases := map[string]func(a Asset) Asset{
		"http off loopback": func(a Asset) Asset { a.URL = "http://github.example/" + a.Name; return a },
		"no scheme":         func(a Asset) Asset { a.URL = a.Name; return a },
		"name with a path":  func(a Asset) Asset { a.Name = "dir/" + a.Name; return a },
		"name is a dot":     func(a Asset) Asset { a.Name = "."; return a },
		"bad sha256":        func(a Asset) Asset { a.SHA256 = "sha256:" + a.SHA256; return a },
		"size zero":         func(a Asset) Asset { a.Size = 0; return a },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			a := change(s.asset("reeve_1.2.3_linux_amd64.tar.gz"))
			if _, err := FetchAsset(context.Background(), a, dir, 0, nil); err == nil {
				t.Fatal("FetchAsset accepted a bad asset")
			}
			if got := dirEntries(t, dir); len(got) != 0 {
				t.Errorf("dir holds %v, want nothing", got)
			}
		})
	}
	if s.hits.Load() != 0 {
		t.Errorf("the server saw %d requests for bad assets", s.hits.Load())
	}
}

func TestFetchAssetNamesFailuresAndLeavesNothing(t *testing.T) {
	s := newAssetServer(t, []byte("the archive bytes"))
	a := s.asset("reeve_1.2.3_linux_amd64.tar.gz")
	dir := t.TempDir()
	s.status = http.StatusNotFound
	if _, err := FetchAsset(context.Background(), a, dir, 0, nil); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("404: err = %v", err)
	}
	s.status = http.StatusOK
	// A body that ends early: the server promises more than it writes.
	short := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("short"))
	}))
	defer short.Close()
	a.URL = short.URL + "/" + a.Name
	a.Size = 1000
	if _, err := FetchAsset(context.Background(), a, dir, 0, nil); err == nil {
		t.Errorf("a truncated body was accepted")
	}
	// A server that stalls ends with the context.
	stall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("begin"))
		<-r.Context().Done()
	}))
	defer stall.Close()
	a = s.asset("reeve_1.2.3_linux_amd64.tar.gz")
	a.URL = stall.URL + "/" + a.Name
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := FetchAsset(ctx, a, dir, 0, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a stalled body: err = %v, want the context's deadline", err)
	}
	// A directory that does not exist is an error, not a silent mkdir.
	if _, err := FetchAsset(context.Background(), s.asset("a.tar.gz"), filepath.Join(dir, "missing"), 0, nil); err == nil {
		t.Errorf("a missing dir was accepted")
	}
	if got := dirEntries(t, dir); len(got) != 0 {
		t.Errorf("dir holds %v after failures, want nothing", got)
	}
	// The client given is the one used (the TLS server's, here).
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "over tls")
	}))
	defer tls.Close()
	tls.Config.ErrorLog = discardLogger()
	sum := sha256.Sum256([]byte("over tls"))
	a = Asset{Name: "a.tar.gz", URL: tls.URL + "/a.tar.gz", SHA256: hex.EncodeToString(sum[:]), Size: 8}
	if _, err := FetchAsset(context.Background(), a, dir, 0, tls.Client()); err != nil {
		t.Errorf("with the TLS client: %v", err)
	}
	if got := dirEntries(t, dir); len(got) != 1 || got[0] != "a.tar.gz" {
		t.Errorf("dir holds %v, want only a.tar.gz", got)
	}
}
