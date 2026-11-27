package identity

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// fakeLocalAPI is tailscaled's LocalAPI over a unix socket in a temp dir:
// whois answers the login for each address it is told, or 404. Every
// request is recorded with its Host header.
type fakeLocalAPI struct {
	logins    map[string]string // addr -> login
	malformed bool
	mu        sync.Mutex
	hosts     []string
	server    *http.Server
	socket    string
}

func startLocalAPI(t *testing.T, logins map[string]string) *fakeLocalAPI {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("unix sockets in a temp dir")
	}
	// A short path: macOS caps sun_path at 104 bytes and t.TempDir() is
	// longer than that, which once turned these tests into silent skips.
	dir, err := os.MkdirTemp("/tmp", "reeve-ts-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "tailscaled.sock")
	f := &fakeLocalAPI{logins: logins, socket: socket}
	ln, err := net.Listen("unix", socket)
	if err != nil {
		// Never a skip: a socket that does not bind is a broken test, and
		// a skipped test reads as green.
		t.Fatalf("unix socket: %v", err)
	}
	f.server = &http.Server{Handler: f}
	go func() { _ = f.server.Serve(ln) }()
	t.Cleanup(func() { _ = f.server.Close() })
	return f
}

func (f *fakeLocalAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.hosts = append(f.hosts, r.Host)
	f.mu.Unlock()
	if r.Host != LocalAPIHost {
		http.Error(w, "wrong host", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet || r.URL.Path != "/localapi/v0/whois" || r.URL.Query().Get("addr") == "" {
		http.NotFound(w, r)
		return
	}
	f.mu.Lock()
	malformed := f.malformed
	f.mu.Unlock()
	if malformed {
		_, _ = io.WriteString(w, "{not json")
		return
	}
	login, ok := f.logins[r.URL.Query().Get("addr")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"LoginName": login, "UserProfile": map[string]string{"LoginName": login, "DisplayName": strings.ToUpper(login)}})
}

func (f *fakeLocalAPI) seenHosts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.hosts...)
}

func (f *fakeLocalAPI) setMalformed(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.malformed = v
}

func tsRequest(remote string) *http.Request {
	r, _ := http.NewRequest(http.MethodPost, "http://x/v1/rpc", nil)
	r.RemoteAddr = remote
	return r
}

// A Tailscale peer in owner.logins is the owner with the configured
// surfaces; one not listed gets no surface when none are granted (the
// default) and exactly the granted ones otherwise; the daemon's own login
// is an owner for this run; the request carries the LocalAPI host.
func TestTailscaleResolverAnswersALogin(t *testing.T) {
	api := startLocalAPI(t, map[string]string{"100.64.0.2": "alice@example.com", "100.64.0.3": "bob@example.com"})
	ts := NewTailscaleResolver()
	ts.Socket = api.socket
	ts.OwnerLogins = func() []string { return []string{"alice@example.com"} }
	ts.Surfaces = func() []string { return nil }

	p, ok, err := ts.Resolve(tsRequest("100.64.0.2:40000"))
	if err != nil || !ok {
		t.Fatalf("alice: ok=%v err=%v", ok, err)
	}
	if p.Subject != "alice@example.com" || p.Kind != "tailscale" || !p.Owner || len(p.Surfaces) != 0 {
		t.Fatalf("alice is %+v", p)
	}
	if hosts := api.seenHosts(); len(hosts) != 1 || hosts[0] != LocalAPIHost {
		t.Fatalf("hosts %v", hosts)
	}

	// bob is known to tailscale but not an owner, and has no surface until
	// one is granted.
	p, ok, err = ts.Resolve(tsRequest("100.64.0.3:40000"))
	if err != nil || !ok || p.Subject != "bob@example.com" || p.Owner || len(p.Surfaces) != 0 {
		t.Fatalf("bob: ok=%v err=%v principal %+v", ok, err, p)
	}
	// A grant applies at once: the list is read at each resolution.
	ts.Surfaces = func() []string { return []string{"exec"} }
	p, _, _ = ts.Resolve(tsRequest("100.64.0.3:40000"))
	if p.Owner || len(p.Surfaces) != 1 || p.Surfaces[0] != "exec" {
		t.Fatalf("bob granted: %+v", p)
	}
	// The caller cannot mutate the grant through the principal.
	p.Surfaces[0] = "transfer"
	if p, _, _ = ts.Resolve(tsRequest("100.64.0.3:40000")); p.Surfaces[0] != "exec" {
		t.Fatal("the surfaces are not cloned")
	}

	// The daemon's own login, resolved for its own address, is an owner.
	if login, ok := ts.ResolveSelf(context.Background(), []net.IP{net.ParseIP("100.64.0.9"), net.ParseIP("100.64.0.3")}); !ok || login != "bob@example.com" {
		t.Fatalf("self: %q %v", login, ok)
	}
	if ts.Self() != "bob@example.com" {
		t.Fatalf("self %q", ts.Self())
	}
	if p, _, _ = ts.Resolve(tsRequest("[100.64.0.3]:40000")); !p.Owner {
		t.Fatalf("the daemon's own login is not an owner: %+v", p)
	}
}

// An address tailscale does not know, a malformed answer, a RemoteAddr
// that is not an address, and a missing socket are all "not resolved",
// never an error.
func TestTailscaleResolverUnreachableIsNotResolved(t *testing.T) {
	api := startLocalAPI(t, map[string]string{"100.64.0.2": "alice@example.com"})
	ts := NewTailscaleResolver()
	ts.Socket = api.socket
	for _, remote := range []string{"100.64.0.99:1", "not an address", ""} {
		if _, ok, err := ts.Resolve(tsRequest(remote)); ok || err != nil {
			t.Fatalf("%q: ok=%v err=%v", remote, ok, err)
		}
	}
	api.setMalformed(true)
	if _, ok, err := ts.Resolve(tsRequest("100.64.0.2:1")); ok || err != nil {
		t.Fatalf("malformed: ok=%v err=%v", ok, err)
	}
	api.setMalformed(false)
	api.server.Close()
	if _, ok, err := ts.Resolve(tsRequest("100.64.0.2:1")); ok || err != nil {
		t.Fatalf("closed socket: ok=%v err=%v", ok, err)
	}
	// The socket missing on disk.
	missing := NewTailscaleResolver()
	missing.Socket = filepath.Join(t.TempDir(), "none.sock")
	if SocketExists(missing.Socket) {
		t.Fatal("a missing socket exists")
	}
	if _, ok, err := missing.Resolve(tsRequest("100.64.0.2:1")); ok || err != nil {
		t.Fatalf("missing socket: ok=%v err=%v", ok, err)
	}
	if _, ok := missing.ResolveSelf(context.Background(), []net.IP{net.ParseIP("100.64.0.2")}); ok {
		t.Fatal("self resolved without a socket")
	}
	// No socket configured: not enabled, nothing asked.
	none := NewTailscaleResolver()
	if none.Enabled() || !ts.Enabled() {
		t.Fatal("enabled")
	}
	if _, ok, err := none.Resolve(tsRequest("100.64.0.2:1")); ok || err != nil {
		t.Fatalf("no socket: ok=%v err=%v", ok, err)
	}
}

// The chain: the Tailscale step claims its peers and leaves the rest to
// the next step.
func TestChainTailscaleThenNext(t *testing.T) {
	api := startLocalAPI(t, map[string]string{"100.64.0.2": "alice@example.com"})
	ts := NewTailscaleResolver()
	ts.Socket = api.socket
	var nextCalls int
	next := fixedResolver{p: wire.Principal{Subject: "paired", Kind: "paired"}, claim: true, calls: &nextCalls}
	ch := Chain{ts, next}
	p, ok, err := ch.Resolve(tsRequest("100.64.0.2:1"))
	if err != nil || !ok || p.Subject != "alice@example.com" || nextCalls != 0 {
		t.Fatalf("alice through the chain: %+v %v %v calls=%d", p, ok, err, nextCalls)
	}
	p, ok, err = ch.Resolve(tsRequest("100.64.0.99:1"))
	if err != nil || !ok || p.Subject != "paired" || nextCalls != 1 {
		t.Fatalf("stranger through the chain: %+v %v %v calls=%d", p, ok, err, nextCalls)
	}
	// The log is nil-safe.
	nilLog := &TailscaleResolver{Socket: api.socket}
	if _, ok, _ := nilLog.Resolve(tsRequest("100.64.0.99:1")); ok {
		t.Fatal("resolved without a log")
	}
}
