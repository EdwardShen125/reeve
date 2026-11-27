package identity

// The Tailscale network-identity resolver (M2.6, DESIGN FR6 item 1): the
// peer address of a connection is asked of tailscaled's LocalAPI over its
// unix socket, and the login it answers is the principal. The daemon
// answers nothing about identity itself: an unreachable or malformed
// LocalAPI is "not resolved", never an error, and never a principal.

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// LocalAPI is how tailscaled is reached: the Host header its LocalAPI
// expects and the whois path for a peer address.
const (
	LocalAPIHost  = "local-tailscaled.sock"
	whoisPath     = "/localapi/v0/whois?addr="
	whoisTimeout  = 3 * time.Second
	whoisMaxBody  = 64 << 10
	tailscaleKind = "tailscale"
)

// DefaultTailscaleSocket is the LocalAPI socket on this platform, or ""
// when there is none to try: Linux has /run/tailscale/tailscaled.sock;
// the darwin and windows endpoints are not verified yet, so identity.tailscale
// is effectively off there until identity.tailscale.socket names one.
func DefaultTailscaleSocket() string {
	if runtime.GOOS == "linux" {
		return "/run/tailscale/tailscaled.sock"
	}
	return ""
}

// TailscaleResolver is the network-identity step of the resolver chain
// (PROTOCOL section 3): a request's peer address is looked up with
// GET http://local-tailscaled.sock/localapi/v0/whois?addr=<ip> over the
// unix socket, and a login that answers becomes
// Principal{Subject: login, Kind: "tailscale", Owner: login in owner.logins
// or the daemon's own login, Surfaces: network.identity.surfaces}. The
// owner list and the surfaces are read through functions at each
// resolution, so a reloaded configuration applies at once and the daemon
// never writes the configuration file.
//
// Every failure is "not resolved" (ok false, no error): resolution never
// falls through to allow, and the pairing step is next in the chain.
type TailscaleResolver struct {
	// Socket is tailscaled's LocalAPI unix socket.
	Socket string
	// Client reaches the LocalAPI; nil builds one over Socket.
	Client *http.Client
	// Surfaces is network.identity.surfaces: what a network-identity
	// principal that is not an owner may call (nothing until granted).
	Surfaces func() []string
	// OwnerLogins is owner.logins.
	OwnerLogins func() []string
	// Log receives why a lookup was not an answer; discarded when nil.
	Log *slog.Logger

	// self is the login the daemon resolved for its own address: an
	// owner principal for this run (DESIGN FR6).
	self atomic.Value
}

var _ Resolver = (*TailscaleResolver)(nil)

// NewTailscaleResolver makes the resolver; a nil Log discards.
func NewTailscaleResolver() *TailscaleResolver {
	return &TailscaleResolver{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

// Enabled reports whether the resolver has a socket to ask.
func (t *TailscaleResolver) Enabled() bool { return t != nil && t.Socket != "" }

// Resolve implements Resolver.
func (t *TailscaleResolver) Resolve(r *http.Request) (wire.Principal, bool, error) {
	if !t.Enabled() {
		return wire.Principal{}, false, nil
	}
	ip, ok := peerIP(r.RemoteAddr)
	if !ok {
		return wire.Principal{}, false, nil
	}
	login, ok := t.Whois(r.Context(), ip)
	if !ok {
		return wire.Principal{}, false, nil
	}
	return t.principal(login), true, nil
}

// Whois asks tailscaled about ip and answers its login, or false: when
// nothing answers, the answer is not a whois, or it names no login.
func (t *TailscaleResolver) Whois(ctx context.Context, ip net.IP) (string, bool) {
	if !t.Enabled() || ip == nil {
		return "", false
	}
	ctx, cancel := context.WithTimeout(ctx, whoisTimeout)
	defer cancel()
	// #nosec G704 -- the host is the constant LocalAPI host and the one variable part is a parsed IP's canonical text; the dial below goes to the unix socket.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+LocalAPIHost+whoisPath+ip.String(), nil)
	if err != nil {
		return "", false
	}
	// The Host header is what tailscaled's LocalAPI requires; the URL
	// carries the same so nothing rewrites it.
	req.Host = LocalAPIHost
	resp, err := t.client().Do(req) // #nosec G704 -- the transport dials only the LocalAPI unix socket
	if err != nil {
		t.log().Debug("tailscale: whois", "addr", ip.String(), "err", err.Error())
		return "", false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.log().Debug("tailscale: whois", "addr", ip.String(), "status", resp.StatusCode)
		return "", false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, whoisMaxBody))
	if err != nil {
		return "", false
	}
	var w struct {
		LoginName   string `json:"LoginName"`
		UserProfile struct {
			LoginName   string `json:"LoginName"`
			DisplayName string `json:"DisplayName"`
		} `json:"UserProfile"`
	}
	if err := json.Unmarshal(raw, &w); err != nil {
		t.log().Debug("tailscale: whois", "addr", ip.String(), "err", "malformed: "+err.Error())
		return "", false
	}
	login := strings.TrimSpace(w.LoginName)
	if login == "" {
		login = strings.TrimSpace(w.UserProfile.LoginName)
	}
	if login == "" || strings.ContainsAny(login, " \t\r\n") {
		return "", false
	}
	return login, true
}

// ResolveSelf asks tailscaled about each of ips (the daemon's own
// addresses: the listen address, then the interface addresses) and
// remembers the first login that answers as the daemon's own login, an
// owner principal for this run. It answers the login and whether one did.
func (t *TailscaleResolver) ResolveSelf(ctx context.Context, ips []net.IP) (string, bool) {
	for _, ip := range ips {
		if login, ok := t.Whois(ctx, ip); ok {
			t.self.Store(login)
			return login, true
		}
	}
	return "", false
}

// Self is the login ResolveSelf found, or "".
func (t *TailscaleResolver) Self() string {
	if t == nil {
		return ""
	}
	s, _ := t.self.Load().(string)
	return s
}

// principal is what a resolved login is: the owner when owner.logins lists
// it or it is the daemon's own login; the configured surfaces in any case.
func (t *TailscaleResolver) principal(login string) wire.Principal {
	owner := login == t.Self()
	if t.OwnerLogins != nil && slices.Contains(t.OwnerLogins(), login) {
		owner = true
	}
	var surfaces []string
	if t.Surfaces != nil {
		surfaces = slices.Clone(t.Surfaces())
	}
	return wire.Principal{Subject: login, Kind: tailscaleKind, Source: tailscaleKind, Owner: owner, Surfaces: surfaces}
}

// client is Client, or one over the unix socket.
func (t *TailscaleResolver) client() *http.Client {
	if t.Client != nil {
		return t.Client
	}
	return &http.Client{
		Timeout: whoisTimeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", t.Socket)
			},
		},
	}
}

func (t *TailscaleResolver) log() *slog.Logger {
	if t.Log == nil {
		return slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return t.Log
}

// peerIP is the address in a RemoteAddr, without its port and zone.
func peerIP(remoteAddr string) (net.IP, bool) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		// A listener may hand over a bare address.
		host = remoteAddr
	}
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, false
	}
	return ip, true
}

// SocketExists reports whether the LocalAPI socket is there to dial.
func SocketExists(socket string) bool {
	if socket == "" {
		return false
	}
	_, err := os.Stat(socket)
	return err == nil
}
