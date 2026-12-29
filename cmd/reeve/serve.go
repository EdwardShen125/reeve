package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/daemon"
	"github.com/EdwardShen125/reeve/internal/discover"
	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/secrets"
	"github.com/EdwardShen125/reeve/internal/service"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// methods are the RPC methods this daemon answers besides the job methods
// (exec.*, jobs.*, approvals.*), which daemon.New adds when a store is wired;
// hello advertises the lot as serverInfo.methods.
var methods = []string{"reeve.hello", "reeve.describe", "reeve.fleet"}

// capabilities is hello.capabilities: the PROTOCOL section 3 vocabulary
// (mcp.tasks, mcp.mrtr, transfer.chunks, resources.artifacts, a2a.face),
// which names features. None of them exists in M1, so the list is empty. It
// is never nil, so the wire carries [] and not null.
var capabilities = []string{}

// Transports of the network listener, as serve prints them.
const (
	transportPlaintext = "plaintext"
	transportTLS       = "tls"
)

func newServeCmd() *cobra.Command {
	var home, listen, logLevel string
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the node daemon on this machine",
		Long: "Run the node daemon on this machine.\n" +
			"A listener other machines can reach over TLS is advertised on the local network (mDNS,\n" +
			"_reeve._tcp; discovery.mdns turns it off) and the reeve nodes there are found, so `reeve list`\n" +
			"shows them and `pair request --to` takes their names; discovery.static names the rest.\n" +
			"Discovery only fills the list: nothing it finds may call anything until the owner pairs.\n",

		RunE: func(cmd *cobra.Command, _ []string) error {
			log := logger(logLevel)
			cfg, root, err := loadConfig(home)
			if err != nil {
				return err
			}
			// A daemon a self-update started (PROTOCOL section 8.9) is told
			// so by its environment, or by the marker the previous one left
			// for the start its service manager makes; both are cleared here
			// so nothing this process starts inherits them: it keeps the
			// upgrade job open, and completes it or rolls back once it serves.
			handoff, handed := daemon.HandoffAtStart(root)
			if handed {
				log.Info("upgrade", "handoff", handoff.String(), "failed", handoff.Failed)
			}
			if listen != "" {
				cfg.Listen = listen
			}
			// Before anything is probed or written: a plaintext listener on
			// an untrusted network is refused outright.
			if err := listenAllowed(cfg.Listen, cfg.Network); err != nil {
				return err
			}
			key, err := identity.EnsureNodeKey(root)
			if err != nil {
				return err
			}
			// The secrets a profile names live in the OS keychain where the
			// platform has one, sealed under the node's encryption key
			// elsewhere (8.6); a store that cannot open is a startup
			// error, not a daemon that quietly holds no secrets.
			secretsStore, err := openSecrets(root, cfg, key)
			if err != nil {
				return err
			}
			if b, ok := secretsStore.(interface{ Backend() secrets.Backend }); ok {
				log.Info("secrets", "backend", string(b.Backend()), "choice", cfg.Secrets.Backend)
			}
			// The profiles set over RPC (8.6); a corrupt overlay is a
			// startup error naming the file.
			profilesStore, err := daemon.OpenProfiles(root)
			if err != nil {
				return err
			}
			// The agents this node can hand a task to; hello offers delegate
			// only with one registered.
			reg := agentRegistry()
			// Detect runs where a delegate would: the file's profiles and
			// the overlay's, and the held secrets, shape its environment.
			profilesNow := func() map[string]config.Profile {
				out := maps.Clone(cfg.AgentProfiles)
				if out == nil {
					out = map[string]config.Profile{}
				}
				maps.Copy(out, profilesStore.Overlay())
				return out
			}
			probeNow := prober(cfg, key, reg, profilesNow, secretsStore)
			c, err := probeNow(cmd.Context())
			if err != nil {
				return err
			}
			peers := fleet.New(fleet.Options{
				Peers: cfg.Discovery.Static, Paired: pairedPeers(root), PairedFetch: pairedFetch(root, key),
				Self: identity.NodeID(key.Public()), SelfName: cfg.Node.Name, Log: log,
			})
			// The resolver chain for the network listener (DESIGN FR6): the
			// control endpoint is the owner's and never goes through it; the
			// Tailscale login of the peer address is the network identity;
			// daemon.New appends the pairing resolver as the last step.
			ts := tailscaleResolver(cfg, log)
			resolver := identity.Chain{}
			if ts != nil {
				resolver = append(resolver, ts)
			}
			// Plans, jobs, events and approvals in one file; every policy
			// decision and approval outcome in the hash chain. The daemon
			// an upgrade started keeps that job as the previous daemon
			// left it, in its restarting phase, since it is the one to end
			// it; the previous daemon may still be closing the file.
			var store *jobs.Store
			if handed {
				store, err = jobs.OpenHandoff(root, handoff.JobID)
			} else {
				store, err = jobs.Open(root)
			}
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			aud, err := audit.Open(root, identity.NodeID(key.Public()), nil)
			if err != nil {
				return err
			}
			defer func() { _ = aud.Close() }()
			// Stop is the daemon's own way out: a self-update's restart, or a
			// rollback over RPC, closes it and serve shuts down as it does
			// on a signal, so the new process takes the listeners.
			stop := make(chan struct{})
			s := daemon.New(daemon.Options{
				Config: cfg, Key: key, Card: c, Probe: probeNow, Fleet: peers, Agents: reg,
				Version: version, Methods: methods, Capabilities: capabilities, Log: log,
				Home: root, Jobs: store, Policy: policy.New(policyRules(cfg.Policy)), Audit: aud,
				Secrets: secretsStore, Profiles: profilesStore,
				Resolver: resolver, Stop: stop,
				// The self-update replaces this binary and passes the
				// listen flag on to the new process (PROTOCOL 8.9).
				UpgradeListen: listen,
				// Under launchd or systemd the manager restarts this daemon
				// when it exits, so a self-update hands over through the
				// marker to that start instead of a process of its own.
				ServiceManager: service.Detect(root),
			})
			// The control endpoint is the owner's path (DESIGN FR6): the CLI
			// and the approval bridge reach the daemon here, never over TCP,
			// where every caller is a stranger until pairing lands. A
			// connection from another uid is closed before it says anything.
			// The daemon an upgrade started waits for the previous one to
			// let go of the socket.
			cln, err := listenControl(root, handed, log)
			if err != nil {
				return err
			}
			ctl := daemon.NewHTTPServer(s.ControlHandler())
			ctl.ConnState = func(c net.Conn, st http.ConnState) {
				if st == http.StateNew && !control.Owner(c) {
					_ = c.Close()
				}
			}
			// The network listener: plaintext on loopback and on a trusted
			// network, TLS with the node's own certificate otherwise (M2.6).
			// A daemon an upgrade started waits for the address the
			// previous one is still listening on.
			ln, err := listenNetwork(cfg, root, key, handed, log)
			if err != nil {
				_ = cln.Close()
				return err
			}
			defer func() { _ = ln.Close() }()
			srv := daemon.NewHTTPServer(s.Handler())
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "reeve %s  node %s (%s)  listening on %s  transport %s%s  control %s  peers %d\n",
				version, c.NodeID, cfg.Node.Name, ln.Addr(), ln.transport, ln.describe(), control.Path(root), len(cfg.Discovery.Static))
			homeFlag := ""
			if home != "" {
				homeFlag = " --home " + home
			}
			fmt.Fprintf(out, "hello: reeve hello%s\n", homeFlag)
			// The pair line another machine pastes into `reeve pair join`;
			// a loopback listener has none.
			fmt.Fprint(out, pairLine(ln.Addr(), ln.transport, c.NodeID))
			// When the network carries identity, the login the daemon
			// resolves for its own address is an owner principal for this
			// run (DESIGN FR6); owner.logins is read live, never written.
			if ts != nil {
				resolveSelf(cmd.Context(), ts, cfg, log)
			}
			go func() { _ = s.Run(cmd.Context()) }()
			go peers.Run(cmd.Context(), daemon.DefaultRefreshInterval)
			// Discovery on the network (PROTOCOL section 10): this
			// listener is advertised when other machines can reach it
			// over TLS, and the others are browsed for either way.
			mdnsRun(cmd.Context(), mdnsOptions{
				cfg: cfg, self: identity.NodeID(key.Public()), peers: peers, log: log,
				addr: ln.Addr().String(), secure: ln.transport == transportTLS,
			})
			if handed {
				// The self-check once the endpoints are up: hello over
				// this daemon's own control socket must answer the version
				// the plan named; then the job is completed, or the
				// previous binary is put back and this daemon stops.
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), daemon.HandoffTimeout)
					defer cancel()
					if err := s.CompleteHandoff(ctx, handoff); err != nil {
						log.Error("upgrade", "handoff", handoff.String(), "err", err.Error())
					}
				}()
			}
			// Expired transfers go on a cadence too, not only when a
			// begin happens to run (PROTOCOL 8.3: an hour receiving,
			// seven days committed).
			go func() {
				tick := time.NewTicker(10 * time.Minute)
				defer tick.Stop()
				for {
					select {
					case <-cmd.Context().Done():
						return
					case <-tick.C:
						if gone, err := s.SweepTransfers(); err == nil && len(gone) > 0 {
							log.Info("transfer", "swept", len(gone))
						}
					}
				}
			}()
			errCh := make(chan error, 2)
			go func() { errCh <- srv.Serve(ln.Listener) }()
			go func() { errCh <- ctl.Serve(cln) }()
			select {
			case err := <-errCh:
				return err
			case <-cmd.Context().Done():
			case <-stop:
				log.Info("stopping: the daemon asked for it (a self-update's restart)")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = ctl.Close()
			_ = os.Remove(control.Path(root)) // the endpoint goes with the daemon; a leftover is taken over anyway
			return srv.Shutdown(ctx)
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "data root (default $REEVE_HOME or ~/reeve)")
	cmd.Flags().StringVar(&listen, "listen", "", "listen address (default from reeve.yaml, 127.0.0.1:4747)")
	cmd.Flags().StringVar(&logLevel, "log-level", "info", "debug | info | warn | error")
	return cmd
}

// openSecrets opens the node's secret store the way PROTOCOL 8.6 says:
// under <home>/secrets, keyed by HKDF of the node's X25519 enc key
// (identity/enc.key, created on first use), so a sealed file is unreadable
// without the identity directory beside it; new values go to the
// platform's OS keychain when secrets.backend is auto or keychain and the
// platform has one, each item bound to this node's id. keychain without a
// keychain on this machine is a startup error naming the key; auto and
// file never are.
// pairLine is the line another machine pastes into `reeve pair join`:
// over TLS the node id rides after `#`, so the joiner verifies the
// certificate against it and nothing is compared by eye. A loopback
// listener has nothing to pair with; a wildcard one names each private
// address it is reached on.
func pairLine(addr net.Addr, transport, nodeID string) string {
	if addr == nil {
		return ""
	}
	host, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return ""
	}
	scheme := "http"
	if transport == transportTLS {
		scheme = "https"
	}
	var lines []string
	for _, ip := range discover.AddrsFor(host) {
		line := fmt.Sprintf("pair: reeve pair join %s://%s:%s", scheme, ip, port)
		if scheme == "https" {
			line += "#" + nodeID
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

// pairedPeers is what the fleet reads at every refresh: the address →
// node id of every pairing this machine holds (identity/pairings.json),
// so a node paired after start is a peer without a restart or a config
// edit. A file that cannot be read is no pairing.
func pairedPeers(root string) func() map[string]string {
	return func() map[string]string {
		m, err := identity.ReadPairings(root)
		if err != nil {
			return nil
		}
		out := make(map[string]string, len(m))
		for id, p := range m {
			out[p.URL] = id
		}
		return out
	}
}

// pairedFetch is the fleet's PairedFetch: a paired node's full card — the
// card its daemon answers to this machine's credential, where the anonymous
// fetch gets the trimmed projection — and the key the TLS leaf presented,
// for the fleet to verify the card's signature against. The pairings file
// is read per call, so a pairing that just landed is fetched with its
// token; rpcclient pins the leaf to the pairing's node id, signs the
// request with this node's key and carries the token. A plaintext pairing
// (no leaf to back a card), a node with no pairing, an answer that is not
// 200, not a card or without TLS state, is an error naming it, and the
// fleet fetches the trimmed card instead.
func pairedFetch(root string, key ed25519.PrivateKey) func(ctx context.Context, addr, nodeID string) (wire.Card, ed25519.PublicKey, error) {
	return func(ctx context.Context, _, nodeID string) (wire.Card, ed25519.PublicKey, error) {
		pairings, err := identity.ReadPairings(root)
		if err != nil {
			return wire.Card{}, nil, fmt.Errorf("pairings: %w", err)
		}
		entry, ok := pairings[nodeID]
		if !ok {
			return wire.Card{}, nil, fmt.Errorf("no pairing for %s", nodeID)
		}
		if !strings.HasPrefix(entry.URL, "https://") {
			return wire.Card{}, nil, fmt.Errorf("the pairing's URL %s is not https: only a TLS leaf's key can back the card's signature", entry.URL)
		}
		c, err := rpcclient.New(entry.URL, rpcclient.Credentials{Token: entry.Token, Key: key, NodeID: nodeID})
		if err != nil {
			return wire.Card{}, nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, fleet.FetchTimeout)
		defer cancel()
		resp, err := c.Do(ctx, http.MethodGet, "/v1/card", nil, "", nil)
		if err != nil {
			return wire.Card{}, nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return wire.Card{}, nil, fmt.Errorf("%s: GET /v1/card: status %d", entry.URL, resp.StatusCode)
		}
		if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
			return wire.Card{}, nil, errors.New("the answer carries no TLS state: no leaf key to verify the card against")
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, rpcclient.MaxAnswer+1))
		if err != nil {
			return wire.Card{}, nil, fmt.Errorf("%s: GET /v1/card: %w", entry.URL, err)
		}
		if len(raw) > rpcclient.MaxAnswer {
			return wire.Card{}, nil, fmt.Errorf("%s: the card exceeds rpcclient.MaxAnswer (%d bytes)", entry.URL, int64(rpcclient.MaxAnswer))
		}
		var got wire.Card
		if err := json.Unmarshal(raw, &got); err != nil {
			return wire.Card{}, nil, fmt.Errorf("%s: GET /v1/card: %w", entry.URL, err)
		}
		pub, ok := resp.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
		if !ok || len(pub) != ed25519.PublicKeySize {
			return wire.Card{}, nil, errors.New("the leaf's key is not ed25519: nothing to verify the card against")
		}
		return got, pub, nil
	}
}

func openSecrets(root string, cfg *config.Config, key ed25519.PrivateKey) (secrets.Store, error) {
	priv, _, err := identity.EnsureEncKey(root)
	if err != nil {
		return nil, err
	}
	return secrets.OpenWith(filepath.Join(root, "secrets"), secrets.DeriveKey(priv), secrets.Options{
		Backend: secrets.Backend(cfg.Secrets.Backend), NodeID: identity.NodeID(key.Public()),
	})
}

// listenControl opens the control endpoint; a daemon a self-update started
// retries while the previous daemon still answers on the socket (it is
// on its way out), for up to daemon.HandoffTimeout.
func listenControl(root string, handed bool, log *slog.Logger) (net.Listener, error) {
	deadline := time.Now().Add(daemon.HandoffTimeout)
	for {
		cln, err := control.Listen(root)
		if err == nil || !handed || !errors.Is(err, control.ErrRunning) || time.Now().After(deadline) {
			return cln, err
		}
		log.Info("control endpoint still held by the previous daemon; waiting")
		time.Sleep(100 * time.Millisecond)
	}
}

// listenNetwork binds the network listener; a daemon a self-update started
// retries while the address is still in use by the previous daemon, for up
// to daemon.HandoffTimeout. listenAllowed is applied on every attempt, by
// openListener.
func listenNetwork(cfg *config.Config, root string, key ed25519.PrivateKey, handed bool, log *slog.Logger) (*listener, error) {
	deadline := time.Now().Add(daemon.HandoffTimeout)
	for {
		ln, err := openListener(cfg, root, key)
		if err == nil || !handed || !daemon.AddrInUse(err) || time.Now().After(deadline) {
			return ln, err
		}
		log.Info("listen address still in use by the previous daemon; waiting", "listen", cfg.Listen)
		time.Sleep(100 * time.Millisecond)
	}
}

// listenAllowed refuses a listener that is not loopback while the network
// is not trusted and TLS is off: with network.tls off every listener is
// plaintext, so only a loopback address literal, or a network the owner
// has marked trusted (an overlay that already encrypts), may carry it.
// auto and user answer TLS there, so they never need network.trusted. The
// empty host binds every interface, and "localhost" is whatever the hosts
// file says it is; neither is a loopback guarantee.
func listenAllowed(listen string, n config.Network) error {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("listen %q is not host:port", listen)
	}
	if isLoopback(host) || n.TLS != config.TLSOff || n.Trusted {
		return nil
	}
	return fmt.Errorf("refusing to listen on %s in plaintext: network.tls is off; set network.trusted: true if this network is already encrypted (WireGuard, Tailscale) or otherwise trusted, or drop tls: off so serve answers TLS (auto), or listen on 127.0.0.1", listen)
}

// isLoopback is whether a listen host is a loopback address literal.
func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// listener is the network listener with how it speaks.
type listener struct {
	net.Listener
	// transport is plaintext or tls.
	transport string
	// fingerprint is the sha256 of the served certificate's DER, in hex;
	// "" for plaintext.
	fingerprint string
}

// describe is the fingerprint part of the start-up line.
func (l *listener) describe() string {
	if l.fingerprint == "" {
		return ""
	}
	return " fingerprint " + l.fingerprint
}

// openListener binds the configured address and decides how it speaks
// (ARCHITECTURE, limits row "listen address"): loopback is plaintext as
// today unless the owner asked for their own certificate; off is plaintext
// wherever listenAllowed let it bind; auto is plaintext on a trusted
// network and TLS with the node's self-signed certificate (identity/
// tls/tls.crt, whose key is the node key) elsewhere; user is TLS with the
// owner's files. The certificate names the node name, the hostname and the
// interface addresses so a client on the network can reach it by name.
func openListener(cfg *config.Config, root string, key ed25519.PrivateKey) (*listener, error) {
	// The gate again, so nothing reaches the bind unveted even if serve
	// were to skip it.
	if err := listenAllowed(cfg.Listen, cfg.Network); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, err
	}
	host, _, _ := net.SplitHostPort(cfg.Listen)
	if cfg.Network.TLS != config.TLSUser && (isLoopback(host) || cfg.Network.Trusted) {
		return &listener{Listener: ln, transport: transportPlaintext}, nil
	}
	var (
		pair        tls.Certificate
		fingerprint string
	)
	switch cfg.Network.TLS {
	case config.TLSAuto:
		names, ips := certSANs(cfg, host)
		pem, _, err := identity.EnsureCert(root, key, names, ips)
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		pair, err = identity.Certificate(pem, key)
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		fingerprint = identity.Fingerprint(pem)
	case config.TLSUser:
		pair, fingerprint, err = userCertificate(cfg.Network.TLSCert, cfg.Network.TLSKey)
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
	default:
		_ = ln.Close()
		return nil, fmt.Errorf("listen %s: network.tls is %q, which cannot serve this address", cfg.Listen, cfg.Network.TLS)
	}
	return &listener{
		Listener:    tls.NewListener(ln, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}),
		transport:   transportTLS,
		fingerprint: fingerprint,
	}, nil
}

// userCertificate loads the owner's certificate and key for mode user and
// gives the certificate's fingerprint.
func userCertificate(certPath, keyPath string) (tls.Certificate, string, error) {
	if certPath == "" || keyPath == "" {
		return tls.Certificate{}, "", errors.New("network.tls: mode user needs network.tls.cert and network.tls.key")
	}
	// #nosec G304 -- the paths are the owner's own reeve.yaml entries.
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("network.tls.cert: %w", err)
	}
	// #nosec G304 -- the paths are the owner's own reeve.yaml entries.
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("network.tls.key: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("network.tls: %w", err)
	}
	return pair, identity.Fingerprint(certPEM), nil
}

// certSANs is what the self-signed certificate names: the node name and
// the hostname as DNS SANs; the listen address when it is an IP and every
// unicast interface address as IP SANs.
func certSANs(cfg *config.Config, host string) ([]string, []net.IP) {
	names := []string{cfg.Node.Name}
	if h, err := os.Hostname(); err == nil && h != "" {
		names = append(names, strings.Trim(h, "[]"))
	}
	return names, selfAddresses(cfg.Listen)
}

// selfAddresses is the listen address when it is an IP, then every
// unicast address of an interface: the addresses tailscaled may be asked
// about for this node, and the IP SANs of its certificate.
func selfAddresses(listen string) []net.IP {
	var ips []net.IP
	if host, _, err := net.SplitHostPort(listen); err == nil {
		if ip := net.ParseIP(host); ip != nil && !ip.IsUnspecified() {
			ips = append(ips, ip)
		}
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ips
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipnet.IP
		if !ip.IsGlobalUnicast() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			continue
		}
		if !slices.ContainsFunc(ips, ip.Equal) {
			ips = append(ips, ip)
		}
	}
	return ips
}

// tailscaleResolver is the network-identity step for this run, or nil when
// Tailscale is off or no socket is there to ask. auto asks when the
// platform's socket exists; on asks even when it does not (the dial fails
// and the caller falls through to pairing), and says so in the log.
func tailscaleResolver(cfg *config.Config, log *slog.Logger) *identity.TailscaleResolver {
	if cfg.Identity.Tailscale == config.TailscaleOff {
		return nil
	}
	socket := cfg.Identity.Socket
	if socket == "" {
		socket = identity.DefaultTailscaleSocket()
	}
	if socket == "" {
		if cfg.Identity.Tailscale == config.TailscaleOn {
			log.Warn("tailscale: on, but this platform has no known LocalAPI socket; set identity.tailscale.socket", "platform", runtime.GOOS)
		}
		return nil
	}
	if !identity.SocketExists(socket) {
		if cfg.Identity.Tailscale == config.TailscaleAuto {
			return nil
		}
		log.Warn("tailscale: on, but the LocalAPI socket is not there; nobody resolves through it", "socket", socket)
	}
	ts := identity.NewTailscaleResolver()
	ts.Socket = socket
	ts.Log = log
	ts.Surfaces = func() []string { return slices.Clone(cfg.Network.Identity.Surfaces) }
	ts.OwnerLogins = func() []string { return slices.Clone(cfg.Owner.Logins) }
	return ts
}

// resolveSelf asks tailscaled about this node's own addresses; a login that
// answers is logged and is an owner principal for this run.
func resolveSelf(ctx context.Context, ts *identity.TailscaleResolver, cfg *config.Config, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	login, ok := ts.ResolveSelf(ctx, selfAddresses(cfg.Listen))
	if !ok {
		return
	}
	log.Info("tailscale: this node's login resolved; it is an owner for this run", "login", login, "in owner.logins", slices.Contains(cfg.Owner.Logins, login))
}
