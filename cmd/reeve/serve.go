package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/daemon"
	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/policy"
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

func newServeCmd() *cobra.Command {
	var home, listen, logLevel string
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the node daemon on this machine",
		RunE: func(cmd *cobra.Command, _ []string) error {
			log := logger(logLevel)
			cfg, root, err := loadConfig(home)
			if err != nil {
				return err
			}
			if listen != "" {
				cfg.Listen = listen
			}
			// Before anything is probed or written: a plaintext listener on
			// an untrusted network is refused outright.
			if err := listenAllowed(cfg.Listen, cfg.Network.Trusted); err != nil {
				return err
			}
			key, err := identity.EnsureNodeKey(root)
			if err != nil {
				return err
			}
			probeNow := prober(cfg, key)
			c, err := probeNow(cmd.Context())
			if err != nil {
				return err
			}
			peers := fleet.New(fleet.Options{
				Peers: cfg.Discovery.Static, Self: identity.NodeID(key.Public()), SelfName: cfg.Node.Name, Log: log,
			})
			// Plans, jobs, events and approvals in one file; every policy
			// decision and approval outcome in the hash chain.
			store, err := jobs.Open(root)
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			aud, err := audit.Open(root, identity.NodeID(key.Public()), nil)
			if err != nil {
				return err
			}
			defer func() { _ = aud.Close() }()
			s := daemon.New(daemon.Options{
				Config: cfg, Key: key, Card: c, Probe: probeNow, Fleet: peers,
				Version: version, Methods: methods, Capabilities: capabilities, Log: log,
				Home: root, Jobs: store, Policy: policy.New(policyRules(cfg.Policy)), Audit: aud,
			})
			// The control endpoint is the owner's path (DESIGN FR6): the CLI
			// and the approval bridge reach the daemon here, never over TCP,
			// where every caller is a stranger until pairing lands. A
			// connection from another uid is closed before it says anything.
			cln, err := control.Listen(root)
			if err != nil {
				return err
			}
			ctl := daemon.NewHTTPServer(s.ControlHandler())
			ctl.ConnState = func(c net.Conn, st http.ConnState) {
				if st == http.StateNew && !control.Owner(c) {
					_ = c.Close()
				}
			}
			ln, err := net.Listen("tcp", cfg.Listen)
			if err != nil {
				_ = cln.Close()
				return err
			}
			srv := daemon.NewHTTPServer(s.Handler())
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "reeve %s  node %s (%s)  listening on %s  control %s  peers %d\n", version, c.NodeID, cfg.Node.Name, ln.Addr(), control.Path(root), len(cfg.Discovery.Static))
			homeFlag := ""
			if home != "" {
				homeFlag = " --home " + home
			}
			fmt.Fprintf(out, "hello: reeve hello%s\n", homeFlag)
			go func() { _ = s.Run(cmd.Context()) }()
			go peers.Run(cmd.Context(), daemon.DefaultRefreshInterval)
			errCh := make(chan error, 2)
			go func() { errCh <- srv.Serve(ln) }()
			go func() { errCh <- ctl.Serve(cln) }()
			select {
			case err := <-errCh:
				return err
			case <-cmd.Context().Done():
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

// listenAllowed refuses a listener that is not loopback while the network is
// not trusted. TLS arrives in M2, so today every listener is plaintext: only
// a loopback address literal, or a network the owner has marked trusted (an
// overlay that already encrypts), may carry it. The empty host binds every
// interface, and "localhost" is whatever the hosts file says it is; neither
// is a loopback guarantee.
func listenAllowed(listen string, trusted bool) error {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("listen %q is not host:port", listen)
	}
	if trusted {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("refusing to listen on %s in plaintext: TLS arrives in M2; set network.trusted: true if this network is already encrypted (WireGuard, Tailscale) or otherwise trusted, or listen on 127.0.0.1", listen)
}
