package main

import (
	"context"
	"log/slog"
	"net"
	"strconv"

	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/discover"
	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// mdnsResolver is the multicast socket the daemon uses; tests swap in a
// fake. nil is zeroconf.
var mdnsResolver discover.Resolver

// mdnsOptions is what discovery on the network needs from serve.
type mdnsOptions struct {
	cfg   *config.Config
	self  string // this node's id
	peers *fleet.Fleet
	log   *slog.Logger
	// addr is the listener's concrete address, host:port (the bound one
	// when the configured one had port 0), and secure says it speaks TLS.
	addr   string
	secure bool
}

// mdnsRun is discovery on the network (PROTOCOL section 10): a daemon
// that listens for other machines over TLS advertises itself under
// `_reeve._tcp`, and every daemon browses and feeds the fleet cache with
// what it sees. Both are off with discovery.mdns: false. A record is only
// a name and an address with a node id: the card is then fetched over TLS
// pinned to that id, and nothing here grants a call. A listener in
// plaintext (a trusted network) is not advertised: a record is a promise
// of TLS, and the static list serves that network.
func mdnsRun(ctx context.Context, o mdnsOptions) {
	cfg, log := o.cfg, o.log
	if !cfg.Discovery.MDNS {
		return
	}
	host, ports, err := net.SplitHostPort(o.addr)
	if err != nil {
		log.Warn("mdns: off, the listen address is not host:port", "listen", o.addr)
		return
	}
	port, _ := strconv.Atoi(ports)
	switch {
	case !o.secure:
		log.Info("mdns: not advertised, this listener speaks plaintext (a trusted network; discovery.static names it); browsing for the others", "listen", o.addr)
	case discover.AddrsFor(host) == nil:
		// Loopback, a hostname or an IPv6 address: nothing to put in the
		// record, which carries IPv4 only.
		log.Info("mdns: not advertised, the listen address has no IPv4 to put in a record; browsing for the others", "listen", o.addr)
	default:
		addrs := discover.AddrsFor(host)
		in := discover.Instance{Name: cfg.Node.Name, NodeID: o.self, Proto: wire.ProtocolVersion, Ver: version, Addrs: addrs, Port: port}
		go func() {
			// Advertise returns when ctx ends; until then it retries
			// a registration that failed (no interface yet).
			if err := discover.Advertise(ctx, mdnsResolver, in, log); err != nil && ctx.Err() == nil {
				log.Warn("mdns: advertisement stopped", "err", err.Error())
			}
		}()
	}
	go func() {
		err := discover.Browse(ctx, mdnsResolver, wire.ProtocolVersion, log, func(in discover.Instance) {
			// This machine's own announcement comes back on multicast.
			if in.NodeID == o.self {
				return
			}
			if o.peers.Add(in.Peer(), in.NodeID) {
				log.Info("mdns: discovered", "name", in.Name, "addr", in.Peer())
			}
		})
		if err != nil && ctx.Err() == nil {
			log.Warn("mdns: browsing stopped", "err", err.Error())
		}
	}()
}
