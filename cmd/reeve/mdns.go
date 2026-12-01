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

// mdnsRun is discovery on the network (PROTOCOL section 10): a daemon that
// listens for other machines advertises itself under `_reeve._tcp`, and
// every daemon browses and feeds the fleet cache with what it sees. Both
// are off with discovery.mdns: false. A record is only a name and an
// address with a node id: the card is then fetched over TLS pinned to that
// id, and nothing here grants a call.
func mdnsRun(ctx context.Context, cfg *config.Config, listen, self string, peers *fleet.Fleet, log *slog.Logger, r discover.Resolver) {
	if !cfg.Discovery.MDNS {
		return
	}
	host, ports, err := net.SplitHostPort(listen)
	if err != nil {
		log.Warn("mdns: off, the listen address is not host:port", "listen", listen)
		return
	}
	port, _ := strconv.Atoi(ports)
	if addrs := discover.AddrsFor(host); len(addrs) > 0 {
		in := discover.Instance{Name: cfg.Node.Name, NodeID: self, Proto: wire.ProtocolVersion, Ver: version, Addrs: addrs, Port: port}
		stop, err := discover.Advertise(ctx, r, in, log)
		if err != nil {
			log.Warn("mdns: not advertised", "err", err.Error())
		} else {
			go func() { <-ctx.Done(); stop() }()
		}
	}
	go func() {
		if err := discover.Browse(ctx, r, wire.ProtocolVersion, log, func(in discover.Instance) {
			// This machine's own announcement comes back on multicast.
			if in.NodeID == self || in.Name == cfg.Node.Name {
				return
			}
			if peers.Add(in.Peer(), in.NodeID) {
				log.Info("mdns: discovered", "name", in.Name, "addr", in.Peer())
			}
		}); err != nil && ctx.Err() == nil {
			log.Warn("mdns: browsing stopped", "err", err.Error())
		}
	}()
}
