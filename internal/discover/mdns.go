// Package discover finds reeve nodes without a configured list: mDNS/DNS-SD
// (RFC 6762, RFC 6763), the same mechanism AirPlay and printers use on a
// LAN. A daemon listening on more than loopback advertises `_reeve._tcp` with
// its node id in the TXT record; a browsing daemon turns each instance into a
// fleet peer whose TLS is pinned to that node id (PROTOCOL section 10). A
// record only names a node: cards are fetched over TLS like for any peer, and
// nothing an instance says grants a call.
package discover

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/grandcat/zeroconf"
)

// Service is the DNS-SD service type every reeve daemon advertises; Domain
// is the only DNS-SD domain mDNS defines.
const (
	Service = "_reeve._tcp"
	Domain  = "local."
)

// RetryDelay is how long a browse waits before it starts again after the
// multicast socket failed or the resolver stopped.
const RetryDelay = 2 * time.Second

// Instance is one advertised node: what a browser needs to reach it.
type Instance struct {
	// Name is the node's name, the one a card carries.
	Name string
	// NodeID is ed19: plus 16 hex digits: the TLS pin for the address.
	NodeID string
	// Proto is the protocol version the daemon speaks.
	Proto string
	// Ver is the daemon's version.
	Ver string
	// Addrs are the IPv4 addresses the record carries: what the
	// advertiser puts in (AddrsFor), several when the machine is
	// multi-homed.
	Addrs []net.IP
	// Addr is the address a browser chose among them (PickIPv4).
	Addr net.IP
	// Port is the listener's port.
	Port int
}

// AddrsFor is what a listener advertises: its own address when it listens
// on one; the private IPv4 addresses of the multicast interfaces when it
// listens on a wildcard; nothing for loopback, which no other machine can
// reach and so is not advertised.
func AddrsFor(host string) []net.IP {
	if host != "" {
		ip := net.ParseIP(host)
		if ip == nil { // a hostname: nothing to put in the record
			return nil
		}
		if ip.IsLoopback() {
			return nil
		}
		if !ip.IsUnspecified() {
			if ip4 := ip.To4(); ip4 != nil {
				return []net.IP{ip4}
			}
			return nil
		}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []net.IP
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagMulticast == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil || !ipn.IP.IsPrivate() {
				continue
			}
			out = append(out, ipn.IP.To4())
		}
	}
	return out
}

var (
	nodeIDRe   = regexp.MustCompile(`^ed19:[0-9a-f]{16}$`)
	verRe      = regexp.MustCompile(`^[0-9A-Za-z.+-]{1,32}$`)
	instanceRe = regexp.MustCompile(`[^A-Za-z0-9-]+`)
)

// TXT is the record's text: node is the pin, proto the protocol version,
// name the node's name, ver the daemon's version.
func (in Instance) TXT() []string {
	return []string{"node=" + in.NodeID, "proto=" + in.Proto, "name=" + in.Name, "ver=" + in.Ver}
}

// Label is the DNS-SD instance label: the name with every character a
// label cannot carry folded to "-", or the node id's hex when nothing is
// left. Two nodes with one name get "name-2" from the probing step; the
// TXT record keeps the real name.
func (in Instance) Label() string {
	s := strings.Trim(instanceRe.ReplaceAllString(in.Name, "-"), "-")
	if s == "" {
		s = strings.TrimPrefix(in.NodeID, "ed19:")
	}
	if len(s) > 63 {
		s = s[:63]
	}
	return s
}

// Host is the SRV target: the name under reeve.local, so the record never
// claims the machine's own hostname, which the system's responder answers
// for. The browser takes the address from the record, not from the name.
func (in Instance) Host() string {
	return in.Label() + ".reeve.local."
}

// ParseTXT turns a browsed record into an Instance, or says why it is not
// one: a record that names no node id, a protocol this daemon does not
// speak, no address, or no port is skipped, not cached.
func ParseTXT(text []string, instance string, port int, ip net.IP, proto string) (Instance, error) {
	var in Instance
	for _, t := range text {
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		switch k {
		case "node":
			in.NodeID = v
		case "proto":
			in.Proto = v
		case "name":
			in.Name = v
		case "ver":
			in.Ver = v
		}
	}
	if in.Name == "" {
		in.Name = instance
	}
	switch {
	case !nodeIDRe.MatchString(in.NodeID):
		return Instance{}, fmt.Errorf("node id %q is not ed19: plus 16 lowercase hex digits", in.NodeID)
	case in.Proto != proto:
		return Instance{}, fmt.Errorf("protocol %q, this daemon speaks %q", in.Proto, proto)
	case ip == nil || ip.To4() == nil:
		return Instance{}, errors.New("no IPv4 address in the record")
	case port <= 0 || port > 65535:
		return Instance{}, fmt.Errorf("port %d", port)
	}
	if !verRe.MatchString(in.Ver) {
		in.Ver = ""
	}
	in.Addr = ip.To4()
	in.Port = port
	return in, nil
}

// Peer is the address a discovered node is reached at, and cached under.
func (in Instance) Peer() string {
	return "https://" + net.JoinHostPort(in.Addr.String(), strconv.Itoa(in.Port))
}

// PickIPv4 chooses the address a multi-homed record is reached on: a
// private one (RFC 1918) before a public one, else the first.
func PickIPv4(ips []net.IP) net.IP {
	var first net.IP
	for _, ip := range ips {
		ip4 := ip.To4()
		if ip4 == nil {
			continue
		}
		if first == nil {
			first = ip4
		}
		if ip4.IsPrivate() {
			return ip4
		}
	}
	return first
}

// Registrar is an advertisement in progress; Shutdown sends the goodbye
// records so browsers drop the instance at once.
type Registrar interface {
	Shutdown()
}

// Resolver is the part of mDNS both sides use. zeroconf.Resolver is the
// one in the binary; tests supply their own.
type Resolver interface {
	Browse(ctx context.Context, service, domain string, entries chan<- *zeroconf.ServiceEntry) error
	RegisterProxy(instance, service, domain string, port int, host string, ips, text []string, ifaces []net.Interface) (Registrar, error)
}

type zeroconfResolver struct{}

func (zeroconfResolver) Browse(ctx context.Context, service, domain string, entries chan<- *zeroconf.ServiceEntry) error {
	r, err := zeroconf.NewResolver()
	if err != nil {
		return err
	}
	return r.Browse(ctx, service, domain, entries)
}

func (zeroconfResolver) RegisterProxy(instance, service, domain string, port int, host string, ips, text []string, ifaces []net.Interface) (Registrar, error) {
	return zeroconf.RegisterProxy(instance, service, domain, port, host, ips, text, ifaces)
}

// Zeroconf is the resolver the daemon uses.
var Zeroconf Resolver = zeroconfResolver{}

// Advertise announces a node on every multicast interface until stop runs,
// with Addrs in the record (AddrsFor says which). The goodbye records go
// out when stop runs or ctx ends.
func Advertise(ctx context.Context, r Resolver, in Instance, log *slog.Logger) (stop func(), err error) {
	if r == nil {
		r = Zeroconf
	}
	if log == nil {
		log = slog.Default()
	}
	ips := make([]string, len(in.Addrs))
	for i, ip := range in.Addrs {
		ips[i] = ip.String()
	}
	if len(ips) == 0 {
		return nil, errors.New("mdns advertise: no address to advertise")
	}
	srv, err := r.RegisterProxy(in.Label(), Service, Domain, in.Port, in.Host(), ips, in.TXT(), nil)
	if err != nil {
		return nil, fmt.Errorf("mdns advertise: %w", err)
	}
	log.Info("mdns: advertised", "instance", in.Label(), "service", Service, "addrs", strings.Join(ips, ","), "port", in.Port)
	// done asks for the goodbye records; stopped says they were sent, so
	// stop returning means the record is gone.
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-ctx.Done():
		case <-done:
		}
		srv.Shutdown()
	}()
	return func() {
		close(done)
		<-stopped
	}, nil
}

// Browse feeds fn every reeve instance the network shows, once per record;
// the fleet dedupes by address. Records that are not reeve, or speak another
// protocol, are logged at debug and skipped. A browse that fails or ends
// starts again after RetryDelay until ctx is done.
func Browse(ctx context.Context, r Resolver, proto string, log *slog.Logger, fn func(Instance)) error {
	if r == nil {
		r = Zeroconf
	}
	if log == nil {
		log = slog.Default()
	}
	for {
		err := browseOnce(ctx, r, proto, log, fn)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			log.Warn("mdns: browse failed; retrying", "err", err.Error())
		} else {
			log.Debug("mdns: browse ended; starting again")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(RetryDelay):
		}
	}
}

func browseOnce(ctx context.Context, r Resolver, proto string, log *slog.Logger, fn func(Instance)) error {
	entries := make(chan *zeroconf.ServiceEntry, 16)
	if err := r.Browse(ctx, Service, Domain, entries); err != nil {
		return err
	}
	for e := range entries {
		in, err := ParseTXT(e.Text, e.Instance, e.Port, PickIPv4(e.AddrIPv4), proto)
		if err != nil {
			log.Debug("mdns: not a reeve instance here", "instance", e.Instance, "err", err.Error())
			continue
		}
		fn(in)
	}
	return nil
}
