package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/daemon"
	"github.com/EdwardShen125/reeve/internal/discover"
	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/wire"
	"github.com/grandcat/zeroconf"
)

// fakeMDNS is the multicast socket for a test: what was advertised, and
// what a browse sees.
type fakeMDNS struct {
	mu       sync.Mutex
	register []*zeroconf.ServiceEntry // instance, host, port, text as registered
	ips      [][]string
	stopped  int
	records  []*zeroconf.ServiceEntry
}

func (f *fakeMDNS) Browse(ctx context.Context, _, _ string, entries chan<- *zeroconf.ServiceEntry) error {
	f.mu.Lock()
	recs := f.records
	f.mu.Unlock()
	go func() {
		defer close(entries)
		for _, r := range recs {
			select {
			case entries <- r:
			case <-ctx.Done():
				return
			}
		}
	}()
	return nil
}

func (f *fakeMDNS) RegisterProxy(instance, _, _ string, port int, host string, ips, text []string, _ []net.Interface) (discover.Advertisement, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e := zeroconf.NewServiceEntry(instance, discover.Service, "local.")
	e.Port, e.HostName, e.Text = port, host, append([]string(nil), text...)
	f.register = append(f.register, e)
	f.ips = append(f.ips, append([]string(nil), ips...))
	return stopFunc{&f.stopped, &f.mu}, nil
}

type stopFunc struct {
	n  *int
	mu *sync.Mutex
}

func (s stopFunc) Shutdown() { s.mu.Lock(); *s.n++; s.mu.Unlock() }

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

const selfID = "ed19:0000000000000001"

// record is what a browser sees from a node: SRV, TXT and A in one packet.
func record(name, node string, ip net.IP) *zeroconf.ServiceEntry {
	in := discover.Instance{Name: name, NodeID: node, Proto: wire.ProtocolVersion, Ver: "0.0.0-test", Addrs: []net.IP{ip}, Port: 4747}
	s := zeroconf.NewServiceEntry(in.Label(), discover.Service, "local.")
	s.Port, s.AddrIPv4, s.Text = 4747, []net.IP{ip}, in.TXT()
	return s
}

// run is mdnsRun with the listener's facts filled in and f as the socket.
func run(t *testing.T, ctx context.Context, cfg *config.Config, addr string, secure bool, peers *fleet.Fleet, f *fakeMDNS, log *slog.Logger) {
	t.Helper()
	prev := mdnsResolver
	mdnsResolver = f
	t.Cleanup(func() { mdnsResolver = prev })
	mdnsRun(ctx, mdnsOptions{cfg: cfg, self: selfID, peers: peers, log: log, addr: addr, secure: secure})
}

func TestMDNSRunAdvertisesWhenOthersCanReachIt(t *testing.T) {
	f := &fakeMDNS{}
	cfg := config.Default()
	cfg.Node.Name = "mac-studio"
	cfg.Listen = "192.168.1.20:4747"
	peers := fleet.New(fleet.Options{Self: selfID, SelfName: "mac-studio", Log: quietLog()})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	run(t, ctx, cfg, cfg.Listen, true, peers, f, quietLog())

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		n := len(f.register)
		f.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.mu.Lock()
	reg, ips := f.register, f.ips
	f.mu.Unlock()
	if len(reg) != 1 {
		t.Fatalf("registered %d times, want once", len(reg))
	}
	// The instance label carries the node id's first digits, so two
	// machines with one name do not collide on the wire.
	if reg[0].Instance != "mac-studio-000000" || reg[0].Port != 4747 || reg[0].HostName != "mac-studio-000000.reeve.local." ||
		strings.Join(ips[0], ",") != "192.168.1.20" ||
		strings.Join(reg[0].Text, "|") != "node="+selfID+"|proto="+wire.ProtocolVersion+"|name=mac-studio|ver=0.0.0-dev" {
		t.Fatalf("advertised %+v %v %v", reg[0], ips, reg[0].Text)
	}
	// What the browse sees: another node is added, this node's own
	// announcement (multicast loops back) is not.
	other := "ed19:0a0b0c0d0e0f1011"
	f.mu.Lock()
	f.records = []*zeroconf.ServiceEntry{record("laptop", other, net.IPv4(192, 168, 1, 30)), record("mac-studio", selfID, net.IPv4(192, 168, 1, 20))}
	f.mu.Unlock()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if p := peers.Peers(); len(p) == 1 && p[0] == "https://192.168.1.30:4747" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if p := peers.Peers(); len(p) != 1 || p[0] != "https://192.168.1.30:4747" {
		t.Fatalf("peers = %v", p)
	}
	cancel()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		n := f.stopped
		f.mu.Unlock()
		if n == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the advertisement outlived its context")
}

func TestMDNSRunStaysQuietOnLoopbackAndWhenOff(t *testing.T) {
	f := &fakeMDNS{}
	cfg := config.Default()
	cfg.Node.Name = "mac-studio"
	peers := fleet.New(fleet.Options{Self: selfID, SelfName: "mac-studio", Log: quietLog()})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	run(t, ctx, cfg, "127.0.0.1:4747", true, peers, f, quietLog())
	time.Sleep(50 * time.Millisecond)
	f.mu.Lock()
	n := len(f.register)
	f.mu.Unlock()
	if n != 0 {
		t.Fatalf("a loopback listener was advertised %d times", n)
	}
	// A plaintext listener on a trusted network is not advertised: a
	// record is a promise of TLS.
	run(t, ctx, cfg, "192.168.1.20:4747", false, peers, f, quietLog())
	time.Sleep(50 * time.Millisecond)
	f.mu.Lock()
	n = len(f.register)
	f.mu.Unlock()
	if n != 0 {
		t.Fatalf("a plaintext listener was advertised %d times", n)
	}
	cfg.Discovery.MDNS = false
	run(t, ctx, cfg, "192.168.1.20:4747", true, peers, f, quietLog())
	time.Sleep(50 * time.Millisecond)
	f.mu.Lock()
	n = len(f.register)
	f.mu.Unlock()
	if n != 0 {
		t.Fatalf("advertised with discovery.mdns off")
	}
}

// startDaemonWithFleet is startDaemon with a fleet attached.
func startDaemonWithFleet(t *testing.T, fl *fleet.Fleet) string {
	t.Helper()
	home := t.TempDir()
	if runtime.GOOS != "windows" {
		var err error
		if home, err = os.MkdirTemp("/tmp", "reeve-cmd-"); err != nil { // short: unix socket path cap
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(home) })
	}
	ln, err := control.Listen(home)
	if err != nil {
		t.Fatal(err)
	}
	srv := daemon.New(daemon.Options{
		Config:       config.Default(),
		Card:         card.Build(card.BuildInput{NodeID: "ed19:9c1a7f04", Name: "win11-pro", Now: time.Now().UTC()}),
		Version:      "0.0.0-test",
		Methods:      methods,
		Capabilities: capabilities,
		Resolver:     identity.Chain{},
		Fleet:        fl,
		Log:          quietLog(),
	})
	httpSrv := daemon.NewHTTPServer(srv.ControlHandler())
	go func() { _ = httpSrv.Serve(ln) }()
	t.Cleanup(func() { _ = httpSrv.Close() })
	return home
}

// A --to that names a node the daemon found is resolved through the daemon,
// over the control endpoint, and the https target is pinned to the node id
// its card carried.
func TestPairRequestResolvesANameThroughTheDaemon(t *testing.T) {
	now := time.Now().UTC()
	peer := card.Build(card.BuildInput{NodeID: "ed19:0a0b0c0d0e0f1011", Name: "mac-studio", Now: now})
	v := card.StrangerView(peer)
	fl := fleet.New(fleet.Options{})
	if err := fl.Put("https://10.0.0.5:4747", wire.Card{Schema: v.Schema, NodeID: v.NodeID, Name: v.Name, OS: v.OS, Presence: v.Presence, Trimmed: v.Trimmed}, now); err != nil {
		t.Fatal(err)
	}
	home := startDaemonWithFleet(t, fl)
	var out, errOut bytes.Buffer
	root := newRootCmd(&out)
	root.SetErr(&errOut)
	root.SetArgs([]string{"pair", "request", "--to", "mac-studio", "--home", home, "--no-wait"})
	err := root.ExecuteContext(context.Background())
	if err == nil || !strings.Contains(err.Error(), "10.0.0.5:4747") {
		t.Fatalf("the request did not go to the resolved address: %v\n%s%s", err, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "--to mac-studio: mac-studio at https://10.0.0.5:4747\n") {
		t.Fatalf("stderr lacks the resolution line:\n%s", errOut.String())
	}
	// An unknown name says so and where to look.
	out.Reset()
	errOut.Reset()
	root = newRootCmd(&out)
	root.SetErr(&errOut)
	root.SetArgs([]string{"pair", "request", "--to", "nobody", "--home", home})
	err = root.ExecuteContext(context.Background())
	if err == nil || !strings.Contains(err.Error(), "knows no node by that name") {
		t.Fatalf("unknown name: %v", err)
	}
}

// A --to that names two cached nodes is refused with both addresses, and
// the node id is the way out.
func TestPairRequestRefusesAnAmbiguousName(t *testing.T) {
	now := time.Now().UTC()
	fl := fleet.New(fleet.Options{})
	for addr, id := range map[string]string{"https://10.0.0.5:4747": "ed19:0a0b0c0d0e0f1011", "https://10.0.0.6:4747": "ed19:0a0b0c0d0e0f1022"} {
		peer := card.Build(card.BuildInput{NodeID: id, Name: "mac-studio", Now: now})
		v := card.StrangerView(peer)
		if err := fl.Put(addr, wire.Card{Schema: v.Schema, NodeID: v.NodeID, Name: v.Name, OS: v.OS, Presence: v.Presence, Trimmed: v.Trimmed}, now); err != nil {
			t.Fatal(err)
		}
	}
	home := startDaemonWithFleet(t, fl)
	var out, errOut bytes.Buffer
	root := newRootCmd(&out)
	root.SetErr(&errOut)
	root.SetArgs([]string{"pair", "request", "--to", "mac-studio", "--home", home, "--no-wait"})
	err := root.ExecuteContext(context.Background())
	if err == nil || !strings.Contains(err.Error(), "more than one node") || !strings.Contains(err.Error(), "10.0.0.6") {
		t.Fatalf("an ambiguous name was not refused with both: %v\n%s%s", err, out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	root = newRootCmd(&out)
	root.SetErr(&errOut)
	root.SetArgs([]string{"pair", "request", "--to", "ed19:0a0b0c0d0e0f1022", "--home", home, "--no-wait"})
	err = root.ExecuteContext(context.Background())
	if err == nil || !strings.Contains(err.Error(), "10.0.0.6:4747") {
		t.Fatalf("the node id did not resolve: %v\n%s%s", err, out.String(), errOut.String())
	}
}
