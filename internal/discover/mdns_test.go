package discover

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/grandcat/zeroconf"
)

func TestInstanceRecord(t *testing.T) {
	cases := []struct {
		name string
		in   Instance
		want []string // TXT
		lbl  string
		host string
	}{
		{
			"plain",
			Instance{Name: "mac-studio", NodeID: "ed19:0123456789abcdef", Proto: "1", Ver: "0.9.1", Port: 4747},
			[]string{"node=ed19:0123456789abcdef", "proto=1", "name=mac-studio", "ver=0.9.1"},
			"mac-studio-012345", "mac-studio-012345.reeve.local.",
		},
		{
			"folds what a label cannot carry",
			Instance{Name: "win 11.pro", NodeID: "ed19:0123456789abcdef", Proto: "1", Port: 4747},
			[]string{"node=ed19:0123456789abcdef", "proto=1", "name=win 11.pro", "ver="},
			"win-11-pro-012345", "win-11-pro-012345.reeve.local.",
		},
		{
			"empty name is the node id",
			Instance{NodeID: "ed19:0123456789abcdef", Proto: "1", Port: 4747},
			[]string{"node=ed19:0123456789abcdef", "proto=1", "name=", "ver="},
			"0123456789abcdef", "0123456789abcdef.reeve.local.",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.in.TXT(); strings.Join(got, "|") != strings.Join(tc.want, "|") {
				t.Fatalf("TXT() = %v, want %v", got, tc.want)
			}
			if got := tc.in.Label(); got != tc.lbl {
				t.Fatalf("Label() = %q, want %q", got, tc.lbl)
			}
			if got := tc.in.Host(); got != tc.host {
				t.Fatalf("Host() = %q, want %q", got, tc.host)
			}
		})
	}
	// Two nodes with one name get labels that differ where the name does.
	a := Instance{Name: "mac-studio", NodeID: "ed19:0123456789abcdef"}
	b := Instance{Name: "mac-studio", NodeID: "ed19:fedcba9876543210"}
	if a.Label() == b.Label() {
		t.Fatalf("two same-named nodes share the label %q", a.Label())
	}
	if got := (Instance{Name: "x", NodeID: "ed19:0123456789abcdef", Addr: net.IPv4(192, 168, 1, 20), Port: 4747}).Peer(); got != "https://192.168.1.20:4747" {
		t.Fatalf("Peer() = %q", got)
	}
	if got := Printable("a\x1b[2Jb\x00"); got != "a [2Jb " {
		t.Fatalf("Printable() = %q", got)
	}
}

func TestParseTXT(t *testing.T) {
	good := []string{"node=ed19:0123456789abcdef", "proto=7", "name=mac-studio", "ver=0.9.1"}
	lan := net.IPv4(192, 168, 1, 20)
	cases := []struct {
		name   string
		text   []string
		port   int
		ip     net.IP
		want   string // name
		wantEr string
	}{
		{"a reeve record", good, 4747, lan, "mac-studio", ""},
		{"no name falls back to the instance", []string{"node=ed19:0123456789abcdef", "proto=7"}, 4747, lan, "fallback", ""},
		{"no node id", []string{"proto=7", "name=x"}, 4747, lan, "", "node id"},
		{"malformed node id", []string{"node=ed19:XYZ", "proto=7"}, 4747, lan, "", "node id"},
		{"another protocol", []string{"node=ed19:0123456789abcdef", "proto=8"}, 4747, lan, "", "protocol"},
		{"no address", good, 4747, nil, "", "no IPv4"},
		{"v6 only", good, 4747, net.ParseIP("fe80::1"), "", "no IPv4"},
		{"loopback", good, 4747, net.IPv4(127, 0, 0, 1), "", "not one another machine"},
		{"no port", good, 0, lan, "", "port"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in, err := ParseTXT(tc.text, "fallback", tc.port, tc.ip, "7")
			if tc.wantEr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantEr) {
					t.Fatalf("err = %v, want it to mention %q", err, tc.wantEr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			wantVer := "0.9.1"
			if !strings.Contains(strings.Join(tc.text, "|"), "ver=") {
				wantVer = ""
			}
			if in.Name != tc.want || in.Addr.String() != "192.168.1.20" || in.Port != 4747 || in.Proto != "7" || in.Ver != wantVer {
				t.Fatalf("got %+v", in)
			}
		})
	}
	in, err := ParseTXT([]string{"node=ed19:0123456789abcdef", "proto=7", "ver=$(rm -rf)"}, "x", 4747, lan, "7")
	if err != nil || in.Ver != "" {
		t.Fatalf("a ver that is not a version: %+v %v", in, err)
	}
}

func TestPickIPv4(t *testing.T) {
	pub, priv, v6 := net.IPv4(8, 8, 8, 8), net.IPv4(10, 1, 2, 3), net.ParseIP("fe80::1")
	if got := PickIPv4([]net.IP{pub, v6, priv}); !got.Equal(priv) {
		t.Fatalf("private before public: got %v", got)
	}
	if got := PickIPv4([]net.IP{pub, net.IPv4(1, 1, 1, 1)}); !got.Equal(pub) {
		t.Fatalf("first when no private: got %v", got)
	}
	if got := PickIPv4([]net.IP{v6}); got != nil {
		t.Fatalf("v6 only: got %v", got)
	}
	if got := PickIPv4(nil); got != nil {
		t.Fatalf("none: got %v", got)
	}
}

// fakeResolver stands in for the multicast socket: what the advertiser
// asked for, and the records a browser sees; the first failN registrations
// fail, and browseErr makes every browse fail.
type fakeResolver struct {
	mu        sync.Mutex
	register  []*registered
	browses   int
	failN     int
	browseErr error
	// records is closed after they are delivered, as zeroconf does when
	// its socket fails.
	records []*zeroconf.ServiceEntry
}

type registered struct {
	instance, host string
	port           int
	ips, text      []string
	shutdown       bool
}

func (f *fakeResolver) Browse(ctx context.Context, _, _ string, entries chan<- *zeroconf.ServiceEntry) error {
	f.mu.Lock()
	f.browses++
	recs, berr := f.records, f.browseErr
	f.mu.Unlock()
	if berr != nil {
		return berr
	}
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

func (f *fakeResolver) RegisterProxy(instance, _, _ string, port int, host string, ips, text []string, _ []net.Interface) (Advertisement, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.register = append(f.register, &registered{instance: instance, host: host, port: port, ips: ips, text: text})
	if len(f.register) <= f.failN {
		return nil, errors.New("no multicast interface")
	}
	reg := f.register[len(f.register)-1]
	return shutdownFunc{func() { f.mu.Lock(); reg.shutdown = true; f.mu.Unlock() }}, nil
}

type shutdownFunc struct{ fn func() }

func (s shutdownFunc) Shutdown() { s.fn() }

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func logging(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// fastRetries shortens the retry waits for one test.
func fastRetries(t *testing.T) {
	t.Helper()
	prev := RetryDelay
	RetryDelay = 20 * time.Millisecond
	t.Cleanup(func() { RetryDelay = prev })
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s did not happen", what)
}

func TestAdvertise(t *testing.T) {
	f := &fakeResolver{}
	in := Instance{Name: "mac-studio", NodeID: "ed19:0123456789abcdef", Proto: "7", Ver: "0.9.1", Addrs: []net.IP{net.IPv4(192, 168, 1, 20)}, Port: 4747}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- Advertise(ctx, f, in, quiet()) }()
	waitFor(t, "the registration", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return len(f.register) == 1 })
	f.mu.Lock()
	r := f.register[0]
	f.mu.Unlock()
	if r.instance != "mac-studio-012345" || r.host != "mac-studio-012345.reeve.local." || r.port != 4747 ||
		strings.Join(r.ips, ",") != "192.168.1.20" || strings.Join(r.text, "|") != strings.Join(in.TXT(), "|") {
		t.Fatalf("registered %+v", r)
	}
	cancel()
	if err := <-errc; err != context.Canceled {
		t.Fatalf("Advertise returned %v", err)
	}
	if !r.shutdown {
		t.Fatal("the goodbye records were not sent")
	}
	// No address: an error at once, nothing registered.
	if err := Advertise(ctx, f, Instance{Name: "x", NodeID: "ed19:0123456789abcdef"}, quiet()); err == nil {
		t.Fatal("advertised without an address")
	}
}

// An interface that is not up at start is retried, with one warning.
func TestAdvertiseRetriesUntilTheInterfaceIsUp(t *testing.T) {
	fastRetries(t)
	buf := &bytes.Buffer{}
	f := &fakeResolver{failN: 2}
	in := Instance{Name: "mac-studio", NodeID: "ed19:0123456789abcdef", Proto: "7", Addrs: []net.IP{net.IPv4(192, 168, 1, 20)}, Port: 4747}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- Advertise(ctx, f, in, logging(buf)) }()
	waitFor(t, "the registration after retries", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return len(f.register) == 3 })
	cancel()
	<-errc
	if n := strings.Count(buf.String(), "not advertised; retrying"); n != 1 {
		t.Fatalf("warnings = %d, want one:\n%s", n, buf)
	}
	if n := strings.Count(buf.String(), "still not advertised"); n != 1 {
		t.Fatalf("debug lines = %d, want one:\n%s", n, buf)
	}
	if !strings.Contains(buf.String(), "advertised after retrying") {
		t.Fatalf("no line says the advertisement landed:\n%s", buf)
	}
}

func TestAddrsFor(t *testing.T) {
	if got := AddrsFor("127.0.0.1"); got != nil {
		t.Fatalf("loopback advertised: %v", got)
	}
	if got := AddrsFor("::1"); got != nil {
		t.Fatalf("v6 loopback advertised: %v", got)
	}
	if got := AddrsFor("192.168.1.20"); len(got) != 1 || !got[0].Equal(net.IPv4(192, 168, 1, 20)) {
		t.Fatalf("unicast: %v", got)
	}
	if got := AddrsFor("not-an-ip"); got != nil {
		t.Fatalf("not an ip: %v", got)
	}
	for _, ip := range AddrsFor("0.0.0.0") {
		if ip.To4() == nil || !ip.IsPrivate() {
			t.Fatalf("wildcard gave %v, want private IPv4 only", ip)
		}
	}
}

func TestBrowse(t *testing.T) {
	lan := net.IPv4(192, 168, 1, 20)
	f := &fakeResolver{records: []*zeroconf.ServiceEntry{
		{ServiceRecord: *zeroconf.NewServiceRecord("printer", "_ipp._tcp", "local."), Text: []string{"paper=A4"}},
		{
			ServiceRecord: *zeroconf.NewServiceRecord("mac-studio", Service, "local."), Port: 4747, AddrIPv4: []net.IP{lan},
			Text: []string{"node=ed19:0123456789abcdef", "proto=7", "name=mac-studio", "ver=0.9.1"},
		},
		{
			ServiceRecord: *zeroconf.NewServiceRecord("old", Service, "local."), Port: 4747, AddrIPv4: []net.IP{lan},
			Text: []string{"node=ed19:0123456789abcdee", "proto=6"},
		},
		{
			ServiceRecord: *zeroconf.NewServiceRecord("noaddr", Service, "local."), Port: 4747,
			Text: []string{"node=ed19:0123456789abcdef", "proto=7"},
		},
	}}
	var got []Instance
	var mu sync.Mutex
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		errc <- Browse(ctx, f, "7", quiet(), func(in Instance) {
			mu.Lock()
			got = append(got, in)
			mu.Unlock()
		})
	}()
	waitFor(t, "the record", func() bool { mu.Lock(); defer mu.Unlock(); return len(got) > 0 })
	cancel()
	if err := <-errc; err != context.Canceled {
		t.Fatalf("Browse returned %v, want the context's error", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].Name != "mac-studio" || got[0].Peer() != "https://192.168.1.20:4747" {
		t.Fatalf("got %+v, want the one reeve record", got)
	}
}

// A machine without a multicast interface warns once, then stays quiet.
func TestBrowseWarnsOnce(t *testing.T) {
	fastRetries(t)
	buf := &bytes.Buffer{}
	f := &fakeResolver{browseErr: errors.New("failed to join any of these interfaces")}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- Browse(ctx, f, "7", logging(buf), func(Instance) {}) }()
	waitFor(t, "three attempts", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.browses >= 3 })
	cancel()
	if err := <-errc; err != context.Canceled {
		t.Fatalf("Browse returned %v", err)
	}
	if n := strings.Count(buf.String(), "level=WARN"); n != 1 {
		t.Fatalf("warnings = %d, want one:\n%s", n, buf)
	}
	if n := strings.Count(buf.String(), "still failing"); n < 1 {
		t.Fatalf("no debug line for the later failures:\n%s", buf)
	}
}
