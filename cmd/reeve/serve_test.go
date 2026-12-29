package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/probe"
	"github.com/EdwardShen125/reeve/internal/wire"
)

func network(tlsMode string, trusted bool) config.Network {
	return config.Network{TLS: tlsMode, Trusted: trusted}
}

var off = network(config.TLSOff, false)

// serve refuses plaintext on anything but a loopback address literal unless
// the owner vouches for the network or TLS answers there: with network.tls
// off every listener is plaintext, so an untrusted non-loopback one is
// refused; auto and user never need network.trusted. The empty host binds
// every interface and "localhost" is resolved through the hosts file, so
// neither passes untrusted with tls off.
func TestListenAllowed(t *testing.T) {
	loopback := []string{"127.0.0.1:4747", "127.0.0.1:0", "127.0.0.1:65535", "[::1]:4747", "[::1]:1", "127.23.45.67:4747"}
	for _, listen := range loopback {
		if err := listenAllowed(listen, off); err != nil {
			t.Errorf("%q untrusted: %v", listen, err)
		}
		if err := listenAllowed(listen, network(config.TLSOff, true)); err != nil {
			t.Errorf("%q trusted: %v", listen, err)
		}
	}
	open := []string{"0.0.0.0:4747", ":4747", "[::]:4747", "10.0.0.5:4747", "192.168.1.10:4748", "mac-studio.local:4747", "localhost:4747", "localhost:9000", "LOCALHOST:4747"}
	for _, listen := range open {
		err := listenAllowed(listen, off)
		if err == nil {
			t.Errorf("%q untrusted with tls off: accepted", listen)
			continue
		}
		// The refusal names the address and says what to do instead.
		for _, want := range []string{listen, "network.tls is off", "network.trusted: true", "WireGuard, Tailscale", "TLS", "listen on 127.0.0.1"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%q: refusal %q does not mention %q", listen, err, want)
			}
		}
		// Trusted vouches for the plaintext, and TLS never needs it.
		for _, ok := range []config.Network{network(config.TLSOff, true), network(config.TLSAuto, false), network(config.TLSUser, false)} {
			if err := listenAllowed(listen, ok); err != nil {
				t.Errorf("%q %+v: %v", listen, ok, err)
			}
		}
	}
	// Not host:port is refused too, trusted or not: net.Listen would fail on
	// it anyway, but this says why.
	for _, listen := range []string{"127.0.0.1", "", "localhost"} {
		if err := listenAllowed(listen, network(config.TLSOff, true)); err == nil {
			t.Errorf("%q: accepted", listen)
		}
		if err := listenAllowed(listen, off); err == nil {
			t.Errorf("%q untrusted: accepted", listen)
		}
	}
}

// The default configuration is loopback and untrusted, so serve starts
// without being told anything; every interface in plaintext does not.
func TestDefaultConfigPassesTheListenGate(t *testing.T) {
	cfg, root, err := loadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if root == "" {
		t.Fatal("no data root resolved")
	}
	if err := listenAllowed(cfg.Listen, cfg.Network); err != nil {
		t.Fatalf("the default configuration is refused: %v", err)
	}
	cfg.Listen = ":4747"
	cfg.Network.TLS = config.TLSOff
	if err := listenAllowed(cfg.Listen, cfg.Network); err == nil {
		t.Fatal("every interfaces in plaintext on an untrusted network was allowed")
	}
}

// The listener speaks plaintext on loopback, TLS with the node's own
// certificate on an untrusted non-loopback address under auto (the file
// lands under identity/tls, the fingerprint is reported, and a client
// pinned to the node id completes the handshake while one pinned to
// another node id is refused), plaintext on a trusted network, and TLS
// with the owner's files under user.
func TestOpenListenerChoosesTheTransport(t *testing.T) {
	home := t.TempDir()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := identity.NodeID(key.Public())

	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	ln, err := openListener(cfg, home, key)
	if err != nil {
		t.Fatal(err)
	}
	if ln.transport != transportPlaintext || ln.fingerprint != "" {
		t.Fatalf("loopback: %s %q", ln.transport, ln.fingerprint)
	}
	_ = ln.Close()
	if _, err := os.Stat(identity.CertPath(home)); err == nil {
		t.Fatal("a loopback plaintext listener issued a certificate")
	}

	// Every interface, untrusted, auto: TLS with the node's certificate.
	cfg.Listen = "0.0.0.0:0"
	ln, err = openListener(cfg, home, key)
	if err != nil {
		t.Fatal(err)
	}
	if ln.transport != transportTLS || ln.fingerprint == "" {
		t.Fatalf("auto on an untrusted network: %s %q", ln.transport, ln.fingerprint)
	}
	pemBytes, err := os.ReadFile(identity.CertPath(home))
	if err != nil {
		t.Fatal(err)
	}
	// Windows reports 0666 for every file; the 0644 claim is Unix-only.
	if info, _ := os.Stat(identity.CertPath(home)); runtime.GOOS != "windows" && info.Mode().Perm() != 0o644 {
		t.Fatalf("certificate mode %v", info.Mode())
	}
	if ln.fingerprint != identity.Fingerprint(pemBytes) {
		t.Fatal("the reported fingerprint is not the file's")
	}
	if _, err := os.Stat(filepath.Join(home, "identity", "tls", "tls.key")); err == nil {
		t.Fatal("a second copy of the private key was written")
	}
	if err := handshake(ln, identity.VerifyPeer(id)); err != nil {
		t.Fatalf("pinned to the right node id: %v", err)
	}
	other := identity.NodeID(mustKey(t).Public())
	err = handshake(ln, identity.VerifyPeer(other))
	if err == nil || !strings.Contains(err.Error(), other) || !strings.Contains(err.Error(), id) {
		t.Fatalf("pinned to another node id: %v", err)
	}
	_ = ln.Close()

	// Every interface, trusted, auto: plaintext, as the overlay encrypts.
	cfg.Network.Trusted = true
	ln, err = openListener(cfg, home, key)
	if err != nil || ln.transport != transportPlaintext {
		t.Fatalf("trusted network: %v %s", err, ln.transport)
	}
	_ = ln.Close()
	// With tls off the same address is plaintext, and without trust it is
	// refused even if the gate were skipped.
	cfg.Network.TLS = config.TLSOff
	ln, err = openListener(cfg, home, key)
	if err != nil || ln.transport != transportPlaintext {
		t.Fatalf("trusted network, tls off: %v %s", err, ln.transport)
	}
	_ = ln.Close()
	cfg.Network.Trusted = false
	if _, err = openListener(cfg, home, key); err == nil || !strings.Contains(err.Error(), "refusing to listen") {
		t.Fatalf("tls off on an untrusted network: %v", err)
	}

	// user: the owner's files.
	certPEM, err := identity.IssueCert(key, []string{"box"}, nil, time.Now(), identity.CertValidity)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(home, "user.crt"), filepath.Join(home, "user.key")
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Network = config.Network{TLS: config.TLSUser, TLSCert: certPath, TLSKey: keyPath}
	cfg.Listen = "127.0.0.1:0"
	ln, err = openListener(cfg, home, key)
	if err != nil || ln.transport != transportTLS || ln.fingerprint != identity.Fingerprint(certPEM) {
		t.Fatalf("user files: %v %s %q", err, ln.transport, ln.fingerprint)
	}
	if err := handshake(ln, identity.VerifyPeer(id)); err != nil {
		t.Fatalf("the owner's certificate: %v", err)
	}
	_ = ln.Close()
	cfg.Network.TLSKey = filepath.Join(home, "missing.key")
	if _, err = openListener(cfg, home, key); err == nil {
		t.Fatal("a missing key file was accepted")
	}
}

// handshake accepts once on ln while a client dials it and completes the
// TLS handshake under verify, then closes both ends.
func handshake(ln net.Listener, verify func(tls.ConnectionState) error) error {
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = c.Read(make([]byte, 1)) // until the client closes
		_ = c.Close()
		done <- nil
	}()
	// #nosec G402 -- the verification is VerifyConnection, the pin under test.
	c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, VerifyConnection: verify})
	if err != nil {
		return err
	}
	_ = c.Close()
	return <-done
}

func mustKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// The Tailscale step: off is none; auto without a socket is none; on
// without a socket warns and still asks; a configured socket is used; the
// surfaces and the owner logins are read live.
func TestTailscaleResolverConfiguration(t *testing.T) {
	cfg := config.Default()
	if ts := tailscaleResolver(cfg, slog.New(slog.NewTextHandler(io.Discard, nil))); ts != nil {
		if identity.DefaultTailscaleSocket() != "" && identity.SocketExists(identity.DefaultTailscaleSocket()) {
			t.Log("a tailscaled socket is present on this machine; auto uses it")
		} else {
			t.Fatal("auto without a socket resolved through tailscale")
		}
	}
	cfg.Identity.Tailscale = config.TailscaleOff
	cfg.Identity.Socket = "/nonexistent/tailscaled.sock"
	if ts := tailscaleResolver(cfg, slog.Default()); ts != nil {
		t.Fatal("off resolved through tailscale")
	}
	cfg.Identity.Tailscale = config.TailscaleOn
	ts := tailscaleResolver(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if ts == nil || ts.Socket != "/nonexistent/tailscaled.sock" {
		t.Fatalf("on: %+v", ts)
	}
	cfg.Identity.Tailscale = config.TailscaleAuto
	if ts := tailscaleResolver(cfg, slog.Default()); ts != nil {
		t.Fatal("auto with a socket that is not there asked anyway")
	}
	cfg.Network.Identity.Surfaces = []string{"exec"}
	cfg.Owner.Logins = []string{"alice@example.com"}
	socket := filepath.Join(t.TempDir(), "tailscaled.sock")
	_ = os.WriteFile(socket, nil, 0o600)
	cfg.Identity.Socket = socket
	ts = tailscaleResolver(cfg, slog.Default())
	if ts == nil || len(ts.Surfaces()) != 1 || ts.OwnerLogins()[0] != "alice@example.com" {
		t.Fatalf("configured: %+v", ts)
	}
	// Read live: a change to the configuration is seen at once.
	cfg.Network.Identity.Surfaces = []string{"exec", "transfer"}
	if len(ts.Surfaces()) != 2 {
		t.Fatal("the surfaces are not read live")
	}
}

// pairedSeen is what a paired node's face saw on the request that reached
// it: the bearer and the signature the credential adds, the version header.
type pairedSeen struct {
	mu                        sync.Mutex
	auth, sig, version, query string
}

// servePaired is a paired node's TLS face: the self-signed leaf is the node
// key, so only a client pinned to its node id gets through. Every request
// is answered with status and, for 200, c.
func servePaired(t *testing.T, key ed25519.PrivateKey, status int, c wire.Card) (*httptest.Server, *pairedSeen) {
	t.Helper()
	certPEM, err := identity.IssueCert(key, nil, []net.IP{net.IPv4(127, 0, 0, 1)}, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := identity.Certificate(certPEM, key)
	if err != nil {
		t.Fatal(err)
	}
	seen := &pairedSeen{}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.mu.Lock()
		seen.auth, seen.sig, seen.version, seen.query = r.Header.Get("Authorization"), r.Header.Get("Signature"), r.Header.Get("Reeve-Protocol-Version"), r.URL.RequestURI()
		seen.mu.Unlock()
		w.Header().Set("Reeve-Protocol-Version", wire.ProtocolVersion)
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(c)
	}))
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s, seen
}

// pairedNodeCard is the full card a node would answer to a paired caller:
// built as the daemon builds it, signed with the node's key.
func pairedNodeCard(t *testing.T, key ed25519.PrivateKey, name string) wire.Card {
	t.Helper()
	c, err := card.Sign(card.Build(card.BuildInput{
		NodeID: identity.NodeID(key.Public()), Name: name,
		Facts: probe.Facts{
			OS: "windows", Arch: "amd64", Shell: "powershell", CPUModel: "cpu", Cores: 8, MemGiB: 16, Load1m: 0.25,
			Agents: []wire.AgentInfo{{Name: "codex", Version: "0.62.0", Auth: "ok"}},
		},
		Now: time.Now(),
	}), key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// pairedFetch asks a paired node for its card with the pairing credential —
// the bearer, and this node's key signing the request — and hands back the
// signed full card with the key the leaf presented, which the fleet verifies
// the card against.
func TestPairedFetchAnswersTheFullCard(t *testing.T) {
	nodeKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, ed25519.SeedSize))
	nodeID := identity.NodeID(nodeKey.Public())
	full := pairedNodeCard(t, nodeKey, "win-box")
	srv, seen := servePaired(t, nodeKey, http.StatusOK, full)
	root := t.TempDir()
	if err := identity.WritePairings(root, identity.PairingsFile{nodeID: {URL: srv.URL, Token: "the-token", Name: "win-box"}}); err != nil {
		t.Fatal(err)
	}
	_, me, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	got, pub, err := pairedFetch(root, me)(context.Background(), srv.URL, nodeID)
	if err != nil {
		t.Fatalf("pairedFetch: %v", err)
	}
	if got.Trimmed || got.Stale || got.Sig == nil || got.Sig.Value != full.Sig.Value || got.Arch != "amd64" || got.Shell != "powershell" || len(got.Agents) != 1 || got.Load.CPU1m != 0.25 {
		t.Fatalf("card = %+v, want the signed full card", got)
	}
	if len(pub) != ed25519.PublicKeySize || !pub.Equal(nodeKey.Public()) {
		t.Fatalf("the key handed back is not the leaf's: %x", pub)
	}
	seen.mu.Lock()
	defer seen.mu.Unlock()
	if seen.auth != "Bearer the-token" || seen.sig == "" || seen.version != wire.ProtocolVersion || seen.query != "/v1/card" {
		t.Fatalf("the request did not carry the credential: auth=%q sig=%d chars version=%q uri=%q", seen.auth, len(seen.sig), seen.version, seen.query)
	}
}

// What keeps pairedFetch from an answer is an error naming the cause — the
// fleet then fetches the trimmed card instead: a plaintext pairing (no leaf
// to verify the card against), no pairing for the node asked for, a leaf
// that is not the pairing's node, and a daemon that answers another status.
func TestPairedFetchNamesWhatWentWrong(t *testing.T) {
	nodeKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, ed25519.SeedSize))
	nodeID := identity.NodeID(nodeKey.Public())
	full := pairedNodeCard(t, nodeKey, "win-box")
	srv, _ := servePaired(t, nodeKey, http.StatusOK, full)
	refusing, _ := servePaired(t, nodeKey, http.StatusForbidden, wire.Card{})
	otherKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x22}, ed25519.SeedSize))
	stranger, _ := servePaired(t, otherKey, http.StatusOK, full)
	_, me, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		what     string
		pairings identity.PairingsFile
		nodeID   string
		want     string
	}{
		{what: "a plaintext pairing", pairings: identity.PairingsFile{nodeID: {URL: "http://127.0.0.1:1", Token: "t"}}, nodeID: nodeID, want: "https"},
		{what: "no pairing for the node", pairings: identity.PairingsFile{nodeID: {URL: srv.URL, Token: "t"}}, nodeID: "ed19:9999999999999999", want: "no pairing"},
		{what: "a leaf that is not the pairing's node", pairings: identity.PairingsFile{nodeID: {URL: stranger.URL, Token: "t"}}, nodeID: nodeID, want: ""},
		{what: "another status", pairings: identity.PairingsFile{nodeID: {URL: refusing.URL, Token: "t"}}, nodeID: nodeID, want: "status 403"},
	} {
		root := t.TempDir()
		if err := identity.WritePairings(root, tc.pairings); err != nil {
			t.Fatal(err)
		}
		got, pub, err := pairedFetch(root, me)(context.Background(), tc.pairings[nodeID].URL, tc.nodeID)
		if err == nil {
			t.Errorf("%s: no error: %+v", tc.what, got)
			continue
		}
		if got.NodeID != "" || pub != nil {
			t.Errorf("%s: a failed fetch handed back a card or a key: %+v %x", tc.what, got, pub)
		}
		if tc.want != "" && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to say %q", tc.what, err, tc.want)
		}
	}
	// An unreadable pairings file is an error too, never "no pairing".
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Dir(identity.PairingsPath(root)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(identity.PairingsPath(root), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pairedFetch(root, me)(context.Background(), srv.URL, nodeID); err == nil || !strings.Contains(err.Error(), "pairings") {
		t.Fatalf("a damaged pairings file: %v, want an error naming it", err)
	}
}
