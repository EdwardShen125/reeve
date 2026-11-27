package main

import (
	"strings"
	"testing"
)

// serve refuses plaintext on anything but a loopback address literal unless
// the owner vouches for the network: TLS arrives in M2. The empty host binds
// every interface and "localhost" is resolved through the hosts file, so
// neither passes untrusted.
func TestListenAllowed(t *testing.T) {
	loopback := []string{"127.0.0.1:4747", "127.0.0.1:0", "127.0.0.1:65535", "[::1]:4747", "[::1]:1", "127.23.45.67:4747"}
	for _, listen := range loopback {
		if err := listenAllowed(listen, false); err != nil {
			t.Errorf("%q untrusted: %v", listen, err)
		}
		if err := listenAllowed(listen, true); err != nil {
			t.Errorf("%q trusted: %v", listen, err)
		}
	}
	open := []string{"0.0.0.0:4747", ":4747", "[::]:4747", "10.0.0.5:4747", "192.168.1.10:4748", "mac-studio.local:4747", "localhost:4747", "localhost:9000", "LOCALHOST:4747"}
	for _, listen := range open {
		err := listenAllowed(listen, false)
		if err == nil {
			t.Errorf("%q untrusted: accepted", listen)
			continue
		}
		// The refusal names the address and says what to do instead.
		for _, want := range []string{listen, "TLS arrives in M2", "network.trusted: true", "WireGuard, Tailscale", "listen on 127.0.0.1"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%q: refusal %q does not mention %q", listen, err, want)
			}
		}
		if err := listenAllowed(listen, true); err != nil {
			t.Errorf("%q trusted: %v", listen, err)
		}
	}
	// Not host:port is refused too, trusted or not: net.Listen would fail on
	// it anyway, but this says why.
	for _, listen := range []string{"127.0.0.1", "", "localhost"} {
		if err := listenAllowed(listen, true); err == nil {
			t.Errorf("%q: accepted", listen)
		}
		if err := listenAllowed(listen, false); err == nil {
			t.Errorf("%q untrusted: accepted", listen)
		}
	}
}

// The default configuration is loopback and untrusted, so serve starts
// without being told anything; the old default of every interface does not.
func TestDefaultConfigPassesTheListenGate(t *testing.T) {
	cfg, root, err := loadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if root == "" {
		t.Fatal("no data root resolved")
	}
	if err := listenAllowed(cfg.Listen, cfg.Network.Trusted); err != nil {
		t.Fatalf("the default configuration is refused: %v", err)
	}
	cfg.Listen = ":4747"
	if err := listenAllowed(cfg.Listen, cfg.Network.Trusted); err == nil {
		t.Fatal("every interface in plaintext on an untrusted network was allowed")
	}
}
