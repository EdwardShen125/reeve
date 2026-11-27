package config

import (
	"strings"
	"testing"
)

// loadNetwork reads reeve.yaml from a temp data root.
func loadNetwork(t *testing.T, body string) (*Config, error) {
	t.Helper()
	return Load(write(t, body))
}

// The defaults: tls auto, no files, no network-identity grant, tailscale
// auto with the platform's default socket (none named).
func TestNetworkDefaults(t *testing.T) {
	c, err := loadNetwork(t, "node: { name: box }\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Network.Trusted || c.Network.TLS != TLSAuto || c.Network.TLSCert != "" || c.Network.TLSKey != "" {
		t.Errorf("network defaults %+v", c.Network)
	}
	if len(c.Network.Identity.Surfaces) != 0 {
		t.Errorf("network.identity.surfaces default %v", c.Network.Identity.Surfaces)
	}
	if c.Identity.Tailscale != TailscaleAuto || c.Identity.Socket != "" {
		t.Errorf("identity defaults %+v", c.Identity)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("the defaults do not validate: %v", err)
	}
}

// network.tls is the mode alone or the mapping with the mode and the
// files; network.identity.surfaces and identity.tailscale.socket parse.
func TestNetworkTLSForms(t *testing.T) {
	for _, mode := range []string{TLSAuto, TLSOff} {
		c, err := loadNetwork(t, "network:\n  tls: "+mode+"\n")
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if c.Network.TLS != mode || c.Network.TLSCert != "" || c.Network.TLSKey != "" {
			t.Fatalf("%s: %+v", mode, c.Network)
		}
	}
	c, err := loadNetwork(t, strings.Join([]string{
		"network:",
		"  trusted: true",
		"  tls:",
		"    mode: user",
		"    cert: home://reeve/config/tls.crt",
		"    key: home://reeve/config/tls.key",
		"  identity:",
		"    surfaces: [exec, transfer]",
		"identity:",
		"  tailscale: on",
		"  socket: /var/run/tailscaled.sock",
		"",
	}, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Network.Trusted || c.Network.TLS != TLSUser || c.Network.TLSCert != "home://reeve/config/tls.crt" || c.Network.TLSKey != "home://reeve/config/tls.key" {
		t.Fatalf("mapping form %+v", c.Network)
	}
	if strings.Join(c.Network.Identity.Surfaces, ",") != "exec,transfer" {
		t.Fatalf("surfaces %v", c.Network.Identity.Surfaces)
	}
	if c.Identity.Tailscale != TailscaleOn || c.Identity.Socket != "/var/run/tailscaled.sock" {
		t.Fatalf("identity %+v", c.Identity)
	}
	// trusted alone leaves tls at its default.
	c, err = loadNetwork(t, "network:\n  trusted: true\n")
	if err != nil || c.Network.TLS != TLSAuto {
		t.Fatalf("trusted alone: %+v %v", c.Network, err)
	}
	// A mapping with the mode alone is the scalar form.
	c, err = loadNetwork(t, "network:\n  tls: { mode: off }\n")
	if err != nil || c.Network.TLS != TLSOff {
		t.Fatalf("mode alone: %+v %v", c.Network, err)
	}
}

// An unknown mode, a cert without a key, files under a mode that ignores
// them, user without files, a mapping with no mode, an unknown key under
// network.tls and under network, and a surface that is not one are startup
// errors, each naming the key.
func TestNetworkRefusals(t *testing.T) {
	cases := []struct {
		body string
		want string
	}{
		{"network:\n  tls: maybe\n", `network.tls: "maybe" is not one of auto, off, user`},
		{"network:\n  tls: 3\n", "network.tls is auto, off or user"},
		{"network:\n  tls: { mode: user, cert: a.crt }\n", "cert and key go together"},
		{"network:\n  tls: { mode: user, key: a.key }\n", "cert and key go together"},
		{"network:\n  tls: { mode: auto, cert: a.crt, key: a.key }\n", "cert and key apply to mode user"},
		{"network:\n  tls: user\n", "mode user needs network.tls.cert and network.tls.key"},
		{"network:\n  tls: { cert: a.crt, key: a.key }\n", "names its mode"},
		{"network:\n  tls: { mode: user, certificate: a.crt }\n", `network.tls has no key "certificate"`},
		{"network:\n  tls: [auto]\n", "a mode or a mapping"},
		{"network:\n  trust: true\n", "trust"},
		{"network:\n  identity:\n    surfaces: [shell]\n", `network.identity.surfaces: "shell" is not a surface`},
		{"network:\n  identity:\n    grants: [exec]\n", "grants"},
		{"identity:\n  tailscale: maybe\n", `identity.tailscale: "maybe" is not one of auto, on, off`},
	}
	for _, tc := range cases {
		_, err := loadNetwork(t, tc.body)
		if err == nil {
			t.Errorf("%q: accepted", tc.body)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: error %q does not mention %q", tc.body, err, tc.want)
		}
	}
}

// A network that is not trusted and tls off is the one combination serve
// refuses to listen on beyond loopback; auto and user never need trusted.
// (The listener decision itself is tested in cmd/reeve.)
func TestNetworkPlaintextNeedsTrusted(t *testing.T) {
	c := Default()
	if c.Network.TLS != TLSAuto || c.Network.Trusted {
		t.Fatalf("defaults %+v", c.Network)
	}
	c.Network.TLS = TLSOff
	if err := c.Validate(); err != nil {
		t.Fatalf("tls off is a valid configuration (the listener gate decides): %v", err)
	}
}
