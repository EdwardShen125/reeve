package config

import (
	"strings"
	"testing"
	"time"
)

// policy.pairing.pendingTTL defaults to 1h, takes a Go duration, and a
// value below 1m is a startup error (PROTOCOL section 15).
func TestPendingTTLDefaultAndFloor(t *testing.T) {
	if got := Default().Policy.Pairing.PendingTTL; time.Duration(got) != time.Hour {
		t.Fatalf("default %s", time.Duration(got))
	}
	c, err := Load(write(t, "policy:\n  pairing:\n    pendingTTL: 90s\n"))
	if err != nil || time.Duration(c.Policy.Pairing.PendingTTL) != 90*time.Second {
		t.Fatalf("90s: %+v %v", c, err)
	}
	c, err = Load(write(t, "policy:\n  pairing:\n    pendingTTL: 1h30m\n"))
	if err != nil || time.Duration(c.Policy.Pairing.PendingTTL) != 90*time.Minute {
		t.Fatalf("1h30m: %+v %v", c, err)
	}
	for _, bad := range []string{"30s", "1ms", "0s", "-1h", "3600", "1hgarbage"} {
		_, err := Load(write(t, "policy:\n  pairing:\n    pendingTTL: "+bad+"\n"))
		if err != nil && (strings.Contains(err.Error(), "pendingTTL") || strings.Contains(err.Error(), "duration")) {
			continue
		}
		t.Errorf("accepted %q (%v)", bad, err)
	}
	// 1m is the floor itself and passes.
	if _, err := Load(write(t, "policy:\n  pairing:\n    pendingTTL: 1m\n")); err != nil {
		t.Fatalf("1m: %v", err)
	}
	// Strict decoding: an unknown key under pairing is refused.
	if _, err := Load(write(t, "policy:\n  pairing:\n    ttl: 1h\n")); err == nil || !strings.Contains(err.Error(), "ttl") {
		t.Fatalf("unknown key under pairing: %v", err)
	}
}

// owner.nodes lists node ids; a malformed id is refused.
func TestOwnerNodes(t *testing.T) {
	if got := Default().Owner.Nodes; len(got) != 0 {
		t.Fatalf("default owner.nodes %v", got)
	}
	c, err := Load(write(t, "owner:\n  nodes: [ed19:0123456789abcdef, \"ed19:fedcba9876543210\"]\n"))
	if err != nil || len(c.Owner.Nodes) != 2 || c.Owner.Nodes[1] != "ed19:fedcba9876543210" {
		t.Fatalf("owner.nodes: %+v %v", c, err)
	}
	for _, bad := range []string{"ed19:0123456789ABCDEF", "ed19:0123", "ed19:", "0123456789abcdef", "ed19:0123456789abcdeg", "ed19:0123456789abcdef0"} {
		if _, err := Load(write(t, "owner:\n  nodes: ["+bad+"]\n")); err == nil || !strings.Contains(err.Error(), "owner.nodes") {
			t.Errorf("accepted %q (%v)", bad, err)
		}
	}
	// owner.logins is untouched: a login is not a node id.
	if _, err := Load(write(t, "owner:\n  logins: [alice@example.com]\n")); err != nil {
		t.Fatalf("logins: %v", err)
	}
}
