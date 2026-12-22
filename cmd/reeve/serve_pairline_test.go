package main

import (
	"net"
	"strings"
	"testing"
)

// The pair line `reeve serve` prints is what another machine pastes into
// `reeve pair join`: over TLS the node id rides after `#`; a loopback
// listener has no line; a plaintext one has no pin.
func TestPairLineNamesTheJoin(t *testing.T) {
	wild := &net.TCPAddr{IP: net.IPv4zero, Port: 4747}
	got := pairLine(wild, transportTLS, "ed19:0123456789abcdef")
	if len(got) == 0 {
		t.Log("no private address on this machine; nothing to assert")
		return
	}
	for _, line := range strings.Split(strings.TrimSpace(got), "\n") {
		if !strings.HasPrefix(line, "pair: reeve pair join https://") || !strings.HasSuffix(line, ":4747#ed19:0123456789abcdef") {
			t.Fatalf("wildcard TLS line: %q", line)
		}
		if strings.Contains(line, "127.0.0.1") {
			t.Fatalf("a loopback address in the pair line: %q", line)
		}
	}
	one := &net.TCPAddr{IP: net.ParseIP("192.168.100.146"), Port: 4747}
	if line := pairLine(one, transportTLS, "ed19:0123456789abcdef"); line != "pair: reeve pair join https://192.168.100.146:4747#ed19:0123456789abcdef\n" {
		t.Fatalf("one address: %q", line)
	}
	if line := pairLine(one, "plain", "ed19:0123456789abcdef"); line != "pair: reeve pair join http://192.168.100.146:4747\n" {
		t.Fatalf("plaintext: %q", line)
	}
	lo := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 4747}
	if line := pairLine(lo, transportTLS, "ed19:0123456789abcdef"); line != "" {
		t.Fatalf("loopback: %q", line)
	}
	if line := pairLine(nil, transportTLS, "ed19:0123456789abcdef"); line != "" {
		t.Fatalf("no address: %q", line)
	}
}
