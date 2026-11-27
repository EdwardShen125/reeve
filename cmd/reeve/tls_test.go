package main

import (
	"strings"
	"testing"
)

// hello over TLS: --pinned-node verifies the server by its node id (the
// wrong id is refused with both named), without it only the self-signed
// leaf is checked and the answer still carries the node id to compare;
// over http a pin is refused.
func TestHelloPinsTheNodeOverTLS(t *testing.T) {
	isolateHome(t)
	b := startPairedNode(t, "b", "on-risk")
	out, err := runRoot(t, "hello", b.url, "--pinned-node", b.nodeID())
	if err != nil || !strings.Contains(out, `"nodeId": "`+b.nodeID()+`"`) || !strings.Contains(out, "derives the pinned node id") || !strings.Contains(out, "reeve pair request --to "+b.url+" --pinned-node "+b.nodeID()) {
		t.Fatalf("pinned hello: %v\n%s", err, out)
	}
	other := "ed19:0123456789abcdef"
	_, err = runRoot(t, "hello", b.url, "--pinned-node", other)
	if err == nil || !strings.Contains(err.Error(), other) || !strings.Contains(err.Error(), b.nodeID()) {
		t.Fatalf("pinned to another node: %v", err)
	}
	out, err = runRoot(t, "hello", b.url)
	if err != nil || !strings.Contains(out, `"nodeId": "`+b.nodeID()+`"`) || !strings.Contains(out, "not verified yet") {
		t.Fatalf("first-contact hello: %v\n%s", err, out)
	}
	// Paired: reeve.hello itself, over the pinned connection.
	home := remoteHome(t, "reeve-a-")
	pairWith(t, home, b, false)
	out, err = runRoot(t, "hello", b.url, "--home", home)
	if err != nil || !strings.Contains(out, `"kind": "paired"`) || strings.Contains(out, "not paired with") {
		t.Fatalf("paired hello: %v\n%s", err, out)
	}
	if _, err = runRoot(t, "hello", "http://127.0.0.1:1", "--pinned-node", b.nodeID()); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("a pin over http: %v", err)
	}
}

// `reeve pair request` to a server over TLS is the first contact unless
// --pinned-node names it: the node id the server presented is printed with
// the instruction to compare it with `reeve hello` on that machine; with
// the pin the line says the certificate derives it; a wrong pin refuses
// before anything is requested; over http the line says nothing verified.
func TestPairRequestFirstContactPrintsTheCheck(t *testing.T) {
	isolateHome(t)
	b := startPairedNode(t, "b", "on-risk")
	home := remoteHome(t, "reeve-a-")

	out, err := runRoot(t, "pair", "request", "--to", b.url, "--no-wait", "--home", home)
	if err != nil {
		t.Fatalf("first contact: %v\n%s", err, out)
	}
	for _, want := range []string{"presented node " + b.nodeID() + " (b)", "not verified yet", "`reeve hello` on that machine before approving", "pending on " + b.url} {
		if !strings.Contains(out, want) {
			t.Fatalf("%q missing from:\n%s", want, out)
		}
	}
	out, err = runRoot(t, "pair", "request", "--to", b.url, "--no-wait", "--home", home, "--pinned-node", b.nodeID())
	if err != nil || !strings.Contains(out, "derives the pinned node id") {
		t.Fatalf("pinned: %v\n%s", err, out)
	}
	other := "ed19:0123456789abcdef"
	out, err = runRoot(t, "pair", "request", "--to", b.url, "--no-wait", "--home", home, "--pinned-node", other)
	if err == nil || !strings.Contains(err.Error(), other) || !strings.Contains(err.Error(), b.nodeID()) || strings.Contains(out, "pending on") {
		t.Fatalf("a wrong pin: %v\n%s", err, out)
	}
	// Plaintext (a trusted network): the request goes through, and the
	// line says nothing verified the server.
	_, url := startPairDaemon(t)
	out, err = runRoot(t, "pair", "request", "--to", url, "--no-wait", "--home", home)
	if err != nil || !strings.Contains(out, "the connection is plaintext, nothing verified it") {
		t.Fatalf("plaintext: %v\n%s", err, out)
	}
	if _, err = runRoot(t, "pair", "request", "--to", url, "--no-wait", "--home", home, "--pinned-node", b.nodeID()); err == nil {
		t.Fatal("a pin over http was accepted")
	}
}
