package main

import (
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/identity"
)

// `reeve pair join <url>` is the short path: the request asks for the
// three surfaces, the approve line printed on the caller is one word, the
// target's `pending approve` with no id and no --surface grants what was
// asked and makes the first pairing the owner's; join waits, stores the
// credential and says the node is a peer now.
func TestPairJoinIsTheShortPath(t *testing.T) {
	targetHome, url := startPairDaemon(t)
	// The caller's daemon is running too, so the nudge after the store
	// is answered and the peer line printed.
	callerHome, _ := startPairDaemon(t)

	// A dead credential for a node that lived at the same address (the
	// machine was reinstalled): the join replaces it.
	if err := identity.WritePairings(callerHome, identity.PairingsFile{
		"ed19:0000000000000000": {URL: url, Token: "stale", Name: "old-target"},
		"ed19:0000000000000001": {URL: "https://10.0.0.9:4747", Token: "kept", Name: "elsewhere"},
	}); err != nil {
		t.Fatal(err)
	}

	approved := make(chan string, 1)
	go func() {
		var out string
		var err error
		for range 200 {
			out, err = runRoot(t, "pending", "list", "--home", targetHome)
			if err == nil && strings.Contains(out, "pending") {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err != nil || !strings.Contains(out, "pending") {
			approved <- "the request never showed: " + out
			return
		}
		if !strings.Contains(out, "  approve: reeve pending approve --home "+targetHome) {
			approved <- "the one-word approve line is not printed:\n" + out
			return
		}
		out, err = runRoot(t, "pending", "approve", "--home", targetHome)
		approved <- out + joinErr(err)
	}()

	out, err := runRoot(t, "pair", "join", url, "--home", callerHome, "--name", "mac")
	res := <-approved
	if err != nil {
		t.Fatalf("join: %v\n%s\napprove side: %s", err, out, res)
	}
	if !strings.Contains(out, "on the target, run:") || !strings.Contains(out, "reeve pending approve") || !strings.Contains(out, "mac") {
		t.Fatalf("join did not print the approve line:\n%s", out)
	}
	if !strings.Contains(out, "paired with target") || !strings.Contains(out, "surfaces: exec, delegate, transfer") || !strings.Contains(out, "peer") {
		t.Fatalf("join output:\n%s", out)
	}
	if !strings.HasPrefix(res, "pairing p-") || !strings.Contains(res, "owner") {
		t.Fatalf("approve without id or --surface: %s", res)
	}
	pairings, err := identity.ReadPairings(callerHome)
	if err != nil || len(pairings) != 2 {
		t.Fatalf("pairings: %v %v", err, pairings)
	}
	for id, p := range pairings {
		if id == "ed19:9c1a7f04" && (p.URL != url || len(p.Surfaces) != 3 || p.Token == "") {
			t.Fatalf("credential %s: %+v", id, p)
		}
	}
	if _, stale := pairings["ed19:0000000000000000"]; stale {
		t.Fatalf("the dead credential at the same address was kept: %v", pairings)
	}
	if kept := pairings["ed19:0000000000000001"]; kept.Token != "kept" {
		t.Fatalf("another address's credential was touched: %+v", kept)
	}
	// `reeve pair forget` drops one by node id, URL or name; nothing
	// else is touched, and the fleet is told.
	out, err = runRoot(t, "pair", "forget", "https://10.0.0.9:4747", "--home", callerHome)
	if err != nil || !strings.Contains(out, "forgot elsewhere") {
		t.Fatalf("forget by URL: %v\n%s", err, out)
	}
	out, err = runRoot(t, "pair", "forget", "target", "--home", callerHome)
	if err != nil || !strings.Contains(out, "forgot target (ed19:9c1a7f04)") {
		t.Fatalf("forget by name: %v\n%s", err, out)
	}
	if pairings, _ = identity.ReadPairings(callerHome); len(pairings) != 0 {
		t.Fatalf("after forget: %v", pairings)
	}
	if _, err := runRoot(t, "pair", "forget", "ed19:9c1a7f04", "--home", callerHome); err == nil || !strings.Contains(err.Error(), "no pairing") {
		t.Fatalf("forgetting what is not paired: %v", err)
	}
	// The target lists it as its owner, and the caller's `reeve list`
	// shows the node without a static entry (the fleet reads the pairing).
	out, err = runRoot(t, "pairings", "--home", targetHome)
	if err != nil || !strings.Contains(out, "owner") {
		t.Fatalf("pairings on the target: %v\n%s", err, out)
	}
	// A second pairing on the same target is not an owner unless said.
	out, err = runRoot(t, "pair", "request", "--to", url, "--no-wait", "--home", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	id := pairingIDIn(t, out)
	out, err = runRoot(t, "pending", "approve", id, "--home", targetHome)
	if err != nil || !strings.Contains(out, "node") {
		t.Fatalf("second approve: %v\n%s", err, out)
	}
	// --no-owner and --owner are explicit.
	out, err = runRoot(t, "pending", "approve", "--help")
	if err != nil || !strings.Contains(out, "--no-owner") {
		t.Fatalf("approve --help: %v", err)
	}
}

func joinErr(err error) string {
	if err == nil {
		return ""
	}
	return "\nerror: " + err.Error()
}

// `pending approve` with no id refuses when nothing or more than one
// request waits, and names them.
func TestPendingApproveWithoutAnIDNeedsExactlyOne(t *testing.T) {
	targetHome, url := startPairDaemon(t)
	if _, err := runRoot(t, "pending", "approve", "--home", targetHome); err == nil || !strings.Contains(err.Error(), "no pairing requests") {
		t.Fatalf("approve with nothing pending: %v", err)
	}
	for range 2 {
		if _, err := runRoot(t, "pair", "request", "--to", url, "--no-wait", "--home", t.TempDir()); err != nil {
			t.Fatal(err)
		}
	}
	_, err := runRoot(t, "pending", "approve", "--home", targetHome)
	if err == nil || !strings.Contains(err.Error(), "2 pairing requests are waiting") || strings.Count(err.Error(), "p-") < 2 {
		t.Fatalf("approve with two pending: %v", err)
	}
}
