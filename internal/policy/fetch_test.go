package policy

import (
	"slices"
	"testing"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// A fetch is a transfer: it needs the transfer surface from a paired
// principal, its destination follows a push's rule, and it always needs
// egress, which the egress policy decides as it does for an exec.
func fetchRules(egress string) *Engine {
	return New(Rules{Repos: []string{"home://inbox/*"}, Egress: egress})
}

func fetchPlan(dest string) wire.Plan {
	return wire.Plan{
		Op:       wire.OpTransferFetch,
		Transfer: &wire.TransferPlan{Direction: wire.OpTransferFetch, URL: "https://example.com/x.tar", Dest: dest, SHA256: "sha256:ee"},
	}
}

func TestEvaluateFetchSurfaceGate(t *testing.T) {
	e := fetchRules("allow")
	owner := wire.Principal{Subject: "local", Kind: "local", Source: "control", Owner: true}
	transferOnly := wire.Principal{Subject: "pair:a", Kind: "paired", Source: "pairing", Surfaces: []string{SurfaceTransfer}}
	execOnly := wire.Principal{Subject: "pair:b", Kind: "paired", Source: "pairing", Surfaces: []string{SurfaceExec, SurfaceDelegate}}
	plan := fetchPlan("home://inbox/x.tar")

	if SurfaceFor(wire.OpTransferFetch) != SurfaceTransfer {
		t.Fatal("SurfaceFor")
	}
	if d := e.Evaluate(owner, plan); !d.Allowed {
		t.Errorf("owner fetch: %+v", d)
	}
	if d := e.Evaluate(transferOnly, plan); !d.Allowed {
		t.Errorf("transfer-only fetch: %+v", d)
	}
	// An exec-only pairing may not fetch.
	if d := e.Evaluate(execOnly, plan); d.Allowed || d.Rule != "surface.transfer" {
		t.Errorf("exec-only fetch: %+v", d)
	}
	if d := e.Evaluate(wire.Principal{Surfaces: []string{SurfaceTransfer}}, plan); d.Allowed || d.Rule != "pairing" {
		t.Errorf("unknown principal: %+v", d)
	}
}

func TestEvaluateFetchDestinationFollowsThePushRule(t *testing.T) {
	e := fetchRules("allow")
	p := wire.Principal{Subject: "pair:a", Kind: "paired", Source: "pairing", Surfaces: []string{SurfaceTransfer}}
	for _, dest := range []string{"home://inbox/x.tar", "home://inbox/deeper/x.tar", "home://inbox"} {
		if d := e.Evaluate(p, fetchPlan(dest)); !d.Allowed {
			t.Errorf("%s: %+v", dest, d)
		}
	}
	for _, dest := range []string{"home://private/x.tar", "home://inboxx/x.tar", "/tmp/x.tar", "home://inbox/../../etc/x", ""} {
		d := e.Evaluate(p, fetchPlan(dest))
		if d.Allowed || d.Rule != "repos.allow" {
			t.Errorf("%s: %+v", dest, d)
		} else if err := d.Err(""); err == nil {
			t.Errorf("%s: no wire error", dest)
		}
	}
	// The plan's op and its body's direction must agree, and a fetch without
	// a body is refused.
	if d := e.Evaluate(p, wire.Plan{Op: wire.OpTransferPush, Transfer: &wire.TransferPlan{Direction: wire.OpTransferFetch, Dest: "home://inbox/x"}}); d.Allowed || d.Rule != "surface" {
		t.Errorf("fetch under a push: %+v", d)
	}
	if d := e.Evaluate(p, wire.Plan{Op: wire.OpTransferFetch}); d.Allowed || d.Rule != "surface" {
		t.Errorf("no body: %+v", d)
	}
}

func TestEvaluateFetchEgress(t *testing.T) {
	p := wire.Principal{Subject: "local", Kind: "local", Source: "control", Owner: true}
	plan := fetchPlan("home://inbox/x.tar")

	// deny: a denial naming the rule, whatever the destination.
	if d := fetchRules("deny").Evaluate(p, plan); d.Allowed || d.Rule != "egress" || d.NeedsApproval {
		t.Errorf("egress deny: %+v", d)
	}
	// ask: allowed once a human approves the egress, and nothing else.
	d := fetchRules("ask").Evaluate(p, plan)
	if !d.Allowed || !d.NeedsApproval || !slices.Equal(d.ApprovalKinds, []string{KindEgress}) {
		t.Errorf("egress ask: %+v", d)
	}
	// allow: nothing to approve.
	if d := fetchRules("allow").Evaluate(p, plan); !d.Allowed || d.NeedsApproval || len(d.ApprovalKinds) != 0 {
		t.Errorf("egress allow: %+v", d)
	}
	// The cap on the download: the plan names no timeout, so durations.maxSec
	// is the one enforced.
	e := New(Rules{Repos: []string{"home://inbox/*"}, Egress: "allow", MaxSec: 600})
	if d := e.Evaluate(p, plan); !d.Allowed || d.TimeoutSec != 600 {
		t.Errorf("timeout cap: %+v", d)
	}
}
