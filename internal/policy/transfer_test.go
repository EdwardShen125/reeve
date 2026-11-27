package policy

import (
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// A transfer plan is evaluated like any other: the surface gate needs the
// transfer surface from a paired principal, the owner passes, and the
// destination (a push) or the paths (a pull) must be under repos.allow.
func transferRules() *Engine {
	return New(Rules{Repos: []string{"home://jobs/*"}})
}

func TestEvaluateTransferSurfaceGate(t *testing.T) {
	e := transferRules()
	owner := wire.Principal{Subject: "local", Kind: "local", Source: "control", Owner: true}
	transferOnly := wire.Principal{Subject: "pair:a", Kind: "paired", Source: "pairing", Surfaces: []string{SurfaceTransfer}}
	execOnly := wire.Principal{Subject: "pair:b", Kind: "paired", Source: "pairing", Surfaces: []string{SurfaceExec, SurfaceDelegate}}
	push := wire.Plan{Op: wire.OpTransferPush, Transfer: &wire.TransferPlan{Direction: wire.OpTransferPush, Dest: "home://jobs/t-1/in"}}
	pull := wire.Plan{Op: wire.OpTransferPull, Transfer: &wire.TransferPlan{Direction: wire.OpTransferPull, Paths: []string{"home://jobs/t-1/out/a.txt"}}}

	if d := e.Evaluate(owner, push); !d.Allowed {
		t.Errorf("owner push: %+v", d)
	}
	if d := e.Evaluate(transferOnly, push); !d.Allowed {
		t.Errorf("transfer-only push: %+v", d)
	}
	if d := e.Evaluate(transferOnly, pull); !d.Allowed {
		t.Errorf("transfer-only pull: %+v", d)
	}
	// A transfer-only pairing may push but not exec.
	if d := e.Evaluate(transferOnly, wire.Plan{Op: wire.OpExec, Exec: &wire.ExecPlan{Cmd: "go version", Cwd: "home://jobs/t-1"}}); d.Allowed || d.Rule != "surface.exec" {
		t.Errorf("transfer-only exec: %+v", d)
	}
	// An exec-only pairing may not push or pull.
	for name, plan := range map[string]wire.Plan{"push": push, "pull": pull} {
		if d := e.Evaluate(execOnly, plan); d.Allowed || d.Rule != "surface.transfer" {
			t.Errorf("exec-only %s: %+v", name, d)
		}
	}
	// An unknown principal is refused at the pairing gate, whatever the surfaces.
	if d := e.Evaluate(wire.Principal{Surfaces: []string{SurfaceTransfer}}, push); d.Allowed || d.Rule != "pairing" {
		t.Errorf("unknown principal: %+v", d)
	}
	if SurfaceFor(wire.OpTransferPush) != SurfaceTransfer || SurfaceFor(wire.OpTransferPull) != SurfaceTransfer {
		t.Fatal("SurfaceFor")
	}
}

func TestEvaluateTransferDestinationRule(t *testing.T) {
	e := transferRules()
	p := wire.Principal{Subject: "pair:a", Kind: "paired", Source: "pairing", Surfaces: []string{SurfaceTransfer}}
	// A push lands only under an allowed root: the root itself, or below it.
	for _, dest := range []string{"home://jobs/t-1", "home://jobs/t-1/in", "home://jobs/t-1/in/deeper"} {
		if d := e.Evaluate(p, wire.Plan{Op: wire.OpTransferPush, Transfer: &wire.TransferPlan{Direction: wire.OpTransferPush, Dest: dest}}); !d.Allowed {
			t.Errorf("%s: %+v", dest, d)
		}
	}
	for _, dest := range []string{"home://private", "home://jobsx", "home://", "/tmp", "home://jobs/../../etc", ""} {
		d := e.Evaluate(p, wire.Plan{Op: wire.OpTransferPush, Transfer: &wire.TransferPlan{Direction: wire.OpTransferPush, Dest: dest}})
		if d.Allowed || d.Rule != "repos.allow" {
			t.Errorf("%s: %+v", dest, d)
		} else if err := d.Err(""); err == nil {
			t.Errorf("%s: no wire error", dest)
		}
	}
	// A pull reads only under an allowed root, and names the first path that is not.
	d := e.Evaluate(p, wire.Plan{Op: wire.OpTransferPull, Transfer: &wire.TransferPlan{Direction: wire.OpTransferPull, Paths: []string{"home://jobs/t-1/out/a.txt", "home://private/x"}}})
	if d.Allowed || d.Rule != "repos.allow" || d.Detail == "" || !strings.Contains(d.Detail, "home://private/x") {
		t.Errorf("pull outside: %+v", d)
	}
	// A transfer plan without a body, or with an unknown direction, is refused.
	for _, x := range []*wire.TransferPlan{nil, {Direction: "sideways", Dest: "home://jobs/x"}} {
		if d := e.Evaluate(p, wire.Plan{Op: wire.OpTransferPush, Transfer: x}); d.Allowed {
			t.Errorf("%+v allowed", x)
		}
	}
	// The plan's op and its body's direction must agree.
	if d := e.Evaluate(p, wire.Plan{Op: wire.OpTransferPush, Transfer: &wire.TransferPlan{Direction: wire.OpTransferPull, Paths: []string{"home://jobs/a"}}}); d.Allowed || d.Rule != "surface" {
		t.Errorf("mismatched direction: %+v", d)
	}
}
