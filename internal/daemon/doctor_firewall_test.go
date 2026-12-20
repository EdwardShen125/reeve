package daemon

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/service"
)

// On Windows a listener other machines reach is dropped by the firewall
// until an allow rule names the program, and the rule needs an
// administrator: doctor names the two netsh lines for an elevated
// terminal, as unknown since the firewall is not the daemon's to read.
// Loopback, another platform, or no listen address is no finding, and
// through the RPC the finding sorts with the rest.
func TestDoctorNamesTheWindowsFirewallRule(t *testing.T) {
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Another platform: nothing, whatever the listen address.
	platform(t, "darwin")
	ts.s.opt.Config.Listen = "0.0.0.0:4747"
	if f, ok := ts.s.firewallFinding(); ok {
		t.Fatalf("a finding on another platform: %+v", f)
	}
	// Windows, a listener others reach: unknown, with the lines.
	platform(t, "windows")
	f, ok := ts.s.firewallFinding()
	if !ok || f.Subject != "firewall" || f.State != stateUnknown {
		t.Fatalf("the finding: %+v %v", f, ok)
	}
	lines := service.FirewallLines(exe, "0.0.0.0:4747")
	want := "an inbound allow rule for this program on tcp/4747, which needs an administrator (`reeve service install --listen 0.0.0.0:4747` from an elevated terminal makes it); from an elevated terminal: " +
		strings.Join(lines, "; then: ") + "; a dismissed firewall prompt leaves a block rule, which beats any allow rule until it is deleted, and the first line clears them"
	if f.Fix != want {
		t.Fatalf("the fix:\n%s\nwant:\n%s", f.Fix, want)
	}
	// Through the RPC the finding is one of the list, where the subject sorts.
	r, e := doctor(t, ts, false, nil)
	if e != nil {
		t.Fatalf("doctor: %+v", e)
	}
	if !slices.ContainsFunc(r.Findings, func(f Finding) bool { return f.Subject == "firewall" && f.State == stateUnknown }) {
		t.Fatalf("the findings hold no firewall row: %+v", r.Findings)
	}
	// Loopback, or no address (the daemon reads its config): nothing.
	for _, listen := range []string{"127.0.0.1:4747", "[::1]:4747", ""} {
		ts.s.opt.Config.Listen = listen
		if f, ok := ts.s.firewallFinding(); ok {
			t.Fatalf("listen %q: a finding: %+v", listen, f)
		}
	}
}
