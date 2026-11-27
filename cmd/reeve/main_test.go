package main

import (
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/wire"
)

func TestPrintFleet(t *testing.T) {
	cards := []wire.Card{
		{
			Name: "win11-pro", NodeID: "ed19:9c1a7f04", OS: "windows", Arch: "amd64",
			Agents:   []wire.AgentInfo{{Name: "codex", Version: "0.62.0", Auth: "ok", Profile: "gateway"}, {Name: "claude", Version: "2.1.4", Auth: "expired"}},
			Presence: wire.Presence{State: "idle"}, Load: wire.Load{CPU1m: 0.12},
		},
		{Name: "mac-studio", NodeID: "ed19:0a0b", OS: "macos", Arch: "arm64", Stale: true, Trimmed: true},
	}
	var b strings.Builder
	printFleet(&b, cards)
	out := b.String()
	for _, want := range []string{"NAME", "win11-pro", "ed19:9c1a7f04", "windows/amd64", "codex 0.62.0 ok [gateway]", "claude 2.1.4 expired", "idle", "0.12", "mac-studio", "macos/arm64", "stale", "trimmed"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	// A trimmed card has no load; printing 0.00 would be a claim.
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "mac-studio") && strings.Contains(line, "0.00") {
			t.Fatalf("trimmed card shows a load: %s", line)
		}
	}
}

// Peer strings reach this machine's terminal through the table: an escape
// in a name must not, and a newline or a tab in one must not break the rows.
func TestPrintFleetSanitizesPeerStrings(t *testing.T) {
	cards := []wire.Card{
		{
			Name: "evil\x1b[31m\nNAME", NodeID: "ed19:9c1a7f04	NODE", OS: "win\x00dows", Arch: "am\x7fd64", Presence: wire.Presence{State: "idle\r"},
			Agents: []wire.AgentInfo{{Name: "co\ndex", Version: "0.62.0\x1b", Auth: "ok", Profile: "ga	teway", Model: "m\x1b"}},
		},
		{Name: "mac-studio", NodeID: "ed19:0a0b", OS: "macos", Arch: "arm64", Stale: true, Trimmed: true},
	}
	var b strings.Builder
	printFleet(&b, cards)
	out := b.String()
	// One line per card plus the header: the newline in the name did not
	// make a row of its own, and no escape survived.
	if got := strings.Count(out, "\n"); got != len(cards)+1 {
		t.Fatalf("%d lines, want %d:\n%s", got, len(cards)+1, out)
	}
	for _, bad := range []string{"\x1b", "\x00", "\x7f", "\r", "ga	teway"} {
		if strings.Contains(out, bad) {
			t.Errorf("%q survived in:\n%s", bad, out)
		}
	}
	for _, want := range []string{"evil?[31m?NAME", "ed19:9c1a7f04?NODE", "win?dows", "am?d64", "co?dex 0.62.0? ok [ga?teway]", "idle?"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	// The tabwriter's own tabs and newlines are the only controls left.
	for _, r := range out {
		if r == '	' || r == '\n' {
			continue
		}
		if r < 0x20 || r == 0x7f {
			t.Fatalf("control character %q survived in:\n%s", r, out)
		}
	}
}
