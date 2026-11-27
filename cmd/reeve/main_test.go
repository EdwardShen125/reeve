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
