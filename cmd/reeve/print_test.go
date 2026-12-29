package main

import (
	"regexp"
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// cells splits a rendered row into its cells: the tabwriter pads every
// column with at least two spaces, and no cell carries two in a row.
func cells(line string) []string {
	return regexp.MustCompile(` {2,}`).Split(strings.TrimSpace(line), -1)
}

// The PAIRED column follows NODE: "self" for this machine's own card, "yes"
// for a node this machine holds a pairing credential for, "-" for the rest.
// One line per node, the other columns as before: a trimmed card (a
// discovered node, a static plaintext entry) still says trimmed and prints
// "-" for what it does not carry.
func TestPrintFleetPairedColumn(t *testing.T) {
	const self, pairedID = "ed19:0000000000000001", "ed19:0000000000000002"
	column := pairedColumn(func(nodeID string) string {
		switch nodeID {
		case self:
			return "self"
		case pairedID:
			return "yes"
		}
		return "-"
	})
	cards := []wire.Card{
		{Name: "this-mac", NodeID: self, OS: "macos", Arch: "arm64", Agents: []wire.AgentInfo{{Name: "codex", Version: "0.62.0", Auth: "ok"}}, Presence: wire.Presence{State: "idle"}, Load: wire.Load{CPU1m: 0.12}, Sig: &wire.Signature{Alg: "Ed25519", KeyID: self, Value: "s"}},
		{Name: "dev-win", NodeID: pairedID, OS: "windows", Arch: "amd64", Presence: wire.Presence{State: "idle"}, Load: wire.Load{CPU1m: 0.5}, Sig: &wire.Signature{Alg: "Ed25519", KeyID: pairedID, Value: "s"}},
		{Name: "laptop", NodeID: "ed19:0000000000000003", OS: "linux", Presence: wire.Presence{State: "unavailable"}, Trimmed: true},
		{Name: "stale-box", NodeID: "ed19:0000000000000004", OS: "linux", Arch: "amd64", Presence: wire.Presence{State: "idle"}, Stale: true, Sig: &wire.Signature{Alg: "Ed25519", KeyID: "ed19:0000000000000004", Value: "s"}},
		{Name: "static-box", NodeID: "ed19:0000000000000005", OS: "linux", Presence: wire.Presence{State: "unavailable"}, Trimmed: true},
	}
	var b strings.Builder
	printFleetWith(&b, cards, column)
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	if len(lines) != len(cards)+1 {
		t.Fatalf("%d lines, want one per card plus the header:\n%s", len(lines), b.String())
	}
	if got := strings.Join(cells(lines[0]), " "); got != "NAME NODE PAIRED OS/ARCH AGENTS PRESENCE LOAD NOTES" {
		t.Fatalf("header = %q, want PAIRED after NODE", got)
	}
	want := map[string]string{"this-mac": "self", "dev-win": "yes", "laptop": "-", "stale-box": "-", "static-box": "-"}
	notes := map[string]string{"this-mac": "", "dev-win": "", "laptop": "trimmed", "stale-box": "stale", "static-box": "trimmed"}
	for _, line := range lines[1:] {
		c := cells(line)
		if len(c) < 7 {
			t.Fatalf("row %q has %d cells", line, len(c))
		}
		if got := c[2]; got != want[c[0]] {
			t.Errorf("%s: PAIRED = %q, want %q", c[0], got, want[c[0]])
		}
		got := ""
		if len(c) > 7 {
			got = c[7]
		}
		if got != notes[c[0]] {
			t.Errorf("%s: NOTES = %q, want %q", c[0], got, notes[c[0]])
		}
	}
	// The column with no knowledge behind it is "-" for every node, which
	// is also what printFleet prints.
	var plain strings.Builder
	printFleet(&plain, cards)
	for _, line := range strings.Split(strings.TrimSuffix(plain.String(), "\n"), "\n")[1:] {
		if c := cells(line); len(c) < 7 || c[2] != "-" {
			t.Errorf("printFleet: PAIRED = %q, want \"-\": %q", c[2], line)
		}
	}
}
