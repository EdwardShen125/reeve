package wire

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// pinnedCard is the card whose digest was computed before the leases
// field existed (commit 40d2dfb), so the test proves the field is
// optional on the wire: absent when empty, every digest signed before
// stays valid.
func pinnedCard() Card {
	mem, rtt := 0.31, 4
	return Card{
		Schema: CardSchema, NodeID: "ed19:9c1a7f04", Name: "win11-pro", OS: "windows", Arch: "amd64", Shell: "powershell",
		CPU: CPU{Model: "Ryzen 9 7950X", Cores: 16}, MemGiB: 64, GPUs: []GPU{}, Capabilities: []Capability{{ID: "dev.reeve/cap/shell", Status: "ok"}},
		Toolchains: map[string]string{"dotnet": "9.0.3"}, Agents: []AgentInfo{}, Presence: Presence{State: "idle", IdleSec: 1200}, Load: Load{CPU1m: 0.12, MemUsed: &mem},
		Link: Link{Kind: "direct", RTTms: &rtt}, Policy: CardPolicy{Exec: true, Delegate: []string{"codex"}, TransferMaxBytes: 10737418240},
		ProbedAt: time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC), ExpiresAt: time.Date(2026, 11, 26, 9, 1, 0, 0, time.UTC),
	}
}

const pinnedDigest = "sha256:6673854cb47fcb597a6b8ec391f1137b7360ec1d2c2a72a4b1faf46b82b88b05"

func TestCardLeasesAreOptionalOnTheWire(t *testing.T) {
	c := pinnedCard()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "leases") {
		t.Fatalf("a card without leases carries the key: %s", raw)
	}
	if d, err := c.Digest(); err != nil || d != pinnedDigest {
		t.Fatalf("digest %s (%v), want the pre-lease digest %s", d, err, pinnedDigest)
	}
	// A lease is what and until when, never who; the key appears only then.
	until := time.Date(2026, 11, 26, 9, 0, 30, 0, time.UTC)
	c.Leases = []Lease{{Resource: "gpu:0", ExpiresAt: until}}
	raw, err = json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if want := `"leases":[{"resource":"gpu:0","expiresAt":"2026-11-26T09:00:30Z"}]`; !strings.Contains(string(raw), want) {
		t.Fatalf("card %s lacks %s", raw, want)
	}
	if d, _ := c.Digest(); d == pinnedDigest {
		t.Fatal("a lease did not change the digest")
	}
	var back Card
	if err := json.Unmarshal(raw, &back); err != nil || len(back.Leases) != 1 || back.Leases[0].Resource != "gpu:0" || !back.Leases[0].ExpiresAt.Equal(until) {
		t.Fatalf("leases did not round-trip: %+v %v", back.Leases, err)
	}
	// A card from a daemon without leases decodes with none.
	raw, _ = json.Marshal(pinnedCard())
	var fresh Card
	if err := json.Unmarshal(raw, &fresh); err != nil || fresh.Leases != nil {
		t.Fatalf("a card without the key decoded with leases %+v (%v)", fresh.Leases, err)
	}
}

// The busy code is the next free one after idempotency's (PROTOCOL
// section 4 took -32012), in the server range.
func TestLeaseBusyCodeIsTheNextFree(t *testing.T) {
	if CodeLeaseBusy != -32013 {
		t.Fatalf("CodeLeaseBusy %d, want -32013", CodeLeaseBusy)
	}
	if CodeLeaseBusy != CodeIdempotencyInflight-1 {
		t.Fatalf("CodeLeaseBusy %d is not the next after idempotency's %d", CodeLeaseBusy, CodeIdempotencyInflight)
	}
}
