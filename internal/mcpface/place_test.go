package mcpface

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// fleet is the card list the evaluator runs over: three nodes, by name the
// way the daemon orders its fleet, with the loads out of order.
func testFleet() []wire.Card {
	return []wire.Card{
		{
			Name: "linux-box", NodeID: "ed19:0a0b0c0d0e0f2022", OS: "linux", Arch: "arm64", Load: wire.Load{CPU1m: 0.90},
			Capabilities: []wire.Capability{{ID: card.CapPrefix + "toolchain.dotnet", Version: "9.0.3", Status: "ok"}, {ID: card.CapPrefix + "agent.codex", Status: "ok"}},
			Presence:     wire.Presence{State: "active"}, Link: wire.Link{Kind: "direct"},
		},
		{
			Name: "mac-studio", NodeID: "ed19:0a0b0c0d0e0f1011", OS: "linux", Arch: "arm64", Load: wire.Load{CPU1m: 0.05, MemUsed: ptr(0.10)},
			Capabilities: []wire.Capability{{ID: card.CapPrefix + "toolchain.dotnet", Version: "9.0.3", Status: "ok"}, {ID: card.CapPrefix + "agent.codex", Status: "ok"}},
			Presence:     wire.Presence{State: "idle", IdleSec: 40}, Link: wire.Link{Kind: "tailscale"},
		},
		{
			Name: "win11-pro", NodeID: "ed19:9c1a7f04", OS: "windows", Arch: "amd64", Load: wire.Load{CPU1m: 0.40, MemUsed: ptr(0.30)},
			Capabilities: []wire.Capability{{ID: card.CapPrefix + "toolchain.dotnet", Version: "9.0.0", Status: "ok"}, {ID: card.CapPrefix + "agent.codex", Status: "ok"}},
		},
	}
}

func ptr(f float64) *float64 { return &f }

func cond(field, op string, v any) wire.Condition {
	b, _ := json.Marshal(v)
	return wire.Condition{Field: field, Op: op, Value: b}
}

func filter(all, any []wire.Condition) wire.Filter {
	return wire.Filter{All: all, Any: any}
}

func names(ps []Placement) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.Card.Name)
	}
	return out
}

// Evaluate matches the cards, orders them lower load first and says why
// each one was placed; limit cuts the list.
func TestEvaluateOrdersByLoadWithAReasonAndHonorsLimit(t *testing.T) {
	got, err := Evaluate(testFleet(), wire.Filter{All: []wire.Condition{}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"mac-studio", "win11-pro", "linux-box"}; !slices.Equal(names(got), want) {
		t.Fatalf("order %v, want %v", names(got), want)
	}
	if want := "cpu1m 0.05, mem 10% used; presence idle, tailscale link"; got[0].Reason != want {
		t.Fatalf("reason %q, want %q", got[0].Reason, want)
	}
	if want := "cpu1m 0.90, mem unknown; presence active, direct link"; got[2].Reason != want {
		t.Fatalf("reason %q, want %q", got[2].Reason, want)
	}
	// Equal cpu1m: lower memory first, then an unmeasured one last, then
	// by name so the order never depends on the input's.
	same := []wire.Card{
		{Name: "b", Load: wire.Load{CPU1m: 1, MemUsed: ptr(0.5)}},
		{Name: "c", Load: wire.Load{CPU1m: 1}},
		{Name: "a", Load: wire.Load{CPU1m: 1, MemUsed: ptr(0.2)}},
	}
	got, err = Evaluate(same, wire.Filter{All: []wire.Condition{}}, 0)
	if err != nil || !slices.Equal(names(got), []string{"a", "b", "c"}) {
		t.Fatalf("tie order: %v %v", names(got), err)
	}
	// limit keeps the lowest loaded.
	got, err = Evaluate(testFleet(), wire.Filter{All: []wire.Condition{}}, 2)
	if err != nil || !slices.Equal(names(got), []string{"mac-studio", "win11-pro"}) {
		t.Fatalf("limit: %v %v", names(got), err)
	}
	// The cards come back as given: the evaluator changes nothing.
	if got[0].Card.NodeID != "ed19:0a0b0c0d0e0f1011" || got[0].Card.MemGiB != 0 {
		t.Fatalf("card altered: %+v", got[0].Card)
	}
}

// The terms of PROTOCOL section 5: os, arch and name, a capability's id and
// version, load and presence; any is a union; an empty filter matches
// nothing; an unknown operator is invalid_params.
func TestMatchEvaluatesTheFilterTerms(t *testing.T) {
	all := func(c ...wire.Condition) []Placement {
		t.Helper()
		got, err := Evaluate(testFleet(), filter(c, nil), 0)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := all(cond("os", "eq", "linux")); !slices.Equal(names(got), []string{"mac-studio", "linux-box"}) {
		t.Fatalf("os eq linux: %v", names(got))
	}
	if got := all(cond("arch", "ne", "arm64")); !slices.Equal(names(got), []string{"win11-pro"}) {
		t.Fatalf("arch ne arm64: %v", names(got))
	}
	if got := all(cond("name", "in", []string{"win11-pro", "linux-box"})); !slices.Equal(names(got), []string{"win11-pro", "linux-box"}) {
		t.Fatalf("name in: %v", names(got))
	}
	if got := all(cond("nodeId", "eq", "ed19:9c1a7f04")); len(got) != 1 || got[0].Card.Name != "win11-pro" {
		t.Fatalf("nodeId eq: %v", names(got))
	}
	dotnet := "capabilities." + card.CapPrefix + "toolchain.dotnet.version"
	if got := all(cond(dotnet, "ge", "9.0")); len(got) != 3 {
		t.Fatalf("dotnet ge 9.0: %v", names(got))
	}
	if got := all(cond(dotnet, "lt", "9.0.1")); len(got) != 1 || got[0].Card.Name != "win11-pro" {
		t.Fatalf("dotnet lt 9.0.1: %v", names(got))
	}
	if got := all(cond("capabilities", "contains", card.CapPrefix+"agent.codex")); len(got) != 3 {
		t.Fatalf("capabilities contains agent.codex: %v", names(got))
	}
	if got := all(cond("capabilities."+card.CapPrefix+"agent.codex", "exists", nil), cond("capabilities."+card.CapPrefix+"agent.claude", "exists", nil)); len(got) != 0 {
		t.Fatalf("a capability the cards lack matched: %v", names(got))
	}
	if got := all(cond("load.cpu1m", "lt", 0.5), cond("load.memUsed", "exists", nil)); !slices.Equal(names(got), []string{"mac-studio", "win11-pro"}) {
		t.Fatalf("load: %v", names(got))
	}
	if got := all(cond("presence.state", "eq", "idle")); len(got) != 1 || got[0].Card.Name != "mac-studio" {
		t.Fatalf("presence: %v", names(got))
	}
	// ne holds for a card without the field too.
	if got := all(cond("link.kind", "ne", "direct")); !slices.Equal(names(got), []string{"mac-studio", "win11-pro"}) {
		t.Fatalf("link: %v", names(got))
	}
	// any is a union, and all still must hold.
	got, err := Evaluate(testFleet(), filter(nil, []wire.Condition{cond("os", "eq", "windows"), cond("name", "in", []string{"linux-box"})}), 0)
	if err != nil || len(got) != 2 {
		t.Fatalf("any: %v %v", names(got), err)
	}
	got, err = Evaluate(testFleet(), filter([]wire.Condition{cond("arch", "eq", "arm64")}, []wire.Condition{cond("os", "eq", "windows")}), 0)
	if err != nil || len(got) != 0 {
		t.Fatalf("all and any: %v %v", names(got), err)
	}
	// An empty filter matches nothing; {"all":[]} matches every card.
	got, err = Evaluate(testFleet(), wire.Filter{}, 0)
	if err != nil || len(got) != 0 {
		t.Fatalf("an empty filter matched %d", len(got))
	}
	_, err = Evaluate(testFleet(), filter([]wire.Condition{cond("os", "matches", "linux")}, nil), 0)
	var we *wire.Error
	if err == nil || !errors.As(err, &we) || we.Code != wire.CodeInvalidParams || we.Data.Reason != "invalid_params" || !strings.Contains(err.Error(), "matches") {
		t.Fatalf("an unknown operator: %v", err)
	}
	if _, err = Evaluate(testFleet(), filter([]wire.Condition{cond("os", "eq", "linux"), {Field: "os", Op: "in", Value: json.RawMessage(`"linux"`)}}, nil), 0); err == nil {
		t.Fatal("in with a non-array value was accepted")
	}
	if _, err = Evaluate(testFleet(), filter([]wire.Condition{{Field: "os", Op: "eq", Value: json.RawMessage(`lin`)}}, nil), 0); err == nil {
		t.Fatal("a value that is not JSON was accepted")
	}
	// An unknown field is absent: eq does not match, ne and exists behave.
	if got = all(cond("nope", "eq", "x")); len(got) != 0 {
		t.Fatalf("an unknown field matched: %v", names(got))
	}
	if got = all(cond("nope", "ne", "x")); len(got) != 3 {
		t.Fatalf("ne on an absent field: %v", names(got))
	}
	if got = all(cond("nope", "exists", nil)); len(got) != 0 {
		t.Fatalf("exists on an absent field: %v", names(got))
	}
	// No cards: nothing to match, no error.
	if got, err = Evaluate(nil, wire.Filter{All: []wire.Condition{}}, 0); err != nil || len(got) != 0 {
		t.Fatalf("no cards: %v %v", got, err)
	}
}

// On a stale card presence, link and auth are unknown and therefore absent
// (PROTOCOL section 5), and the reason says the card is stale.
func TestMatchOnAStaleCard(t *testing.T) {
	stale := []wire.Card{{
		Name: "old", Stale: true, Presence: wire.Presence{State: "idle"}, Link: wire.Link{Kind: "direct"},
		Capabilities: []wire.Capability{{ID: card.CapPrefix + "agent.codex", Status: "ok", Auth: "ok"}},
	}}
	for _, c := range []wire.Condition{cond("presence.state", "eq", "idle"), cond("link.kind", "exists", nil), cond("capabilities."+card.CapPrefix+"agent.codex.auth", "exists", nil)} {
		if got, err := Evaluate(stale, filter([]wire.Condition{c}, nil), 0); err != nil || len(got) != 0 {
			t.Fatalf("%s %s on a stale card matched: %v %v", c.Field, c.Op, got, err)
		}
	}
	// The capability itself is still on the card, and stale is a field.
	got, err := Evaluate(stale, filter([]wire.Condition{cond("capabilities."+card.CapPrefix+"agent.codex", "exists", nil), cond("stale", "eq", true)}, nil), 0)
	if err != nil || len(got) != 1 {
		t.Fatalf("stale card: %v %v", got, err)
	}
	if want := "cpu1m 0.00, mem unknown; stale card: presence, auth and link unknown"; got[0].Reason != want {
		t.Fatalf("reason %q, want %q", got[0].Reason, want)
	}
}

// Match is Evaluate for one card, for a caller that asks about one node.
func TestMatchIsOneCard(t *testing.T) {
	ok, err := Match(wire.Filter{All: []wire.Condition{cond("os", "eq", "linux")}}, testFleet()[1])
	if err != nil || !ok {
		t.Fatalf("linux card: %v %v", ok, err)
	}
	if ok, err = Match(wire.Filter{All: []wire.Condition{cond("os", "eq", "linux")}}, testFleet()[2]); err != nil || ok {
		t.Fatalf("windows card: %v %v", ok, err)
	}
	if _, err = Match(wire.Filter{}, testFleet()[1]); err != nil {
		t.Fatal(err)
	}
}
