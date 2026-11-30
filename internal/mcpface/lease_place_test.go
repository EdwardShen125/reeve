package mcpface

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// twoLeased is two nodes: one free, one holding gpu:0.
func twoLeased() []wire.Card {
	return []wire.Card{
		{Name: "free", NodeID: "ed19:0a0b0c0d0e0f1011", Load: wire.Load{CPU1m: 0.9}},
		{Name: "holder", NodeID: "ed19:0a0b0c0d0e0f2022", Load: wire.Load{CPU1m: 0.1}, Leases: []wire.Lease{{Resource: "gpu:0", ExpiresAt: time.Date(2026, 11, 30, 10, 1, 0, 0, time.UTC)}}},
	}
}

// The filter field `leases` (PROTOCOL section 10) is the resource names
// a card holds: contains picks the holder, ne the nodes free of it,
// exists any holder; a card without the key is free of everything.
func TestMatchOnLeases(t *testing.T) {
	all := func(cards []wire.Card, c wire.Condition) []string {
		t.Helper()
		got, err := Evaluate(cards, filter([]wire.Condition{c}, nil), 0)
		if err != nil {
			t.Fatal(err)
		}
		return names(got)
	}
	if got := all(twoLeased(), cond("leases", "ne", "gpu:0")); !slices.Equal(got, []string{"free"}) {
		t.Fatalf("free of gpu:0: %v", got)
	}
	if got := all(twoLeased(), cond("leases", "contains", "gpu:0")); !slices.Equal(got, []string{"holder"}) {
		t.Fatalf("holds gpu:0: %v", got)
	}
	if got := all(twoLeased(), cond("leases", "exists", nil)); !slices.Equal(got, []string{"holder"}) {
		t.Fatalf("holds any lease: %v", got)
	}
	if got := all(twoLeased(), cond("leases", "contains", "display")); len(got) != 0 {
		t.Fatalf("holds display: %v", got)
	}
	// Free of a resource nobody holds is every node, by load.
	if got := all(twoLeased(), cond("leases", "ne", "display")); !slices.Equal(got, []string{"holder", "free"}) {
		t.Fatalf("free of display: %v", got)
	}
	// The same over cards as a daemon's answer decodes: the key is absent
	// on the free one.
	var decoded []wire.Card
	if err := json.Unmarshal([]byte(`[{"name":"h","load":{"cpu1m":0.1},"leases":[{"resource":"gpu:0","expiresAt":"2026-11-30T10:01:00Z"}]},{"name":"f","load":{"cpu1m":0.9}}]`), &decoded); err != nil {
		t.Fatal(err)
	}
	if got := all(decoded, cond("leases", "ne", "gpu:0")); !slices.Equal(got, []string{"f"}) {
		t.Fatalf("free of gpu:0 over decoded cards: %v", got)
	}
	// With another condition in all, and in any.
	got, err := Evaluate(twoLeased(), filter([]wire.Condition{cond("leases", "exists", nil), cond("name", "eq", "holder")}, nil), 0)
	if err != nil || !slices.Equal(names(got), []string{"holder"}) {
		t.Fatalf("exists and name: %v %v", names(got), err)
	}
	// With another condition in all, and in any (a union, by load).
	got, err = Evaluate(twoLeased(), filter(nil, []wire.Condition{cond("leases", "contains", "gpu:0"), cond("name", "eq", "free")}), 0)
	if err != nil || !slices.Equal(names(got), []string{"holder", "free"}) {
		t.Fatalf("any: %v %v", names(got), err)
	}
}

// recordingBackend is the fake backend remembering the Filter place was
// asked to evaluate.
type recordingBackend struct {
	fakeBackend
	got wire.Filter
}

func (r *recordingBackend) Place(_ context.Context, p wire.Principal, f wire.Filter, _ int) ([]Placement, error) {
	r.seen(p)
	r.got = f
	return []Placement{}, nil
}

// The place tool's schema names the field and its operators, and the
// SDK's validation lets a condition on it through to the backend as it
// was sent: the proxy's place tool and the daemon's own share this
// schema.
func TestPlaceToolTakesALeasesFilter(t *testing.T) {
	b := &recordingBackend{}
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, b)
	list, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var field string
	for _, tool := range list.Tools {
		if tool.Name != ToolPlace {
			continue
		}
		raw, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		var schema struct {
			Properties struct {
				Filter struct {
					Properties struct {
						All struct {
							Items struct {
								Properties struct {
									Field struct {
										Description string `json:"description"`
									} `json:"field"`
								} `json:"properties"`
							} `json:"items"`
						} `json:"all"`
					} `json:"properties"`
				} `json:"filter"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatal(err)
		}
		field = schema.Properties.Filter.Properties.All.Items.Properties.Field.Description
	}
	for _, want := range []string{"leases", "contains", "ne", "exists"} {
		if !strings.Contains(field, want) {
			t.Errorf("the field description does not name %s: %q", want, field)
		}
	}
	res, obj, _ := call(t, cs, ctx, ToolPlace, map[string]any{"filter": map[string]any{
		"all": []any{map[string]any{"field": "leases", "op": "ne", "value": "gpu:0"}},
	}})
	if res.IsError {
		t.Fatalf("a leases condition was refused: %+v", res.Content)
	}
	if _, ok := obj["targets"]; !ok {
		t.Fatalf("result %v", obj)
	}
	want := wire.Condition{Field: "leases", Op: "ne", Value: json.RawMessage(`"gpu:0"`)}
	if len(b.got.All) != 1 || b.got.All[0].Field != want.Field || b.got.All[0].Op != want.Op || string(b.got.All[0].Value) != string(want.Value) {
		t.Fatalf("the backend saw %+v, want %+v", b.got.All, want)
	}
}
