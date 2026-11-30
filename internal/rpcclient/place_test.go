package rpcclient

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// roundTripped is v as the wire carries it: what a client decodes from the
// daemon's answer, so a typed want compares equal to a typed got.
func roundTripped(t *testing.T, v any) any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// Place is reeve.place with {filter, limit?}: limit only when positive, the
// filter as given. The answer is the daemon's {targets:[{card, reason}]}
// decoded, and its error answer comes back as the *wire.Error.
func TestPlaceCarriesTheFilterAndTheLimitAndDecodesTheTargets(t *testing.T) {
	want := mcpface.PlaceResult{Targets: []mcpface.Placement{
		{Card: wire.Card{Schema: wire.CardSchema, NodeID: "ed19:0a0b", Name: "mac-studio", OS: "macos", Load: wire.Load{CPU1m: 0.1}}, Reason: "cpu1m 0.10, mem unknown; presence "},
		{Card: wire.Card{Schema: wire.CardSchema, NodeID: "ed19:9c1a7f04", Name: "testbox", OS: "darwin"}, Reason: "cpu1m 0.00, mem unknown; presence "},
	}}
	f := startFakeRPC(t, func(method string, _ map[string]any) (any, *wire.Error) {
		if method != "reeve.place" {
			return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
		}
		return want, nil
	})
	c := f.client(t)
	ctx := context.Background()
	filter := wire.Filter{All: []wire.Condition{{Field: "os", Op: "eq", Value: json.RawMessage(`"macos"`)}}}
	got, err := c.Place(ctx, filter, 2)
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(mcpface.PlaceResult{Targets: got}); string(raw) != mustJSON(t, want) {
		t.Fatalf("place decoded %+v, want %+v", got, want)
	}
	if p := f.last("reeve.place"); !reflect.DeepEqual(p, roundTripped(t, map[string]any{"filter": filter, "limit": 2})) {
		t.Fatalf("params %v", p)
	}
	// A zero limit is the evaluator's default and is not sent.
	if got, err = c.Place(ctx, wire.Filter{}, 0); err != nil || len(got) != 2 {
		t.Fatalf("place without a limit: %+v %v", got, err)
	}
	if p := f.last("reeve.place"); !reflect.DeepEqual(p, roundTripped(t, map[string]any{"filter": wire.Filter{}})) {
		t.Fatalf("params with no limit %v", p)
	}
	if want := []string{"reeve.place", "reeve.place"}; !reflect.DeepEqual(f.methods(), want) {
		t.Fatalf("calls %v, want %v", f.methods(), want)
	}
	// An error answer is the daemon's, reason included.
	bad := wire.NewError(wire.CodeInvalidParams, "invalid_params", `filter operator "matches" is not one of eq, ne`)
	f.handle = func(string, map[string]any) (any, *wire.Error) { return nil, bad }
	if _, err = c.Place(ctx, wire.Filter{}, 0); !reflect.DeepEqual(err, error(bad)) {
		t.Fatalf("the daemon's error did not come back: %v", err)
	}
	// Nothing answering is a DialError, not a decoded placement.
	closed, err := New("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	var de *DialError
	if targets, err := closed.Place(ctx, wire.Filter{}, 0); !errors.As(err, &de) || targets != nil {
		t.Fatalf("no daemon: %+v %v", targets, err)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Against a real daemon over the control endpoint, Place is the owner's
// placement over the node's own card, and the daemon's refusals of a bad
// filter or a negative limit are its invalid_params.
func TestPlaceOverTheControlEndpoint(t *testing.T) {
	c := serveControl(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := c.Place(ctx, wire.Filter{All: []wire.Condition{}}, 0)
	if err != nil || len(got) != 1 || got[0].Card.NodeID != "ed19:9c1a7f04" || got[0].Reason == "" {
		t.Fatalf("place: %+v %v", got, err)
	}
	if got, err = c.Place(ctx, wire.Filter{}, 0); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("an empty placement must decode as an empty list: %+v %v", got, err)
	}
	for _, call := range []func() error{
		func() error {
			_, err := c.Place(ctx, wire.Filter{All: []wire.Condition{{Field: "os", Op: "matches"}}}, 0)
			return err
		},
		func() error { _, err := c.Place(ctx, wire.Filter{All: []wire.Condition{}}, -1); return err },
	} {
		var we *wire.Error
		if err := call(); !errors.As(err, &we) || we.Code != wire.CodeInvalidParams || we.Data.Reason != "invalid_params" {
			t.Fatalf("got %v, want -32602 invalid_params", err)
		}
	}
}
