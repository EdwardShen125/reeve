package daemon

import (
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/wire"
)

func TestFleetResolveNamesAnAddress(t *testing.T) {
	now := time.Now().UTC()
	peer := builtCard(now)
	peer.NodeID, peer.Name = "ed19:0a0b0c0d0e0f1011", "mac-studio"
	v := card.StrangerView(peer)
	trimmed := wire.Card{Schema: v.Schema, NodeID: v.NodeID, Name: v.Name, OS: v.OS, Presence: v.Presence, Trimmed: v.Trimmed}
	fl := fleet.New(fleet.Options{})
	if err := fl.Put("https://10.0.0.5:4747", trimmed, now); err != nil {
		t.Fatal(err)
	}
	ts := newServerWith(t, fakeResolver{owner: true})
	ts.s.opt.Fleet = fl

	var r resolveResult
	_, resp := rpc(t, ts.ctl, "127.0.0.1:1", "reeve.fleet.resolve", map[string]any{"target": "mac-studio"}, nil)
	if resp.Error != nil {
		t.Fatal(resp.Error)
	}
	if err := resultInto(t, resp, &r); err != nil {
		t.Fatal(err)
	}
	if r.Addr != "https://10.0.0.5:4747" || r.NodeID != peer.NodeID || r.Name != "mac-studio" || r.Stale {
		t.Fatalf("resolved %+v", r)
	}
	// The node id names it too.
	_, resp = rpc(t, ts.ctl, "127.0.0.1:1", "reeve.fleet.resolve", map[string]any{"target": peer.NodeID}, nil)
	if resp.Error != nil {
		t.Fatal(resp.Error)
	}
	if err := resultInto(t, resp, &r); err != nil {
		t.Fatal(err)
	}
	if r.Addr != "https://10.0.0.5:4747" {
		t.Fatalf("by node id: %+v", r)
	}
	// A name nobody has is not_found, with where to look.
	_, resp = rpc(t, ts.ctl, "127.0.0.1:1", "reeve.fleet.resolve", map[string]any{"target": "nobody"}, nil)
	if resp.Error == nil || resp.Error.Code != wire.CodeInvalidParams || resp.Error.Data == nil || resp.Error.Data.Reason != "not_found" {
		t.Fatalf("unknown target: %+v", resp.Error)
	}
	_, resp = rpc(t, ts.ctl, "127.0.0.1:1", "reeve.fleet.resolve", map[string]any{}, nil)
	if resp.Error == nil || resp.Error.Code != wire.CodeInvalidParams {
		t.Fatalf("no target: %+v", resp.Error)
	}
	// A stranger on the network face never sees the method.
	ts2 := newServerWith(t, fakeResolver{owner: false})
	ts2.s.opt.Fleet = fl
	_, resp = rpc(t, ts2.h, "10.0.0.9:1", "reeve.fleet.resolve", map[string]any{"target": "mac-studio"}, nil)
	if resp.Error == nil || resp.Error.Code != wire.CodeMethodNotFound {
		t.Fatalf("a stranger resolved: %+v", resp.Error)
	}
}

// A name two cached nodes carry is refused, not resolved by address order.
func TestFleetResolveRefusesAnAmbiguousName(t *testing.T) {
	now := time.Now().UTC()
	fl := fleet.New(fleet.Options{})
	for addr, id := range map[string]string{"https://10.0.0.5:4747": "ed19:0a0b0c0d0e0f1011", "https://10.0.0.6:4747": "ed19:0a0b0c0d0e0f1022"} {
		c := builtCard(now)
		c.NodeID, c.Name = id, "mac-studio"
		v := card.StrangerView(c)
		if err := fl.Put(addr, wire.Card{Schema: v.Schema, NodeID: v.NodeID, Name: v.Name, OS: v.OS, Presence: v.Presence, Trimmed: v.Trimmed}, now); err != nil {
			t.Fatal(err)
		}
	}
	ts := newServerWith(t, fakeResolver{owner: true})
	ts.s.opt.Fleet = fl
	_, resp := rpc(t, ts.ctl, "127.0.0.1:1", "reeve.fleet.resolve", map[string]any{"target": "mac-studio"}, nil)
	if resp.Error == nil || resp.Error.Code != wire.CodeInvalidParams || resp.Error.Data == nil || resp.Error.Data.Reason != "ambiguous" ||
		!strings.Contains(resp.Error.Message, "10.0.0.5") || !strings.Contains(resp.Error.Message, "10.0.0.6") {
		t.Fatalf("ambiguous name: %+v", resp.Error)
	}
	_, resp = rpc(t, ts.ctl, "127.0.0.1:1", "reeve.fleet.resolve", map[string]any{"target": "ed19:0a0b0c0d0e0f1022"}, nil)
	if resp.Error != nil {
		t.Fatalf("a node id is unambiguous: %+v", resp.Error)
	}
}
