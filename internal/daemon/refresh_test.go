package daemon

import (
	"slices"
	"testing"

	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// reeve.fleet.refresh is the owner's nudge after a pairing landed: the
// fleet re-reads the pairings, so the node is a peer now rather than on
// the next tick. A stranger on the network face never sees the method.
func TestFleetRefreshReadsThePairingsNow(t *testing.T) {
	paired := map[string]string{}
	fl := fleet.New(fleet.Options{Paired: func() map[string]string { return paired }})
	ts := newServerWith(t, fakeResolver{owner: true})
	ts.s.opt.Fleet = fl
	if got := fl.Peers(); len(got) != 0 {
		t.Fatalf("Peers() before any pairing: %v", got)
	}
	paired["https://10.0.0.5:4747"] = "ed19:0a0b0c0d0e0f1011"
	if got := fl.Peers(); len(got) != 1 {
		t.Fatalf("Peers() before the nudge: %v", got)
	}
	_, resp := rpc(t, ts.ctl, "127.0.0.1:1", "reeve.fleet.refresh", map[string]any{}, nil)
	if resp.Error != nil {
		t.Fatal(resp.Error)
	}
	if got := fl.Peers(); !slices.Equal(got, []string{"https://10.0.0.5:4747"}) {
		t.Fatalf("Peers() after the nudge: %v", got)
	}

	ts2 := newServerWith(t, fakeResolver{owner: false})
	ts2.s.opt.Fleet = fl
	_, resp = rpc(t, ts2.h, "10.0.0.9:1", "reeve.fleet.refresh", map[string]any{}, nil)
	if resp.Error == nil || resp.Error.Code != wire.CodeMethodNotFound {
		t.Fatalf("a stranger refreshed: %+v", resp.Error)
	}
}
