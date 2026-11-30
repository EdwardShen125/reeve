package daemon

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// placeServer is a daemon whose fleet caches one signed peer card,
// mac-studio, lighter than this node and the only card with a measured
// memory use. The owner sees it as cached; a paired principal as the
// principal projection, unsigned (TestFleetProjectsPeerCardsForNonOwners).
func placeServer(t *testing.T, r identity.Resolver) testSrv {
	t.Helper()
	now := time.Now().UTC()
	peerPub, peerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peer := builtCard(now)
	peer.NodeID, peer.Name, peer.OS, peer.Arch = "ed19:0a0b0c0d0e0f1011", "mac-studio", "macos", "arm64"
	peer.Load = wire.Load{CPU1m: 0.05, MemUsed: ptr(0.10)}
	signed, err := card.Sign(peer, peerPriv)
	if err != nil {
		t.Fatal(err)
	}
	ts := newServerWith(t, r)
	fl := fleet.New(fleet.Options{Keys: func(string) (ed25519.PublicKey, bool) { return peerPub, true }})
	if err := fl.Put("http://10.0.0.5:4747", signed, now); err != nil {
		t.Fatal(err)
	}
	ts.s.opt.Fleet = fl
	own := ts.s.Card()
	own.Load = wire.Load{CPU1m: 0.40, MemUsed: ptr(0.30)}
	ts.s.SetCard(own)
	return ts
}

// fleetCards is what reeve.fleet answers h, decoded as the cards they are.
func fleetCards(t *testing.T, h http.Handler, remote string) []wire.Card {
	t.Helper()
	var cards []wire.Card
	if _, resp := rpc(t, h, remote, "reeve.fleet", nil, nil); resp.Error != nil {
		t.Fatal(resp.Error)
	} else if err := resultInto(t, resp, &cards); err != nil {
		t.Fatal(err)
	}
	return cards
}

func placeCond(field, op string, v any) wire.Condition {
	b, _ := json.Marshal(v)
	return wire.Condition{Field: field, Op: op, Value: b}
}

// reeve.place over the owner's control endpoint is mcpface.Evaluate over
// reeve.fleet's answer to the same principal: the same cards, in the same
// order, with the same reasons; limit cuts the list; an empty answer is []
// on the wire, never null.
func TestPlaceIsTheEvaluatorOverTheFleet(t *testing.T) {
	ts := placeServer(t, identity.Chain{})
	cards := fleetCards(t, ts.ctl, "127.0.0.1:1")
	if len(cards) != 2 {
		t.Fatalf("fleet %+v", cards)
	}
	for _, tc := range []struct {
		name   string
		filter wire.Filter
		limit  any // nil: the key is absent
	}{
		{"everything", wire.Filter{All: []wire.Condition{}}, nil},
		{"everything, limit 1", wire.Filter{All: []wire.Condition{}}, 1},
		{"everything, limit 0", wire.Filter{All: []wire.Condition{}}, 0},
		{"by os", wire.Filter{All: []wire.Condition{placeCond("os", "eq", "macos")}}, nil},
		{"by load", wire.Filter{All: []wire.Condition{placeCond("load.cpu1m", "lt", 0.5), placeCond("load.memUsed", "exists", nil)}}, nil},
		{"any", wire.Filter{Any: []wire.Condition{placeCond("os", "eq", "windows"), placeCond("name", "in", []string{"mac-studio"})}}, nil},
		{"nothing", wire.Filter{}, nil},
	} {
		params := map[string]any{"filter": tc.filter}
		limit := 0
		if tc.limit != nil {
			params["limit"] = tc.limit
			limit = tc.limit.(int)
		}
		rec, resp := rpc(t, ts.ctl, "127.0.0.1:1", "reeve.place", params, nil)
		if resp.Error != nil {
			t.Fatalf("%s: %+v", tc.name, resp.Error)
		}
		want, err := mcpface.Evaluate(cards, tc.filter, limit)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var got mcpface.PlaceResult
		if err := resultInto(t, resp, &got); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if len(want) == 0 {
			if got.Targets == nil || !strings.Contains(rec.Body.String(), `"targets":[]`) {
				t.Fatalf("%s: an empty answer came as %s, want targets:[]", tc.name, rec.Body.String())
			}
			continue
		}
		if !reflect.DeepEqual(got.Targets, want) {
			t.Fatalf("%s: place answered %+v, want the evaluator over reeve.fleet %+v", tc.name, got.Targets, want)
		}
	}
}

// A filter the place tool's schema would refuse, and a negative limit, are
// -32602 invalid_params; the operators are section 5's, as the evaluator
// says.
func TestPlaceRefusesABadFilterAndANegativeLimit(t *testing.T) {
	_, h := newServer(t)
	body := func(p string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"reeve.place","params":` + p + `}`
	}
	if _, resp := rpcRaw(t, h, "127.0.0.1:1", body(`{"filter":{"all":[]}}`)); resp.Error != nil {
		t.Fatalf("a good call: %+v", resp.Error)
	}
	for _, p := range []string{
		`{}`,
		`{"filter":null}`,
		`{"filter":"all"}`,
		`{"filter":{"all":"x"}}`,
		`{"filter":{"all":[{"field":"os","op":"eq"}],"other":1}}`,
		`{"filter":{"all":[{"field":"os","op":"eq","value":"macos","extra":1}]}}`,
		`{"filter":{"all":[{"op":"eq","value":"macos"}]}}`,
		`{"filter":{"all":[{"field":"os"}]}}`,
		`{"filter":{"all":[{"field":"os","op":"matches","value":"macos"}]}}`,
		`{"filter":{"all":[{"field":"os","op":"in","value":"macos"}]}}`,
		`{"filter":{"all":[]},"limit":-1}`,
		`{"filter":{"all":[]},"limit":1.5}`,
		`{"filter":{"all":[]},"limit":"1"}`,
	} {
		_, resp := rpcRaw(t, h, "127.0.0.1:1", body(p))
		if resp.Error == nil || resp.Error.Code != wire.CodeInvalidParams || resp.Error.Data.Reason != "invalid_params" {
			t.Errorf("%s: got %+v, want -32602 invalid_params", p, resp.Error)
			continue
		}
		if !strings.Contains(resp.Error.Message, "filter") && !strings.Contains(p, "limit") {
			t.Errorf("%s: the message does not name the filter: %q", p, resp.Error.Message)
		}
	}
}

// A paired principal is placed over the fleet as it sees it, the cards
// reeve.fleet answers it: the peer card without its signature and owner
// facts, which is not the fleet the owner is placed over.
func TestPlaceForAPeerIsOverItsTrimmedFleet(t *testing.T) {
	ts := placeServer(t, fakeResolver{owner: false})
	filter := wire.Filter{All: []wire.Condition{}}
	cards := fleetCards(t, ts.h, "10.0.0.9:1")
	var got mcpface.PlaceResult
	if _, resp := rpc(t, ts.h, "10.0.0.9:1", "reeve.place", map[string]any{"filter": filter}, nil); resp.Error != nil {
		t.Fatal(resp.Error)
	} else if err := resultInto(t, resp, &got); err != nil {
		t.Fatal(err)
	}
	want, err := mcpface.Evaluate(cards, filter, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Targets) != 2 || !reflect.DeepEqual(got.Targets, want) {
		t.Fatalf("a peer's placement %+v, want the evaluator over its fleet %+v", got.Targets, want)
	}
	for _, pl := range got.Targets {
		if pl.Card.NodeID != ts.s.Card().NodeID && (pl.Card.Sig != nil || pl.Card.Agents[0].Profile != "") {
			t.Fatalf("a peer was placed over the owner's copy of a peer card: sig=%+v agents=%+v", pl.Card.Sig, pl.Card.Agents)
		}
	}
	var owner mcpface.PlaceResult
	if _, resp := rpc(t, ts.ctl, "127.0.0.1:1", "reeve.place", map[string]any{"filter": filter}, nil); resp.Error != nil {
		t.Fatal(resp.Error)
	} else if err := resultInto(t, resp, &owner); err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(owner.Targets, got.Targets) {
		t.Fatal("the owner and a peer were placed over the same cards")
	}
}

// An unresolved caller is refused before the dispatch, as for every method
// but the two pairing ones.
func TestPlaceFromAnUnresolvedCallerIsPrincipalUnknown(t *testing.T) {
	ts := placeServer(t, identity.Chain{})
	_, resp := rpc(t, ts.h, "10.0.0.9:1", "reeve.place", map[string]any{"filter": wire.Filter{All: []wire.Condition{}}}, nil)
	if resp.Error == nil || resp.Error.Code != wire.CodePrincipalUnknown || resp.Error.Data.Reason != "principal_unknown" {
		t.Fatalf("got %+v", resp.Error)
	}
}
