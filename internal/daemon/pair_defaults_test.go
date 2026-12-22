package daemon

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// approve's defaults: the surfaces are what the request asked for, and
// owner is true for the first pairing a fresh machine gets — the person at
// the keyboard is its owner — and false after that, or when owner.nodes
// already names one, unless the owner says --owner.
func TestPairingApproveDefaultsToTheRequestAndTheFirstOwner(t *testing.T) {
	srv := newPairSrv(t, nil)
	a := newCaller(t)
	id := a.request(t, srv.url, []string{"exec", "delegate", "transfer"})

	// No surfaces named: what was asked for.
	resp, err := call(t, srv.ctl, "reeve.pending.approve", map[string]any{"pairingId": id})
	var rec pairingRecord
	if err := json.Unmarshal(mustOK(t, resp, err), &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Owner != true || len(rec.Surfaces) != 3 || rec.Surfaces[0] != "exec" || rec.Surfaces[2] != "transfer" {
		t.Fatalf("first approval on a fresh machine: %+v", rec)
	}
	ps, _ := srv.s.opt.Jobs.Pairings()
	if len(ps) != 1 || !ps[0].Owner {
		t.Fatalf("the first pairing is not an owner: %+v", ps)
	}

	// The second caller is not an owner unless the owner says so.
	b := newCaller(t)
	id2 := b.request(t, srv.url, []string{"exec"})
	resp, err = call(t, srv.ctl, "reeve.pending.approve", map[string]any{"pairingId": id2, "surfaces": []string{"exec"}})
	if err := json.Unmarshal(mustOK(t, resp, err), &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Owner {
		t.Fatalf("a second pairing became an owner by default: %+v", rec)
	}
	c := newCaller(t)
	id3 := c.request(t, srv.url, []string{"exec"})
	resp, err = call(t, srv.ctl, "reeve.pending.approve", map[string]any{"pairingId": id3, "surfaces": []string{"exec"}, "owner": true})
	if err := json.Unmarshal(mustOK(t, resp, err), &rec); err != nil {
		t.Fatal(err)
	}
	if !rec.Owner {
		t.Fatalf("--owner was not honored: %+v", rec)
	}

	// --no-owner on the first pairing of a fresh machine is honored too.
	srv2 := newPairSrv(t, nil)
	d := newCaller(t)
	id4 := d.request(t, srv2.url, []string{"exec"})
	resp, err = call(t, srv2.ctl, "reeve.pending.approve", map[string]any{"pairingId": id4, "surfaces": []string{"exec"}, "owner": false})
	if err := json.Unmarshal(mustOK(t, resp, err), &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Owner {
		t.Fatalf("--no-owner was not honored: %+v", rec)
	}

	// A machine whose config already names owners is not fresh.
	srv3 := newPairSrv(t, func(c *config.Config) { c.Owner.Nodes = []string{"ed19:0a0b0c0d0e0f1011"} })
	e := newCaller(t)
	id5 := e.request(t, srv3.url, []string{"exec"})
	resp, err = call(t, srv3.ctl, "reeve.pending.approve", map[string]any{"pairingId": id5})
	if err := json.Unmarshal(mustOK(t, resp, err), &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Owner || len(rec.Surfaces) != 1 {
		t.Fatalf("a machine with owner.nodes gave owner by default: %+v", rec)
	}

	// A request may say it wants to be owner; that is the owner's to
	// grant, and the wish is what pending list shows.
	f := newCaller(t)
	cl, err := rpcclient.New(srv3.url, rpcclient.Credentials{Key: f.sign})
	if err != nil {
		t.Fatal(err)
	}
	err = cl.Call(context.Background(), "reeve.pair.request", map[string]any{
		"nodeId": f.nodeID, "signingKey": base64.StdEncoding.EncodeToString(f.sign.Public().(ed25519.PublicKey)),
		"encryptionKey": base64.StdEncoding.EncodeToString(f.encPub), "surfaces": []string{"exec"}, "owner": true,
	}, nil)
	var we *wire.Error
	if !errors.As(err, &we) || we.Data.PairingID == "" {
		t.Fatalf("request with owner:true: %v", err)
	}
	var list []pendingView
	resp, err = call(t, srv3.ctl, "reeve.pending.list", map[string]any{})
	if err := json.Unmarshal(mustOK(t, resp, err), &list); err != nil {
		t.Fatal(err)
	}
	var shown *pendingView
	for i := range list {
		if list[i].PairingID == we.Data.PairingID {
			shown = &list[i]
		}
	}
	if shown == nil || !shown.Owner {
		t.Fatalf("the request's owner wish is not shown: %+v", list)
	}
}
