package daemon

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// resolveResult is reeve.fleet.resolve's answer: the address a target was
// cached under, and the card it served, with the stale hint.
type resolveResult struct {
	Addr   string `json:"addr"`
	NodeID string `json:"nodeId"`
	Name   string `json:"name"`
	Stale  bool   `json:"stale"`
}

// handleResolve answers reeve.fleet.resolve, the control endpoint's lookup
// for the CLI: `pair request --to` names a node the static list or mDNS
// showed, and this is where its address comes from. The owner only: the
// discovery cache is this machine's business, not a caller's. A name two
// cached nodes carry is refused as ambiguous rather than resolved by
// address order: an mDNS name is unauthenticated, and a node id is not.
func (s *Server) handleResolve(p wire.Principal, req *wire.Request) (any, *wire.Error) {
	if !p.Owner {
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", req.Method)
	}
	var params struct {
		Target string `json:"target"`
	}
	if e := wire.DecodeParams(req, &params); e != nil {
		return nil, e
	}
	if params.Target == "" {
		return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "target is required")
	}
	var peers []fleet.Peer
	if s.opt.Fleet != nil {
		peers = s.opt.Fleet.Resolve(params.Target)
	}
	switch len(peers) {
	case 0:
		return nil, wire.Errf(wire.CodeInvalidParams, "not_found", "no configured or discovered node is named %q here; reeve list shows them", params.Target)
	case 1:
		r := peers[0]
		return resolveResult{Addr: r.Addr, NodeID: r.NodeID, Name: r.Name, Stale: r.Stale}, nil
	}
	parts := make([]string, len(peers))
	for i, r := range peers {
		parts[i] = fmt.Sprintf("%s (%s)", r.Addr, r.NodeID)
	}
	return nil, wire.Errf(wire.CodeInvalidParams, "ambiguous", "%d cached nodes are named %q: %s; name a node id", len(peers), params.Target, strings.Join(parts, ", "))
}

// handleFleetRefresh answers reeve.fleet.refresh: the owner's nudge that
// re-reads the pairings file and the network, so a node just paired is a
// peer now instead of on the next tick. The answer is empty — the cards
// come from reeve.fleet — and a peer that is away is not an error here:
// the tick retries it. Owner only (the control endpoint).
func (s *Server) handleFleetRefresh(p wire.Principal, req *wire.Request) (any, *wire.Error) {
	if !p.Owner {
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", req.Method)
	}
	if s.opt.Fleet != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = s.opt.Fleet.Refresh(ctx)
	}
	return map[string]any{}, nil
}
