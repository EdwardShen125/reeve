package daemon

import "github.com/EdwardShen125/reeve/internal/wire"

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
// discovery cache is this machine's business, not a caller's.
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
	c, ok := s.peer(params.Target)
	if !ok || s.opt.Fleet == nil {
		return nil, wire.Errf(wire.CodeInvalidParams, "not_found", "no configured or discovered node is named %q here; reeve list shows them", params.Target)
	}
	addr, _ := s.opt.Fleet.Addr(params.Target)
	return resolveResult{Addr: addr, NodeID: c.NodeID, Name: c.Name, Stale: c.Stale}, nil
}
