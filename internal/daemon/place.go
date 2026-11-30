package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// methodPlace is the RPC's name (PROTOCOL section 7).
const methodPlace = "reeve.place"

// place is reeve.place: the Filter of PROTOCOL section 5 over the fleet view
// the caller has, the cards reeve.fleet answers to the same principal, lower
// load first with the reason on each (placement). It is gated as reeve.fleet
// is: any resolved principal; an unresolved caller is refused before the
// dispatch. filter is required and is read as strictly as the place tool's
// schema (additionalProperties false, field and op on every condition): an
// unknown key, a list that is not one, a condition without its field or its
// operator, or an operator outside section 5, is -32602 invalid_params. A
// null list is an absent one: a filter with only any arrives as
// {"all":null,...} from every Go client. limit absent or 0 is no cap, a
// negative one is -32602. The answer is mcpface.PlaceResult, so an empty
// placement is {"targets":[]}, never null.
func (s *Server) place(req *wire.Request, p wire.Principal) (any, *wire.Error) {
	var params struct {
		Filter *json.RawMessage `json:"filter"`
		Limit  int              `json:"limit"`
	}
	if e := wire.DecodeParams(req, &params); e != nil {
		return nil, e
	}
	if params.Filter == nil {
		return nil, wire.NewError(wire.CodeInvalidParams, "invalid_params", "filter is required: {all:[{field, op, value?}], any:[...]} (PROTOCOL section 5)")
	}
	filter, err := decodeFilter(*params.Filter)
	if err != nil {
		return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "filter %v", err)
	}
	res, e := s.placement(p, filter, params.Limit)
	if e != nil {
		return nil, e
	}
	return res, nil
}

// placement is reeve.place's answer for a decoded Filter, the one
// implementation behind the RPC and the daemon's own place tool (mcp.go):
// mcpface.Evaluate over s.fleet(p), which is this node plus the cached peers
// in the caller's tier. The proxy's place tool reaches it over reeve.place,
// so every face gives the same order and the same reasons. limit 0 is no
// cap, a negative one is invalid_params. An empty answer is an empty list.
func (s *Server) placement(p wire.Principal, filter wire.Filter, limit int) (mcpface.PlaceResult, *wire.Error) {
	if limit < 0 {
		return mcpface.PlaceResult{}, wire.Errf(wire.CodeInvalidParams, "invalid_params", "limit %d is negative", limit)
	}
	targets, err := mcpface.Evaluate(s.fleet(p), filter, limit)
	if err != nil {
		var we *wire.Error
		if !errors.As(err, &we) {
			s.log.Error("place", "err", err.Error())
			return mcpface.PlaceResult{}, wire.NewError(wire.CodeInternalError, "internal_error", "the filter could not be evaluated")
		}
		return mcpface.PlaceResult{}, we
	}
	if targets == nil {
		targets = []mcpface.Placement{}
	}
	return mcpface.PlaceResult{Targets: targets}, nil
}

// decodeFilter reads one Filter the way the place tool's schema takes it:
// an object with all and any only, each condition an object with field, op
// and value only, and field and op present. The operators themselves are the
// evaluator's check (mcpface.Match), which answers the same code.
func decodeFilter(raw json.RawMessage) (wire.Filter, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f wire.Filter
	if err := dec.Decode(&f); err != nil {
		if field, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok {
			return wire.Filter{}, fmt.Errorf("has no key %s (all, any; a condition: field, op, value)", field)
		}
		return wire.Filter{}, errors.New("is not a Filter: {all:[{field, op, value?}], any:[...]}")
	}
	for _, cond := range slices.Concat(f.All, f.Any) {
		switch {
		case cond.Field == "":
			return wire.Filter{}, fmt.Errorf("has a condition with op %q and no field", cond.Op)
		case cond.Op == "":
			return wire.Filter{}, fmt.Errorf("has a condition on %q with no op", cond.Field)
		}
	}
	return f, nil
}
