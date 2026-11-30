package rpcclient

import (
	"context"

	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// placeParams is reeve.place's params as the protocol spells them: the
// Filter of section 5, and a limit only when there is one.
type placeParams struct {
	Filter wire.Filter `json:"filter"`
	Limit  int         `json:"limit,omitempty"`
}

// Place is reeve.place (PROTOCOL section 7): the Filter evaluated by the
// daemon over the fleet view it answers this caller (this node and the
// cached peers, in the caller's tier), lower load first with the reason on
// each. limit caps the list; 0 is the evaluator's default, no cap, and is
// not sent. The targets are mcpface.Placement, the shape the place tool
// answers; an empty placement is an empty list. An error answer is the
// daemon's *wire.Error (a filter the daemon refuses is its invalid_params).
func (c *Client) Place(ctx context.Context, filter wire.Filter, limit int) ([]mcpface.Placement, error) {
	var r mcpface.PlaceResult
	if err := c.Call(ctx, "reeve.place", placeParams{Filter: filter, Limit: limit}, &r); err != nil {
		return nil, err
	}
	return r.Targets, nil
}
