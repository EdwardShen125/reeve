package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// mcpMethodHeader routes a POST /v1/rpc to the MCP face (PROTOCOL section
// 12): one POST per request, Mcp-Method and Mcp-Name in the header. The
// reeve.* RPC carries no such header. The SDK checks the headers against the
// body itself for the 2026-07-28 protocol.
const mcpMethodHeader = "Mcp-Method"

// pauseGrace is how long Exec waits for a job that needs approval to reach
// auth-required, so the answer carries the request. The daemon publishes
// that state once the requests are readable, which is a few store writes
// after run returns submitted; a job still on its way is answered as it is.
const pauseGrace = 5 * time.Second

// backend is the daemon's in-process mcpface.Backend: every method calls the
// daemon's own methods for the principal the request resolved to.
func (s *Server) backend() mcpface.Backend { return mcpBackend{s} }

// newMCP is the one MCP server the daemon mounts, and the SDK handler that
// serves it stateless on POST /v1/rpc.
func (s *Server) newMCP() (*mcp.Server, http.Handler) {
	server := mcpface.New(s.backend(), s.opt.Version)
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{
		Stateless:                    true,
		MaxRequestBodyBytes:          wire.MaxBody,
		PropagateRequestCancellation: true,
	})
	return server, handler
}

// handleMCP hands the request to the SDK with the principal of the face it
// arrived on: the owner over the control endpoint, whatever the resolvers
// said on the network face. Nothing reads the body first: the signature
// verifier that comes later needs the raw bytes, and the SDK peeks at the
// body and restores it itself. An unresolved caller, or a resolver that
// failed, reaches the tools unresolved and every one of them answers
// principal_unknown: resolution never falls through to allow.
func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	p, ok, err := s.principal(r)
	if err != nil {
		s.log.Warn("mcp", "err", err.Error())
		ok = false
	}
	s.mcpHandler.ServeHTTP(w, r.WithContext(mcpface.WithPrincipal(r.Context(), p, ok)))
}

type mcpBackend struct{ s *Server }

var _ mcpface.Backend = mcpBackend{}

// call runs one of the daemon's own job methods for the principal, exactly
// as the RPC dispatcher does: the owner's surface check and the param
// decoding included.
func (b mcpBackend) call(ctx context.Context, p wire.Principal, method string, params any) (any, *wire.Error) {
	if b.s.opt.Jobs == nil {
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "this daemon runs no jobs")
	}
	raw, err := json.Marshal(params)
	if err != nil {
		return nil, b.s.internal(err)
	}
	return b.s.handleJobMethod(ctx, &wire.Request{Method: method, Params: raw}, p)
}

// Describe is reeve.describe: this node's card in the caller's tier, or a
// cached peer's. includeStale is the one thing the RPC form does not have: a
// card past expiresAt is stale_card (-32004) unless the caller asks for it,
// and then comes back with stale:true (PROTOCOL section 5).
func (b mcpBackend) Describe(_ context.Context, p wire.Principal, target string, includeStale bool) (wire.Card, error) {
	var c wire.Card
	switch {
	case target == "" || target == b.s.opt.Config.Node.Name || target == b.s.Card().NodeID:
		c = b.s.viewCard(p)
	default:
		peer, ok := b.s.peer(target)
		if !ok {
			return wire.Card{}, wire.Errf(wire.CodeTargetUnavailable, "target_unavailable", "unknown target %q", target)
		}
		c = peerView(p, peer)
	}
	if c.Stale && !includeStale {
		return wire.Card{}, wire.Errf(wire.CodeStaleCard, "stale_card", "the card for %q expired at %s; call again with includeStale", c.Name, c.ExpiresAt.Format(time.RFC3339))
	}
	return c, nil
}

// Place evaluates the Filter over this node and the cached fleet, in the
// caller's tier, with the face's evaluator: the order and the reasons are
// the proxy's too, since it runs the same function over reeve.fleet.
func (b mcpBackend) Place(_ context.Context, p wire.Principal, filter wire.Filter, limit int) ([]mcpface.Placement, error) {
	return mcpface.Evaluate(b.s.fleet(p), filter, limit)
}

// Exec is prepare and run in one call (PROTOCOL section 8.1). A plan the
// policy pre-approved answers the job as run returned it. A plan that needs
// a human answers once the job is auth-required, with its pending request.
func (b mcpBackend) Exec(ctx context.Context, p wire.Principal, r mcpface.ExecRequest) (mcpface.ExecResult, error) {
	res, werr := b.call(ctx, p, "reeve.exec.prepare", r)
	if werr != nil {
		return mcpface.ExecResult{}, werr
	}
	plan, _ := res.(wire.Plan)
	res, werr = b.call(ctx, p, "reeve.exec.run", struct {
		PlanID string `json:"planId"`
	}{plan.PlanID})
	if werr != nil {
		return mcpface.ExecResult{}, werr
	}
	job, _ := res.(wire.Job)
	if !plan.NeedsApproval {
		return mcpface.ExecResult{Job: &job}, nil
	}
	job = b.awaitPause(ctx, job.JobID)
	req := b.pendingRequest(job.JobID)
	if req == nil {
		return mcpface.ExecResult{Job: &job}, nil
	}
	return mcpface.ExecResult{Job: &job, Approval: req}, nil
}

// awaitPause waits for a job to reach auth-required or a terminal state
// (the policy recheck at run can still reject it), for at most pauseGrace.
func (b mcpBackend) awaitPause(ctx context.Context, jobID string) wire.Job {
	deadline := time.Now().Add(pauseGrace)
	for {
		j, ok, err := b.s.opt.Jobs.Job(jobID)
		if err != nil || !ok {
			return wire.Job{}
		}
		if j.State == wire.JobAuthRequired || terminal(j.State) || time.Now().After(deadline) || ctx.Err() != nil {
			return j
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// pendingRequest is the job's request nobody has answered, if any.
func (b mcpBackend) pendingRequest(jobID string) *wire.ApprovalRequest {
	list, err := b.s.opt.Jobs.Approvals(jobID)
	if err != nil {
		return nil
	}
	for _, a := range list {
		if !a.Approval.Decided() {
			req := a.Approval.Request
			return &req
		}
	}
	return nil
}

// JobEvents is reeve.jobs.events with the cursor as the decimal string the
// MCP face carries (PROTOCOL section 12); once the state is terminal the
// job comes along, so a polling client holds the whole result.
func (b mcpBackend) JobEvents(ctx context.Context, p wire.Principal, jobID, cursor string, limit, waitMs int) (mcpface.EventsPage, error) {
	var after uint64
	if cursor != "" {
		n, err := strconv.ParseUint(cursor, 10, 64)
		if err != nil {
			return mcpface.EventsPage{}, wire.Errf(wire.CodeInvalidParams, "invalid_params", "cursor %q is not a decimal event seq", cursor)
		}
		after = n
	}
	res, werr := b.call(ctx, p, "reeve.jobs.events", struct {
		JobID  string `json:"jobId"`
		Cursor uint64 `json:"cursor"`
		Limit  int    `json:"limit"`
		WaitMs int    `json:"waitMs"`
	}{jobID, after, limit, waitMs})
	if werr != nil {
		return mcpface.EventsPage{}, werr
	}
	er, _ := res.(eventsResult)
	page := mcpface.EventsPage{Events: er.Events, NextCursor: strconv.FormatUint(er.NextCursor, 10), State: er.State}
	if terminal(er.State) {
		if j, ok, err := b.s.opt.Jobs.Job(jobID); err == nil && ok {
			page.Job = &j
		}
	}
	return page, nil
}

// Approve is reeve.approvals.decide: the offered options only, once.
func (b mcpBackend) Approve(ctx context.Context, p wire.Principal, jobID, requestID string, outcome wire.ApprovalOutcome) (wire.Job, error) {
	res, werr := b.call(ctx, p, "reeve.approvals.decide", struct {
		JobID     string               `json:"jobId"`
		RequestID string               `json:"requestId"`
		Outcome   wire.ApprovalOutcome `json:"outcome"`
	}{jobID, requestID, outcome})
	if werr != nil {
		return wire.Job{}, werr
	}
	j, _ := res.(wire.Job)
	return j, nil
}
