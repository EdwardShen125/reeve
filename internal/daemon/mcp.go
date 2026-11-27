package daemon

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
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
// caller's tier, and orders the matches by load, lowest first (AC22); the
// reason says what placed each one. limit caps the list; 0 is no cap.
func (b mcpBackend) Place(_ context.Context, p wire.Principal, filter wire.Filter, limit int) ([]mcpface.Placement, error) {
	var out []mcpface.Placement
	for _, c := range b.s.fleet(p) {
		ok, err := matchesFilter(filter, c)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, mcpface.Placement{Card: c, Reason: placementReason(c)})
		}
	}
	slices.SortStableFunc(out, func(x, y mcpface.Placement) int { return compareLoad(x.Card, y.Card) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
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

// filterOps are the operators of PROTOCOL section 5.
var filterOps = []string{"eq", "ne", "gt", "ge", "lt", "le", "in", "contains", "exists"}

// matchesFilter evaluates a Filter against a card. An empty filter matches
// nothing; {"all":[]} with no any matches every card. every condition in
// all must hold, and with an any list at least one of those too. An unknown
// operator is invalid_params.
func matchesFilter(f wire.Filter, c wire.Card) (bool, error) {
	if f.All == nil && f.Any == nil {
		return false, nil
	}
	for _, cond := range slices.Concat(f.All, f.Any) {
		if !slices.Contains(filterOps, cond.Op) {
			return false, wire.Errf(wire.CodeInvalidParams, "invalid_params", "filter operator %q is not one of %s", cond.Op, strings.Join(filterOps, ", "))
		}
	}
	for _, cond := range f.All {
		ok, err := evalCondition(cond, c)
		if err != nil || !ok {
			return false, err
		}
	}
	if len(f.Any) > 0 {
		anyOK := false
		for _, cond := range f.Any {
			ok, err := evalCondition(cond, c)
			if err != nil {
				return false, err
			}
			anyOK = anyOK || ok
		}
		if !anyOK {
			return false, nil
		}
	}
	return true, nil
}

// evalCondition compares one card field with the condition's value.
func evalCondition(cond wire.Condition, c wire.Card) (bool, error) {
	v, present := cardField(c, cond.Field)
	var want any
	if len(cond.Value) > 0 {
		if err := json.Unmarshal(cond.Value, &want); err != nil {
			return false, wire.Errf(wire.CodeInvalidParams, "invalid_params", "filter value for %q is not JSON", cond.Field)
		}
	}
	switch cond.Op {
	case "exists":
		return present, nil
	case "contains":
		if !present {
			return false, nil
		}
		if items, ok := v.([]any); ok {
			return slices.ContainsFunc(items, func(item any) bool { return equalValues(item, want) }), nil
		}
		s, isString := v.(string)
		ws, _ := want.(string)
		return isString && strings.Contains(s, ws), nil
	case "in":
		items, ok := want.([]any)
		if !ok {
			return false, wire.Errf(wire.CodeInvalidParams, "invalid_params", "filter value for %q: in takes an array", cond.Field)
		}
		for _, item := range items {
			if present && equalValues(v, item) {
				return true, nil
			}
		}
		return false, nil
	case "eq":
		return present && equalValues(v, want), nil
	case "ne":
		return !present || !equalValues(v, want), nil
	}
	// Order comparisons: semver when both sides parse as semver, numbers
	// when both are numbers, strings otherwise; anything else does not match.
	if !present {
		return false, nil
	}
	n, ok := compareValues(v, want)
	if !ok {
		return false, nil
	}
	switch cond.Op {
	case "gt":
		return n > 0, nil
	case "ge":
		return n >= 0, nil
	case "lt":
		return n < 0, nil
	case "le":
		return n <= 0, nil
	}
	return false, nil
}

// cardField resolves a filter field, a card path, to the card's value. An
// absent value (load.memUsed not measured, a capability the card lacks) is
// present=false. On a stale card presence, link and agent auth are unknown
// and therefore absent (PROTOCOL section 5).
func cardField(c wire.Card, field string) (any, bool) {
	if c.Stale && (strings.HasPrefix(field, "presence.") || strings.HasPrefix(field, "link.")) {
		return nil, false
	}
	switch field {
	case "name":
		return c.Name, true
	case "nodeId":
		return c.NodeID, true
	case "os":
		return c.OS, true
	case "arch":
		return c.Arch, true
	case "shell":
		return c.Shell, true
	case "memGiB":
		return float64(c.MemGiB), true
	case "cpu.model":
		return c.CPU.Model, c.CPU.Model != ""
	case "cpu.cores":
		return float64(c.CPU.Cores), true
	case "presence.state":
		return c.Presence.State, c.Presence.State != ""
	case "presence.idleSec":
		return float64(c.Presence.IdleSec), true
	case "link.kind":
		return c.Link.Kind, c.Link.Kind != ""
	case "link.rttMs":
		if c.Link.RTTms == nil {
			return nil, false
		}
		return float64(*c.Link.RTTms), true
	case "load.cpu1m":
		return c.Load.CPU1m, true
	case "load.memUsed":
		if c.Load.MemUsed == nil {
			return nil, false
		}
		return *c.Load.MemUsed, true
	case "policy.exec":
		return c.Policy.Exec, true
	case "policy.transferMaxBytes":
		return float64(c.Policy.TransferMaxBytes), true
	case "stale":
		return c.Stale, true
	case "trimmed":
		return c.Trimmed, true
	case "agents":
		names := make([]any, 0, len(c.Agents))
		for _, a := range c.Agents {
			names = append(names, a.Name)
		}
		return names, true
	case "policy.delegate":
		delegates := make([]any, 0, len(c.Policy.Delegate))
		for _, d := range c.Policy.Delegate {
			delegates = append(delegates, d)
		}
		return delegates, true
	}
	if rest, ok := strings.CutPrefix(field, "toolchains."); ok {
		v, ok := c.Toolchains[rest]
		return v, ok
	}
	// capabilities.<id>.version | .status | .auth address one capability;
	// capabilities alone is the id list, and capabilities.<id> the id.
	if field == "capabilities" {
		ids := make([]any, 0, len(c.Capabilities))
		for _, cap := range c.Capabilities {
			ids = append(ids, cap.ID)
		}
		return ids, true
	}
	rest, isCap := strings.CutPrefix(field, "capabilities.")
	if !isCap {
		return nil, false
	}
	id, attr := rest, ""
	for _, suffix := range []string{"version", "status", "auth"} {
		if before, found := strings.CutSuffix(rest, "."+suffix); found {
			id, attr = before, suffix
			break
		}
	}
	for _, cap := range c.Capabilities {
		if cap.ID != id {
			continue
		}
		switch attr {
		case "version":
			return cap.Version, cap.Version != ""
		case "status":
			return cap.Status, cap.Status != ""
		case "auth":
			if c.Stale {
				return nil, false
			}
			return cap.Auth, cap.Auth != ""
		default:
			return cap.ID, true
		}
	}
	return nil, false
}

// equalValues compares two JSON values: numbers numerically, the rest by
// type and value.
func equalValues(a, b any) bool {
	af, aNum := toFloat(a)
	bf, bNum := toFloat(b)
	if aNum && bNum {
		return af == bf
	}
	return a == b
}

// compareValues orders two JSON values: as semver when both are strings
// that parse as such, numerically when both are numbers, bytewise for any
// other two strings. ok is false for a pair that has no order.
func compareValues(a, b any) (int, bool) {
	as, aStr := a.(string)
	bs, bStr := b.(string)
	if aStr && bStr {
		if n, ok := semverCompare(as, bs); ok {
			return n, true
		}
		return strings.Compare(as, bs), true
	}
	af, aNum := toFloat(a)
	bf, bNum := toFloat(b)
	if aNum && bNum {
		return cmp.Compare(af, bf), true
	}
	return 0, false
}

// toFloat is a JSON value as a number: json.Number from a decoded filter,
// the float64s and ints a card carries.
func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint64:
		return float64(n), true
	}
	return 0, false
}

// semverCompare orders two dot-separated numeric versions, 9.0 before
// 9.0.3; ok is false when either side is not one. A pre-release or build
// suffix is not a semver here: the card carries the vendor's plain version.
func semverCompare(a, b string) (int, bool) {
	parts := func(s string) ([3]int, bool) {
		var out [3]int
		text := strings.Split(s, ".")
		if len(text) > len(out) {
			return out, false
		}
		nums := make([]int, 0, len(out))
		for _, p := range text {
			n, err := strconv.Atoi(p)
			if err != nil || n < 0 || p == "" {
				return out, false
			}
			nums = append(nums, n)
		}
		copy(out[:], nums)
		return out, true
	}
	pa, ok := parts(a)
	if !ok {
		return 0, false
	}
	pb, ok := parts(b)
	if !ok {
		return 0, false
	}
	for i := range pa {
		if c := cmp.Compare(pa[i], pb[i]); c != 0 {
			return c, true
		}
	}
	return 0, true
}

// compareLoad orders cards for placement: lower cpu1m first, then lower
// memory use (an unmeasured one after every measured one), then by name so
// the order never depends on the map's.
func compareLoad(a, b wire.Card) int {
	if c := cmp.Compare(a.Load.CPU1m, b.Load.CPU1m); c != 0 {
		return c
	}
	switch {
	case a.Load.MemUsed == nil && b.Load.MemUsed != nil:
		return 1
	case a.Load.MemUsed != nil && b.Load.MemUsed == nil:
		return -1
	case a.Load.MemUsed != nil && b.Load.MemUsed != nil:
		if c := cmp.Compare(*a.Load.MemUsed, *b.Load.MemUsed); c != 0 {
			return c
		}
	}
	return strings.Compare(a.Name, b.Name)
}

// placementReason says what placed the card: its load, and its presence
// and link when the card is fresh; on a stale card those are unknown, and
// the reason says so (PROTOCOL section 5).
func placementReason(c wire.Card) string {
	var b strings.Builder
	fmt.Fprintf(&b, "cpu1m %.2f", c.Load.CPU1m)
	if c.Load.MemUsed != nil {
		fmt.Fprintf(&b, ", mem %.0f%% used", *c.Load.MemUsed*100)
	} else {
		b.WriteString(", mem unknown")
	}
	if c.Stale {
		b.WriteString("; stale card: presence, auth and link unknown")
		return b.String()
	}
	fmt.Fprintf(&b, "; presence %s", c.Presence.State)
	if c.Link.Kind != "" {
		fmt.Fprintf(&b, ", %s link", c.Link.Kind)
	}
	return b.String()
}
