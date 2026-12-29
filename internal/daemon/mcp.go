package daemon

import (
	"context"
	"encoding/json"
	"fmt"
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

var (
	_ mcpface.Backend                = mcpBackend{}
	_ mcpface.TransferBackend        = mcpBackend{}
	_ mcpface.ResourcesBackend       = mcpBackend{}
	_ mcpface.FilesBackend           = mcpBackend{}
	_ mcpface.DelegateBackend        = mcpBackend{}
	_ mcpface.ProfileSetBackend      = mcpBackend{}
	_ mcpface.ConfigureBackend       = mcpBackend{}
	_ mcpface.DoctorBackend          = mcpBackend{}
	_ mcpface.SetupBackend           = mcpBackend{}
	_ mcpface.PlanRunner             = mcpBackend{}
	_ mcpface.LoginBackend           = mcpBackend{}
	_ mcpface.UpgradeBackend         = mcpBackend{}
	_ mcpface.UpgradeRollbackBackend = mcpBackend{}
)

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
			return wire.Card{}, wire.Errf(wire.CodeTargetUnavailable, "target_unavailable", "unknown target %q: `reeve list` names the nodes this daemon knows, by name or node id", target)
		}
		c = peerView(p, peer)
	}
	if c.Stale && !includeStale {
		return wire.Card{}, wire.Errf(wire.CodeStaleCard, "stale_card", "the card for %q expired at %s; call again with includeStale", c.Name, c.ExpiresAt.Format(time.RFC3339))
	}
	return c, nil
}

// Place is reeve.place's answer (placement): the Filter over this node and
// the cached fleet, in the caller's tier, through the one implementation the
// RPC serves. The proxy's place tool reaches the same over reeve.place, so
// every face gives the same order and the same reasons; a negative limit
// is invalid_params here as it is there.
func (b mcpBackend) Place(_ context.Context, p wire.Principal, filter wire.Filter, limit int) ([]mcpface.Placement, error) {
	res, werr := b.s.placement(p, filter, limit)
	if werr != nil {
		return nil, werr
	}
	return res.Targets, nil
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
	return b.runPlan(ctx, p, plan)
}

// RunPlan runs a plan another tool prepared (the setup tool's install
// plan, PROTOCOL section 8.7): reeve.exec.run for the principal, through
// the dispatcher's own path, answering as Exec does.
func (b mcpBackend) RunPlan(ctx context.Context, p wire.Principal, _ string, plan wire.Plan) (mcpface.ExecResult, error) {
	return b.runPlan(ctx, p, plan)
}

func (b mcpBackend) runPlan(ctx context.Context, p wire.Principal, plan wire.Plan) (mcpface.ExecResult, error) {
	res, werr := b.call(ctx, p, "reeve.exec.run", struct {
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

// Delegate is the delegate tool's half (PROTOCOL section 8.2):
// reeve.delegate for the principal, through the RPC dispatcher's own path
// (the delegate surface included), answering the job as it is when the
// call returns: working, in its syncing phase, unless the target refused.
func (b mcpBackend) Delegate(ctx context.Context, p wire.Principal, r mcpface.DelegateRequest) (wire.Job, error) {
	res, werr := b.call(ctx, p, "reeve.delegate", r)
	if werr != nil {
		return wire.Job{}, werr
	}
	job, _ := res.(wire.Job)
	return job, nil
}

// ProfileSet is the profile_set tool's half (PROTOCOL section 8.6):
// reeve.profile.set for the caller, through the dispatcher's own path (the
// surface and policy.configure gates included), answering the card as it is
// after the write. AgentConfigure is agent_configure's half: the job the
// reeve.agent.configure RPC answers, for the caller.
func (b mcpBackend) ProfileSet(_ context.Context, p wire.Principal, target, name string, spec json.RawMessage) (*wire.Card, error) {
	raw, err := json.Marshal(struct {
		Target string          `json:"target"`
		Name   string          `json:"name"`
		Spec   json.RawMessage `json:"spec"`
	}{target, name, spec})
	if err != nil {
		return nil, err
	}
	res, werr := b.s.handleProfileMethod(&wire.Request{Method: "reeve.profile.set", Params: raw}, p)
	if werr != nil {
		return nil, werr
	}
	card, ok := res.(wire.Card)
	if !ok {
		return nil, b.s.internal(fmt.Errorf("profile.set answered %T", res))
	}
	return &card, nil
}

func (b mcpBackend) AgentConfigure(_ context.Context, p wire.Principal, target, profile string, verify bool) (*wire.Job, error) {
	raw, err := json.Marshal(struct {
		Target  string `json:"target"`
		Profile string `json:"profile"`
		Verify  bool   `json:"verify"`
	}{target, profile, verify})
	if err != nil {
		return nil, err
	}
	res, werr := b.s.handleAgentConfigure(&wire.Request{Method: "reeve.agent.configure", Params: raw}, p)
	if werr != nil {
		return nil, werr
	}
	job, ok := res.(wire.Job)
	if !ok {
		return nil, b.s.internal(fmt.Errorf("agent.configure answered %T", res))
	}
	return &job, nil
}

// assist is the setup, doctor and login tools' path (PROTOCOL section
// 8.7): the RPC handler for the caller, through the dispatcher's own gate.
func (b mcpBackend) assist(ctx context.Context, p wire.Principal, method string, params any) (any, *wire.Error) {
	raw, err := json.Marshal(params)
	if err != nil {
		return nil, b.s.internal(err)
	}
	return b.s.handleAssistMethod(ctx, &wire.Request{Method: method, Params: raw}, p)
}

// Doctor is the doctor tool's half: this node's findings.
func (b mcpBackend) Doctor(ctx context.Context, p wire.Principal, target string) ([]mcpface.Finding, error) {
	res, werr := b.assist(ctx, p, "reeve.doctor", struct {
		Target string `json:"target"`
	}{target})
	if werr != nil {
		return nil, werr
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return nil, b.s.internal(err)
	}
	var out struct {
		Findings []mcpface.Finding `json:"findings"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, b.s.internal(err)
	}
	return out.Findings, nil
}

// SetupPrepare is the setup tool's first half: the install plan. AgentLogin
// is agent_login's half: the login job.
func (b mcpBackend) SetupPrepare(ctx context.Context, p wire.Principal, target, agent string) (*wire.Plan, error) {
	res, werr := b.assist(ctx, p, "reeve.setup.prepare", struct {
		Target string `json:"target"`
		Agent  string `json:"agent"`
	}{target, agent})
	if werr != nil {
		return nil, werr
	}
	plan, ok := res.(wire.Plan)
	if !ok {
		return nil, b.s.internal(fmt.Errorf("setup.prepare answered %T", res))
	}
	return &plan, nil
}

func (b mcpBackend) AgentLogin(ctx context.Context, p wire.Principal, target, agent string) (*wire.Job, error) {
	res, werr := b.assist(ctx, p, "reeve.agent.login", struct {
		Target string `json:"target"`
		Agent  string `json:"agent"`
	}{target, agent})
	if werr != nil {
		return nil, werr
	}
	job, ok := res.(wire.Job)
	if !ok {
		return nil, b.s.internal(fmt.Errorf("agent.login answered %T", res))
	}
	return &job, nil
}

// UpgradePrepare is the upgrade tool's first half (PROTOCOL section 8.9):
// the self-update plan, through the upgrade methods' own gate.
func (b mcpBackend) UpgradePrepare(ctx context.Context, p wire.Principal, target, version string) (*wire.Plan, error) {
	res, werr := b.upgrade(ctx, p, methodUpgradePrepare, wire.UpgradePrepareParams{Target: target, Version: version})
	if werr != nil {
		return nil, werr
	}
	plan, ok := res.(wire.Plan)
	if !ok {
		return nil, b.s.internal(fmt.Errorf("upgrade.prepare answered %T", res))
	}
	return &plan, nil
}

// UpgradeRun is the upgrade tool's second half: reeve.upgrade.run of the
// plan, awaited as Exec awaits its own: an upgrade always needs the
// approval, so the job is read until it is auth-required with its request,
// or terminal.
func (b mcpBackend) UpgradeRun(ctx context.Context, p wire.Principal, _ string, plan wire.Plan) (mcpface.ExecResult, error) {
	res, werr := b.upgrade(ctx, p, methodUpgradeRun, wire.UpgradeRunParams{PlanID: plan.PlanID})
	if werr != nil {
		return mcpface.ExecResult{}, werr
	}
	job, ok := res.(wire.Job)
	if !ok {
		return mcpface.ExecResult{}, b.s.internal(fmt.Errorf("upgrade.run answered %T", res))
	}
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

// UpgradeRollback is the upgrade_rollback tool's half: reeve.upgrade.rollback,
// which the handler gates to the owner on the control endpoint.
func (b mcpBackend) UpgradeRollback(ctx context.Context, p wire.Principal, target string) (*wire.UpgradeRollbackResult, error) {
	res, werr := b.upgrade(ctx, p, methodUpgradeRollback, wire.UpgradeRollbackParams{Target: target})
	if werr != nil {
		return nil, werr
	}
	r, ok := res.(wire.UpgradeRollbackResult)
	if !ok {
		return nil, b.s.internal(fmt.Errorf("upgrade.rollback answered %T", res))
	}
	return &r, nil
}

// upgrade is the upgrade tools' path: the RPC handler for the caller,
// through the dispatcher's own gate.
func (b mcpBackend) upgrade(ctx context.Context, p wire.Principal, method string, params any) (any, *wire.Error) {
	raw, err := json.Marshal(params)
	if err != nil {
		return nil, b.s.internal(err)
	}
	return b.s.handleUpgradeMethod(ctx, &wire.Request{Method: method, Params: raw}, p)
}

// Fetch is the fetch tool (PROTOCOL section 12): reeve.transfer.fetch for
// the principal, through the RPC dispatcher's own path (the transfer
// surface included). A plan the policy lets through answers the job as run
// returned it; one that needs a human answers once the job is
// auth-required, with its pending request, as Exec does.
func (b mcpBackend) Fetch(ctx context.Context, p wire.Principal, r mcpface.FetchRequest) (mcpface.ExecResult, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return mcpface.ExecResult{}, b.s.internal(err)
	}
	res, werr := b.s.handleTransferMethod(&wire.Request{Method: "reeve.transfer.fetch", Params: raw}, p)
	if werr != nil {
		return mcpface.ExecResult{}, werr
	}
	job, _ := res.(wire.Job)
	// The stored plan says whether a human must approve, as prepare's answer
	// does for exec.
	sp, ok, err := b.s.opt.Jobs.Plan(job.PlanID)
	if err != nil || !ok {
		return mcpface.ExecResult{}, b.s.internal(fmt.Errorf("plan %q: %v", job.PlanID, err))
	}
	if !sp.Plan.NeedsApproval {
		return mcpface.ExecResult{Job: &job}, nil
	}
	job = b.awaitPause(ctx, job.JobID)
	req := b.pendingRequest(job.JobID)
	if req == nil {
		return mcpface.ExecResult{Job: &job}, nil
	}
	return mcpface.ExecResult{Job: &job, Approval: req}, nil
}

// Artifacts is reeve.resources.list for the principal (PROTOCOL section
// 8.4), through the RPC dispatcher's own path as Fetch is: the transfer
// surface included, and the policy over a pull of the listed paths.
func (b mcpBackend) Artifacts(_ context.Context, p wire.Principal, jobID string) ([]mcpface.JobArtifacts, error) {
	res, werr := b.transferCall("reeve.resources.list", struct {
		JobID string `json:"jobId"`
	}{jobID}, p)
	if werr != nil {
		return nil, werr
	}
	list, _ := res.(resourcesListResult)
	return list.Jobs, nil
}

// ArtifactPage is reeve.resources.read for the principal, the same way:
// one page of a job's artifact with the facts of the whole file.
func (b mcpBackend) ArtifactPage(_ context.Context, p wire.Principal, jobID, name string, offset int64) (mcpface.ArtifactPage, error) {
	res, werr := b.transferCall("reeve.resources.read", struct {
		JobID  string `json:"jobId"`
		Name   string `json:"name"`
		Offset int64  `json:"offset"`
	}{jobID, name, offset}, p)
	if werr != nil {
		return mcpface.ArtifactPage{}, werr
	}
	page, _ := res.(mcpface.ArtifactPage)
	return page, nil
}

// FileTemplates is the two local file templates: this backend is one
// daemon, the node itself.
func (b mcpBackend) FileTemplates() []string {
	return []string{mcpface.ResourceHomeTemplate, mcpface.ResourceFileTemplate}
}

// FilePage is reeve.resources.file for the principal, the same way: one
// page of a file on this node by its path, with no target, since this
// daemon is the node.
func (b mcpBackend) FilePage(_ context.Context, p wire.Principal, _, path string, offset int64) (mcpface.FilePage, error) {
	res, werr := b.transferCall("reeve.resources.file", struct {
		Path   string `json:"path"`
		Offset int64  `json:"offset"`
	}{path, offset}, p)
	if werr != nil {
		return mcpface.FilePage{}, werr
	}
	page, _ := res.(mcpface.FilePage)
	return page, nil
}

// transferCall runs one of the daemon's transfer methods for the
// principal, as the RPC dispatcher does: the surface gate included.
func (b mcpBackend) transferCall(method string, params any, p wire.Principal) (any, *wire.Error) {
	raw, err := json.Marshal(params)
	if err != nil {
		return nil, b.s.internal(err)
	}
	return b.s.handleTransferMethod(&wire.Request{Method: method, Params: raw}, p)
}

// Push and Pull are the two transfer tools the daemon's face lists but
// does not run: they need the caller's local tree or disk, which only the
// proxy has (PROTOCOL section 8.3). Implementing the whole TransferBackend
// is what lets the face reach Fetch, so these answer what the face itself
// answers for a backend without it.
func (b mcpBackend) Push(context.Context, wire.Principal, mcpface.PushRequest) (mcpface.PushResult, error) {
	return mcpface.PushResult{}, proxyOnly(mcpface.ToolPush)
}

func (b mcpBackend) Pull(context.Context, wire.Principal, mcpface.PullRequest) (mcpface.PullResult, error) {
	return mcpface.PullResult{}, proxyOnly(mcpface.ToolPull)
}

func proxyOnly(tool string) error {
	return wire.NewError(wire.CodeMethodNotFound, "proxy_only", tool+" runs on the proxy: call it through `reeve mcp serve`")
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
