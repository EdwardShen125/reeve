// Package mcpx is the mcpface.Backend of the stdio proxy (PROTOCOL section
// 12): every method is one or more reeve.* RPC calls to the daemon serving
// a data root over its control endpoint, where this user is the owner. The
// proxy holds no job state of its own: it asks the daemon, and answers a
// daemon's *wire.Error unchanged so the face maps the code and the rule.
// A target that is another node is named as such: reaching it arrives with
// pairing (M2.5) and TLS (M2.6).
package mcpx

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// PauseGrace is how long Exec waits for a job that needs approval to reach
// auth-required, so the answer carries the request; the daemon publishes
// that state a few store writes after run returns. Same bound as the
// daemon's own backend.
const PauseGrace = 5 * time.Second

// pausePoll is how often Exec asks for the job while it waits.
const pausePoll = 20 * time.Millisecond

// maxWaitMs caps a job_events long poll below the RPC client's own
// timeout, so a waitMs the daemon would accept cannot time out on the way.
const maxWaitMs = 9000

// Backend is the proxy's mcpface.Backend over one daemon.
type Backend struct {
	client *rpcclient.Client
	home   string
	log    *slog.Logger

	once    sync.Once
	self    wire.Card
	selfErr error
}

var _ mcpface.Backend = (*Backend)(nil)

// New is the backend for the daemon c reaches, the one serving home. log
// takes the failures that are not the daemon's own answers; nil discards.
func New(c *rpcclient.Client, home string, log *slog.Logger) *Backend {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Backend{client: c, home: home, log: log}
}

// call is one RPC: a daemon's *wire.Error comes back as it is; nothing
// answering is named as the home without a daemon, and anything else is an
// internal_error whose cause goes to the log only.
func (b *Backend) call(ctx context.Context, method string, params, out any) error {
	err := b.client.Call(ctx, method, params, out)
	return b.translate(err)
}

func (b *Backend) translate(err error) error {
	if err == nil {
		return nil
	}
	var we *wire.Error
	if errors.As(err, &we) {
		return err
	}
	var de *rpcclient.DialError
	if errors.As(err, &de) {
		return wire.Errf(wire.CodeTargetUnavailable, "daemon_unreachable", "no daemon is serving %s (is `reeve serve` running?): %v", b.home, de.Err)
	}
	b.log.Error("rpc", "err", err.Error())
	return wire.NewError(wire.CodeInternalError, "internal_error", "the call to the daemon failed")
}

// node is this node's card as the daemon answers reeve.describe for it,
// read once: a name and a node id do not change while a daemon runs.
func (b *Backend) node(ctx context.Context) (wire.Card, error) {
	b.once.Do(func() {
		b.selfErr = b.call(ctx, "reeve.describe", struct {
			Target string `json:"target"`
		}{}, &b.self)
	})
	return b.self, b.selfErr
}

// isNode reports whether target names the card: empty, its name or its id.
func isNode(c wire.Card, target string) bool {
	return target == "" || target == c.Name || target == c.NodeID
}

// Describe is reeve.describe for this node; a name or a node id is looked
// up in the fleet the daemon caches (reeve.fleet), where this node is
// listed too. includeStale is the one thing the RPC form does not have: a
// card past expiresAt is stale_card (-32004) unless the caller asks for it,
// and then comes back with stale:true (PROTOCOL section 5).
func (b *Backend) Describe(ctx context.Context, _ wire.Principal, target string, includeStale bool) (wire.Card, error) {
	var c wire.Card
	if target == "" {
		if err := b.call(ctx, "reeve.describe", struct {
			Target string `json:"target"`
		}{}, &c); err != nil {
			return wire.Card{}, err
		}
	} else {
		var fleet []wire.Card
		if err := b.call(ctx, "reeve.fleet", struct {
			Depth int `json:"depth"`
		}{1}, &fleet); err != nil {
			return wire.Card{}, err
		}
		for _, card := range fleet {
			if card.Name == target || card.NodeID == target {
				c = card
				break
			}
		}
		if c.Name == "" && c.NodeID == "" {
			return wire.Card{}, wire.Errf(wire.CodeTargetUnavailable, "target_unavailable", "unknown target %q", target)
		}
	}
	if c.Stale && !includeStale {
		return wire.Card{}, wire.Errf(wire.CodeStaleCard, "stale_card", "the card for %q expired at %s; call again with includeStale", c.Name, c.ExpiresAt.Format(time.RFC3339))
	}
	return c, nil
}

// Place evaluates the Filter over reeve.fleet with the face's evaluator:
// the same order and the same reasons the daemon's own face gives.
func (b *Backend) Place(ctx context.Context, _ wire.Principal, filter wire.Filter, limit int) ([]mcpface.Placement, error) {
	var fleet []wire.Card
	if err := b.call(ctx, "reeve.fleet", struct {
		Depth int `json:"depth"`
	}{1}, &fleet); err != nil {
		return nil, err
	}
	return mcpface.Evaluate(fleet, filter, limit)
}

// Exec is prepare and run in one call (PROTOCOL section 8.1), on this node
// only. A plan the policy pre-approved answers the job as run returned it.
// A plan that needs a human answers once the job is auth-required, with
// the request nobody has decided.
func (b *Backend) Exec(ctx context.Context, _ wire.Principal, r mcpface.ExecRequest) (mcpface.ExecResult, error) {
	if r.Target != "" {
		self, err := b.node(ctx)
		if err != nil {
			return mcpface.ExecResult{}, err
		}
		if !isNode(self, r.Target) {
			return mcpface.ExecResult{}, wire.Errf(wire.CodeTargetUnavailable, "remote_target", "target %q is another node; reaching it arrives with pairing (M2.5) and TLS (M2.6)", r.Target)
		}
	}
	var plan wire.Plan
	if err := b.call(ctx, "reeve.exec.prepare", struct {
		Target     string            `json:"target"`
		Cmd        string            `json:"cmd"`
		Cwd        string            `json:"cwd"`
		Env        map[string]string `json:"env,omitempty"`
		TimeoutSec int               `json:"timeoutSec,omitempty"`
		Egress     bool              `json:"egress,omitempty"`
	}{r.Target, r.Cmd, r.Cwd, r.Env, r.TimeoutSec, r.Egress}, &plan); err != nil {
		return mcpface.ExecResult{}, err
	}
	var job wire.Job
	if err := b.call(ctx, "reeve.exec.run", struct {
		PlanID string `json:"planId"`
	}{plan.PlanID}, &job); err != nil {
		return mcpface.ExecResult{}, err
	}
	if !plan.NeedsApproval {
		return mcpface.ExecResult{Job: &job}, nil
	}
	job = b.awaitPause(ctx, job.JobID, job)
	// Only a paused job can hold a request nobody answered; one that went
	// terminal on the way (the policy recheck at run) has none to show.
	var req *wire.ApprovalRequest
	if job.State == wire.JobAuthRequired {
		req = b.pendingRequest(ctx, job.JobID)
	}
	return mcpface.ExecResult{Job: &job, Approval: req}, nil
}

// awaitPause reads the job until it is auth-required or terminal (the
// policy recheck at run can still reject it), for at most PauseGrace; a
// job that is neither by then, or a caller that went away, answers the job
// as last read.
func (b *Backend) awaitPause(ctx context.Context, jobID string, last wire.Job) wire.Job {
	deadline := time.Now().Add(PauseGrace)
	for {
		var j wire.Job
		if err := b.call(ctx, "reeve.jobs.get", struct {
			JobID string `json:"jobId"`
		}{jobID}, &j); err != nil {
			b.log.Warn("jobs.get", "job", jobID, "err", err.Error())
			return last
		}
		last = j
		if j.State == wire.JobAuthRequired || terminal(j.State) || time.Now().After(deadline) || ctx.Err() != nil {
			return j
		}
		time.Sleep(pausePoll)
	}
}

// pendingRequest is the job's request nobody has answered, if any.
func (b *Backend) pendingRequest(ctx context.Context, jobID string) *wire.ApprovalRequest {
	var list []struct {
		JobID   string               `json:"jobId"`
		Request wire.ApprovalRequest `json:"request"`
		Decided bool                 `json:"decided"`
	}
	if err := b.call(ctx, "reeve.approvals.list", struct {
		JobID string `json:"jobId"`
	}{jobID}, &list); err != nil {
		b.log.Warn("approvals.list", "job", jobID, "err", err.Error())
		return nil
	}
	for _, a := range list {
		if !a.Decided {
			return &a.Request
		}
	}
	return nil
}

// JobEvents is reeve.jobs.events with the cursor as the decimal string the
// MCP face carries (PROTOCOL section 12); once the state is terminal the
// job comes along, so a polling client holds the whole result.
func (b *Backend) JobEvents(ctx context.Context, _ wire.Principal, jobID, cursor string, limit, waitMs int) (mcpface.EventsPage, error) {
	var after uint64
	if cursor != "" {
		n, err := strconv.ParseUint(cursor, 10, 64)
		if err != nil {
			return mcpface.EventsPage{}, wire.Errf(wire.CodeInvalidParams, "invalid_params", "cursor %q is not a decimal event seq", cursor)
		}
		after = n
	}
	if waitMs > maxWaitMs {
		waitMs = maxWaitMs
	}
	var r struct {
		Events     []wire.Event `json:"events"`
		NextCursor uint64       `json:"nextCursor"`
		State      string       `json:"state"`
	}
	if err := b.call(ctx, "reeve.jobs.events", struct {
		JobID  string `json:"jobId"`
		Cursor uint64 `json:"cursor"`
		Limit  int    `json:"limit"`
		WaitMs int    `json:"waitMs"`
	}{jobID, after, limit, waitMs}, &r); err != nil {
		return mcpface.EventsPage{}, err
	}
	page := mcpface.EventsPage{Events: r.Events, NextCursor: strconv.FormatUint(r.NextCursor, 10), State: r.State}
	if terminal(r.State) {
		var j wire.Job
		if err := b.call(ctx, "reeve.jobs.get", struct {
			JobID string `json:"jobId"`
		}{jobID}, &j); err == nil {
			page.Job = &j
		} else {
			b.log.Warn("jobs.get", "job", jobID, "err", err.Error())
		}
	}
	return page, nil
}

// Approve is reeve.approvals.decide: the offered options only, once.
func (b *Backend) Approve(ctx context.Context, _ wire.Principal, jobID, requestID string, outcome wire.ApprovalOutcome) (wire.Job, error) {
	var j wire.Job
	if err := b.call(ctx, "reeve.approvals.decide", struct {
		JobID     string               `json:"jobId"`
		RequestID string               `json:"requestId"`
		Outcome   wire.ApprovalOutcome `json:"outcome"`
	}{jobID, requestID, outcome}, &j); err != nil {
		return wire.Job{}, err
	}
	return j, nil
}

// terminal is whether a job state is one of the four that do not change.
func terminal(state string) bool {
	switch state {
	case wire.JobCompleted, wire.JobFailed, wire.JobCanceled, wire.JobRejected:
		return true
	}
	return false
}
