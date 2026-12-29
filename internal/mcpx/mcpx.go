// Package mcpx is the mcpface.Backend of the stdio proxy (PROTOCOL section
// 12): every method is one or more reeve.* RPC calls to the daemon serving
// a data root over its control endpoint, where this user is the owner. The
// proxy holds no job state of its own: it asks the daemon, and answers a
// daemon's *wire.Error unchanged so the face maps the code and the rule.
//
// A target that is another node (M3.3) is reached through Remote: the name
// or node id is looked up in the fleet the local daemon caches
// (reeve.fleet), the credential stored for that node under
// identity/pairings.json is presented (the token, a signature under the
// local node key, and the server's node id as the TLS pin), and prepare
// and run happen there. The job is remembered with the node that runs it,
// so job_events and approve follow it, and the local daemon is told
// (reeve.jobs.track), so a proxy that restarted finds it again by its id
// (reeve.jobs.where); an approval is the owner's surface on the target,
// so it works only when that node paired this one as an owner.
package mcpx

import (
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// PauseGrace is how long Exec waits for a job that needs approval to reach
// auth-required, so the answer carries the request; the daemon publishes
// that state a few store writes after run returns. Same bound as the
// daemon's own backend.
const PauseGrace = 5 * time.Second

// submittedGrace is how long Exec keeps waiting for a job that is still
// submitted past PauseGrace: nothing has been decided about it yet, so
// answering would describe a job the caller cannot act on.
const submittedGrace = 60 * time.Second

// pausePoll is how often Exec asks for the job while it waits.
const pausePoll = 20 * time.Millisecond

// maxWaitMs caps a job_events long poll below the RPC client's own
// timeout, so a waitMs the daemon would accept cannot time out on the way.
const maxWaitMs = 9000

// Remote reaches another node the proxy's caller names as a target.
type Remote interface {
	// Client is a client for the node target names (its name or its node
	// id) and that node's id. A lookup that finds nothing answers a
	// *wire.Error of code target_unavailable that names the way out.
	Client(ctx context.Context, target string) (*rpcclient.Client, string, error)
}

// PairingRemote is Remote over the pairing credentials (M3.3): the target
// is looked up in the fleet the local daemon caches, and the credential
// identity/pairings.json holds for that node's id reaches it: the token as
// the bearer, a signature under the local node key, and the server's node
// id as the pin its self-signed certificate must derive. A node without a
// credential names `reeve pair request`.
type PairingRemote struct {
	// Home is the local data root.
	Home string
	// Fleet lists the cards the local daemon caches (reeve.fleet).
	Fleet func(ctx context.Context) ([]wire.Card, error)
	// Key is the local node key; identity.EnsureNodeKey(Home) when nil.
	Key func() (ed25519.PrivateKey, error)
}

var _ Remote = (*PairingRemote)(nil)

// Client implements Remote.
func (r *PairingRemote) Client(ctx context.Context, target string) (*rpcclient.Client, string, error) {
	cards, err := r.Fleet(ctx)
	if err != nil {
		return nil, "", err
	}
	var card wire.Card
	card, _ = cardNamed(cards, target)
	if card.NodeID == "" {
		return nil, "", wire.Errf(wire.CodeTargetUnavailable, "target_unavailable", "unknown target %q: `reeve list` names the nodes the local daemon's fleet lists, by name or node id", target)
	}
	pairings, err := identity.ReadPairings(r.Home)
	if err != nil {
		// A damaged file is never "not paired": that would hide pairings
		// the owner approved.
		return nil, "", wire.Errf(wire.CodeInternalError, "internal_error", "read the pairings under %s: %v", r.Home, err)
	}
	entry, ok := pairings[card.NodeID]
	if !ok || entry.URL == "" || entry.Token == "" {
		return nil, "", wire.Errf(wire.CodeTargetUnavailable, "not_paired", "no credential for %s (%s): pair with it first: reeve pair request --to https://%s:4747 --surface exec", card.Name, card.NodeID, card.Name)
	}
	key := r.Key
	if key == nil {
		key = func() (ed25519.PrivateKey, error) { return identity.EnsureNodeKey(r.Home) }
	}
	sign, err := key()
	if err != nil {
		return nil, "", wire.Errf(wire.CodeInternalError, "internal_error", "the local node key under %s: %v", r.Home, err)
	}
	c, err := rpcclient.New(entry.URL, rpcclient.Credentials{Token: entry.Token, Key: sign, NodeID: card.NodeID})
	if err != nil {
		return nil, "", err
	}
	return c, card.NodeID, nil
}

// Backend is the proxy's mcpface.Backend over one daemon.
type Backend struct {
	client *rpcclient.Client
	home   string
	log    *slog.Logger
	// remote reaches the nodes the caller names as targets.
	remote Remote

	// nodes remembers, per job id, the client to ask about it: the node
	// that runs it (the local client for a local job), from a submit this
	// proxy made or from the local daemon's reeve.jobs.where, so
	// job_events, approve and the artifacts follow a remote job there and
	// the daemon is asked where a job is once per proxy life.
	mu    sync.Mutex
	nodes map[string]*rpcclient.Client

	// pulls is the registry of the pulls this proxy runs, by txId, so a
	// pull answered downloading is asked its state again.
	pulls *pulls

	once    sync.Once
	self    wire.Card
	selfErr error
}

var _ mcpface.Backend = (*Backend)(nil)

// New is the backend for the daemon c reaches, the one serving home. log
// takes the failures that are not the daemon's own answers; nil discards.
// Another node is reached through the pairing credentials under home.
func New(c *rpcclient.Client, home string, log *slog.Logger) *Backend {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	b := &Backend{client: c, home: home, log: log, pulls: newPulls()}
	b.remote = &PairingRemote{Home: home, Fleet: b.fleet, Key: func() (ed25519.PrivateKey, error) {
		return identity.EnsureNodeKey(home)
	}}
	return b
}

// WithRemote replaces how another node is reached; it returns b.
func (b *Backend) WithRemote(r Remote) *Backend {
	b.remote = r
	return b
}

// call is one RPC to the local daemon; callOn is one to the daemon c
// reaches. A daemon's *wire.Error comes back as it is; nothing answering
// the local daemon is named as the home without a daemon, and anything
// else is an internal_error whose cause goes to the log only.
func (b *Backend) call(ctx context.Context, method string, params, out any) error {
	return b.callOn(ctx, b.client, method, params, out)
}

func (b *Backend) callOn(ctx context.Context, c *rpcclient.Client, method string, params, out any) error {
	return b.mapErr(c, method, c.Call(ctx, method, params, out))
}

// mapErr is the error policy of every call, the typed verbs of rpcclient
// included: a daemon's *wire.Error comes back as it is; nothing answering
// the local daemon is named as the home without a daemon; anything else is
// an internal_error whose cause goes to the log only.
func (b *Backend) mapErr(c *rpcclient.Client, method string, err error) error {
	if err == nil {
		return nil
	}
	var we *wire.Error
	if errors.As(err, &we) {
		return err
	}
	var de *rpcclient.DialError
	if errors.As(err, &de) {
		home := b.home
		if c != b.client {
			home = de.Target
		}
		return wire.Errf(wire.CodeTargetUnavailable, "daemon_unreachable", "no daemon is serving %s (is `reeve serve` running?): %v", home, de.Err)
	}
	b.log.Error("rpc", "target", c.Target(), "method", method, "err", err.Error())
	return wire.NewError(wire.CodeInternalError, "internal_error", "the call to the daemon failed")
}

// remember records that jobID runs at c, the node nodeID names when it is
// another node ("" for this one), so clientFor answers it without asking
// the daemon. For another node the local daemon is told too (track), and
// the memory is kept whatever the daemon answered: a proxy that restarts
// loses the memory and asks the daemon, which is what the track is for.
func (b *Backend) remember(ctx context.Context, jobID string, c *rpcclient.Client, nodeID string) {
	if jobID == "" {
		return
	}
	b.note(jobID, c)
	if c == b.client {
		return
	}
	b.track(ctx, jobID, nodeID, c.Target())
}

// note keeps c as the client to ask about jobID, whatever client it is:
// the local one too, for a job this proxy submitted here or a daemon that
// answered local, so the daemon is not asked about that job again.
func (b *Backend) note(jobID string, c *rpcclient.Client) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.nodes == nil {
		b.nodes = make(map[string]*rpcclient.Client)
	}
	b.nodes[jobID] = c
}

// track is reeve.jobs.track on the local daemon: the job, the id of the
// node that runs it and the address it was reached at, so a proxy that
// restarted finds the job through reeve.jobs.where and the CLI can list
// it. Best effort, and before the submit answers: one round trip over
// the control socket, in the call's own context, never a goroutine that
// could outlive it. An old daemon answers method_not_found, one that
// refuses answers its reason, one that is down a dial error; each is one
// warning with the job and the cause, and none fails or holds back the
// submit it follows, whose job this proxy still remembers itself.
func (b *Backend) track(ctx context.Context, jobID, nodeID, target string) {
	var ack struct{}
	if err := b.client.Call(ctx, "reeve.jobs.track", struct {
		JobID  string `json:"jobId"`
		NodeID string `json:"nodeId"`
		Target string `json:"target"`
	}{jobID, nodeID, target}, &ack); err != nil {
		b.log.Warn("jobs.track", "job", jobID, "node", nodeID, "err", err.Error())
	}
}

// clientFor is the client to ask about jobID: the one remembered (a
// submit this proxy made, or an earlier ask the daemon answered), else the
// local daemon's answer to reeve.jobs.where (followed), else the local
// daemon's own, as before the daemon kept a record. What the daemon
// answered is remembered, so it is asked where a job is once per proxy
// life; a daemon that did not answer (down for a moment) is asked again
// next time, since its silence says nothing of where the job is. No job
// id is the caller's own list, the local daemon's without asking.
func (b *Backend) clientFor(ctx context.Context, jobID string) *rpcclient.Client {
	if c, ok := b.remembered(jobID); ok {
		return c
	}
	c := b.client
	if jobID != "" {
		rc, answered := b.followed(ctx, jobID)
		if answered {
			if rc != nil {
				c = rc
			}
			b.note(jobID, c)
		}
		return c
	}
	return c
}

// remembered is the client noted for jobID, if any.
func (b *Backend) remembered(jobID string) (*rpcclient.Client, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, ok := b.nodes[jobID]
	return c, ok
}

// followed is the client of the node the local daemon says runs jobID
// (reeve.jobs.where), and whether the daemon answered at all. The client
// is nil when the daemon runs it itself, knows nothing, is not asked (an
// old daemon answers method_not_found), refuses, or the node cannot be
// reached; each is one warning, and the local daemon is asked about the
// job next and answers for itself, with its own unknown job when it knows
// nothing. answered is false only when nothing answered — the daemon is
// down for a moment, or what came back is not a daemon's answer — which
// says nothing of where the job is, so clientFor notes nothing and asks
// again next time. The node is reached by its id, so the address comes
// from the fleet and the pairings file, never from the target the daemon
// tracked, which is for humans and the CLI.
func (b *Backend) followed(ctx context.Context, jobID string) (*rpcclient.Client, bool) {
	var w struct {
		Local  bool   `json:"local"`
		NodeID string `json:"nodeId"`
		Target string `json:"target"`
	}
	if err := b.client.Call(ctx, "reeve.jobs.where", struct {
		JobID string `json:"jobId"`
	}{jobID}, &w); err != nil {
		var we *wire.Error
		if !errors.As(err, &we) {
			b.log.Warn("jobs.where", "job", jobID, "err", err.Error())
			return nil, false
		}
		b.log.Warn("jobs.where", "job", jobID, "err", err.Error())
		return nil, true
	}
	if w.Local || w.NodeID == "" {
		return nil, true
	}
	c, _, err := b.remote.Client(ctx, w.NodeID)
	if err != nil {
		b.log.Warn("jobs.where", "job", jobID, "node", w.NodeID, "err", err.Error())
		return nil, true
	}
	return c, true
}

// fleet is the cards the local daemon caches (reeve.fleet).
func (b *Backend) fleet(ctx context.Context) ([]wire.Card, error) {
	var cards []wire.Card
	if err := b.call(ctx, "reeve.fleet", struct {
		Depth int `json:"depth"`
	}{1}, &cards); err != nil {
		return nil, err
	}
	return cards, nil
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
		c, _ = cardNamed(fleet, target)
		if c.Name == "" && c.NodeID == "" {
			return wire.Card{}, wire.Errf(wire.CodeTargetUnavailable, "target_unavailable", "unknown target %q: `reeve list` names the nodes the local daemon's fleet lists, by name or node id", target)
		}
	}
	if c.Stale && !includeStale {
		return wire.Card{}, wire.Errf(wire.CodeStaleCard, "stale_card", "the card for %q expired at %s; call again with includeStale", c.Name, c.ExpiresAt.Format(time.RFC3339))
	}
	return c, nil
}

// cardNamed is the card target names among cards, and whether there is
// one: a node id first, over the whole list, and only when no node has
// that id a name. A node NAMED like another node's id (a name is the
// owner's to choose) must not shadow that node, whichever the fleet lists
// first.
func cardNamed(cards []wire.Card, target string) (wire.Card, bool) {
	for _, c := range cards {
		if c.NodeID == target {
			return c, true
		}
	}
	for _, c := range cards {
		if c.Name == target {
			return c, true
		}
	}
	return wire.Card{}, false
}

// Place is reeve.place on the local daemon (PROTOCOL section 7): one round
// trip, and the daemon's own evaluator over the fleet view it answers this
// caller, so the proxy's place tool and the daemon's own face give the same
// order and the same reasons. The daemon and the proxy ship in one binary,
// so no fallback to a client-side reeve.fleet + Evaluate is kept for an
// older daemon: one without reeve.place answers method_not_found.
func (b *Backend) Place(ctx context.Context, _ wire.Principal, filter wire.Filter, limit int) ([]mcpface.Placement, error) {
	targets, err := b.client.Place(ctx, filter, limit)
	if err != nil {
		return nil, b.mapErr(b.client, "reeve.place", err)
	}
	return targets, nil
}

// Exec is prepare and run in one call (PROTOCOL section 8.1): on this node
// when the target is empty or names it, on the node a name or a node id
// names otherwise (Remote). A plan the policy pre-approved answers the job
// as run returned it. A plan that needs a human answers once the job is
// auth-required, with the request nobody has decided.
func (b *Backend) Exec(ctx context.Context, _ wire.Principal, r mcpface.ExecRequest) (mcpface.ExecResult, error) {
	c, nodeID, err := b.transferTarget(ctx, r.Target)
	if err != nil {
		return mcpface.ExecResult{}, err
	}
	target := r.Target
	if c != b.client {
		// Another node: for its daemon the run is local.
		target = ""
	}
	var plan wire.Plan
	if err := b.callOn(ctx, c, "reeve.exec.prepare", struct {
		Target     string            `json:"target"`
		Cmd        string            `json:"cmd"`
		Cwd        string            `json:"cwd"`
		Env        map[string]string `json:"env,omitempty"`
		TimeoutSec int               `json:"timeoutSec,omitempty"`
		Egress     bool              `json:"egress,omitempty"`
		Shell      bool              `json:"shell,omitempty"`
	}{target, r.Cmd, r.Cwd, r.Env, r.TimeoutSec, r.Egress, r.Shell}, &plan); err != nil {
		return mcpface.ExecResult{}, err
	}
	return b.runPlan(ctx, c, nodeID, plan)
}

// runPlan is reeve.exec.run of plan on the daemon c reaches (the node
// nodeID names), answered as Exec answers: the job as run returned it
// when the plan needs no approval, else once the job is auth-required,
// with the request nobody has decided. The job runs where it was
// prepared: events and approvals follow it there, and the local daemon
// is told where that is. Only a paused job can hold a request nobody
// answered; one that went terminal on the way (the policy recheck at
// run) has none to show.
func (b *Backend) runPlan(ctx context.Context, c *rpcclient.Client, nodeID string, plan wire.Plan) (mcpface.ExecResult, error) {
	var job wire.Job
	if err := b.callOn(ctx, c, "reeve.exec.run", struct {
		PlanID string `json:"planId"`
	}{plan.PlanID}, &job); err != nil {
		return mcpface.ExecResult{}, err
	}
	b.remember(ctx, job.JobID, c, nodeID)
	if !plan.NeedsApproval {
		return mcpface.ExecResult{Job: &job}, nil
	}
	job = b.awaitPause(ctx, job.JobID, job)
	var req *wire.ApprovalRequest
	if job.State == wire.JobAuthRequired {
		req = b.pendingRequest(ctx, job.JobID)
	}
	return mcpface.ExecResult{Job: &job, Approval: req}, nil
}

// awaitPause reads the job until it is auth-required or terminal (the
// policy recheck at run can still reject it), for at most PauseGrace. A
// job still submitted has not been decided yet, and a loaded machine can
// take longer than the grace to take it (a Windows runner took seven
// seconds), so it is awaited up to submittedGrace: the answer never says
// submitted when the pause is a second away. A job in any other state by
// the grace, or a caller that went away, answers the job as last read.
func (b *Backend) awaitPause(ctx context.Context, jobID string, last wire.Job) wire.Job {
	start := time.Now()
	deadline := start.Add(PauseGrace)
	c := b.clientFor(ctx, jobID)
	for {
		var j wire.Job
		if err := b.callOn(ctx, c, "reeve.jobs.get", struct {
			JobID string `json:"jobId"`
		}{jobID}, &j); err != nil {
			b.log.Warn("jobs.get", "job", jobID, "err", err.Error())
			return last
		}
		last = j
		pastGrace := time.Now().After(deadline)
		if j.State == wire.JobAuthRequired || terminal(j.State) || ctx.Err() != nil {
			return j
		}
		if pastGrace && (j.State != wire.JobSubmitted || time.Now().After(start.Add(submittedGrace))) {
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
	if err := b.callOn(ctx, b.clientFor(ctx, jobID), "reeve.approvals.list", struct {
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
	c := b.clientFor(ctx, jobID)
	if err := b.callOn(ctx, c, "reeve.jobs.events", struct {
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
		if err := b.callOn(ctx, c, "reeve.jobs.get", struct {
			JobID string `json:"jobId"`
		}{jobID}, &j); err == nil {
			page.Job = &j
		} else {
			b.log.Warn("jobs.get", "job", jobID, "err", err.Error())
		}
	}
	return page, nil
}

// Approve is reeve.approvals.decide: the offered options only, once, at
// the node that runs the job. An approval is the owner's surface there: on
// another node it works only when that node paired this one as an owner,
// and the daemon's refusal then comes with the way out.
func (b *Backend) Approve(ctx context.Context, _ wire.Principal, jobID, requestID string, outcome wire.ApprovalOutcome) (wire.Job, error) {
	c := b.clientFor(ctx, jobID)
	var j wire.Job
	if err := b.callOn(ctx, c, "reeve.approvals.decide", struct {
		JobID     string               `json:"jobId"`
		RequestID string               `json:"requestId"`
		Outcome   wire.ApprovalOutcome `json:"outcome"`
	}{jobID, requestID, outcome}, &j); err != nil {
		if c != b.client {
			return wire.Job{}, remoteApproveHint(err)
		}
		return wire.Job{}, err
	}
	return j, nil
}

// remoteApproveHint is a remote approval refusal with the one sentence that
// says where the decision has to be made; the code and the reason stay the
// daemon's. A daemon whose message already names the way out (one that
// ships the advice in its refusals) is answered as it is; the sentence is
// for an older daemon's bare refusal.
func remoteApproveHint(err error) error {
	var we *wire.Error
	if !errors.As(err, &we) || we.Data == nil || strings.Contains(we.Message, "`reeve approve`") {
		return err
	}
	return wire.Errf(we.Code, we.Data.Reason, "%s; approve on the target with `reeve approve`, or pair with --owner", we.Message)
}

// terminal is whether a job state is one of the four that do not change.
func terminal(state string) bool {
	switch state {
	case wire.JobCompleted, wire.JobFailed, wire.JobCanceled, wire.JobRejected:
		return true
	}
	return false
}
