package daemon

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// Runner runs an exec plan; exec.Run in production, a fake in tests.
type Runner func(ctx context.Context, x wire.ExecPlan, o exec.Options) (exec.Result, error)

// execMethods are answered once a store is wired in.
var execMethods = []string{
	"reeve.exec.prepare", "reeve.exec.run",
	"reeve.jobs.get", "reeve.jobs.list", "reeve.jobs.cancel", "reeve.jobs.events",
	"reeve.approvals.list", "reeve.approvals.decide",
}

// run is one job in flight: its cancel, a wake-up for a decision, and a
// done channel closed when the job's goroutine has finished.
type run struct {
	cancel context.CancelFunc
	wake   chan struct{}
	done   chan struct{}
}

// runs is the server's registry of jobs in flight.
type runs struct {
	mu sync.Mutex
	m  map[string]*run
}

func (r *runs) add(id string, rr *run) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m == nil {
		r.m = map[string]*run{}
	}
	r.m[id] = rr
}

func (r *runs) get(id string) *run {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.m[id]
}

func (r *runs) remove(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.m, id)
}

func newID(prefix string) string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return prefix + "-" + hex.EncodeToString(b[:])
}

// cancelGrace is how long jobs.cancel waits for the job's goroutine to stop
// before it answers that it did not; a variable for the tests.
var cancelGrace = 30 * time.Second

// maxWaitMs caps how long jobs.events may hold a connection open.
const maxWaitMs = 30000

// clampWaitMs bounds a waitMs to [0, maxWaitMs].
func clampWaitMs(ms int) int { return min(max(ms, 0), maxWaitMs) }

// eventPage is the most events one jobs.events answer carries when the
// caller names no limit; an answer also stays under half of wire.MaxBody,
// the most a client reads.
const eventPage = 500

// withinBudget cuts a fetched page to the caller's limit (or eventPage) and
// to the byte budget: the events are whole, the cursor moves to the last
// one kept, and the rest is the next page.
func withinBudget(evs []wire.Event, limit int) []wire.Event {
	maxEvents := limit
	if maxEvents <= 0 || maxEvents > eventPage {
		maxEvents = eventPage
	}
	budget := wire.MaxBody / 2
	kept := evs[:0]
	for _, e := range evs {
		if len(kept) == maxEvents || budget-len(e.Payload) <= 0 {
			break
		}
		budget -= len(e.Payload) + len(e.Kind) + 96
		kept = append(kept, e)
	}
	// A single event larger than the budget is still delivered alone: the
	// store caps a payload below it, and a stuck cursor would be worse.
	if len(kept) == 0 && len(evs) > 0 && limit != 0 {
		return evs[:1]
	}
	return kept
}

// ownersOnly reports whether the method is on the owner's surface only:
// approvals, the pairing administration (pending.*, revoke) are never a
// peer's, whatever its pairing granted (PROTOCOL section 7). exec.* is not
// here: a paired node may call it when its surfaces include exec, which
// handleJobMethod checks before the dispatch and the policy's surface gate
// decides again.
func ownersOnly(method string) bool {
	return strings.HasPrefix(method, "reeve.approvals.") || ownerPairMethod(method)
}

// surfaceForMethod is the surface a method needs from a paired principal:
// exec for exec.*, delegate for reeve.delegate, none for the rest (jobs.get,
// jobs.list, jobs.cancel and jobs.events are readable by every paired
// principal; jobs.track and jobs.where are the owner's, gated inside
// handleJobWhere before either reads the store).
func surfaceForMethod(method string) string {
	switch {
	case strings.HasPrefix(method, "reeve.exec."):
		return policy.SurfaceExec
	case method == "reeve.delegate":
		return policy.SurfaceDelegate
	}
	return ""
}

// handleJobMethod serves exec.*, jobs.*, approvals.* and the owner's
// pairing methods (pending.*, revoke). The caller has already resolved
// the principal.
func (s *Server) handleJobMethod(ctx context.Context, req *wire.Request, principal wire.Principal) (any, *wire.Error) {
	// approvals.* and the pairing administration are the owner's surface
	// (PROTOCOL section 3); the check is before any dispatch, so nothing
	// is stored for a peer.
	if ownersOnly(req.Method) && !principal.Owner {
		return nil, wire.Errf(wire.CodePolicyDenied, "surface.exec", "approvals and pairing administration are the owner's surface: approve on the target with `reeve approve` (the node that runs the job decides), or pair with --owner")
	}
	// exec.* passes for the owner or for a principal whose pairing granted
	// the exec surface; the policy's gate 2 decides the same again per plan.
	if surf := surfaceForMethod(req.Method); surf != "" && !principal.Owner && !slices.Contains(principal.Surfaces, surf) {
		return nil, wire.Errf(wire.CodePolicyDenied, "surface.exec", "%s is not a surface granted to %s: pair with the surface granted: `reeve pair request --to <url> --surface %s`", surf, principal.Subject, surf)
	}
	switch req.Method {
	case "reeve.exec.prepare":
		var p struct {
			Target     string            `json:"target"`
			Cmd        string            `json:"cmd"`
			Cwd        string            `json:"cwd"`
			Env        map[string]string `json:"env"`
			TimeoutSec int               `json:"timeoutSec"`
			Stdin      *string           `json:"stdin"`
			Egress     bool              `json:"egress"`
			Shell      bool              `json:"shell"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		return s.execPrepare(principal, p.Target, wire.ExecPlan{Cmd: p.Cmd, Cwd: p.Cwd, Env: p.Env, TimeoutSec: p.TimeoutSec, Stdin: p.Stdin, Egress: p.Egress, Shell: p.Shell})
	case "reeve.exec.run":
		var p struct {
			PlanID string `json:"planId"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		return s.execRun(ctx, principal, p.PlanID)
	case "reeve.delegate":
		var p delegateParams
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		return s.delegate(ctx, principal, p)
	case "reeve.jobs.get":
		var p struct {
			JobID string `json:"jobId"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		j, ok, err := s.opt.Jobs.Job(p.JobID)
		if err != nil {
			return nil, s.internal(err)
		}
		if !ok {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "unknown job %q: `reeve jobs` lists the jobs this daemon runs; a job another node runs is followed through the proxy or with `reeve job %s`", p.JobID, p.JobID)
		}
		return j, nil
	case "reeve.jobs.list":
		var p struct {
			State string `json:"state"`
			Limit int    `json:"limit"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		js, err := s.opt.Jobs.Jobs(p.State)
		if err != nil {
			return nil, s.internal(err)
		}
		if p.Limit > 0 && len(js) > p.Limit {
			js = js[:p.Limit]
		}
		if js == nil {
			js = []wire.Job{}
		}
		return js, nil
	case "reeve.jobs.cancel":
		var p struct {
			JobID string `json:"jobId"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		return s.jobCancel(principal, p.JobID)
	case "reeve.jobs.events":
		var p struct {
			JobID  string `json:"jobId"`
			Cursor uint64 `json:"cursor"`
			Limit  int    `json:"limit"`
			WaitMs int    `json:"waitMs"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		return s.jobEvents(ctx, p.JobID, p.Cursor, p.Limit, p.WaitMs)
	case "reeve.approvals.list":
		var p struct {
			JobID string `json:"jobId"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		list, err := s.opt.Jobs.Approvals(p.JobID)
		if err != nil {
			return nil, s.internal(err)
		}
		out := make([]approvalView, 0, len(list))
		for _, a := range list {
			out = append(out, approvalView{JobID: a.JobID, Request: a.Approval.Request, Decided: a.Approval.Decided(), Outcome: &a.Approval.Outcome})
		}
		return out, nil
	case "reeve.approvals.decide":
		var p struct {
			JobID     string               `json:"jobId"`
			RequestID string               `json:"requestId"`
			Outcome   wire.ApprovalOutcome `json:"outcome"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		return s.approvalDecide(principal, p.JobID, p.RequestID, p.Outcome)
	case "reeve.pending.list":
		return s.pendingList()
	case "reeve.pending.approve":
		return s.pendingApprove(principal, req)
	case "reeve.pending.deny":
		return s.pendingDeny(principal, req)
	case "reeve.pairings":
		return s.pairingsList()
	case "reeve.revoke":
		return s.revoke(principal, req)
	}
	return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", req.Method)
}

type approvalView struct {
	JobID   string                `json:"jobId"`
	Request wire.ApprovalRequest  `json:"request"`
	Decided bool                  `json:"decided"`
	Outcome *wire.ApprovalOutcome `json:"outcome,omitempty"`
}

// internal logs the cause and answers the protocol's internal_error; the
// cause stays in the daemon's log, never in the response.
func (s *Server) internal(err error) *wire.Error {
	s.opt.Log.Error("jobs", "err", err)
	return wire.NewError(wire.CodeInternalError, "internal_error", "the job store failed")
}

// execPrepare runs the gates for a would-be exec on this node and stores
// the plan under a fresh id with its verdict inside the hash.
func (s *Server) execPrepare(principal wire.Principal, target string, x wire.ExecPlan) (wire.Plan, *wire.Error) {
	name := s.opt.Config.Node.Name
	switch target {
	case "", name, s.Card().NodeID:
	default:
		// Another node's job is not a malformed request: the target is
		// well-formed and simply not served here (PROTOCOL section 3).
		return wire.Plan{}, wire.Errf(wire.CodeTargetUnavailable, "target_unavailable", "this daemon runs on %q; %q is another node's: send it there with `reeve exec --target %s`, or target %q to run it here", name, target, target, name)
	}
	plan := wire.Plan{Op: "exec", Target: name, Exec: &x}
	d := s.opt.Policy.Evaluate(principal, plan)
	s.auditDecision(principal, "exec.prepare", x.Cmd, d)
	if !d.Allowed {
		return wire.Plan{}, toWireError(d.Err(""))
	}
	plan.NeedsApproval, plan.ApprovalKinds = d.NeedsApproval, d.ApprovalKinds
	plan.PlanID = newID("p")
	h, err := plan.Digest()
	if err != nil {
		return wire.Plan{}, s.internal(err)
	}
	plan.Hash = h
	if err := s.opt.Jobs.PutPlan(jobs.StoredPlan{Plan: plan, Principal: principal}); err != nil {
		return wire.Plan{}, s.internal(err)
	}
	return plan, nil
}

// execRun runs the stored plan for the principal that prepared it, after
// checking that the stored plan still hashes to what was prepared.
func (s *Server) execRun(ctx context.Context, principal wire.Principal, planID string) (wire.Job, *wire.Error) {
	sp, ok, err := s.opt.Jobs.Plan(planID)
	if err != nil {
		return wire.Job{}, s.internal(err)
	}
	if !ok {
		return wire.Job{}, wire.Errf(wire.CodeInvalidParams, "invalid_params", "unknown plan %q", planID)
	}
	if !samePrincipal(sp.Principal, principal) {
		return wire.Job{}, policyDenied("plan.principal", "the plan was prepared by another principal")
	}
	plan := sp.Plan
	if plan.Op != "exec" || plan.Exec == nil {
		return wire.Job{}, wire.Errf(wire.CodeInvalidParams, "invalid_params", "plan %q is not an exec plan", planID)
	}
	if h, err := plan.Digest(); err != nil || h != plan.Hash {
		return wire.Job{}, wire.Errf(wire.CodeApprovalMismatch, "approval_mismatch", "the stored plan does not match its hash; prepare it again (`reeve exec` prepares and runs its own plan)")
	}
	now := s.opt.Now().UTC()
	j := wire.Job{JobID: newID("j"), Target: plan.Target, Op: plan.Op, PlanID: planID, State: wire.JobSubmitted, Principal: principal.Subject, OnBehalfOf: principal.OnBehalfOf, CreatedAt: now, UpdatedAt: now}
	if plan.TimeoutSec > 0 || plan.Exec.TimeoutSec > 0 {
		sec := max(plan.TimeoutSec, plan.Exec.TimeoutSec)
		j.Deadline = now.Add(time.Duration(sec) * time.Second)
	}
	if err := s.opt.Jobs.PutJob(j); err != nil {
		return wire.Job{}, s.internal(err)
	}
	if _, err := s.opt.Jobs.AppendEvent(j.JobID, wire.EvJobPhase, phasePayload{Phase: wire.JobSubmitted}); err != nil {
		return wire.Job{}, s.internal(err)
	}
	j, _, _ = s.opt.Jobs.Job(j.JobID)
	jctx, cancel := context.WithCancel(context.Background())
	rr := &run{cancel: cancel, wake: make(chan struct{}, 1), done: make(chan struct{})}
	s.runs.add(j.JobID, rr)
	go s.runJob(jctx, rr, j, plan, sp.Principal)
	return j, nil
}

// phasePayload is the job.phase event payload; at a terminal state it is
// the summary a client that only polls events needs.
type phasePayload struct {
	Phase      string `json:"phase"`
	Reason     string `json:"reason,omitempty"`
	Rule       string `json:"rule,omitempty"`
	Detail     string `json:"detail,omitempty"`
	ExitCode   *int   `json:"exitCode,omitempty"`
	DurationMs *int64 `json:"durationMs,omitempty"`
	StdoutTail string `json:"stdoutTail,omitempty"`
	StderrTail string `json:"stderrTail,omitempty"`
}

// tailRecord is the output kept on the job's record (Job.Result): more
// than the event's 4 KiB, since a sync exec's answer is the record and a
// test's output is often longer than a page; the full streams stay in the
// artifacts.
const tailRecord = 64 << 10

// notRun is the exit code of a job that never started a process — a
// policy denial, a cancellation before the start, an artifact directory
// that could not be made — so the record claims no exit code and no
// duration for it. A zero there read as success on a job that ran
// nothing: the probe on a policy_denied job printed exitCode 0.
const notRun = -1

func tail4k(s string) string { return tail(s, 4096) }

func tail64k(s string) string { return tail(s, tailRecord) }

// tail is the last n bytes of s.
func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

// recheck evaluates the plan again for the principal that prepared it,
// with the cwd replaced by the directory it resolves to. A rule may have
// changed since prepare, and a symlink inside an allowed root must not
// lead out of it: the policy matched the path, not where it points. The
// decision's TimeoutSec is the effective cap on the run.
func (s *Server) recheck(principal wire.Principal, plan wire.Plan) (policy.Decision, error) {
	real, err := exec.ResolveDir(plan.Exec.Cwd)
	if err != nil {
		return policy.Decision{}, err
	}
	cwd, err := policyCwd(real)
	if err != nil {
		return policy.Decision{}, err
	}
	x := *plan.Exec
	x.Cwd = cwd
	rechecked := plan
	rechecked.Exec = &x
	return s.opt.Policy.Evaluate(principal, rechecked), nil
}

// policyCwd names a real directory the way the policy spells it: a
// directory under the real home is home://<rel>, anything else is itself.
func policyCwd(real string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("exec: home directory: %w", err)
	}
	realHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		return "", fmt.Errorf("exec: home directory: %w", err)
	}
	rel, err := filepath.Rel(realHome, real)
	if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		if rel == "." {
			return "home://", nil
		}
		return "home://" + filepath.ToSlash(rel), nil
	}
	return filepath.ToSlash(real), nil
}

// runJob is the job's goroutine: the policy recheck, the approval wait,
// then the process, then the terminal record.
func (s *Server) runJob(ctx context.Context, rr *run, j wire.Job, plan wire.Plan, principal wire.Principal) {
	defer close(rr.done)
	defer s.runs.remove(j.JobID)
	defer rr.cancel()
	// Once the terminal record is written, an install plan's agent is
	// probed again (PROTOCOL section 8.7), before done closes.
	defer s.afterRun(plan)
	// Before a human is asked and before anything starts, the plan goes
	// through the policy again against its resolved directory.
	d, derr := s.recheck(principal, plan)
	if derr != nil {
		// The directory's failure goes on the record as a denial with
		// its rule, as prepare's refusals do, so the job alone says why.
		we := policyDenied("cwd", derr.Error())
		s.auditDecision(principal, "exec.run", plan.Exec.Cmd, policy.Decision{Rule: "cwd", Detail: derr.Error()})
		s.finish(j, wire.JobRejected, "policy_denied", exec.Result{ExitCode: notRun}, we)
		return
	}
	if !d.Allowed {
		s.auditDecision(principal, "exec.run", plan.Exec.Cmd, d)
		s.finish(j, wire.JobRejected, "policy_denied", exec.Result{ExitCode: notRun}, d.Err(j.PlanID))
		return
	}
	if plan.NeedsApproval {
		// A kind an allow-for-session decision already answers is not
		// asked again (remember.go); the rest is. awaitApprovals answers
		// with the terminal state when the plan must not run (rejected,
		// canceled), or "" when it was approved.
		if ask := s.unrememberedKinds(j, plan); len(ask) > 0 {
			asked := plan
			asked.ApprovalKinds = ask
			state, reason := s.awaitApprovals(ctx, rr, j, asked)
			if state != "" {
				s.finish(j, state, reason, exec.Result{ExitCode: notRun}, nil)
				return
			}
		}
	} else if ctx.Err() != nil {
		s.finish(j, wire.JobCanceled, "canceled", exec.Result{ExitCode: notRun}, nil)
		return
	}
	// The effective timeout: the plan's, capped at durations.maxSec, which
	// also bounds a plan that names none.
	if d.TimeoutSec > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(d.TimeoutSec)*time.Second)
		defer cancel()
	}
	s.setPhase(j.JobID, wire.JobWorking, phasePayload{Phase: wire.JobWorking})
	dir := filepath.Join(s.opt.Home, "artifacts", j.JobID)
	// #nosec G302 -- a directory needs the owner's exec bit; 0700 keeps others out.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		s.finish(j, wire.JobFailed, "artifact_dir", exec.Result{ExitCode: notRun}, err)
		return
	}
	// #nosec G304 -- artifacts under the user's own reeve data root.
	outF, err := os.OpenFile(filepath.Join(dir, "stdout"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		s.finish(j, wire.JobFailed, "artifact_dir", exec.Result{ExitCode: notRun}, err)
		return
	}
	defer func() { _ = outF.Close() }()
	// #nosec G304 -- artifacts under the user's own reeve data root.
	errF, err := os.OpenFile(filepath.Join(dir, "stderr"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		s.finish(j, wire.JobFailed, "artifact_dir", exec.Result{ExitCode: notRun}, err)
		return
	}
	defer func() { _ = errF.Close() }()
	lines := s.lineSink(j.JobID)
	opts := exec.Options{
		Lines:  lines.add,
		Stdout: outF,
		Stderr: errF,
	}
	if plan.Exec.Stdin != nil {
		opts.Stdin = strings.NewReader(*plan.Exec.Stdin)
	}
	res, rerr := s.opt.Runner(ctx, *plan.Exec, opts)
	// Every line the runner emitted is in the log before the terminal
	// event, whatever the runner returned.
	lines.stop()
	if rerr != nil && ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			s.finish(j, wire.JobFailed, "timeout", res, nil)
			return
		}
		s.finish(j, wire.JobCanceled, "canceled", res, nil)
		return
	}
	if rerr != nil {
		s.finish(j, wire.JobFailed, "runner_error", res, rerr)
		return
	}
	switch {
	case res.TimedOut:
		s.finish(j, wire.JobFailed, "timeout", res, nil)
	case res.ExitCode == 0:
		s.finish(j, wire.JobCompleted, "", res, nil)
	default:
		s.finish(j, wire.JobFailed, "exit_code", res, nil)
	}
}

// Output lines are batched: one fsync per line is one transaction per
// line, and a chatty command spends the run in the store.
const (
	lineBatch = 64
	lineFlush = 100 * time.Millisecond
)

// lineSink is the job's Lines sink with its flush ticker running: one
// goroutine per run. The caller calls stop once the runner returned.
func (s *Server) lineSink(jobID string) *lineBuffer {
	l := &lineBuffer{store: s.opt.Jobs, jobID: jobID, log: s.opt.Log, halt: make(chan struct{})}
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		t := time.NewTicker(lineFlush)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				l.flush()
			case <-l.halt:
				return
			}
		}
	}()
	return l
}

// lineBuffer is one job's pending output lines. Flushes are serialized
// through flushMu, so batches land in the order they were taken even when
// the ticker and a full buffer flush at once.
type lineBuffer struct {
	store   *jobs.Store
	jobID   string
	log     *slog.Logger
	halt    chan struct{}
	wg      sync.WaitGroup
	mu      sync.Mutex
	pending []logLine
	flushMu sync.Mutex
}

func (l *lineBuffer) add(line string) {
	l.mu.Lock()
	l.pending = append(l.pending, logLine{Line: line})
	full := len(l.pending) >= lineBatch
	l.mu.Unlock()
	if full {
		l.flush()
	}
}

// stop ends the ticker, waits for it, and writes what is left. After it
// returns no line can land late, behind a terminal event.
func (l *lineBuffer) stop() {
	close(l.halt)
	l.wg.Wait()
	l.flush()
}

func (l *lineBuffer) flush() {
	l.flushMu.Lock()
	defer l.flushMu.Unlock()
	l.mu.Lock()
	batch := l.pending
	l.pending = nil
	l.mu.Unlock()
	if len(batch) == 0 {
		return
	}
	payloads := make([]any, len(batch))
	for i := range batch {
		payloads[i] = batch[i]
	}
	if _, err := l.store.AppendEvents(l.jobID, wire.EvLogLine, payloads...); err != nil {
		l.log.Error("job", "id", l.jobID, "err", err)
	}
}

type logLine struct {
	Line string `json:"line"`
}

// awaitApprovals records one request per kind, then waits for decisions
// until the window closes or ctx is done. It returns ("", "") when every
// request was allowed; otherwise the job's terminal state and its reason.
func (s *Server) awaitApprovals(ctx context.Context, rr *run, j wire.Job, plan wire.Plan) (string, string) {
	return s.awaitApprovalsFor(ctx, rr, j, plan, approvalRequest)
}

// awaitApprovalsFor is awaitApprovals with the request built by build, for
// a plan whose kinds are not an exec's (an upgrade's, section 8.9).
func (s *Server) awaitApprovalsFor(ctx context.Context, rr *run, j wire.Job, plan wire.Plan, build func(kind string, plan wire.Plan) wire.ApprovalRequest) (string, string) {
	var reqs []wire.ApprovalRequest
	for _, kind := range plan.ApprovalKinds {
		req := build(kind, plan)
		if err := s.opt.Jobs.PutApproval(j.JobID, req); err != nil {
			return wire.JobFailed, "store"
		}
		if _, err := s.opt.Jobs.AppendEvent(j.JobID, wire.EvApprovalRequested, req); err != nil {
			return wire.JobFailed, "store"
		}
		s.auditApproval(j, req, "requested")
		reqs = append(reqs, req)
	}
	// The state is published once the requests are readable, so a client
	// that sees auth-required finds them.
	s.updateJob(j.JobID, func(stored *wire.Job) {
		stored.State, stored.UpdatedAt, stored.Phase = wire.JobAuthRequired, s.opt.Now().UTC(), ""
	})
	window := s.opt.ApprovalWindow
	if window <= 0 {
		window = time.Duration(s.opt.Config.Policy.ApprovalWindowSec) * time.Second
	}
	timer := time.NewTimer(window)
	defer timer.Stop()
	for {
		allDecided := true
		for _, req := range reqs {
			a, ok, err := s.opt.Jobs.Approval(j.JobID, req.RequestID)
			if err != nil || !ok {
				return wire.JobFailed, "store"
			}
			if !a.Decided() {
				allDecided = false
				continue
			}
			// approvals.decide already recorded the resolution; this is
			// only the job's consequence. A cancelled request with no
			// other work pending ends the job canceled (PROTOCOL section 5).
			if a.Outcome.Outcome == wire.ApprovalCancelled {
				return wire.JobCanceled, "canceled"
			}
			if opt, offered := offeredOption(req, a.Outcome.OptionID); offered && strings.HasPrefix(opt.Kind, "reject") {
				return wire.JobRejected, "rejected"
			}
		}
		if allDecided {
			return "", ""
		}
		select {
		case <-ctx.Done():
			s.cancelPending(j, reqs)
			return wire.JobCanceled, "canceled"
		case <-timer.C:
			s.timeoutPending(j, reqs)
			return wire.JobRejected, "approval_timeout"
		case <-rr.wake:
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func approvalRequest(kind string, plan wire.Plan) wire.ApprovalRequest {
	var cmd, cwd string
	if plan.Exec != nil {
		cmd, cwd = plan.Exec.Cmd, plan.Exec.Cwd
	}
	req := wire.ApprovalRequest{RequestID: newID("q"), Kind: kind, PlanID: plan.PlanID, Subject: approvalSubject(kind, plan.Exec)}
	switch kind {
	case policy.KindEgress:
		req.Title, req.Description = "Network access", "The plan needs egress for: "+cmd
	case policy.KindInstall:
		// An install names the agent and the command (PROTOCOL section 8.7).
		req.Title, req.Description = plan.Summary+": "+cmd, plan.Detail
	default:
		req.Title, req.Description = cmd, "Run this command in "+cwd
	}
	req.Options = []wire.ApprovalOption{
		{OptionID: "allow-once", Name: "Allow once", Kind: wire.ApprovalKindAllowOnce},
		{OptionID: "reject-once", Name: "Reject", Kind: wire.ApprovalKindRejectOnce},
	}
	if kind == policy.KindCommand {
		// Only a command is offered to be remembered: an allow-for-session
		// decision covers exactly this plan for this principal until it
		// expires (remember.go). An install or an egress asks every time.
		req.Options = []wire.ApprovalOption{
			{OptionID: "allow-once", Name: "Allow once", Kind: wire.ApprovalKindAllowOnce},
			{OptionID: "allow-for-session", Name: "Allow for this session", Kind: wire.ApprovalKindAllowAlways},
			{OptionID: "reject-once", Name: "Reject", Kind: wire.ApprovalKindRejectOnce},
		}
	}
	return req
}

// approvalSubject is the whole exec plan the hash binds, so the human
// approves what will run: the command, where, with which environment and
// stdin, not only its first line. The kind is the request's.
func approvalSubject(kind string, x *wire.ExecPlan) json.RawMessage {
	m := map[string]any{"kind": kind}
	if x != nil {
		m["command"], m["cwd"] = x.Cmd, x.Cwd
		if len(x.Env) > 0 {
			m["env"] = x.Env // encoded with its keys sorted
		}
		if x.Stdin != nil {
			m["stdin"] = *x.Stdin
		}
		if x.TimeoutSec > 0 {
			m["timeoutSec"] = x.TimeoutSec
		}
		if x.Egress {
			m["egress"] = true
		}
	}
	// json.Marshal of a map of plan fields cannot fail.
	b, _ := json.Marshal(m)
	return b
}

func offeredOption(req wire.ApprovalRequest, id string) (wire.ApprovalOption, bool) {
	for _, o := range req.Options {
		if o.OptionID == id {
			return o, true
		}
	}
	return wire.ApprovalOption{}, false
}

// resolved records the outcome on the request's event and in the audit
// chain; kind is what the outcome amounts to (the option kind, or
// canceled / timeout when no option was chosen).

// cancelPending decides every undecided request on a canceled job as
// cancelled, so no approval can land on a job that will not run.
func (s *Server) cancelPending(j wire.Job, reqs []wire.ApprovalRequest) {
	for _, req := range reqs {
		s.decidePending(j, req, "canceled")
	}
}

// timeoutPending is cancelPending for the approval window's end.
func (s *Server) timeoutPending(j wire.Job, reqs []wire.ApprovalRequest) {
	for _, req := range reqs {
		s.decidePending(j, req, "timeout")
	}
}

// decidePending decides an undecided request on the job's behalf. The
// event and the audit row follow only when this call decided it: a human's
// decision that landed in the race window already recorded its own, and a
// row over it would contradict the stored outcome.
func (s *Server) decidePending(j wire.Job, req wire.ApprovalRequest, kind string) {
	if a, ok, _ := s.opt.Jobs.Approval(j.JobID, req.RequestID); !ok || a.Decided() {
		return
	}
	o := wire.ApprovalOutcome{Outcome: wire.ApprovalCancelled}
	// The decision and its event are one write: a job goroutine that wakes
	// on the decision never records a phase ahead of the event.
	if err := s.opt.Jobs.DecideApprovalEvent(j.JobID, req.RequestID, o, kind); err != nil {
		if !errors.Is(err, jobs.ErrAlreadyDecided) {
			s.opt.Log.Error("approval", "id", req.RequestID, "err", err)
		}
		return
	}
	s.auditApproval(j, req, kind)
}

// finish writes the terminal state, the artifacts and the summary event,
// and the same summary on the record (Job.Result): the exit code and
// duration when a process ran, the reason — and the rule and detail of a
// policy denial when err carries them — when it did not.
func (s *Server) finish(j wire.Job, state, reason string, res exec.Result, err error) {
	now := s.opt.Now().UTC()
	if err != nil {
		s.opt.Log.Error("job", "id", j.JobID, "err", err)
	}
	pp := phasePayload{Phase: state, Reason: reason, StdoutTail: tail4k(res.StdoutTail), StderrTail: tail4k(res.StderrTail)}
	var we *wire.Error
	if errors.As(err, &we) && we.Data != nil {
		pp.Rule, pp.Detail = we.Data.Rule, we.Data.Detail
	}
	if res.ExitCode >= 0 || res.TimedOut {
		ec := res.ExitCode
		pp.ExitCode = &ec
		ms := res.Duration.Milliseconds()
		pp.DurationMs = &ms
	}
	var artifacts []wire.Artifact
	if state == wire.JobCompleted || state == wire.JobFailed {
		artifacts = s.artifacts(j.JobID)
		for _, a := range artifacts {
			if _, err := s.opt.Jobs.AppendEvent(j.JobID, wire.EvArtifactCreated, a); err != nil {
				s.opt.Log.Error("artifact", "err", err)
			}
		}
	}
	// The summary event lands before the terminal state is visible, so a
	// client that sees the state always finds the event.
	if _, aerr := s.opt.Jobs.AppendEvent(j.JobID, wire.EvJobPhase, pp); aerr != nil {
		s.opt.Log.Error("job", "id", j.JobID, "err", aerr)
	}
	s.updateJob(j.JobID, func(stored *wire.Job) {
		stored.State, stored.UpdatedAt, stored.Artifacts, stored.Phase = state, now, artifacts, phaseFor(state)
		r := &wire.JobResult{ExitCode: pp.ExitCode, DurationMs: pp.DurationMs, StdoutTail: tail64k(res.StdoutTail), StderrTail: tail64k(res.StderrTail), Reason: reason, Rule: pp.Rule, Detail: pp.Detail}
		if prior := stored.Result; prior != nil {
			// A login's device-code text was written before the terminal
			// state and outlives it.
			r.FinalMessage = prior.FinalMessage
		}
		stored.Result = r
	})
}

// artifacts lists the job's output files by content.
func (s *Server) artifacts(jobID string) []wire.Artifact {
	dir := filepath.Join(s.opt.Home, "artifacts", jobID)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	// stdout first, then stderr: the order a reader wants.
	slices.SortFunc(entries, func(a, b os.DirEntry) int {
		return rank(a.Name()) - rank(b.Name())
	})
	var out []wire.Artifact
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		// #nosec G304 -- artifacts under the user's own reeve data root.
		f, err := os.Open(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		h := sha256.New()
		n, _ := io.Copy(h, f)
		_ = f.Close()
		out = append(out, wire.Artifact{Name: e.Name(), Size: n, SHA256: "sha256:" + hex.EncodeToString(h.Sum(nil))})
	}
	return out
}

func rank(name string) int {
	switch name {
	case "stdout":
		return 0
	case "stderr":
		return 1
	}
	return 2
}

// setPhase appends a job.phase event and then makes the state visible.
// The event payload's phase is the state the job entered, as before.
func (s *Server) setPhase(jobID, state string, pp phasePayload) {
	if _, err := s.opt.Jobs.AppendEvent(jobID, wire.EvJobPhase, pp); err != nil {
		s.opt.Log.Error("job", "id", jobID, "err", err)
	}
	s.updateJob(jobID, func(stored *wire.Job) {
		stored.State, stored.UpdatedAt, stored.Phase = state, s.opt.Now().UTC(), phaseFor(state)
	})
}

// phaseFor is Job.phase for a state: running while the process works,
// empty while the job is paused for a human or has reached a terminal
// state.
func phaseFor(state string) string {
	if state == wire.JobWorking {
		return "running"
	}
	return ""
}

// updateJob changes a stored job in place. The goroutine's copy of the job
// is never written back: its lastEventSeq would be stale, and the next
// event would overwrite the last one.
func (s *Server) updateJob(jobID string, mutate func(*wire.Job)) {
	if err := s.opt.Jobs.UpdateJob(jobID, mutate); err != nil {
		s.opt.Log.Error("job", "id", jobID, "err", err)
	}
}

func (s *Server) jobCancel(principal wire.Principal, jobID string) (wire.Job, *wire.Error) {
	j, ok, err := s.opt.Jobs.Job(jobID)
	if err != nil {
		return wire.Job{}, s.internal(err)
	}
	if !ok {
		return wire.Job{}, wire.Errf(wire.CodeInvalidParams, "invalid_params", "unknown job %q: `reeve jobs` lists the jobs this daemon runs; a job another node runs is followed through the proxy or with `reeve job %s`", jobID, jobID)
	}
	if !principal.Owner && principal.Subject != j.Principal {
		return wire.Job{}, policyDenied("job.principal", "the job belongs to another principal")
	}
	if rr := s.runs.get(jobID); rr != nil {
		rr.cancel()
		select {
		case <-rr.done:
		case <-time.After(cancelGrace):
			// The store is fine; the job's goroutine is what did not
			// stop, and the client is told so.
			s.opt.Log.Error("jobs", "id", jobID, "err", "did not stop within 30s")
			return wire.Job{}, wire.Errf(wire.CodeInternalError, "internal_error", "job %s did not stop within 30s", jobID)
		}
	}
	j, _, _ = s.opt.Jobs.Job(jobID)
	return j, nil
}

type eventsResult struct {
	Events     []wire.Event `json:"events"`
	NextCursor uint64       `json:"nextCursor"`
	State      string       `json:"state"`
}

// jobEvents reads after a cursor; with waitMs it waits for an event or a
// terminal state before answering.
func (s *Server) jobEvents(ctx context.Context, jobID string, cursor uint64, limit, waitMs int) (any, *wire.Error) {
	// A long poll is capped, silently: no caller holds a connection for
	// longer than 30 s and asks again for the rest.
	deadline := time.Now().Add(time.Duration(clampWaitMs(waitMs)) * time.Millisecond)
	for {
		j, ok, err := s.opt.Jobs.Job(jobID)
		if err != nil {
			return nil, s.internal(err)
		}
		if !ok {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "unknown job %q: `reeve jobs` lists the jobs this daemon runs; a job another node runs is followed through the proxy or with `reeve job %s`", jobID, jobID)
		}
		// Read one page past the bound, then cut to it: a chatty job is
		// read with the cursor, never in one answer the client's MaxBody
		// reader would cut off.
		fetch := limit
		if fetch <= 0 || fetch > eventPage {
			fetch = eventPage + 1
		}
		evs, err := s.opt.Jobs.Events(jobID, cursor, fetch)
		if err != nil {
			return nil, s.internal(err)
		}
		evs = withinBudget(evs, limit)
		if len(evs) > 0 || terminal(j.State) || (!deadline.After(time.Now())) {
			next := cursor
			if len(evs) > 0 {
				next = evs[len(evs)-1].Seq
			}
			if evs == nil {
				evs = []wire.Event{}
			}
			return eventsResult{Events: evs, NextCursor: next, State: j.State}, nil
		}
		select {
		case <-ctx.Done():
			// The daemon's own stop (a self-update's or a rollback's restart)
			// cancels the request with the server: the stream was not cut by
			// a fault, and the answer and the log say so, so a client
			// resumes with the last event id and an operator reads the
			// restart for what it is.
			select {
			case <-s.Stopped():
				return nil, wire.NewError(wire.CodeInternalError, "daemon_restarting", "the daemon is restarting (a self-update or a rollback); resume the stream with the last event id")
			default:
				return nil, wire.NewError(wire.CodeInternalError, "internal_error", "the request was canceled")
			}
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func terminal(state string) bool {
	switch state {
	case wire.JobCompleted, wire.JobFailed, wire.JobCanceled, wire.JobRejected:
		return true
	}
	return false
}

func (s *Server) approvalDecide(principal wire.Principal, jobID, requestID string, o wire.ApprovalOutcome) (wire.Job, *wire.Error) {
	j, ok, err := s.opt.Jobs.Job(jobID)
	if err != nil {
		return wire.Job{}, s.internal(err)
	}
	if !ok {
		return wire.Job{}, wire.Errf(wire.CodeInvalidParams, "invalid_params", "unknown job %q: `reeve jobs` lists the jobs this daemon runs; a job another node runs is followed through the proxy or with `reeve job %s`", jobID, jobID)
	}
	if !principal.Owner && principal.Subject != j.Principal {
		return wire.Job{}, policyDenied("job.principal", "the job belongs to another principal")
	}
	a, ok, err := s.opt.Jobs.Approval(jobID, requestID)
	if err != nil {
		return wire.Job{}, s.internal(err)
	}
	if !ok {
		return wire.Job{}, wire.Errf(wire.CodeInvalidParams, "invalid_params", "no request %q on job %q", requestID, jobID)
	}
	// The outcome is validated before anything else: an unoffered option
	// is -32010 even on a decided request, and is never read as approval.
	switch o.Outcome {
	case wire.ApprovalSelected:
		opt, offered := offeredOption(a.Request, o.OptionID)
		if !offered {
			return wire.Job{}, wire.Errf(wire.CodeApprovalOutcomeInvalid, "approval_outcome_invalid", "option %q was not offered for request %q: choose an option the request offers (`reeve approvals` lists them)", o.OptionID, requestID)
		}
		if opt.Kind != wire.ApprovalKindAllowOnce && opt.Kind != wire.ApprovalKindAllowAlways && opt.Kind != wire.ApprovalKindRejectOnce && opt.Kind != wire.ApprovalKindRejectAlways {
			return wire.Job{}, wire.Errf(wire.CodeApprovalOutcomeInvalid, "approval_outcome_invalid", "option kind %q is not an approval kind: the request is malformed; cancel it (outcome cancelled) and prepare the plan again", opt.Kind)
		}
	case wire.ApprovalCancelled:
		o.OptionID = ""
	default:
		return wire.Job{}, wire.Errf(wire.CodeApprovalOutcomeInvalid, "approval_outcome_invalid", "outcome %q is neither selected nor cancelled: send selected with an offered optionId, as `reeve approve` does, or cancelled", o.Outcome)
	}
	if a.Decided() {
		return wire.Job{}, wire.Errf(wire.CodeInvalidParams, "invalid_params", "request %s is already decided", requestID)
	}
	kind := "canceled"
	if opt, offered := offeredOption(a.Request, o.OptionID); o.Outcome == wire.ApprovalSelected && offered {
		kind = opt.Kind
	}
	// One write for the decision and its approval.resolved event, so the
	// job goroutine that wakes on it cannot record a phase first.
	if err := s.opt.Jobs.DecideApprovalEvent(jobID, requestID, o, kind); err != nil {
		// A decision that landed between the check above and this write
		// is the caller's race to lose, not a store failure.
		if errors.Is(err, jobs.ErrAlreadyDecided) {
			return wire.Job{}, wire.Errf(wire.CodeInvalidParams, "invalid_params", "request %s is already decided", requestID)
		}
		return wire.Job{}, s.internal(err)
	}
	s.auditApproval(j, a.Request, kind)
	if kind == wire.ApprovalKindAllowAlways {
		// An allow-for-session decision stands behind the exact plan it
		// was asked about, for the principal whose plan it was, until it
		// expires (remember.go).
		s.remember(j, a.Request)
	}
	if rr := s.runs.get(jobID); rr != nil {
		select {
		case rr.wake <- struct{}{}:
		default:
		}
	}
	j, _, _ = s.opt.Jobs.Job(jobID)
	return j, nil
}

func samePrincipal(a, b wire.Principal) bool {
	if a.Owner || b.Owner {
		return a.Owner && b.Owner
	}
	return a.Subject == b.Subject && a.Kind == b.Kind
}

func policyDenied(rule, detail string) *wire.Error {
	e := wire.NewError(wire.CodePolicyDenied, "policy_denied", policy.Denial(rule, detail))
	e.Data.Rule, e.Data.Detail = rule, detail
	return e
}

func toWireError(err error) *wire.Error {
	var we *wire.Error
	if errors.As(err, &we) {
		return we
	}
	return wire.NewError(wire.CodeInternalError, "internal_error", "policy evaluation failed")
}

// auditDecision records a policy decision. Every row names who the
// principal acted for, and the rule names what asked on an allowed plan
// that needs approval (env.redirect) as well as what denied.
func (s *Server) auditDecision(p wire.Principal, op, detail string, d policy.Decision) {
	if s.opt.Audit == nil {
		return
	}
	row := audit.Row{Kind: "decision", Op: op, Principal: p.Subject, OnBehalfOf: p.OnBehalfOf, Target: s.opt.Config.Node.Name, Detail: detail, Rule: d.Rule}
	if d.Allowed {
		row.Outcome = "allowed"
	} else {
		row.Outcome = "denied"
	}
	if d.Detail != "" {
		row.Detail = detail + ": " + d.Detail
	}
	if _, err := s.opt.Audit.Append(row); err != nil {
		s.opt.Log.Error("audit", "err", err)
	}
}

func (s *Server) auditApproval(j wire.Job, req wire.ApprovalRequest, outcome string) {
	if s.opt.Audit == nil {
		return
	}
	if _, err := s.opt.Audit.Append(audit.Row{Kind: "approval", Op: j.Op, JobID: j.JobID, Principal: j.Principal, OnBehalfOf: j.OnBehalfOf, Target: j.Target, Rule: req.Kind, Outcome: outcome, Detail: req.Title}); err != nil {
		s.opt.Log.Error("audit", "err", err)
	}
}
