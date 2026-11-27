package daemon

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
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

// handleJobMethod serves exec.* , jobs.* and approvals.*. The caller has
// already resolved the principal.
func (s *Server) handleJobMethod(ctx context.Context, req *wire.Request, principal wire.Principal) (any, *wire.Error) {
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
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		return s.execPrepare(principal, p.Target, wire.ExecPlan{Cmd: p.Cmd, Cwd: p.Cwd, Env: p.Env, TimeoutSec: p.TimeoutSec, Stdin: p.Stdin, Egress: p.Egress})
	case "reeve.exec.run":
		var p struct {
			PlanID string `json:"planId"`
		}
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		return s.execRun(ctx, principal, p.PlanID)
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
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "unknown job %q", p.JobID)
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
		return wire.Plan{}, wire.Errf(wire.CodeInvalidParams, "invalid_params", "this daemon runs on %q; %q is another node's", name, target)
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
		return wire.Job{}, wire.Errf(wire.CodeApprovalMismatch, "approval_mismatch", "the stored plan does not match its hash; prepare it again")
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
	go s.runJob(jctx, rr, j, plan)
	return j, nil
}

// phasePayload is the job.phase event payload; at a terminal state it is
// the summary a client that only polls events needs.
type phasePayload struct {
	Phase      string `json:"phase"`
	Reason     string `json:"reason,omitempty"`
	ExitCode   *int   `json:"exitCode,omitempty"`
	DurationMs *int64 `json:"durationMs,omitempty"`
	StdoutTail string `json:"stdoutTail,omitempty"`
	StderrTail string `json:"stderrTail,omitempty"`
}

func tail4k(s string) string {
	if len(s) > 4096 {
		return s[len(s)-4096:]
	}
	return s
}

// runJob is the job's goroutine: approval wait, then the process, then
// the terminal record.
func (s *Server) runJob(ctx context.Context, rr *run, j wire.Job, plan wire.Plan) {
	defer close(rr.done)
	defer s.runs.remove(j.JobID)
	defer rr.cancel()
	if plan.NeedsApproval {
		// awaitApprovals answers with the terminal state when the plan
		// must not run (rejected, canceled), or "" when it was approved.
		state, reason := s.awaitApprovals(ctx, rr, j, plan)
		if state != "" {
			s.finish(j, state, reason, exec.Result{}, nil)
			return
		}
	} else if ctx.Err() != nil {
		s.finish(j, wire.JobCanceled, "canceled", exec.Result{}, nil)
		return
	}
	s.setPhase(j.JobID, wire.JobWorking, phasePayload{Phase: wire.JobWorking})
	dir := filepath.Join(s.opt.Home, "artifacts", j.JobID)
	// #nosec G302 -- a directory needs the owner's exec bit; 0700 keeps others out.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		s.finish(j, wire.JobFailed, "artifact_dir", exec.Result{}, err)
		return
	}
	// #nosec G304 -- artifacts under the user's own reeve data root.
	outF, err := os.OpenFile(filepath.Join(dir, "stdout"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		s.finish(j, wire.JobFailed, "artifact_dir", exec.Result{}, err)
		return
	}
	defer func() { _ = outF.Close() }()
	// #nosec G304 -- artifacts under the user's own reeve data root.
	errF, err := os.OpenFile(filepath.Join(dir, "stderr"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		s.finish(j, wire.JobFailed, "artifact_dir", exec.Result{}, err)
		return
	}
	defer func() { _ = errF.Close() }()
	res, rerr := s.opt.Runner(ctx, *plan.Exec, exec.Options{
		Lines:  func(line string) { _, _ = s.opt.Jobs.AppendEvent(j.JobID, wire.EvLogLine, logLine{Line: line}) },
		Stdout: outF,
		Stderr: errF,
	})
	if rerr != nil && ctx.Err() != nil {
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

type logLine struct {
	Line string `json:"line"`
}

// awaitApprovals records one request per kind, then waits for decisions
// until the window closes or ctx is done. It returns ("", "") when every
// request was allowed; otherwise the job's terminal state and its reason.
func (s *Server) awaitApprovals(ctx context.Context, rr *run, j wire.Job, plan wire.Plan) (string, string) {
	var reqs []wire.ApprovalRequest
	for _, kind := range plan.ApprovalKinds {
		req := approvalRequest(kind, plan)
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
	// that sees input-required finds them.
	s.updateJob(j.JobID, func(stored *wire.Job) { stored.State, stored.UpdatedAt = wire.JobInputRequired, s.opt.Now().UTC() })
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
				return wire.JobCanceled, "cancelled"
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
			return wire.JobRejected, "canceled"
		case <-timer.C:
			s.timeoutPending(j, reqs)
			return wire.JobRejected, "approval_timeout"
		case <-rr.wake:
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func approvalRequest(kind string, plan wire.Plan) wire.ApprovalRequest {
	subject, _ := json.Marshal(map[string]any{"kind": "command", "command": plan.Exec.Cmd, "cwd": plan.Exec.Cwd})
	req := wire.ApprovalRequest{RequestID: newID("q"), Kind: kind, PlanID: plan.PlanID, Subject: subject}
	switch kind {
	case policy.KindEgress:
		req.Title, req.Description = "Network access", "The plan needs egress for: "+plan.Exec.Cmd
	default:
		req.Title, req.Description = plan.Exec.Cmd, "Run this command in "+plan.Exec.Cwd
	}
	req.Options = []wire.ApprovalOption{
		{OptionID: "allow-once", Name: "Allow once", Kind: wire.ApprovalKindAllowOnce},
		{OptionID: "reject-once", Name: "Reject", Kind: wire.ApprovalKindRejectOnce},
	}
	return req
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
// cancelled / timeout when no option was chosen).
func (s *Server) resolved(j wire.Job, req wire.ApprovalRequest, o wire.ApprovalOutcome, kind string) {
	if _, err := s.opt.Jobs.AppendEvent(j.JobID, wire.EvApprovalResolved, approvalResolved{RequestID: req.RequestID, Outcome: o, Kind: kind}); err != nil {
		s.opt.Log.Error("approval", "err", err)
	}
	s.auditApproval(j, req, kind)
}

type approvalResolved struct {
	RequestID string               `json:"requestId"`
	Outcome   wire.ApprovalOutcome `json:"outcome"`
	Kind      string               `json:"kind"`
}

func (s *Server) cancelPending(j wire.Job, reqs []wire.ApprovalRequest) {
	for _, req := range reqs {
		if a, ok, _ := s.opt.Jobs.Approval(j.JobID, req.RequestID); ok && !a.Decided() {
			o := wire.ApprovalOutcome{Outcome: wire.ApprovalCancelled}
			_ = s.opt.Jobs.DecideApproval(j.JobID, req.RequestID, o)
			s.resolved(j, req, o, "cancelled")
		}
	}
}

func (s *Server) timeoutPending(j wire.Job, reqs []wire.ApprovalRequest) {
	for _, req := range reqs {
		if a, ok, _ := s.opt.Jobs.Approval(j.JobID, req.RequestID); ok && !a.Decided() {
			o := wire.ApprovalOutcome{Outcome: wire.ApprovalCancelled}
			_ = s.opt.Jobs.DecideApproval(j.JobID, req.RequestID, o)
			s.resolved(j, req, o, "timeout")
		}
	}
}

// finish writes the terminal state, the artifacts and the summary event.
func (s *Server) finish(j wire.Job, state, reason string, res exec.Result, err error) {
	now := s.opt.Now().UTC()
	if err != nil {
		s.opt.Log.Error("job", "id", j.JobID, "err", err)
	}
	pp := phasePayload{Phase: state, Reason: reason, StdoutTail: tail4k(res.StdoutTail), StderrTail: tail4k(res.StderrTail)}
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
		stored.State, stored.UpdatedAt, stored.Artifacts = state, now, artifacts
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
func (s *Server) setPhase(jobID, state string, pp phasePayload) {
	if _, err := s.opt.Jobs.AppendEvent(jobID, wire.EvJobPhase, pp); err != nil {
		s.opt.Log.Error("job", "id", jobID, "err", err)
	}
	s.updateJob(jobID, func(stored *wire.Job) { stored.State, stored.UpdatedAt = state, s.opt.Now().UTC() })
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
		return wire.Job{}, wire.Errf(wire.CodeInvalidParams, "invalid_params", "unknown job %q", jobID)
	}
	if !principal.Owner && principal.Subject != j.Principal {
		return wire.Job{}, policyDenied("job.principal", "the job belongs to another principal")
	}
	if rr := s.runs.get(jobID); rr != nil {
		rr.cancel()
		select {
		case <-rr.done:
		case <-time.After(30 * time.Second):
			return wire.Job{}, s.internal(errors.New("the job did not stop within 30s"))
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
	deadline := time.Now().Add(time.Duration(waitMs) * time.Millisecond)
	for {
		j, ok, err := s.opt.Jobs.Job(jobID)
		if err != nil {
			return nil, s.internal(err)
		}
		if !ok {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "unknown job %q", jobID)
		}
		evs, err := s.opt.Jobs.Events(jobID, cursor, limit)
		if err != nil {
			return nil, s.internal(err)
		}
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
			return nil, wire.NewError(wire.CodeInternalError, "internal_error", "the request was cancelled")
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
		return wire.Job{}, wire.Errf(wire.CodeInvalidParams, "invalid_params", "unknown job %q", jobID)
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
			return wire.Job{}, wire.Errf(wire.CodeApprovalOutcomeInvalid, "approval_outcome_invalid", "option %q was not offered for request %q", o.OptionID, requestID)
		}
		if opt.Kind != wire.ApprovalKindAllowOnce && opt.Kind != wire.ApprovalKindAllowAlways && opt.Kind != wire.ApprovalKindRejectOnce && opt.Kind != wire.ApprovalKindRejectAlways {
			return wire.Job{}, wire.Errf(wire.CodeApprovalOutcomeInvalid, "approval_outcome_invalid", "option kind %q is not an approval kind", opt.Kind)
		}
	case wire.ApprovalCancelled:
		o.OptionID = ""
	default:
		return wire.Job{}, wire.Errf(wire.CodeApprovalOutcomeInvalid, "approval_outcome_invalid", "outcome %q is neither selected nor cancelled", o.Outcome)
	}
	if a.Decided() {
		return wire.Job{}, wire.Errf(wire.CodeInvalidParams, "invalid_params", "request %q was decided already", requestID)
	}
	if err := s.opt.Jobs.DecideApproval(jobID, requestID, o); err != nil {
		return wire.Job{}, s.internal(err)
	}
	if opt, offered := offeredOption(a.Request, o.OptionID); o.Outcome == wire.ApprovalSelected && offered {
		s.resolved(j, a.Request, o, opt.Kind)
	} else {
		s.resolved(j, a.Request, o, "cancelled")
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
	e := wire.NewError(wire.CodePolicyDenied, "policy_denied", "policy denied: "+rule)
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

func (s *Server) auditDecision(p wire.Principal, op, detail string, d policy.Decision) {
	if s.opt.Audit == nil {
		return
	}
	row := audit.Row{Kind: "decision", Op: op, Principal: p.Subject, Target: s.opt.Config.Node.Name, Detail: detail}
	if d.Allowed {
		row.Outcome = "allowed"
	} else {
		row.Outcome, row.Rule = "denied", d.Rule
	}
	if _, err := s.opt.Audit.Append(row); err != nil {
		s.opt.Log.Error("audit", "err", err)
	}
}

func (s *Server) auditApproval(j wire.Job, req wire.ApprovalRequest, outcome string) {
	if s.opt.Audit == nil {
		return
	}
	if _, err := s.opt.Audit.Append(audit.Row{Kind: "approval", Op: "exec", JobID: j.JobID, Principal: j.Principal, Target: j.Target, Rule: req.Kind, Outcome: outcome, Detail: req.Title}); err != nil {
		s.opt.Log.Error("audit", "err", err)
	}
}
