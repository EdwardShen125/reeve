package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// The reasons a fetch job ends with, the terminal job.phase payload's
// reason: a download that was not a 200 or did not transport, bytes that
// do not hash to the plan's sha256, a body over policy.transfer.
// maxFileBytes, a file already at dest, and a destination that could not
// be written.
const (
	fetchOp          = "fetch"
	reasonFetchHTTP  = "fetch_http"
	reasonFetchHash  = "fetch_hash"
	reasonFetchLarge = "fetch_too_large"
	reasonDestExists = "dest_exists"
	reasonDestWrite  = "dest_write"
)

// maxFetchRedirects is how many redirections a fetch follows.
const maxFetchRedirects = 5

// fetchClient is the daemon's HTTP client for fetches: the default
// transport (a proxy from the environment is honored, as any download
// would) under the redirect policy. The deadline is the job's context, so
// the client sets none.
var fetchClient = &http.Client{CheckRedirect: fetchRedirect}

// fetchRedirect follows at most maxFetchRedirects redirections, to http or
// https only, and never from https to http: a downgrade would hand the
// request to whoever sits on the wire.
func fetchRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > maxFetchRedirects {
		return fmt.Errorf("stopped after %d redirects", maxFetchRedirects)
	}
	if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
		return fmt.Errorf("refused a redirect to %q", req.URL.Scheme)
	}
	if last := via[len(via)-1]; last.URL.Scheme == "https" && req.URL.Scheme != "https" {
		return errors.New("refused a redirect from https to http")
	}
	return nil
}

// transferFetch is reeve.transfer.fetch (PROTOCOL sections 7 and 8.3): the
// target downloads url itself and verifies the hash before the job starts.
// The params are validated before anything is stored, the plan goes through
// the gates as an exec plan does (a denial answers the policy error and is
// audited), then the job is created and its goroutine started. The answer
// is the job as run answers an exec's: submitted, its later states on the
// event log, cancellable through jobs.cancel.
func (s *Server) transferFetch(principal wire.Principal, req *wire.Request) (any, *wire.Error) {
	var p struct {
		URL    string `json:"url"`
		Dest   string `json:"dest"`
		SHA256 string `json:"sha256"`
	}
	if e := wire.DecodeParams(req, &p); e != nil {
		return nil, e
	}
	j, e := s.startFetch(principal, p.URL, p.Dest, p.SHA256)
	return j, e
}

// startFetch is the fetch behind the RPC: validation, the gates, the plan
// stored under its hash, then the job and its goroutine. The job's target
// is this node: the daemon that answers is the target.
func (s *Server) startFetch(principal wire.Principal, rawURL, dest, sum string) (wire.Job, *wire.Error) {
	if s.opt.Jobs == nil {
		return wire.Job{}, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "this daemon runs no jobs")
	}
	want, e := validateFetch(rawURL, dest, sum)
	if e != nil {
		return wire.Job{}, e
	}
	name := s.opt.Config.Node.Name
	plan := wire.Plan{Op: wire.OpTransferFetch, Target: name, Transfer: &wire.TransferPlan{Direction: wire.OpTransferFetch, URL: rawURL, Dest: dest, SHA256: want}}
	d := s.opt.Policy.Evaluate(principal, plan)
	if !d.Allowed {
		s.auditTransfer(principal, fetchOp, "refused", fetchDetail(plan.Transfer)+": "+d.Detail, d.Rule)
		return wire.Job{}, toWireError(d.Err(""))
	}
	plan.NeedsApproval, plan.ApprovalKinds = d.NeedsApproval, d.ApprovalKinds
	plan.PlanID = newID("p")
	h, err := plan.Digest()
	if err != nil {
		return wire.Job{}, s.internal(err)
	}
	plan.Hash = h
	if err := s.opt.Jobs.PutPlan(jobs.StoredPlan{Plan: plan, Principal: principal}); err != nil {
		return wire.Job{}, s.internal(err)
	}
	now := s.opt.Now().UTC()
	j := wire.Job{JobID: newID("j"), Target: name, Op: plan.Op, PlanID: plan.PlanID, State: wire.JobSubmitted, Principal: principal.Subject, OnBehalfOf: principal.OnBehalfOf, CreatedAt: now, UpdatedAt: now}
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
	go s.runFetch(jctx, rr, j, plan, principal)
	return j, nil
}

// validateFetch checks the three params of a fetch before anything is
// stored, each with its own reason under invalid_params, and answers the
// digest in the form the plan carries it.
func validateFetch(rawURL, dest, sum string) (string, *wire.Error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", wire.Errf(wire.CodeInvalidParams, "url", "url must be http or https with a host")
	}
	if !fetchDestShape(dest) {
		return "", wire.Errf(wire.CodeInvalidParams, "dest", "dest must be home://<path> or an absolute path, naming a file")
	}
	want, ok := normalizeSHA256(sum)
	if !ok {
		return "", wire.Errf(wire.CodeInvalidParams, "sha256", "sha256 must be sha256: followed by 64 hex digits, or the 64 hex digits")
	}
	return want, nil
}

// fetchDestShape reports whether dest is spelled the way a fetch lands it:
// home://<path> or an absolute path, down to a file name. ~ is not a
// destination (the policy and the resolver spell the home home://), and a
// path that ends in a separator or climbs is no file.
func fetchDestShape(dest string) bool {
	if dest == "" || strings.ContainsRune(dest, 0) || strings.HasSuffix(dest, "/") || strings.HasSuffix(dest, "\\") {
		return false
	}
	p := strings.ReplaceAll(dest, "\\", "/")
	if strings.HasPrefix(p, "home://") {
		if rel := strings.TrimPrefix(p, "home://"); rel == "" || strings.HasPrefix(rel, "/") || filepath.IsAbs(rel) {
			return false
		}
	} else if !filepath.IsAbs(filepath.FromSlash(p)) {
		return false
	}
	switch path.Base(p) {
	case "", ".", "..", "/":
		return false
	}
	return true
}

// normalizeSHA256 is the digest in the form the plan and the artifacts
// carry it: sha256: followed by 64 lower-case hex digits. A bare digest is
// accepted and given its prefix.
func normalizeSHA256(sum string) (string, bool) {
	hex64 := strings.TrimPrefix(strings.ToLower(sum), "sha256:")
	if len(hex64) != 64 || strings.IndexFunc(hex64, func(c rune) bool { return (c < '0' || c > '9') && (c < 'a' || c > 'f') }) >= 0 {
		return "", false
	}
	return "sha256:" + hex64, true
}

// runFetch is the fetch job's goroutine: the policy recheck against the
// resolved destination, the approval wait, the download, the terminal
// record.
func (s *Server) runFetch(ctx context.Context, rr *run, j wire.Job, plan wire.Plan, principal wire.Principal) {
	defer close(rr.done)
	defer s.runs.remove(j.JobID)
	defer rr.cancel()
	x := plan.Transfer
	detail := fetchDetail(x)
	// Every terminal summary carries the url and the dest; what went wrong
	// is the detail.
	end := func(why string) fetchPhase {
		return fetchPhase{URL: x.URL, Dest: x.Dest, Detail: detail + why}
	}
	// Before a human is asked and before anything is written, the plan goes
	// through the policy again against its resolved destination.
	real, d, derr := s.recheckFetch(principal, plan)
	switch {
	case derr != nil:
		s.auditTransfer(principal, fetchOp, "refused", detail+": "+derr.Error(), "repos.allow")
		s.finishFetch(j, wire.JobRejected, "policy_denied", end(": "+derr.Error()), nil)
		return
	case !d.Allowed:
		s.auditTransfer(principal, fetchOp, "refused", detail+": "+d.Detail, d.Rule)
		s.finishFetch(j, wire.JobRejected, "policy_denied", end(": "+d.Detail), nil)
		return
	}
	// A file already at dest is refused before a human is bothered with the
	// request; the download checks again, since the wait can be long.
	if reason := destBusy(real); reason != "" {
		s.finishFetch(j, wire.JobFailed, reason, end(""), nil)
		return
	}
	if plan.NeedsApproval {
		state, reason, refused := s.awaitFetchApproval(ctx, rr, j, fetchApprovalRequest(plan))
		if state != "" {
			if refused {
				s.auditTransfer(principal, fetchOp, "refused", detail+": egress refused", policy.KindEgress)
			}
			s.finishFetch(j, state, reason, end(""), nil)
			return
		}
	} else if ctx.Err() != nil {
		s.finishFetch(j, wire.JobCanceled, "canceled", end(""), nil)
		return
	}
	// The effective cap on the whole download: durations.maxSec, which the
	// rechecked decision carries since the plan names no timeout.
	if d.TimeoutSec > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(d.TimeoutSec)*time.Second)
		defer cancel()
	}
	s.setPhase(j.JobID, wire.JobWorking, phasePayload{Phase: wire.JobWorking})
	out := s.download(ctx, x, real, j.JobID)
	switch out.state {
	case wire.JobCompleted:
		s.auditTransfer(principal, fetchOp, "ok", fmt.Sprintf("%s: %d bytes landed", detail, out.phase.Bytes), "")
	case wire.JobFailed:
		s.auditTransfer(principal, fetchOp, "failed", detail+": "+out.phase.Detail, out.reason)
	}
	s.finishFetch(j, out.state, out.reason, out.phase, out.artifacts)
}

// recheckFetch evaluates the plan again for the principal that prepared
// it, with the destination replaced by the real path it resolves to,
// spelled the way the policy spells it. A rule may have changed since the
// fetch was accepted, and a symlink inside an allowed root must not lead
// the write out of it: the policy matched the path, not where it points.
// The decision's TimeoutSec is the cap on the download.
func (s *Server) recheckFetch(principal wire.Principal, plan wire.Plan) (string, policy.Decision, error) {
	real, err := fetchTarget(plan.Transfer.Dest)
	if err != nil {
		return "", policy.Decision{}, err
	}
	spelled, err := policyCwd(real)
	if err != nil {
		return "", policy.Decision{}, err
	}
	x := *plan.Transfer
	x.Dest = spelled
	rechecked := plan
	rechecked.Transfer = &x
	return real, s.opt.Policy.Evaluate(principal, rechecked), nil
}

// fetchTarget resolves a fetch's destination, a file, to its real path
// without creating anything: its parent goes through destTarget, which for
// a home:// path resolves the deepest existing ancestor's symlinks (so a
// link planted on the way cannot lead the write out of the home) and for
// an absolute path must exist and be a directory, as finalize's
// destination must. The file itself does not exist yet, so nothing on it
// can be a symlink.
func fetchTarget(dest string) (string, error) {
	p := strings.ReplaceAll(dest, "\\", "/")
	dir, base := path.Split(p)
	if base == "" || base == "." || base == ".." {
		return "", fmt.Errorf("%s does not name a file", dest)
	}
	real, err := destTarget(dir)
	if err != nil {
		return "", err
	}
	return filepath.Join(real, filepath.FromSlash(base)), nil
}

// destBusy is the reason dest cannot be written, or "": a fetch never
// overwrites, so anything already there is dest_exists.
func destBusy(real string) string {
	// #nosec G703 -- real went through the policy's root rule and destTarget's resolution.
	if _, err := os.Lstat(real); err == nil {
		return reasonDestExists
	}
	return ""
}

// fetchApprovalRequest is the egress request of a fetch: the human
// approves the whole transfer plan the hash binds, the url, where the
// bytes land and the digest they must have, with the options exec's
// requests offer.
func fetchApprovalRequest(plan wire.Plan) wire.ApprovalRequest {
	x := plan.Transfer
	req := wire.ApprovalRequest{
		RequestID: newID("q"), Kind: policy.KindEgress, PlanID: plan.PlanID,
		Title: "Download " + x.URL, Description: "Fetch " + x.URL + " to " + x.Dest + ", verified against " + x.SHA256,
	}
	// json.Marshal of a map of plan fields cannot fail.
	req.Subject, _ = json.Marshal(map[string]any{"kind": policy.KindEgress, "direction": x.Direction, "url": x.URL, "dest": x.Dest, "sha256": x.SHA256})
	req.Options = []wire.ApprovalOption{
		{OptionID: "allow-once", Name: "Allow once", Kind: wire.ApprovalKindAllowOnce},
		{OptionID: "reject-once", Name: "Reject", Kind: wire.ApprovalKindRejectOnce},
	}
	return req
}

// awaitFetchApproval records the request, publishes auth-required once it
// is readable, and waits for the decision until the window closes or ctx
// is done. It returns ("", "", false) once the egress was allowed;
// otherwise the job's terminal state and reason, and whether a human
// refused: a refusal ends the job rejected, as it does for an exec.
func (s *Server) awaitFetchApproval(ctx context.Context, rr *run, j wire.Job, req wire.ApprovalRequest) (string, string, bool) {
	if err := s.opt.Jobs.PutApproval(j.JobID, req); err != nil {
		return wire.JobFailed, "store", false
	}
	if _, err := s.opt.Jobs.AppendEvent(j.JobID, wire.EvApprovalRequested, req); err != nil {
		return wire.JobFailed, "store", false
	}
	s.auditFetchApproval(j, req, "requested")
	// The state is published once the request is readable, so a client
	// that sees auth-required finds it.
	s.updateJob(j.JobID, func(stored *wire.Job) {
		stored.State, stored.UpdatedAt, stored.Phase = wire.JobAuthRequired, s.opt.Now().UTC(), ""
	})
	window := s.opt.ApprovalWindow
	if window <= 0 {
		window = time.Duration(s.opt.Config.Policy.ApprovalWindowSec) * time.Second
	}
	timer := time.NewTimer(window)
	defer timer.Stop()
	reqs := []wire.ApprovalRequest{req}
	for {
		a, ok, err := s.opt.Jobs.Approval(j.JobID, req.RequestID)
		if err != nil || !ok {
			return wire.JobFailed, "store", false
		}
		if a.Decided() {
			// approvals.decide already recorded the resolution; this is
			// only the job's consequence.
			switch {
			case a.Outcome.Outcome == wire.ApprovalCancelled:
				return wire.JobCanceled, "canceled", false
			case hasKind(req, a.Outcome.OptionID, "reject"):
				return wire.JobRejected, "rejected", true
			}
			return "", "", false
		}
		select {
		case <-ctx.Done():
			s.cancelPending(j, reqs)
			return wire.JobCanceled, "canceled", false
		case <-timer.C:
			s.timeoutPending(j, reqs)
			return wire.JobRejected, "approval_timeout", false
		case <-rr.wake:
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// hasKind reports whether the outcome picked an offered option whose kind
// starts with prefix.
func hasKind(req wire.ApprovalRequest, optionID, prefix string) bool {
	opt, offered := offeredOption(req, optionID)
	return offered && strings.HasPrefix(opt.Kind, prefix)
}

// auditFetchApproval records a fetch approval's request and resolution;
// auditApproval is the exec's, and names that op.
func (s *Server) auditFetchApproval(j wire.Job, req wire.ApprovalRequest, outcome string) {
	if s.opt.Audit == nil {
		return
	}
	if _, err := s.opt.Audit.Append(audit.Row{Kind: "approval", Op: fetchOp, JobID: j.JobID, Principal: j.Principal, OnBehalfOf: j.OnBehalfOf, Target: j.Target, Rule: req.Kind, Outcome: outcome, Detail: req.Title}); err != nil {
		s.opt.Log.Error("audit", "err", err)
	}
}

// fetchPhase is the job.phase payload of a fetch job: the exec shape plus
// what a client that only polls events needs, the url, where the bytes
// land, how many landed, and at a terminal state what went wrong.
type fetchPhase struct {
	phasePayload
	URL    string `json:"url,omitempty"`
	Dest   string `json:"dest,omitempty"`
	Bytes  int64  `json:"bytes,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// finishFetch writes the fetch job's terminal record in the order finish
// keeps for an exec job: the artifact events, then the summary event, then
// the state, so a client that sees the state always finds the events and
// nothing lands after the terminal one.
func (s *Server) finishFetch(j wire.Job, state, reason string, pp fetchPhase, artifacts []wire.Artifact) {
	for _, a := range artifacts {
		if _, err := s.opt.Jobs.AppendEvent(j.JobID, wire.EvArtifactCreated, a); err != nil {
			s.opt.Log.Error("artifact", "err", err)
		}
	}
	pp.Phase, pp.Reason = state, reason
	if _, err := s.opt.Jobs.AppendEvent(j.JobID, wire.EvJobPhase, pp); err != nil {
		s.opt.Log.Error("job", "id", j.JobID, "err", err)
	}
	now := s.opt.Now().UTC()
	s.updateJob(j.JobID, func(stored *wire.Job) {
		stored.State, stored.UpdatedAt, stored.Phase, stored.Artifacts = state, now, phaseFor(state), artifacts
	})
}

// fetchDetail is a fetch in one line for the audit chain and the events:
// where from, where to and the digest, never the bytes.
func fetchDetail(x *wire.TransferPlan) string {
	return x.URL + " -> " + x.Dest + ", " + x.SHA256
}

// fetchOutcome is how a download ended: the job's terminal state and
// reason, the terminal phase payload, and the artifact once it landed.
// drop, while the partial file exists, removes exactly what was created.
type fetchOutcome struct {
	state, reason string
	phase         fetchPhase
	artifacts     []wire.Artifact
	// drop removes the partial file, closing it first: a file still open
	// cannot be removed on Windows, and a failed fetch leaves nothing.
	drop func()
}

// download is the fetch itself: the bytes stream into a partial file
// beside dest, hashed as they land and capped at policy.transfer.
// maxFileBytes; only a 200 whose bytes hash to the plan's sha256 is
// renamed onto dest. Every other end removes the partial, so nothing of a
// failed fetch is left behind. The destination's directory is created
// here, under the rules finalize lands under, and only once the gates and
// the human let the fetch run: a refused one leaves nothing behind.
func (s *Server) download(ctx context.Context, x *wire.TransferPlan, real, jobID string) fetchOutcome {
	out := fetchOutcome{phase: fetchPhase{URL: x.URL, Dest: x.Dest}}
	if reason := destBusy(real); reason != "" {
		out.state, out.reason = wire.JobFailed, reason
		return out
	}
	max := int64(s.opt.Config.Policy.Transfer.MaxFileBytes)
	// #nosec G301,G703 -- the directories of a destination are the user's own, created as any mkdir would; real went through the policy's root rule and destTarget's resolution.
	if err := os.MkdirAll(filepath.Dir(real), 0o755); err != nil {
		return out.fail(wire.JobFailed, reasonDestWrite, err)
	}
	part := real + ".part-" + jobID
	// #nosec G302,G304,G703 -- a downloaded file is the user's own, as readable as any file they download; dest went through the gates and the resolver.
	f, err := os.OpenFile(part, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return out.fail(wire.JobFailed, reasonDestWrite, err)
	}
	defer func() { _ = f.Close() }()
	out.drop = func() {
		_ = f.Close()
		// #nosec G703 -- the partial this function created, beside a dest that went through the policy's root rule and destTarget's resolution.
		_ = os.Remove(part)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, x.URL, nil)
	if err != nil {
		return out.fail(wire.JobFailed, reasonFetchHTTP, err)
	}
	resp, err := fetchClient.Do(req)
	if err != nil {
		// A refused redirect answers with the last response, its body closed.
		if resp != nil {
			_ = resp.Body.Close()
		}
		state, reason := fetchTransportEnd(ctx, err)
		return out.fail(state, reason, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return out.fail(wire.JobFailed, reasonFetchHTTP, fmt.Errorf("HTTP %d", resp.StatusCode))
	}
	if resp.ContentLength > max {
		return out.fail(wire.JobFailed, reasonFetchLarge, fmt.Errorf("%d bytes announced, %d at most", resp.ContentLength, max))
	}
	h := sha256.New()
	// One byte over the cap is read, so a body exactly at it is not cut.
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, max+1))
	if err != nil {
		state, reason := fetchTransportEnd(ctx, err)
		return out.fail(state, reason, err)
	}
	if n > max {
		return out.fail(wire.JobFailed, reasonFetchLarge, fmt.Errorf("over %d bytes", max))
	}
	if err := f.Close(); err != nil {
		return out.fail(wire.JobFailed, reasonDestWrite, err)
	}
	out.phase.Bytes = n
	got := "sha256:" + hex.EncodeToString(h.Sum(nil))
	if got != x.SHA256 {
		return out.fail(wire.JobFailed, reasonFetchHash, fmt.Errorf("the bytes hash to %s, the plan says %s", got, x.SHA256))
	}
	// Checked again right before the rename: a rename replaces its target.
	if reason := destBusy(real); reason != "" {
		return out.fail(wire.JobFailed, reason, nil)
	}
	// #nosec G703 -- real went through the policy's root rule and destTarget's resolution.
	if err := os.Rename(part, real); err != nil {
		return out.fail(wire.JobFailed, reasonDestWrite, err)
	}
	// The partial is the file now: nothing is left to drop.
	out.drop = nil
	out.state, out.artifacts = wire.JobCompleted, []wire.Artifact{{Name: x.Dest, Size: n, SHA256: got}}
	return out
}

// fetchTransportEnd is how a transport failure ends the job: the deadline
// as a timeout, a cancellation as canceled, anything else as fetch_http.
func fetchTransportEnd(ctx context.Context, err error) (string, string) {
	switch {
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
		return wire.JobFailed, "timeout"
	case ctx.Err() != nil:
		return wire.JobCanceled, "canceled"
	}
	return wire.JobFailed, reasonFetchHTTP
}

// fail ends the download with a state and reason, removes the partial
// file, and notes what went wrong in the phase payload.
func (o fetchOutcome) fail(state, reason string, err error) fetchOutcome {
	if o.drop != nil {
		o.drop()
	}
	if err != nil {
		o.phase.Detail = err.Error()
	}
	o.state, o.reason, o.phase.Reason = state, reason, reason
	return o
}
