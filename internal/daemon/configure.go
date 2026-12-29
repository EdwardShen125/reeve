package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// reeve.agent.configure (PROTOCOL section 8.6) makes a profile the machine
// default: the profile a delegate that names none gets, kept in
// <data home>/agent_default.json and read on each use (agentDefault). It is
// a policy mutation: gated on both faces by the delegate surface and
// policy.configure, and audited by name. Under policy.configure approval a
// paired principal proposes and the owner decides: the job is created and
// goes auth-required on one request of kind configure.
//
// The job's only phase is finalizing, where the verify calls run: unless
// verify is false, one minimal model call per agent the profile covers,
// through the registry's adapter under the compiled profile, with every
// permission request denied. The switch is written once every call
// answered, so a failure leaves the previous default untouched: there is
// nothing to roll back because the write comes last. The card is signed
// again after the write, so what the daemon applies at spawn shows the new
// default without a restart.
//
// Nothing here logs or stores a compiled profile: the verify Session's
// Args and Env go to the adapter and nowhere else, and every error names a
// secret and never its value.

const (
	// methodAgentConfigure is the RPC's name.
	methodAgentConfigure = "reeve.agent.configure"
	// kindConfigure is the approval request's kind under policy.configure
	// approval.
	kindConfigure = "configure"

	// The reasons a configure job ends with, besides the delegate's
	// canceled, agent and auth_required.
	reasonVerify       = "verify"        // a verify call did not answer
	reasonPolicyDenied = "policy_denied" // the owner rejected the request
	reasonSwitch       = "switch"        // the default could not be written
	reasonApprovalWait = "approval_timeout"

	// verifyTimeout bounds each verify call.
	verifyTimeout = 2 * time.Minute
	// verifyTask is all a verify call asks.
	verifyTask = "Reply with exactly: OK"
	// runDir holds the verify calls' scratch directories under the data
	// root: run/verify-<jobId>/.
	runDir = "run"
	// auditDetailMax bounds a failure's text in an audit row.
	auditDetailMax = 200
)

// configureParams is reeve.agent.configure's params: verify defaults to
// true, so Verify is nil when the caller left it out.
type configureParams struct {
	Target  string `json:"target"`
	Profile string `json:"profile"`
	Verify  *bool  `json:"verify,omitempty"`
}

// verifyWanted is whether the caller wants the verify calls.
func (p configureParams) verifyWanted() bool { return p.Verify == nil || *p.Verify }

// handleAgentConfigure is reeve.agent.configure on the RPC dispatcher: the
// params, then the method. The gate is inside, as the profile methods' is.
func (s *Server) handleAgentConfigure(req *wire.Request, principal wire.Principal) (any, *wire.Error) {
	var p configureParams
	if e := wire.DecodeParams(req, &p); e != nil {
		return nil, e
	}
	return s.agentConfigure(principal, p)
}

// agentConfigure is reeve.agent.configure: the target, the gate, the
// profile and its secrets are settled before any job exists; the answer is
// the job, working in finalizing, or auth-required on a configure request
// when the owner must decide first.
func (s *Server) agentConfigure(principal wire.Principal, p configureParams) (wire.Job, *wire.Error) {
	if s.opt.Jobs == nil {
		return wire.Job{}, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "this daemon runs no jobs")
	}
	if s.opt.Home == "" {
		return wire.Job{}, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "this daemon has no data root to keep a machine default in")
	}
	if e := s.profileTarget(p.Target); e != nil {
		return wire.Job{}, e
	}
	if p.Profile == "" {
		return wire.Job{}, invalidParam("profile", "profile is required: the profile to make the default")
	}
	approval, e := s.configureGate(principal)
	if e != nil {
		if e.Data != nil && e.Data.Rule == "configure.owner" {
			s.auditConfigure(principal, p.Profile, "denied", "")
		}
		return wire.Job{}, e
	}
	if e := s.profileStoreReady(); e != nil {
		return wire.Job{}, e
	}
	// The profile is on this node and compiles for every agent it covers,
	// before the job exists: a name neither the file nor the overlay holds
	// is profile_unknown, and a secret this target does not hold refuses
	// the call by name (delegateProfile's terms).
	prof, _, ok := s.ProfileFor(p.Profile)
	if !ok {
		return wire.Job{}, profileUnknown(p.Profile)
	}
	compiled := map[string]compiledProfile{}
	for _, agent := range []string{agentCodex, agentClaude} {
		if !profileCovers(prof, agent) {
			continue
		}
		args, env, werr := compileProfile(p.Profile, prof, agent, s.opt.Secrets)
		if werr != nil {
			if werr.Code == wire.CodeInternalError {
				s.opt.Log.Error("configure profile", "profile", p.Profile, "err", werr.Message)
			}
			return wire.Job{}, werr
		}
		compiled[agent] = compiledProfile{args: args, env: env}
	}
	if len(compiled) == 0 {
		return wire.Job{}, invalidParam("profile", "profile %s has neither a codex nor a claude section", p.Profile)
	}
	c := configureJob{profile: p.Profile, verify: p.verifyWanted(), compiled: compiled}
	name := s.opt.Config.Node.Name
	plan := wire.Plan{PlanID: newID("p"), Op: wire.OpConfigure, Target: name, NeedsApproval: approval}
	if approval {
		plan.ApprovalKinds = []string{kindConfigure}
	}
	h, err := plan.Digest()
	if err != nil {
		return wire.Job{}, s.internal(err)
	}
	plan.Hash = h
	if err := s.opt.Jobs.PutPlan(jobs.StoredPlan{Plan: plan, Principal: principal}); err != nil {
		return wire.Job{}, s.internal(err)
	}
	now := s.opt.Now().UTC()
	j := wire.Job{
		JobID: newID("j"), Target: name, Op: wire.OpConfigure, PlanID: plan.PlanID, Principal: principal.Subject, OnBehalfOf: principal.OnBehalfOf,
		CreatedAt: now, UpdatedAt: now,
	}
	if budget := c.budget(approval, s.approvalWindow()); budget > 0 {
		j.Deadline = now.Add(budget)
	}
	// Under approval the job enters submitted, then auth-required once its
	// request is readable, as an exec's does; the owner's job starts
	// working in finalizing at once, and the event lands before the
	// goroutine starts so the answer carries it.
	j.State = wire.JobSubmitted
	if !approval {
		j.State, j.Phase = wire.JobWorking, phaseFinalizing
	}
	if err := s.opt.Jobs.PutJob(j); err != nil {
		return wire.Job{}, s.internal(err)
	}
	if approval {
		if _, err := s.opt.Jobs.AppendEvent(j.JobID, wire.EvJobPhase, phasePayload{Phase: wire.JobSubmitted}); err != nil {
			return wire.Job{}, s.internal(err)
		}
		req := s.configureApprovalRequest(plan, p)
		if err := s.opt.Jobs.PutApproval(j.JobID, req); err != nil {
			return wire.Job{}, s.internal(err)
		}
		if _, err := s.opt.Jobs.AppendEvent(j.JobID, wire.EvApprovalRequested, req); err != nil {
			return wire.Job{}, s.internal(err)
		}
		s.auditApproval(j, req, "requested")
		s.updateJob(j.JobID, func(stored *wire.Job) {
			stored.State, stored.UpdatedAt = wire.JobAuthRequired, s.opt.Now().UTC()
		})
		c.request = req
	} else {
		s.configurePhase(j.JobID, wire.JobWorking, phaseFinalizing, nil)
	}
	jctx, cancel := context.WithCancel(context.Background())
	rr := &run{cancel: cancel, wake: make(chan struct{}, 1), done: make(chan struct{})}
	s.runs.add(j.JobID, rr)
	go s.runConfigure(jctx, rr, j, plan, principal, c)
	j, _, _ = s.opt.Jobs.Job(j.JobID)
	return j, nil
}

// configureGate is what agent.configure asks of the caller, on both faces
// (PROTOCOL sections 7 and 8.6): the owner passes; a paired principal
// needs the delegate surface, the surface delegate needs, and is refused
// with its rule text; then policy.configure. Under owner a paired
// principal is refused with configure.owner, as profile.set is. Under
// approval a paired principal proposes: the answer says a human decides,
// and the job waits auth-required on a configure request.
func (s *Server) configureGate(p wire.Principal) (approval bool, e *wire.Error) {
	if p.Owner {
		return false, nil
	}
	if !slices.Contains(p.Surfaces, policy.SurfaceDelegate) {
		return false, wire.Errf(wire.CodePolicyDenied, "surface.exec", "%s is not a surface granted to %s: pair with the surface granted: `reeve pair request --to <url> --surface %s`", policy.SurfaceDelegate, p.Subject, policy.SurfaceDelegate)
	}
	if s.opt.Config.Policy.Configure == config.ConfigureApproval {
		return true, nil
	}
	e = wire.NewError(wire.CodePolicyDenied, "policy_denied", "policy.configure is owner: the machine default is set by the owner on the machine (`reeve agent configure`)")
	e.Data.Rule = "configure.owner"
	return false, e
}

// approvalWindow is how long a configure request waits for the owner.
func (s *Server) approvalWindow() time.Duration {
	if s.opt.ApprovalWindow > 0 {
		return s.opt.ApprovalWindow
	}
	return time.Duration(s.opt.Config.Policy.ApprovalWindowSec) * time.Second
}

// configureJob is what the job's goroutine needs beyond the plan: the
// compiled profiles (they hold secret values and go to the adapter's
// Session only), whether to verify, and the request the owner must decide
// first when the gate said so.
type configureJob struct {
	profile  string
	verify   bool
	compiled map[string]compiledProfile
	request  wire.ApprovalRequest
}

// budget is the job's deadline: the approval wait when there is one, then
// a verify call's ceiling per covered agent.
func (c configureJob) budget(approval bool, window time.Duration) time.Duration {
	var d time.Duration
	if approval {
		d += window
	}
	if c.verify {
		d += time.Duration(len(c.compiled)) * verifyTimeout
	}
	return d
}

// agents is the agents the profile covers, codex then claude, as the
// summary names them.
func (c configureJob) agents() []string {
	out := make([]string, 0, len(c.compiled))
	for _, a := range []string{agentCodex, agentClaude} {
		if _, ok := c.compiled[a]; ok {
			out = append(out, a)
		}
	}
	return out
}

// configureApprovalRequest is the one request a configure job waits on:
// the profile, the agents it covers and the node in the title, the same
// in the subject, and the owner's two buttons.
func (s *Server) configureApprovalRequest(plan wire.Plan, p configureParams) wire.ApprovalRequest {
	req := wire.ApprovalRequest{
		RequestID: newID("q"), Kind: kindConfigure, PlanID: plan.PlanID,
		Title:       fmt.Sprintf("make profile %s the default for %s on %s", p.Profile, strings.Join(s.configureAgents(p.Profile), ", "), s.opt.Config.Node.Name),
		Description: "The node's machine default changes to profile " + p.Profile + ": every agent it covers runs under it. " + configureVerifyNote(p.verifyWanted()),
	}
	// json.Marshal of a map of plain values cannot fail.
	req.Subject, _ = json.Marshal(map[string]any{"kind": kindConfigure, "profile": p.Profile, "target": s.opt.Config.Node.Name, "verify": p.verifyWanted()})
	req.Options = []wire.ApprovalOption{
		{OptionID: "allow-once", Name: "Allow once", Kind: wire.ApprovalKindAllowOnce},
		{OptionID: "reject-once", Name: "Reject", Kind: wire.ApprovalKindRejectOnce},
	}
	return req
}

// configureAgents is the agents the profile on this node covers, codex
// then claude.
func (s *Server) configureAgents(profile string) []string {
	p, _, ok := s.ProfileFor(profile)
	if !ok {
		return nil
	}
	var out []string
	for _, a := range []string{agentCodex, agentClaude} {
		if profileCovers(p, a) {
			out = append(out, a)
		}
	}
	return out
}

// configureVerifyNote says whether the switch is verified first.
func configureVerifyNote(verify bool) string {
	if verify {
		return "One minimal model call per agent runs under it first; the previous default stays when one fails."
	}
	return "The switch is not verified first."
}

// runConfigure is the job's goroutine: the approval wait when the gate
// asked for one, the verify calls in finalizing, then the switch and the
// terminal record. It is under the runs registry, so jobs.cancel cancels
// ctx and approvals.decide wakes the wait.
func (s *Server) runConfigure(ctx context.Context, rr *run, j wire.Job, plan wire.Plan, principal wire.Principal, c configureJob) {
	defer close(rr.done)
	defer s.runs.remove(j.JobID)
	defer rr.cancel()
	if c.request.RequestID != "" {
		if state, reason := s.awaitConfigureApproval(ctx, rr, j, c.request); state != "" {
			s.finishConfigure(j, principal, c, state, reason, "", nil)
			return
		}
		s.configurePhase(j.JobID, wire.JobWorking, phaseFinalizing, nil)
	}
	if ctx.Err() != nil {
		s.finishConfigure(j, principal, c, wire.JobCanceled, reasonCanceled, "", nil)
		return
	}
	var usage *wire.Usage
	if c.verify {
		out := s.verifyProfile(ctx, rr, j, plan, principal, c)
		usage = out.usage
		if ctx.Err() != nil {
			s.finishConfigure(j, principal, c, wire.JobCanceled, reasonCanceled, "", usage)
			return
		}
		if out.state != "" {
			s.finishConfigure(j, principal, c, out.state, out.reason, out.text, usage)
			return
		}
	}
	// The switch comes last, after every verify call answered: a failure
	// above leaves the previous default as it was, so there is nothing to
	// roll back. Idempotent: the profile already in default is verified
	// and written again, with a new setAt.
	doc := agentDefaultDoc{Profile: c.profile, SetBy: configureSetBy(principal), SetAt: s.opt.Now().UTC()}
	if err := s.writeAgentDefault(doc); err != nil {
		s.opt.Log.Error("agent default", "profile", c.profile, "err", err.Error())
		s.finishConfigure(j, principal, c, wire.JobFailed, reasonSwitch,
			fmt.Sprintf("profile %s is not the default: the machine default could not be written", c.profile), usage)
		return
	}
	// What the daemon applies at spawn is signed content: the card is
	// projected again over the new default and signed.
	s.resign()
	s.finishConfigure(j, principal, c, wire.JobCompleted, "", configureSummary(c.profile, c.agents()), usage)
}

// configureSummary is the completed job's text.
func configureSummary(profile string, agents []string) string {
	return "profile " + profile + " is the default for " + strings.Join(agents, ", ")
}

// configureSetBy is who switched the default, as the file records it: the
// owner, or a paired principal's node id.
func configureSetBy(p wire.Principal) string {
	if p.Owner {
		return "owner"
	}
	return p.Subject
}

// awaitConfigureApproval waits for the owner's decision on the job's
// request until the window closes or ctx is done. The request is already
// stored and the job auth-required. It answers ("", "") once it was
// allowed; otherwise the job's terminal state and reason: a rejection ends
// the job failed with policy_denied, a cancel ends it canceled, as a
// delegate job ends when its approval is cancelled.
func (s *Server) awaitConfigureApproval(ctx context.Context, rr *run, j wire.Job, req wire.ApprovalRequest) (string, string) {
	reqs := []wire.ApprovalRequest{req}
	timer := time.NewTimer(s.approvalWindow())
	defer timer.Stop()
	for {
		a, ok, err := s.opt.Jobs.Approval(j.JobID, req.RequestID)
		if err != nil || !ok {
			return wire.JobFailed, "store"
		}
		if a.Decided() {
			switch a.Outcome.Outcome {
			case wire.ApprovalCancelled:
				return wire.JobCanceled, reasonCanceled
			case wire.ApprovalSelected:
				if opt, offered := offeredOption(req, a.Outcome.OptionID); offered && strings.HasPrefix(opt.Kind, "reject") {
					return wire.JobFailed, reasonPolicyDenied
				}
				return "", ""
			}
		}
		select {
		case <-ctx.Done():
			s.cancelPending(j, reqs)
			return wire.JobCanceled, reasonCanceled
		case <-timer.C:
			s.timeoutPending(j, reqs)
			return wire.JobRejected, reasonApprovalWait
		case <-rr.wake:
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// verifyOutcome is how the verify calls ended: state "" when every call
// answered; otherwise the job's terminal state, its reason and the text
// (the agent's name, then the vendor's). usage is what the calls cost,
// nil when none answered.
type verifyOutcome struct {
	state, reason, text string
	usage               *wire.Usage
}

// verifyTarget is one verify call to make: the agent, its adapter once
// Detect said it is installed, and the compiled profile it runs under.
type verifyTarget struct {
	agent    string
	adapter  agents.Adapter
	compiled compiledProfile
}

// verifyProfile runs one minimal model call per agent the profile covers,
// codex then claude, each under its compiled profile; the first failure
// ends the job with that agent's text. An agent the profile covers that is
// not installed on this node is skipped (nothing runs under it here); when
// none is installed the job ends failed with reason agent, in the doctor's
// words.
func (s *Server) verifyProfile(ctx context.Context, rr *run, j wire.Job, plan wire.Plan, principal wire.Principal, c configureJob) verifyOutcome {
	var targets []verifyTarget
	var missing []string
	for _, agent := range c.agents() {
		adapter, st, werr := s.delegateAgent(ctx, agent)
		if werr != nil {
			missing = append(missing, agent)
			continue
		}
		if adapter == nil {
			// Installed, not usable as it is (a login or key it needs, a
			// configuration its vendor refuses): the reason as a delegate
			// job carries it.
			return verifyOutcome{state: wire.JobFailed, reason: unusableReason(st), text: unusableText(agent, st)}
		}
		targets = append(targets, verifyTarget{agent: agent, adapter: adapter, compiled: c.compiled[agent]})
	}
	if len(targets) == 0 {
		return verifyOutcome{state: wire.JobFailed, reason: reasonAgent, text: notInstalledText(missing)}
	}
	if len(missing) > 0 {
		verified := make([]string, 0, len(targets))
		for _, t := range targets {
			verified = append(verified, t.agent)
		}
		s.delegateLog(j.JobID, "profile "+c.profile+": "+notInstalledText(missing)+"; verified for "+strings.Join(verified, ", ")+" only")
	}
	var total wire.Usage
	answered := false
	for _, t := range targets {
		u, err := s.verifyCall(ctx, rr, j, plan, principal, c.profile, t.agent, t.adapter, t.compiled)
		if err == nil || ctx.Err() == nil {
			addUsage(&total, u)
			answered = true
		}
		if err != nil {
			return verifyOutcome{state: wire.JobFailed, reason: reasonVerify, text: cutAt(t.agent+": "+scrubSecrets(err.Error(), t.compiled.env), agents.MessageMax), usage: usageOrNil(answered, total)}
		}
	}
	return verifyOutcome{usage: usageOrNil(answered, total)}
}

// scrubSecrets replaces every value of env in s with a marker: the
// vendor's error text travels on the job and into the audit chain, and a
// vendor that echoed its own key in an error must not put it there.
func scrubSecrets(s string, env map[string]string) string {
	for _, k := range slices.Sorted(maps.Keys(env)) {
		if v := env[k]; v != "" {
			s = strings.ReplaceAll(s, v, "[redacted]")
		}
	}
	return s
}

// notInstalledText is the doctor's finding for agents this node lacks.
func notInstalledText(agents []string) string {
	if len(agents) == 1 {
		return agents[0] + " is not installed on this node"
	}
	return "none of " + strings.Join(agents, ", ") + " is installed on this node"
}

// addUsage sums u into total.
func addUsage(total *wire.Usage, u wire.Usage) {
	total.InputTokens += u.InputTokens
	total.OutputTokens += u.OutputTokens
	switch {
	case u.CostUSD == nil:
	case total.CostUSD == nil:
		c := *u.CostUSD
		total.CostUSD = &c
	default:
		c := *total.CostUSD + *u.CostUSD
		total.CostUSD = &c
	}
}

// usageOrNil is the total as a pointer once a call answered.
func usageOrNil(answered bool, u wire.Usage) *wire.Usage {
	if !answered {
		return nil
	}
	return &u
}

// verifyCall is one verify call: the adapter under the compiled profile,
// in a scratch directory under the data root that is removed once Wait
// answered (a process holds its cwd on Windows), bounded by verifyTimeout,
// with a Sink that records the agent's events and denies every permission
// request. Success is Wait answering no error; the message's text is not
// judged. The error carries the vendor's words, never a value.
func (s *Server) verifyCall(ctx context.Context, rr *run, j wire.Job, plan wire.Plan, principal wire.Principal, profile, agent string, adapter agents.Adapter, compiled compiledProfile) (wire.Usage, error) {
	dir := filepath.Join(s.dataHome(), runDir, "verify-"+j.JobID)
	// #nosec G302 -- a directory needs the owner's exec bit; 0700 keeps others out.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return wire.Usage{}, fmt.Errorf("the verify directory could not be created: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			s.opt.Log.Warn("configure verify", "job", j.JobID, "err", err.Error())
		}
	}()
	runCtx, cancel := context.WithTimeout(ctx, verifyTimeout)
	defer cancel()
	sink := &verifySink{delegateSink: &delegateSink{s: s, jobID: j.JobID, planID: plan.PlanID, rr: rr}}
	run, err := adapter.Start(runCtx, agents.Session{
		Worktree: dir, Task: verifyTask, Profile: profile, Args: compiled.args, Env: compiled.env,
		Timeout: verifyTimeout, OnBehalfOf: principal.OnBehalfOf,
	}, sink)
	if err != nil {
		sink.close()
		return wire.Usage{}, fmt.Errorf("did not start: %w", err)
	}
	res, werr := run.Wait()
	// No adapter event lands behind the run's end.
	sink.close()
	if runCtx.Err() != nil {
		run.Cancel()
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return res.Usage, errors.New("no answer within " + verifyTimeout.String())
		}
		return res.Usage, runCtx.Err()
	}
	return res.Usage, werr
}

// verifySink is the agents.Sink of a verify call: the delegate's Event
// (the agent's messages on the job's stream, cut and bounded) and a
// RequestApproval that refuses everything without recording a request: the
// verify call runs no tool.
type verifySink struct{ *delegateSink }

var _ agents.Sink = (*verifySink)(nil)

// RequestApproval answers the request's own reject-once option, whatever
// else was offered, and records nothing; an error when no refusal was
// offered, which makes the adapter refuse the request all the same.
func (k *verifySink) RequestApproval(_ context.Context, r wire.ApprovalRequest) (wire.ApprovalOutcome, error) {
	var fallback *wire.ApprovalOption
	for _, o := range r.Options {
		switch o.Kind {
		case wire.ApprovalKindRejectOnce:
			return wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: o.OptionID}, nil
		case wire.ApprovalKindRejectAlways:
			if fallback == nil {
				fallback = &o
			}
		}
	}
	if fallback != nil {
		return wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: fallback.OptionID}, nil
	}
	return wire.ApprovalOutcome{}, errors.New("the verify call runs no tool and the request offers no refusal")
}

// configurePhasePayload is the job.phase payload of a configure job: the
// phase; at a terminal state the reason, the text (the summary when it
// completed, the vendor's error when a verify call failed) and the job's
// duration, with the summary a client that only polls events needs.
type configurePhasePayload struct {
	Phase      string           `json:"phase"`
	Reason     string           `json:"reason,omitempty"`
	Detail     string           `json:"detail,omitempty"`
	DurationMs *int64           `json:"durationMs,omitempty"`
	Summary    *delegateSummary `json:"summary,omitempty"`
}

// configurePhase is setPhase for a configure job, as delegatePhase is for
// a delegate's: the event's phase and Job.phase are the phase, and the
// state is the one given.
func (s *Server) configurePhase(jobID, state, phase string, pp *configurePhasePayload) {
	if pp == nil {
		pp = &configurePhasePayload{Phase: phase}
	}
	if _, err := s.opt.Jobs.AppendEvent(jobID, wire.EvJobPhase, pp); err != nil {
		s.opt.Log.Error("job", "id", jobID, "err", err)
	}
	s.updateJob(jobID, func(stored *wire.Job) {
		stored.State, stored.UpdatedAt, stored.Phase = state, s.opt.Now().UTC(), phase
	})
}

// finishConfigure writes the terminal record: usage.report when a call
// answered, the text on the job's result, the audit row, then the terminal
// job.phase carrying the summary, before the state is visible.
func (s *Server) finishConfigure(j wire.Job, principal wire.Principal, c configureJob, state, reason, text string, usage *wire.Usage) {
	if usage != nil {
		if _, err := s.opt.Jobs.AppendEvent(j.JobID, wire.EvUsageReport, *usage); err != nil {
			s.opt.Log.Error("job", "id", j.JobID, "err", err)
		}
	}
	s.updateJob(j.JobID, func(stored *wire.Job) {
		stored.UpdatedAt = s.opt.Now().UTC()
		if usage != nil {
			stored.Usage = usage
		}
		if text != "" {
			if stored.Result == nil {
				stored.Result = &wire.JobResult{}
			}
			stored.Result.FinalMessage = cutAt(text, agents.MessageMax)
		}
	})
	s.auditConfigure(principal, c.profile, configureOutcome(state, reason), text)
	jj, _, _ := s.opt.Jobs.Job(j.JobID)
	ms := jj.UpdatedAt.Sub(jj.CreatedAt).Milliseconds()
	pp := &configurePhasePayload{Phase: state, Reason: reason, Detail: cutAt(text, agents.MessageMax), DurationMs: &ms}
	if jj.Result != nil || jj.Usage != nil {
		pp.Summary = &delegateSummary{Usage: jj.Usage, Result: jj.Result}
		if jj.Result != nil {
			pp.Summary.FinalMessage = jj.Result.FinalMessage
		}
	}
	s.configurePhase(j.JobID, state, "", pp)
}

// configureOutcome is the audit row's outcome for how the job ended: the
// switch was allowed, or denied by a human, or failed.
func configureOutcome(state, reason string) string {
	switch {
	case state == wire.JobCompleted:
		return "allowed"
	case reason == reasonPolicyDenied, reason == reasonCanceled, reason == reasonApprovalWait:
		return "denied"
	}
	return "failed"
}

// auditConfigure records agent.configure in the audit chain: kind
// policy_mutation, the principal, the profile's name in the detail and
// nothing of the profile; a failure's text follows the name, cut short
// (PROTOCOL section 16).
func (s *Server) auditConfigure(p wire.Principal, profile, outcome, text string) {
	if s.opt.Audit == nil {
		return
	}
	detail := "profile " + profile
	if outcome == "failed" {
		detail += ": " + cutAt(text, auditDetailMax)
	}
	if _, err := s.opt.Audit.Append(audit.Row{
		Kind: "policy_mutation", Op: wire.OpConfigure, Principal: p.Subject, OnBehalfOf: p.OnBehalfOf,
		Target: s.opt.Config.Node.Name, Outcome: outcome, Detail: detail,
	}); err != nil {
		s.opt.Log.Error("audit", "err", err)
	}
}

// agentDefaultDoc is the machine default on disk, <data home>/
// agent_default.json: the profile, who switched it and when. agentDefault
// reads the profile and nothing else.
type agentDefaultDoc struct {
	Profile string    `json:"profile"`
	SetBy   string    `json:"setBy"`
	SetAt   time.Time `json:"setAt"`
}

// writeAgentDefault publishes the machine default: a temp file beside it,
// 0600, flushed, then renamed over the old one, and the directory flushed
// so the new file is the one found after a crash.
func (s *Server) writeAgentDefault(doc agentDefaultDoc) error {
	home := s.dataHome()
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(home, ".agent-default-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // a no-op once the rename took it
	if _, err = tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err = os.Chmod(tmpName, 0o600); err != nil {
			return err
		}
	}
	if err = os.Rename(tmpName, filepath.Join(home, agentDefaultFile)); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil // a directory handle cannot be flushed there; the rename is atomic on NTFS
	}
	// #nosec G304 -- the daemon's own data root.
	d, err := os.Open(home)
	if err != nil {
		return err
	}
	if err = d.Sync(); err != nil {
		_ = d.Close()
		return err
	}
	return d.Close()
}
