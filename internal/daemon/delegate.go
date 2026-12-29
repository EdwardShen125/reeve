package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	osexec "os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/transfer"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// A delegate job (PROTOCOL section 8.2) hands a task to the agent installed
// on this node. reeve.delegate runs the gates and answers a job already
// working in its syncing phase; a goroutine then drives it through syncing
// (a worktree: a scratch directory, the repository on this node at its
// HEAD, or the bundle of a push the orchestrator landed on this daemon
// before calling, cloned and put at the commit the work is diffed against
// — section 8.3), running (the adapter, with a Sink over the job's events
// and approvals) and finalizing (changes.patch, the declared outputs, the
// commit, usage.report and the summary).

// The phases inside working; Job.Phase carries them (wire: phases are not
// states).
const (
	phaseSyncing    = "syncing"
	phaseRunning    = "running"
	phaseFinalizing = "finalizing"
)

// taskMax bounds params.task.
const taskMax = 256 << 10

// detectTimeout bounds the adapter's Detect while the request waits.
const detectTimeout = 5 * time.Second

// eventPayloadMax is the most one adapter event may carry once its strings
// are cut; a larger one is dropped with a line in the daemon's log, as an
// output line over the budget never reaches the stream.
const eventPayloadMax = wire.MaxBody / 4

// The reasons a delegate job ends with, and the names finalizing writes.
const (
	reasonWorktree = "worktree"
	reasonStart    = "start"
	reasonTimeout  = "timeout"
	reasonAuth     = "auth_required"
	reasonFinalize = "finalize"
	reasonCanceled = "canceled"
	reasonAgent    = "agent"
	// turnInterrupted is the vendors' status for a turn stopped on purpose.
	turnInterrupted = "interrupted"
	reasonProtocol  = "protocol"
	reasonClosed    = "closed"

	outputsDir   = "outputs"
	changesPatch = "changes.patch"
	commitAuthor = "reeve"
	commitEmail  = "reeve@localhost"
)

// The sync modes (PROTOCOL section 8.2): none is the repository as this
// node has it, or a scratch directory; wip and head travel as a bundle,
// HEAD plus the dirty tree as a WIP commit, materialized as a worktree
// under the data root (section 8.3). baseCommit is the WIP commit for
// wip and the repository's HEAD for head.
const (
	syncNone = "none"
	syncWIP  = "wip"
	syncHead = "head"
)

// bundleRule is the rule a push of another principal is refused under.
const bundleRule = "bundle_tx"

// worktreeNameMax bounds the repository's part of a worktree's name: the
// spelling is the caller's, so nothing keeps it short.
const worktreeNameMax = 64

// defaultDelegateCeiling bounds an adapter run when neither timeoutSec nor
// durations.maxSec names a bound: an agent waiting on a prompt nothing can
// answer looks like progress (PROTOCOL section 14).
var defaultDelegateCeiling = time.Hour

// delegateParams is reeve.delegate's params as PROTOCOL section 7 spells
// them: the same keys as mcpface.DelegateRequest, so the face's request
// decodes straight into it, plus bundleTx and baseCommit, which the proxy
// sends with sync wip or head: the push of one git bundle it landed on
// this daemon, and the commit the agent's work is diffed against.
type delegateParams struct {
	Target     string `json:"target"`
	Task       string `json:"task"`
	Agent      string `json:"agent,omitempty"`
	Profile    string `json:"profile,omitempty"`
	Repo       string `json:"repo,omitempty"`
	Sync       string `json:"sync,omitempty"`
	SessionID  string `json:"sessionId,omitempty"`
	TimeoutSec int    `json:"timeoutSec,omitempty"`
	BundleTx   string `json:"bundleTx,omitempty"`
	BaseCommit string `json:"baseCommit,omitempty"`
}

// delegate is reeve.delegate: the params, the policy, the agent, then the
// job. The answer is the job as created, working in phase syncing, unless
// the target refused it. No approval up front: the agent's own permission
// requests come back on the job (PROTOCOL section 8).
func (s *Server) delegate(ctx context.Context, principal wire.Principal, p delegateParams) (wire.Job, *wire.Error) {
	if s.opt.Home == "" {
		return wire.Job{}, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "this daemon has no data root for a worktree")
	}
	name := s.opt.Config.Node.Name
	switch p.Target {
	case "", name, s.Card().NodeID:
	default:
		// Another node's job is not a malformed request (PROTOCOL section 3).
		return wire.Job{}, wire.Errf(wire.CodeTargetUnavailable, "target_unavailable", "this daemon runs on %q; %q is another node's: send it there through the proxy's delegate tool (it routes by target), or target %q to run it here", name, p.Target, name)
	}
	task := strings.TrimSpace(p.Task)
	if task == "" {
		return wire.Job{}, invalidParam("task", "task is required")
	}
	if len(task) > taskMax {
		return wire.Job{}, invalidParam("task", "task is %d bytes; %d at most", len(task), taskMax)
	}
	if p.TimeoutSec < 0 {
		return wire.Job{}, invalidParam("timeoutSec", "timeoutSec %d is negative", p.TimeoutSec)
	}
	agent := p.Agent
	if agent == "" {
		agent = s.opt.Config.Policy.Delegate.Default
	}
	// The profile: the one the call names, else the configured default when
	// it is on this node and covers the agent (as the default agent is
	// picked when the call names none). The plan records the name; what it
	// compiles to stays in the daemon (PROTOCOL section 8.6).
	profile := p.Profile
	if profile == "" {
		profile = s.defaultProfile(agent)
	}
	// The sync: none, or a bundle the caller pushed to this daemon. The
	// plan records what was asked; the policy reads it as asked. A bundled
	// repository is not on this node: the agent works in a worktree under
	// the data root and the repository travels as a transfer, so the plan
	// references the push's manifest and names no repository, which needs
	// no repos.allow rule.
	bundle, werr := s.bundledSync(principal, p)
	if werr != nil {
		return wire.Job{}, werr
	}
	jobID := newID("j")
	plan := wire.Plan{
		PlanID: newID("p"), Op: wire.OpDelegate, Target: name, TimeoutSec: p.TimeoutSec,
		Delegate: &wire.DelegatePlan{Agent: agent, Task: task, Repo: p.Repo, Sync: p.Sync, SessionID: p.SessionID, Profile: profile},
	}
	if bundle != nil {
		plan.Delegate.Repo = ""
		plan.Transfers = []wire.TransferRef{{ManifestHash: bundle.manifestHash, Direction: wire.OpTransferPush}}
	}
	d := s.opt.Policy.Evaluate(principal, plan)
	s.auditDecision(principal, wire.OpDelegate, delegateAuditDetail(agent, p.Repo, bundle), d)
	if !d.Allowed {
		return wire.Job{}, toWireError(d.Err(plan.PlanID))
	}
	adapter, st, werr := s.delegateAgent(ctx, agent)
	if werr != nil {
		return wire.Job{}, werr
	}
	// The profile is compiled here, before the job exists: one that is not
	// on this target, or names a secret this target does not hold, refuses
	// the call and no job is stored. The job's goroutine gets the result.
	compiled, werr := s.delegateProfile(profile, agent)
	if werr != nil {
		return wire.Job{}, werr
	}
	if err := s.opt.Jobs.PutPlan(jobs.StoredPlan{Plan: plan, Principal: principal}); err != nil {
		return wire.Job{}, s.internal(err)
	}
	ceiling := time.Duration(d.TimeoutSec) * time.Second
	if ceiling <= 0 {
		// Every adapter run is bounded (PROTOCOL section 14): with no
		// timeoutSec and no durations.maxSec, the default ceiling holds.
		ceiling = defaultDelegateCeiling
	}
	now := s.opt.Now().UTC()
	j := wire.Job{
		JobID: jobID, Target: name, Op: wire.OpDelegate, PlanID: plan.PlanID, State: wire.JobWorking, Phase: phaseSyncing,
		Principal: principal.Subject, OnBehalfOf: principal.OnBehalfOf, CreatedAt: now, UpdatedAt: now,
	}
	if ceiling > 0 {
		j.Deadline = now.Add(ceiling)
	}
	if err := s.opt.Jobs.PutJob(j); err != nil {
		return wire.Job{}, s.internal(err)
	}
	// The syncing event lands before the goroutine starts, so the answer
	// carries it and no later phase can precede it.
	s.delegatePhase(jobID, wire.JobWorking, phaseSyncing, nil)
	// An adapter's caveat on the agent's version is the job's first log
	// line: the audit of what ran against what, before any turn.
	if st.Note != "" {
		s.delegateLog(jobID, "agent "+agent+": "+st.Note)
	}
	jctx, cancel := context.WithCancel(context.Background())
	rr := &run{cancel: cancel, wake: make(chan struct{}, 1), done: make(chan struct{})}
	s.runs.add(jobID, rr)
	if adapter == nil {
		go s.delegateAuthRequired(jctx, rr, j, agent, st)
	} else {
		go s.runDelegate(jctx, rr, j, plan, principal, adapter, ceiling, bundle, compiled)
	}
	j, _, _ = s.opt.Jobs.Job(jobID)
	return j, nil
}

// invalidParam is the protocol's -32602 for one parameter, named in the
// message and in data.detail.
func invalidParam(param, format string, args ...any) *wire.Error {
	e := wire.Errf(wire.CodeInvalidParams, "invalid_params", format, args...)
	e.Data.Detail = param
	return e
}

// profileUnknown is profile_unknown, the one -32602 with a reason of its
// own (PROTOCOL section 4): a profile that does not exist on the target.
func profileUnknown(profile string) *wire.Error {
	e := wire.Errf(wire.CodeInvalidParams, "profile_unknown", "profile %q is not defined on this target", profile)
	e.Data.Detail = "profile"
	return e
}

// defaultProfile is the profile a call that names none gets for the agent:
// the machine default (agent_default.json) when it names a profile on this
// node that covers the agent, else policy.delegate.defaultProfile on the
// same terms; "" otherwise, and the agent runs with the vendor's own
// defaults. It is read as the default agent is. A machine default naming a
// profile this node no longer holds is logged once, by name, and the
// file's default holds. The profiles are the merge of the file and the
// overlay (ProfileFor).
func (s *Server) defaultProfile(agent string) string {
	if name := s.agentDefault(); name != "" {
		if p, _, ok := s.ProfileFor(name); ok {
			if profileCovers(p, agent) {
				return name
			}
		} else {
			s.noteOnce("machine default "+name, "the machine default profile is not on this node; using the file's default", "profile", name)
		}
	}
	name := s.opt.Config.Policy.Delegate.DefaultProfile
	if name == "" {
		return ""
	}
	p, _, ok := s.ProfileFor(name)
	if !ok || !profileCovers(p, agent) {
		return ""
	}
	return name
}

// defaultProfileName is the profile a call that names none gets, for an
// agent it covers: the machine default when it is on this node, else the
// file's. It is what reeve.profile.list marks as the default.
func (s *Server) defaultProfileName() string {
	if name := s.agentDefault(); name != "" {
		if _, _, ok := s.ProfileFor(name); ok {
			return name
		}
	}
	return s.opt.Config.Policy.Delegate.DefaultProfile
}

// delegateProfile compiles the profile the plan names for its agent before
// the job exists: a name neither the file nor the overlay holds is
// profile_unknown, and one that does not compile here is invalid_params
// naming the profile and the secret it lacks (by name). No profile
// compiles to nothing. The result goes to the job's goroutine and to the
// adapter's Session, nowhere else: it holds secret values.
func (s *Server) delegateProfile(name, agent string) (compiledProfile, *wire.Error) {
	if name == "" {
		return compiledProfile{}, nil
	}
	p, _, ok := s.ProfileFor(name)
	if !ok {
		return compiledProfile{}, profileUnknown(name)
	}
	args, env, err := compileProfile(name, p, agent, s.opt.Secrets)
	if err != nil {
		if err.Code == wire.CodeInternalError {
			s.opt.Log.Error("delegate profile", "profile", name, "err", err.Message)
		}
		return compiledProfile{}, err
	}
	return compiledProfile{args: args, env: env}, nil
}

// delegateAuditDetail is what a delegate decision's audit row says: the
// agent, and the repository or the bundle's push; never the task.
func delegateAuditDetail(agent, repo string, bundle *bundleSync) string {
	switch {
	case bundle != nil:
		return "agent " + agent + " bundle " + bundle.bundleTx
	case repo != "":
		return "agent " + agent + " repo " + repo
	}
	return "agent " + agent
}

// bundleSync is a bundled sync (wip or head) as the job's goroutine needs
// it beyond the plan: the push of the bundle, the commit the agent's work
// is diffed against, the push's manifest hash the plan references, and
// the repository as the caller spelled it, which names the worktree and
// is never resolved on this machine.
type bundleSync struct {
	sync         string
	repo         string
	bundleTx     string
	baseCommit   string
	manifestHash string
}

// bundledSync is reeve.delegate's sync, checked before a job exists: none
// (or nothing), or wip or head, which need bundleTx, a push of exactly
// one git bundle landed on this daemon by the caller, and baseCommit, the
// commit the agent's work is diffed against. With none, neither arrives.
// The push is looked up as the transfer methods look one up: the store's
// own rule for an id, then the record. A malformed parameter is
// invalid_params under its name; a push of another principal is the
// policy's denial, as a paired principal may touch only its own transfers.
func (s *Server) bundledSync(principal wire.Principal, p delegateParams) (*bundleSync, *wire.Error) {
	switch p.Sync {
	case "", syncNone:
		if p.BundleTx != "" {
			return nil, invalidParam("bundleTx", "bundleTx %q arrives only with sync wip or head", p.BundleTx)
		}
		if p.BaseCommit != "" {
			return nil, invalidParam("baseCommit", "baseCommit %q arrives only with sync wip or head", p.BaseCommit)
		}
		return nil, nil
	case syncWIP, syncHead:
	default:
		return nil, invalidParam("sync", "sync %q: none, wip or head", p.Sync)
	}
	if p.BundleTx == "" {
		return nil, invalidParam("bundleTx", "sync %q needs bundleTx, a pushed git bundle", p.Sync)
	}
	if p.BaseCommit == "" {
		return nil, invalidParam("baseCommit", "sync %q needs baseCommit, the commit the work is diffed against: 40 or 64 lowercase hex digits", p.Sync)
	}
	if !isCommitID(p.BaseCommit) {
		return nil, invalidParam("baseCommit", "baseCommit %q is not a commit id: 40 or 64 lowercase hex digits", p.BaseCommit)
	}
	rec, e := s.transfers().Get(p.BundleTx)
	if e != nil {
		if e.Data != nil {
			switch e.Data.Reason {
			case "transferId":
				return nil, invalidParam("bundleTx", "bundleTx %q is not a transfer id", p.BundleTx)
			case "transfer_unknown":
				return nil, invalidParam("bundleTx", "no push %q", p.BundleTx)
			}
		}
		return nil, e
	}
	if rec.Direction != transfer.DirectionPush {
		return nil, invalidParam("bundleTx", "transfer %q is a %s, not a pushed bundle", p.BundleTx, rec.Direction)
	}
	// Only a finalized push is on disk: committed means the chunks are
	// all in the store, and finalize is what lands them at Staged.
	if rec.State != transfer.StateFinalized {
		return nil, invalidParam("bundleTx", "push %q is %s, not landed: finalize lands a push", p.BundleTx, rec.State)
	}
	if !principal.Owner && rec.Principal != principal.Subject {
		e := wire.Errf(wire.CodePolicyDenied, "policy_denied", "push %s belongs to another principal: push the bundle from the session that delegates it (the proxy's delegate tool pushes its own), or as the owner", p.BundleTx)
		e.Data.Rule, e.Data.Detail = bundleRule, "bundleTx"
		return nil, e
	}
	if len(rec.Manifest.Files) != 1 {
		return nil, invalidParam("bundleTx", "push %q carries %d files, want one bundle", p.BundleTx, len(rec.Manifest.Files))
	}
	return &bundleSync{sync: p.Sync, repo: p.Repo, bundleTx: p.BundleTx, baseCommit: p.BaseCommit, manifestHash: rec.Manifest.ManifestHash}, nil
}

// isCommitID reports whether s is an object id as git spells it: 40 hex
// digits (sha1) or 64 (sha256), lowercase.
func isCommitID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= '0' && c <= '9' || c >= 'a' && c <= 'f' {
			continue
		}
		return false
	}
	return true
}

// delegateAgent answers the adapter a plan names once its Detect ran, in
// the environment a delegate run would get: an agent that is not
// registered, or not installed, is invalid_params; one installed but not
// logged in, or whose provider's key the environment does not have,
// answers a nil adapter with its status, so the job is created and ends
// failed with the vendor's hint (PROTOCOL section 8.7). A Detect that
// failed on an installed agent leaves the verdict to Start.
func (s *Server) delegateAgent(ctx context.Context, name string) (agents.Adapter, agents.Status, *wire.Error) {
	var adapter agents.Adapter
	if s.opt.Agents != nil {
		adapter = s.opt.Agents.Get(name)
	}
	if adapter == nil {
		return nil, agents.Status{}, invalidParam("agent", "agent %q is not installed on this target", name)
	}
	dctx, cancel := context.WithTimeout(ctx, detectTimeout)
	defer cancel()
	st, err := adapter.Detect(dctx, s.delegateEnv(name, adapter))
	if err != nil {
		s.opt.Log.Warn("agent detect", "agent", name, "err", err.Error())
	}
	if !st.Installed {
		return nil, agents.Status{}, invalidParam("agent", "agent %q is not installed on this target", name)
	}
	if st.Auth == agents.AuthLoginRequired || st.Auth == agents.AuthSecretMissing || st.Auth == agents.AuthConfigRefused {
		// Installed, and not usable as it is: no adapter, the status
		// says why, and the caller ends the job before a turn.
		return nil, st, nil
	}
	return adapter, st, nil
}

// dataHome is the data root through its symlinks, so the paths built on
// it are the ones that get created; the root as configured when it cannot
// be resolved.
func (s *Server) dataHome() string {
	home, err := filepath.EvalSymlinks(s.opt.Home)
	if err != nil {
		return s.opt.Home
	}
	return home
}

// worktreePath is the job's worktree under the data root (ARCHITECTURE
// section 6): worktrees/<repo>-<jobId> for a repository, worktrees/<jobId>
// for a scratch one.
func (s *Server) worktreePath(jobID, repo string) string {
	name := jobID
	if repo != "" {
		if dir, err := exec.ResolveDir(repo); err == nil {
			name = filepath.Base(dir) + "-" + jobID
		}
	}
	return filepath.Join(s.dataHome(), "worktrees", name)
}

// bundleWorktreePath is the worktree of a bundled sync: worktrees/<name>-<jobId>,
// where name is the repository's as the caller spelled it and the clone
// creates the directory.
func (s *Server) bundleWorktreePath(jobID, repo string) string {
	return filepath.Join(s.dataHome(), "worktrees", worktreeName(repo)+"-"+jobID)
}

// worktreeName is the directory name of a bundled repository's worktree:
// the last element of the repository as the caller spelled it, kept in
// letters, digits, dash, underscore and dot, with no leading dot; "repo"
// when nothing usable is left. The spelling is never resolved on this
// machine, so it is a name and nothing more.
func worktreeName(repo string) string {
	base := path.Base(strings.TrimRight(strings.ReplaceAll(repo, "\\", "/"), "/"))
	var b strings.Builder
	for _, c := range base {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' {
			b.WriteRune(c)
		}
	}
	name := strings.TrimLeft(b.String(), ".")
	if len(name) > worktreeNameMax {
		name = name[:worktreeNameMax]
	}
	if name == "" {
		return "repo"
	}
	return name
}

// delegatePhasePayload is the job.phase payload of a delegate job: the
// phase and, at a terminal state, the summary a client that only polls
// events needs (PROTOCOL section 5): usage, artifacts, result and the
// last agent message.
type delegatePhasePayload struct {
	phasePayload
	Summary *delegateSummary `json:"summary,omitempty"`
}

// delegateSummary is payload.summary of a terminal delegate job.phase.
type delegateSummary struct {
	Usage        *wire.Usage     `json:"usage,omitempty"`
	Artifacts    []wire.Artifact `json:"artifacts,omitempty"`
	Result       *wire.JobResult `json:"result,omitempty"`
	FinalMessage string          `json:"finalMessage,omitempty"`
}

// delegatePhase is setPhase for a delegate job, whose phases are finer
// than its state: the event's phase and Job.phase are the phase, and the
// state is the one given (working through the three phases, "" at the end).
func (s *Server) delegatePhase(jobID, state, phase string, pp *delegatePhasePayload) {
	if pp == nil {
		pp = &delegatePhasePayload{phasePayload: phasePayload{Phase: phase}}
	}
	if _, err := s.opt.Jobs.AppendEvent(jobID, wire.EvJobPhase, pp); err != nil {
		s.opt.Log.Error("job", "id", jobID, "err", err)
	}
	s.updateJob(jobID, func(stored *wire.Job) {
		stored.State, stored.UpdatedAt, stored.Phase = state, s.opt.Now().UTC(), phase
	})
}

// delegateLog writes log.line events for the job, flushed before it
// returns, through the batching the exec runner's lines use.
func (s *Server) delegateLog(jobID string, lines ...string) {
	l := s.lineSink(jobID)
	for _, line := range lines {
		l.add(line)
	}
	l.stop()
}

// delegateAuthRequired ends a job whose agent is installed and cannot run
// as it is — it needs a login or its provider's key, or its vendor refuses
// the node's configuration: the hint is a log line, then the terminal
// phase, with reason auth_required for a credential gap and agent for a
// refused configuration.
func (s *Server) delegateAuthRequired(_ context.Context, rr *run, j wire.Job, agent string, st agents.Status) {
	defer close(rr.done)
	defer s.runs.remove(j.JobID)
	defer rr.cancel()
	s.delegateLog(j.JobID, "agent "+unusableText(agent, st))
	s.finishDelegate(j, delegateOutcome{state: wire.JobFailed, reason: unusableReason(st)})
}

// runDelegate is the job's goroutine: syncing, running, finalizing, then
// the terminal record. It is under the runs registry, so jobs.cancel
// cancels ctx and approvals.decide wakes the sink. bundle is the bundled
// sync (nil when the repository is on this node, or there is none).
// compiled is the plan's profile as the RPC compiled it (nothing for no
// profile): the adapter's Session gets its Args and Env, and nothing else
// ever sees them.
func (s *Server) runDelegate(ctx context.Context, rr *run, j wire.Job, plan wire.Plan, principal wire.Principal, adapter agents.Adapter, ceiling time.Duration, bundle *bundleSync, compiled compiledProfile) {
	defer close(rr.done)
	defer s.runs.remove(j.JobID)
	defer rr.cancel()
	d := plan.Delegate
	// Syncing: the worktree.
	var wt, base string
	var err error
	if bundle != nil {
		wt, base, err = s.delegateBundleWorktree(ctx, j.JobID, *bundle)
	} else {
		wt, base, err = s.delegateWorktree(ctx, j.JobID, d.Repo)
	}
	if err != nil {
		s.delegateLog(j.JobID, err.Error())
		s.finishDelegate(j, delegateOutcome{state: wire.JobFailed, reason: reasonWorktree})
		return
	}
	if ctx.Err() != nil {
		s.finishDelegate(j, delegateOutcome{state: wire.JobCanceled, reason: reasonCanceled})
		return
	}
	// Running: the adapter, bounded by the ceiling — a clock that stops
	// while a permission request waits, so the run's context carries no
	// deadline of its own and the adapter is given none either.
	s.delegatePhase(j.JobID, wire.JobWorking, phaseRunning, nil)
	runCtx := ctx
	var clock *runClock
	if ceiling > 0 {
		var cancel context.CancelFunc
		runCtx, cancel, clock = startRunClock(ctx, ceiling, s.opt.Now)
		defer cancel()
	}
	sink := &delegateSink{s: s, jobID: j.JobID, planID: plan.PlanID, rr: rr, clock: clock}
	// A held secret under a name the agent reads its credential from goes
	// with the run as it went to Detect: a provider's key set with
	// `reeve secret set` needs no profile to name it.
	if compiled.env == nil {
		compiled.env = map[string]string{}
	}
	PassHeldSecrets(s.opt.Secrets, adapter, compiled.env)
	run, err := adapter.Start(runCtx, agents.Session{
		Worktree: wt, Task: d.Task, Resume: d.SessionID, Profile: d.Profile,
		Args: compiled.args, Env: compiled.env,
		// No bound of the adapter's own: the run's context is the
		// ceiling, which the daemon can stop while a request waits.
		Timeout: 0, OnBehalfOf: principal.OnBehalfOf,
	}, sink)
	if err != nil {
		sink.close()
		s.delegateLog(j.JobID, "agent "+adapter.Name()+" did not start: "+err.Error())
		s.finishDelegate(j, delegateOutcome{state: wire.JobFailed, reason: reasonStart})
		return
	}
	res, werr := run.Wait()
	// No adapter event lands behind the terminal one.
	sink.close()
	if runCtx.Err() != nil {
		// The ceiling, jobs.cancel or a cancelled permission request
		// ended the run, whatever the adapter made of it; Cancel makes
		// sure the agent's own process is gone too.
		run.Cancel()
		o := delegateOutcome{state: wire.JobCanceled, reason: reasonCanceled, res: &res, base: base}
		if clock != nil && clock.expired() {
			o.state, o.reason = wire.JobFailed, reasonTimeout
		}
		s.finishDelegate(j, o)
		return
	}
	// Finalizing: the patch, the outputs, the commit, then usage.
	s.delegatePhase(j.JobID, wire.JobWorking, phaseFinalizing, nil)
	o := delegateOutcome{state: wire.JobCompleted, res: &res, base: base}
	if werr != nil {
		o.state, o.reason = wire.JobFailed, delegateRunReason(werr)
		var turn *agents.TurnError
		if errors.As(werr, &turn) && turn.Status == turnInterrupted {
			// The orchestrator stopped the turn (a "reject and stop"
			// answer): that is a cancel, not a failure.
			o.state, o.reason = wire.JobCanceled, reasonCanceled
		}
		// The stream says why, in the agent's own words.
		s.delegateLog(j.JobID, "agent "+adapter.Name()+" did not finish: "+werr.Error())
	}
	arts, ferr := s.finalizeDelegate(ctx, j, wt, base)
	o.artifacts = arts
	if ferr != nil {
		s.delegateLog(j.JobID, "finalizing: "+ferr.Error())
		if werr == nil {
			o.state, o.reason = wire.JobFailed, reasonFinalize
		}
	}
	s.finishDelegate(j, o)
}

// delegateWorktree prepares the worktree in the syncing phase: a scratch
// directory, or a detached worktree of the repository at its HEAD, which
// is the base the finalizing diff is taken against.
func (s *Server) delegateWorktree(ctx context.Context, jobID, repo string) (wt, base string, err error) {
	wt = s.worktreePath(jobID, repo)
	if repo == "" {
		// #nosec G301 -- a scratch worktree is the agent's own working directory; 0755 is what a checkout has.
		if err := os.MkdirAll(wt, 0o755); err != nil {
			return "", "", fmt.Errorf("worktree %s: %w", wt, err)
		}
		return wt, "", nil
	}
	dir, err := exec.ResolveDir(repo)
	if err != nil {
		return "", "", fmt.Errorf("repo %s: %w", repo, err)
	}
	if _, err := runGit(ctx, dir, "rev-parse", "--is-inside-work-tree"); err != nil {
		return "", "", fmt.Errorf("repo %s: not a git work tree: %w", repo, err)
	}
	out, err := runGit(ctx, dir, "rev-parse", "HEAD")
	if err != nil {
		return "", "", fmt.Errorf("repo %s: %w", repo, err)
	}
	base = strings.TrimSpace(out)
	if _, err := runGit(ctx, dir, "worktree", "add", "--detach", wt, base); err != nil {
		return "", "", fmt.Errorf("worktree %s: %w", wt, err)
	}
	return wt, base, nil
}

// delegateBundleWorktree is the syncing phase of a bundled sync (PROTOCOL
// section 8.3): the bundle of the landed push is verified, cloned into
// the worktree under the data root, and the clone is put at baseCommit:
// checked out for wip, already the HEAD for head. That commit is the base
// the finalizing diff is taken against. The worktree must not exist
// beforehand, and nothing of it stays behind on a failure.
func (s *Server) delegateBundleWorktree(ctx context.Context, jobID string, b bundleSync) (wt, base string, err error) {
	bundle, err := s.bundleFile(b.bundleTx)
	if err != nil {
		return "", "", err
	}
	wt = s.bundleWorktreePath(jobID, b.repo)
	if _, serr := os.Lstat(wt); serr == nil {
		return "", "", fmt.Errorf("worktree %s already exists", wt)
	} else if !errors.Is(serr, os.ErrNotExist) {
		return "", "", fmt.Errorf("worktree %s: %w", wt, serr)
	}
	if err = s.verifyBundle(ctx, bundle); err != nil {
		return "", "", err
	}
	// From here git may have made the directory: a failure removes it.
	// The worktree holds the bundle's bytes, not the target's line-ending
	// preference: Git for Windows checks out CRLF by default, which would
	// make every file differ from what the orchestrator committed. The
	// setting is the worktree's own, so the agent's git and the finalizing
	// agree; a repository that wants CRLF says so in .gitattributes, which
	// still holds over it.
	if _, err = runGit(ctx, s.dataHome(), "-c", "core.autocrlf=false", "clone", "--quiet", "--no-hardlinks", bundle, wt); err != nil {
		s.removeWorktree(jobID, wt)
		return "", "", fmt.Errorf("worktree %s: %w", wt, err)
	}
	if _, err = runGit(ctx, wt, "config", "core.autocrlf", "false"); err != nil {
		s.removeWorktree(jobID, wt)
		return "", "", fmt.Errorf("worktree %s: %w", wt, err)
	}
	if err = bundleBase(ctx, wt, b); err != nil {
		s.removeWorktree(jobID, wt)
		return "", "", fmt.Errorf("worktree %s: %w", wt, err)
	}
	return wt, b.baseCommit, nil
}

// removeWorktree deletes a worktree a failed sync left, so no half-made
// clone stays behind under the data root.
func (s *Server) removeWorktree(jobID, wt string) {
	if err := os.RemoveAll(wt); err != nil {
		s.opt.Log.Warn("delegate worktree", "job", jobID, "err", err.Error())
	}
}

// bundleFile is the bundle of a landed push on disk: the record's Staged
// is the destination as the caller spelled it (home://inbox/<tx> or an
// absolute path), resolved as a pull resolves its root; the manifest's one
// path is then resolved under that directory, so a path that leaves it is
// refused. The file must exist and be regular.
func (s *Server) bundleFile(tx string) (string, error) {
	rec, e := s.transfers().Get(tx)
	if e != nil {
		return "", fmt.Errorf("push %s: %w", tx, e)
	}
	root, err := destTarget(rec.Staged)
	if err != nil {
		return "", fmt.Errorf("push %s: %w", tx, err)
	}
	real, _, e := resolveUnder(root, rec.Manifest.Files[0].Path)
	if e != nil {
		return "", fmt.Errorf("push %s: %s", tx, e.Message)
	}
	info, err := os.Stat(real)
	if err != nil {
		return "", fmt.Errorf("bundle %s: %w", real, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("bundle %s is not a regular file", real)
	}
	return real, nil
}

// verifyBundle runs git bundle verify on the bundle. Git needs a
// repository to verify in (it checks the bundle's prerequisites against
// one), so an empty one under the data root stands in for the worktree
// the clone has not made yet. A file that is not a bundle, or one git
// cannot read, is the error with git's stderr.
func (s *Server) verifyBundle(ctx context.Context, bundle string) error {
	tmp, err := os.MkdirTemp(s.dataHome(), "bundle-verify-")
	if err != nil {
		return fmt.Errorf("bundle %s: %w", bundle, err)
	}
	defer os.RemoveAll(tmp) //nolint:errcheck // an empty repository of a moment
	if _, err := runGit(ctx, tmp, "init", "--quiet"); err != nil {
		return fmt.Errorf("bundle %s: %w", bundle, err)
	}
	if _, err := runGit(ctx, tmp, "bundle", "verify", bundle); err != nil {
		return fmt.Errorf("bundle %s: %w", bundle, err)
	}
	return nil
}

// bundleBase makes sure the clone is at the base: for wip, the commit
// must be in the bundle and is checked out, detached; for head, the
// bundle's HEAD must be the commit the caller named.
func bundleBase(ctx context.Context, wt string, b bundleSync) error {
	if b.sync == syncHead {
		out, err := runGit(ctx, wt, "rev-parse", "HEAD")
		if err != nil {
			return err
		}
		if head := strings.TrimSpace(out); head != b.baseCommit {
			return fmt.Errorf("the bundle's HEAD is %s, not %s", head, b.baseCommit)
		}
		return nil
	}
	if _, err := runGit(ctx, wt, "cat-file", "-e", b.baseCommit+"^{commit}"); err != nil {
		return fmt.Errorf("the bundle carries no commit %s: %w", b.baseCommit, err)
	}
	if _, err := runGit(ctx, wt, "checkout", "--quiet", "--detach", b.baseCommit); err != nil {
		return fmt.Errorf("checkout %s: %w", b.baseCommit, err)
	}
	return nil
}

// finalizeDelegate is the finalizing phase (PROTOCOL section 8.5): the
// worktree is staged and diffed against the base commit, so untracked
// files are included; changes.patch is written when there is a diff and
// the agent's changes are committed on top as headCommit; then every
// regular file under the worktree's outputs/ is copied under the job's
// artifacts and announced. Each file is an artifact.created event as it
// lands, so a failure keeps what was written; the answer is what this
// call wrote.
func (s *Server) finalizeDelegate(ctx context.Context, j wire.Job, wt, base string) ([]wire.Artifact, error) {
	dir := s.artifactDir(j.JobID)
	// #nosec G302 -- a directory needs the owner's exec bit; 0700 keeps others out.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	arts := []wire.Artifact{}
	if base != "" {
		if _, err := runGit(ctx, wt, "add", "-A"); err != nil {
			return arts, fmt.Errorf("git add: %w", err)
		}
		patch, err := runGit(ctx, wt, "diff", "--cached", "--binary", base)
		if err != nil {
			return arts, fmt.Errorf("git diff: %w", err)
		}
		if patch != "" {
			a, err := writeDelegateArtifact(filepath.Join(dir, changesPatch), strings.NewReader(patch))
			if err != nil {
				return arts, err
			}
			s.artifactCreated(j.JobID, a)
			arts = append(arts, a)
		}
		res := wire.JobResult{BaseCommit: base}
		if stat, err := runGit(ctx, wt, "diff", "--cached", "--stat", base); err != nil {
			s.opt.Log.Warn("delegate diffstat", "job", j.JobID, "err", err.Error())
		} else {
			res.Diffstat = strings.TrimSpace(stat)
		}
		head, err := delegateCommit(ctx, wt, j.JobID)
		if err != nil {
			return arts, err
		}
		res.HeadCommit = head
		s.updateJob(j.JobID, func(stored *wire.Job) {
			stored.Result, stored.UpdatedAt = &res, s.opt.Now().UTC()
		})
	}
	outs, err := s.collectOutputs(j, wt, dir)
	return append(arts, outs...), err
}

// delegateCommit commits what is staged on top of the base as reeve and
// answers the worktree's HEAD: nothing staged (the agent committed its own
// work, or changed nothing) means no commit.
func delegateCommit(ctx context.Context, wt, jobID string) (string, error) {
	staged, err := gitStaged(ctx, wt)
	if err != nil {
		return "", fmt.Errorf("git diff --cached: %w", err)
	}
	if staged {
		if _, err := runGit(ctx, wt, "-c", "user.name="+commitAuthor, "-c", "user.email="+commitEmail, "commit", "-q", "-m", commitAuthor+" "+jobID); err != nil {
			return "", fmt.Errorf("git commit: %w", err)
		}
	}
	out, err := runGit(ctx, wt, "rev-parse", "HEAD")
	if err != nil {
		return "", fmt.Errorf("git rev-parse HEAD: %w", err)
	}
	return strings.TrimSpace(out), nil
}

// collectOutputs copies every regular file under the worktree's outputs/
// to artifacts/<jobId>/outputs/<rel>, keeping relative paths, and announces
// each one: a sensitive name is left out with a log line, as the transfer
// store would refuse it, and so is a file over policy.transfer.maxFileBytes.
func (s *Server) collectOutputs(j wire.Job, wt, dir string) ([]wire.Artifact, error) {
	root := filepath.Join(wt, outputsDir)
	max := int64(s.opt.Config.Policy.Transfer.MaxFileBytes)
	if max <= 0 {
		max = transfer.DefaultMaxFileBytes
	}
	var arts []wire.Artifact
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		name := outputsDir + "/" + rel
		if rule := s.transfers().SensitivePath(rel); rule != "" {
			s.delegateLog(j.JobID, name+": left out, it matches the sensitive deny list ("+rule+")")
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > max {
			s.delegateLog(j.JobID, fmt.Sprintf("%s: %d bytes is over policy.transfer.maxFileBytes %d; left out", name, info.Size(), max))
			return nil
		}
		// #nosec G304,G122 -- a regular file the walk found under the job's own worktree (links are not followed); the agent owns that tree, and the copy is re-checked by size and hash as an artifact.
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		a, err := writeDelegateArtifact(filepath.Join(dir, outputsDir, filepath.FromSlash(rel)), f)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		a.Name = name
		s.artifactCreated(j.JobID, a)
		arts = append(arts, a)
		return nil
	})
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return arts, err
}

// writeDelegateArtifact copies r to path (0600, its directory 0700) and answers
// the file's name, size and content hash.
func writeDelegateArtifact(path string, r io.Reader) (wire.Artifact, error) {
	// #nosec G301 -- a directory needs the owner's exec bit; 0700 keeps others out.
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return wire.Artifact{}, err
	}
	// #nosec G304 -- artifacts under the user's own reeve data root.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return wire.Artifact{}, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return wire.Artifact{}, err
	}
	return wire.Artifact{Name: filepath.Base(path), Size: n, SHA256: "sha256:" + hex.EncodeToString(h.Sum(nil))}, nil
}

// artifactCreated emits artifact.created for a file the job wrote.
func (s *Server) artifactCreated(jobID string, a wire.Artifact) {
	if _, err := s.opt.Jobs.AppendEvent(jobID, wire.EvArtifactCreated, a); err != nil {
		s.opt.Log.Error("artifact", "job", jobID, "err", err)
	}
}

// delegateOutcome is what a delegate job ended with; res is nil when the
// agent never answered Wait.
type delegateOutcome struct {
	state, reason string
	res           *agents.Result
	base          string
	artifacts     []wire.Artifact
}

// finishDelegate writes the terminal record: usage.report when the agent
// reported, the result and the artifacts on the job, then the terminal
// job.phase carrying the summary, before the state is visible. A failed
// finalization keeps the message, usage and artifacts already written.
func (s *Server) finishDelegate(j wire.Job, o delegateOutcome) {
	if o.res != nil {
		if _, err := s.opt.Jobs.AppendEvent(j.JobID, wire.EvUsageReport, o.res.Usage); err != nil {
			s.opt.Log.Error("job", "id", j.JobID, "err", err)
		}
	}
	s.updateJob(j.JobID, func(stored *wire.Job) {
		stored.UpdatedAt = s.opt.Now().UTC()
		if len(o.artifacts) > 0 {
			stored.Artifacts = o.artifacts
		}
		if o.res == nil {
			return
		}
		if stored.Result == nil {
			stored.Result = &wire.JobResult{BaseCommit: o.base}
		}
		stored.Result.BaseCommit, stored.Result.FinalMessage = o.base, cutAt(o.res.Message, agents.MessageMax)
		stored.SessionID, stored.Usage = o.res.SessionID, &o.res.Usage
	})
	jj, _, _ := s.opt.Jobs.Job(j.JobID)
	pp := &delegatePhasePayload{phasePayload: phasePayload{Phase: o.state, Reason: o.reason}}
	if jj.Result != nil || jj.Usage != nil || len(jj.Artifacts) > 0 {
		pp.Summary = &delegateSummary{Usage: jj.Usage, Artifacts: jj.Artifacts, Result: jj.Result}
		if jj.Result != nil {
			pp.Summary.FinalMessage = jj.Result.FinalMessage
		}
	}
	s.delegatePhase(j.JobID, o.state, "", pp)
}

// delegateRunReason classes a Wait error that is not the context's: a
// process that could not start, or that went away underneath the adapter,
// or anything else, which is the adapter's own channel failing.
func delegateRunReason(err error) string {
	var exit *osexec.ExitError
	var turn *agents.TurnError
	switch {
	case errors.As(err, &turn):
		return reasonAgent
	case errors.Is(err, osexec.ErrNotFound):
		return reasonStart
	case errors.Is(err, os.ErrClosed) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &exit):
		return reasonClosed
	}
	return reasonProtocol
}

// cutAt truncates s to n bytes.
func cutAt(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// delegateSink is the agents.Sink of one delegate run: the adapter's way
// back to the job's events and approvals.
type delegateSink struct {
	s      *Server
	jobID  string
	planID string
	rr     *run
	// clock is the run's ceiling, nil when the run has none; it stops
	// while a permission request waits.
	clock  *runClock
	mu     sync.Mutex
	closed bool
}

var _ agents.Sink = (*delegateSink)(nil)

// Event records one of the agent's events on the job. Every string in the
// payload is cut at agents.MessageMax; a payload still over the event
// budget is dropped, never stored whole.
func (k *delegateSink) Event(_ context.Context, kind string, payload any) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		k.s.opt.Log.Error("delegate event", "job", k.jobID, "kind", kind, "err", err)
		return
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		k.s.opt.Log.Error("delegate event", "job", k.jobID, "kind", kind, "err", err)
		return
	}
	if raw, err = json.Marshal(clampStrings(v)); err != nil {
		k.s.opt.Log.Error("delegate event", "job", k.jobID, "kind", kind, "err", err)
		return
	}
	if len(raw) > eventPayloadMax {
		k.s.opt.Log.Warn("delegate event dropped", "job", k.jobID, "kind", kind, "bytes", len(raw))
		return
	}
	if _, err := k.s.opt.Jobs.AppendEvent(k.jobID, kind, json.RawMessage(raw)); err != nil {
		k.s.opt.Log.Error("job", "id", k.jobID, "err", err)
	}
}

// close ends the sink: no event lands after the run's Wait returned.
func (k *delegateSink) close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.closed = true
}

// RequestApproval asks the orchestrator: the request is stored with the
// plan's id, announced, the job pauses in auth-required with its phase
// unchanged, and the call blocks until approvals.decide lands through the
// store (the runs registry wakes it), the window closes or ctx ends. An
// error means no answer came and the adapter must refuse the request.
func (k *delegateSink) RequestApproval(ctx context.Context, r wire.ApprovalRequest) (wire.ApprovalOutcome, error) {
	s := k.s
	k.mu.Lock()
	closed := k.closed
	k.mu.Unlock()
	if closed {
		return wire.ApprovalOutcome{}, errors.New("the run is over")
	}
	if r.RequestID == "" {
		r.RequestID = newID("q")
	}
	r.PlanID = k.planID
	j, _, _ := s.opt.Jobs.Job(k.jobID)
	if err := s.opt.Jobs.PutApproval(k.jobID, r); err != nil {
		return wire.ApprovalOutcome{}, err
	}
	if _, err := s.opt.Jobs.AppendEvent(k.jobID, wire.EvApprovalRequested, r); err != nil {
		return wire.ApprovalOutcome{}, err
	}
	s.auditApproval(j, r, "requested")
	// Paused for a human; the phase stays where the run is.
	s.updateJob(k.jobID, func(stored *wire.Job) {
		stored.State, stored.UpdatedAt = wire.JobAuthRequired, s.opt.Now().UTC()
	})
	reqs := []wire.ApprovalRequest{r}
	window := s.opt.ApprovalWindow
	if window <= 0 {
		window = time.Duration(s.opt.Config.Policy.ApprovalWindowSec) * time.Second
	}
	timer := time.NewTimer(window)
	defer timer.Stop()
	// The human's time is not the run's: the ceiling stops here and goes
	// on, with the job's deadline moved by the wait, when the run does.
	if k.clock != nil {
		k.clock.pause()
	}
	resume := func() {
		if k.clock == nil {
			return
		}
		k.clock.resume()
		s.updateJob(k.jobID, func(stored *wire.Job) {
			stored.Deadline = k.clock.deadline()
		})
	}
	for {
		a, ok, err := s.opt.Jobs.Approval(k.jobID, r.RequestID)
		if err != nil || !ok {
			resume()
			return wire.ApprovalOutcome{}, fmt.Errorf("approval %s: %v", r.RequestID, err)
		}
		if a.Decided() {
			if a.Outcome.Outcome == wire.ApprovalCancelled {
				// The orchestrator called the whole thing off (PROTOCOL
				// section 6): the run's context ends, the job is canceled
				// by the run's own path, and the adapter refuses the
				// request it made.
				k.rr.cancel()
				return a.Outcome, nil
			}
			resume()
			s.resumeDelegate(k.jobID)
			return a.Outcome, nil
		}
		select {
		case <-ctx.Done():
			// A canceled run: the pending request ends as an exec's does.
			s.cancelPending(j, reqs)
			return wire.ApprovalOutcome{}, ctx.Err()
		case <-timer.C:
			s.timeoutPending(j, reqs)
			resume()
			s.resumeDelegate(k.jobID)
			return wire.ApprovalOutcome{}, errors.New("no decision within the approval window")
		case <-k.rr.wake:
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// resumeDelegate takes a job out of auth-required once its request was
// answered; a job that went terminal meanwhile is left as it is.
func (s *Server) resumeDelegate(jobID string) {
	s.updateJob(jobID, func(stored *wire.Job) {
		if stored.State != wire.JobAuthRequired {
			return
		}
		stored.State, stored.UpdatedAt = wire.JobWorking, s.opt.Now().UTC()
	})
}

// clampStrings cuts every string in a decoded JSON value at
// agents.MessageMax, in place.
func clampStrings(v any) any {
	switch x := v.(type) {
	case string:
		return cutAt(x, agents.MessageMax)
	case map[string]any:
		for key, e := range x {
			x[key] = clampStrings(e)
		}
	case []any:
		for i := range x {
			x[i] = clampStrings(x[i])
		}
	}
	return v
}

// gitError is a non-zero exit of git, with the tail of its stderr.
type gitError struct {
	args   []string
	exit   int
	stderr string
}

func (e *gitError) Error() string {
	detail := strings.TrimSpace(e.stderr)
	if detail == "" {
		detail = "exit " + strconv.Itoa(e.exit)
	}
	return "git " + strings.Join(e.args, " ") + ": " + tail4k(detail)
}

// runGit runs git with the subcommand args in dir, with the daemon's own
// environment minus the variables that would point git at another
// repository, and answers stdout. A non-zero exit is a *gitError; a git
// that cannot run is the error Start gave.
func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	// #nosec G204 -- fixed git subcommands over the daemon's own worktree and the repository the policy checked; no shell.
	cmd := osexec.CommandContext(ctx, "git", args...)
	cmd.Dir, cmd.Env = dir, gitEnv()
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		var ee *osexec.ExitError
		if errors.As(err, &ee) {
			return out.String(), &gitError{args: args, exit: ee.ExitCode(), stderr: stderr.String()}
		}
		return "", fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return out.String(), nil
}

// gitEnv is the daemon's environment without GIT_DIR, GIT_WORK_TREE and
// GIT_INDEX_FILE: a daemon started inside a work tree, or by a hook,
// inherits them, and they would turn every command on the job's worktree
// into one on another repository. An empty value counts as set to git, so
// they are removed rather than blanked.
func gitEnv() []string {
	env := os.Environ()
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if k, _, ok := strings.Cut(kv, "="); ok {
			switch strings.ToUpper(k) {
			case "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE":
				continue
			}
		}
		out = append(out, kv)
	}
	return out
}

// gitStaged reports whether the index differs from HEAD: --quiet exits 1
// when it does, 0 when it does not.
func gitStaged(ctx context.Context, wt string) (bool, error) {
	_, err := runGit(ctx, wt, "diff", "--cached", "--quiet", "HEAD", "--")
	var ge *gitError
	switch {
	case err == nil:
		return false, nil
	case errors.As(err, &ge) && ge.exit == 1:
		return true, nil
	}
	return false, err
}
