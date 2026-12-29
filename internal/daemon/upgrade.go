package daemon

// Self-update (PROTOCOL section 8.9): reeve.upgrade.prepare resolves the
// signed manifest under the pinned key and keeps a plan carrying the
// version, the asset and the manifest hash; reeve.upgrade.run is a job
// that downloads and verifies the archive, checks the new binary's
// version, swaps it in keeping the previous one as reeve.prev, and hands
// over to the new binary, which completes the job or rolls back;
// reeve.upgrade.rollback puts the previous binary back, for the owner on
// the control endpoint only. The library under it is internal/upgrade.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/upgrade"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// The three methods, and how an upgrade job ends on any failure.
const (
	methodUpgradePrepare  = "reeve.upgrade.prepare"
	methodUpgradeRun      = "reeve.upgrade.run"
	methodUpgradeRollback = "reeve.upgrade.rollback"
	reasonUpgradeFailed   = "upgrade_failed"
)

var upgradeMethods = []string{methodUpgradePrepare, methodUpgradeRun, methodUpgradeRollback}

func isUpgradeMethod(method string) bool { return slices.Contains(upgradeMethods, method) }

// The phases of an upgrade job, in order, as its job.phase events spell
// them; the job is working in each, and restarting is the last one the
// old daemon writes.
const (
	phaseDownloading = "downloading"
	phaseVerifying   = "verifying"
	phaseSwapping    = "swapping"
	phaseRestarting  = "restarting"
)

// The job's ceiling (the policy caps it at durations.maxSec), and how long
// a rollback's answer has to go out before the daemon stops.
var (
	upgradeCeiling = 15 * time.Minute
	rollbackGrace  = 500 * time.Millisecond
)

// HandoffTimeout is how long a daemon a self-update started waits for the
// previous one to let go of its listeners and its store, and how long its
// self-check may take.
const HandoffTimeout = 30 * time.Second

// maxHelloAnswer bounds the hello answer read off the control socket, as
// the client bounds its answers.
const maxHelloAnswer = 4 << 20

// HandoffEnv is the variable the daemon a self-update starts is started
// with: the id of the job it completes, or that id and ":failed" for the
// previous binary after a rollback, which then fails the job if it is
// still open and keeps serving.
const HandoffEnv = "REEVE_UPGRADE_HANDOFF"

// Handoff is what the variable says: the job, and whether this process is
// the previous binary started after the new one failed its self-check.
type Handoff struct {
	JobID  string
	Failed bool
}

// String is the variable's value.
func (h Handoff) String() string {
	if h.Failed {
		return h.JobID + ":failed"
	}
	return h.JobID
}

// HandoffFromEnv reads the variable and clears it, so no process this one
// starts inherits it. ok is false when it is unset or empty.
func HandoffFromEnv() (h Handoff, ok bool) {
	v := strings.TrimSpace(os.Getenv(HandoffEnv))
	_ = os.Unsetenv(HandoffEnv)
	return parseHandoff(v)
}

// parseHandoff is the variable's and the marker's spelling: the job id,
// or that id and ":failed".
func parseHandoff(v string) (h Handoff, ok bool) {
	if v == "" {
		return Handoff{}, false
	}
	h.JobID, h.Failed = v, false
	if id, found := strings.CutSuffix(v, ":failed"); found {
		h.JobID, h.Failed = id, true
	}
	return h, true
}

// handoffMarkerName is the file, under <home>/run, that a daemon under a
// service manager leaves for the process the manager starts in its
// place: what HandoffEnv would have said.
const handoffMarkerName = "upgrade-handoff"

func handoffMarkerPath(home string) string {
	return filepath.Join(home, "run", handoffMarkerName)
}

// WriteHandoffMarker writes the handoff for the next start, the way
// Serve writes its state: a temp file renamed into place, so a start
// reads the whole of it or none.
func WriteHandoffMarker(home string, h Handoff) error {
	path := handoffMarkerPath(home)
	// #nosec G302 -- a directory needs the owner's exec bit; 0700 keeps others out.
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	// #nosec G306 -- the owner alone; the marker names a job.
	if err := os.WriteFile(tmp, []byte(h.String()), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// HandoffFromFile reads the marker and removes it, so the start that
// reads it is the only one to act on it. ok is false when there is none.
func HandoffFromFile(home string) (h Handoff, ok bool) {
	b, err := os.ReadFile(handoffMarkerPath(home))
	if err != nil {
		return Handoff{}, false
	}
	_ = os.Remove(handoffMarkerPath(home))
	return parseHandoff(strings.TrimSpace(string(b)))
}

// HandoffAtStart is what a starting daemon is told: the environment
// first, as a handoff process the previous daemon started is, and the
// marker otherwise, as the start a service manager makes after one is.
// Both are gone afterwards.
func HandoffAtStart(home string) (h Handoff, ok bool) {
	if h, ok = HandoffFromEnv(); ok {
		_ = os.Remove(handoffMarkerPath(home))
		return h, true
	}
	return HandoffFromFile(home)
}

// Spawn is the process a self-update starts: the new binary, or the
// previous one after a rollback, as `serve --home <root> [--listen <addr>]`
// with HandoffEnv set. Options.UpgradeSpawn takes it; the default is
// startDetached.
type Spawn struct {
	Path string
	Args []string
	Env  []string
	// LogFile is where the new process's output goes, appended; empty
	// discards it.
	LogFile string
}

// logFile opens the log the new process writes to, created 0600.
func (sp Spawn) logFile() (*os.File, error) {
	if sp.LogFile == "" {
		return nil, errors.New("no log file")
	}
	if err := os.MkdirAll(filepath.Dir(sp.LogFile), 0o700); err != nil { // #nosec G302 -- the owner's log directory
		return nil, err
	}
	return os.OpenFile(sp.LogFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- under the data root
}

// handleUpgradeMethod is the three methods' dispatch, after the principal
// was resolved. Without a job store, or a data root to download into, they
// answer method_not_found themselves, whatever the params.
func (s *Server) handleUpgradeMethod(ctx context.Context, req *wire.Request, principal wire.Principal) (any, *wire.Error) {
	if req.Method != methodUpgradeRollback {
		if e := s.upgradeStoreMissing(); e != nil {
			return nil, e
		}
	}
	switch req.Method {
	case methodUpgradePrepare:
		var p wire.UpgradePrepareParams
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		return s.upgradePrepare(ctx, principal, p)
	case methodUpgradeRun:
		var p wire.UpgradeRunParams
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		if p.PlanID == "" {
			return nil, invalidParam("planId", "planId is required")
		}
		return s.upgradeRun(principal, p.PlanID)
	case methodUpgradeRollback:
		var p wire.UpgradeRollbackParams
		if e := wire.DecodeParams(req, &p); e != nil {
			return nil, e
		}
		return s.upgradeRollback(principal, p.Target)
	}
	return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", req.Method)
}

// upgradeFailed is the method's own error: -32011 with the detail.
func upgradeFailed(format string, args ...any) *wire.Error {
	return wire.Errf(wire.CodeUpgradeFailed, reasonUpgradeFailed, format, args...)
}

// upgradeStoreMissing is method_not_found for a daemon that cannot
// upgrade itself: no store for the plan and the job, or no data root for
// the download.
func (s *Server) upgradeStoreMissing() *wire.Error {
	if s.opt.Jobs == nil {
		return wire.Errf(wire.CodeMethodNotFound, "method_not_found", "this daemon runs no jobs")
	}
	if s.opt.Home == "" {
		return wire.Errf(wire.CodeMethodNotFound, "method_not_found", "this daemon has no data root to keep a download in")
	}
	return nil
}

// upgradeGate is what upgrade.prepare and run ask of the caller: the
// owner, or a paired principal with the exec surface (section 8.9), as
// delegate's gate asks for the delegate surface.
func (s *Server) upgradeGate(p wire.Principal) *wire.Error {
	if p.Owner {
		return nil
	}
	if !slices.Contains(p.Surfaces, policy.SurfaceExec) {
		return wire.Errf(wire.CodePolicyDenied, "surface.exec", "%s is not a surface granted to %s: pair with the surface granted: `reeve pair request --to <url> --surface %s`", policy.SurfaceExec, p.Subject, policy.SurfaceExec)
	}
	return nil
}

// upgradePrepare is reeve.upgrade.prepare (PROTOCOL section 8.9): the
// target, the gate, the binary to replace and the release, then the plan
// through the policy, and approval always. The plan carries everything
// the run needs, so the hash an approval binds to covers it: the version,
// the asset (name, url, sha256, size) and the manifest hash.
func (s *Server) upgradePrepare(ctx context.Context, principal wire.Principal, p wire.UpgradePrepareParams) (wire.Plan, *wire.Error) {
	if e := s.upgradeStoreMissing(); e != nil {
		return wire.Plan{}, e
	}
	if e := s.profileTarget(p.Target); e != nil {
		return wire.Plan{}, e
	}
	if e := s.upgradeGate(principal); e != nil {
		return wire.Plan{}, e
	}
	bin, e := s.upgradeTarget()
	if e != nil {
		return wire.Plan{}, e
	}
	m, a, manifestHash, err := s.upgradeVerifier().Resolve(ctx, s.opt.Config.Upgrade.ManifestURL, p.Version)
	if err != nil {
		return wire.Plan{}, upgradeResolveError(err)
	}
	name := s.opt.Config.Node.Name
	x := &wire.UpgradePlan{
		Version: m.Version, ManifestHash: manifestHash, Binary: bin,
		Asset: wire.ReleaseAsset{OS: a.OS, Arch: a.Arch, Name: a.Name, URL: a.URL, SHA256: a.SHA256, Size: a.Size},
	}
	plan := wire.Plan{
		Op: wire.OpUpgrade, Target: name, Upgrade: x,
		Summary:    "upgrade reeve to " + m.Version + " on " + name,
		Detail:     fmt.Sprintf("Upgrade reeve to %s on %s (%s/%s): download %s (%d bytes, sha256 %s) from the signed manifest at %s and put it in place of %s, keeping the previous binary as %s.prev. The daemon restarts as the new binary; if it does not answer hello with the new version, the previous one is put back.", m.Version, name, a.OS, a.Arch, a.Name, a.Size, a.SHA256, s.opt.Config.Upgrade.ManifestURL, bin, bin),
		TimeoutSec: int(upgradeCeiling / time.Second),
	}
	d := s.opt.Policy.Evaluate(principal, plan)
	s.auditDecision(principal, methodUpgradePrepare, "upgrade to "+m.Version, d)
	if !d.Allowed {
		return wire.Plan{}, toWireError(d.Err(""))
	}
	// Approval always (PROTOCOL section 8.9): the upgrade kind is the
	// policy's to add to, never to leave out, whatever execApproval says.
	plan.NeedsApproval = true
	plan.ApprovalKinds = append([]string{policy.KindUpgrade}, d.ApprovalKinds...)
	if d.TimeoutSec > 0 {
		plan.TimeoutSec = d.TimeoutSec
	}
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

// upgradeResolveError spells a failed resolve: a version the manifest
// does not have is invalid_params version; anything else, a signature that
// does not hold, no asset, no key, a manifest that cannot be fetched or
// parsed, is the method's own -32011 with the library's detail.
func upgradeResolveError(err error) *wire.Error {
	if errors.Is(err, upgrade.ErrVersion) {
		return invalidParam("version", "%v", err)
	}
	return upgradeFailed("%v; check the version and the release manifest, and the key that verifies it (`reeve upgrade [VERSION]` names the release)", err)
}

// upgradeVerifier is the release verifier: the option's key, or the one
// pinned in the build, through the option's client.
func (s *Server) upgradeVerifier() upgrade.Verifier {
	return upgrade.Verifier{Public: s.opt.UpgradeKey, Client: s.opt.UpgradeClient}
}

// upgradeTarget is the binary a self-update replaces: Options.UpgradeBinary,
// else os.Executable()'s real path. It must be a file this user can
// replace: a directory that is not writable is refused, naming the path,
// and so is a go-build temporary (go run, go test), which is writable
// today and gone tomorrow, and never ~/reeve/bin/reeve.
func (s *Server) upgradeTarget() (string, *wire.Error) {
	bin := s.opt.UpgradeBinary
	if bin == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", upgradeFailed("the running binary's path: %v; run `reeve upgrade` from an installed binary (~/reeve/bin/reeve)", err)
		}
		bin = exe
	}
	if real, err := filepath.EvalSymlinks(bin); err == nil {
		bin = real
	}
	if strings.Contains(bin, string(filepath.Separator)+"go-build") {
		return "", upgradeFailed("%s is a go-build temporary; install reeve under ~/reeve/bin first (`go install` or a release archive) and run `reeve upgrade` from there", bin)
	}
	dir := filepath.Dir(bin)
	probe, err := os.CreateTemp(dir, ".reeve-upgrade-*")
	if err != nil {
		return "", upgradeFailed("the directory of %s is not writable by this user, so the binary cannot be replaced there: %v; install reeve under ~/reeve/bin and run `reeve upgrade` from there", bin, err)
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	if _, err := os.Stat(bin); err != nil {
		return "", upgradeFailed("nothing to upgrade at %s: %v; install reeve under ~/reeve/bin and run `reeve upgrade` from there", bin, err)
	}
	return bin, nil
}

// upgradeRun is reeve.upgrade.run of the plan prepared already, by its
// id, on the daemon that prepared it: the Job as run returned it,
// submitted, or auth-required once it pauses for the upgrade approval.
func (s *Server) upgradeRun(principal wire.Principal, planID string) (wire.Job, *wire.Error) {
	if e := s.upgradeStoreMissing(); e != nil {
		return wire.Job{}, e
	}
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
	if plan.Op != wire.OpUpgrade || plan.Upgrade == nil {
		return wire.Job{}, wire.Errf(wire.CodeInvalidParams, "invalid_params", "plan %q is not an upgrade plan", planID)
	}
	if h, err := plan.Digest(); err != nil || h != plan.Hash {
		return wire.Job{}, wire.Errf(wire.CodeApprovalMismatch, "approval_mismatch", "the stored plan does not match its hash; prepare it again")
	}
	// The gate again, since a plan may be run long after it was prepared.
	if e := s.upgradeGate(principal); e != nil {
		return wire.Job{}, e
	}
	// One upgrade at a time, from the job's start to its end: two jobs
	// would race for bin.new and bin.prev, and the window between the
	// restart's stop request and the daemon's exit is one too.
	if !s.upgrading.CompareAndSwap(false, true) {
		return wire.Job{}, upgradeFailed("an upgrade is in flight on this node; wait for it to end (`reeve job <id>` follows it), then run the plan again")
	}
	release := func() { s.upgrading.Store(false) }
	now := s.opt.Now().UTC()
	j := wire.Job{JobID: newID("j"), Target: plan.Target, Op: plan.Op, PlanID: planID, State: wire.JobSubmitted, Principal: principal.Subject, OnBehalfOf: principal.OnBehalfOf, CreatedAt: now, UpdatedAt: now}
	if plan.TimeoutSec > 0 {
		j.Deadline = now.Add(time.Duration(plan.TimeoutSec) * time.Second)
	}
	if err := s.opt.Jobs.PutJob(j); err != nil {
		release()
		return wire.Job{}, s.internal(err)
	}
	if _, err := s.opt.Jobs.AppendEvent(j.JobID, wire.EvJobPhase, phasePayload{Phase: wire.JobSubmitted}); err != nil {
		release()
		return wire.Job{}, s.internal(err)
	}
	s.auditUpgrade(j, sp.Principal, plan, "submitted", "")
	j, _, _ = s.opt.Jobs.Job(j.JobID)
	jctx, cancel := context.WithCancel(context.Background())
	rr := &run{cancel: cancel, wake: make(chan struct{}, 1), done: make(chan struct{})}
	s.runs.add(j.JobID, rr)
	go s.runUpgrade(jctx, rr, j, plan, sp.Principal)
	return j, nil
}

// upgradeApprovalRequest is the request a human decides for the kind: the
// upgrade names the version, the asset and the binary, as the plan's hash
// binds them; the egress kind (when the policy asks for it) names the
// download.
func upgradeApprovalRequest(kind string, plan wire.Plan) wire.ApprovalRequest {
	x := plan.Upgrade
	req := wire.ApprovalRequest{RequestID: newID("q"), Kind: kind, PlanID: plan.PlanID}
	subject, _ := json.Marshal(map[string]any{
		"kind": kind, "version": x.Version, "asset": x.Asset.Name, "url": x.Asset.URL,
		"sha256": x.Asset.SHA256, "size": x.Asset.Size, "manifestHash": x.ManifestHash, "binary": x.Binary, "target": plan.Target,
	})
	req.Subject = subject
	switch kind {
	case policy.KindUpgrade:
		req.Title, req.Description = plan.Summary, plan.Detail
	case policy.KindEgress:
		req.Title, req.Description = "Network access", "The upgrade downloads "+x.Asset.Name+" from "+x.Asset.URL
	default:
		req.Title, req.Description = plan.Summary, plan.Detail
	}
	req.Options = []wire.ApprovalOption{
		{OptionID: "allow-once", Name: "Allow once", Kind: wire.ApprovalKindAllowOnce},
		{OptionID: "reject-once", Name: "Reject", Kind: wire.ApprovalKindRejectOnce},
	}
	return req
}

// runUpgrade is the job's goroutine (PROTOCOL section 8.9): the approvals,
// then downloading, verifying and swapping as phases, then the handoff:
// the job is persisted in its restarting phase with the version expected,
// the new binary is started detached with HandoffEnv, and this daemon
// asks to be stopped. The new daemon completes the job or rolls back
// (CompleteHandoff). A failure before the handoff ends the job failed
// upgrade_failed with the reason, the binary untouched or put back, and
// this daemon keeps serving. The job is under the runs registry, so
// jobs.cancel ends it before the swap and a restart fails it.
func (s *Server) runUpgrade(ctx context.Context, rr *run, j wire.Job, plan wire.Plan, principal wire.Principal) {
	defer close(rr.done)
	defer s.runs.remove(j.JobID)
	defer rr.cancel()
	ctx, cancel := context.WithTimeout(ctx, upgradeCeiling)
	defer cancel()
	if state, reason := s.awaitApprovalsFor(ctx, rr, j, plan, upgradeApprovalRequest); state != "" {
		s.finishUpgrade(j, principal, plan, state, reason, "")
		return
	}
	if ctx.Err() != nil {
		s.finishUpgrade(j, principal, plan, wire.JobCanceled, reasonCanceled, "")
		return
	}
	detail, err := s.upgradeSwap(ctx, j, plan)
	if err != nil {
		state, reason := wire.JobFailed, reasonUpgradeFailed
		if ctx.Err() != nil {
			state, reason = wire.JobCanceled, reasonCanceled
		}
		s.opt.Log.Error("upgrade", "job", j.JobID, "err", err)
		s.finishUpgrade(j, principal, plan, state, reason, err.Error())
		return
	}
	// The handoff: the job says restarting with the version expected
	// before anything is started, so the new daemon finds it so.
	s.upgradePhase(j.JobID, phaseRestarting, detail)
	if err := s.spawnUpgrade(plan.Upgrade.Binary, Handoff{JobID: j.JobID}); err != nil {
		// The new binary cannot be started: put the previous one back
		// and go on serving as it.
		rb := upgrade.Rollback(plan.Upgrade.Binary)
		text := fmt.Sprintf("the new binary could not be started: %v", err)
		if rb != nil {
			text += "; and the previous binary could not be put back: " + rb.Error()
		} else {
			text += "; the previous binary was put back"
		}
		s.finishUpgrade(j, principal, plan, wire.JobFailed, reasonUpgradeFailed, text)
		return
	}
	s.auditUpgrade(j, principal, plan, "restarting", detail)
	s.RequestStop()
}

// upgradeSwap is the download, the verification and the swap: the archive
// fetched and hashed (downloading), the manifest fetched and verified
// again and required to hash to what the plan carries, the archive
// extracted and the new binary's version checked (verifying), the new
// binary copied beside the running one and swapped in, the previous one
// kept as bin.prev (swapping). The answer is the detail the restarting
// phase carries. A failure before the swap leaves the binary untouched.
func (s *Server) upgradeSwap(ctx context.Context, j wire.Job, plan wire.Plan) (string, error) {
	x := plan.Upgrade
	dir := filepath.Join(s.opt.Home, "artifacts", j.JobID)
	// #nosec G302 -- a directory needs the owner's exec bit; 0700 keeps others out.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("artifact directory: %w", err)
	}
	asset := upgrade.Asset{OS: x.Asset.OS, Arch: x.Asset.Arch, Name: x.Asset.Name, URL: x.Asset.URL, SHA256: x.Asset.SHA256, Size: x.Asset.Size}
	s.upgradePhase(j.JobID, phaseDownloading, "downloading "+asset.Name)
	archive, err := upgrade.FetchAsset(ctx, asset, dir, 0, s.opt.UpgradeClient)
	if err != nil {
		return "", fmt.Errorf("download: %w", err)
	}
	s.upgradePhase(j.JobID, phaseVerifying, fmt.Sprintf("downloaded %s (%d bytes); verifying", asset.Name, asset.Size))
	// The release must still be the one the plan was hashed over: the
	// manifest is fetched and verified again, and must hash to the same.
	_, _, hash, err := s.upgradeVerifier().Resolve(ctx, s.opt.Config.Upgrade.ManifestURL, x.Version)
	if err != nil {
		return "", fmt.Errorf("manifest: %w", err)
	}
	if hash != x.ManifestHash {
		return "", fmt.Errorf("the release at %s changed since the plan was prepared (manifest %s, plan %s); prepare it again", s.opt.Config.Upgrade.ManifestURL, hash, x.ManifestHash)
	}
	extracted, err := upgrade.ExtractBinary(archive, runtime.GOOS, dir)
	if err != nil {
		return "", err
	}
	if err := upgrade.CheckVersion(ctx, extracted, x.Version); err != nil {
		return "", fmt.Errorf("version check: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s.upgradePhase(j.JobID, phaseSwapping, fmt.Sprintf("%s → %s", asset.Name, x.Binary))
	if err := copyFile(extracted, x.Binary+".new", 0o755); err != nil {
		return "", fmt.Errorf("the new binary beside the running one: %w", err)
	}
	prev, err := upgrade.Swap(x.Binary)
	if err != nil {
		_ = os.Remove(x.Binary + ".new")
		return "", fmt.Errorf("swap: %w", err)
	}
	return fmt.Sprintf("reeve %s swapped in; the previous binary is kept as %s; restarting as the new binary, which must answer hello with %s", x.Version, prev, x.Version), nil
}

// copyFile writes src's bytes to dst with the mode, fsynced.
func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src) // #nosec G304 -- the extracted binary under the job's artifact directory
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode) // #nosec G304 -- bin.new beside the running binary, the daemon's own path
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(dst)
	}
	return err
}

// upgradePhase records a working phase with its detail: the event, then
// the job's state.
func (s *Server) upgradePhase(jobID, phase, detail string) {
	if _, err := s.opt.Jobs.AppendEvent(jobID, wire.EvJobPhase, upgradePhasePayload{Phase: phase, Detail: detail}); err != nil {
		s.opt.Log.Error("job", "id", jobID, "err", err)
	}
	s.updateJob(jobID, func(stored *wire.Job) {
		stored.State, stored.UpdatedAt, stored.Phase = wire.JobWorking, s.opt.Now().UTC(), phase
	})
}

// upgradePhasePayload is the job.phase payload of an upgrade job: the
// phase and what it is doing, in the phase's own words; at a terminal
// state the reason and the duration too.
type upgradePhasePayload struct {
	Phase      string `json:"phase"`
	Detail     string `json:"detail,omitempty"`
	Reason     string `json:"reason,omitempty"`
	DurationMs *int64 `json:"durationMs,omitempty"`
}

// finishUpgrade ends an upgrade job: the summary event with the reason and
// the text, then the terminal state and the text as the job's result, then
// the audit row. text is what the job's FinalMessage says.
func (s *Server) finishUpgrade(j wire.Job, principal wire.Principal, plan wire.Plan, state, reason, text string) {
	// The node takes upgrades again once this one has ended; the handoff
	// never comes through here, and the daemon stops anyway.
	s.upgrading.Store(false)
	now := s.opt.Now().UTC()
	pp := upgradePhasePayload{Phase: state, Reason: reason, Detail: tail4k(text)}
	if ms := now.Sub(j.CreatedAt).Milliseconds(); j.CreatedAt.IsZero() {
		ms = 0
	} else {
		pp.DurationMs = &ms
	}
	// The audit row goes on disk before the job says it ended: a job in a
	// terminal state is a decision that was made, and its row must already
	// be there for whoever reads the one to read the other.
	s.auditUpgrade(j, principal, plan, outcomeOf(state), reason+": "+text)
	if _, err := s.opt.Jobs.AppendEvent(j.JobID, wire.EvJobPhase, pp); err != nil {
		s.opt.Log.Error("job", "id", j.JobID, "err", err)
	}
	s.updateJob(j.JobID, func(stored *wire.Job) {
		stored.State, stored.UpdatedAt, stored.Phase = state, now, ""
		if text != "" {
			if stored.Result == nil {
				stored.Result = &wire.JobResult{}
			}
			stored.Result.FinalMessage = text
		}
	})
}

// outcomeOf is the audit outcome for a job's terminal state.
func outcomeOf(state string) string {
	switch state {
	case wire.JobCompleted:
		return "allowed"
	case wire.JobCanceled:
		return "canceled"
	case wire.JobAuthRequired, wire.JobFailed:
		return "failed"
	}
	return state
}

// auditUpgrade records an upgrade step in the audit chain, by job and
// outcome: a policy_mutation row like agent.configure's, with the version
// and the step's text. Nothing of the download.
func (s *Server) auditUpgrade(j wire.Job, p wire.Principal, plan wire.Plan, outcome, text string) {
	if s.opt.Audit == nil {
		return
	}
	detail := "version " + plan.Upgrade.Version
	if text != "" {
		detail += ": " + cutAt(text, auditDetailMax)
	}
	if _, err := s.opt.Audit.Append(audit.Row{
		Kind: "policy_mutation", Op: wire.OpUpgrade, JobID: j.JobID, Principal: p.Subject, OnBehalfOf: p.OnBehalfOf,
		Target: plan.Target, Outcome: outcome, Detail: detail,
	}); err != nil {
		s.opt.Log.Error("audit", "err", err)
	}
}

// CompleteHandoff is what the daemon a self-update started does once it
// serves (PROTOCOL section 8.9): the self-check, hello over its own
// control endpoint (the real path a CLI takes), whose serverInfo.version
// must be the one the plan named; then the job is completed. A daemon
// started as the previous binary after a rollback (Handoff.Failed) fails
// the job if it is still open and serves on. When the self-check does not
// hold, the previous binary is put back and started with the failed
// marker, the job is failed, and this daemon asks to be stopped; when the
// previous one cannot be put back or started, the job says so and this
// daemon keeps serving (and the error names it).
func (s *Server) CompleteHandoff(ctx context.Context, h Handoff) error {
	if s.opt.Jobs == nil {
		return errors.New("upgrade: this daemon runs no jobs, so nothing to hand over")
	}
	j, _, err := s.opt.Jobs.Job(h.JobID)
	if err != nil {
		return err
	}
	sp, ok, err := s.opt.Jobs.Plan(j.PlanID)
	if err != nil {
		return err
	}
	if !ok || sp.Plan.Upgrade == nil {
		return fmt.Errorf("upgrade: job %s is not an upgrade job", h.JobID)
	}
	plan := sp.Plan
	if terminal(j.State) {
		return nil
	}
	if h.Failed {
		text := fmt.Sprintf("the new binary %s did not answer hello with its version; the previous binary is serving again", plan.Upgrade.Version)
		s.finishUpgrade(j, sp.Principal, plan, wire.JobFailed, reasonUpgradeFailed, text)
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, HandoffTimeout)
	defer cancel()
	version, err := helloVersion(ctx, s.opt.Home)
	if err == nil && version == plan.Upgrade.Version {
		text := fmt.Sprintf("reeve %s is serving; the previous binary is kept as %s until the next upgrade", version, plan.Upgrade.Binary+".prev")
		s.finishUpgrade(j, sp.Principal, plan, wire.JobCompleted, "", text)
		return nil
	}
	why := fmt.Sprintf("hello answered version %q, want %q", version, plan.Upgrade.Version)
	if err != nil {
		why = "hello over the control endpoint: " + err.Error()
	}
	bin := plan.Upgrade.Binary
	if err := upgrade.Rollback(bin); err != nil {
		text := why + "; the previous binary could not be put back: " + err.Error()
		s.finishUpgrade(j, sp.Principal, plan, wire.JobFailed, reasonUpgradeFailed, text)
		return errors.New("upgrade: " + text)
	}
	text := why + "; rolled back to the previous binary"
	if serr := s.spawnUpgrade(bin, Handoff{JobID: h.JobID, Failed: true}); serr != nil {
		text += fmt.Sprintf(", which could not be started: %v; start it with `reeve serve`", serr)
		s.finishUpgrade(j, sp.Principal, plan, wire.JobFailed, reasonUpgradeFailed, text)
		return errors.New("upgrade: " + text)
	}
	s.finishUpgrade(j, sp.Principal, plan, wire.JobFailed, reasonUpgradeFailed, text+", which is restarting")
	s.RequestStop()
	return nil
}

// helloVersion asks the daemon serving home's control endpoint for hello
// and returns the version it says: the real path a CLI takes (the control
// socket, identity.Owner at the other end), spelled as rpcclient spells a
// call, since the daemon cannot import the client that tests it.
func helloVersion(ctx context.Context, home string) (string, error) {
	body, err := json.Marshal(struct {
		JSONRPC string           `json:"jsonrpc"`
		ID      string           `json:"id"`
		Method  string           `json:"method"`
		Params  wire.HelloParams `json:"params"`
	}{"2.0", "hello", "reeve.hello", wire.HelloParams{ProtocolVersion: wire.ProtocolVersion}})
	if err != nil {
		return "", err
	}
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return control.DialContext(ctx, home) }},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://control/v1/rpc", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Reeve-Protocol-Version", wire.ProtocolVersion)
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("dial %s: %w", control.Path(home), err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHelloAnswer))
	if err != nil {
		return "", err
	}
	var rpc wire.Response
	if err := json.Unmarshal(raw, &rpc); err != nil {
		return "", fmt.Errorf("not a JSON-RPC answer (status %d): %w", resp.StatusCode, err)
	}
	if rpc.Error != nil {
		return "", rpc.Error
	}
	rbytes, err := json.Marshal(rpc.Result)
	if err != nil {
		return "", err
	}
	var res wire.HelloResult
	if err := json.Unmarshal(rbytes, &res); err != nil {
		return "", fmt.Errorf("hello: result does not decode: %w", err)
	}
	return res.ServerInfo.Version, nil
}

// spawnUpgrade starts the daemon's binary as `serve --home <root>
// [--listen <addr>]` with HandoffEnv, detached (its own session and
// process group on unix, a new process group on Windows), through
// Options.UpgradeSpawn or the platform's start. The new process's output
// goes to <home>/logs/upgrade.log.
func (s *Server) spawnUpgrade(bin string, h Handoff) error {
	if s.managed() {
		// Under launchd or systemd the manager restarts the binary when
		// this daemon exits, so the process to complete the handoff is
		// that one: the marker says which job, nothing is spawned (a
		// spawned one would race the manager's for the address). The
		// rollback RPC (no job) needs no marker.
		if h.JobID == "" {
			return nil
		}
		return WriteHandoffMarker(s.opt.Home, h)
	}
	args := []string{"serve", "--home", s.opt.Home}
	if s.opt.UpgradeListen != "" {
		args = append(args, "--listen", s.opt.UpgradeListen)
	}
	var env []string
	if h.JobID != "" {
		env = append(env, HandoffEnv+"="+h.String())
	}
	spawn := s.opt.UpgradeSpawn
	if spawn == nil {
		spawn = startDetached
	}
	var logFile string
	if s.opt.Home != "" {
		logFile = filepath.Join(s.opt.Home, "logs", "upgrade.log")
	}
	return spawn(Spawn{Path: bin, Args: args, Env: env, LogFile: logFile})
}

// upgradeRollback is reeve.upgrade.rollback (PROTOCOL section 8.9): the
// owner on the control endpoint only, no approval; reeve.prev goes back
// in place of the binary and the daemon restarts as it. The answer goes
// out before the stop.
func (s *Server) upgradeRollback(principal wire.Principal, target string) (wire.UpgradeRollbackResult, *wire.Error) {
	if s.opt.Jobs == nil {
		return wire.UpgradeRollbackResult{}, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "this daemon runs no jobs")
	}
	// The owner on the control endpoint (identity.Owner), as the secret
	// methods are gated: anyone else, the method does not exist.
	if !principal.Owner || principal.Source != identity.Owner.Source {
		return wire.UpgradeRollbackResult{}, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", methodUpgradeRollback)
	}
	if e := s.profileTarget(target); e != nil {
		return wire.UpgradeRollbackResult{}, e
	}
	bin, e := s.upgradeTarget()
	if e != nil {
		return wire.UpgradeRollbackResult{}, e
	}
	prev := bin + ".prev"
	if _, err := os.Stat(prev); err != nil {
		return wire.UpgradeRollbackResult{}, upgradeFailed("nothing to roll back to at %s; `reeve upgrade` keeps the previous binary as reeve.prev when it replaces this one", prev)
	}
	if err := upgrade.Rollback(bin); err != nil {
		return wire.UpgradeRollbackResult{}, upgradeFailed("rollback: %v; the previous binary is kept at %s: put it back in place of %s by hand and start it with `reeve serve`", err, prev, bin)
	}
	detail := fmt.Sprintf("version rolled back: %s → %s", prev, bin)
	if _, err := s.opt.Audit.Append(audit.Row{Kind: "policy_mutation", Op: wire.OpUpgrade, Principal: principal.Subject, OnBehalfOf: principal.OnBehalfOf, Target: s.opt.Config.Node.Name, Outcome: "allowed", Detail: detail}); err != nil {
		s.opt.Log.Error("audit", "err", err)
	}
	if err := s.spawnUpgrade(bin, Handoff{}); err != nil {
		return wire.UpgradeRollbackResult{}, upgradeFailed("the previous binary is back at %s but could not be started: %v; start it with `reeve serve`", bin, err)
	}
	time.AfterFunc(rollbackGrace, s.RequestStop)
	return wire.UpgradeRollbackResult{Binary: bin, Previous: prev, Restarting: true}, nil
}

// managed reports whether a service manager restarts this daemon when it
// exits: launchd (KeepAlive), systemd (Restart=always) and the Windows
// task (its every-minute repetition starts what is not running) do, so
// the handoff is the marker the next start reads, not a process of this
// daemon's own; under the task a child would die with the old process
// anyway, since the scheduler tears the job it runs in down with it.
func (s *Server) managed() bool {
	switch s.opt.ServiceManager {
	case "launchd", "systemd", "schtasks":
		return true
	}
	return false
}

// startDetached is Spawn's default; upgrade_unix.go and upgrade_windows.go.
var startDetached func(Spawn) error
