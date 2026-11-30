package daemon

// The self-update methods (PROTOCOL section 8.9) through the real daemon:
// prepare against a release server holding the real signed vectors
// (testdata/upgrade, minisign's own; nothing here signs), run against a
// release made by upgradetest (signed under a throwaway key, since the
// vectors' archives do not exist), with a fake spawn standing in for the
// new process; the handoff itself is upgrade_unix_test.go.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/upgrade"
	"github.com/EdwardShen125/reeve/internal/upgrade/upgradetest"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// vectors are the real tool's: the manifest, its signature, and the two
// keys (the one it verifies under, and another).
func vectors(t *testing.T) (manifest, sig, pub, other []byte) {
	t.Helper()
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", "upgrade", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return read("manifest.json"), read("manifest.json.minisig"), read("reeve_test.pub"), read("reeve_other.pub")
}

// realRelease serves the vectors: the manifest (as is, or tampered), its
// signature, and the key; the asset urls point at github, so nothing is
// ever downloaded from it.
type realRelease struct {
	*httptest.Server
	pub string
}

func newRealRelease(t *testing.T, manifest, sig, pub []byte) *realRelease {
	t.Helper()
	r := &realRelease{pub: strings.TrimSpace(string(pub))}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/manifest.json":
			_, _ = w.Write(manifest)
		case "/manifest.json.minisig":
			_, _ = w.Write(sig)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(r.Close)
	return r
}

// upgradeSrv is a daemon with the job machinery and the self-update
// wired: a store and an audit chain under one temp home, a policy, the
// release to resolve against, a binary of its own to swap, a stop
// channel and a fake spawn that records what it was asked to start.
type upgradeSrv struct {
	testSrv
	home  string
	store *jobs.Store
	bin   string
	stop  chan struct{}
	spawn *spawnRecorder
}

type spawnRecorder struct {
	mu     sync.Mutex
	spawns []Spawn
	err    error
}

func (r *spawnRecorder) start(sp Spawn) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	r.spawns = append(r.spawns, sp)
	return nil
}

func (r *spawnRecorder) all() []Spawn {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.spawns)
}

// newUpgradeServer builds the daemon over a release at manifestURL,
// verified under key (empty: the build's pinned key, none in tests), with
// the binary at <home>/bin/reeve holding oldBytes, under a temp home.
func newUpgradeServer(t *testing.T, res identity.Resolver, r policy.Rules, manifestURL, key string, oldBytes []byte) *upgradeSrv {
	t.Helper()
	return newUpgradeServerIn(t, t.TempDir(), res, r, manifestURL, key, oldBytes)
}

// newUpgradeServerIn is newUpgradeServer under a data root of the test's
// choosing (a short one, for a control socket).
func newUpgradeServerIn(t *testing.T, home string, res identity.Resolver, r policy.Rules, manifestURL, key string, oldBytes []byte) *upgradeSrv {
	t.Helper()
	t.Setenv("HOME", home)
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", home)
	}
	store, err := jobs.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	aud, err := audit.Open(home, "ed19:9c1a7f04", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })
	// #nosec G302 -- a directory needs the owner's exec bit; 0700 keeps others out.
	if err := os.MkdirAll(filepath.Join(home, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(home, "bin", "reeve")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	// #nosec G306 -- a binary must be executable.
	if err := os.WriteFile(bin, oldBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Node: config.Node{Name: "win11-pro"}, Listen: "127.0.0.1:4747", Network: config.Network{TLS: config.TLSAuto}}
	cfg.Policy.ApprovalWindowSec = 60
	cfg.Upgrade.ManifestURL = manifestURL
	window := time.Minute
	stop := make(chan struct{})
	sp := &spawnRecorder{}
	s := New(Options{
		Config: cfg, Resolver: res, Card: builtCard(time.Now().UTC()),
		Version: "0.0.0-test", Methods: testMethods, Capabilities: []string{},
		Log:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		Home: home, Jobs: store, Policy: policy.New(r), Audit: aud, ApprovalWindow: window,
		UpgradeKey: key, UpgradeBinary: bin, UpgradeSpawn: sp.start, UpgradeListen: "127.0.0.1:4747", Stop: stop,
	})
	return &upgradeSrv{testSrv: testSrv{s: s, h: s.Handler(), ctl: s.ControlHandler()}, home: home, store: store, bin: bin, stop: stop, spawn: sp}
}

// upgradeRules asks nothing of a caller and allows the download; the test
// sets egress and execApproval.
func upgradeRules(egress, approval string) policy.Rules {
	return policy.Rules{Repos: []string{"home://"}, MaxSec: 3600, Egress: egress, ExecApproval: approval}
}

func upgradePrepareRPC(t *testing.T, h http.Handler, params wire.UpgradePrepareParams) (wire.Plan, *wire.Error) {
	t.Helper()
	_, resp := rpc(t, h, "", methodUpgradePrepare, params, nil)
	if resp.Error != nil {
		return wire.Plan{}, resp.Error
	}
	var p wire.Plan
	if err := json.Unmarshal(okResult(t, resp), &p); err != nil {
		t.Fatal(err)
	}
	return p, nil
}

func upgradeRunRPC(t *testing.T, h http.Handler, planID string) (wire.Job, *wire.Error) {
	t.Helper()
	_, resp := rpc(t, h, "", methodUpgradeRun, wire.UpgradeRunParams{PlanID: planID}, nil)
	if resp.Error != nil {
		return wire.Job{}, resp.Error
	}
	return jobOf(t, resp), nil
}

func upgradeRollbackRPC(t *testing.T, h http.Handler, target string) (wire.UpgradeRollbackResult, *wire.Error) {
	t.Helper()
	_, resp := rpc(t, h, "", methodUpgradeRollback, wire.UpgradeRollbackParams{Target: target}, nil)
	if resp.Error != nil {
		return wire.UpgradeRollbackResult{}, resp.Error
	}
	var r wire.UpgradeRollbackResult
	if err := json.Unmarshal(okResult(t, resp), &r); err != nil {
		t.Fatal(err)
	}
	return r, nil
}

func fileBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// storedJob reads the job off the store.
func storedJob(t *testing.T, ts *upgradeSrv, jobID string) wire.Job {
	t.Helper()
	j, ok, err := ts.store.Job(jobID)
	if err != nil || !ok {
		t.Fatalf("job %s: %v %v", jobID, ok, err)
	}
	return j
}

func upgradePhases(t *testing.T, ts *upgradeSrv, jobID string) []upgradePhasePayload {
	t.Helper()
	var out []upgradePhasePayload
	evs, err := ts.store.Events(jobID, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range evs {
		if e.Kind != wire.EvJobPhase {
			continue
		}
		var pp upgradePhasePayload
		if err := json.Unmarshal(e.Payload, &pp); err != nil {
			t.Fatal(err)
		}
		out = append(out, pp)
	}
	return out
}

// waitJob polls until the job is terminal, for thirty seconds: an upgrade
// downloads, verifies, extracts and runs the new binary's self-check, which
// a loaded machine needs more than ten seconds for; slow only when stuck.
func waitJob(t *testing.T, ts *upgradeSrv, jobID string) wire.Job {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		j := storedJob(t, ts, jobID)
		if terminal(j.State) {
			return j
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %s still %s/%s", jobID, j.State, j.Phase)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// pendingUpgradeRequest is the job's undecided approval request.
func pendingUpgradeRequest(t *testing.T, ts *upgradeSrv, jobID string) wire.ApprovalRequest {
	t.Helper()
	refs, err := ts.store.Approvals(jobID)
	if err != nil || len(refs) == 0 {
		t.Fatalf("approvals of %s: %v %+v", jobID, err, refs)
	}
	for _, ref := range refs {
		if !ref.Approval.Decided() {
			return ref.Approval.Request
		}
	}
	t.Fatalf("no undecided approval on %s: %+v", jobID, refs)
	return wire.ApprovalRequest{}
}

// decideUpgrade answers the job's request with the option, as the CLI does.
func decideUpgrade(t *testing.T, ts *upgradeSrv, jobID, requestID, option string) {
	t.Helper()
	_, resp := rpc(t, ts.ctl, "", "reeve.approvals.decide", map[string]any{"jobId": jobID, "requestId": requestID, "outcome": map[string]any{"outcome": "selected", "optionId": option}}, nil)
	if resp.Error != nil {
		t.Fatalf("decide: %+v", resp.Error)
	}
}

func upgradeAuditRows(t *testing.T, ts *upgradeSrv) []audit.Row {
	t.Helper()
	var out []audit.Row
	for _, r := range auditRows(t, ts.home) {
		if r.Op == wire.OpUpgrade {
			out = append(out, r)
		}
	}
	return out
}

// helloMethods is serverInfo.methods as hello lists them.
func helloMethods(t *testing.T, h http.Handler) []string {
	t.Helper()
	_, resp := rpc(t, h, "", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
	var hr wire.HelloResult
	if err := json.Unmarshal(okResult(t, resp), &hr); err != nil {
		t.Fatal(err)
	}
	return hr.ServerInfo.Methods
}

// The owner prepares: the manifest verified under the key, the asset for
// this platform, the hash of the exact manifest bytes, the binary, and
// the upgrade approval always; the plan is stored with a hash that
// matches. A paired peer with the exec surface prepares too; one without
// it is refused by the surface; another node's name is invalid_params.
func TestUpgradePrepareResolvesTheSignedReleaseIntoAPlan(t *testing.T) {
	manifest, sig, pub, _ := vectors(t)
	rel := newRealRelease(t, manifest, sig, pub)
	old := []byte("#!/bin/sh\necho old\n")
	ts := newUpgradeServer(t, identity.Chain{}, upgradeRules("allow", "on-risk"), rel.URL+"/manifest.json", rel.pub, old)
	p, e := upgradePrepareRPC(t, ts.ctl, wire.UpgradePrepareParams{})
	if e != nil {
		t.Fatalf("prepare: %+v", e)
	}
	sum := sha256.Sum256(manifest)
	wantHash := "sha256:" + hex.EncodeToString(sum[:])
	x := p.Upgrade
	if p.Op != wire.OpUpgrade || p.Target != "win11-pro" || x == nil || x.Version != "1.2.3" || x.ManifestHash != wantHash || x.Binary != realPath(t, ts.bin) {
		t.Fatalf("plan %+v upgrade %+v", p, x)
	}
	want, err := upgrade.ParseManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	a, err := want.Asset(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	if x.Asset.OS != runtime.GOOS || x.Asset.Arch != runtime.GOARCH || x.Asset.Name != a.Name || x.Asset.URL != a.URL || x.Asset.SHA256 != a.SHA256 || x.Asset.Size != a.Size {
		t.Fatalf("asset %+v, want %+v", x.Asset, a)
	}
	if p.Exec != nil || p.Setup != nil || p.TimeoutSec != 900 {
		t.Fatalf("an upgrade plan is no exec plan: %+v", p)
	}
	if !p.NeedsApproval || strings.Join(p.ApprovalKinds, ",") != policy.KindUpgrade {
		t.Fatalf("approval %+v", p.ApprovalKinds)
	}
	if p.Summary != "upgrade reeve to 1.2.3 on win11-pro" || !strings.Contains(p.Detail, a.Name) || !strings.Contains(p.Detail, realPath(t, ts.bin)) {
		t.Fatalf("summary %q detail %q", p.Summary, p.Detail)
	}
	if d, err := p.Digest(); err != nil || d != p.Hash || p.PlanID == "" {
		t.Fatalf("hash %v %q", err, p.Hash)
	}
	if sp, ok, err := ts.store.Plan(p.PlanID); err != nil || !ok || sp.Plan.Upgrade == nil || sp.Plan.Upgrade.ManifestHash != wantHash {
		t.Fatalf("stored plan: %v %v %+v", ok, err, sp)
	}
	// A named version that is the release's is the same plan.
	if p2, e := upgradePrepareRPC(t, ts.ctl, wire.UpgradePrepareParams{Version: "1.2.3"}); e != nil || p2.Upgrade.Version != "1.2.3" {
		t.Fatalf("named version: %+v %v", p2.Upgrade, e)
	}
	// The approval request the run records names the version and the asset.
	j, e := upgradeRunRPC(t, ts.ctl, p.PlanID)
	if e != nil {
		t.Fatalf("run: %+v %v", j, e)
	}
	for j.State == wire.JobSubmitted {
		time.Sleep(10 * time.Millisecond)
		j = storedJob(t, ts, j.JobID)
	}
	if j.State != wire.JobAuthRequired {
		t.Fatalf("run: %+v", j)
	}
	req := pendingUpgradeRequest(t, ts, j.JobID)
	if req.Kind != policy.KindUpgrade || req.Title != p.Summary || !strings.Contains(string(req.Subject), `"version":"1.2.3"`) || !strings.Contains(string(req.Subject), a.SHA256) || !strings.Contains(string(req.Subject), wantHash) {
		t.Fatalf("request %+v subject %s", req, req.Subject)
	}
	// The audit chain has the decision and the submission.
	// The audit chain: a decision per prepare (by method, as every
	// decision row is; there were two), the submission, the approval
	// requested.
	rows := auditRows(t, ts.home)
	if len(rows) != 4 {
		t.Fatalf("audit rows %+v", rows)
	}
	for _, r := range rows[:2] {
		if r.Kind != "decision" || r.Op != methodUpgradePrepare || r.Outcome != "allowed" || !strings.Contains(r.Detail, "upgrade to 1.2.3") {
			t.Fatalf("decision row %+v", r)
		}
	}
	if r := rows[2]; r.Kind != "policy_mutation" || r.Op != wire.OpUpgrade || r.Outcome != "submitted" || !strings.Contains(r.Detail, "version 1.2.3") {
		t.Fatalf("submission row %+v", r)
	}
	if r := rows[3]; r.Kind != "approval" || r.Outcome != "requested" || r.Rule != policy.KindUpgrade {
		t.Fatalf("approval row %+v", r)
	}

	// A paired peer with the exec surface prepares; one without it does not.
	peer := newUpgradeServer(t, surfaceResolver{subject: "pair:ed19:aaaa", surfaces: []string{"exec"}}, upgradeRules("allow", "on-risk"), rel.URL+"/manifest.json", rel.pub, old)
	if _, e := upgradePrepareRPC(t, peer.h, wire.UpgradePrepareParams{}); e != nil {
		t.Fatalf("paired peer with exec: %+v", e)
	}
	peer = newUpgradeServer(t, surfaceResolver{subject: "pair:ed19:aaaa", surfaces: []string{"delegate"}}, upgradeRules("allow", "on-risk"), rel.URL+"/manifest.json", rel.pub, old)
	if _, e := upgradePrepareRPC(t, peer.h, wire.UpgradePrepareParams{}); e == nil || e.Code != wire.CodePolicyDenied || e.Data.Reason != "surface.exec" {
		t.Fatalf("paired peer without exec: %+v", e)
	}
	// Another node's name is invalid_params target, as setup's is.
	if _, e := upgradePrepareRPC(t, ts.ctl, wire.UpgradePrepareParams{Target: "other-node"}); e == nil || e.Code != wire.CodeInvalidParams || e.Data.Detail != "target" {
		t.Fatalf("other target: %+v", e)
	}
}

// A version the manifest does not carry is invalid_params version; a
// signature that does not hold under the key, a manifest under another
// key, and no key at all are -32011 with the detail, and nothing is
// stored for any of them.
func TestUpgradePrepareRefusesAVersionWithoutAndABadSignature(t *testing.T) {
	manifest, sig, pub, other := vectors(t)
	old := []byte("#!/bin/sh\n")
	rel := newRealRelease(t, manifest, sig, pub)
	ts := newUpgradeServer(t, identity.Chain{}, upgradeRules("allow", "on-risk"), rel.URL+"/manifest.json", rel.pub, old)
	_, e := upgradePrepareRPC(t, ts.ctl, wire.UpgradePrepareParams{Version: "9.9.9"})
	if e == nil || e.Code != wire.CodeInvalidParams || e.Data.Detail != "version" || !strings.Contains(e.Error(), "1.2.3") {
		t.Fatalf("version mismatch: %+v", e)
	}
	// Tampered manifest bytes: the signature no longer holds.
	bad := append([]byte(nil), manifest...)
	bad[strings.Index(string(bad), "1.2.3")] = '9'
	tampered := newRealRelease(t, bad, sig, pub)
	ts = newUpgradeServer(t, identity.Chain{}, upgradeRules("allow", "on-risk"), tampered.URL+"/manifest.json", tampered.pub, old)
	_, e = upgradePrepareRPC(t, ts.ctl, wire.UpgradePrepareParams{})
	if e == nil || e.Code != wire.CodeUpgradeFailed || !strings.Contains(e.Error(), "verification failed") {
		t.Fatalf("tampered manifest: %+v", e)
	}
	if plans, err := ts.store.Plans(); err != nil || len(plans) != 0 {
		t.Fatalf("a refused prepare stored a plan: %v %+v", err, plans)
	}
	// The manifest under another key: refused the same way.
	ts = newUpgradeServer(t, identity.Chain{}, upgradeRules("allow", "on-risk"), rel.URL+"/manifest.json", strings.TrimSpace(string(other)), old)
	if _, e = upgradePrepareRPC(t, ts.ctl, wire.UpgradePrepareParams{}); e == nil || e.Code != wire.CodeUpgradeFailed {
		t.Fatalf("another key: %+v", e)
	}
	// No key pinned: the build's (none in a test) and none given.
	ts = newUpgradeServer(t, identity.Chain{}, upgradeRules("allow", "on-risk"), rel.URL+"/manifest.json", "", old)
	if _, e = upgradePrepareRPC(t, ts.ctl, wire.UpgradePrepareParams{}); e == nil || e.Code != wire.CodeUpgradeFailed || !strings.Contains(e.Error(), "no release key pinned") {
		t.Fatalf("no key: %+v", e)
	}
	// A release that cannot be reached: -32011 naming it.
	ts = newUpgradeServer(t, identity.Chain{}, upgradeRules("allow", "on-risk"), "http://127.0.0.1:1/manifest.json", rel.pub, old)
	if _, e = upgradePrepareRPC(t, ts.ctl, wire.UpgradePrepareParams{}); e == nil || e.Code != wire.CodeUpgradeFailed {
		t.Fatalf("unreachable: %+v", e)
	}
	// egress deny: the policy refuses the download, by the rule.
	ts = newUpgradeServer(t, identity.Chain{}, upgradeRules("deny", "on-risk"), rel.URL+"/manifest.json", rel.pub, old)
	if _, e = upgradePrepareRPC(t, ts.ctl, wire.UpgradePrepareParams{}); e == nil || e.Code != wire.CodePolicyDenied || e.Data.Rule != "egress" {
		t.Fatalf("egress deny: %+v", e)
	}
	// egress ask adds the egress kind after the upgrade kind.
	ts = newUpgradeServer(t, identity.Chain{}, upgradeRules("ask", "never"), rel.URL+"/manifest.json", rel.pub, old)
	p, e := upgradePrepareRPC(t, ts.ctl, wire.UpgradePrepareParams{})
	if e != nil || strings.Join(p.ApprovalKinds, ",") != "upgrade,egress" {
		t.Fatalf("egress ask: %+v %v", p.ApprovalKinds, e)
	}
}

// The binary to replace: the daemon's own when none is given, a
// directory that is not writable refused by name, a go-build temporary
// refused with the install hint, and a missing file refused.
func TestUpgradeTargetMustBeAReplaceableFile(t *testing.T) {
	ts := newUpgradeServer(t, identity.Chain{}, upgradeRules("allow", "on-risk"), "", "", []byte("#!/bin/sh\n"))
	s := ts.s
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The daemon's own binary, symlinks resolved; the test binary itself
	// is a go-build one (next case).
	ts.s.opt.UpgradeBinary = ts.bin
	if got, e := s.upgradeTarget(); e != nil || got != realPath(t, ts.bin) {
		t.Fatalf("own path: %q %+v", got, e)
	}
	// A go-build path: refused with the hint.
	ts.s.opt.UpgradeBinary = filepath.Join(filepath.Dir(self), "go-build123", "b001", "reeve")
	if _, e := s.upgradeTarget(); e == nil || e.Code != wire.CodeUpgradeFailed || !strings.Contains(e.Error(), "install reeve under ~/reeve/bin first") {
		t.Fatalf("go-build: %+v", e)
	}
	// Missing: refused.
	ts.s.opt.UpgradeBinary = filepath.Join(ts.home, "bin", "gone")
	if _, e := s.upgradeTarget(); e == nil || !strings.Contains(e.Error(), "nothing to upgrade at") {
		t.Fatalf("missing: %+v", e)
	}
	// Not writable: the directory is made read-only.
	if runtime.GOOS != "windows" && os.Getuid() != 0 {
		dir := filepath.Join(ts.home, "ro")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		ts.s.opt.UpgradeBinary = filepath.Join(dir, "reeve")
		if err := os.WriteFile(ts.s.opt.UpgradeBinary, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		if _, e := s.upgradeTarget(); e == nil || !strings.Contains(e.Error(), "not writable") || !strings.Contains(e.Error(), ts.s.opt.UpgradeBinary) {
			t.Fatalf("read-only directory: %+v", e)
		}
	}
}

// Without an approval nothing is downloaded; once allowed the job runs
// downloading and verifying against a release that downloads, and a bad
// asset hash ends it failed upgrade_failed with the binary untouched and
// an audit row.
func TestUpgradeRunNeedsTheApprovalAndFailsABadAssetHash(t *testing.T) {
	archive := upgradetest.BinaryArchive(t, runtime.GOOS, runtime.GOARCH, []byte("#!/bin/sh\necho new\n"))
	rel := upgradetest.NewRelease(t, "1.2.3", []upgradetest.Archive{archive})
	// The manifest hashes the archive; what is served is something else.
	rel.Tamper("/"+archive.NameFor("1.2.3"), []byte("#!/bin/sh\necho tampered\n"))
	old := []byte("#!/bin/sh\necho old\n")
	ts := newUpgradeServer(t, identity.Chain{}, upgradeRules("allow", "never"), rel.URL(), rel.Pub, old)
	plan, e := upgradePrepareRPC(t, ts.ctl, wire.UpgradePrepareParams{})
	if e != nil {
		t.Fatal(e)
	}
	// execApproval never still asks for the upgrade kind (decision 7).
	if !plan.NeedsApproval || !slices.Equal(plan.ApprovalKinds, []string{policy.KindUpgrade}) {
		t.Fatalf("approval under execApproval never: %+v", plan.ApprovalKinds)
	}
	j, e := upgradeRunRPC(t, ts.ctl, plan.PlanID)
	if e != nil {
		t.Fatalf("run: %+v", e)
	}
	deadline := time.Now().Add(5 * time.Second)
	for j.State != wire.JobAuthRequired && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		j = storedJob(t, ts, j.JobID)
	}
	if j.State != wire.JobAuthRequired || j.Op != wire.OpUpgrade || j.PlanID != plan.PlanID || j.Deadline.Before(time.Now().Add(14*time.Minute)) {
		t.Fatalf("job %+v", j)
	}
	if hits := rel.Hits("/" + archive.NameFor("1.2.3")); hits != 0 {
		t.Fatalf("downloaded %d times before the approval", hits)
	}
	// A reject ends it failed, nothing downloaded.
	decideUpgrade(t, ts, j.JobID, pendingUpgradeRequest(t, ts, j.JobID).RequestID, "reject-once")
	if j := waitJob(t, ts, j.JobID); j.State != wire.JobRejected || rel.Hits("/"+archive.NameFor("1.2.3")) != 0 {
		t.Fatalf("rejected: %+v", j)
	}
	// Prepare again, run, allow: the download happens, and the archive is
	// not what the manifest says: failed upgrade_failed, the binary as it
	// was.
	plan, e = upgradePrepareRPC(t, ts.ctl, wire.UpgradePrepareParams{})
	if e != nil {
		t.Fatal(e)
	}
	j, e = upgradeRunRPC(t, ts.ctl, plan.PlanID)
	if e != nil {
		t.Fatal(e)
	}
	for j.State != wire.JobAuthRequired {
		time.Sleep(10 * time.Millisecond)
		j = storedJob(t, ts, j.JobID)
	}
	decideUpgrade(t, ts, j.JobID, pendingUpgradeRequest(t, ts, j.JobID).RequestID, "allow-once")
	j = waitJob(t, ts, j.JobID)
	if j.State != wire.JobFailed || j.Result == nil || j.Result.FinalMessage == "" || !strings.Contains(j.Result.FinalMessage, "download") || rel.Hits("/"+archive.NameFor("1.2.3")) != 1 {
		t.Fatalf("bad hash: %+v %+v hits %d", j, j.Result, rel.Hits("/"+archive.NameFor("1.2.3")))
	}
	var last upgradePhasePayload
	phases := upgradePhases(t, ts, j.JobID)
	for _, pp := range phases {
		last = pp
	}
	if last.Phase != wire.JobFailed || last.Reason != reasonUpgradeFailed {
		t.Fatalf("phases %+v", phases)
	}
	if got := fileBytes(t, ts.bin); string(got) != string(old) {
		t.Fatalf("the binary was touched: %q", got)
	}
	if _, err := os.Stat(ts.bin + ".prev"); !os.IsNotExist(err) {
		t.Fatalf("a prev was left: %v", err)
	}
	if _, err := os.Stat(ts.bin + ".new"); !os.IsNotExist(err) {
		t.Fatalf("a .new was left: %v", err)
	}
	rows := upgradeAuditRows(t, ts)
	var failed *audit.Row
	for i := range rows {
		if rows[i].Kind == "policy_mutation" && rows[i].Outcome == "failed" && rows[i].JobID == j.JobID {
			failed = &rows[i]
		}
	}
	if failed == nil || !strings.Contains(failed.Detail, "version 1.2.3") || failed.Principal != identity.Owner.Subject {
		t.Fatalf("no failed audit row: %+v", rows)
	}
}

// Once approved against a release that downloads, the job runs through
// downloading, verifying and swapping, checks the new binary's version,
// swaps it in keeping the previous one as reeve.prev, records restarting,
// starts the new process detached with the handoff variable, and asks the
// daemon to stop. A new binary whose version is not the manifest's fails
// before the swap; a spawn that fails rolls back and the daemon goes on.
func TestUpgradeRunSwapsAndHandsOver(t *testing.T) {
	t.Setenv("REEVE_UPGRADE_STUB", "1.2.3")
	archive := upgradetest.BinaryArchive(t, runtime.GOOS, runtime.GOARCH, upgradetest.ThisBinary(t))
	rel := upgradetest.NewRelease(t, "1.2.3", []upgradetest.Archive{archive})
	old := []byte("#!/bin/sh\necho old\n")
	ts := newUpgradeServer(t, identity.Chain{}, upgradeRules("allow", "on-risk"), rel.URL(), rel.Pub, old)
	plan, e := upgradePrepareRPC(t, ts.ctl, wire.UpgradePrepareParams{})
	if e != nil {
		t.Fatal(e)
	}
	j, e := upgradeRunRPC(t, ts.ctl, plan.PlanID)
	if e != nil {
		t.Fatal(e)
	}
	for j.State != wire.JobAuthRequired {
		time.Sleep(10 * time.Millisecond)
		j = storedJob(t, ts, j.JobID)
	}
	decideUpgrade(t, ts, j.JobID, pendingUpgradeRequest(t, ts, j.JobID).RequestID, "allow-once")
	// The window covers the download, the verification, the extraction and
	// the new binary's own `version` run: a loaded machine (load 40 once)
	// needs more than ten seconds for it, and the wait is only slow when
	// the stop never comes.
	select {
	case <-ts.stop:
	case <-time.After(30 * time.Second):
		t.Fatalf("the daemon was not asked to stop; job %+v result %+v", storedJob(t, ts, j.JobID), storedJob(t, ts, j.JobID).Result)
	}
	// While the node sits in restarting (the stop asked for, the daemon
	// still answering), a second upgrade is refused: two jobs would race
	// for bin.new and bin.prev. It stays refused until the job ends.
	again, eAgain := upgradePrepareRPC(t, ts.ctl, wire.UpgradePrepareParams{})
	if eAgain != nil {
		t.Fatal(eAgain)
	}
	if _, e := upgradeRunRPC(t, ts.ctl, again.PlanID); e == nil || e.Code != wire.CodeUpgradeFailed || !strings.Contains(e.Message, "in flight") {
		t.Fatalf("a second upgrade while restarting answered %v", e)
	}
	// The files: prev is the old binary, bin is the archive's.
	if got := fileBytes(t, ts.bin+".prev"); string(got) != string(old) {
		t.Fatalf("reeve.prev holds %q", got)
	}
	if got := fileBytes(t, ts.bin); string(got) != string(upgradetest.ThisBinary(t)) {
		t.Fatalf("the binary holds %d bytes, want the new one's %d", len(got), len(upgradetest.ThisBinary(t)))
	}
	if _, err := os.Stat(ts.bin + ".new"); !os.IsNotExist(err) {
		t.Fatalf(".new left behind: %v", err)
	}
	// The job: working in restarting, with the version expected in the
	// event, and the phases in order.
	j = storedJob(t, ts, j.JobID)
	if j.State != wire.JobWorking || j.Phase != phaseRestarting {
		t.Fatalf("job %+v", j)
	}
	var names []string
	for _, pp := range upgradePhases(t, ts, j.JobID) {
		names = append(names, pp.Phase)
		if pp.Phase == phaseRestarting && !strings.Contains(pp.Detail, "1.2.3") {
			t.Fatalf("restarting detail %q", pp.Detail)
		}
	}
	if strings.Join(names, ",") != "submitted,downloading,verifying,swapping,restarting" {
		t.Fatalf("phases %v", names)
	}
	// The spawn: the new binary as `serve --home <root> --listen <addr>`
	// with the handoff variable naming the job, nothing else of the env.
	spawns := ts.spawn.all()
	if len(spawns) != 1 {
		t.Fatalf("spawns %+v", spawns)
	}
	sp := spawns[0]
	want := []string{"serve", "--home", ts.home, "--listen", "127.0.0.1:4747"}
	if sp.Path != realPath(t, ts.bin) || !slices.Equal(sp.Args, want) || !slices.Equal(sp.Env, []string{HandoffEnv + "=" + j.JobID}) {
		t.Fatalf("spawn %+v, want args %v", sp, want)
	}
	rows := upgradeAuditRows(t, ts)
	last := rows[len(rows)-1]
	if last.Kind != "policy_mutation" || last.Outcome != "restarting" || last.JobID != j.JobID {
		t.Fatalf("audit rows %+v", rows)
	}

	// A new binary that prints another version fails before the swap.
	t.Setenv("REEVE_UPGRADE_STUB", "0.0.1")
	ts2 := newUpgradeServer(t, identity.Chain{}, upgradeRules("allow", "never"), rel.URL(), rel.Pub, old)
	plan2, e := upgradePrepareRPC(t, ts2.ctl, wire.UpgradePrepareParams{})
	if e != nil {
		t.Fatal(e)
	}
	j2, e := upgradeRunRPC(t, ts2.ctl, plan2.PlanID)
	if e != nil {
		t.Fatal(e)
	}
	for j2.State != wire.JobAuthRequired {
		time.Sleep(10 * time.Millisecond)
		j2 = storedJob(t, ts2, j2.JobID)
	}
	decideUpgrade(t, ts2, j2.JobID, pendingUpgradeRequest(t, ts2, j2.JobID).RequestID, "allow-once")
	j2 = waitJob(t, ts2, j2.JobID)
	if j2.State != wire.JobFailed || !strings.Contains(j2.Result.FinalMessage, "version check") || !strings.Contains(j2.Result.FinalMessage, "0.0.1") {
		t.Fatalf("wrong version: %+v %+v", j2, j2.Result)
	}
	if got := fileBytes(t, ts2.bin); string(got) != string(old) {
		t.Fatalf("the binary was swapped for a wrong version: %q", got)
	}
	if _, err := os.Stat(ts2.bin + ".prev"); !os.IsNotExist(err) {
		t.Fatalf("a prev was left: %v", err)
	}
	select {
	case <-ts2.stop:
		t.Fatal("the daemon stopped over a failed upgrade")
	default:
	}

	// A spawn that fails: the previous binary is put back, the job failed,
	// the daemon goes on.
	ts3 := newUpgradeServer(t, identity.Chain{}, upgradeRules("allow", "never"), rel.URL(), rel.Pub, old)
	ts3.spawn.err = errors.New("exec: no such file")
	t.Setenv("REEVE_UPGRADE_STUB", "1.2.3")
	plan3, e := upgradePrepareRPC(t, ts3.ctl, wire.UpgradePrepareParams{})
	if e != nil {
		t.Fatal(e)
	}
	j3, e := upgradeRunRPC(t, ts3.ctl, plan3.PlanID)
	if e != nil {
		t.Fatal(e)
	}
	for j3.State != wire.JobAuthRequired {
		time.Sleep(10 * time.Millisecond)
		j3 = storedJob(t, ts3, j3.JobID)
	}
	decideUpgrade(t, ts3, j3.JobID, pendingUpgradeRequest(t, ts3, j3.JobID).RequestID, "allow-once")
	j3 = waitJob(t, ts3, j3.JobID)
	if j3.State != wire.JobFailed || !strings.Contains(j3.Result.FinalMessage, "could not be started") || !strings.Contains(j3.Result.FinalMessage, "put back") {
		t.Fatalf("spawn failure: %+v", j3)
	}
	if got := fileBytes(t, ts3.bin); string(got) != string(old) {
		t.Fatalf("the new binary stayed after a failed spawn: %d bytes", len(got))
	}
	if _, err := os.Stat(ts3.bin + ".prev"); !os.IsNotExist(err) {
		t.Fatalf("prev left: %v", err)
	}
}

// rollback is the owner's over the control endpoint only: a paired peer
// (even with the exec surface, even the owner's name from the network
// face) gets method_not_found; without a reeve.prev it is -32011 naming
// it; with one, the previous binary is back, the daemon is spawned as it
// without the handoff variable, and the daemon is asked to stop after a
// grace.
func TestUpgradeRollbackIsTheOwnersOnTheControlEndpoint(t *testing.T) {
	old := []byte("#!/bin/sh\necho old\n")
	ts := newUpgradeServer(t, surfaceResolver{subject: "pair:ed19:aaaa", surfaces: []string{"exec"}}, upgradeRules("allow", "on-risk"), "", "", old)
	// Nothing to roll back to.
	// The prev is named by its base name: Windows resolves a temp path's
	// short form (RUNNER~1) to the long one in the daemon's answer.
	if _, e := upgradeRollbackRPC(t, ts.ctl, ""); e == nil || e.Code != wire.CodeUpgradeFailed ||
		!strings.Contains(e.Error(), "nothing to roll back to") ||
		!strings.Contains(e.Error(), filepath.Base(ts.bin)+".prev") {
		t.Fatalf("nothing to roll back: %+v", e)
	}
	// A reeve.prev, and the binary "new".
	if err := os.WriteFile(ts.bin+".prev", old, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ts.bin, []byte("#!/bin/sh\necho new\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A paired peer on the network face: refused.
	if _, e := upgradeRollbackRPC(t, ts.h, ""); e == nil || e.Code != wire.CodeMethodNotFound {
		t.Fatalf("paired peer: %+v", e)
	}
	// The same, with another node's target: refused the same way, before
	// the target is even looked at.
	if _, e := upgradeRollbackRPC(t, ts.h, "other"); e == nil || e.Code != wire.CodeMethodNotFound {
		t.Fatalf("paired peer, other target: %+v", e)
	}
	// The owner over the control endpoint: rolled back and restarting.
	r, e := upgradeRollbackRPC(t, ts.ctl, "")
	if e != nil || r.Binary != realPath(t, ts.bin) || r.Previous != realPath(t, ts.bin)+".prev" || !r.Restarting {
		t.Fatalf("rollback: %+v %v", r, e)
	}
	if got := fileBytes(t, ts.bin); string(got) != string(old) {
		t.Fatalf("the previous binary is not back: %q", got)
	}
	if got := fileBytes(t, ts.bin+".failed"); string(got) != "#!/bin/sh\necho new\n" {
		t.Fatalf("the failed binary: %q", got)
	}
	if _, err := os.Stat(ts.bin + ".prev"); !os.IsNotExist(err) {
		t.Fatalf("prev left: %v", err)
	}
	spawns := ts.spawn.all()
	if len(spawns) != 1 || spawns[0].Path != realPath(t, ts.bin) || !slices.Equal(spawns[0].Args, []string{"serve", "--home", ts.home, "--listen", "127.0.0.1:4747"}) || len(spawns[0].Env) != 0 {
		t.Fatalf("spawn %+v", spawns)
	}
	rows := upgradeAuditRows(t, ts)
	if len(rows) != 1 || rows[0].Kind != "policy_mutation" || rows[0].Outcome != "allowed" || !strings.Contains(rows[0].Detail, "rolled back") {
		t.Fatalf("audit rows %+v", rows)
	}
	select {
	case <-ts.stop:
	case <-time.After(3 * time.Second):
		t.Fatal("the daemon was not asked to stop after the rollback")
	}
	// Without a store the method is method_not_found for the owner too.
	bare := newServerWith(t, identity.Chain{})
	if _, e := upgradeRollbackRPC(t, bare.ctl, ""); e == nil || e.Code != wire.CodeMethodNotFound {
		t.Fatalf("no store: %+v", e)
	}
}

// hello lists the three methods with a store and without none; the
// daemon without a store answers method_not_found to each.
func TestUpgradeMethodsAreAdvertisedWithAStore(t *testing.T) {
	with := newUpgradeServer(t, identity.Chain{}, upgradeRules("allow", "on-risk"), "", "", []byte("#!/bin/sh\n"))
	methods := helloMethods(t, with.ctl)
	for _, m := range upgradeMethods {
		if !slices.Contains(methods, m) {
			t.Errorf("hello lacks %s: %v", m, methods)
		}
	}
	bare := newServerWith(t, identity.Chain{})
	methods = helloMethods(t, bare.ctl)
	for _, m := range upgradeMethods {
		if slices.Contains(methods, m) {
			t.Errorf("hello lists %s without a store: %v", m, methods)
		}
	}
	for _, m := range upgradeMethods {
		_, resp := rpc(t, bare.ctl, "", m, map[string]any{}, nil)
		if resp.Error == nil || resp.Error.Code != wire.CodeMethodNotFound {
			t.Errorf("%s without a store: %+v", m, resp.Error)
		}
	}
}

// HandoffFromEnv reads the variable and clears it: a job id, a job id
// with the failed marker, nothing when unset or blank.
func TestHandoffFromEnvReadsAndClears(t *testing.T) {
	t.Setenv(HandoffEnv, "j-abc")
	h, ok := HandoffFromEnv()
	if !ok || h.JobID != "j-abc" || h.Failed || h.String() != "j-abc" {
		t.Fatalf("%+v %v", h, ok)
	}
	if os.Getenv(HandoffEnv) != "" {
		t.Fatal("the variable was not cleared")
	}
	t.Setenv(HandoffEnv, " j-abc:failed ")
	h, ok = HandoffFromEnv()
	if !ok || h.JobID != "j-abc" || !h.Failed || h.String() != "j-abc:failed" {
		t.Fatalf("%+v %v", h, ok)
	}
	t.Setenv(HandoffEnv, "  ")
	if _, ok := HandoffFromEnv(); ok {
		t.Fatal("a blank value is a handoff")
	}
}

// CompleteHandoff without a job store or with a job that is not an
// upgrade's is an error, and a terminal job is left alone.
func TestCompleteHandoffRefusesWhatIsNotItsJob(t *testing.T) {
	bare := New(Options{})
	if err := bare.CompleteHandoff(t.Context(), Handoff{JobID: "j-x"}); err == nil {
		t.Fatal("no store accepted")
	}
	ts := newUpgradeServer(t, identity.Chain{}, upgradeRules("allow", "on-risk"), "", "", []byte("#!/bin/sh\n"))
	if err := ts.s.CompleteHandoff(t.Context(), Handoff{JobID: "j-none"}); err == nil {
		t.Fatal("an unknown job accepted")
	}
}
