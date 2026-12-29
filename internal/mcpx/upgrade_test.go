package mcpx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/daemon"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/upgrade/upgradetest"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// Through the face upgrade is listed only when hello advertises BOTH
// reeve.upgrade.prepare and reeve.upgrade.run, upgrade_rollback only on
// reeve.upgrade.rollback, each on its own; a daemon that cannot be asked
// keeps both, and their halves are never dropped.
func TestFaceListsTheUpgradeToolsOnlyWhenHelloAdvertisesTheirRPCs(t *testing.T) {
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	has := func(methods ...string) (names []string, fb mcpface.Backend) {
		f := startFakeDaemon(t, helloHandler(methods...))
		b := f.backend(t)
		fb = b.Face(ctx)
		names = faceTools(t, fb)
		if want := []string{"reeve.hello"}; !slices.Equal(f.methods(), want) {
			t.Fatalf("calls %v, want %v", f.methods(), want)
		}
		return names, fb
	}
	for _, tc := range []struct {
		methods  []string
		upgrade  bool
		rollback bool
	}{
		{methods: nil},
		{methods: []string{"reeve.upgrade.prepare"}},
		{methods: []string{"reeve.upgrade.run"}},
		{methods: []string{"reeve.upgrade.prepare", "reeve.upgrade.run"}, upgrade: true},
		{methods: []string{"reeve.upgrade.rollback"}, rollback: true},
		{methods: []string{"reeve.upgrade.rollback", "reeve.upgrade.run"}, rollback: true},
		{methods: []string{"reeve.upgrade.prepare", "reeve.upgrade.run", "reeve.upgrade.rollback"}, upgrade: true, rollback: true},
	} {
		names, fb := has(tc.methods...)
		check := func(tool string, want bool) {
			if slices.Contains(names, tool) != want {
				t.Errorf("hello %v: %s listed %v, want %v (tools %v)", tc.methods, tool, !want, want, names)
			}
			if o, ok := fb.(mcpface.Optional); !ok || o.Serves(tool) != want {
				t.Errorf("hello %v: the backend's word on %s is %v, want %v", tc.methods, tool, !want, want)
			}
		}
		check(mcpface.ToolUpgrade, tc.upgrade)
		check(mcpface.ToolUpgradeRollback, tc.rollback)
		// Not listed does not mean dropped: the halves stay, so a daemon
		// that was down when the proxy started is reached once a tool is
		// called.
		if _, ok := fb.(mcpface.UpgradeBackend); !ok {
			t.Errorf("hello %v: the upgrade half was dropped", tc.methods)
		}
		if _, ok := fb.(mcpface.UpgradeRollbackBackend); !ok {
			t.Errorf("hello %v: the rollback half was dropped", tc.methods)
		}
	}
	// A daemon that cannot be asked keeps both.
	home := shortHome(t)
	c, err := rpcclient.Control(home)
	if err != nil {
		t.Fatal(err)
	}
	down := New(c, home, quiet()).Face(ctx)
	for _, tool := range []string{mcpface.ToolUpgrade, mcpface.ToolUpgradeRollback} {
		if o, ok := down.(mcpface.Optional); !ok || !o.Serves(tool) {
			t.Errorf("a daemon down dropped %s", tool)
		}
	}
}

// upgradeHandler is a daemon that answers the upgrade RPCs for this node
// and the job plumbing behind them, checking that an empty target is not
// sent and that this node's name is; everything else is fleetHandler's.
func upgradeHandler(method string, params map[string]any) (any, *wire.Error) {
	switch method {
	case "reeve.upgrade.prepare":
		if t, sent := params["target"]; sent && t != "testbox" {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "upgrade.prepare: an empty target was sent: %v", params)
		}
		if v, sent := params["version"]; sent && v != "1.2.3" {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "upgrade.prepare version %v", v)
		}
		return wire.Plan{PlanID: "p-upg", Op: wire.OpUpgrade, Target: "testbox", NeedsApproval: true, ApprovalKinds: []string{"upgrade"}, Upgrade: &wire.UpgradePlan{Version: "1.2.3", ManifestHash: "sha256:5b9c", Binary: "/x/reeve"}}, nil
	case "reeve.upgrade.run":
		if !reflect.DeepEqual(params, map[string]any{"planId": "p-upg"}) {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "upgrade.run %v", params)
		}
		return wire.Job{JobID: "j-upg", Op: wire.OpUpgrade, State: wire.JobSubmitted, PlanID: "p-upg"}, nil
	case "reeve.jobs.get":
		return wire.Job{JobID: "j-upg", Op: wire.OpUpgrade, State: wire.JobAuthRequired, PlanID: "p-upg"}, nil
	case "reeve.approvals.list":
		return []map[string]any{{"jobId": "j-upg", "request": wire.ApprovalRequest{RequestID: "q-upg", Kind: "upgrade", PlanID: "p-upg", Title: "upgrade reeve to 1.2.3 on testbox"}, "decided": false}}, nil
	case "reeve.upgrade.rollback":
		if t, sent := params["target"]; sent && t != "testbox" {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "upgrade.rollback: target %v", t)
		}
		return wire.UpgradeRollbackResult{Binary: "/x/reeve", Previous: "/x/reeve.prev", Restarting: true}, nil
	}
	return fleetHandler(method, params)
}

// Over the proxy, upgrade is two calls to the local daemon with the
// target only when it names this node and the version as given: prepare,
// then run by the plan's id, awaited to auth-required with the upgrade
// request; rollback is one call, its result as it is. Through the face
// the answer carries the plan with the request.
func TestUpgradeAndRollbackOnThisNode(t *testing.T) {
	f := startFakeDaemon(t, upgradeHandler)
	b := f.backend(t)
	ctx := context.Background()
	plan, err := b.UpgradePrepare(ctx, owner, "", "")
	if err != nil || plan == nil || plan.PlanID != "p-upg" || plan.Upgrade == nil || plan.Upgrade.Version != "1.2.3" || !plan.NeedsApproval {
		t.Fatalf("upgrade prepare: %+v %v", plan, err)
	}
	if got := f.last("reeve.upgrade.prepare").Params; !reflect.DeepEqual(got, map[string]any{}) {
		t.Fatalf("prepare params %v", got)
	}
	if _, err = b.UpgradePrepare(ctx, owner, "testbox", ""); err != nil {
		t.Fatal(err)
	}
	if got := f.last("reeve.upgrade.prepare").Params; !reflect.DeepEqual(got, map[string]any{"target": "testbox"}) {
		t.Fatalf("prepare params for this node by name %v", got)
	}
	if _, err = b.UpgradePrepare(ctx, owner, "", "1.2.3"); err != nil {
		t.Fatal(err)
	}
	if got := f.last("reeve.upgrade.prepare").Params; !reflect.DeepEqual(got, map[string]any{"version": "1.2.3"}) {
		t.Fatalf("prepare params with a version %v", got)
	}

	res, err := b.UpgradeRun(ctx, owner, "testbox", *plan)
	if err != nil || res.Job == nil || res.Job.JobID != "j-upg" || res.Job.State != wire.JobAuthRequired || res.Approval == nil || res.Approval.RequestID != "q-upg" || res.Approval.Kind != "upgrade" {
		t.Fatalf("run plan: %+v %v", res, err)
	}
	if got := f.last("reeve.upgrade.run").Params; !reflect.DeepEqual(got, map[string]any{"planId": "p-upg"}) {
		t.Fatalf("run params %v", got)
	}
	if c := b.clientFor(ctx, "j-upg"); c != b.client {
		t.Fatal("a local job was remembered as remote")
	}
	// The pause is always awaited for an upgrade plan: the daemon's plan
	// says approval always, whatever the stored flag reads.
	f.calls = nil
	plan.NeedsApproval = false
	if res, err = b.UpgradeRun(ctx, owner, "", *plan); err != nil || res.Approval == nil || res.Job.State != wire.JobAuthRequired {
		t.Fatalf("an upgrade plan was not awaited: %+v %v", res, err)
	}
	if !slices.Contains(f.methods(), "reeve.jobs.get") {
		t.Fatalf("the pause was not awaited: %v", f.methods())
	}

	r, err := b.UpgradeRollback(ctx, owner, "")
	if err != nil || r == nil || r.Binary != "/x/reeve" || r.Previous != "/x/reeve.prev" || !r.Restarting {
		t.Fatalf("rollback: %+v %v", r, err)
	}
	if got := f.last("reeve.upgrade.rollback").Params; !reflect.DeepEqual(got, map[string]any{}) {
		t.Fatalf("rollback params %v", got)
	}
	if _, err = b.UpgradeRollback(ctx, owner, "testbox"); err != nil {
		t.Fatal(err)
	}
	if got := f.last("reeve.upgrade.rollback").Params; !reflect.DeepEqual(got, map[string]any{"target": "testbox"}) {
		t.Fatalf("rollback params for this node by name %v", got)
	}
	// The daemon's refusals come back unchanged.
	refused := wire.NewError(wire.CodeUpgradeFailed, "upgrade_failed", "nothing to roll back to at /x/reeve.prev")
	f2 := startFakeDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		if method == "reeve.upgrade.rollback" {
			return nil, refused
		}
		return upgradeHandler(method, params)
	})
	if _, err = f2.backend(t).UpgradeRollback(ctx, owner, ""); !sameError(err, refused) {
		t.Fatalf("the daemon's refusal did not come back unchanged: %v", err)
	}

	// Through the face: approval_required with the plan and the request;
	// the rollback's result.
	face := b.Face(ctx)
	cs := connectBackend(t, mcpface.WithPrincipal(ctx, owner, true), face)
	res2, obj := callFace(t, cs, ctx, mcpface.ToolUpgrade, map[string]any{"target": ""})
	if res2.IsError || string(obj["status"]) != `"approval_required"` || string(obj["jobId"]) != `"j-upg"` || !strings.Contains(string(obj["plan"]), `"p-upg"`) || !strings.Contains(string(obj["plan"]), `"1.2.3"`) || !strings.Contains(string(obj["request"]), `"kind":"upgrade"`) {
		t.Fatalf("upgrade through the face: %+v %s", res2.Content, obj["plan"])
	}
	res2, obj = callFace(t, cs, ctx, mcpface.ToolUpgradeRollback, map[string]any{"target": "testbox"})
	if res2.IsError || string(obj["binary"]) != `"/x/reeve"` || string(obj["restarting"]) != "true" {
		t.Fatalf("rollback through the face: %+v %v", res2.Content, obj)
	}
}

// Without a daemon both name it, with the way out.
func TestUpgradeAndRollbackWithoutADaemon(t *testing.T) {
	home := shortHome(t)
	c, err := rpcclient.Control(home)
	if err != nil {
		t.Fatal(err)
	}
	b := New(c, home, quiet())
	var we *wire.Error
	for _, call := range []func() error{
		func() error { _, err := b.UpgradePrepare(context.Background(), owner, "", ""); return err },
		func() error {
			_, err := b.UpgradeRun(context.Background(), owner, "", wire.Plan{PlanID: "p-upg"})
			return err
		},
		func() error { _, err := b.UpgradeRollback(context.Background(), owner, ""); return err },
	} {
		if err := call(); !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || we.Data.Reason != "daemon_unreachable" || !strings.Contains(err.Error(), "reeve serve") {
			t.Fatalf("with no daemon: %v", err)
		}
	}
}

// pairedResolver resolves every caller to one paired principal with the
// exec surface: what a paired peer looks like to the daemon.
type pairedResolver struct{}

func (pairedResolver) Resolve(*http.Request) (wire.Principal, bool, error) {
	return wire.Principal{Subject: "pair:ed19:aaaa", Kind: "paired", Source: "pairing", Surfaces: []string{"exec"}}, true, nil
}

// spawnRecorder is Options.UpgradeSpawn: it records what the daemon
// asked to start instead of starting anything.
type spawnRecorder struct {
	mu     sync.Mutex
	spawns []daemon.Spawn
}

func (r *spawnRecorder) start(sp daemon.Spawn) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.spawns = append(r.spawns, sp)
	return nil
}

func (r *spawnRecorder) all() []daemon.Spawn {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.spawns)
}

// realUpgradeDaemon is a real daemon (the daemon package's Server) with
// the job machinery and the self-update wired under a short data root,
// the way serve builds one, with its control endpoint served on the
// control socket so the proxy reaches it as `reeve mcp serve` does.
// network, when set, serves the daemon's network face over httptest with
// the resolver, for a paired peer's calls. oldBytes is what the binary
// holds before the upgrade.
type realUpgradeDaemon struct {
	home  string
	bin   string
	store *jobs.Store
	s     *daemon.Server
	spawn *spawnRecorder
	stop  chan struct{}
	url   string
}

func newRealUpgradeDaemon(t *testing.T, res identity.Resolver, manifestURL, key string, network bool, oldBytes []byte) *realUpgradeDaemon {
	t.Helper()
	home := shortHome(t)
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
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Node: config.Node{Name: "win11-pro"}, Listen: "127.0.0.1:4747", Network: config.Network{TLS: config.TLSAuto}}
	cfg.Policy.ApprovalWindowSec = 60
	cfg.Upgrade.ManifestURL = manifestURL
	stop := make(chan struct{})
	sp := &spawnRecorder{}
	s := daemon.New(daemon.Options{
		Config: cfg, Resolver: res, Key: priv, Version: "0.0.0-test", Methods: []string{"reeve.hello", "reeve.describe", "reeve.fleet"}, Capabilities: []string{},
		Log:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		Home: home, Jobs: store, Policy: policy.New(policy.Rules{Repos: []string{"home://"}, MaxSec: 3600, Egress: "allow", ExecApproval: "never"}), Audit: aud, ApprovalWindow: time.Minute,
		UpgradeKey: key, UpgradeBinary: bin, UpgradeSpawn: sp.start, UpgradeListen: "127.0.0.1:4747", Stop: stop,
	})
	ln, err := control.Listen(home)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: s.ControlHandler()}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	d := &realUpgradeDaemon{home: home, bin: bin, store: store, s: s, spawn: sp, stop: stop}
	if network {
		ts := httptest.NewServer(s.Handler())
		t.Cleanup(ts.Close)
		d.url = ts.URL
	}
	return d
}

// waitPhase polls the job until its phase is the one wanted, or it is
// terminal, for thirty seconds (the download, the verification, the
// extraction and the self-check take more than ten on a loaded machine).
func waitPhase(t *testing.T, d *realUpgradeDaemon, jobID, phase string) wire.Job {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		j, ok, err := d.store.Job(jobID)
		if err != nil || !ok {
			t.Fatalf("job %s: %v %v", jobID, ok, err)
		}
		if j.Phase == phase || terminal(j.State) || time.Now().After(deadline) {
			return j
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// pendingRequest is the job's undecided approval request.
func pendingRequest(t *testing.T, d *realUpgradeDaemon, jobID string) wire.ApprovalRequest {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		refs, err := d.store.Approvals(jobID)
		if err != nil {
			t.Fatal(err)
		}
		for _, ref := range refs {
			if !ref.Approval.Decided() {
				return ref.Approval.Request
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no undecided approval on %s: %+v", jobID, refs)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// storedPlans is how many plans the store holds.
func storedPlans(t *testing.T, d *realUpgradeDaemon) int {
	t.Helper()
	plans, err := d.store.Plans()
	if err != nil {
		t.Fatal(err)
	}
	return len(plans)
}

// approve decides the job's pending request with the option, as the
// owner does over the control endpoint.
func approve(t *testing.T, d *realUpgradeDaemon, jobID, option string) {
	t.Helper()
	c, err := rpcclient.Control(d.home)
	if err != nil {
		t.Fatal(err)
	}
	req := pendingRequest(t, d, jobID)
	if err := c.Call(context.Background(), "reeve.approvals.decide", map[string]any{"jobId": jobID, "requestId": req.RequestID, "outcome": map[string]any{"outcome": "selected", "optionId": option}}, new(wire.Job)); err != nil {
		t.Fatalf("decide: %v", err)
	}
}

// jsonUnmarshal decodes one field of a face answer.
func jsonUnmarshal(raw json.RawMessage, v any) error { return json.Unmarshal(raw, v) }

// errorOfFace is the wire.Error a failed face call carries.
func errorOfFace(t *testing.T, obj map[string]json.RawMessage) *wire.Error {
	t.Helper()
	var env struct {
		Error *wire.Error `json:"error"`
	}
	if err := json.Unmarshal(obj["error"], &env.Error); err != nil || env.Error == nil || env.Error.Data == nil {
		t.Fatalf("error result %s: %v", obj["error"], err)
	}
	return env.Error
}

// releaseServer serves manifest with sig under the release layout: the
// vectors' bytes, tampered or not, for a prepare whose signature must
// not hold.
func releaseServer(t *testing.T, manifest, sig []byte) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/manifest.json":
			_, _ = w.Write(manifest)
		case "/manifest.json.minisig":
			_, _ = w.Write(sig)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/manifest.json"
}

// Through the proxy to the real daemon on this node, under execApproval
// never: the answer is still approval_required with the request of kind
// upgrade and the plan's release, the job paused with nothing
// downloaded; a tampered manifest is an error result naming -32011
// upgrade_failed with nothing stored. (The approved leg, with the swap
// and the captured spawn, is upgrade_unix_test.go here: the archive's
// binary must answer `version`, which a script does on unix.)
func TestUpgradeOnThisNodeAgainstTheRealDaemon(t *testing.T) {
	archive := upgradetest.BinaryArchive(t, runtime.GOOS, runtime.GOARCH, upgradetest.ThisBinary(t))
	rel := upgradetest.NewRelease(t, "1.2.3", []upgradetest.Archive{archive})
	old := []byte("#!/bin/sh\necho old\n")
	d := newRealUpgradeDaemon(t, identity.Chain{}, rel.URL(), rel.Pub, false, old)
	c, err := rpcclient.Control(d.home)
	if err != nil {
		t.Fatal(err)
	}
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	cs := connectBackend(t, ctx, New(c, d.home, quiet()).Face(ctx))
	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range tools.Tools {
		names = append(names, tl.Name)
	}
	if !slices.Contains(names, mcpface.ToolUpgrade) || !slices.Contains(names, mcpface.ToolUpgradeRollback) {
		t.Fatalf("the real daemon's hello does not list the upgrade tools: %v", names)
	}

	res, obj := callFace(t, cs, ctx, mcpface.ToolUpgrade, map[string]any{"target": ""})
	if res.IsError {
		t.Fatalf("upgrade: %+v", res.Content)
	}
	if string(obj["status"]) != `"approval_required"` || string(obj["jobId"]) == "" {
		t.Fatalf("shape %v", obj)
	}
	var er mcpface.UpgradeApprovalRequired
	if err := json.Unmarshal(obj["plan"], &er.Plan); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(obj["request"], &er.Request); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(obj["jobId"], &er.JobID); err != nil {
		t.Fatal(err)
	}
	if er.Plan.Op != wire.OpUpgrade || er.Plan.Upgrade == nil || er.Plan.Upgrade.Version != "1.2.3" || er.Plan.Upgrade.Asset.Name != archive.NameFor("1.2.3") || !strings.HasPrefix(er.Plan.Upgrade.ManifestHash, "sha256:") {
		t.Fatalf("plan %+v upgrade %+v", er.Plan, er.Plan.Upgrade)
	}
	if er.Request.Kind != "upgrade" || er.Request.PlanID != er.Plan.PlanID || len(er.Request.Options) != 2 {
		t.Fatalf("request %+v", er.Request)
	}
	if hits := rel.Hits("/" + archive.NameFor("1.2.3")); hits != 0 {
		t.Fatalf("downloaded %d times before the approval", hits)
	}
	if j, _, _ := d.store.Job(er.JobID); j.State != wire.JobAuthRequired || j.Phase != "" {
		t.Fatalf("the job is %s/%s, not paused for the approval", j.State, j.Phase)
	}
	// The proxy's hello asked once, then prepare and run and the reads
	// of the pause: nothing else of the daemon's.
	if len(d.spawn.all()) != 0 {
		t.Fatal("something was started before the approval")
	}
}

// vectors are the real tool's release vectors (minisign's own, copied
// byte for byte from internal/daemon/testdata/upgrade): the manifest,
// its signature, and the public key it verifies under.
func vectors(t *testing.T) (manifest, sig, pub []byte) {
	t.Helper()
	read := func(name string) []byte {
		// #nosec G304 -- the test vectors under testdata, by their fixed names.
		b, err := os.ReadFile(filepath.Join("testdata", "upgrade", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return read("manifest.json"), read("manifest.json.minisig"), read("reeve_test.pub")
}

// A tampered manifest: the signature no longer holds, the answer is an
// error result naming -32011 upgrade_failed, and nothing is stored for
// it; the binary is untouched.
func TestUpgradeOnThisNodeRefusesATamperedManifest(t *testing.T) {
	manifest, sig, pub := vectors(t)
	bad := append([]byte(nil), manifest...)
	bad[strings.Index(string(bad), "1.2.3")] = '9'
	old := []byte("#!/bin/sh\necho old\n")
	d := newRealUpgradeDaemon(t, identity.Chain{}, releaseServer(t, bad, sig), strings.TrimSpace(string(pub)), false, old)
	c, err := rpcclient.Control(d.home)
	if err != nil {
		t.Fatal(err)
	}
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	cs := connectBackend(t, ctx, New(c, d.home, quiet()).Face(ctx))
	res, obj := callFace(t, cs, ctx, mcpface.ToolUpgrade, map[string]any{"target": ""})
	if !res.IsError || obj["error"] == nil {
		t.Fatalf("a tampered manifest answered %+v", obj)
	}
	if e := errorOfFace(t, obj); e.Code != wire.CodeUpgradeFailed || e.Data.Reason != "upgrade_failed" || !strings.Contains(e.Message, "verification failed") {
		t.Fatalf("the error is not -32011 upgrade_failed naming the verification: %+v", e)
	}
	text, _ := res.Content[0].(*mcp.TextContent)
	if text == nil || text.Text != errorOfFace(t, obj).Message {
		t.Fatalf("the text is not the message: %+v", res.Content)
	}
	if storedPlans(t, d) != 0 {
		t.Fatal("a refused prepare stored a plan")
	}
	if _, err := os.Stat(d.bin + ".prev"); !os.IsNotExist(err) {
		t.Fatalf("a prev was left: %v", err)
	}
	if got, err := os.ReadFile(d.bin); err != nil || string(got) != string(old) {
		t.Fatalf("the binary was touched: %q (%v)", got, err)
	}
	if len(d.spawn.all()) != 0 {
		t.Fatal("a refused prepare started something")
	}
}

// upgrade_rollback goes through the proxy to the owner's control
// endpoint: with no reeve.prev the -32011 "nothing to roll back to" text
// is an error result; for a paired peer on the network face the method
// does not exist, and the daemon is never asked to spawn anything.
func TestUpgradeRollbackThroughTheProxyToTheOwnerAndRefusedForAPeer(t *testing.T) {
	old := []byte("#!/bin/sh\necho old\n")
	d := newRealUpgradeDaemon(t, identity.Chain{}, "", "", false, old)
	c, err := rpcclient.Control(d.home)
	if err != nil {
		t.Fatal(err)
	}
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	cs := connectBackend(t, ctx, New(c, d.home, quiet()).Face(ctx))
	res, obj := callFace(t, cs, ctx, mcpface.ToolUpgradeRollback, map[string]any{"target": ""})
	if !res.IsError {
		t.Fatalf("nothing to roll back to answered %+v", obj)
	}
	if e := errorOfFace(t, obj); e.Code != wire.CodeUpgradeFailed || e.Data.Reason != "upgrade_failed" || !strings.Contains(e.Message, "nothing to roll back to") || !strings.Contains(e.Message, filepath.Base(d.bin)+".prev") {
		t.Fatalf("the error is not -32011 naming the prev: %+v", e)
	}
	if len(d.spawn.all()) != 0 {
		t.Fatal("a refused rollback started something")
	}

	// A paired peer: the daemon's network face resolves them, and the
	// method does not exist for them, through the client, the backend
	// and the face alike.
	peer := newRealUpgradeDaemon(t, pairedResolver{}, "", "", true, old)
	c2, err := rpcclient.New(peer.url)
	if err != nil {
		t.Fatal(err)
	}
	var we *wire.Error
	if _, err = c2.UpgradeRollback(context.Background(), ""); !errors.As(err, &we) || we.Code != wire.CodeMethodNotFound {
		t.Fatalf("a paired peer's rollback over RPC: %v", err)
	}
	b2 := New(c2, peer.home, quiet())
	if _, err = b2.UpgradeRollback(context.Background(), owner, ""); !errors.As(err, &we) || we.Code != wire.CodeMethodNotFound || we.Data.Reason != "method_not_found" {
		t.Fatalf("a paired peer's rollback through the backend: %v", err)
	}
	cs2 := connectBackend(t, ctx, b2.Face(ctx))
	res, obj = callFace(t, cs2, ctx, mcpface.ToolUpgradeRollback, map[string]any{"target": ""})
	if !res.IsError || errorOfFace(t, obj).Code != wire.CodeMethodNotFound {
		t.Fatalf("a paired peer rolled back: %+v %v", res.Content, obj["error"])
	}
	if len(peer.spawn.all()) != 0 {
		t.Fatal("a refused rollback started something")
	}
}
