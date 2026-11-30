package daemon

// The daemon's own MCP face carries upgrade and upgrade_rollback through
// the RPC handlers' own path (PROTOCOL sections 8.9 and 12): the tools
// listed as hello advertises their RPCs, upgrade answering
// approval_required with the plan and the request of kind upgrade, then
// the job running to restarting with the new process captured, and
// upgrade_rollback the owner's alone. No process is started here: the
// spawn is Options.UpgradeSpawn; the real handoff is upgrade_unix_test.go.

import (
	"encoding/json"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/upgrade/upgradetest"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// faceToolNames is what tools/list answers on one of the daemon's faces.
func faceToolNames(t *testing.T, cs *mcp.ClientSession) []string {
	t.Helper()
	res, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range res.Tools {
		names = append(names, tl.Name)
	}
	return names
}

// Both upgrade tools are listed on the owner's face, and hello
// advertises their RPCs with a store. The daemon's own face implements
// every half statically, so tools/list does not follow hello: without a
// store hello advertises neither RPC, the tool is still listed, and the
// call answers method_not_found (the face is built once per server, not
// per caller; the proxy's face is the one that gates on hello).
func TestMCPUpgradeToolsAreListedAsHelloAdvertisesTheirRPCs(t *testing.T) {
	ts := newUpgradeServer(t, identity.Chain{}, upgradeRules("allow", "on-risk"), "", "", []byte("#!/bin/sh\n"))
	for _, m := range upgradeMethods {
		if !slices.Contains(helloMethods(t, ts.ctl), m) {
			t.Errorf("hello lacks %s", m)
		}
	}
	names := faceToolNames(t, mcpClient(t, ts.ctl))
	if !slices.Contains(names, mcpface.ToolUpgrade) || !slices.Contains(names, mcpface.ToolUpgradeRollback) {
		t.Fatalf("the owner's face does not list the upgrade tools: %v", names)
	}
	bare := newServerWith(t, identity.Chain{})
	if slices.Contains(helloMethods(t, bare.ctl), methodUpgradePrepare) || slices.Contains(helloMethods(t, bare.ctl), methodUpgradeRollback) {
		t.Fatalf("hello advertises the upgrade RPCs without a store: %v", helloMethods(t, bare.ctl))
	}
	// Listed, but the daemon answers method_not_found, as hello says.
	cs := mcpClient(t, bare.ctl)
	for _, tool := range []string{mcpface.ToolUpgrade, mcpface.ToolUpgradeRollback} {
		res, _, text := callTool(t, cs, tool, map[string]any{"target": ""})
		if !res.IsError {
			t.Fatalf("%s ran on a daemon without a store: %s", tool, text)
		}
		if e := wantToolError(t, res, text); e.Code != wire.CodeMethodNotFound {
			t.Fatalf("%s without a store: %+v", tool, e)
		}
	}
}

// upgrade on the owner's face under execApproval never: approval_required
// with the whole plan (the version, the asset, the manifest hash, the
// binary) and the request of kind upgrade; approved, the job swaps and
// reaches restarting, the captured spawn is the swapped binary as
// `serve --home <root> --listen <addr>` with REEVE_UPGRADE_HANDOFF=<jobId>,
// and the daemon is asked to stop. job_events then reads the job in that
// phase, and a second upgrade while the first is in flight is refused.
func TestMCPUpgradeAnswersApprovalRequiredThenRestartsAsTheNewBinary(t *testing.T) {
	t.Setenv("REEVE_UPGRADE_STUB", "1.2.3")
	archive := upgradetest.BinaryArchive(t, runtime.GOOS, runtime.GOARCH, upgradetest.ThisBinary(t))
	rel := upgradetest.NewRelease(t, "1.2.3", []upgradetest.Archive{archive})
	old := []byte("#!/bin/sh\necho old\n")
	ts := newUpgradeServer(t, identity.Chain{}, upgradeRules("allow", "never"), rel.URL(), rel.Pub, old)
	cs := mcpClient(t, ts.ctl)

	res, raw, text := callTool(t, cs, mcpface.ToolUpgrade, map[string]any{"target": ""})
	if res.IsError {
		t.Fatalf("upgrade: %s", text)
	}
	var er mcpface.UpgradeApprovalRequired
	if err := json.Unmarshal(raw, &er); err != nil {
		t.Fatalf("upgrade answered %s (%v)", raw, err)
	}
	if er.Status != mcpface.StatusApprovalRequired || er.JobID == "" || er.Plan.PlanID == "" {
		t.Fatalf("shape %+v", er)
	}
	x := er.Plan.Upgrade
	if er.Plan.Op != wire.OpUpgrade || er.Plan.Target != "win11-pro" || x == nil || x.Version != "1.2.3" || x.Asset.Name != archive.NameFor("1.2.3") ||
		!strings.HasPrefix(x.ManifestHash, "sha256:") || x.Binary != realPath(t, ts.bin) {
		t.Fatalf("plan %+v upgrade %+v", er.Plan, x)
	}
	if !er.Plan.NeedsApproval || !slices.Equal(er.Plan.ApprovalKinds, []string{policy.KindUpgrade}) {
		t.Fatalf("approval under execApproval never: %+v", er.Plan.ApprovalKinds)
	}
	if er.Request.Kind != policy.KindUpgrade || er.Request.PlanID != er.Plan.PlanID || er.Request.Title != er.Plan.Summary || len(er.Request.Options) != 2 {
		t.Fatalf("request %+v", er.Request)
	}
	if !strings.Contains(string(er.Request.Subject), `"version":"1.2.3"`) || !strings.Contains(string(er.Request.Subject), x.ManifestHash) {
		t.Fatalf("subject %s", er.Request.Subject)
	}
	if j := storedJob(t, ts, er.JobID); j.State != wire.JobAuthRequired || j.Principal != identity.Owner.Subject {
		t.Fatalf("the job is %+v", j)
	}
	if hits := rel.Hits("/" + archive.NameFor("1.2.3")); hits != 0 {
		t.Fatalf("downloaded %d times before the approval", hits)
	}
	// job_events reads the pause with the request.
	res, _, text = callTool(t, cs, mcpface.ToolJobEvents, map[string]any{"jobId": er.JobID})
	if res.IsError || !strings.Contains(text, `"auth-required"`) {
		t.Fatalf("job_events at the pause: %s", text)
	}

	// Approve, as the owner does: the job runs to restarting.
	decideUpgrade(t, ts, er.JobID, er.Request.RequestID, "allow-once")
	// The window covers download, verification, extraction and the new
	// binary's `version` run, which a loaded machine needs more than ten
	// seconds for; it is slow only when the stop never comes.
	select {
	case <-ts.stop:
	case <-time.After(30 * time.Second):
		t.Fatalf("the daemon was not asked to stop; job %+v result %+v", storedJob(t, ts, er.JobID), storedJob(t, ts, er.JobID).Result)
	}
	j := storedJob(t, ts, er.JobID)
	if j.State != wire.JobWorking || j.Phase != phaseRestarting {
		t.Fatalf("job %+v", j)
	}
	// The captured spawn: the swapped binary, the serve line, the handoff.
	spawns := ts.spawn.all()
	if len(spawns) != 1 {
		t.Fatalf("spawns %+v", spawns)
	}
	sp := spawns[0]
	want := []string{"serve", "--home", ts.home, "--listen", "127.0.0.1:4747"}
	if sp.Path != realPath(t, ts.bin) || !slices.Equal(sp.Args, want) || !slices.Equal(sp.Env, []string{HandoffEnv + "=" + er.JobID}) {
		t.Fatalf("spawn %+v, want args %v", sp, want)
	}
	if got := fileBytes(t, ts.bin); string(got) != string(upgradetest.ThisBinary(t)) {
		t.Fatalf("the binary holds %d bytes, want the new one's %d", len(got), len(upgradetest.ThisBinary(t)))
	}
	if got := fileBytes(t, ts.bin+".prev"); string(got) != string(old) {
		t.Fatalf("reeve.prev holds %q", got)
	}
	// job_events after: working in restarting, with the version in the
	// phase's detail.
	res, raw, text = callTool(t, cs, mcpface.ToolJobEvents, map[string]any{"jobId": er.JobID})
	if res.IsError || !strings.Contains(text, `"restarting"`) || !strings.Contains(text, "1.2.3") {
		t.Fatalf("job_events after the approval: %s", text)
	}
	var page mcpface.EventsPage
	if err := json.Unmarshal(raw, &page); err != nil || page.State != wire.JobWorking || page.Job != nil {
		t.Fatalf("page %s (%v)", raw, err)
	}
}

// A tampered manifest on the face: an error result naming -32011
// upgrade_failed, with nothing stored.
func TestMCPUpgradeRefusesATamperedManifest(t *testing.T) {
	manifest, sig, pub, _ := vectors(t)
	bad := append([]byte(nil), manifest...)
	bad[strings.Index(string(bad), "1.2.3")] = '9'
	rel := newRealRelease(t, bad, sig, pub)
	ts := newUpgradeServer(t, identity.Chain{}, upgradeRules("allow", "never"), rel.URL+"/manifest.json", rel.pub, []byte("#!/bin/sh\n"))
	res, raw, text := callTool(t, mcpClient(t, ts.ctl), mcpface.ToolUpgrade, map[string]any{"target": ""})
	if !res.IsError || !strings.Contains(text, "verification failed") {
		t.Fatalf("a tampered manifest: %v %q", res.IsError, text)
	}
	e := wantToolError(t, res, text)
	if e.Code != wire.CodeUpgradeFailed || e.Reason != reasonUpgradeFailed || raw != nil {
		t.Fatalf("the error: %+v (structured %s)", e, raw)
	}
	if plans, err := ts.store.Plans(); err != nil || len(plans) != 0 {
		t.Fatalf("a refused prepare stored a plan: %v %+v", err, plans)
	}
	if len(ts.spawn.all()) != 0 {
		t.Fatal("a refused prepare started something")
	}
}

// upgrade_rollback on the owner's face with a planted reeve.prev: the
// rollback result, the previous binary back, the failed one kept as
// .failed, the captured spawn the previous binary without the handoff
// variable, and the daemon asked to stop after the answer; without a
// reeve.prev it is the -32011 error result naming it.
func TestMCPUpgradeRollbackOnTheOwnersFace(t *testing.T) {
	old := []byte("#!/bin/sh\necho old\n")
	ts := newUpgradeServer(t, identity.Chain{}, upgradeRules("allow", "on-risk"), "", "", old)
	cs := mcpClient(t, ts.ctl)
	res, _, text := callTool(t, cs, mcpface.ToolUpgradeRollback, map[string]any{"target": ""})
	if !res.IsError || !strings.Contains(text, "nothing to roll back to") {
		t.Fatalf("nothing to roll back: %v %q", res.IsError, text)
	}
	if e := wantToolError(t, res, text); e.Code != wire.CodeUpgradeFailed || e.Reason != reasonUpgradeFailed {
		t.Fatalf("the error: %+v", e)
	}
	// A reeve.prev, and the binary "new".
	if err := os.WriteFile(ts.bin+".prev", old, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ts.bin, []byte("#!/bin/sh\necho new\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	res, raw, text := callTool(t, cs, mcpface.ToolUpgradeRollback, map[string]any{"target": ""})
	if res.IsError {
		t.Fatalf("rollback: %s", text)
	}
	var r wire.UpgradeRollbackResult
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatalf("rollback answered %s (%v)", raw, err)
	}
	if r.Binary != realPath(t, ts.bin) || r.Previous != realPath(t, ts.bin)+".prev" || !r.Restarting {
		t.Fatalf("rollback %+v", r)
	}
	if got := fileBytes(t, ts.bin); string(got) != string(old) {
		t.Fatalf("the previous binary is not back: %q", got)
	}
	if got := fileBytes(t, ts.bin+".failed"); string(got) != "#!/bin/sh\necho new\n" {
		t.Fatalf("the failed binary: %q", got)
	}
	spawns := ts.spawn.all()
	if len(spawns) != 1 {
		t.Fatalf("spawns %+v", spawns)
	}
	sp := spawns[0]
	want := []string{"serve", "--home", ts.home, "--listen", "127.0.0.1:4747"}
	if sp.Path != realPath(t, ts.bin) || !slices.Equal(sp.Args, want) || len(sp.Env) != 0 {
		t.Fatalf("spawn %+v, want args %v and no env", sp, want)
	}
	select {
	case <-ts.stop:
	case <-time.After(3 * time.Second):
		t.Fatal("the daemon was not asked to stop after the rollback")
	}
}

// A paired principal's face: upgrade_rollback is not theirs. The daemon's
// face is built once per server (its backend has every half statically),
// so tools/list is the same list for every caller and the gate is at the
// call: a paired principal, even with the exec surface, gets
// method_not_found from upgrade_rollback, while upgrade — whose gate is
// the exec surface — answers approval_required with the job as theirs.
func TestMCPUpgradeRollbackIsNotOnAPairedPrincipalsFace(t *testing.T) {
	t.Setenv("REEVE_UPGRADE_STUB", "1.2.3")
	archive := upgradetest.BinaryArchive(t, runtime.GOOS, runtime.GOARCH, upgradetest.ThisBinary(t))
	rel := upgradetest.NewRelease(t, "1.2.3", []upgradetest.Archive{archive})
	ts := newUpgradeServer(t, surfaceResolver{subject: "pair:ed19:aaaa", surfaces: []string{"exec"}}, upgradeRules("allow", "never"), rel.URL(), rel.Pub, []byte("#!/bin/sh\n"))
	peer := mcpClient(t, ts.h)
	if !slices.Contains(faceToolNames(t, peer), mcpface.ToolUpgrade) {
		t.Fatalf("a paired principal with the exec surface does not see upgrade: %v", faceToolNames(t, peer))
	}
	// The rollback is refused before anything is looked at: no reeve.prev
	// is needed to see the refusal, and nothing is started.
	res, _, text := callTool(t, peer, mcpface.ToolUpgradeRollback, map[string]any{"target": ""})
	if !res.IsError {
		t.Fatalf("a paired principal rolled back: %s", text)
	}
	if e := wantToolError(t, res, text); e.Code != wire.CodeMethodNotFound || e.Reason != "method_not_found" {
		t.Fatalf("the refusal: %+v", e)
	}
	// The owner's face, for contrast: the same call reaches the handler
	// (and is refused for the lack of a reeve.prev, not as unknown).
	res, _, text = callTool(t, mcpClient(t, ts.ctl), mcpface.ToolUpgradeRollback, map[string]any{"target": ""})
	if !res.IsError || !strings.Contains(text, "nothing to roll back to") {
		t.Fatalf("the owner's rollback: %v %q", res.IsError, text)
	}
	if e := wantToolError(t, res, text); e.Code != wire.CodeUpgradeFailed {
		t.Fatalf("the owner's answer is not the handler's: %+v", e)
	}
	// upgrade is the paired principal's: approval_required, the job
	// theirs.
	res, raw, text := callTool(t, peer, mcpface.ToolUpgrade, map[string]any{"target": ""})
	if res.IsError {
		t.Fatalf("upgrade on the paired face: %s", text)
	}
	var er mcpface.UpgradeApprovalRequired
	if err := json.Unmarshal(raw, &er); err != nil || er.Status != mcpface.StatusApprovalRequired {
		t.Fatalf("upgrade on the paired face: %s (%v)", raw, err)
	}
	if j := storedJob(t, ts, er.JobID); j.Principal != "pair:ed19:aaaa" || j.State != wire.JobAuthRequired {
		t.Fatalf("the job is %+v", j)
	}
	if len(ts.spawn.all()) != 0 {
		t.Fatal("something was started")
	}
}
