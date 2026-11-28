//go:build !windows

package mcpx

// The approved leg of upgrade through the proxy to the real daemon, on
// unix: the archive's "new reeve" is a script whose `version` prints the
// release's version, which is what the version check runs. (On Windows
// the new binary would be a .exe the running test cannot stand in for;
// the swap's coverage there is the daemon package's own.)

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/upgrade/upgradetest"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// Approved, the job runs through downloading, verifying and swapping and
// reaches restarting: the binary is the archive's, reeve.prev the old
// one, the captured spawn the swapped binary as `serve --home <root>
// --listen <addr>` with the handoff variable naming the job, and the
// daemon asked to stop. The job's restarting phase names the plan's
// version.
func TestUpgradeApprovedOnThisNodeReachesRestarting(t *testing.T) {
	newBinary := []byte("#!/bin/sh\ncase \"$1\" in version) echo 1.2.3;; esac\n")
	archive := upgradetest.BinaryArchive(t, runtime.GOOS, runtime.GOARCH, newBinary)
	rel := upgradetest.NewRelease(t, "1.2.3", []upgradetest.Archive{archive})
	old := []byte("#!/bin/sh\necho old\n")
	d := newRealUpgradeDaemon(t, identity.Chain{}, rel.URL(), rel.Pub, false, old)
	c, err := rpcclient.Control(d.home)
	if err != nil {
		t.Fatal(err)
	}
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	cs := connectBackend(t, ctx, New(c, d.home, quiet()).Face(ctx))
	res, obj := callFace(t, cs, ctx, mcpface.ToolUpgrade, map[string]any{"target": ""})
	if res.IsError || string(obj["status"]) != `"approval_required"` {
		t.Fatalf("upgrade: %+v %v", res.Content, obj)
	}
	var er mcpface.UpgradeApprovalRequired
	if err := jsonUnmarshal(obj["plan"], &er.Plan); err != nil {
		t.Fatal(err)
	}
	if err := jsonUnmarshal(obj["request"], &er.Request); err != nil {
		t.Fatal(err)
	}
	if err := jsonUnmarshal(obj["jobId"], &er.JobID); err != nil {
		t.Fatal(err)
	}
	if rel.Hits("/"+archive.NameFor("1.2.3")) != 0 {
		t.Fatal("downloaded before the approval")
	}

	approve(t, d, er.JobID, "allow-once")
	j := waitPhase(t, d, er.JobID, "restarting")
	if j.State != wire.JobWorking || j.Phase != "restarting" {
		t.Fatalf("the job ended %s/%s: %+v", j.State, j.Phase, j.Result)
	}
	select {
	case <-d.stop:
	case <-time.After(5 * time.Second):
		t.Fatal("the daemon was not asked to stop")
	}
	if hits := rel.Hits("/" + archive.NameFor("1.2.3")); hits != 1 {
		t.Fatalf("downloaded %d times, want once", hits)
	}
	// The files: prev is the old binary, bin the archive's.
	if got, err := os.ReadFile(d.bin + ".prev"); err != nil || string(got) != string(old) {
		t.Fatalf("reeve.prev holds %q (%v)", got, err)
	}
	if got, err := os.ReadFile(d.bin); err != nil || string(got) != string(newBinary) {
		t.Fatalf("the binary holds %q (%v)", got, err)
	}
	if _, err := os.Stat(d.bin + ".new"); !os.IsNotExist(err) {
		t.Fatalf(".new left behind: %v", err)
	}
	// The spawn: the swapped binary, the serve line, the handoff.
	spawns := d.spawn.all()
	if len(spawns) != 1 {
		t.Fatalf("spawns %+v", spawns)
	}
	sp := spawns[0]
	// The binary as its real path: the daemon resolves symlinks
	// (/tmp → /private/tmp on macOS) before it swaps.
	real, err := filepath.EvalSymlinks(d.bin)
	if err != nil {
		t.Fatal(err)
	}
	if sp.Path != real || !slices.Equal(sp.Args, []string{"serve", "--home", d.home, "--listen", "127.0.0.1:4747"}) {
		t.Fatalf("spawn %+v, want path %s", sp, real)
	}
	if !slices.Equal(sp.Env, []string{"REEVE_UPGRADE_HANDOFF=" + er.JobID}) {
		t.Fatalf("spawn env %v", sp.Env)
	}
	if !strings.HasSuffix(sp.LogFile, "upgrade.log") {
		t.Fatalf("spawn log %q", sp.LogFile)
	}
	// The restarting phase names the version the plan carried.
	evs, err := d.store.Events(er.JobID, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var restarting string
	for _, e := range evs {
		if e.Kind != wire.EvJobPhase {
			continue
		}
		var pp struct {
			Phase  string `json:"phase"`
			Detail string `json:"detail"`
		}
		if err := jsonUnmarshal(e.Payload, &pp); err != nil {
			t.Fatal(err)
		}
		if pp.Phase == "restarting" {
			restarting = pp.Detail
		}
	}
	if !strings.Contains(restarting, "1.2.3") {
		t.Fatalf("restarting detail %q lacks the plan's version", restarting)
	}
}
