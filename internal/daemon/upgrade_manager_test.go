package daemon

import (
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/upgrade/upgradetest"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// A daemon that runs under launchd, systemd or the Windows task is
// restarted by the manager when it exits, so the handoff of a self-update
// spawns nothing: the job id goes into the marker the next start reads,
// and this daemon is only asked to stop. A spawned handoff beside the
// manager's restart would race it for the address, and under the task
// the scheduler's job would take the child with the old process.
func TestUpgradeUnderAManagerLeavesTheMarkerAndStops(t *testing.T) {
	for _, manager := range []string{"launchd", "systemd", "schtasks"} {
		t.Run(manager, func(t *testing.T) { upgradeUnderAManagerLeavesTheMarkerAndStops(t, manager) })
	}
}

func upgradeUnderAManagerLeavesTheMarkerAndStops(t *testing.T, manager string) {
	t.Setenv("REEVE_UPGRADE_STUB", "1.2.3")
	archive := upgradetest.BinaryArchive(t, runtime.GOOS, runtime.GOARCH, upgradetest.ThisBinary(t))
	rel := upgradetest.NewRelease(t, "1.2.3", []upgradetest.Archive{archive})
	old := []byte("#!/bin/sh\necho old\n")
	ts := newUpgradeServer(t, identity.Chain{}, upgradeRules("allow", "on-risk"), rel.URL(), rel.Pub, old)
	ts.s.opt.ServiceManager = manager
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
	select {
	case <-ts.stop:
	case <-time.After(30 * time.Second):
		t.Fatalf("the daemon was not asked to stop; job %+v", storedJob(t, ts, j.JobID))
	}
	if n := len(ts.spawn.all()); n != 0 {
		t.Fatalf("%d processes spawned under a manager, want none", n)
	}
	h, ok := HandoffFromFile(ts.home)
	if !ok || h.JobID != j.JobID || h.Failed {
		t.Fatalf("the marker holds %+v (found %v), want job %s", h, ok, j.JobID)
	}
	if _, again := HandoffFromFile(ts.home); again {
		t.Fatal("the marker stayed after it was read")
	}
	// The swap itself is the unmanaged one's: prev is the old binary, bin
	// the archive's, and the job waits in restarting for the next start.
	if got := fileBytes(t, ts.bin+".prev"); string(got) != string(old) {
		t.Fatalf("reeve.prev holds %q", got)
	}
	if got := fileBytes(t, ts.bin); string(got) != string(upgradetest.ThisBinary(t)) {
		t.Fatalf("the binary holds %d bytes, want the new one's %d", len(got), len(upgradetest.ThisBinary(t)))
	}
	if j = storedJob(t, ts, j.JobID); j.State != wire.JobWorking || j.Phase != phaseRestarting {
		t.Fatalf("job %+v", j)
	}
}

// The rollback a handoff daemon performs under a manager: the previous
// binary put back, the failed marker for the start the manager makes,
// nothing spawned, the job failed.
func TestRollbackUnderAManagerLeavesTheFailedMarker(t *testing.T) {
	t.Setenv("REEVE_UPGRADE_STUB", "1.2.3")
	archive := upgradetest.BinaryArchive(t, runtime.GOOS, runtime.GOARCH, upgradetest.ThisBinary(t))
	rel := upgradetest.NewRelease(t, "1.2.3", []upgradetest.Archive{archive})
	old := []byte("#!/bin/sh\necho old\n")
	ts := newUpgradeServer(t, identity.Chain{}, upgradeRules("allow", "on-risk"), rel.URL(), rel.Pub, old)
	ts.s.opt.ServiceManager = "systemd"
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
	select {
	case <-ts.stop:
	case <-time.After(30 * time.Second):
		t.Fatalf("the daemon was not asked to stop; job %+v", storedJob(t, ts, j.JobID))
	}
	h, ok := HandoffFromFile(ts.home)
	if !ok || h.JobID != j.JobID {
		t.Fatalf("the marker holds %+v (found %v), want job %s", h, ok, j.JobID)
	}
	// The start the manager makes reads the marker, and its self-check
	// fails: no daemon answers hello on this home's control socket (the
	// test server is a handler, not a listener), which is the dial
	// failure a version mismatch is handled like.
	if err := ts.s.CompleteHandoff(t.Context(), h); err != nil {
		t.Fatal(err)
	}
	if n := len(ts.spawn.all()); n != 0 {
		t.Fatalf("%d processes spawned under a manager, want none", n)
	}
	h, ok = HandoffFromFile(ts.home)
	if !ok || h.JobID != j.JobID || !h.Failed {
		t.Fatalf("the marker holds %+v (found %v), want job %s failed", h, ok, j.JobID)
	}
	if got := fileBytes(t, ts.bin); string(got) != string(old) {
		t.Fatalf("the binary holds %q, want the previous one back", got)
	}
	phases := upgradePhases(t, ts, j.JobID)
	if len(phases) == 0 {
		t.Fatal("no phases")
	}
	last := phases[len(phases)-1]
	if last.Phase != wire.JobFailed || last.Reason != reasonUpgradeFailed {
		t.Fatalf("the last phase is %+v", last)
	}
	if j = storedJob(t, ts, j.JobID); j.State != wire.JobFailed {
		t.Fatalf("job %+v", j)
	}
}

// The start reads the environment first, as the unmanaged handoff's
// process is told, and the marker otherwise; whichever it reads, both
// are gone afterwards.
func TestHandoffAtStartReadsTheEnvironmentThenTheMarker(t *testing.T) {
	home := t.TempDir()
	if _, ok := HandoffAtStart(home); ok {
		t.Fatalf("a start with nothing told hands over %+v", ok)
	}
	if err := WriteHandoffMarker(home, Handoff{JobID: "j-file"}); err != nil {
		t.Fatal(err)
	}
	t.Setenv(HandoffEnv, "j-env")
	h, ok := HandoffAtStart(home)
	if !ok || h.JobID != "j-env" {
		t.Fatalf("the environment says %+v (found %v)", h, ok)
	}
	if _, still := HandoffFromFile(home); still {
		t.Fatal("the marker stayed under the environment's handoff")
	}
	if err := WriteHandoffMarker(home, Handoff{JobID: "j-file", Failed: true}); err != nil {
		t.Fatal(err)
	}
	h, ok = HandoffAtStart(home)
	if !ok || h.JobID != "j-file" || !h.Failed {
		t.Fatalf("the marker says %+v (found %v)", h, ok)
	}
	want := (Handoff{JobID: "j-file", Failed: true}).String()
	if want != "j-file:failed" {
		t.Fatalf("the failed marker spells %q", want)
	}
	if _, err := os.Stat(handoffMarkerPath(home)); !os.IsNotExist(err) {
		t.Fatalf("the marker stayed: %v", err)
	}
}
