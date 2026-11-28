package rpcclient

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// upgradePlan is a self-update plan as the daemon answers it: the
// version, the asset for the platform, the manifest hash and the binary,
// with the upgrade approval always among the kinds.
var upgradePlan = wire.Plan{
	PlanID: "p-upg", Hash: "sha256:7b1e", Op: wire.OpUpgrade, Target: "testbox", NeedsApproval: true, ApprovalKinds: []string{"upgrade"},
	Upgrade: &wire.UpgradePlan{
		Version: "1.2.3", ManifestHash: "sha256:5b9c0f", Binary: "/Users/x/reeve/bin/reeve",
		Asset: wire.ReleaseAsset{OS: "darwin", Arch: "arm64", Name: "reeve_1.2.3_darwin_arm64.tar.gz", URL: "https://rel.invalid/reeve_1.2.3_darwin_arm64.tar.gz", SHA256: "a3f1", Size: 4096},
	},
}

// The three RPCs of section 8.9 carry their params as the protocol spells
// them (prepare's target and version only when given, run's planId,
// rollback's target) and decode their answers: the plan, the job and the
// rollback result. None of them is a job stream, and run's answer is the
// job as the daemon returned it, auth-required or not.
func TestUpgradePrepareRunAndRollbackCarryTheirParamsAndDecodeTheirAnswers(t *testing.T) {
	job := wire.Job{JobID: "j-upg", Op: wire.OpUpgrade, State: wire.JobAuthRequired, Target: "testbox", PlanID: "p-upg"}
	rb := wire.UpgradeRollbackResult{Binary: "/Users/x/reeve/bin/reeve", Previous: "/Users/x/reeve/bin/reeve.prev", Restarting: true}
	f := startFakeRPC(t, func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.upgrade.prepare":
			if !reflect.DeepEqual(params, map[string]any{}) &&
				!reflect.DeepEqual(params, map[string]any{"target": "testbox"}) &&
				!reflect.DeepEqual(params, map[string]any{"version": "1.2.3"}) &&
				!reflect.DeepEqual(params, map[string]any{"target": "testbox", "version": "1.2.3"}) {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "upgrade.prepare %v", params)
			}
			return upgradePlan, nil
		case "reeve.upgrade.run":
			if !reflect.DeepEqual(params, map[string]any{"planId": "p-upg"}) {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "upgrade.run %v", params)
			}
			return job, nil
		case "reeve.upgrade.rollback":
			if !reflect.DeepEqual(params, map[string]any{}) && !reflect.DeepEqual(params, map[string]any{"target": "testbox"}) {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "upgrade.rollback %v", params)
			}
			return rb, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
	c := f.client(t)
	ctx := context.Background()

	got, err := c.UpgradePrepare(ctx, "", "")
	if err != nil || got == nil || got.PlanID != "p-upg" || got.Op != wire.OpUpgrade {
		t.Fatalf("prepare: %+v %v", got, err)
	}
	if p := f.last("reeve.upgrade.prepare"); !reflect.DeepEqual(p, map[string]any{}) {
		t.Fatalf("an empty target and version were sent: %v", p)
	}
	if got.Upgrade == nil || got.Upgrade.Version != "1.2.3" || got.Upgrade.ManifestHash != "sha256:5b9c0f" || got.Upgrade.Binary != "/Users/x/reeve/bin/reeve" {
		t.Fatalf("the plan's release did not decode: %+v", got.Upgrade)
	}
	if a := got.Upgrade.Asset; a.Name != "reeve_1.2.3_darwin_arm64.tar.gz" || a.URL != "https://rel.invalid/reeve_1.2.3_darwin_arm64.tar.gz" || a.SHA256 != "a3f1" || a.Size != 4096 || a.OS != "darwin" || a.Arch != "arm64" {
		t.Fatalf("the plan's asset did not decode: %+v", a)
	}
	if !got.NeedsApproval || !slices.Equal(got.ApprovalKinds, []string{"upgrade"}) {
		t.Fatalf("the plan's approval did not decode: %+v", got.ApprovalKinds)
	}
	// A target alone, a version alone, both: sent as given, and only then.
	if _, err = c.UpgradePrepare(ctx, "testbox", ""); err != nil {
		t.Fatal(err)
	}
	if p := f.last("reeve.upgrade.prepare"); !reflect.DeepEqual(p, map[string]any{"target": "testbox"}) {
		t.Fatalf("target %v", p)
	}
	if _, err = c.UpgradePrepare(ctx, "", "1.2.3"); err != nil {
		t.Fatal(err)
	}
	if p := f.last("reeve.upgrade.prepare"); !reflect.DeepEqual(p, map[string]any{"version": "1.2.3"}) {
		t.Fatalf("version %v", p)
	}
	if _, err = c.UpgradePrepare(ctx, "testbox", "1.2.3"); err != nil {
		t.Fatal(err)
	}
	if p := f.last("reeve.upgrade.prepare"); !reflect.DeepEqual(p, map[string]any{"target": "testbox", "version": "1.2.3"}) {
		t.Fatalf("both %v", p)
	}

	gotJob, err := c.UpgradeRun(ctx, "p-upg")
	if err != nil || gotJob == nil || gotJob.JobID != "j-upg" || gotJob.State != wire.JobAuthRequired || gotJob.PlanID != "p-upg" || gotJob.Op != wire.OpUpgrade {
		t.Fatalf("run: %+v %v", gotJob, err)
	}
	if p := f.last("reeve.upgrade.run"); !reflect.DeepEqual(p, map[string]any{"planId": "p-upg"}) {
		t.Fatalf("run params %v", p)
	}

	gotRb, err := c.UpgradeRollback(ctx, "")
	if err != nil || gotRb == nil || *gotRb != rb {
		t.Fatalf("rollback: %+v %v", gotRb, err)
	}
	if p := f.last("reeve.upgrade.rollback"); !reflect.DeepEqual(p, map[string]any{}) {
		t.Fatalf("rollback params %v", p)
	}
	if _, err = c.UpgradeRollback(ctx, "testbox"); err != nil {
		t.Fatal(err)
	}
	if p := f.last("reeve.upgrade.rollback"); !reflect.DeepEqual(p, map[string]any{"target": "testbox"}) {
		t.Fatalf("rollback params with a target %v", p)
	}
	if want := []string{
		"reeve.upgrade.prepare", "reeve.upgrade.prepare", "reeve.upgrade.prepare", "reeve.upgrade.prepare",
		"reeve.upgrade.run", "reeve.upgrade.rollback", "reeve.upgrade.rollback",
	}; !reflect.DeepEqual(f.methods(), want) {
		t.Fatalf("calls %v, want %v", f.methods(), want)
	}
}

// The Idempotency-Key is REQUIRED on section 4's four mutating methods
// and sent on those only: the upgrade methods are not among them, so a
// call to each carries no header, whoever the caller is, and the list
// stays pinned to the four.
func TestUpgradeMethodsWithoutAnIdempotencyKey(t *testing.T) {
	srv, seen := captureServer(t)
	c, err := New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err = c.UpgradePrepare(ctx, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err = c.UpgradeRun(ctx, "p-upg"); err != nil {
		t.Fatal(err)
	}
	if _, err = c.UpgradeRollback(ctx, ""); err != nil {
		t.Fatal(err)
	}
	// A caller's key on a method that needs none is dropped, not sent.
	if err := c.CallWithKey(ctx, "k-the-callers-own-key-0001", "reeve.upgrade.run", wire.UpgradeRunParams{PlanID: "p-upg"}, &wire.Job{}); err != nil {
		t.Fatal(err)
	}
	calls := seen()
	if len(calls) != 4 {
		t.Fatalf("%d calls seen", len(calls))
	}
	for _, call := range calls {
		if call.key != "" || call.header.Get("Idempotency-Key") != "" {
			t.Fatalf("%s carried an Idempotency-Key %q", call.method, call.key)
		}
		if slices.Contains(IdempotentMethods, call.method) {
			t.Fatalf("%s joined the idempotent list: %v", call.method, IdempotentMethods)
		}
	}
	if want := []string{"reeve.exec.run", "reeve.delegate", "reeve.approvals.decide", "reeve.transfer.finalize"}; !slices.Equal(IdempotentMethods, want) {
		t.Fatalf("IdempotentMethods %v, want section 4's four %v", IdempotentMethods, want)
	}
}

// A daemon's error answer comes back as the *wire.Error with its code
// and reason (a tampered manifest is the method's own -32011
// upgrade_failed, a non-owner's rollback is method_not_found), and no
// daemon is a DialError, never a decoded plan.
func TestUpgradeMethodsReturnTheDaemonsErrorAndADialError(t *testing.T) {
	failed := wire.NewError(wire.CodeUpgradeFailed, "upgrade_failed", "manifest verification failed")
	f := startFakeRPC(t, func(method string, _ map[string]any) (any, *wire.Error) {
		if method == "reeve.upgrade.rollback" {
			return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
		}
		return nil, failed
	})
	c := f.client(t)
	ctx := context.Background()
	var we *wire.Error
	for _, call := range []func() error{
		func() error { _, err := c.UpgradePrepare(ctx, "", ""); return err },
		func() error { _, err := c.UpgradeRun(ctx, "p-upg"); return err },
	} {
		if err := call(); !errors.As(err, &we) || we.Code != wire.CodeUpgradeFailed || we.Data.Reason != "upgrade_failed" || we.Message != failed.Message {
			t.Fatalf("the daemon's error did not come back: %v", err)
		}
	}
	if r, err := c.UpgradeRollback(ctx, ""); !errors.As(err, &we) || we.Code != wire.CodeMethodNotFound || r != nil {
		t.Fatalf("a non-owner's rollback: %+v %v", r, err)
	}
	// A daemon that answers nothing: a DialError, not a decoded answer.
	closed, err := New("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	var de *DialError
	if p, err := closed.UpgradePrepare(ctx, "", ""); !errors.As(err, &de) || p != nil {
		t.Fatalf("no daemon is not a DialError: %+v %v", p, err)
	}
	if j, err := closed.UpgradeRun(ctx, "p-upg"); !errors.As(err, &de) || j != nil {
		t.Fatalf("run with no daemon: %+v %v", j, err)
	}
	if r, err := closed.UpgradeRollback(ctx, ""); !errors.As(err, &de) || r != nil {
		t.Fatalf("rollback with no daemon: %+v %v", r, err)
	}
}
