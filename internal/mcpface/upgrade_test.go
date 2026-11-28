package mcpface

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// fakeUpgrade is the upgrade half over the base: it records what the two
// steps were asked and answers what the test sets.
type fakeUpgrade struct {
	*fake87Base
	prepareTarget, prepareVersion string
	plan                          *wire.Plan
	prepareErr                    error
	runTarget                     string
	runPlan                       wire.Plan
	runs                          int
	res                           ExecResult
	runErr                        error
}

func (f *fakeUpgrade) UpgradePrepare(_ context.Context, p wire.Principal, target, version string) (*wire.Plan, error) {
	f.seen(p)
	f.prepareTarget, f.prepareVersion = target, version
	return f.plan, f.prepareErr
}

func (f *fakeUpgrade) UpgradeRun(_ context.Context, p wire.Principal, target string, plan wire.Plan) (ExecResult, error) {
	f.seen(p)
	f.runTarget, f.runPlan, f.runs = target, plan, f.runs+1
	return f.res, f.runErr
}

// fakeRollback is the rollback half over the base.
type fakeRollback struct {
	*fake87Base
	target string
	result *wire.UpgradeRollbackResult
	err    error
}

func (f *fakeRollback) UpgradeRollback(_ context.Context, p wire.Principal, target string) (*wire.UpgradeRollbackResult, error) {
	f.seen(p)
	f.target = target
	return f.result, f.err
}

// section89 is a Backend with both upgrade halves over one base.
type section89 struct {
	*fake87Base
	*fakeUpgrade
	*fakeRollback
}

func newSection89() *section89 {
	base := &fake87Base{}
	return &section89{base, &fakeUpgrade{fake87Base: base}, &fakeRollback{fake87Base: base}}
}

var upgradePlan = wire.Plan{
	PlanID: "p-upg", Hash: "sha256:7b1e", Op: wire.OpUpgrade, Target: "testbox", NeedsApproval: true, ApprovalKinds: []string{"upgrade"},
	Upgrade: &wire.UpgradePlan{
		Version: "1.2.3", ManifestHash: "sha256:5b9c0f", Binary: "/Users/x/reeve/bin/reeve",
		Asset: wire.ReleaseAsset{OS: "darwin", Arch: "arm64", Name: "reeve_1.2.3_darwin_arm64.tar.gz", URL: "https://rel.invalid/reeve_1.2.3_darwin_arm64.tar.gz", SHA256: "a3f1", Size: 4096},
	},
}

var upgradeRequest = wire.ApprovalRequest{
	RequestID: "q-upg", Kind: "upgrade", PlanID: "p-upg", Title: "upgrade reeve to 1.2.3 on testbox",
	Subject: json.RawMessage(`{"kind":"upgrade","version":"1.2.3","asset":"reeve_1.2.3_darwin_arm64.tar.gz"}`),
	Options: []wire.ApprovalOption{{OptionID: "allow-once", Name: "Allow once", Kind: wire.ApprovalKindAllowOnce}, {OptionID: "reject-once", Name: "Reject", Kind: wire.ApprovalKindRejectOnce}},
}

// Each upgrade tool is listed only over a backend with its own half, with
// the spec's annotations (upgrade: destructive, not idempotent, open
// world; rollback: destructive, not idempotent, closed world), required
// keys and a closed schema; the daemon's word (Optional) can withdraw
// either; neither is in the always-listed names.
func TestUpgradeToolsAreListedOnlyOverABackendWithTheirHalf(t *testing.T) {
	for _, name := range []string{ToolUpgrade, ToolUpgradeRollback} {
		if listed(t, &fake87Base{}, name) {
			t.Errorf("%s is listed over a backend without the half", name)
		}
		if slices.Contains(ToolNames, name) || slices.Contains(SortedToolNames, name) {
			t.Errorf("%s is in the always-listed names", name)
		}
		if _, ok := OptionalToolNames[name]; !ok {
			t.Errorf("%s is not an optional tool the proxy gates on hello", name)
		}
	}
	if listed(t, &fakeUpgrade{}, ToolUpgradeRollback) || !listed(t, &fakeUpgrade{}, ToolUpgrade) {
		t.Error("the upgrade half alone does not gate exactly upgrade")
	}
	if listed(t, &fakeRollback{}, ToolUpgrade) || !listed(t, &fakeRollback{}, ToolUpgradeRollback) {
		t.Error("the rollback half alone does not gate exactly upgrade_rollback")
	}
	if OptionalToolNames[ToolUpgrade] != "reeve.upgrade.prepare" || OptionalToolNames[ToolUpgradeRollback] != "reeve.upgrade.rollback" {
		t.Errorf("the RPCs behind the tools: %v", OptionalToolNames)
	}

	all := newSection89()
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, all)
	res, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]*mcp.Tool{}
	for _, tl := range res.Tools {
		byName[tl.Name] = tl
	}
	type want struct {
		hints   [4]string // readOnly, destructive, idempotent, openWorld
		props   []string
		require []string
		note    string
	}
	wants := map[string]want{
		ToolUpgrade: {
			hints:   [4]string{"false", "true", "false", "true"},
			props:   []string{"target", "version"},
			require: []string{"target"},
			note:    "approval_required",
		},
		ToolUpgradeRollback: {
			hints:   [4]string{"false", "true", "false", "false"},
			props:   []string{"target"},
			require: []string{"target"},
			note:    "previous",
		},
	}
	for name, w := range wants {
		tool := byName[name]
		if tool == nil {
			t.Fatalf("%s is not listed over a backend with the half: %v", name, keys(byName))
		}
		a := tool.Annotations
		hint := func(b *bool) string {
			if b == nil {
				return ""
			}
			return boolString(*b)
		}
		if got := [4]string{boolString(a.ReadOnlyHint), hint(a.DestructiveHint), boolString(a.IdempotentHint), hint(a.OpenWorldHint)}; got != w.hints {
			t.Errorf("%s annotations %v, want %v", name, got, w.hints)
		}
		if tool.OutputSchema != nil {
			t.Errorf("%s declared an output schema", name)
		}
		if !contains(tool.Description, w.note) {
			t.Errorf("%s description lacks %q: %q", name, w.note, tool.Description)
		}
		raw, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		var schema map[string]any
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatalf("%s inputSchema: %v", name, err)
		}
		if schema["type"] != "object" || schema["additionalProperties"] != false {
			t.Errorf("%s inputSchema %s", name, raw)
		}
		var required []string
		if r, ok := schema["required"].([]any); ok {
			for _, x := range r {
				required = append(required, x.(string))
			}
		}
		slices.Sort(required)
		if !slices.Equal(required, w.require) {
			t.Errorf("%s required %v, want %v", name, required, w.require)
		}
		props, _ := schema["properties"].(map[string]any)
		if got := keys(props); !slices.Equal(got, w.props) {
			t.Fatalf("%s properties %v, want %v", name, got, w.props)
		}
		for k, p := range props {
			prop, _ := p.(map[string]any)
			if prop["type"] != "string" || prop["description"] == "" {
				t.Errorf("%s.%s property %v, want a described string", name, k, prop)
			}
		}
	}
	// The daemon's word withdraws either tool on its own, halves present.
	for name := range wants {
		if listed(t, withdrawn{all, name}, name) {
			t.Errorf("%s is listed though the daemon does not serve it", name)
		}
		if !listed(t, withdrawn{all, "other"}, name) {
			t.Errorf("%s is not listed when the daemon serves it", name)
		}
	}
}

// withdrawn is a Backend whose daemon says it does not serve one tool;
// its halves are the section's.
type withdrawn struct {
	*section89
	not string
}

func (w withdrawn) Serves(tool string) bool { return tool != w.not }

// upgrade prepares the plan through the upgrade half with the target and
// version as given, runs that very plan, and answers approval_required
// with the whole plan (version, asset, manifestHash) and the request of
// kind upgrade; without a pending request the Job itself is the answer.
func TestUpgradePreparesRunsThePlanAndAnswersApprovalRequiredOrTheJob(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	f := newSection89()
	f.plan, f.res = &upgradePlan, ExecResult{Job: &wire.Job{JobID: "j-upg", Op: wire.OpUpgrade, State: wire.JobAuthRequired, PlanID: "p-upg"}, Approval: &upgradeRequest}
	cs := connect(t, ctx, f)
	res, obj, text := call(t, cs, ctx, ToolUpgrade, map[string]any{"target": "testbox"})
	if res.IsError {
		t.Fatalf("upgrade: %s", text)
	}
	if string(obj["status"]) != `"approval_required"` || string(obj["jobId"]) != `"j-upg"` {
		t.Fatalf("shape %s", text)
	}
	var got struct {
		Plan    wire.Plan            `json:"plan"`
		Request wire.ApprovalRequest `json:"request"`
	}
	if err := json.Unmarshal([]byte(text), &got); err != nil {
		t.Fatal(err)
	}
	x := got.Plan.Upgrade
	if got.Plan.PlanID != "p-upg" || got.Plan.Op != wire.OpUpgrade || x == nil || x.Version != "1.2.3" || x.ManifestHash != "sha256:5b9c0f" ||
		x.Asset.Name != "reeve_1.2.3_darwin_arm64.tar.gz" || x.Asset.SHA256 != "a3f1" || x.Asset.URL != "https://rel.invalid/reeve_1.2.3_darwin_arm64.tar.gz" {
		t.Fatalf("plan %+v upgrade %+v", got.Plan, x)
	}
	if got.Request.RequestID != "q-upg" || got.Request.Kind != "upgrade" || len(got.Request.Options) != 2 {
		t.Fatalf("request %+v", got.Request)
	}
	if f.prepareTarget != "testbox" || f.prepareVersion != "" || f.runs != 1 || f.runPlan.PlanID != "p-upg" || f.runTarget != "testbox" {
		t.Fatalf("prepare %+v, run %+v", f.fakeUpgrade, f.fakeUpgrade)
	}
	if !f.principal.Owner {
		t.Fatalf("backend saw principal %+v", f.principal)
	}
	// A version reaches the prepare as given.
	if _, _, _ = call(t, cs, ctx, ToolUpgrade, map[string]any{"target": "testbox", "version": "1.2.3"}); f.prepareVersion != "1.2.3" || f.runs != 2 {
		t.Fatalf("version %q runs %d", f.prepareVersion, f.runs)
	}
	// Without a pending request the Job itself is the answer.
	f.res = ExecResult{Job: &wire.Job{JobID: "j-upg", Op: wire.OpUpgrade, State: wire.JobWorking, Phase: "downloading"}}
	if _, obj, _ = call(t, cs, ctx, ToolUpgrade, map[string]any{"target": ""}); string(obj["jobId"]) != `"j-upg"` || string(obj["state"]) != `"working"` || string(obj["phase"]) != `"downloading"` {
		t.Fatalf("working shape %v", obj)
	} else if _, ok := obj["status"]; ok {
		t.Fatalf("a running job carries a status: %v", obj)
	}
	if f.runs != 3 || f.prepareTarget != "" || f.runTarget != "" {
		t.Fatalf("the target did not reach both halves: %q %q", f.prepareTarget, f.runTarget)
	}
	// The arguments are refused before the backend: target is required,
	// version a string, nothing else.
	before := f.called
	for _, bad := range []struct {
		args   map[string]any
		needle string
	}{
		{map[string]any{}, "target"},
		{map[string]any{"version": "1.2.3"}, "target"},
		{map[string]any{"target": 1}, "target"},
		{map[string]any{"target": "testbox", "nope": 1}, "nope"},
	} {
		res, _, text := call(t, cs, ctx, ToolUpgrade, bad.args)
		if !res.IsError || !contains(text, bad.needle) {
			t.Errorf("%v: isError %v text %q", bad.args, res.IsError, text)
		}
	}
	if f.called != before {
		t.Fatal("an invalid call reached the backend")
	}
	fl := &face{backend: f}
	if r := r0(fl.upgrade(context.Background(), nil, UpgradeRequest{Target: "testbox"})); errorOf(t, structured(t, r)).Code != wire.CodePrincipalUnknown {
		t.Fatal("upgrade ran for an unresolved caller")
	}
	if r := r0(fl.upgrade(ctx, nil, UpgradeRequest{Target: "testbox"})); r.IsError || f.runs != 4 {
		t.Fatalf("a direct call did not run the plan: %+v", r)
	}
	// Errors: prepare's as they are, no plan or no job the daemon's
	// fault, the run's error as it is, and without the half not_shipped.
	tampered := wire.NewError(wire.CodeUpgradeFailed, "upgrade_failed", "manifest verification failed")
	f.prepareErr = tampered
	if _, obj, text = call(t, cs, ctx, ToolUpgrade, map[string]any{"target": "testbox"}); text != tampered.Message || errorOf(t, obj).Code != wire.CodeUpgradeFailed || f.runs != 4 {
		t.Fatalf("tampered: %q %v", text, obj)
	}
	f.prepareErr = errors.New("bolt: locked")
	if _, obj, text = call(t, cs, ctx, ToolUpgrade, map[string]any{"target": "testbox"}); text == "bolt: locked" || errorOf(t, obj).Code != wire.CodeInternalError {
		t.Fatalf("an internal error leaked: %q", text)
	}
	f.prepareErr, f.plan = nil, nil
	if _, obj, _ = call(t, cs, ctx, ToolUpgrade, map[string]any{"target": "testbox"}); !contains(errorOf(t, obj).Message, "no plan") {
		t.Fatalf("no plan: %v", obj)
	}
	f.plan, f.res = &upgradePlan, ExecResult{Job: &wire.Job{JobID: "j-upg", State: wire.JobWorking}}
	if _, obj, _ = call(t, cs, ctx, ToolUpgrade, map[string]any{"target": "testbox"}); string(obj["jobId"]) != `"j-upg"` {
		t.Fatalf("the plan was not run again: %v", obj)
	}
	f.runErr = wire.NewError(wire.CodePolicyDenied, "policy_denied", "policy denied: surface.exec")
	if _, obj, _ = call(t, cs, ctx, ToolUpgrade, map[string]any{"target": "testbox"}); errorOf(t, obj).Code != wire.CodePolicyDenied {
		t.Fatalf("the run's error: %v", obj)
	}
	f.runErr, f.res = nil, ExecResult{}
	if _, obj, _ = call(t, cs, ctx, ToolUpgrade, map[string]any{"target": "testbox"}); !contains(errorOf(t, obj).Message, "no job") {
		t.Fatalf("no job: %v", obj)
	}
	if r := r0((&face{backend: &fake87Base{}}).upgrade(ctx, nil, UpgradeRequest{Target: "testbox"})); errorOf(t, structured(t, r)).Code != wire.CodeMethodNotFound {
		t.Fatal("upgrade ran without the half")
	}
}

// upgrade_rollback passes the rollback's result through, with the target
// as given; the daemon's error is the answer, a nil result the daemon's
// fault, and without the half not_shipped.
func TestUpgradeRollbackPassesTheResultThrough(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	f := newSection89()
	want := wire.UpgradeRollbackResult{Binary: "/Users/x/reeve/bin/reeve", Previous: "/Users/x/reeve/bin/reeve.prev", Restarting: true}
	f.result = &want
	cs := connect(t, ctx, f)
	res, obj, text := call(t, cs, ctx, ToolUpgradeRollback, map[string]any{"target": "testbox"})
	if res.IsError {
		t.Fatalf("rollback: %s", text)
	}
	var got wire.UpgradeRollbackResult
	if err := json.Unmarshal([]byte(text), &got); err != nil || got != want || string(obj["restarting"]) != "true" {
		t.Fatalf("rollback %s (%v)", text, err)
	}
	if f.target != "testbox" || !f.principal.Owner || f.runs != 0 {
		t.Fatalf("backend asked target %q for %+v; the upgrade half ran %d times", f.target, f.principal, f.runs)
	}
	if _, _, _ = call(t, cs, ctx, ToolUpgradeRollback, map[string]any{"target": ""}); f.target != "" {
		t.Fatalf("an empty target reached the backend as %q", f.target)
	}
	res, _, text = call(t, cs, ctx, ToolUpgradeRollback, map[string]any{})
	if !res.IsError || !contains(text, "target") {
		t.Fatalf("a missing target was not refused by the schema: %v %q", res.IsError, text)
	}
	res, _, text = call(t, cs, ctx, ToolUpgradeRollback, map[string]any{"target": "testbox", "version": "1"})
	if !res.IsError || !contains(text, "version") {
		t.Fatalf("an unknown key was not refused by the schema: %v %q", res.IsError, text)
	}
	fl := &face{backend: f}
	if r := r0(fl.upgradeRollback(context.Background(), nil, UpgradeRollbackRequest{Target: "testbox"})); errorOf(t, structured(t, r)).Code != wire.CodePrincipalUnknown {
		t.Fatal("upgrade_rollback ran for an unresolved caller")
	}
	if r := r0(fl.upgradeRollback(ctx, nil, UpgradeRollbackRequest{Target: "testbox"})); r.IsError {
		t.Fatalf("a direct call failed: %+v", r)
	}
	nothing := wire.NewError(wire.CodeUpgradeFailed, "upgrade_failed", "nothing to roll back to at /Users/x/reeve/bin/reeve.prev")
	f.err = nothing
	if _, obj, text = call(t, cs, ctx, ToolUpgradeRollback, map[string]any{"target": "testbox"}); text != nothing.Message || errorOf(t, obj).Code != wire.CodeUpgradeFailed || errorOf(t, obj).Data.Reason != "upgrade_failed" {
		t.Fatalf("nothing to roll back: %q %v", text, obj)
	}
	refused := wire.NewError(wire.CodeMethodNotFound, "method_not_found", `method "reeve.upgrade.rollback" not found`)
	f.err = refused
	if _, obj, _ = call(t, cs, ctx, ToolUpgradeRollback, map[string]any{"target": "testbox"}); errorOf(t, obj).Code != wire.CodeMethodNotFound {
		t.Fatalf("a paired peer: %v", obj)
	}
	f.err = errors.New("bolt: locked")
	if _, obj, text = call(t, cs, ctx, ToolUpgradeRollback, map[string]any{"target": "testbox"}); text == "bolt: locked" || errorOf(t, obj).Code != wire.CodeInternalError {
		t.Fatalf("an internal error leaked: %q", text)
	}
	f.err, f.result = nil, nil
	if _, obj, _ = call(t, cs, ctx, ToolUpgradeRollback, map[string]any{"target": "testbox"}); !contains(errorOf(t, obj).Message, "no rollback result") {
		t.Fatalf("no result: %v", obj)
	}
	if r := r0((&face{backend: &fake87Base{}}).upgradeRollback(ctx, nil, UpgradeRollbackRequest{Target: "testbox"})); errorOf(t, structured(t, r)).Code != wire.CodeMethodNotFound {
		t.Fatal("upgrade_rollback ran without the half")
	}
}
