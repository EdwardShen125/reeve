package mcpface

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// fakeDelegate is a Backend with the delegate half, remembering the request
// the face handed over and answering a fixed job, no job at all, or an
// error.
type fakeDelegate struct {
	fakeBackend
	req   DelegateRequest
	job   wire.Job
	noJob bool
	err   error
}

func (f *fakeDelegate) Delegate(_ context.Context, p wire.Principal, r DelegateRequest) (wire.Job, error) {
	f.seen(p)
	f.req = r
	if f.err != nil {
		return wire.Job{}, f.err
	}
	if f.noJob {
		return wire.Job{}, nil
	}
	if f.job.JobID == "" {
		return wire.Job{JobID: "j-d", Op: wire.OpDelegate, State: wire.JobWorking, Phase: "syncing", Target: r.Target}, nil
	}
	return f.job, nil
}

// structured is a handler's direct answer as the object its
// structuredContent carries.
func structured(t *testing.T, res *mcp.CallToolResult) map[string]json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("structuredContent %s: %v", raw, err)
	}
	return obj
}

// errorOf is the wire.Error a failed tool result carries.
func errorOf(t *testing.T, obj map[string]json.RawMessage) *wire.Error {
	t.Helper()
	var env struct {
		Error *wire.Error `json:"error"`
	}
	if err := json.Unmarshal(obj["error"], &env.Error); err != nil {
		t.Fatalf("error %s: %v", obj["error"], err)
	}
	if env.Error == nil || env.Error.Data == nil {
		t.Fatalf("error %s carries no data", obj["error"])
	}
	return env.Error
}

// tools/list carries delegate over a backend with the half, with the
// table's annotations, required keys, the sync enum and a closed schema;
// a face over a backend without the half neither lists nor runs it.
func TestDelegateIsListedOnlyOverABackendWithTheHalf(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, &fakeDelegate{})
	res, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var tool *mcp.Tool
	var names []string
	for _, tl := range res.Tools {
		names = append(names, tl.Name)
		if tl.Name == ToolDelegate {
			tool = tl
		}
	}
	if tool == nil {
		t.Fatalf("delegate is not listed over a backend with the half: %v", names)
	}
	a := tool.Annotations
	hint := func(b *bool) string {
		if b == nil {
			return ""
		}
		return boolString(*b)
	}
	if got := [4]string{boolString(a.ReadOnlyHint), hint(a.DestructiveHint), boolString(a.IdempotentHint), hint(a.OpenWorldHint)}; got != [4]string{"false", "true", "false", "true"} {
		t.Errorf("delegate annotations %v, want [false true false true]", got)
	}
	if tool.OutputSchema != nil {
		t.Error("delegate declared an output schema; its result is a Job or approval_required")
	}
	for _, want := range []string{"job_events", "approve", "pull"} {
		if !contains(tool.Description, want) {
			t.Errorf("the description does not name %s: %q", want, tool.Description)
		}
	}
	raw, err := json.Marshal(tool.InputSchema)
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("delegate inputSchema: %v", err)
	}
	if schema["type"] != "object" || schema["additionalProperties"] != false {
		t.Errorf("delegate inputSchema %s", raw)
	}
	var required []string
	for _, r := range schema["required"].([]any) {
		required = append(required, r.(string))
	}
	slices.Sort(required)
	if !slices.Equal(required, []string{"target", "task"}) {
		t.Errorf("delegate required %v, want [target task]", required)
	}
	props, _ := schema["properties"].(map[string]any)
	var keys []string
	for k := range props {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if want := []string{"agent", "profile", "repo", "sessionId", "sync", "target", "task", "timeoutSec"}; !slices.Equal(keys, want) {
		t.Fatalf("delegate properties %v, want %v", keys, want)
	}
	for _, k := range keys {
		p, _ := props[k].(map[string]any)
		wantType := "string"
		if k == "timeoutSec" {
			wantType = "integer"
			if p["minimum"] != float64(1) {
				t.Errorf("timeoutSec %v carries no minimum of 1", p)
			}
		}
		if p["type"] != wantType || p["description"] == "" {
			t.Errorf("%s property %v, want a described %s", k, p, wantType)
		}
	}
	sync, _ := props["sync"].(map[string]any)
	var enum []string
	for _, e := range sync["enum"].([]any) {
		enum = append(enum, e.(string))
	}
	if !slices.Equal(enum, []string{"wip", "head", "none"}) {
		t.Errorf("sync enum %v", enum)
	}

	// Without the half the tool is neither listed nor callable.
	cs = connect(t, ctx, &fakeBackend{})
	res, err = cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range res.Tools {
		if tl.Name == ToolDelegate {
			t.Fatalf("delegate is listed over a backend without the half: %+v", tl)
		}
	}
	if _, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: ToolDelegate, Arguments: map[string]any{"target": "", "task": "x"}}); err == nil {
		t.Fatal("delegate was accepted on a face that does not list it")
	}
	// It is not among the tools every face ships.
	if slices.Contains(ToolNames, ToolDelegate) || slices.Contains(SortedToolNames, ToolDelegate) {
		t.Fatalf("delegate is listed only over the half: %v / %v", ToolNames, SortedToolNames)
	}
}

// Every argument reaches the backend field by field, under the caller's
// principal, and the Job the backend answers is the result, as
// structuredContent and as the same text, in the shape exec answers a
// running job.
func TestDelegateMapsEveryArgumentAndAnswersTheJob(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	job := wire.Job{JobID: "j-8f2", ContextID: "c-77", Target: "win11-pro", Op: wire.OpDelegate, PlanID: "p-1a2b", State: wire.JobWorking, Phase: "syncing", Principal: "local"}
	f := &fakeDelegate{job: job}
	cs := connect(t, ctx, f)
	res, obj, text := call(t, cs, ctx, ToolDelegate, map[string]any{
		"target": "win11-pro", "task": "run dotnet test and make it pass", "agent": "codex", "profile": "gateway",
		"repo": "home://src/api", "sync": "wip", "sessionId": "s-1", "timeoutSec": 900,
	})
	if res.IsError {
		t.Fatalf("delegate: %s", text)
	}
	want := DelegateRequest{Target: "win11-pro", Task: "run dotnet test and make it pass", Agent: "codex", Profile: "gateway", Repo: "home://src/api", Sync: "wip", SessionID: "s-1", TimeoutSec: 900}
	if f.req != want {
		t.Fatalf("the backend was asked %+v, want %+v", f.req, want)
	}
	if !f.principal.Owner || f.principal.Subject != "local" {
		t.Fatalf("backend saw principal %+v", f.principal)
	}
	// The result is the backend's Job, decoded as the client sees it (the
	// client re-encodes with sorted keys, so the two are compared as JSON).
	raw, _ := json.Marshal(obj)
	var got, wantJob any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("the result is not JSON: %v: %s", err, text)
	}
	jb, _ := json.Marshal(job)
	if err := json.Unmarshal(jb, &wantJob); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, wantJob) {
		t.Fatalf("the result %s, want the backend's job %s", raw, jb)
	}
	if _, ok := obj["status"]; ok {
		t.Fatalf("a working job carries a status: %s", text)
	}

	// Only target and task: every optional field is left out, and an
	// empty target is this node, as it is for exec. The fake now answers
	// its own default job, with the target it was asked for.
	f.job = wire.Job{}
	if _, obj, _ = call(t, cs, ctx, ToolDelegate, map[string]any{"target": "", "task": "go test ./..."}); f.req != (DelegateRequest{Task: "go test ./..."}) {
		t.Fatalf("the backend was asked %+v", f.req)
	}
	if string(obj["jobId"]) != `"j-d"` || string(obj["phase"]) != `"syncing"` || string(obj["target"]) != `""` {
		t.Fatalf("the default job %v", obj)
	}
}

// A bad argument is refused before the backend: the schema refuses an
// unknown field, a missing task, a sync out of the enum and a timeoutSec
// under 1; the handler refuses the same as invalid_params naming the
// field when the schema is bypassed; and none of the two runs for a
// caller without a resolved principal.
func TestDelegateRefusesBadArgumentsBeforeTheBackend(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	f := &fakeDelegate{}
	cs := connect(t, ctx, f)
	for _, bad := range []struct {
		name, needle string
		args         map[string]any
	}{
		{"sync bogus", "sync", map[string]any{"target": "", "task": "x", "sync": "bogus"}},
		{"missing task", "task", map[string]any{"target": "win11-pro"}},
		{"unknown field", "nope", map[string]any{"target": "", "task": "x", "nope": 1}},
		{"timeoutSec under 1", "timeoutSec", map[string]any{"target": "", "task": "x", "timeoutSec": 0}},
		{"timeoutSec not whole", "timeoutSec", map[string]any{"target": "", "task": "x", "timeoutSec": 1.5}},
	} {
		res, _, text := call(t, cs, ctx, ToolDelegate, bad.args)
		if !res.IsError || !contains(text, bad.needle) {
			t.Errorf("%s: isError %v, text %q", bad.name, res.IsError, text)
		}
	}
	if f.called != 0 {
		t.Fatalf("an invalid delegate reached the backend %d times", f.called)
	}
	// The handler's own refusal, for a caller that bypasses the schema.
	fl := &face{backend: f}
	for _, bad := range []struct {
		in     DelegateRequest
		reason string
	}{
		{DelegateRequest{Task: "x", Sync: "bogus"}, "sync"},
		{DelegateRequest{Task: "x", TimeoutSec: -1}, "timeoutSec"},
		{DelegateRequest{Target: "win11-pro"}, "task"},
	} {
		res, _, _ := fl.delegate(ctx, nil, bad.in)
		if !res.IsError || res.StructuredContent == nil {
			t.Fatalf("%+v was not refused: %+v", bad.in, res)
		}
		obj := structured(t, res)
		if e := errorOf(t, obj); e.Code != wire.CodeInvalidParams || e.Data.Reason != bad.reason {
			t.Errorf("%+v: %+v, want invalid_params with reason %s", bad.in, e, bad.reason)
		}
	}
	if f.called != 0 {
		t.Fatalf("an invalid delegate reached the backend %d times", f.called)
	}
	// Without a resolved principal: principal_unknown, before any of that.
	res, _, _ := fl.delegate(context.Background(), nil, DelegateRequest{Target: "", Task: "x"})
	if e := errorOf(t, structured(t, res)); !res.IsError || e.Code != wire.CodePrincipalUnknown {
		t.Fatalf("an unresolved caller was not refused: %+v", res)
	}
	if f.called != 0 {
		t.Fatalf("an unresolved caller reached the backend %d times", f.called)
	}
}

// A wire.Error from the backend is an error result carrying the same code
// and data.reason (the rule included); anything else is internal_error
// with its text kept inside, and so is a backend that answers no job.
func TestDelegateSurfacesAWireErrorWithItsCodeAndReason(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	denied := wire.Errf(wire.CodePolicyDenied, "policy_denied", "policy denied: policy.delegate")
	denied.Data.Rule = "policy.delegate"
	cs := connect(t, ctx, &fakeDelegate{err: denied})
	res, obj, text := call(t, cs, ctx, ToolDelegate, map[string]any{"target": "", "task": "x"})
	if !res.IsError || text != denied.Message {
		t.Fatalf("denial: isError %v text %q", res.IsError, text)
	}
	if e := errorOf(t, obj); e.Code != wire.CodePolicyDenied || e.Data.Reason != "policy_denied" || e.Data.Rule != "policy.delegate" || e.Message != denied.Message {
		t.Fatalf("denial %+v", e)
	}
	// Anything else is internal_error and its text stays inside.
	cs = connect(t, ctx, &fakeDelegate{err: errors.New("acp: adapter socket closed")})
	res, obj, text = call(t, cs, ctx, ToolDelegate, map[string]any{"target": "", "task": "x"})
	if text == "" || text == "acp: adapter socket closed" || !contains(text, "inside") {
		t.Fatalf("internal error leaked: %q", text)
	}
	if e := errorOf(t, obj); !res.IsError || e.Code != wire.CodeInternalError || e.Data.Reason != "internal_error" {
		t.Fatalf("internal %+v", e)
	}
	// A backend that answers no job is the daemon's fault.
	cs = connect(t, ctx, &fakeDelegate{noJob: true})
	res, obj, _ = call(t, cs, ctx, ToolDelegate, map[string]any{"target": "", "task": "x"})
	if e := errorOf(t, obj); !res.IsError || e.Code != wire.CodeInternalError || !contains(e.Message, "no job") {
		t.Fatalf("no job: %+v", e)
	}
}
