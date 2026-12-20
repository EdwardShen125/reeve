package mcpface

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// fakeBackend answers fixed values and records the principal each call saw.
// pages scripts job_events: one page per call, the last one repeating; a
// non-terminal page takes its waitMs, as a daemon's long-poll would.
type fakeBackend struct {
	principal  wire.Principal
	called     int
	exec       ExecResult
	execErr    error
	approve    wire.Job
	approveErr error
	pages      []EventsPage
	waits      []int
	outcomes   []wire.ApprovalOutcome
}

var owner = wire.Principal{Subject: "local", Kind: "local", Source: "control", Owner: true}

func (f *fakeBackend) seen(p wire.Principal) { f.principal, f.called = p, f.called+1 }

func (f *fakeBackend) Describe(_ context.Context, p wire.Principal, _ string, _ bool) (wire.Card, error) {
	f.seen(p)
	return wire.Card{Schema: wire.CardSchema, NodeID: "ed19:9c1a7f04", Name: "win11-pro", OS: "windows"}, nil
}

func (f *fakeBackend) Place(_ context.Context, p wire.Principal, _ wire.Filter, _ int) ([]Placement, error) {
	f.seen(p)
	return []Placement{{Card: wire.Card{Name: "win11-pro"}, Reason: "cpu1m 0.12"}}, nil
}

func (f *fakeBackend) Exec(_ context.Context, p wire.Principal, _ ExecRequest) (ExecResult, error) {
	f.seen(p)
	if f.execErr != nil {
		return ExecResult{}, f.execErr
	}
	if f.exec.Job == nil {
		return ExecResult{}, wire.NewError(wire.CodePolicyDenied, "policy_denied", "policy denied: commands.allow")
	}
	return f.exec, nil
}

func (f *fakeBackend) JobEvents(_ context.Context, p wire.Principal, _, _ string, _, waitMs int) (EventsPage, error) {
	f.seen(p)
	f.waits = append(f.waits, waitMs)
	if len(f.pages) == 0 {
		return EventsPage{Events: []wire.Event{}, NextCursor: "0", State: wire.JobWorking}, nil
	}
	page := f.pages[0]
	if len(f.pages) > 1 {
		f.pages = f.pages[1:]
	}
	if page.Job == nil && waitMs > 0 {
		time.Sleep(time.Duration(min(waitMs, 5)) * time.Millisecond)
	}
	return page, nil
}

func (f *fakeBackend) Approve(_ context.Context, p wire.Principal, _, _ string, o wire.ApprovalOutcome) (wire.Job, error) {
	f.seen(p)
	f.outcomes = append(f.outcomes, o)
	if f.approveErr != nil {
		return wire.Job{}, f.approveErr
	}
	return f.approve, nil
}

// connect wires a client to the face over the in-memory transport. In the
// daemon the principal rides each HTTP request's context, which is the
// context the SDK connects the per-request session with; here it is the
// connection's context, which ctx carries.
func connect(t *testing.T, ctx context.Context, b Backend) *mcp.ClientSession {
	t.Helper()
	return connectOpts(t, ctx, b, nil)
}

// connectOpts is connect with the client's options, for a test that
// receives what the face sends outside the call, progress included.
func connectOpts(t *testing.T, ctx context.Context, b Backend, clientOpts *mcp.ClientOptions) *mcp.ClientSession {
	t.Helper()
	server := New(b, "0.0.0-test")
	ct, st := mcp.NewInMemoryTransports()
	ss, err := server.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Wait() })
	client := mcp.NewClient(&mcp.Implementation{Name: "test"}, clientOpts)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func call(t *testing.T, cs *mcp.ClientSession, ctx context.Context, name string, args map[string]any) (*mcp.CallToolResult, map[string]json.RawMessage, string) {
	t.Helper()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok || len(res.Content) != 1 {
		t.Fatalf("%s: content %+v", name, res.Content)
	}
	if res.StructuredContent == nil {
		// Only the SDK's own argument validation answers without one.
		if !res.IsError {
			t.Fatalf("%s: structuredContent %T", name, res.StructuredContent)
		}
		return res, nil, text.Text
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("%s: structuredContent %T", name, res.StructuredContent)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("%s: structuredContent not an object: %v: %s", name, err, raw)
	}
	// A success carries the object as structuredContent and as the same
	// text; a failure carries the message as its text. The client re-encodes
	// the map with sorted keys, so the two are compared as JSON.
	if !res.IsError {
		var asText, asStructured any
		if err := json.Unmarshal([]byte(text.Text), &asText); err != nil {
			t.Fatalf("%s: text is not JSON: %q", name, text.Text)
		}
		if err := json.Unmarshal(raw, &asStructured); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(asText, asStructured) {
			t.Fatalf("%s: text %q is not the structured JSON %q", name, text.Text, raw)
		}
	}
	return res, obj, text.Text
}

// tools/list names the M3 tools in table order, each with the table's
// annotations and an input schema that refuses additional properties.
func TestToolsListNamesToolsWithAnnotationsAndClosedSchemas(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, &fakeBackend{})
	res, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The SDK lists tools by name; the set is what the table names.
	var names []string
	byName := map[string]*mcp.Tool{}
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
		byName[tool.Name] = tool
	}
	slices.Sort(names)
	if !slices.Equal(names, SortedToolNames) {
		t.Fatalf("tools %v, want %v", names, ToolNames)
	}
	if res.Tools[0].Name != ToolApprove {
		t.Fatalf("first tool %q", res.Tools[0].Name)
	}
	want := map[string][4]string{
		ToolDescribe:  {"true", "false", "true", "false"},
		ToolPlace:     {"true", "", "true", "false"},
		ToolExec:      {"false", "true", "false", "true"},
		ToolJobEvents: {"true", "", "false", "false"},
		ToolApprove:   {"false", "false", "false", "false"},
	}
	for name, w := range want {
		tool := byName[name]
		a := tool.Annotations
		hint := func(b *bool) string {
			if b == nil {
				return ""
			}
			if *b {
				return "true"
			}
			return "false"
		}
		if got := [4]string{boolString(a.ReadOnlyHint), hint(a.DestructiveHint), boolString(a.IdempotentHint), hint(a.OpenWorldHint)}; got != w {
			t.Errorf("%s annotations %v, want %v", name, got, w)
		}
		var schema map[string]any
		raw, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatalf("%s inputSchema: %v", name, err)
		}
		if schema["type"] != "object" {
			t.Errorf("%s inputSchema.type %v", name, schema["type"])
		}
		if extra, ok := schema["additionalProperties"]; !ok || extra != false {
			t.Errorf("%s inputSchema.additionalProperties is %v (present %v), want false: %s", name, extra, ok, raw)
		}
		if tool.Description == "" {
			t.Errorf("%s has no description", name)
		}
	}
	// Required keys follow the table.
	var execSchema map[string]any
	if err := json.Unmarshal(func() []byte { b, _ := json.Marshal(byName[ToolExec].InputSchema); return b }(), &execSchema); err != nil {
		t.Fatal(err)
	}
	if req, _ := execSchema["required"].([]any); len(req) != 2 || req[0] != "target" || req[1] != "cmd" {
		t.Errorf("exec required %v", req)
	}
	if byName[ToolExec].OutputSchema != nil {
		t.Error("exec declared an output schema; its result is a Job or approval_required")
	}
}

func boolString(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// An exec that paused returns approval_required with the jobId and the whole
// ACP-shaped request (subject and options), as structuredContent and as the
// same text.
func TestExecPausedReturnsApprovalRequiredWithTheWholeRequest(t *testing.T) {
	req := wire.ApprovalRequest{
		RequestID: "q-3", Kind: "command", PlanID: "p-1a2b", Title: "dotnet tool restore",
		Description: "Run this command in home://src/api",
		Subject:     json.RawMessage(`{"kind":"command","command":"dotnet tool restore","cwd":"home://src/api"}`),
		Options: []wire.ApprovalOption{
			{OptionID: "allow-once", Name: "Allow once", Kind: wire.ApprovalKindAllowOnce},
			{OptionID: "reject-once", Name: "Reject", Kind: wire.ApprovalKindRejectOnce},
		},
	}
	job := wire.Job{JobID: "j-8f2", State: wire.JobAuthRequired, Op: "exec", Target: "win11-pro"}
	b := &fakeBackend{exec: ExecResult{Job: &job, Approval: &req}}
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, b)

	res, obj, text := call(t, cs, ctx, ToolExec, map[string]any{"target": "win11-pro", "cmd": "dotnet tool restore", "cwd": "home://src/api"})
	if res.IsError {
		t.Fatalf("isError with text %s", text)
	}
	if string(obj["status"]) != `"approval_required"` || string(obj["jobId"]) != `"j-8f2"` {
		t.Fatalf("shape %s", text)
	}
	var got wire.ApprovalRequest
	if err := json.Unmarshal(obj["request"], &got); err != nil {
		t.Fatal(err)
	}
	if got.RequestID != "q-3" || got.PlanID != "p-1a2b" || len(got.Options) != 2 || got.Options[1].Kind != wire.ApprovalKindRejectOnce {
		t.Fatalf("request %+v", got)
	}
	var subject map[string]any
	if err := json.Unmarshal(got.Subject, &subject); err != nil || subject["command"] != "dotnet tool restore" || subject["cwd"] != "home://src/api" {
		t.Fatalf("subject %s", got.Subject)
	}
	if !b.principal.Owner || b.principal.Subject != "local" {
		t.Fatalf("backend saw principal %+v", b.principal)
	}
	// The running shape is the Job itself; waitMs 0 is the two-step form.
	b.exec = ExecResult{Job: &wire.Job{JobID: "j-1", State: wire.JobSubmitted}}
	_, obj, _ = call(t, cs, ctx, ToolExec, map[string]any{"target": "", "cmd": "go test", "waitMs": 0})
	if string(obj["jobId"]) != `"j-1"` || b.called != 2 {
		t.Fatalf("running shape %s after %d calls", obj["jobId"], b.called)
	}
	if _, ok := obj["status"]; ok {
		t.Fatalf("a running job carries a status: %s", obj["status"])
	}
}

// A short command is one call: by default exec waits for the terminal
// state and returns the Job with its result — the exit code and the
// output tails are on the record, not only on the terminal event — so no
// second round trip to job_events is needed.
func TestExecWaitsForTheTerminalStateAndReturnsTheResult(t *testing.T) {
	ec := 0
	done := wire.Job{JobID: "j-1", State: wire.JobCompleted, Result: &wire.JobResult{ExitCode: &ec, StdoutTail: "go version go1.26.12\n"}}
	b := &fakeBackend{
		exec: ExecResult{Job: &wire.Job{JobID: "j-1", State: wire.JobSubmitted}},
		pages: []EventsPage{
			{Events: []wire.Event{}, NextCursor: "2", State: wire.JobWorking},
			{Events: []wire.Event{}, NextCursor: "5", State: wire.JobCompleted, Job: &done},
		},
	}
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, b)
	_, obj, text := call(t, cs, ctx, ToolExec, map[string]any{"target": "", "cmd": "go version"})
	if string(obj["jobId"]) != `"j-1"` || string(obj["state"]) != `"completed"` {
		t.Fatalf("shape %s", text)
	}
	var r wire.JobResult
	if err := json.Unmarshal(obj["result"], &r); err != nil || r.ExitCode == nil || *r.ExitCode != 0 || r.StdoutTail != "go version go1.26.12\n" {
		t.Fatalf("result %s (%v)", obj["result"], err)
	}
	if len(b.waits) != 2 || b.waits[0] > maxWaitChunkMs || b.waits[1] > maxWaitChunkMs {
		t.Fatalf("the wait was cut into %v ms rounds", b.waits)
	}
}

// At the deadline a job still running comes back as it is — working,
// with its id — and never as an error or an invented result.
func TestExecAtTheDeadlineReturnsTheJobStillWorking(t *testing.T) {
	b := &fakeBackend{exec: ExecResult{Job: &wire.Job{JobID: "j-1", State: wire.JobWorking}}}
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, b)
	start := time.Now()
	res, obj, text := call(t, cs, ctx, ToolExec, map[string]any{"target": "", "cmd": "go test ./...", "waitMs": 20})
	if res.IsError || string(obj["state"]) != `"working"` || string(obj["jobId"]) != `"j-1"` {
		t.Fatalf("shape %s", text)
	}
	if _, ok := obj["result"]; ok {
		t.Fatalf("a working job carries a result: %s", text)
	}
	if d := time.Since(start); d > 2*time.Second || b.called < 2 {
		t.Fatalf("returned after %v over %d calls", d, b.called)
	}
}

// A wire.Error from the backend is a tool result with isError:true, the
// message as text, and the code, message and data (the rule included) as
// structuredContent.
func TestAWireErrorIsAnErrorResultCarryingCodeAndRule(t *testing.T) {
	e := wire.Errf(wire.CodeApprovalOutcomeInvalid, "approval_outcome_invalid", "option %q was not offered for request %q", "allow-all", "q-3")
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, &fakeBackend{approveErr: e})
	res, obj, text := call(t, cs, ctx, ToolApprove, map[string]any{"jobId": "j-8f2", "requestId": "q-3", "optionId": "allow-all"})
	if !res.IsError {
		t.Fatal("not an error result")
	}
	if text != e.Message {
		t.Fatalf("text %q, want the message %q", text, e.Message)
	}
	var env struct {
		Error *wire.Error `json:"error"`
	}
	if err := json.Unmarshal(obj["error"], &env.Error); err != nil {
		t.Fatal(err)
	}
	if env.Error.Code != wire.CodeApprovalOutcomeInvalid || env.Error.Data.Reason != "approval_outcome_invalid" || env.Error.Message != e.Message {
		t.Fatalf("error %+v", env.Error)
	}
	// A policy denial carries the rule.
	denied := wire.NewError(wire.CodePolicyDenied, "policy_denied", "policy denied: commands.allow")
	denied.Data.Rule, denied.Data.Detail = "commands.allow", "go test is not in commands.allow"
	cs = connect(t, ctx, &fakeBackend{execErr: denied})
	_, obj, text = call(t, cs, ctx, ToolExec, map[string]any{"target": "", "cmd": "curl evil"})
	if text != denied.Message {
		t.Fatalf("denial text %q", text)
	}
	if err := json.Unmarshal(obj["error"], &env.Error); err != nil {
		t.Fatal(err)
	}
	if env.Error.Code != wire.CodePolicyDenied || env.Error.Data.Rule != "commands.allow" || env.Error.Data.Detail != denied.Data.Detail {
		t.Fatalf("denial %+v", env.Error)
	}
	// Anything else is internal_error and its text stays inside.
	cs = connect(t, ctx, &fakeBackend{approveErr: errors.New("bolt: /Users/x/state.db locked")})
	_, obj, text = call(t, cs, ctx, ToolApprove, map[string]any{"jobId": "j", "requestId": "q", "optionId": "reject-once"})
	if text == "" || text == "bolt: /Users/x/state.db locked" || !contains(text, "inside") {
		t.Fatalf("internal error leaked: %q", text)
	}
	if err := json.Unmarshal(obj["error"], &env.Error); err != nil {
		t.Fatal(err)
	}
	if env.Error.Code != wire.CodeInternalError || env.Error.Data.Reason != "internal_error" {
		t.Fatalf("internal %+v", env.Error)
	}
}

// Without a resolved principal every tool answers principal_unknown and the
// backend is never called: resolution never falls through to allow.
func TestUnresolvedCallerIsPrincipalUnknownOnEveryTool(t *testing.T) {
	b := &fakeBackend{}
	cs := connect(t, WithPrincipal(context.Background(), wire.Principal{}, false), b)
	bare := connect(t, context.Background(), b)
	args := map[string]map[string]any{
		ToolApprove:   {"jobId": "j", "requestId": "q", "optionId": "reject-once"},
		ToolDescribe:  {},
		ToolExec:      {"target": "", "cmd": "x"},
		ToolFetch:     {"target": "", "url": "https://example.com/x", "dest": "home://x", "sha256": "sha256:ee"},
		ToolJobEvents: {"jobId": "j"},
		ToolPlace:     {"filter": wire.Filter{All: []wire.Condition{}}},
		ToolPull:      {"target": "", "jobId": "j", "glob": "**/*", "dest": "home://x"},
		ToolPush:      {"target": "", "src": "/tmp/x"},
	}
	for _, name := range SortedToolNames {
		res, obj, text := call(t, cs, context.Background(), name, args[name])
		if !res.IsError || !contains(text, "principal_unknown") && !contains(text, "no identity") {
			t.Fatalf("%s: isError %v text %q", name, res.IsError, text)
		}
		var env struct {
			Error *wire.Error `json:"error"`
		}
		if err := json.Unmarshal(obj["error"], &env.Error); err != nil {
			t.Fatal(err)
		}
		if env.Error.Code != wire.CodePrincipalUnknown || env.Error.Data.Reason != "principal_unknown" {
			t.Fatalf("%s: %+v", name, env.Error)
		}
		// And with no principal on the context at all.
		res, _, _ = call(t, bare, context.Background(), name, args[name])
		if !res.IsError {
			t.Fatalf("%s without a principal was not refused", name)
		}
	}
	if b.called != 0 {
		t.Fatalf("the backend was called %d times by %+v", b.called, b.principal)
	}
}

// The input schema refuses an unknown key before the handler runs.
func TestUnknownArgumentIsRefusedByTheSchema(t *testing.T) {
	b := &fakeBackend{}
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, b)
	res, _, text := call(t, cs, ctx, ToolDescribe, map[string]any{"target": "x", "nope": 1})
	if !res.IsError || !contains(text, "validating") {
		t.Fatalf("isError %v text %q", res.IsError, text)
	}
	if b.called != 0 {
		t.Fatal("the handler ran for an invalid input")
	}
}

// job_events answers {events, nextCursor, state, job?} with a decimal
// cursor, and the daemon's job once terminal.
func TestJobEventsShape(t *testing.T) {
	b := &fakeBackend{}
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, b)
	_, obj, text := call(t, cs, ctx, ToolJobEvents, map[string]any{"jobId": "j-8f2", "cursor": "18", "limit": 10, "waitMs": 0})
	if string(obj["nextCursor"]) != `"0"` || string(obj["state"]) != `"working"` || string(obj["events"]) != `[]` {
		t.Fatalf("shape %s", text)
	}
	if _, ok := obj["job"]; ok {
		t.Fatalf("a working job carries job: %s", text)
	}
	if b.called != 1 {
		t.Fatalf("waitMs 0 made %d rounds", b.called)
	}
}

// Without waitMs, job_events waits for the terminal state — up to its
// default — and returns every event since the cursor in one page with the
// job, so a polling client's last round is its only round.
func TestJobEventsWaitsForTheTerminalStateByDefault(t *testing.T) {
	e1 := wire.Event{Seq: 1, Kind: wire.EvJobPhase}
	e2 := wire.Event{Seq: 2, Kind: wire.EvLogLine}
	e3 := wire.Event{Seq: 3, Kind: wire.EvJobPhase}
	done := wire.Job{JobID: "j-1", State: wire.JobFailed}
	b := &fakeBackend{pages: []EventsPage{
		{Events: []wire.Event{e1}, NextCursor: "1", State: wire.JobWorking},
		{Events: []wire.Event{e2}, NextCursor: "2", State: wire.JobWorking},
		{Events: []wire.Event{e3}, NextCursor: "3", State: wire.JobFailed, Job: &done},
	}}
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, b)
	_, _, text := call(t, cs, ctx, ToolJobEvents, map[string]any{"jobId": "j-1", "limit": 10})
	var page struct {
		Events     []wire.Event `json:"events"`
		NextCursor string       `json:"nextCursor"`
		State      string       `json:"state"`
		Job        *wire.Job    `json:"job"`
	}
	if err := json.Unmarshal([]byte(text), &page); err != nil || len(page.Events) != 3 || page.NextCursor != "3" || page.State != wire.JobFailed || page.Job == nil || page.Job.State != wire.JobFailed {
		t.Fatalf("page %s (%v)", text, err)
	}
	if len(b.waits) != 3 {
		t.Fatalf("rounds %v", b.waits)
	}
}

// A waitMs given is one long-poll round, as before: the page the backend
// answered, however few events it holds.
func TestJobEventsWithWaitMsIsOneRound(t *testing.T) {
	e1 := wire.Event{Seq: 1, Kind: wire.EvJobPhase}
	b := &fakeBackend{pages: []EventsPage{{Events: []wire.Event{e1}, NextCursor: "1", State: wire.JobWorking}}}
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, b)
	_, obj, _ := call(t, cs, ctx, ToolJobEvents, map[string]any{"jobId": "j-1", "waitMs": 5000})
	if string(obj["state"]) != `"working"` || b.called != 1 || b.waits[0] != 5000 {
		t.Fatalf("rounds %d waits %v state %s", b.called, b.waits, obj["state"])
	}
}

// A full page ends the wait before the terminal state does: the limit is
// the limit, and the next cursor is where the client continues.
func TestJobEventsStopsAtTheLimit(t *testing.T) {
	e1 := wire.Event{Seq: 1, Kind: wire.EvJobPhase}
	e2 := wire.Event{Seq: 2, Kind: wire.EvLogLine}
	b := &fakeBackend{pages: []EventsPage{
		{Events: []wire.Event{e1}, NextCursor: "1", State: wire.JobWorking},
		{Events: []wire.Event{e2}, NextCursor: "2", State: wire.JobWorking},
	}}
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, b)
	_, obj, _ := call(t, cs, ctx, ToolJobEvents, map[string]any{"jobId": "j-1", "limit": 2})
	if string(obj["events"]) == "" || b.called != 2 || string(obj["nextCursor"]) != `"2"` {
		t.Fatalf("rounds %d cursor %s", b.called, obj["nextCursor"])
	}
}

// approve takes the chosen option's id and sends it as a selected
// outcome; the two-level outcome object is gone from the schema.
func TestApproveTakesAnOptionIdAndSendsItSelected(t *testing.T) {
	b := &fakeBackend{approve: wire.Job{JobID: "j-8f2", State: wire.JobWorking}}
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, b)
	_, obj, text := call(t, cs, ctx, ToolApprove, map[string]any{"jobId": "j-8f2", "requestId": "q-3", "optionId": "allow-once"})
	if len(b.outcomes) != 1 || b.outcomes[0].Outcome != wire.ApprovalSelected || b.outcomes[0].OptionID != "allow-once" {
		t.Fatalf("outcomes %+v", b.outcomes)
	}
	if string(obj["jobId"]) != `"j-8f2"` {
		t.Fatalf("shape %s", text)
	}
	res, _, _ := call(t, cs, ctx, ToolApprove, map[string]any{"jobId": "j-8f2", "requestId": "q-3", "outcome": map[string]any{"outcome": "selected", "optionId": "allow-once"}})
	if !res.IsError || len(b.outcomes) != 1 {
		t.Fatalf("the outcome object reached the backend: %+v", b.outcomes)
	}
	res, _, _ = call(t, cs, ctx, ToolApprove, map[string]any{"jobId": "j-8f2", "requestId": "q-3"})
	if !res.IsError || len(b.outcomes) != 1 {
		t.Fatalf("an approve without an option reached the backend: %+v", b.outcomes)
	}
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }
