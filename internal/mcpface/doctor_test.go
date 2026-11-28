package mcpface

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// fake87Base is the base Backend under the section 8.7 fakes: it records
// the principal of every call and answers a fixed events page.
type fake87Base struct {
	principal wire.Principal
	called    int
	page      EventsPage
	eventsErr error
}

func (f *fake87Base) seen(p wire.Principal) { f.principal, f.called = p, f.called+1 }

func (f *fake87Base) Describe(_ context.Context, p wire.Principal, _ string, _ bool) (wire.Card, error) {
	f.seen(p)
	return wire.Card{Schema: wire.CardSchema, NodeID: "ed19:9c1a7f04", Name: "testbox"}, nil
}

func (f *fake87Base) Place(_ context.Context, p wire.Principal, _ wire.Filter, _ int) ([]Placement, error) {
	f.seen(p)
	return nil, nil
}

func (f *fake87Base) Exec(_ context.Context, p wire.Principal, _ ExecRequest) (ExecResult, error) {
	f.seen(p)
	return ExecResult{}, wire.NewError(wire.CodePolicyDenied, "policy_denied", "never through exec")
}

func (f *fake87Base) JobEvents(_ context.Context, p wire.Principal, _, _ string, _, _ int) (EventsPage, error) {
	f.seen(p)
	if f.eventsErr != nil {
		return EventsPage{}, f.eventsErr
	}
	return f.page, nil
}

func (f *fake87Base) Approve(_ context.Context, p wire.Principal, _, _ string, _ wire.ApprovalOutcome) (wire.Job, error) {
	f.seen(p)
	return wire.Job{}, nil
}

// fakeDoctor is the doctor half over the base.
type fakeDoctor struct {
	*fake87Base
	target    string
	findings  []Finding
	doctorErr error
}

func (f *fakeDoctor) Doctor(_ context.Context, p wire.Principal, target string) ([]Finding, error) {
	f.seen(p)
	f.target = target
	return f.findings, f.doctorErr
}

// fakeSetup is the setup half over the base.
type fakeSetup struct {
	*fake87Base
	setupTarget, agent string
	plan               *wire.Plan
	setupErr           error
}

func (f *fakeSetup) SetupPrepare(_ context.Context, p wire.Principal, target, agent string) (*wire.Plan, error) {
	f.seen(p)
	f.setupTarget, f.agent = target, agent
	return f.plan, f.setupErr
}

// fakeRunner is the PlanRunner half over the base.
type fakeRunner struct {
	*fake87Base
	runTarget string
	plan      wire.Plan
	runs      int
	res       ExecResult
	runErr    error
}

func (f *fakeRunner) RunPlan(_ context.Context, p wire.Principal, target string, plan wire.Plan) (ExecResult, error) {
	f.seen(p)
	f.runTarget, f.plan, f.runs = target, plan, f.runs+1
	return f.res, f.runErr
}

// fakeLogin is the login half over the base.
type fakeLogin struct {
	*fake87Base
	loginTarget, agent string
	job                *wire.Job
	loginErr           error
}

func (f *fakeLogin) AgentLogin(_ context.Context, p wire.Principal, target, agent string) (*wire.Job, error) {
	f.seen(p)
	f.loginTarget, f.agent = target, agent
	return f.job, f.loginErr
}

// section87 is a Backend with the three halves and the runner over one base.
type section87 struct {
	*fake87Base
	*fakeDoctor
	*fakeSetup
	*fakeRunner
	*fakeLogin
}

func newSection87() *section87 {
	base := &fake87Base{}
	return &section87{base, &fakeDoctor{fake87Base: base}, &fakeSetup{fake87Base: base}, &fakeRunner{fake87Base: base}, &fakeLogin{fake87Base: base}}
}

// serves is a Backend over another with a word on what it serves.
type serves struct {
	Backend
	DoctorBackend
	SetupBackend
	PlanRunner
	LoginBackend
	not []string
}

func (s serves) Serves(tool string) bool { return !slices.Contains(s.not, tool) }

// callRaw is call for a result with any number of text contents.
func callRaw(t *testing.T, cs *mcp.ClientSession, ctx context.Context, name string, args map[string]any) (*mcp.CallToolResult, []string) {
	t.Helper()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var texts []string
	for _, c := range res.Content {
		text, ok := c.(*mcp.TextContent)
		if !ok {
			t.Fatalf("%s: content %T", name, c)
		}
		texts = append(texts, text.Text)
	}
	if len(texts) == 0 {
		t.Fatalf("%s: no text content", name)
	}
	return res, texts
}

var section87Tools = []string{ToolDoctor, ToolSetup, ToolAgentLogin}

// toAnySlice is a decoded JSON array as the slice it is.
func toAnySlice(v any) []any {
	out, _ := v.([]any)
	return out
}

// Each tool is listed only over a backend with its own half (setup needs
// the runner too), with the table's annotations, required keys and a
// closed schema; a backend whose daemon says it does not serve a tool
// does not list it, whatever halves it has.
func TestSection87ToolsAreListedOnlyOverABackendWithTheirHalf(t *testing.T) {
	for _, name := range section87Tools {
		if listed(t, &fake87Base{}, name) {
			t.Errorf("%s is listed over a backend without the half", name)
		}
		if slices.Contains(ToolNames, name) || slices.Contains(SortedToolNames, name) {
			t.Errorf("%s is in the always-listed names", name)
		}
	}
	if !listed(t, &fakeDoctor{}, ToolDoctor) || listed(t, &fakeDoctor{}, ToolSetup) || listed(t, &fakeDoctor{}, ToolAgentLogin) {
		t.Error("doctor is not gated on its own half")
	}
	if !listed(t, &fakeLogin{}, ToolAgentLogin) || listed(t, &fakeLogin{}, ToolDoctor) {
		t.Error("agent_login is not gated on its own half")
	}
	if listed(t, &fakeSetup{}, ToolSetup) || listed(t, &fakeRunner{}, ToolSetup) {
		t.Error("setup is listed without both its prepare and its runner")
	}
	both := struct {
		*fake87Base
		*fakeSetup
		*fakeRunner
	}{&fake87Base{}, &fakeSetup{fake87Base: &fake87Base{}}, &fakeRunner{fake87Base: &fake87Base{}}}
	if !listed(t, both, ToolSetup) {
		t.Error("setup is not listed over a backend with both halves")
	}

	f := newSection87()
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, f)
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
		types   map[string]string
		note    string
	}
	wants := map[string]want{
		ToolDoctor: {
			hints: [4]string{"true", "false", "true", "false"},
			props: []string{"target"},
			types: map[string]string{"target": "string"},
			note:  "fix",
		},
		ToolSetup: {
			hints:   [4]string{"false", "true", "false", "true"},
			props:   []string{"agent", "target"},
			require: []string{"agent", "target"},
			types:   map[string]string{"target": "string", "agent": "string"},
			note:    "approve",
		},
		ToolAgentLogin: {
			hints:   [4]string{"false", "false", "false", "true"},
			props:   []string{"agent", "target"},
			require: []string{"agent", "target"},
			types:   map[string]string{"target": "string", "agent": "string"},
			note:    "URL",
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
		if !strings.Contains(tool.Description, w.note) {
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
		for k, typ := range w.types {
			p, _ := props[k].(map[string]any)
			if p["type"] != typ || p["description"] == "" {
				t.Errorf("%s.%s property %v, want a described %s", name, k, p, typ)
			}
		}
	}
	if e, _ := byName[ToolSetup].InputSchema.(map[string]any)["properties"].(map[string]any)["agent"].(map[string]any); !slices.Equal(toAnySlice(e["enum"]), []any{"codex", "claude"}) {
		t.Errorf("setup.agent enum %v", e)
	}

	// The daemon's word: every half present, one tool not served.
	all := newSection87()
	for name := range wants {
		if !listed(t, serves{all, all.fakeDoctor, all.fakeSetup, all.fakeRunner, all.fakeLogin, []string{name}}, name) {
			continue
		}
		t.Errorf("%s is listed though the daemon does not serve it", name)
	}
	if !listed(t, serves{all, all.fakeDoctor, all.fakeSetup, all.fakeRunner, all.fakeLogin, nil}, ToolSetup) {
		t.Error("setup is not listed when everything is served")
	}
}

// doctor answers {findings:[...]} with the fix only when there is one,
// the target as sent, an empty list for a nil one, and the daemon's
// error with its code and reason.
func TestDoctorAnswersTheFindings(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	f := &fakeDoctor{fake87Base: &fake87Base{}, findings: []Finding{
		{Subject: "codex", State: "missing", Fix: "brew install --cask codex"},
		{Subject: "network", State: "no tls"},
	}}
	cs := connect(t, ctx, f)
	_, obj, text := call(t, cs, ctx, ToolDoctor, map[string]any{})
	var got []Finding
	if err := json.Unmarshal(obj["findings"], &got); err != nil || len(got) != 2 || got[0] != f.findings[0] || got[1] != f.findings[1] {
		t.Fatalf("findings %s: %v", text, err)
	}
	if !contains(text, `{"subject":"network","state":"no tls"}`) {
		t.Fatalf("a finding without a fix carries one: %s", text)
	}
	if f.target != "" || f.principal.Subject != "local" {
		t.Fatalf("backend asked target %q for %+v", f.target, f.principal)
	}
	if _, obj, _ = call(t, cs, ctx, ToolDoctor, map[string]any{"target": "mac-studio"}); f.target != "mac-studio" || obj["findings"] == nil {
		t.Fatalf("target %q, answer %v", f.target, obj)
	}
	f.findings = nil
	if _, obj, _ = call(t, cs, ctx, ToolDoctor, map[string]any{}); string(obj["findings"]) != `[]` {
		t.Fatalf("a nil list is %s, want []", obj["findings"])
	}
	denied := wire.NewError(wire.CodeTargetUnavailable, "target_unavailable", `unknown target "nowhere"`)
	f.doctorErr = denied
	if res, obj, text := call(t, cs, ctx, ToolDoctor, map[string]any{"target": "nowhere"}); !res.IsError || text != denied.Message || errorOf(t, obj).Code != wire.CodeTargetUnavailable {
		t.Fatalf("the daemon's error: %+v %q", obj, text)
	}
	res, _, text := call(t, cs, ctx, ToolDoctor, map[string]any{"nope": 1})
	if !res.IsError || !contains(text, "validating") {
		t.Fatalf("an unknown key was not refused by the schema: %v %q", res.IsError, text)
	}
	// Without the half: not_shipped; without a principal: principal_unknown.
	fl := &face{backend: &fake87Base{}}
	if res, _, _ = fl.doctor(ctx, nil, DoctorRequest{}); errorOf(t, structured(t, res)).Code != wire.CodeMethodNotFound {
		t.Fatal("doctor ran without the half")
	}
	fl = &face{backend: f}
	if res, _, _ = fl.doctor(context.Background(), nil, DoctorRequest{}); errorOf(t, structured(t, res)).Code != wire.CodePrincipalUnknown {
		t.Fatal("doctor ran for an unresolved caller")
	}
}

var installPlan = wire.Plan{PlanID: "p-inst", Hash: "sha256:9f2c", Op: wire.OpExec, Target: "testbox", Exec: &wire.ExecPlan{Cmd: "brew install --cask codex", TimeoutSec: 600, Egress: true}, NeedsApproval: true, ApprovalKinds: []string{"install"}}

var installRequest = wire.ApprovalRequest{
	RequestID: "q-inst", Kind: "install", PlanID: "p-inst", Title: "Install Codex",
	Subject: json.RawMessage(`{"kind":"command","command":"brew install --cask codex"}`),
	Options: []wire.ApprovalOption{{OptionID: "allow-once", Name: "Allow once", Kind: wire.ApprovalKindAllowOnce}, {OptionID: "reject-once", Name: "Reject", Kind: wire.ApprovalKindRejectOnce}},
}

// setup prepares the install plan, runs that very plan through the
// runner, and answers approval_required with the whole plan and the
// request when the job paused, else the Job; nothing goes through Exec.
func TestSetupPreparesRunsThePlanAndAnswersApprovalRequiredOrTheJob(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	f := newSection87()
	f.fakeSetup.plan, f.res = &installPlan, ExecResult{Job: &wire.Job{JobID: "j-inst", Op: wire.OpSetup, State: wire.JobAuthRequired, PlanID: "p-inst"}, Approval: &installRequest}
	cs := connect(t, ctx, f)
	res, obj, text := call(t, cs, ctx, ToolSetup, map[string]any{"target": "testbox", "agent": "codex"})
	if res.IsError {
		t.Fatalf("setup: %s", text)
	}
	if string(obj["status"]) != `"approval_required"` || string(obj["jobId"]) != `"j-inst"` {
		t.Fatalf("shape %s", text)
	}
	var got struct {
		Plan    wire.Plan            `json:"plan"`
		Request wire.ApprovalRequest `json:"request"`
	}
	if err := json.Unmarshal([]byte(text), &got); err != nil {
		t.Fatal(err)
	}
	if got.Plan.PlanID != "p-inst" || got.Plan.Exec == nil || got.Plan.Exec.Cmd != "brew install --cask codex" || !got.Plan.NeedsApproval || got.Request.RequestID != "q-inst" || got.Request.Kind != "install" || len(got.Request.Options) != 2 {
		t.Fatalf("plan %+v request %+v", got.Plan, got.Request)
	}
	if f.fakeSetup.agent != "codex" || f.setupTarget != "testbox" || f.runs != 1 || f.fakeRunner.plan.PlanID != "p-inst" || f.runTarget != "testbox" {
		t.Fatalf("prepare %+v, run %+v", f.fakeSetup, f.fakeRunner)
	}
	if !f.principal.Owner {
		t.Fatalf("backend saw principal %+v", f.principal)
	}
	// Without a pending request the Job itself is the answer.
	f.res = ExecResult{Job: &wire.Job{JobID: "j-inst", Op: wire.OpSetup, State: wire.JobWorking, Phase: "running"}}
	if _, obj, _ = call(t, cs, ctx, ToolSetup, map[string]any{"target": "", "agent": "claude"}); string(obj["jobId"]) != `"j-inst"` || string(obj["state"]) != `"working"` {
		t.Fatalf("running shape %v", obj)
	} else if _, ok := obj["status"]; ok {
		t.Fatalf("a running job carries a status: %v", obj)
	}
	if f.runs != 2 || f.setupTarget != "" || f.runTarget != "" {
		t.Fatalf("the target did not reach both halves: %q %q", f.setupTarget, f.runTarget)
	}
	// The arguments are refused before the backend, and by the handler.
	before := f.called
	for _, bad := range []struct {
		args   map[string]any
		needle string
	}{
		{map[string]any{"target": "", "agent": "gemini"}, "agent"},
		{map[string]any{"agent": "codex"}, "target"},
		{map[string]any{"target": "", "agent": 1}, "agent"},
		{map[string]any{"target": "", "agent": "codex", "nope": 1}, "nope"},
	} {
		res, _, text := call(t, cs, ctx, ToolSetup, bad.args)
		if !res.IsError || !contains(text, bad.needle) {
			t.Errorf("%v: isError %v text %q", bad.args, res.IsError, text)
		}
	}
	if f.called != before {
		t.Fatal("an invalid call reached the backend")
	}
	fl := &face{backend: f}
	if r := r0(fl.setup(ctx, nil, SetupRequest{Agent: ""})); errorOf(t, structured(t, r)).Data.Reason != "agent" {
		t.Fatal("an empty agent was not refused")
	}
	if r := r0(fl.setup(context.Background(), nil, SetupRequest{Agent: "codex"})); errorOf(t, structured(t, r)).Code != wire.CodePrincipalUnknown {
		t.Fatal("setup ran for an unresolved caller")
	}
	if r := r0(fl.setup(ctx, nil, SetupRequest{Agent: "codex"})); r.IsError || f.runs != 3 {
		t.Fatalf("a direct call did not run the plan: %+v", r)
	}
	// Errors: prepare's as they are, no plan or no job the daemon's fault,
	// the runner's error as it is, and without the runner not_shipped.
	unknown := wire.NewError(wire.CodeInvalidParams, "agent", `unknown agent "codex" on this platform`)
	f.setupErr = unknown
	if _, obj, text = call(t, cs, ctx, ToolSetup, map[string]any{"target": "", "agent": "codex"}); text != unknown.Message || errorOf(t, obj).Data.Reason != "agent" || f.runs != 3 {
		t.Fatalf("unknown agent: %q %v", text, obj)
	}
	f.setupErr = errors.New("bolt: locked")
	if _, obj, text = call(t, cs, ctx, ToolSetup, map[string]any{"target": "", "agent": "codex"}); text == "bolt: locked" || errorOf(t, obj).Code != wire.CodeInternalError {
		t.Fatalf("an internal error leaked: %q", text)
	}
	f.setupErr, f.fakeSetup.plan = nil, nil
	if _, obj, _ = call(t, cs, ctx, ToolSetup, map[string]any{"target": "", "agent": "codex"}); !contains(errorOf(t, obj).Message, "no plan") {
		t.Fatalf("no plan: %v", obj)
	}
	f.fakeSetup.plan, f.res = &installPlan, ExecResult{Job: &wire.Job{JobID: "j-inst", State: wire.JobWorking}}
	if _, obj, _ = call(t, cs, ctx, ToolSetup, map[string]any{"target": "", "agent": "codex"}); string(obj["jobId"]) != `"j-inst"` {
		t.Fatalf("the plan was not run again: %v", obj)
	}
	f.runErr = wire.NewError(wire.CodePolicyDenied, "policy_denied", "policy denied: commands.allow")
	if _, obj, _ = call(t, cs, ctx, ToolSetup, map[string]any{"target": "", "agent": "codex"}); errorOf(t, obj).Code != wire.CodePolicyDenied {
		t.Fatalf("the runner's error: %v", obj)
	}
	f.runErr, f.res = nil, ExecResult{}
	if _, obj, _ = call(t, cs, ctx, ToolSetup, map[string]any{"target": "", "agent": "codex"}); !contains(errorOf(t, obj).Message, "no job") {
		t.Fatalf("no job: %v", obj)
	}
	noRunner := struct {
		*fake87Base
		*fakeSetup
	}{f.fake87Base, f.fakeSetup}
	if r := r0((&face{backend: noRunner}).setup(ctx, nil, SetupRequest{Agent: "codex"})); errorOf(t, structured(t, r)).Code != wire.CodeMethodNotFound {
		t.Fatal("setup ran without the runner")
	}
}

func authEvent(seq uint64, payload string) wire.Event {
	return wire.Event{Seq: seq, Kind: wire.EvAuthRequired, Payload: []byte(payload)}
}

// agent_login answers the Job, and when it is auth-required its text
// carries the URL and the code of the latest auth.required event, read
// off the job's events once; a job in any other state, or events that
// cannot be read, answer the Job alone.
func TestAgentLoginAnswersTheJobAndTheURLAndCode(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	f := newSection87()
	f.job = &wire.Job{JobID: "j-login", Op: wire.OpLogin, State: wire.JobAuthRequired, Target: "testbox"}
	f.page = EventsPage{State: wire.JobAuthRequired, Events: []wire.Event{
		{Seq: 1, Kind: wire.EvJobPhase, Payload: []byte(`{"phase":"running"}`)},
		authEvent(2, `{"agent":"codex","url":"https://example.invalid/old","code":"OLD-0000"}`),
		{Seq: 3, Kind: wire.EvLogLine, Payload: []byte(`{"line":"codex login --device-auth"}`)},
		authEvent(4, `{"agent":"codex","url":"https://github.com/login/device","code":"ABCD-1234","prompt":"You are logging in to Codex.","expiresInSec":900}`),
	}}
	cs := connect(t, ctx, f)
	res, texts := callRaw(t, cs, ctx, ToolAgentLogin, map[string]any{"target": "testbox", "agent": "codex"})
	if res.IsError || len(texts) != 2 {
		t.Fatalf("isError %v, %d texts: %q", res.IsError, len(texts), texts)
	}
	var job wire.Job
	if err := json.Unmarshal([]byte(texts[0]), &job); err != nil || job.JobID != "j-login" || job.State != wire.JobAuthRequired {
		t.Fatalf("the first text is not the Job: %q (%v)", texts[0], err)
	}
	if structured(t, res)["jobId"] == nil || string(structured(t, res)["jobId"]) != `"j-login"` {
		t.Fatalf("structuredContent %v", res.StructuredContent)
	}
	for _, want := range []string{"https://github.com/login/device", "ABCD-1234", "900s", "You are logging in to Codex."} {
		if !contains(texts[1], want) {
			t.Errorf("the login line lacks %q: %q", want, texts[1])
		}
	}
	if contains(texts[1], "example.invalid") || contains(texts[1], "OLD-0000") {
		t.Errorf("an older auth.required event won: %q", texts[1])
	}
	if f.fakeLogin.agent != "codex" || f.loginTarget != "testbox" || !f.principal.Owner {
		t.Fatalf("backend asked %+v for %+v", f.fakeLogin, f.principal)
	}
	// Any other state: the Job alone.
	f.job = &wire.Job{JobID: "j-login", Op: wire.OpLogin, State: wire.JobFailed, Target: "testbox"}
	if res, texts = callRaw(t, cs, ctx, ToolAgentLogin, map[string]any{"target": "", "agent": "claude"}); res.IsError || len(texts) != 1 || !contains(texts[0], `"failed"`) || f.loginTarget != "" {
		t.Fatalf("a failed job: %q", texts)
	}
	// auth-required but no event yet, or events unreadable: the Job alone.
	f.job = &wire.Job{JobID: "j-login", Op: wire.OpLogin, State: wire.JobAuthRequired}
	f.page = EventsPage{State: wire.JobAuthRequired}
	if _, texts = callRaw(t, cs, ctx, ToolAgentLogin, map[string]any{"target": "", "agent": "codex"}); len(texts) != 1 {
		t.Fatalf("a job with no auth.required event: %q", texts)
	}
	f.page = EventsPage{Events: []wire.Event{authEvent(1, `{"agent":"codex","url":"https://x.invalid","code":"C-1"}`)}}
	f.eventsErr = errors.New("store: closed")
	if _, texts = callRaw(t, cs, ctx, ToolAgentLogin, map[string]any{"target": "", "agent": "codex"}); len(texts) != 1 || res.IsError {
		t.Fatalf("unreadable events: %q", texts)
	}
	// Refusals: the schema, the handler, the daemon, the daemon's fault.
	f.eventsErr = nil
	res, _, text := call(t, cs, ctx, ToolAgentLogin, map[string]any{"target": "", "agent": "claude", "nope": 1})
	if !res.IsError || !contains(text, "validating") {
		t.Fatalf("an unknown key was not refused: %q", text)
	}
	fl := &face{backend: f}
	if r := r0(fl.agentLogin(ctx, nil, LoginRequest{Agent: ""})); errorOf(t, structured(t, r)).Data.Reason != "agent" {
		t.Fatal("an empty agent was not refused")
	}
	if r := r0(fl.agentLogin(context.Background(), nil, LoginRequest{Agent: "codex"})); errorOf(t, structured(t, r)).Code != wire.CodePrincipalUnknown {
		t.Fatal("agent_login ran for an unresolved caller")
	}
	if r := r0((&face{backend: &fake87Base{}}).agentLogin(ctx, nil, LoginRequest{Agent: "codex"})); errorOf(t, structured(t, r)).Code != wire.CodeMethodNotFound {
		t.Fatal("agent_login ran without the half")
	}
	unknown := wire.NewError(wire.CodeInvalidParams, "agent", `unknown agent "codex" on this node`)
	f.loginErr = unknown
	var obj map[string]json.RawMessage
	if _, obj, text = call(t, cs, ctx, ToolAgentLogin, map[string]any{"target": "", "agent": "codex"}); text != unknown.Message || errorOf(t, obj).Data.Reason != "agent" {
		t.Fatalf("unknown agent: %q %v", text, obj)
	}
	f.loginErr = errors.New("acp: adapter socket closed")
	if _, obj, text = call(t, cs, ctx, ToolAgentLogin, map[string]any{"target": "", "agent": "codex"}); text == "acp: adapter socket closed" || errorOf(t, obj).Code != wire.CodeInternalError {
		t.Fatalf("an internal error leaked: %q", text)
	}
	f.loginErr, f.job = nil, nil
	if _, obj, _ = call(t, cs, ctx, ToolAgentLogin, map[string]any{"target": "", "agent": "codex"}); !contains(errorOf(t, obj).Message, "no job") {
		t.Fatalf("no job: %v", obj)
	}
}

// The login line names the URL and the code, the expiry when there is
// one and the vendor's prompt when there is one.
func TestLoginLine(t *testing.T) {
	a := wire.AuthRequiredPayload{Agent: "codex", URL: "https://github.com/login/device", Code: "ABCD-1234"}
	if got, want := LoginLine(a), "Login for codex: open https://github.com/login/device and enter the code ABCD-1234."; got != want {
		t.Fatalf("%q, want %q", got, want)
	}
	a.ExpiresInSec, a.Prompt = 900, "You are logging in to Codex."
	if got := LoginLine(a); got != "Login for codex: open https://github.com/login/device and enter the code ABCD-1234 (expires in 900s). You are logging in to Codex." {
		t.Fatalf("%q", got)
	}
}
