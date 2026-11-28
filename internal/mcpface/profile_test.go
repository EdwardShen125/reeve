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

// fakeProfileSet is a Backend with the profile half, remembering what the
// face handed over and answering a fixed card, no card at all, or an
// error. The base is shared so called counts every call.
type fakeProfileSet struct {
	*fakeBackend
	setTarget, name string
	spec            json.RawMessage
	card            wire.Card
	noCard          bool
	setErr          error
}

func (f *fakeProfileSet) ProfileSet(_ context.Context, _ wire.Principal, target, name string, spec json.RawMessage) (*wire.Card, error) {
	f.called++
	f.setTarget, f.name, f.spec = target, name, spec
	if f.setErr != nil {
		return nil, f.setErr
	}
	if f.noCard {
		return nil, nil
	}
	if f.card.NodeID == "" {
		return &wire.Card{Schema: wire.CardSchema, NodeID: "ed19:9c1a7f04", Name: "testbox", Agents: []wire.AgentInfo{{Name: "codex", Auth: "ok", Profile: name}}}, nil
	}
	return &f.card, nil
}

// fakeConfigure is a Backend with the configure half, remembering the
// call and answering a fixed job, no job at all, or an error.
type fakeConfigure struct {
	*fakeBackend
	cfgTarget, profile string
	verify             bool
	job                wire.Job
	noJob              bool
	cfgErr             error
}

func (f *fakeConfigure) AgentConfigure(_ context.Context, _ wire.Principal, target, profile string, verify bool) (*wire.Job, error) {
	f.called++
	f.cfgTarget, f.profile, f.verify = target, profile, verify
	if f.cfgErr != nil {
		return nil, f.cfgErr
	}
	if f.noJob {
		return nil, nil
	}
	if f.job.JobID == "" {
		return &wire.Job{JobID: "j-cfg", Op: "agent.configure", State: wire.JobWorking, Phase: "finalizing"}, nil
	}
	return &f.job, nil
}

// faceBackend is a Backend with both profile halves over one base.
type faceBackend struct {
	*fakeBackend
	*fakeProfileSet
	*fakeConfigure
}

func newFaceBackend() *faceBackend {
	base := &fakeBackend{}
	return &faceBackend{base, &fakeProfileSet{fakeBackend: base}, &fakeConfigure{fakeBackend: base}}
}

// listed is whether the face over b lists name.
func listed(t *testing.T, b Backend, name string) bool {
	t.Helper()
	cs := connect(t, WithPrincipal(context.Background(), owner, true), b)
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range res.Tools {
		if tl.Name == name {
			return true
		}
	}
	return false
}

// profileTools are profile_set and agent_configure.
var profileTools = []string{ToolProfileSet, ToolAgentConfigure}

// Each tool is listed only over a backend with its own half, with the
// table's annotations, required keys and a closed schema; a backend with
// one half and not the other lists one tool and not the other.
func TestProfileToolsAreListedOnlyOverABackendWithTheirHalf(t *testing.T) {
	if listed(t, &fakeBackend{}, ToolProfileSet) || listed(t, &fakeBackend{}, ToolAgentConfigure) {
		t.Fatal("a profile tool is listed over a backend without the half")
	}
	if listed(t, &fakeConfigure{}, ToolProfileSet) || !listed(t, &fakeConfigure{}, ToolAgentConfigure) {
		t.Fatal("profile_set and agent_configure are not gated on their own halves")
	}
	if !listed(t, &fakeProfileSet{}, ToolProfileSet) || listed(t, &fakeProfileSet{}, ToolAgentConfigure) {
		t.Fatal("profile_set and agent_configure are not gated on their own halves")
	}
	for _, name := range profileTools {
		if slices.Contains(ToolNames, name) || slices.Contains(SortedToolNames, name) {
			t.Fatalf("%s is listed only over the half: %v / %v", name, ToolNames, SortedToolNames)
		}
	}

	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, newFaceBackend())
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
	}
	wants := map[string]want{
		ToolProfileSet: {
			hints:   [4]string{"false", "true", "false", "false"},
			props:   []string{"name", "spec", "target"},
			require: []string{"name", "spec", "target"},
			types:   map[string]string{"target": "string", "name": "string", "spec": "object"},
		},
		ToolAgentConfigure: {
			hints:   [4]string{"false", "true", "true", "true"},
			props:   []string{"profile", "target", "verify"},
			require: []string{"profile", "target"},
			types:   map[string]string{"target": "string", "profile": "string", "verify": "boolean"},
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
		if name == ToolProfileSet && (!strings.Contains(tool.Description, "secret") || !strings.Contains(tool.Description, "`reeve secret set`")) {
			t.Errorf("%s description does not say how a secret is set: %q", name, tool.Description)
		}
		if name == ToolAgentConfigure && !strings.Contains(tool.Description, "verify") {
			t.Errorf("%s description does not say what verify does: %q", name, tool.Description)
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
		for _, r := range schema["required"].([]any) {
			required = append(required, r.(string))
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
}

func keys[M ~map[string]V, V any](m M) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// The schema refuses an unknown property, a missing target, name, spec
// or profile, and a spec that is not an object, before the backend.
func TestProfileToolsRefuseBadArgumentsBeforeTheBackend(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	f := newFaceBackend()
	cs := connect(t, ctx, f)
	for _, bad := range []struct {
		name, tool, needle string
		args               map[string]any
	}{
		{"profile_set unknown field", ToolProfileSet, "nope", map[string]any{"target": "", "name": "gw", "spec": map[string]any{}, "nope": 1}},
		{"profile_set no target", ToolProfileSet, "target", map[string]any{"name": "gw", "spec": map[string]any{}}},
		{"profile_set no name", ToolProfileSet, "name", map[string]any{"target": "", "spec": map[string]any{}}},
		{"profile_set no spec", ToolProfileSet, "spec", map[string]any{"target": "", "name": "gw"}},
		{"profile_set spec not an object", ToolProfileSet, "spec", map[string]any{"target": "", "name": "gw", "spec": "codex"}},
		{"agent_configure unknown field", ToolAgentConfigure, "nope", map[string]any{"target": "", "profile": "gw", "nope": 1}},
		{"agent_configure no target", ToolAgentConfigure, "target", map[string]any{"profile": "gw"}},
		{"agent_configure no profile", ToolAgentConfigure, "profile", map[string]any{"target": ""}},
		{"agent_configure verify not a bool", ToolAgentConfigure, "verify", map[string]any{"target": "", "profile": "gw", "verify": "yes"}},
	} {
		res, _, text := call(t, cs, ctx, bad.tool, bad.args)
		if !res.IsError || !contains(text, bad.needle) {
			t.Errorf("%s: isError %v, text %q", bad.name, res.IsError, text)
		}
	}
	if f.called != 0 {
		t.Fatalf("an invalid call reached the backend %d times", f.called)
	}
	// The handler's own refusal, for a caller that bypasses the schema:
	// an empty name or profile, and a spec that is not an object.
	fl := &face{backend: f}
	for _, bad := range []struct {
		res    *mcp.CallToolResult
		reason string
	}{
		{r0(fl.profileSet(ctx, nil, ProfileSetRequest{Name: ""})), "name"},
		{r0(fl.profileSet(ctx, nil, ProfileSetRequest{Name: "gw", Spec: json.RawMessage(`[]`)})), "spec"},
		{r0(fl.profileSet(ctx, nil, ProfileSetRequest{Name: "gw", Spec: json.RawMessage(`{"a":`)})), "spec"},
		{r0(fl.agentConfigure(ctx, nil, AgentConfigureRequest{Profile: ""})), "profile"},
	} {
		if !bad.res.IsError {
			t.Fatal("not refused")
		}
		if e := errorOf(t, structured(t, bad.res)); e.Code != wire.CodeInvalidParams || e.Data.Reason != bad.reason {
			t.Errorf("refused with %+v, want invalid_params %s", e, bad.reason)
		}
	}
	// Without a resolved principal: principal_unknown, before anything.
	if res, _, _ := fl.profileSet(context.Background(), nil, ProfileSetRequest{Name: "gw", Spec: json.RawMessage(`{}`)}); errorOf(t, structured(t, res)).Code != wire.CodePrincipalUnknown {
		t.Fatal("profile_set ran for an unresolved caller")
	}
	if res, _, _ := fl.agentConfigure(context.Background(), nil, AgentConfigureRequest{Profile: "gw"}); errorOf(t, structured(t, res)).Code != wire.CodePrincipalUnknown {
		t.Fatal("agent_configure ran for an unresolved caller")
	}
	if f.called != 0 {
		t.Fatalf("an unresolved caller reached the backend %d times", f.called)
	}
}

func r0(res *mcp.CallToolResult, _ any, _ error) *mcp.CallToolResult { return res }

// Every argument reaches the backend as sent, the card and the job come
// back as the result, and verify is true unless the caller sent false.
func TestProfileToolsMapArgumentsAndAnswerTheObjects(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	f := newFaceBackend()
	cs := connect(t, ctx, f)
	spec := map[string]any{"claude": map[string]any{"model": "claude-sonnet-5", "env": map[string]any{"ANTHROPIC_AUTH_TOKEN_FROM": "LLAM_KEY"}}}
	res, obj, text := call(t, cs, ctx, ToolProfileSet, map[string]any{"target": "mac-studio", "name": "gateway", "spec": spec})
	if res.IsError {
		t.Fatalf("profile_set: %s", text)
	}
	if f.setTarget != "mac-studio" || f.name != "gateway" {
		t.Fatalf("the backend was asked target %q name %q", f.setTarget, f.name)
	}
	var gotSpec map[string]any
	if err := json.Unmarshal(f.spec, &gotSpec); err != nil {
		t.Fatalf("spec %s: %v", f.spec, err)
	}
	if gotSpec["claude"] == nil || string(obj["nodeId"]) != `"ed19:9c1a7f04"` {
		t.Fatalf("spec %s, card %v", f.spec, obj)
	}
	// verify: left out is true; false is sent as false; true is true.
	cases := []struct {
		args   map[string]any
		verify bool
	}{
		{map[string]any{"target": "", "profile": "gateway"}, true},
		{map[string]any{"target": "", "profile": "gateway", "verify": false}, false},
		{map[string]any{"target": "testbox", "profile": "gateway", "verify": true}, true},
	}
	for _, want := range cases {
		res, obj, text := call(t, cs, ctx, ToolAgentConfigure, want.args)
		if res.IsError {
			t.Fatalf("agent_configure %v: %s", want.args, text)
		}
		if f.verify != want.verify || f.profile != "gateway" || f.cfgTarget != want.args["target"] {
			t.Fatalf("backend asked %+v, want verify %v", f.fakeConfigure, want.verify)
		}
		if string(obj["jobId"]) != `"j-cfg"` || string(obj["phase"]) != `"finalizing"` {
			t.Fatalf("the result %v", obj)
		}
	}
	// A wire.Error keeps its code and reason (profile_unknown); anything
	// else is internal_error with its text kept inside; a backend that
	// answers nothing is the daemon's fault.
	unknown := wire.NewError(wire.CodeInvalidParams, "profile_unknown", `no profile "gw"`)
	f.cfgErr = unknown
	if res, obj, text = call(t, cs, ctx, ToolAgentConfigure, map[string]any{"target": "", "profile": "gw"}); !res.IsError || text != unknown.Message || errorOf(t, obj).Data.Reason != "profile_unknown" {
		t.Fatalf("profile_unknown: %+v %q", obj, text)
	}
	f.cfgErr = errors.New("acp: adapter socket closed")
	if _, obj, text = call(t, cs, ctx, ToolAgentConfigure, map[string]any{"target": "", "profile": "gw"}); text == "" || text == "acp: adapter socket closed" || errorOf(t, obj).Code != wire.CodeInternalError {
		t.Fatalf("internal error leaked: %q", text)
	}
	f.cfgErr, f.noJob = nil, true
	if _, obj, _ = call(t, cs, ctx, ToolAgentConfigure, map[string]any{"target": "", "profile": "gw"}); errorOf(t, obj).Code != wire.CodeInternalError || !contains(errorOf(t, obj).Message, "no job") {
		t.Fatalf("no job: %+v", obj)
	}
	f.noCard = true
	if _, obj, _ = call(t, cs, ctx, ToolProfileSet, map[string]any{"target": "", "name": "gw", "spec": map[string]any{}}); errorOf(t, obj).Code != wire.CodeInternalError || !contains(errorOf(t, obj).Message, "no card") {
		t.Fatalf("no card: %+v", obj)
	}
}

// A spec with a literal under a secret-looking key is refused before the
// backend is touched, naming the key's path and the *_FROM form, and
// never the value; the value is in none of the result.
func TestProfileSetRefusesASecretValueBeforeTheBackend(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	f := newFaceBackend()
	cs := connect(t, ctx, f)
	const value = "sk-live-9f3aQWERTYUiop"
	res, obj, text := call(t, cs, ctx, ToolProfileSet, map[string]any{"target": "", "name": "gw", "spec": map[string]any{
		"claude": map[string]any{"env": map[string]any{"ANTHROPIC_BASE_URL": "https://llm.internal", "ANTHROPIC_AUTH_TOKEN": value}},
	}})
	if !res.IsError || f.called != 0 {
		t.Fatalf("a literal secret reached the backend (isError %v, called %d)", res.IsError, f.called)
	}
	e := errorOf(t, obj)
	if e.Code != wire.CodeInvalidParams || e.Data.Reason != "secret_in_spec" {
		t.Fatalf("refused with %+v", e)
	}
	for _, want := range []string{"spec.claude.env.ANTHROPIC_AUTH_TOKEN", "profiles name secrets (ANTHROPIC_AUTH_TOKEN_FROM)", "`reeve secret set`"} {
		if !strings.Contains(text, want) {
			t.Errorf("the refusal does not name %q: %q", want, text)
		}
	}
	raw, _ := json.Marshal(res)
	if strings.Contains(string(raw), value) || strings.Contains(text, value) {
		t.Fatal("the value is in the answer")
	}
}

// The secret rule, as a table: every key the daemon would refuse is
// refused with its path, and every key that names a secret or holds no
// secret passes. The daemon's own rule (internal/config) is the same
// regex on the same keys.
func TestCheckProfileSpec(t *testing.T) {
	for _, tc := range []struct {
		name, spec, path string
	}{
		{"claude auth token", `{"claude":{"env":{"ANTHROPIC_AUTH_TOKEN":"x"}}}`, "spec.claude.env.ANTHROPIC_AUTH_TOKEN"},
		{"claude api key", `{"claude":{"env":{"ANTHROPIC_API_KEY":"x"}}}`, "spec.claude.env.ANTHROPIC_API_KEY"},
		{"claude token anywhere", `{"claude":{"env":{"MY_TOKEN":"x"}}}`, "spec.claude.env.MY_TOKEN"},
		{"claude password", `{"claude":{"env":{"PASSWORD":"x"}}}`, "spec.claude.env.PASSWORD"},
		{"claude secret", `{"claude":{"env":{"CLIENT_SECRET":"x"}}}`, "spec.claude.env.CLIENT_SECRET"},
		{"claude apikey", `{"claude":{"env":{"apikey":"x"}}}`, "spec.claude.env.apikey"},
		{"claude any _key", `{"claude":{"env":{"GITHUB_KEY":"x"}}}`, "spec.claude.env.GITHUB_KEY"},
		{"codex extra", `{"codex":{"extra":{"model_providers.gw.api_key":"x"}}}`, "spec.codex.extra.model_providers.gw.api_key"},
		{"token inside a longer name, as the daemon's rule reads it", `{"claude":{"env":{"TOKENIZER_PATH":"/x"}}}`, "spec.claude.env.TOKENIZER_PATH"},
		{"nested under an unknown section", `{"other":{"list":[{"PASSWORD":"x"}]}}`, "spec.other.list.PASSWORD"},
		{"not an object", `"codex"`, "spec"},
		{"an array", `[]`, "spec"},
		{"empty", ``, "spec"},
		{"not json", `{"a":`, "spec"},
	} {
		err := CheckProfileSpec(json.RawMessage(tc.spec))
		if err == nil || !strings.Contains(err.Error(), tc.path) {
			t.Errorf("%s: refused with %v, want the path %s", tc.name, err, tc.path)
		}
		if tc.path != "spec" {
			var we *wire.Error
			if !errors.As(err, &we) || we.Code != wire.CodeInvalidParams || we.Data.Reason != "secret_in_spec" || !strings.Contains(err.Error(), "profiles name secrets (") {
				t.Errorf("%s: %+v", tc.name, err)
			}
		} else {
			var we *wire.Error
			if !errors.As(err, &we) || we.Code != wire.CodeInvalidParams || we.Data.Reason != "spec" {
				t.Errorf("%s: %+v", tc.name, err)
			}
		}
	}
	for _, ok := range []string{
		`{"claude":{"model":"claude-sonnet-5","env":{"ANTHROPIC_BASE_URL":"https://llm.internal","ANTHROPIC_AUTH_TOKEN_FROM":"LLAM_KEY","OPENAI_API_KEY_FROM":"K"}}}`,
		`{"codex":{"model":"gpt-6.1-sol","provider":{"id":"gw","base_url":"https://llm.internal","env_key":"LLAM_KEY","wire_api":"responses"},"extra":{"model_reasoning_effort":"high"}}}`,
		`{}`,
		`{"claude":{"env":{"MONKEY":"x","KEYSTONE":"y","ANTHROPIC_BASE_URL":"https://x"}}}`,
	} {
		if err := CheckProfileSpec(json.RawMessage(ok)); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	// env_key is a name under codex.provider only: elsewhere it is a
	// literal like any other *_key.
	if err := CheckProfileSpec(json.RawMessage(`{"codex":{"env_key":"x"}}`)); err == nil {
		t.Error("codex.env_key is not refused")
	}
	// A malformed spec's error does not quote the text it was parsing.
	err := CheckProfileSpec(json.RawMessage(`{"a":"sk-live-9f3aQWERTYUiop"`))
	if err == nil || strings.Contains(err.Error(), "sk-live") {
		t.Errorf("a syntax error quotes the text: %v", err)
	}
}
