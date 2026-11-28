package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/fleet"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// mcpClient connects the SDK's streamable client to one of the daemon's
// faces, the way an orchestrator would: one POST per request.
func mcpClient(t *testing.T, h http.Handler) *mcp.ClientSession {
	t.Helper()
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0.0.0"}, nil)
	cs, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: ts.URL + "/v1/rpc"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

// toolError is a failed tool call: the text and the error object its
// structuredContent carries.
type toolError struct {
	Text   string
	Code   int
	Reason string
	Rule   string
}

func callTool(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (*mcp.CallToolResult, json.RawMessage, string) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok || len(res.Content) != 1 {
		t.Fatalf("%s: content %+v", name, res.Content)
	}
	if res.IsError {
		return res, nil, text.Text
	}
	if res.StructuredContent == nil {
		t.Fatalf("%s: no structuredContent: %s", name, text.Text)
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	// The same JSON as text, for clients that ignore structuredContent.
	var asText, asStructured any
	if err := json.Unmarshal([]byte(text.Text), &asText); err != nil {
		t.Fatalf("%s: text is not JSON: %q", name, text.Text)
	}
	if err := json.Unmarshal(raw, &asStructured); err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(asText)
	b, _ := json.Marshal(asStructured)
	if string(a) != string(b) {
		t.Fatalf("%s: text %s is not the structured JSON %s", name, a, b)
	}
	return res, raw, text.Text
}

// wantToolError decodes the error a failed call carries: {error:{code,
// message, data}}.
func wantToolError(t *testing.T, res *mcp.CallToolResult, text string) toolError {
	t.Helper()
	if !res.IsError {
		t.Fatalf("expected an error result, got %s", text)
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil || res.StructuredContent == nil {
		t.Fatalf("error result without structuredContent: %q", text)
	}
	var env struct {
		Error *wire.Error `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.Error == nil || env.Error.Data == nil {
		t.Fatalf("error result %s: %v", raw, err)
	}
	if env.Error.Message != text {
		t.Fatalf("text %q is not the message %q", text, env.Error.Message)
	}
	return toolError{Text: text, Code: env.Error.Code, Reason: env.Error.Data.Reason, Rule: env.Error.Data.Rule}
}

// A pre-approved exec over the control face runs through the gates with the
// fake runner and the Job the tool returns reaches completed; job_events
// pages with a decimal nextCursor and carries the job once terminal.
func TestMCPExecPreApprovedCompletesAndJobEventsCarriesTheJob(t *testing.T) {
	fr := &fakeRunner{lines: []string{"hello", "world"}, result: exec.Result{ExitCode: 0, Duration: time.Millisecond}}
	ts := newExecServer(t, onRisk(), fr, time.Minute)
	cs := mcpClient(t, ts.ctl)

	_, raw, _ := callTool(t, cs, mcpface.ToolExec, map[string]any{"target": "", "cmd": "go test ./...", "cwd": "home://src"})
	var j wire.Job
	if err := json.Unmarshal(raw, &j); err != nil {
		t.Fatal(err)
	}
	if j.JobID == "" || j.Op != "exec" || (j.State != wire.JobSubmitted && j.State != wire.JobWorking) || j.Principal != identity.Owner.Subject {
		t.Fatalf("job %s", raw)
	}
	if got := waitTerminal(t, ts, j.JobID); got.State != wire.JobCompleted {
		t.Fatalf("job ended %s", got.State)
	}
	if fr.calls != 1 {
		t.Fatalf("runner calls %d", fr.calls)
	}

	// Page through the events with the cursor, two at a time, until the
	// log is exhausted; every page after the terminal state carries the job.
	var kinds []string
	cursor := ""
	pages := 0
	pagesWithJob := 0
	var page struct {
		Events     []wire.Event `json:"events"`
		NextCursor string       `json:"nextCursor"`
		State      string       `json:"state"`
		Job        *wire.Job    `json:"job"`
	}
	for {
		args := map[string]any{"jobId": j.JobID, "limit": 2}
		if cursor != "" {
			args["cursor"] = cursor
		}
		res, raw, text := callTool(t, cs, mcpface.ToolJobEvents, args)
		if res.IsError {
			t.Fatalf("job_events: %s", text)
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			t.Fatal(err)
		}
		pages++
		if page.NextCursor == "" || strings.ContainsAny(page.NextCursor, "eE.") {
			t.Fatalf("nextCursor %q is not a decimal seq", page.NextCursor)
		}
		if page.Job != nil {
			pagesWithJob++
			if page.Job.JobID != j.JobID || page.Job.State != wire.JobCompleted {
				t.Fatalf("terminal page %s", raw)
			}
		}
		for _, e := range page.Events {
			kinds = append(kinds, e.Kind)
		}
		if len(page.Events) == 0 {
			break
		}
		if page.NextCursor == cursor || pages > 50 {
			t.Fatalf("cursor stuck at %q", cursor)
		}
		cursor = page.NextCursor
	}
	if pagesWithJob != pages {
		t.Fatalf("%d of %d pages carried the job", pagesWithJob, pages)
	}
	// submitted, running, the two lines, the two artifacts, completed.
	wantKinds := []string{wire.EvJobPhase, wire.EvJobPhase, wire.EvLogLine, wire.EvLogLine, wire.EvArtifactCreated, wire.EvArtifactCreated, wire.EvJobPhase}
	if pages < 4 || !slices.Equal(kinds, wantKinds) {
		t.Fatalf("events %v over %d pages, want %v", kinds, pages, wantKinds)
	}
}

// An exec the policy does not pre-approve comes back approval_required with
// the whole request; approve with an offered option completes the job, and
// an option that was not offered is -32010 approval_outcome_invalid.
func TestMCPExecNeedingApprovalThenApprove(t *testing.T) {
	fr := &fakeRunner{result: exec.Result{ExitCode: 0, Duration: time.Millisecond}}
	ts := newExecServer(t, onRisk(), fr, time.Minute)
	cs := mcpClient(t, ts.ctl)

	res, raw, text := callTool(t, cs, mcpface.ToolExec, map[string]any{"target": "", "cmd": "./scripts/release.sh", "cwd": "home://src"})
	if res.IsError {
		t.Fatalf("exec: %s", text)
	}
	var paused struct {
		Status  string               `json:"status"`
		JobID   string               `json:"jobId"`
		Request wire.ApprovalRequest `json:"request"`
	}
	if err := json.Unmarshal(raw, &paused); err != nil {
		t.Fatal(err)
	}
	if paused.Status != mcpface.StatusApprovalRequired || paused.JobID == "" {
		t.Fatalf("shape %s", raw)
	}
	req := paused.Request
	if req.RequestID == "" || req.Kind != "command" || req.PlanID == "" || req.Title != "./scripts/release.sh" {
		t.Fatalf("request %+v", req)
	}
	if len(req.Options) != 2 || req.Options[0].OptionID != "allow-once" || req.Options[0].Kind != wire.ApprovalKindAllowOnce || req.Options[1].Kind != wire.ApprovalKindRejectOnce {
		t.Fatalf("options %+v", req.Options)
	}
	var subject map[string]any
	if err := json.Unmarshal(req.Subject, &subject); err != nil || subject["command"] != "./scripts/release.sh" || subject["cwd"] != "home://src" {
		t.Fatalf("subject %s", req.Subject)
	}
	if j := getJob(t, ts, paused.JobID); j.State != wire.JobAuthRequired {
		t.Fatalf("the job is %s, not paused for a human", j.State)
	}
	if fr.calls != 0 {
		t.Fatal("the command ran before approval")
	}

	// An option that was not offered is never read as approval.
	res, _, text = callTool(t, cs, mcpface.ToolApprove, map[string]any{
		"jobId": paused.JobID, "requestId": req.RequestID, "outcome": map[string]any{"outcome": "selected", "optionId": "allow-always"},
	})
	if e := wantToolError(t, res, text); e.Code != wire.CodeApprovalOutcomeInvalid || e.Reason != "approval_outcome_invalid" {
		t.Fatalf("unoffered option: %+v", e)
	}
	if fr.calls != 0 {
		t.Fatal("the unoffered option ran the command")
	}

	// The offered option completes the job.
	res, raw, text = callTool(t, cs, mcpface.ToolApprove, map[string]any{
		"jobId": paused.JobID, "requestId": req.RequestID, "outcome": map[string]any{"outcome": "selected", "optionId": "allow-once"},
	})
	if res.IsError {
		t.Fatalf("approve: %s", text)
	}
	var j wire.Job
	if err := json.Unmarshal(raw, &j); err != nil {
		t.Fatal(err)
	}
	if j.JobID != paused.JobID || (j.State != wire.JobWorking && j.State != wire.JobAuthRequired) {
		t.Fatalf("after approval %s", raw)
	}
	if got := waitTerminal(t, ts, j.JobID); got.State != wire.JobCompleted || fr.calls != 1 {
		t.Fatalf("job ended %s after %d runs", got.State, fr.calls)
	}
	// Deciding the same request again is refused.
	res, _, text = callTool(t, cs, mcpface.ToolApprove, map[string]any{
		"jobId": paused.JobID, "requestId": req.RequestID, "outcome": map[string]any{"outcome": "selected", "optionId": "allow-once"},
	})
	if e := wantToolError(t, res, text); e.Code != wire.CodeInvalidParams {
		t.Fatalf("second decision: %+v", e)
	}
}

// A policy denial comes back as isError with the rule in data, and nothing
// runs.
func TestMCPPolicyDenialNamesTheRule(t *testing.T) {
	fr := &fakeRunner{}
	ts := newExecServer(t, onRisk(), fr, time.Minute)
	cs := mcpClient(t, ts.ctl)
	res, _, text := callTool(t, cs, mcpface.ToolExec, map[string]any{"target": "", "cmd": "go test", "cwd": "home://private"})
	e := wantToolError(t, res, text)
	if e.Code != wire.CodePolicyDenied || e.Reason != "policy_denied" || e.Rule != "repos.allow" {
		t.Fatalf("denial %+v", e)
	}
	if !strings.Contains(e.Text, "repos.allow") {
		t.Fatalf("text %q does not name the rule", e.Text)
	}
	if fr.calls != 0 {
		t.Fatal("a denied command ran")
	}
	// A command outside the allow list on a node that is not this one.
	res, _, text = callTool(t, cs, mcpface.ToolExec, map[string]any{"target": "mac-studio", "cmd": "go test", "cwd": "home://src"})
	if e := wantToolError(t, res, text); e.Code != wire.CodeTargetUnavailable {
		t.Fatalf("other target: %+v", e)
	}
}

// A stranger on the network face gets principal_unknown from every tool:
// the face never resolves to allow, and the tools run nothing.
func TestMCPStrangerOnTheNetworkFaceIsRefused(t *testing.T) {
	fr := &fakeRunner{}
	ts := newExecServerAs(t, identity.Chain{}, onRisk(), fr, time.Minute)
	cs := mcpClient(t, ts.h)
	res, _, text := callTool(t, cs, mcpface.ToolExec, map[string]any{"target": "", "cmd": "go test", "cwd": "home://src"})
	e := wantToolError(t, res, text)
	if e.Code != wire.CodePrincipalUnknown || e.Reason != "principal_unknown" {
		t.Fatalf("stranger: %+v", e)
	}
	res, _, text = callTool(t, cs, mcpface.ToolDescribe, nil)
	if e := wantToolError(t, res, text); e.Code != wire.CodePrincipalUnknown {
		t.Fatalf("stranger describe: %+v", e)
	}
	if fr.calls != 0 {
		t.Fatal("a stranger ran a command")
	}
	// A paired peer who is not the owner is refused on the exec surface.
	ts = newExecServerAs(t, pairResolver{}, onRisk(), fr, time.Minute)
	cs = mcpClient(t, ts.h)
	res, _, text = callTool(t, cs, mcpface.ToolExec, map[string]any{"target": "", "cmd": "go test", "cwd": "home://src"})
	if e := wantToolError(t, res, text); e.Code != wire.CodePolicyDenied || (e.Reason != "surface.exec" && e.Rule != "surface.exec") {
		t.Fatalf("peer exec: %+v", e)
	}
}

// The owner's describe over the control face is the full signed card; the
// well-known document lists the MCP endpoint, hello advertises mcp.face, and
// the reeve.* RPC is untouched by the routing.
func TestMCPDescribeWellKnownAndHello(t *testing.T) {
	ts := newExecServer(t, onRisk(), &fakeRunner{}, time.Minute)
	cs := mcpClient(t, ts.ctl)
	_, raw, text := callTool(t, cs, mcpface.ToolDescribe, map[string]any{"target": "win11-pro"})
	var c wire.Card
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if c.NodeID != ts.s.Card().NodeID || c.Trimmed || c.Sig == nil || c.OS != "windows" {
		t.Fatalf("card %s", text)
	}
	rec := get(t, ts.h, "/.well-known/reeve.json", "127.0.0.1:1")
	if !strings.Contains(rec.Body.String(), `"mcp":"/v1/rpc"`) {
		t.Fatalf("well-known %s", rec.Body.String())
	}
	_, resp := rpc(t, ts.ctl, "", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
	var hello wire.HelloResult
	if err := resultInto(t, resp, &hello); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(hello.Capabilities, mcpface.Capability) {
		t.Fatalf("capabilities %v", hello.Capabilities)
	}
	// Unknown target and an unknown tool.
	res, _, text := callTool(t, cs, mcpface.ToolDescribe, map[string]any{"target": "nowhere"})
	if e := wantToolError(t, res, text); e.Code != wire.CodeTargetUnavailable {
		t.Fatalf("unknown target: %+v", e)
	}
	// The delegate tool is listed over the daemon's backend (M5); an
	// empty task is invalid_params, refused before anything starts.
	// (the SDK's schema validation refuses the empty arguments, as it
	// does for exec, before the daemon is asked).
	res, _, text = callTool(t, cs, mcpface.ToolDelegate, map[string]any{})
	if res == nil || !res.IsError || !strings.Contains(text, "validating") {
		t.Fatalf("delegate with no task: %+v %q", res, text)
	}
}

// place evaluates the Filter over this node and the cached fleet, lower
// load first, each with a reason; the MCP call returns the same.
func TestMCPPlaceFiltersAndOrdersByLoad(t *testing.T) {
	ts := newExecServer(t, onRisk(), &fakeRunner{}, time.Minute)
	now := time.Now().UTC()
	peerPub, peerPriv, _ := ed25519.GenerateKey(rand.Reader)
	fl := fleet.New(fleet.Options{Keys: func(string) (ed25519.PublicKey, bool) { return peerPub, true }})
	for name, id := range map[string]string{"mac-studio": "ed19:0a0b0c0d0e0f1011", "linux-box": "ed19:0a0b0c0d0e0f2022"} {
		peer := builtCard(now)
		peer.NodeID, peer.Name, peer.OS, peer.Arch = id, name, "linux", "arm64"
		peer.Load = wire.Load{CPU1m: 0.05, MemUsed: ptr(0.10)}
		peer.Capabilities = append(peer.Capabilities, wire.Capability{ID: card.CapPrefix + "toolchain.dotnet", Version: "9.0.3", Status: "ok"})
		peer.Toolchains["dotnet"] = "9.0.3"
		if name == "linux-box" {
			peer.Load = wire.Load{CPU1m: 0.90}
		}
		signed, err := card.Sign(peer, peerPriv)
		if err != nil {
			t.Fatal(err)
		}
		if err := fl.Put("http://"+name+":4747", signed, now); err != nil {
			t.Fatal(err)
		}
	}
	ts.s.opt.Fleet = fl
	ts.s.card.Store(func() *wire.Card { c := ts.s.Card(); c.Load = wire.Load{CPU1m: 0.40}; return &c }())
	p := identity.Owner

	// Self plus both peers, lowest load first; the reason says why.
	got, err := ts.s.backend().Place(context.Background(), p, wire.Filter{All: []wire.Condition{}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, pl := range got {
		names = append(names, pl.Card.Name)
		if pl.Reason == "" {
			t.Fatalf("%s has no reason", pl.Card.Name)
		}
	}
	if want := []string{"mac-studio", "win11-pro", "linux-box"}; !slices.Equal(names, want) {
		t.Fatalf("order %v, want %v", names, want)
	}
	if !strings.Contains(got[0].Reason, "cpu1m 0.05") || !strings.Contains(got[1].Reason, "0.40") {
		t.Fatalf("reasons %q / %q", got[0].Reason, got[1].Reason)
	}
	// limit cuts the list.
	if got, _ = ts.s.backend().Place(context.Background(), p, wire.Filter{All: []wire.Condition{}}, 1); len(got) != 1 || got[0].Card.Name != "mac-studio" {
		t.Fatalf("limit: %+v", got)
	}
	// Field terms: os, arch, a capability's version as semver, contains on
	// capabilities, load, presence; any is a union; an empty filter matches
	// nothing; an unknown operator is invalid_params.
	filter := func(all, any []wire.Condition) wire.Filter {
		return wire.Filter{All: all, Any: any}
	}
	cond := func(field, op string, v any) wire.Condition {
		b, _ := json.Marshal(v)
		return wire.Condition{Field: field, Op: op, Value: b}
	}
	if got, _ = ts.s.backend().Place(context.Background(), p, filter([]wire.Condition{cond("os", "eq", "linux")}, nil), 0); len(got) != 2 || got[0].Card.Name != "mac-studio" {
		t.Fatalf("os eq linux: %+v", got)
	}
	if got, _ = ts.s.backend().Place(context.Background(), p, filter([]wire.Condition{cond("arch", "ne", "arm64")}, nil), 0); len(got) != 1 || got[0].Card.Name != "win11-pro" {
		t.Fatalf("arch ne arm64: %+v", got)
	}
	if got, _ = ts.s.backend().Place(context.Background(), p, filter([]wire.Condition{cond("capabilities."+card.CapPrefix+"toolchain.dotnet.version", "ge", "9.0")}, nil), 0); len(got) != 3 {
		t.Fatalf("dotnet ge 9.0: %d", len(got))
	}
	if got, _ = ts.s.backend().Place(context.Background(), p, filter([]wire.Condition{cond("capabilities."+card.CapPrefix+"toolchain.dotnet.version", "lt", "9.0.1")}, nil), 0); len(got) != 0 {
		t.Fatalf("dotnet lt 9.0.1: %d", len(got))
	}
	if got, _ = ts.s.backend().Place(context.Background(), p, filter([]wire.Condition{cond("capabilities", "contains", card.CapPrefix+"agent.codex")}, nil), 0); len(got) != 3 {
		t.Fatalf("agent.codex: %d", len(got))
	}
	if got, _ = ts.s.backend().Place(context.Background(), p, filter([]wire.Condition{cond("load.cpu1m", "lt", 0.5), cond("load.memUsed", "exists", nil)}, nil), 0); len(got) != 1 || got[0].Card.Name != "mac-studio" {
		t.Fatalf("load: %+v", got)
	}
	if got, _ = ts.s.backend().Place(context.Background(), p, filter(nil, []wire.Condition{cond("os", "eq", "windows"), cond("name", "in", []string{"linux-box"})}), 0); len(got) != 2 {
		t.Fatalf("any: %+v", got)
	}
	if got, _ = ts.s.backend().Place(context.Background(), p, wire.Filter{}, 0); len(got) != 0 {
		t.Fatalf("an empty filter matched %d", len(got))
	}
	if _, err := ts.s.backend().Place(context.Background(), p, filter([]wire.Condition{cond("os", "matches", "linux")}, nil), 0); err == nil {
		t.Fatal("an unknown operator was accepted")
	}
	// Over the face.
	cs := mcpClient(t, ts.ctl)
	_, raw, text := callTool(t, cs, mcpface.ToolPlace, map[string]any{"filter": wire.Filter{All: []wire.Condition{cond("os", "in", []string{"windows", "linux"})}}, "limit": 2})
	var out mcpface.PlaceResult
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	if len(out.Targets) != 2 || out.Targets[0].Card.Name != "mac-studio" || out.Targets[0].Card.Sig == nil {
		t.Fatalf("place %s", raw)
	}
}

func ptr(f float64) *float64 { return &f }
