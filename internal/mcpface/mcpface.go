// Package mcpface is the MCP face (PROTOCOL section 12): the tools an
// orchestrator sees, built once from a Backend so the daemon serves them in
// process and the proxy can serve the same list over RPC later. It is the
// only package that imports the MCP SDK. Every object on the wire is a wire
// type (PROTOCOL section 5); a tool returns its object as structuredContent
// and the same JSON as text content, so a client that ignores
// structuredContent still sees it. A policy denial or any wire.Error is a
// tool result with isError:true whose structuredContent carries
// {error:{code, message, data}}, so an agent can read the rule.
package mcpface

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// Name is the implementation name on initialize and server/discover.
const Name = "reeve"

// Capability is the hello.capabilities entry for this face.
const Capability = "mcp.face"

// The tools shipped so far, in the order of the PROTOCOL section 12 table.
// delegate (M5), profile_set and agent_configure (M6) and doctor, setup
// and agent_login (M6, section 8.7) are not in this list: each is listed
// only over a Backend with its half (delegate_tool.go, profile.go,
// configure.go, doctor.go). upgrade remains.
const (
	ToolDescribe  = "describe"
	ToolPlace     = "place"
	ToolExec      = "exec"
	ToolJobEvents = "job_events"
	ToolApprove   = "approve"
	ToolPush      = "push"
	ToolPull      = "pull"
	ToolFetch     = "fetch"
)

// StatusApprovalRequired is the status of an exec whose job paused for a
// human; the same JSON carries the jobId and the full request.
const StatusApprovalRequired = "approval_required"

// ToolNames lists the tools in table order.
var ToolNames = []string{ToolDescribe, ToolPlace, ToolExec, ToolJobEvents, ToolApprove, ToolPush, ToolPull, ToolFetch}

// SortedToolNames is ToolNames by name: the order tools/list answers in.
var SortedToolNames = []string{ToolApprove, ToolDescribe, ToolExec, ToolFetch, ToolJobEvents, ToolPlace, ToolPull, ToolPush}

// Placement is one place answer: the card and why it was picked.
type Placement struct {
	Card   wire.Card `json:"card"`
	Reason string    `json:"reason"`
}

type PlaceResult struct {
	Targets []Placement `json:"targets"`
}

// ExecRequest is one exec: prepare and run in one call.
type ExecRequest struct {
	Target     string            `json:"target,omitempty"`
	Cmd        string            `json:"cmd"`
	Cwd        string            `json:"cwd,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
	TimeoutSec int               `json:"timeoutSec,omitempty"`
	Egress     bool              `json:"egress,omitempty"`
}

// ExecResult is what Exec answers: the job, and when that job is paused
// with a pending request, the request. The wire shape is the face's decision
// (the Job, or approval_required), so the fields carry no JSON tags.
type ExecResult struct {
	Job      *wire.Job
	Approval *wire.ApprovalRequest
}

// EventsPage is one job_events answer. NextCursor is the decimal seq of the
// last event; Job is present once the state is terminal.
type EventsPage struct {
	Events     []wire.Event `json:"events"`
	NextCursor string       `json:"nextCursor"`
	State      string       `json:"state"`
	Job        *wire.Job    `json:"job,omitempty"`
}

// ApprovalRequired is the exec result while the job waits for a human.
type ApprovalRequired struct {
	Status  string               `json:"status"`
	JobID   string               `json:"jobId"`
	Request wire.ApprovalRequest `json:"request"`
}

// errorEnvelope is the structuredContent of a failed tool call.
type errorEnvelope struct {
	Error *wire.Error `json:"error"`
}

// Backend is what the tools call. The daemon implements it in process; a
// proxy implements it over RPC. Every method takes the principal the
// request resolved to, and answers a *wire.Error for anything the protocol
// has a code for; any other error is answered as internal_error.
type Backend interface {
	Describe(ctx context.Context, p wire.Principal, target string, includeStale bool) (wire.Card, error)
	Place(ctx context.Context, p wire.Principal, filter wire.Filter, limit int) ([]Placement, error)
	Exec(ctx context.Context, p wire.Principal, req ExecRequest) (ExecResult, error)
	JobEvents(ctx context.Context, p wire.Principal, jobID, cursor string, limit, waitMs int) (EventsPage, error)
	Approve(ctx context.Context, p wire.Principal, jobID, requestID string, outcome wire.ApprovalOutcome) (wire.Job, error)
}

type principalKey struct{}

type principalValue struct {
	p        wire.Principal
	resolved bool
}

// WithPrincipal returns ctx carrying who is calling. resolved is false when
// the face could not resolve the caller; every tool then answers
// principal_unknown rather than running anything (resolution never falls
// through to allow).
func WithPrincipal(ctx context.Context, p wire.Principal, resolved bool) context.Context {
	return context.WithValue(ctx, principalKey{}, principalValue{p: p, resolved: resolved})
}

// New builds the one server: implementation reeve at version, and the
// tools of PROTOCOL section 12 that have shipped, each with the table's
// annotations and an input schema with additionalProperties:false. The
// transfer tools (M4) go to the backend's transfer half when it has one;
// a face without it lists them and refuses them by name. The delegate
// tool (M5) goes to the backend's delegate half when it has one; a face
// without it does not list the tool. So go profile_set, agent_configure,
// doctor, setup and agent_login (M6) to their halves, each on its own: a
// daemon that advertises one RPC and not the other lists one tool. setup
// needs two halves: the one that prepares the install plan and the one
// that runs it (PlanRunner). A backend with a word on what its daemon
// serves (Optional) is asked per tool.
func New(backend Backend, version string) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: Name, Version: version}, nil)
	f := &face{backend: backend}
	mcp.AddTool(s, describeTool, f.describe)
	mcp.AddTool(s, placeTool, f.place)
	mcp.AddTool(s, execTool, f.exec)
	mcp.AddTool(s, jobEventsTool, f.jobEvents)
	mcp.AddTool(s, approveTool, f.approve)
	mcp.AddTool(s, pushTool, f.push)
	mcp.AddTool(s, pullTool, f.pull)
	mcp.AddTool(s, fetchTool, f.fetch)
	if _, ok := backend.(DelegateBackend); ok {
		mcp.AddTool(s, delegateTool, f.delegate)
	}
	// The optional halves the backend has; the daemon behind it may
	// serve only some of them (ships).
	var half struct{ profileSet, configure, doctor, setup, run, login, upgrade, upgradeRollback bool }
	_, half.profileSet = backend.(ProfileSetBackend)
	_, half.configure = backend.(ConfigureBackend)
	_, half.doctor = backend.(DoctorBackend)
	_, half.setup = backend.(SetupBackend)
	_, half.run = backend.(PlanRunner)
	_, half.login = backend.(LoginBackend)
	_, half.upgrade = backend.(UpgradeBackend)
	_, half.upgradeRollback = backend.(UpgradeRollbackBackend)
	if ships(backend, ToolProfileSet, half.profileSet) {
		mcp.AddTool(s, profileSetTool, f.profileSet)
	}
	if ships(backend, ToolAgentConfigure, half.configure) {
		mcp.AddTool(s, agentConfigureTool, f.agentConfigure)
	}
	if ships(backend, ToolDoctor, half.doctor) {
		mcp.AddTool(s, doctorTool, f.doctor)
	}
	if ships(backend, ToolSetup, half.setup && half.run) {
		mcp.AddTool(s, setupTool, f.setup)
	}
	if ships(backend, ToolAgentLogin, half.login) {
		mcp.AddTool(s, agentLoginTool, f.agentLogin)
	}
	// The upgrade tools (PROTOCOL section 8.9) go to their halves the same
	// way; the proxy lists upgrade only when hello advertises both of its
	// RPCs (mcpx.Face).
	if ships(backend, ToolUpgrade, half.upgrade) {
		mcp.AddTool(s, upgradeTool, f.upgrade)
	}
	if ships(backend, ToolUpgradeRollback, half.upgradeRollback) {
		mcp.AddTool(s, upgradeRollbackTool, f.upgradeRollback)
	}
	f.addResources(s)
	return s
}

// ships is whether the face lists an optional tool: the backend has the
// half, and the daemon behind it serves the tool (Optional). A backend
// without that word serves every half it has.
func ships(backend Backend, tool string, half bool) bool {
	if !half {
		return false
	}
	o, ok := backend.(Optional)
	return !ok || o.Serves(tool)
}

// OptionalToolNames are the tools listed only over a Backend with their
// half, by the RPC the daemon behind the backend advertises: the proxy
// lists a tool when its daemon's hello offers the RPC. setup runs its
// plan through reeve.exec.run as the exec tool does, so the proxy needs
// that advertised too (mcpx.Face).
var OptionalToolNames = map[string]string{
	ToolProfileSet:      "reeve.profile.set",
	ToolAgentConfigure:  "reeve.agent.configure",
	ToolDoctor:          "reeve.doctor",
	ToolSetup:           "reeve.setup.prepare",
	ToolAgentLogin:      "reeve.agent.login",
	ToolUpgrade:         "reeve.upgrade.prepare",
	ToolUpgradeRollback: "reeve.upgrade.rollback",
}

func boolPtr(b bool) *bool { return &b }

func readOnly() *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: boolPtr(false)}
}

var describeTool = &mcp.Tool{
	Name:        ToolDescribe,
	Description: "A node's card (PROTOCOL section 5): os, arch, capabilities, agents, presence, load and policy. target is a node name or node id; empty is this node. A card past expiresAt is stale_card (-32004) unless includeStale is true, and then comes back with stale:true.",
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, DestructiveHint: boolPtr(false), IdempotentHint: true, OpenWorldHint: boolPtr(false)},
	InputSchema: schema(map[string]any{
		"target":       stringProperty("node name or node id; empty for this node"),
		"includeStale": booleanProperty("serve a card past expiresAt with stale:true instead of -32004"),
	}),
}

type describeIn struct {
	Target       string `json:"target"`
	IncludeStale bool   `json:"includeStale"`
}

var placeTool = &mcp.Tool{
	Name:        ToolPlace,
	Description: "Nodes that match a Filter (PROTOCOL section 5): this node and its fleet, lower load first, each with the reason it was picked. An empty filter matches nothing; {\"all\":[]} matches every card.",
	Annotations: readOnly(),
	InputSchema: schema(map[string]any{
		"filter": filterSchema(),
		"limit":  integerProperty("at most this many targets"),
	}, "filter"),
}

type placeIn struct {
	Filter wire.Filter `json:"filter"`
	Limit  int         `json:"limit"`
}

var execTool = &mcp.Tool{
	Name:        ToolExec,
	Description: "Run a command on a node through the policy gates (PROTOCOL section 8.1): no shell, the plan is hashed and, when the policy asks, a human approves it. Returns the Job, or {status:\"approval_required\", jobId, request} when the job paused: show request (ACP-shaped, with options) to the user and answer with approve only with their choice, never on the user's behalf.",
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(true), IdempotentHint: false, OpenWorldHint: boolPtr(true)},
	InputSchema: schema(map[string]any{
		"target":     stringProperty("node name or node id"),
		"cmd":        stringProperty("the command line, no shell"),
		"cwd":        stringProperty("home://src/api or an absolute path; never ~"),
		"env":        map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
		"timeoutSec": integerProperty("the plan's timeout, capped by durations.maxSec"),
		"egress":     booleanProperty("the command needs network access; egress: ask then needs approval"),
	}, "target", "cmd"),
}

type execIn struct {
	Target     string            `json:"target"`
	Cmd        string            `json:"cmd"`
	Cwd        string            `json:"cwd"`
	Env        map[string]string `json:"env"`
	TimeoutSec int               `json:"timeoutSec"`
	Egress     bool              `json:"egress"`
}

var jobEventsTool = &mcp.Tool{
	Name:        ToolJobEvents,
	Description: "Read a job's events after a cursor (a decimal seq); with waitMs, wait for an event or a terminal state. Returns {events, nextCursor, state, job?}; job is present once the state is terminal, so a polling client holds the whole result.",
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPtr(false)},
	InputSchema: schema(map[string]any{
		"jobId":  stringProperty("the job"),
		"cursor": stringProperty("the decimal seq to read after; empty for the first event"),
		"limit":  integerProperty("at most this many events in one page"),
		"waitMs": integerProperty("long-poll up to this many milliseconds (30 000 at most)"),
	}, "jobId"),
}

type jobEventsIn struct {
	JobID  string `json:"jobId"`
	Cursor string `json:"cursor"`
	Limit  int    `json:"limit"`
	WaitMs int    `json:"waitMs"`
}

var approveTool = &mcp.Tool{
	Name:        ToolApprove,
	Description: "Answer an approval request with one of the options it offered: {outcome:\"selected\", optionId} or {outcome:\"cancelled\"}. An option that was not offered is approval_outcome_invalid (-32010) and is never read as approval. Returns the Job.",
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(false), IdempotentHint: false, OpenWorldHint: boolPtr(false)},
	InputSchema: schema(map[string]any{
		"jobId":     stringProperty("the paused job"),
		"requestId": stringProperty("the request's requestId, from exec's approval_required result or job_events"),
		"outcome": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"outcome":  map[string]any{"type": "string", "enum": []any{wire.ApprovalSelected, wire.ApprovalCancelled}},
				"optionId": stringProperty("one of the request's options; required when outcome is selected"),
			},
			"required":             []string{"outcome"},
			"additionalProperties": false,
		},
	}, "jobId", "requestId", "outcome"),
}

type approveIn struct {
	JobID     string               `json:"jobId"`
	RequestID string               `json:"requestId"`
	Outcome   wire.ApprovalOutcome `json:"outcome"`
}

type face struct {
	backend Backend
}

// caller is the principal the face resolved for this request, or
// principal_unknown.
func caller(ctx context.Context) (wire.Principal, error) {
	v, ok := ctx.Value(principalKey{}).(principalValue)
	if !ok || !v.resolved {
		return wire.Principal{}, wire.NewError(wire.CodePrincipalUnknown, "principal_unknown", "no identity for the caller")
	}
	return v.p, nil
}

func (f *face) describe(ctx context.Context, _ *mcp.CallToolRequest, in describeIn) (*mcp.CallToolResult, any, error) {
	p, err := caller(ctx)
	if err != nil {
		return failure(err)
	}
	c, err := f.backend.Describe(ctx, p, in.Target, in.IncludeStale)
	if err != nil {
		return failure(err)
	}
	return object(c)
}

func (f *face) place(ctx context.Context, _ *mcp.CallToolRequest, in placeIn) (*mcp.CallToolResult, any, error) {
	p, err := caller(ctx)
	if err != nil {
		return failure(err)
	}
	targets, err := f.backend.Place(ctx, p, in.Filter, in.Limit)
	if err != nil {
		return failure(err)
	}
	if targets == nil {
		targets = []Placement{}
	}
	return object(PlaceResult{Targets: targets})
}

func (f *face) exec(ctx context.Context, _ *mcp.CallToolRequest, in execIn) (*mcp.CallToolResult, any, error) {
	p, err := caller(ctx)
	if err != nil {
		return failure(err)
	}
	res, err := f.backend.Exec(ctx, p, ExecRequest(in))
	if err != nil {
		return failure(err)
	}
	if res.Job == nil {
		return failure(wire.NewError(wire.CodeInternalError, "internal_error", "the daemon returned no job"))
	}
	if res.Approval != nil {
		return object(ApprovalRequired{Status: StatusApprovalRequired, JobID: res.Job.JobID, Request: *res.Approval})
	}
	return object(*res.Job)
}

func (f *face) jobEvents(ctx context.Context, _ *mcp.CallToolRequest, in jobEventsIn) (*mcp.CallToolResult, any, error) {
	p, err := caller(ctx)
	if err != nil {
		return failure(err)
	}
	page, err := f.backend.JobEvents(ctx, p, in.JobID, in.Cursor, in.Limit, in.WaitMs)
	if err != nil {
		return failure(err)
	}
	if page.Events == nil {
		page.Events = []wire.Event{}
	}
	return object(page)
}

func (f *face) approve(ctx context.Context, _ *mcp.CallToolRequest, in approveIn) (*mcp.CallToolResult, any, error) {
	p, err := caller(ctx)
	if err != nil {
		return failure(err)
	}
	j, err := f.backend.Approve(ctx, p, in.JobID, in.RequestID, in.Outcome)
	if err != nil {
		return failure(err)
	}
	return object(j)
}

// object is a tool result carrying v as structuredContent and the same
// JSON as its text content.
func object(v any) (*mcp.CallToolResult, any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return failure(err)
	}
	return &mcp.CallToolResult{
		Content:           []mcp.Content{&mcp.TextContent{Text: string(b)}},
		StructuredContent: json.RawMessage(b),
	}, nil, nil
}

// failure is a tool result with isError:true: the message as text, and
// {error:{code, message, data}} as structuredContent, so an agent can read
// the rule. A non-wire error is internal_error and its text stays inside
// the daemon.
func failure(err error) (*mcp.CallToolResult, any, error) {
	e := &wire.Error{}
	if !errors.As(err, &e) {
		e = wire.NewError(wire.CodeInternalError, "internal_error", "the call failed inside the daemon")
	}
	if e.Data == nil {
		e.Data = &wire.ErrorData{Reason: "internal_error"}
	}
	b, _ := json.Marshal(errorEnvelope{Error: e}) // a wire.Error always marshals
	return &mcp.CallToolResult{
		IsError:           true,
		Content:           []mcp.Content{&mcp.TextContent{Text: e.Message}},
		StructuredContent: json.RawMessage(b),
	}, nil, nil
}
