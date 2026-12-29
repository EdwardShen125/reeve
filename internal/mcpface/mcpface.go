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
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// A call that waits for a job is cut into rounds of at most
// maxWaitChunkMs, each one long-poll of the backend: a proxy's RPC client
// has a timeout of its own, below a tool call's, and a daemon's long-poll
// is capped at 30 s; the loop lives in the face so the daemon's and the
// proxy's answer is the same. The default is a short command's length:
// most probes and builds finish inside it, and what does not comes back
// as it is, with its id, for job_events.
const (
	defaultWaitMs  = 30_000
	maxWaitMs      = 60_000
	maxWaitChunkMs = 5_000
	waitPageLimit  = 100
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
	Shell      bool              `json:"shell,omitempty"`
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
func New(backend Backend, version string, opts ...func(*mcp.ServerOptions)) *mcp.Server {
	var so mcp.ServerOptions
	for _, o := range opts {
		o(&so)
	}
	s := mcp.NewServer(&mcp.Implementation{Name: Name, Version: version}, &so)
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

// Interactive is the server option of the face whose human is at the
// other end of the line — the stdio face an orchestrator runs, where a
// dialog the client draws reaches them — and so the face may ask them
// mid-call. It speaks the handshake-era protocol, 2025-11-25 at the
// newest, and not 2026-07-28: there a server may no longer ask the user
// mid-call, it returns input_required and the client re-calls with the
// answers, and no client renders that yet, while Claude Code 2.1.76 and
// Codex 0.64 do render an elicitation. The newest version is answered
// with 2025-11-25, which a client that speaks both negotiates down to.
// When the clients move, this list moves with them; it is the one place
// that decides. A face without it — the daemon's stateless HTTP face,
// where no server-to-client request can come back — never asks, and
// every approval is the two-call path.
func Interactive(so *mcp.ServerOptions) {
	for _, v := range mcp.SupportedProtocolVersions() {
		if v < "2026-07-28" {
			so.SupportedProtocolVersions = append(so.SupportedProtocolVersions, v)
		}
	}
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
	Description: "Run a command on a node through the policy gates (PROTOCOL section 8.1): by default the line is split into words with no shell, the plan is hashed and, when the policy asks (execApproval on-risk or always on the node; the shipped allow asks for nothing), a human approves it; shell: true hands the line to the platform shell whole, for a shell builtin (ver, dir, echo on Windows), a pipe or an &&, and under on-risk or always such a line asks unless commands.allow names it exactly. By default the call waits for the job to finish (waitMs, 30 000) and returns the Job with its result: state, result.exitCode, result.stdoutTail, result.stderrTail — one call for a short command. When the job paused for an approval and the client can ask the user, the request is put to them in the client's own dialog inside this call and the call carries on to the finished Job; do not answer that dialog yourself. Returns {status:\"approval_required\", jobId, request} only when nobody was asked: show request (ACP-shaped, with options) to the user and answer with approve only with their choice, never on the user's behalf. A job still running at the deadline comes back as it is; read it with job_events.",
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(true), IdempotentHint: false, OpenWorldHint: boolPtr(true)},
	InputSchema: schema(map[string]any{
		"target":     stringProperty("node name or node id"),
		"cmd":        stringProperty("the command line, no shell"),
		"cwd":        stringProperty("home://src/api or an absolute path; never ~"),
		"env":        map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
		"timeoutSec": integerProperty("the plan's timeout, capped by durations.maxSec"),
		"egress":     booleanProperty("the command needs network access; egress: ask then needs approval"),
		"shell":      booleanProperty("hand the line to the platform shell whole (cmd.exe on Windows, /bin/sh elsewhere) instead of splitting it into words: for a shell builtin such as ver, dir or echo on Windows, a pipe or an &&. Under execApproval on-risk or always the line asks for approval unless commands.allow names the whole line exactly"),
		"waitMs":     integerProperty("wait for the job to finish for up to this many milliseconds (60 000 at most) and return it with its result; 0 returns the job as submitted; the default waits 30 000"),
	}, "target", "cmd"),
}

type execIn struct {
	Target     string            `json:"target"`
	Cmd        string            `json:"cmd"`
	Cwd        string            `json:"cwd"`
	Env        map[string]string `json:"env"`
	TimeoutSec int               `json:"timeoutSec"`
	Egress     bool              `json:"egress"`
	Shell      bool              `json:"shell"`
	// WaitMs is nil when the caller gave none: the call then waits
	// defaultWaitMs for the terminal state. A given 0 is the two-step
	// form.
	WaitMs *int `json:"waitMs"`
}

var jobEventsTool = &mcp.Tool{
	Name:        ToolJobEvents,
	Description: "Read a job's events after a cursor (a decimal seq). Without waitMs the call waits for the job to be terminal — up to 30 s, in rounds — and returns every event since the cursor in one page with the job; a full page (limit) ends it early. With waitMs, one long-poll of up to that many milliseconds (30 000 at most) for an event or a terminal state. Returns {events, nextCursor, state, job?}; job is present once the state is terminal, so a polling client holds the whole result.",
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPtr(false)},
	InputSchema: schema(map[string]any{
		"jobId":  stringProperty("the job"),
		"cursor": stringProperty("the decimal seq to read after; empty for the first event"),
		"limit":  integerProperty("at most this many events in one page"),
		"waitMs": integerProperty("one long-poll of up to this many milliseconds (30 000 at most) for an event or a terminal state; 0 returns at once; absent, wait for the terminal state up to 30 s"),
	}, "jobId"),
}

type jobEventsIn struct {
	JobID  string `json:"jobId"`
	Cursor string `json:"cursor"`
	Limit  int    `json:"limit"`
	// WaitMs is nil when the caller gave none: the call then waits for
	// the terminal state in rounds. A given value is one round.
	WaitMs *int `json:"waitMs"`
}

var approveTool = &mcp.Tool{
	Name:        ToolApprove,
	Description: "Answer an approval request with one of the options it offered — request.options[].optionId — an exec command's allow-once, allow-for-session or reject-once, a Codex command's accept, acceptForSession, decline or cancel — with the user's choice, never the agent's own: the option goes to the daemon as a selected outcome. An option that was not offered is approval_outcome_invalid (-32010) and is never read as approval. allow-for-session is a command request's third option: the daemon remembers it for exactly that plan, so offer it only when the user says so. Returns the Job.",
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(false), IdempotentHint: false, OpenWorldHint: boolPtr(false)},
	InputSchema: schema(map[string]any{
		"jobId":     stringProperty("the paused job"),
		"requestId": stringProperty("the request's requestId, from exec's approval_required result or job_events"),
		"optionId":  stringProperty("the chosen option's optionId, one of request.options[]"),
	}, "jobId", "requestId", "optionId"),
}

type approveIn struct {
	JobID     string `json:"jobId"`
	RequestID string `json:"requestId"`
	OptionID  string `json:"optionId"`
}

type face struct {
	backend Backend
}

// caller is the principal the face resolved for this request, or
// principal_unknown.
func caller(ctx context.Context) (wire.Principal, error) {
	v, ok := ctx.Value(principalKey{}).(principalValue)
	if !ok || !v.resolved {
		return wire.Principal{}, wire.NewError(wire.CodePrincipalUnknown, "principal_unknown", "no identity for the caller: pair with this node first: `reeve pair request --to https://<host>:4747`; the owner over the control endpoint needs no pairing")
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

func (f *face) exec(ctx context.Context, req *mcp.CallToolRequest, in execIn) (*mcp.CallToolResult, any, error) {
	p, err := caller(ctx)
	if err != nil {
		return failure(err)
	}
	res, err := f.backend.Exec(ctx, p, ExecRequest{Target: in.Target, Cmd: in.Cmd, Cwd: in.Cwd, Env: in.Env, TimeoutSec: in.TimeoutSec, Egress: in.Egress, Shell: in.Shell})
	if err != nil {
		return failure(err)
	}
	if res.Job == nil {
		return failure(wire.NewError(wire.CodeInternalError, "internal_error", "the daemon returned no job"))
	}
	// approved is whether the human just answered this job's request in
	// the client's dialog: the daemon's answer to the decision can still
	// read auth-required for a moment, and that is not a pause to return.
	approved := false
	if res.Approval != nil {
		job, settled, err := f.askTheHuman(ctx, req, p, res)
		if err != nil {
			return failure(err)
		}
		if settled {
			// A reject ends the job inside this call.
			if terminal(job.State) {
				return object(*job)
			}
			res.Job = job
			approved = true
		} else {
			return object(ApprovalRequired{Status: StatusApprovalRequired, JobID: res.Job.JobID, Request: *res.Approval})
		}
	}
	wait := defaultWaitMs
	if in.WaitMs != nil {
		wait = min(max(*in.WaitMs, 0), maxWaitMs)
	}
	if wait > 0 {
		job, err := f.awaitTerminal(ctx, p, res.Job, time.Duration(wait)*time.Millisecond, approved)
		if err != nil && ctx.Err() == nil {
			return failure(err)
		}
		// A cancelled call answers with the job as last seen rather than
		// an error: the job is the daemon's, not the caller's, and keeps
		// running.
		res.Job = job
	}
	return object(*res.Job)
}

// askTheHuman puts the request to the user in the client's own dialog —
// an elicitation, the one way MCP gives a server to ask mid-call — and,
// when the user picks an option the request offered, sends that option
// to the daemon as the selected outcome. The answer is the user's own and
// never passes through the agent, which is stricter than the two-call
// path where the agent relays it. settled is false when the client cannot
// ask, answered decline or cancel, or named an option the request did not
// offer: none of these is an answer, the request stays pending on the
// daemon exactly as before, and exec returns approval_required. A client
// driven by a controller may answer decline without having drawn anything;
// it is read the same way.
func (f *face) askTheHuman(ctx context.Context, req *mcp.CallToolRequest, p wire.Principal, res ExecResult) (*wire.Job, bool, error) {
	if req == nil || req.Session == nil || res.Job == nil || len(res.Approval.Options) == 0 {
		return res.Job, false, nil
	}
	ids := make([]string, 0, len(res.Approval.Options))
	for _, o := range res.Approval.Options {
		ids = append(ids, o.OptionID)
	}
	out, err := req.Session.Elicit(ctx, &mcp.ElicitParams{
		Message: res.Approval.Title + "\n" + res.Approval.Description,
		RequestedSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"decision": map[string]any{"type": "string", "enum": ids},
			},
			"required": []string{"decision"},
		},
	})
	if err != nil {
		// No elicitation capability on this client, a cancelled call, or
		// a transport that closed.
		return res.Job, false, nil
	}
	if out == nil || out.Action != "accept" {
		return res.Job, false, nil
	}
	choice, _ := out.Content["decision"].(string)
	offered := false
	for _, id := range ids {
		offered = offered || id == choice
	}
	if !offered {
		return res.Job, false, nil
	}
	j, err := f.backend.Approve(ctx, p, res.Job.JobID, res.Approval.RequestID, wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: choice})
	if err != nil {
		return res.Job, false, err
	}
	return &j, true, nil
}

// awaitTerminal reads the job in rounds until it is terminal — and then
// it is the record with its result — or paused for a human, or wait has
// passed, and returns the job as last seen. A job whose request the human
// just answered is not read as paused while the daemon is still writing
// that down.
func (f *face) awaitTerminal(ctx context.Context, p wire.Principal, job *wire.Job, wait time.Duration, approved bool) (*wire.Job, error) {
	deadline := time.Now().Add(wait)
	cursor := ""
	for {
		page, err := f.backend.JobEvents(ctx, p, job.JobID, cursor, waitPageLimit, waitChunk(deadline))
		if err != nil {
			return job, err
		}
		if page.Job != nil {
			return page.Job, nil
		}
		if page.State != "" {
			job.State = page.State
		}
		if page.State == wire.JobAuthRequired && !approved {
			// The pause outlived Exec's own wait for it; job_events has
			// the request.
			return job, nil
		}
		if page.NextCursor != "" {
			cursor = page.NextCursor
		}
		if terminal(page.State) || !time.Now().Before(deadline) {
			return job, nil
		}
	}
}

func (f *face) jobEvents(ctx context.Context, _ *mcp.CallToolRequest, in jobEventsIn) (*mcp.CallToolResult, any, error) {
	p, err := caller(ctx)
	if err != nil {
		return failure(err)
	}
	if in.WaitMs != nil {
		page, err := f.backend.JobEvents(ctx, p, in.JobID, in.Cursor, in.Limit, *in.WaitMs)
		if err != nil {
			return failure(err)
		}
		if page.Events == nil {
			page.Events = []wire.Event{}
		}
		return object(page)
	}
	// No waitMs: rounds until the job is terminal, the page is full or
	// the default wait has passed, each round reading after the last
	// event, so the page holds everything since the cursor.
	limit := waitPageLimit
	if in.Limit > 0 {
		limit = in.Limit
	}
	deadline := time.Now().Add(defaultWaitMs * time.Millisecond)
	page := EventsPage{Events: []wire.Event{}, NextCursor: in.Cursor}
	for rounds := 0; ; rounds++ {
		cur, err := f.backend.JobEvents(ctx, p, in.JobID, page.NextCursor, limit-len(page.Events), waitChunk(deadline))
		if err != nil {
			if rounds == 0 {
				return failure(err)
			}
			// The rounds before this one hold a page; the caller keeps
			// the cursor.
			break
		}
		page.Events = append(page.Events, cur.Events...)
		page.State = cur.State
		page.Job = cur.Job
		if cur.NextCursor != "" {
			page.NextCursor = cur.NextCursor
		}
		if cur.Job != nil || cur.State == wire.JobAuthRequired || len(page.Events) >= limit || !time.Now().Before(deadline) {
			break
		}
	}
	return object(page)
}

// waitChunk is the long-poll of one round: the time left, at most
// maxWaitChunkMs, and at least a millisecond.
func waitChunk(deadline time.Time) int {
	ms := int(time.Until(deadline).Milliseconds())
	return min(max(ms, 1), maxWaitChunkMs)
}

// terminal is whether a job in this state will not change again.
func terminal(state string) bool {
	switch state {
	case wire.JobCompleted, wire.JobFailed, wire.JobCanceled, wire.JobRejected:
		return true
	}
	return false
}

func (f *face) approve(ctx context.Context, _ *mcp.CallToolRequest, in approveIn) (*mcp.CallToolResult, any, error) {
	p, err := caller(ctx)
	if err != nil {
		return failure(err)
	}
	j, err := f.backend.Approve(ctx, p, in.JobID, in.RequestID, wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: in.OptionID})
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
