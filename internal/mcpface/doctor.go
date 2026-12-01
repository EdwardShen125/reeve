package mcpface

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// The setup, doctor and login tools (PROTOCOL section 8.7, M6): doctor
// turns a node's card into findings, each with its exact fix; setup
// installs an agent on a node through the vendor's official installer,
// as a plan a human always approves; agent_login runs the vendor's login
// as a detached job and hands the human the URL and the code. Each is
// registered only over a Backend with its half, as the profile tools are
// (profile.go, configure.go), so a face without the half does not list it.

const (
	// ToolDoctor is the doctor tool's name. It is not in ToolNames: a
	// face lists it only when its backend has the half.
	ToolDoctor = "doctor"
	// ToolSetup is the setup tool's name, listed as doctor is.
	ToolSetup = "setup"
	// ToolAgentLogin is the agent_login tool's name, listed as doctor is.
	ToolAgentLogin = "agent_login"
)

// Finding is one doctor finding (PROTOCOL section 8.7): what it is about
// (subject), how it reads on the card (state), and the exact fix when
// there is one: the vendor's install command, the login command, the
// policy key. It is the shape of reeve.doctor's answer and of the doctor
// tool's, so the client and the face share this one type.
type Finding struct {
	Subject string `json:"subject"`
	State   string `json:"state"`
	Fix     string `json:"fix,omitempty"`
}

// DoctorBackend is the optional half of a Backend that turns the card of
// the node target names into findings (reeve.doctor): read-only, the
// card's facts with the fix for each. A nil list is an empty one.
type DoctorBackend interface {
	Doctor(ctx context.Context, p wire.Principal, target string) ([]Finding, error)
}

// SetupBackend is the optional half of a Backend that prepares the
// install plan for agent on the node target names (reeve.setup.prepare):
// the vendor's official installer as an exec plan, approval always
// required (approvalKinds ["install"]). A nil plan is never an answer;
// the face turns one into internal_error.
type SetupBackend interface {
	SetupPrepare(ctx context.Context, p wire.Principal, target, agent string) (*wire.Plan, error)
}

// PlanRunner is the half of a Backend that runs a plan prepared already
// (reeve.exec.run {planId}), as Exec runs the plan it prepared itself:
// the Job, or approval_required once the job paused, with the request
// nobody has decided. The setup tool needs it behind its half: the
// install plan runs through the normal exec gates under its own id, not
// through a second prepare.
type PlanRunner interface {
	RunPlan(ctx context.Context, p wire.Principal, target string, plan wire.Plan) (ExecResult, error)
}

// LoginBackend is the optional half of a Backend that starts the
// vendor's login for agent on the node target names (reeve.agent.login):
// a detached Job, which for Codex pauses in auth-required once an
// auth.required event carried the URL and the code, and for Claude Code
// ends failed, its login needing a terminal. The backend awaits that
// pause as Exec awaits a plan that needs approval, so the job it answers
// is already the one the human has to act on. A nil job is never an
// answer.
type LoginBackend interface {
	AgentLogin(ctx context.Context, p wire.Principal, target, agent string) (*wire.Job, error)
}

// Optional is a Backend's word on which of the tools listed only over a
// Backend with their half the daemon behind it serves: the proxy's
// backend has every half it can route and the daemon's hello advertises
// the RPC behind each (OptionalToolNames), so the face lists a tool only
// when Serves names it. A daemon's own backend does not implement
// Optional: every half it has is served.
type Optional interface {
	Serves(tool string) bool
}

// Findings is the doctor tool's answer: {findings:[{subject, state, fix?}]}.
type Findings struct {
	Findings []Finding `json:"findings"`
}

// SetupApprovalRequired is the setup result while the install job waits
// for a human: the whole install plan, so the orchestrator shows what
// will run, and the request to answer with approve.
type SetupApprovalRequired struct {
	Status  string               `json:"status"`
	JobID   string               `json:"jobId"`
	Plan    wire.Plan            `json:"plan"`
	Request wire.ApprovalRequest `json:"request"`
}

// LoginLine is the sentence a human reads off an auth.required payload
// (wire.AuthRequiredPayload, PROTOCOL 8.7): open the URL, enter the
// code; how long the code is good for and the vendor's own prompt when
// the CLI gave them.
func LoginLine(a wire.AuthRequiredPayload) string {
	line := fmt.Sprintf("Login for %s: open %s and enter the code %s", a.Agent, a.URL, a.Code)
	if a.ExpiresInSec > 0 {
		line += " (expires in " + strconv.Itoa(a.ExpiresInSec) + "s)"
	}
	line += "."
	if a.Prompt != "" {
		line += " " + a.Prompt
	}
	return line
}

var doctorTool = &mcp.Tool{
	Name:        ToolDoctor,
	Description: "Turn a node's card into findings (PROTOCOL section 8.7): an agent missing, an auth that expired, a profile whose endpoint fails, a network without TLS, each with the exact fix: the vendor's install command for the platform, the login command, the policy key. Run it before delegate fails. target is a node name or node id; empty is this node. Read-only.",
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, DestructiveHint: boolPtr(false), IdempotentHint: true, OpenWorldHint: boolPtr(false)},
	InputSchema: schema(map[string]any{
		"target": stringProperty("node name or node id; empty for this node"),
	}),
}

// DoctorRequest is the doctor tool's input, spelled as the schema spells it.
type DoctorRequest struct {
	Target string `json:"target"`
}

var setupTool = &mcp.Tool{
	Name:        ToolSetup,
	Description: "Install an agent on a node (PROTOCOL section 8.7): the node prepares a plan whose command is the vendor's official installer for its platform (Codex: chatgpt.com/codex/install.sh or install.ps1, brew, winget; Claude Code: claude.ai/install.sh or install.ps1, brew, winget; reeve hosts no binaries), and runs it through the policy gates as exec does. A human always approves: the answer is {status:\"approval_required\", jobId, plan, request}; render plan and request to the user, answer with approve only with their choice, then read the job with job_events. The daemon re-probes the card at the end. doctor names the fix to run when it is not an install.",
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(true), IdempotentHint: false, OpenWorldHint: boolPtr(true)},
	InputSchema: schema(map[string]any{
		"target": stringProperty("node name or node id"),
		"agent":  enumProperty("the agent to install: codex or claude", "codex", "claude"),
	}, "target", "agent"),
}

// SetupRequest is the setup tool's input, spelled as the schema spells it.
type SetupRequest struct {
	Target string `json:"target"`
	Agent  string `json:"agent"`
}

var agentLoginTool = &mcp.Tool{
	Name:        ToolAgentLogin,
	Description: "Log an agent into its vendor on a node (PROTOCOL section 8.7): runs the vendor's login as a detached job; the token lands in the vendor's own storage on the node and reeve never reads it. Returns the Job; for Codex it pauses in auth-required and this answer's text carries the URL to open and the code to enter, from any device, then the job completes on its own. Claude Code's login needs a browser and a pasted code: the job ends failed and its text names `claude setup-token`; run that on a machine with a browser. Read the end with job_events.",
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(false), IdempotentHint: false, OpenWorldHint: boolPtr(true)},
	InputSchema: schema(map[string]any{
		"target": stringProperty("node name or node id"),
		"agent":  enumProperty("the agent to log in: codex or claude", "codex", "claude"),
	}, "target", "agent"),
}

// LoginRequest is the agent_login tool's input, spelled as the schema
// spells it.
type LoginRequest struct {
	Target string `json:"target"`
	Agent  string `json:"agent"`
}

// doctor is the doctor tool: the arguments to the backend's doctor half,
// the findings as the result, an empty list for a nil one.
func (f *face) doctor(ctx context.Context, _ *mcp.CallToolRequest, in DoctorRequest) (*mcp.CallToolResult, any, error) {
	p, err := caller(ctx)
	if err != nil {
		return failure(err)
	}
	db, ok := f.backend.(DoctorBackend)
	if !ok {
		return failure(notShipped(ToolDoctor))
	}
	findings, err := db.Doctor(ctx, p, in.Target)
	if err != nil {
		return failure(err)
	}
	if findings == nil {
		findings = []Finding{}
	}
	return object(Findings{Findings: findings})
}

// setup is the setup tool: the install plan prepared by the backend's
// setup half, then run through the backend's PlanRunner half exactly as
// the exec tool runs its own plan, in one call. The answer is
// approval_required with the whole plan and the request when the job
// paused (approval is always required for an install), else the Job.
func (f *face) setup(ctx context.Context, _ *mcp.CallToolRequest, in SetupRequest) (*mcp.CallToolResult, any, error) {
	p, err := caller(ctx)
	if err != nil {
		return failure(err)
	}
	if in.Agent == "" {
		return failure(wire.NewError(wire.CodeInvalidParams, "agent", "agent is the agent to install: codex or claude"))
	}
	sb, ok := f.backend.(SetupBackend)
	if !ok {
		return failure(notShipped(ToolSetup))
	}
	plan, err := sb.SetupPrepare(ctx, p, in.Target, in.Agent)
	if err != nil {
		return failure(err)
	}
	if plan == nil || plan.PlanID == "" {
		return failure(wire.NewError(wire.CodeInternalError, "internal_error", "the daemon returned no plan"))
	}
	runner, ok := f.backend.(PlanRunner)
	if !ok {
		return failure(notShipped(ToolSetup))
	}
	res, err := runner.RunPlan(ctx, p, in.Target, *plan)
	if err != nil {
		return failure(err)
	}
	if res.Job == nil || res.Job.JobID == "" {
		return failure(wire.NewError(wire.CodeInternalError, "internal_error", "the daemon returned no job"))
	}
	if res.Approval != nil {
		return object(SetupApprovalRequired{Status: StatusApprovalRequired, JobID: res.Job.JobID, Plan: *plan, Request: *res.Approval})
	}
	return object(*res.Job)
}

// agentLogin is the agent_login tool: the Job as the result, and, when
// the job waits for the human, the URL and the code from the latest
// auth.required event as a second text, read once off the job's events
// as the exec tool reads its pending request. An events page that cannot
// be read still answers the Job: the code is on job_events.
func (f *face) agentLogin(ctx context.Context, _ *mcp.CallToolRequest, in LoginRequest) (*mcp.CallToolResult, any, error) {
	p, err := caller(ctx)
	if err != nil {
		return failure(err)
	}
	if in.Agent == "" {
		return failure(wire.NewError(wire.CodeInvalidParams, "agent", "agent is the agent to log in: codex or claude"))
	}
	lb, ok := f.backend.(LoginBackend)
	if !ok {
		return failure(notShipped(ToolAgentLogin))
	}
	job, err := lb.AgentLogin(ctx, p, in.Target, in.Agent)
	if err != nil {
		return failure(err)
	}
	if job == nil || job.JobID == "" {
		return failure(wire.NewError(wire.CodeInternalError, "internal_error", "the daemon returned no job"))
	}
	res, _, err := object(*job)
	if err != nil {
		return res, nil, err
	}
	if job.State != wire.JobAuthRequired {
		return res, nil, nil
	}
	if auth, ok := f.loginAuth(ctx, p, job.JobID); ok {
		res.Content = append(res.Content, &mcp.TextContent{Text: LoginLine(auth)})
	}
	return res, nil, nil
}

// loginAuth is the latest auth.required event of the job, read once.
func (f *face) loginAuth(ctx context.Context, p wire.Principal, jobID string) (wire.AuthRequiredPayload, bool) {
	page, err := f.backend.JobEvents(ctx, p, jobID, "", 0, 0)
	if err != nil {
		return wire.AuthRequiredPayload{}, false
	}
	var latest wire.AuthRequiredPayload
	found := false
	for _, e := range page.Events {
		if e.Kind != wire.EvAuthRequired {
			continue
		}
		var a wire.AuthRequiredPayload
		if json.Unmarshal(e.Payload, &a) == nil {
			latest, found = a, true
		}
	}
	return latest, found
}

// notShipped is the refusal of a tool whose half the backend lacks.
func notShipped(tool string) error {
	return wire.NewError(wire.CodeMethodNotFound, "not_shipped", "this node's daemon does not serve "+tool)
}
