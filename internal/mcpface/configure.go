package mcpface

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// ToolAgentConfigure is the agent_configure tool's name. It is not in
// ToolNames: a face lists it only when its backend has the half.
const ToolAgentConfigure = "agent_configure"

// ConfigureBackend is the optional half of a Backend that switches the
// target's default profile (reeve.agent.configure): a policy mutation,
// approved per policy.configure and audited on the target. The answer is
// the Job as run returned it; its end is completed, or failed with the
// reason verify when the model call under the new profile did not answer
// (the previous default restored). A nil job is never an answer.
type ConfigureBackend interface {
	AgentConfigure(ctx context.Context, p wire.Principal, target, profile string, verify bool) (*wire.Job, error)
}

var agentConfigureTool = &mcp.Tool{
	Name:        ToolAgentConfigure,
	Description: "Make a profile the default an agent runs with on a node (PROTOCOL section 8.6): the node's machine default changes, a policy mutation (approval per policy.configure, audited). Unless verify is false, one minimal model call runs under the new profile first; when it fails the previous default stays and the job ends failed with the reason verify and the vendor's error on the job. Returns the Job: read its end with job_events. Loop over targets for a fleet change. Idempotent: configuring the profile already in default completes without a call.",
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(true), IdempotentHint: true, OpenWorldHint: boolPtr(true)},
	InputSchema: schema(map[string]any{
		"target":  stringProperty("node name or node id; empty is this node"),
		"profile": stringProperty("the profile to make the default; profile_unknown (-32602) when the node does not have it"),
		"verify":  booleanProperty("run one minimal model call under the new profile before the switch is committed (default true)"),
	}, "target", "profile"),
}

// AgentConfigureRequest is the agent_configure tool's input, spelled as
// the schema spells it. Verify is nil when the caller left it out, which
// is the protocol's default of true; a false is sent as a false.
type AgentConfigureRequest struct {
	Target  string `json:"target"`
	Profile string `json:"profile"`
	Verify  *bool  `json:"verify,omitempty"`
}

// VerifyWanted is whether the caller wants the verify call: true unless
// it sent verify:false.
func (r AgentConfigureRequest) VerifyWanted() bool {
	return r.Verify == nil || *r.Verify
}

// agentConfigure is the agent_configure tool: the arguments checked, to
// the backend's configure half, and the Job it answers as the result, in
// the shape delegate answers a job.
func (f *face) agentConfigure(ctx context.Context, _ *mcp.CallToolRequest, in AgentConfigureRequest) (*mcp.CallToolResult, any, error) {
	p, err := caller(ctx)
	if err != nil {
		return failure(err)
	}
	if in.Profile == "" {
		return failure(wire.NewError(wire.CodeInvalidParams, "profile", "profile is the profile to make the default"))
	}
	cb, ok := f.backend.(ConfigureBackend)
	if !ok {
		return failure(wire.NewError(wire.CodeMethodNotFound, "not_shipped", "this node's daemon does not serve "+ToolAgentConfigure))
	}
	job, err := cb.AgentConfigure(ctx, p, in.Target, in.Profile, in.VerifyWanted())
	if err != nil {
		return failure(err)
	}
	if job == nil || job.JobID == "" {
		return failure(wire.NewError(wire.CodeInternalError, "internal_error", "the daemon returned no job"))
	}
	return object(*job)
}
