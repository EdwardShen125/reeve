package mcpface

import (
	"context"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// The delegate tool (PROTOCOL section 12, M5): hands a task to the agent
// installed on the target (section 8.2). Unlike the transfer tools, it is
// registered only over a Backend with the DelegateBackend half, so a face
// without the half does not list it at all.

// ToolDelegate is the delegate tool's name. It is not in ToolNames: a
// face lists it only when its backend has the half.
const ToolDelegate = "delegate"

// delegateSyncs are the values of sync, in the table's order.
var delegateSyncs = []string{"wip", "head", "none"}

var delegateTool = &mcp.Tool{
	Name:        ToolDelegate,
	Description: "Hand a task to the agent installed on a node (PROTOCOL section 8.2): the node syncs the repo (wip, head or none), runs the agent on the task, and leaves the patch and its outputs as the job's artifacts. No approval up front: the agent's own permission requests come back as approval_required, on this answer when the job has already paused and otherwise through job_events, and are answered with approve, only with the user's choice once the request is shown to them. Returns the Job; read its progress with job_events, and its artifacts with pull or the reeve://jobs resources.",
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(true), IdempotentHint: false, OpenWorldHint: boolPtr(true)},
	InputSchema: schema(map[string]any{
		"target":     stringProperty("node name or node id; empty is this node"),
		"task":       stringProperty("what the agent is asked to do"),
		"agent":      stringProperty("the agent to run; the target's policy.delegate.default when empty"),
		"profile":    stringProperty("the agent profile to run it with"),
		"repo":       stringProperty("the repository the agent works in: home://src/api or an absolute path"),
		"sync":       enumProperty("how the repository reaches the target: wip (HEAD and the uncommitted work), head (HEAD only) or none", delegateSyncs...),
		"sessionId":  stringProperty("a vendor session to continue"),
		"timeoutSec": integerAtLeast(1, "how long the job may run, in seconds; capped by durations.maxSec"),
	}, "target", "task"),
}

// enumProperty is a string property with a closed set of values.
func enumProperty(description string, values ...string) map[string]any {
	enum := make([]any, len(values))
	for i, v := range values {
		enum[i] = v
	}
	return map[string]any{"type": "string", "enum": enum, "description": description}
}

// integerAtLeast is an integer property with a lower bound.
func integerAtLeast(min int, description string) map[string]any {
	p := integerProperty(description)
	p["minimum"] = min
	return p
}

// checkDelegate refuses what the schema cannot say on its own, before the
// backend is touched: a task (an empty string is still a string), a sync
// among its three values or none, and a timeoutSec that, when it is sent,
// is at least 1 (zero is the caller leaving it out).
func checkDelegate(in DelegateRequest) error {
	if in.Task == "" {
		return wire.NewError(wire.CodeInvalidParams, "task", "task is what the agent is asked to do")
	}
	if in.Sync != "" && !slices.Contains(delegateSyncs, in.Sync) {
		return wire.Errf(wire.CodeInvalidParams, "sync", "sync %q is not one of wip, head or none", in.Sync)
	}
	if in.TimeoutSec < 0 {
		return wire.Errf(wire.CodeInvalidParams, "timeoutSec", "timeoutSec %d is under 1", in.TimeoutSec)
	}
	return nil
}

// delegate is the delegate tool: the arguments as they are, checked, to
// the backend's delegate half, and the Job it answers as the result, in
// the shape exec answers a running job. There is no approval up front
// (policy.delegate), so the Job is the only shape; the agent's own
// permission requests surface on it later, through job_events.
func (f *face) delegate(ctx context.Context, _ *mcp.CallToolRequest, in DelegateRequest) (*mcp.CallToolResult, any, error) {
	p, err := caller(ctx)
	if err != nil {
		return failure(err)
	}
	if err := checkDelegate(in); err != nil {
		return failure(err)
	}
	db, ok := f.backend.(DelegateBackend)
	if !ok {
		return failure(wire.NewError(wire.CodeMethodNotFound, "not_shipped", "this node's daemon does not serve "+ToolDelegate))
	}
	job, err := db.Delegate(ctx, p, in)
	if err != nil {
		return failure(err)
	}
	if job.JobID == "" {
		return failure(wire.NewError(wire.CodeInternalError, "internal_error", "the daemon returned no job"))
	}
	return object(job)
}
