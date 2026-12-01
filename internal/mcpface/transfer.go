package mcpface

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// The transfer tools of the PROTOCOL section 12 table (M4): push and pull
// run on the proxy, which has the local tree or the local disk to write,
// and the daemon's face lists them and answers proxy_only; fetch runs on
// the target.

// TransferBackend is the transfer half of a Backend, optional so a face
// can be built before the target ships it: push and pull from a local
// path, fetch as a job on the target. The same error contract as Backend.
type TransferBackend interface {
	Push(ctx context.Context, p wire.Principal, req PushRequest) (PushResult, error)
	Pull(ctx context.Context, p wire.Principal, req PullRequest) (PullResult, error)
	Fetch(ctx context.Context, p wire.Principal, req FetchRequest) (ExecResult, error)
}

// PushRequest is the push tool's input: src is the local tree to send,
// ignore names globs to leave out on top of the usual rules. The first
// call answers PushResult with what needs a confirmation; the second
// carries the txId it answered and confirmHash, the manifest hash, and
// lands the transfer.
type PushRequest struct {
	Target      string   `json:"target"`
	Src         string   `json:"src"`
	Ignore      []string `json:"ignore,omitempty"`
	TxID        string   `json:"txId,omitempty"`
	ConfirmHash string   `json:"confirmHash,omitempty"`
}

// PushResult is the manifest summary, whether a human must confirm it, and
// once landed where the files are. Files is empty when NeedsConfirm, since
// the summary's hash is what the confirmation binds.
type PushResult struct {
	TxID         string              `json:"txId"`
	NeedsConfirm bool                `json:"needsConfirm"`
	ManifestHash string              `json:"manifestHash"`
	Root         string              `json:"root"`
	Files        []wire.ManifestFile `json:"files"`
	TotalBytes   int64               `json:"totalBytes"`
	Excluded     []wire.Excluded     `json:"excluded"`
	Staged       string              `json:"staged,omitempty"`
	Bytes        int64               `json:"bytes,omitempty"`
}

// PullRequest is the pull tool's input: a job's artifacts by glob, written
// under dest on the caller's side.
type PullRequest struct {
	Target string `json:"target"`
	JobID  string `json:"jobId"`
	Glob   string `json:"glob"`
	Dest   string `json:"dest"`
}

// PullResult is what pull wrote, each file verified against its sha256.
type PullResult struct {
	Files []wire.ManifestFile `json:"files"`
}

// FetchRequest is the fetch tool's input: the target downloads url to
// dest, verifies sha256 before the job starts, and answers the Job.
type FetchRequest struct {
	Target string `json:"target"`
	URL    string `json:"url"`
	Dest   string `json:"dest"`
	SHA256 string `json:"sha256"`
}

var pushTool = &mcp.Tool{
	Name:        ToolPush,
	Description: "Send a local tree to a node (PROTOCOL section 8.3), as content-addressed chunks. Step one answers {txId, manifestHash, root, files, totalBytes, excluded, needsConfirm}; when needsConfirm is true nothing was sent: show the summary, and call again with txId and confirmHash (the manifestHash) to upload and land it under home://inbox/TX. When false, the call already landed and answers staged and bytes.",
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(true), IdempotentHint: false, OpenWorldHint: boolPtr(false)},
	InputSchema: schema(map[string]any{
		"target":      stringProperty("node name or node id"),
		"src":         stringProperty("the local tree to send, an absolute path"),
		"ignore":      arrayProperty("additional globs to leave out, on top of .gitignore, .reeveignore and the policy's rules", "string"),
		"txId":        stringProperty("step two: the transfer the first call answered"),
		"confirmHash": stringProperty("step two: the manifestHash the first call answered"),
	}, "target", "src"),
}

var pullTool = &mcp.Tool{
	Name:        ToolPull,
	Description: "Fetch a job's artifacts from a node (PROTOCOL section 8.3) by glob over the artifact paths, each verified against its sha256 before it is written under dest. Answers {files:[{path, size, sha256}]}.",
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(false), IdempotentHint: false, OpenWorldHint: boolPtr(false)},
	InputSchema: schema(map[string]any{
		"target": stringProperty("node name or node id"),
		"jobId":  stringProperty("the job whose artifacts to fetch"),
		"glob":   stringProperty("which artifacts, over their paths under the job (\"**/*\" for all)"),
		"dest":   stringProperty("the local directory to write them under, an absolute path"),
	}, "target", "jobId", "glob", "dest"),
}

var fetchTool = &mcp.Tool{
	Name:        ToolFetch,
	Description: "Have a node download a file itself (PROTOCOL section 7): the target fetches url, verifies sha256 before anything runs, and writes dest. Answers the Job, or approval_required when the policy asks: show the request to the user, and approve only with their choice.",
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(true), IdempotentHint: false, OpenWorldHint: boolPtr(true)},
	InputSchema: schema(map[string]any{
		"target": stringProperty("node name or node id"),
		"url":    stringProperty("what to download, http or https"),
		"dest":   stringProperty("where it lands on the target: home://... or an absolute path"),
		"sha256": stringProperty("the digest the bytes must have, sha256:<hex>"),
	}, "target", "url", "dest", "sha256"),
}

func (f *face) push(ctx context.Context, _ *mcp.CallToolRequest, in PushRequest) (*mcp.CallToolResult, any, error) {
	p, err := caller(ctx)
	if err != nil {
		return failure(err)
	}
	tb, ok := f.backend.(TransferBackend)
	if !ok {
		return notOnThisFace(ToolPush)
	}
	res, err := tb.Push(ctx, p, in)
	if err != nil {
		return failure(err)
	}
	return object(res)
}

func (f *face) pull(ctx context.Context, _ *mcp.CallToolRequest, in PullRequest) (*mcp.CallToolResult, any, error) {
	p, err := caller(ctx)
	if err != nil {
		return failure(err)
	}
	tb, ok := f.backend.(TransferBackend)
	if !ok {
		return notOnThisFace(ToolPull)
	}
	res, err := tb.Pull(ctx, p, in)
	if err != nil {
		return failure(err)
	}
	if res.Files == nil {
		res.Files = []wire.ManifestFile{}
	}
	return object(res)
}

func (f *face) fetch(ctx context.Context, _ *mcp.CallToolRequest, in FetchRequest) (*mcp.CallToolResult, any, error) {
	p, err := caller(ctx)
	if err != nil {
		return failure(err)
	}
	tb, ok := f.backend.(TransferBackend)
	if !ok {
		return notOnThisFace(ToolFetch)
	}
	res, err := tb.Fetch(ctx, p, in)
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

// notOnThisFace is the refusal of a tool this face lists but its backend
// does not run: push and pull live on the proxy (reeve mcp serve), and a
// daemon too old for fetch says so the same way.
func notOnThisFace(tool string) (*mcp.CallToolResult, any, error) {
	reason, message := "proxy_only", tool+" runs on the proxy: call it through `reeve mcp serve`"
	if tool == ToolFetch {
		reason, message = "transfer_unsupported", "this node's daemon does not serve "+tool
	}
	return failure(wire.NewError(wire.CodeMethodNotFound, reason, message))
}
