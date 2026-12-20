package mcpface

import (
	"context"
	"strings"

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
// the summary's hash is what the confirmation binds. Cwd is Staged as an
// exec cwd: the same directory spelled the way exec takes it, so the next
// call after a push needs no translation.
type PushResult struct {
	TxID         string              `json:"txId"`
	NeedsConfirm bool                `json:"needsConfirm"`
	ManifestHash string              `json:"manifestHash"`
	Root         string              `json:"root"`
	Files        []wire.ManifestFile `json:"files"`
	TotalBytes   int64               `json:"totalBytes"`
	Excluded     []wire.Excluded     `json:"excluded"`
	Staged       string              `json:"staged,omitempty"`
	Cwd          string              `json:"cwd,omitempty"`
	Bytes        int64               `json:"bytes,omitempty"`
}

// StagedCwd is where a landed push is, as exec's cwd: a path under the
// target's home (inbox/TX by default) is home:// over it; a path that is
// already absolute or home:// — as the caller spelled dest — is itself,
// whichever OS the target runs (the spelling is the target's, not the
// proxy's, so nothing here asks the local filepath).
func StagedCwd(staged string) string {
	if staged == "" || strings.Contains(staged, "://") || strings.HasPrefix(staged, "/") || len(staged) > 2 && staged[1] == ':' && (staged[2] == '\\' || staged[2] == '/') {
		return staged
	}
	return "home://" + staged
}

// PullRequest is the pull tool's input: a job's artifacts by glob, or the
// paths under cwd on the target, written under dest on the caller's side
// (PROTOCOL section 8.3); or, with txId alone, the state of a pull
// already asked for. WaitSec bounds how long the call waits for the last
// byte before it answers downloading: DefaultPullWaitSec when omitted, 0
// to answer as soon as the manifest is known, at most MaxPullWaitSec. A
// pointer, so an omitted one is told from a zero.
type PullRequest struct {
	Target  string   `json:"target,omitempty"`
	JobID   string   `json:"jobId,omitempty"`
	Glob    string   `json:"glob,omitempty"`
	Paths   []string `json:"paths,omitempty"`
	Cwd     string   `json:"cwd,omitempty"`
	Dest    string   `json:"dest,omitempty"`
	TxID    string   `json:"txId,omitempty"`
	WaitSec *int     `json:"waitSec,omitempty"`
}

// PullFile is one file of a pull: its manifest entry, how much of it has
// landed under dest, and the signed path the target answered for it.
type PullFile struct {
	Path       string `json:"path"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256"`
	Mode       int    `json:"mode,omitempty"`
	Downloaded int64  `json:"downloaded"`
	URL        string `json:"url,omitempty"`
}

// PullBytes is what a pull has landed and what it will have.
type PullBytes struct {
	Done  int64 `json:"done"`
	Total int64 `json:"total"`
}

// PullResult is the pull's state: done once every file landed verified,
// downloading while the bytes still come (the pull goes on in the proxy;
// ask again with txId), failed with the error that ended it.
type PullResult struct {
	Status   string      `json:"status"`
	TxID     string      `json:"txId"`
	Snapshot bool        `json:"snapshot,omitempty"`
	Files    []PullFile  `json:"files"`
	Bytes    PullBytes   `json:"bytes"`
	Error    *wire.Error `json:"error,omitempty"`
}

// The pull's states.
const (
	PullDone        = "done"
	PullDownloading = "downloading"
	PullFailed      = "failed"
)

// DefaultPullWaitSec is how long a pull call waits for the last byte
// when waitSec is unset; MaxPullWaitSec is the most it may ask.
const (
	DefaultPullWaitSec = 60
	MaxPullWaitSec     = 600
)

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
	Description: "Fetch files from a node (PROTOCOL section 8.3): a job's artifacts by glob over their paths, or the paths under cwd on the node (a glob names many; a pull by paths is snapshotted on the node), each verified against its sha256 before it is written under dest, resuming a download cut before. Answers {status: done, files} when every file landed within waitSec; else {status: downloading, txId, files, bytes} while the pull goes on in the proxy: ask again with txId; or {status: failed, txId, files, error} when it ended on an error. Progress arrives as progress notifications.",
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(false), IdempotentHint: false, OpenWorldHint: boolPtr(false)},
	InputSchema: schema(map[string]any{
		"target":  stringProperty("node name or node id"),
		"jobId":   stringProperty("the job whose artifacts to fetch, over their paths under the job"),
		"glob":    stringProperty("which of the job's artifacts, over their paths under the job (\"**/*\" for all)"),
		"paths":   arrayProperty("files under cwd on the node, each a relative path or a glob (* ? [; ** for every depth), or an absolute path", "string"),
		"cwd":     stringProperty("home://... or an absolute path on the node; the node's home when empty, or the shallowest directory of the paths when every one is absolute"),
		"dest":    stringProperty("the local directory to write them under, an absolute path"),
		"txId":    stringProperty("the txId of a pull that answered downloading: asks its state, waits waitSec more"),
		"waitSec": integerProperty("how long to wait for the last byte before the answer says downloading (0 to 600; 60 when omitted; 0 answers once the manifest is known)"),
	}),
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
	res.Cwd = StagedCwd(res.Staged)
	return object(res)
}

func (f *face) pull(ctx context.Context, req *mcp.CallToolRequest, in PullRequest) (*mcp.CallToolResult, any, error) {
	// The schema requires nothing, since a pull by txId carries only its
	// txId: the shape is checked here, before the backend.
	switch {
	case in.TxID != "":
		if in.Target != "" || in.JobID != "" || in.Glob != "" || len(in.Paths) > 0 || in.Cwd != "" || in.Dest != "" {
			return failure(wire.NewError(wire.CodeInvalidParams, "txId", "a pull by txId takes no target, job, glob, paths, cwd or dest"))
		}
	case in.Dest == "":
		return failure(wire.NewError(wire.CodeInvalidParams, "dest", "name the directory to write under"))
	case in.JobID == "" && len(in.Paths) == 0:
		return failure(wire.NewError(wire.CodeInvalidParams, "paths", "name a job or paths"))
	case in.JobID != "" && len(in.Paths) > 0:
		return failure(wire.NewError(wire.CodeInvalidParams, "paths", "name a job or paths, not both"))
	}
	if in.WaitSec != nil && (*in.WaitSec < 0 || *in.WaitSec > MaxPullWaitSec) {
		return failure(wire.Errf(wire.CodeInvalidParams, "waitSec", "waitSec %d is not between 0 and %d", *in.WaitSec, MaxPullWaitSec))
	}
	p, err := caller(ctx)
	if err != nil {
		return failure(err)
	}
	tb, ok := f.backend.(TransferBackend)
	if !ok {
		return notOnThisFace(ToolPull)
	}
	ctx = withProgress(ctx, progressNotifier(req))
	res, err := tb.Pull(ctx, p, in)
	if err != nil {
		return failure(err)
	}
	if res.Files == nil {
		res.Files = []PullFile{}
	}
	// The bytes are the files', so the two never disagree.
	res.Bytes = PullBytes{}
	for _, file := range res.Files {
		res.Bytes.Done += file.Downloaded
		res.Bytes.Total += file.Size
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
