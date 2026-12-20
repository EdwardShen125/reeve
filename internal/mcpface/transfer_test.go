package mcpface

import (
	"context"
	"encoding/json"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// fakeTransfer is a Backend with the transfer tools, remembering what it
// was asked so a test sees the arguments the face handed over.
type fakeTransfer struct {
	fakeBackend
	push   PushRequest
	pull   PullRequest
	fetch  FetchRequest
	landed *PushResult // the answer of a landed step, when set
}

func (f *fakeTransfer) Push(_ context.Context, p wire.Principal, r PushRequest) (PushResult, error) {
	f.seen(p)
	f.push = r
	if f.landed != nil {
		return *f.landed, nil
	}
	return PushResult{TxID: "t-1", NeedsConfirm: true, ManifestHash: "sha256:aa", Root: "home://src/api", Files: []wire.ManifestFile{{Path: "Program.cs", Size: 1820, SHA256: "sha256:cc"}}, TotalBytes: 1820, Excluded: []wire.Excluded{{Path: ".env.local", Reason: "secret-pattern"}}}, nil
}

func (f *fakeTransfer) Pull(_ context.Context, p wire.Principal, r PullRequest) (PullResult, error) {
	f.seen(p)
	f.pull = r
	return PullResult{Status: "done", TxID: "t-1", Files: []PullFile{{Path: "out/a.txt", Size: 4, SHA256: "sha256:dd", Downloaded: 4}}}, nil
}

// progressTransfer reports progress from pull as a long tool does.
type progressTransfer struct {
	fakeTransfer
}

func (f *progressTransfer) Pull(ctx context.Context, _ wire.Principal, _ PullRequest) (PullResult, error) {
	NotifyProgress(ctx, 1, 3, "out/a.txt")
	NotifyProgress(ctx, 2, 3, "out/b.txt")
	return PullResult{Status: "done", Files: []PullFile{}}, nil
}

// pull's input is checked in the face, since the schema's required list
// cannot say "dest, or txId alone": a pull by txId takes nothing else, a
// new pull takes dest and one of a job or paths, waitSec is bounded, and
// the schema itself requires nothing.
func TestPullChecksItsInput(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	f := &fakeTransfer{}
	cs := connect(t, ctx, f)
	for _, bad := range []struct {
		name, reason string
		in           map[string]any
	}{
		{"txId with dest", "txId", map[string]any{"txId": "t-9", "dest": "/tmp/x"}},
		{"txId with paths", "txId", map[string]any{"txId": "t-9", "paths": []any{"a.txt"}}},
		{"txId with target", "txId", map[string]any{"txId": "t-9", "target": "mac-studio"}},
		{"txId with glob", "txId", map[string]any{"txId": "t-9", "glob": "**/*"}},
		{"txId with cwd", "txId", map[string]any{"txId": "t-9", "cwd": "home://"}},
		{"no dest", "dest", map[string]any{"target": "mac-studio", "jobId": "j-1"}},
		{"neither job nor paths", "paths", map[string]any{"target": "mac-studio", "dest": "/tmp/x"}},
		{"both job and paths", "paths", map[string]any{"target": "mac-studio", "dest": "/tmp/x", "jobId": "j-1", "paths": []any{"a.txt"}}},
		{"waitSec over 600", "waitSec", map[string]any{"target": "mac-studio", "dest": "/tmp/x", "jobId": "j-1", "waitSec": 601}},
		{"waitSec under 0", "waitSec", map[string]any{"target": "mac-studio", "dest": "/tmp/x", "jobId": "j-1", "waitSec": -1}},
	} {
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: ToolPull, Arguments: bad.in})
		if err != nil {
			t.Fatalf("%s: %v", bad.name, err)
		}
		e := errorOf(t, structured(t, res))
		if !res.IsError || e.Code != wire.CodeInvalidParams || e.Data.Reason != bad.reason {
			t.Errorf("%s: isError %v, error %+v, want -32602 %s", bad.name, res.IsError, e, bad.reason)
		}
	}
	if f.pull.Target != "" || f.pull.JobID != "" || f.pull.Dest != "" || f.pull.TxID != "" || len(f.pull.Paths) != 0 {
		t.Fatalf("a refused pull reached the backend: %+v", f.pull)
	}
	res, _, _ := call(t, cs, ctx, ToolPull, map[string]any{"txId": "t-9", "waitSec": 5})
	if res.IsError || f.pull.TxID != "t-9" || f.pull.WaitSec == nil || *f.pull.WaitSec != 5 || f.pull.Target != "" || len(f.pull.Paths) != 0 {
		t.Fatalf("a pull by txId: isError %v, asked %+v", res.IsError, f.pull)
	}
	res, _, _ = call(t, cs, ctx, ToolPull, map[string]any{"target": "mac-studio", "dest": "/tmp/x", "paths": []any{"*.log", "b.txt"}, "cwd": "home://logs", "waitSec": 600})
	if res.IsError || f.pull.Paths == nil || len(f.pull.Paths) != 2 || f.pull.Paths[0] != "*.log" || f.pull.Cwd != "home://logs" || f.pull.WaitSec == nil || *f.pull.WaitSec != 600 {
		t.Fatalf("a pull by paths: isError %v, asked %+v", res.IsError, f.pull)
	}
	// An omitted waitSec is nil and a sent 0 is a zero: the backend tells
	// the default from the manifest-only ask.
	res, _, _ = call(t, cs, ctx, ToolPull, map[string]any{"target": "mac-studio", "dest": "/tmp/x", "jobId": "j-1", "waitSec": 0})
	if res.IsError || f.pull.WaitSec == nil || *f.pull.WaitSec != 0 {
		t.Fatalf("waitSec 0: isError %v, asked %+v", res.IsError, f.pull)
	}
	res, _, _ = call(t, cs, ctx, ToolPull, map[string]any{"target": "mac-studio", "dest": "/tmp/x", "jobId": "j-1"})
	if res.IsError || f.pull.WaitSec != nil {
		t.Fatalf("waitSec omitted: isError %v, asked %+v", res.IsError, f.pull)
	}
	// The schema requires nothing: a txId lookup carries only its txId.
	raw, _ := json.Marshal(pullTool.InputSchema)
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	if req, _ := schema["required"].([]any); len(req) != 0 {
		t.Fatalf("pull's schema requires %v", req)
	}
}

// Progress a tool reports reaches the caller as progress notifications
// under the token the call named, and nobody else: a call without a token
// gets none.
func TestPullReportsProgressToTheCaller(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	var mu sync.Mutex
	var got []mcp.ProgressNotificationParams
	cs := connectOpts(t, ctx, &progressTransfer{}, &mcp.ClientOptions{
		ProgressNotificationHandler: func(_ context.Context, r *mcp.ProgressNotificationClientRequest) {
			mu.Lock()
			defer mu.Unlock()
			got = append(got, *r.Params)
		},
	})
	withToken := func(token any) {
		t.Helper()
		params := &mcp.CallToolParams{Name: ToolPull, Arguments: map[string]any{"target": "mac-studio", "jobId": "j-1", "glob": "**", "dest": "/tmp/x"}}
		if token != nil {
			params.SetProgressToken(token)
		}
		res, err := cs.CallTool(ctx, params)
		if err != nil || res.IsError {
			t.Fatalf("pull: %v %+v", err, res)
		}
	}
	withToken("tok-7")
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || got[0].Progress != 1 || got[0].Total != 3 || got[0].Message != "out/a.txt" || got[0].ProgressToken != "tok-7" || got[1].Progress != 2 || got[1].Message != "out/b.txt" {
		t.Fatalf("progress %+v", got)
	}
	withToken(nil)
	time.Sleep(50 * time.Millisecond)
	if len(got) != 2 {
		t.Fatalf("a call without a token got progress: %v", got[2:])
	}
}

func (f *fakeTransfer) Fetch(_ context.Context, p wire.Principal, r FetchRequest) (ExecResult, error) {
	f.seen(p)
	f.fetch = r
	return ExecResult{Job: &wire.Job{JobID: "j-1", Op: wire.OpTransferPush}}, nil
}

// tools/list carries push, pull and fetch with the table's annotations,
// required keys and closed schemas.
func TestTransferToolsAreListedWithTheTablesAnnotations(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, &fakeTransfer{})
	res, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]*mcp.Tool{}
	for _, tool := range res.Tools {
		byName[tool.Name] = tool
	}
	want := map[string][4]string{
		ToolPush:  {"false", "true", "false", "false"},
		ToolPull:  {"false", "false", "false", "false"},
		ToolFetch: {"false", "true", "false", "true"},
	}
	required := map[string][]string{
		ToolPush:  {"target", "src"},
		ToolPull:  {},
		ToolFetch: {"target", "url", "dest", "sha256"},
	}
	for name, w := range want {
		tool := byName[name]
		if tool == nil {
			t.Fatalf("%s is not listed", name)
		}
		a := tool.Annotations
		hint := func(b *bool) string {
			if b == nil {
				return ""
			}
			return boolString(*b)
		}
		if got := [4]string{boolString(a.ReadOnlyHint), hint(a.DestructiveHint), boolString(a.IdempotentHint), hint(a.OpenWorldHint)}; got != w {
			t.Errorf("%s annotations %v, want %v", name, got, w)
		}
		raw, _ := json.Marshal(tool.InputSchema)
		var schema map[string]any
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatalf("%s inputSchema: %v", name, err)
		}
		if schema["type"] != "object" || schema["additionalProperties"] != false {
			t.Errorf("%s inputSchema %s", name, raw)
		}
		var req []string
		if listed, ok := schema["required"].([]any); ok {
			for _, r := range listed {
				req = append(req, r.(string))
			}
		}
		slices.Sort(req)
		wantRequired := slices.Clone(required[name])
		slices.Sort(wantRequired)
		if !slices.Equal(req, wantRequired) {
			t.Errorf("%s required %v, want %v", name, req, required[name])
		}
		if tool.Description == "" {
			t.Errorf("%s has no description", name)
		}
	}
	// The table's order, as far as it is shipped.
	if !slices.Contains(ToolNames, ToolPush) || ToolNames[len(ToolNames)-1] != ToolFetch {
		t.Fatalf("table order %v", ToolNames)
	}
}

// A landed push answers the directory as an exec cwd: the next call after
// it is an exec in that directory, with no translation in between — the
// default inbox landing under home://, and a dest the caller spelled
// absolute, on either OS, as it is.
func TestPushLandedAnswersTheCwdToExecIn(t *testing.T) {
	for staged, want := range map[string]string{
		"inbox/t-1":                 "home://inbox/t-1",
		"home://src/api-deploy":     "home://src/api-deploy",
		"/opt/app":                  "/opt/app",
		`C:\Users\x\src\api-deploy`: `C:\Users\x\src\api-deploy`,
		"D:/work/api-deploy":        "D:/work/api-deploy",
		"//server/share/api-deploy": "//server/share/api-deploy",
	} {
		f := &fakeTransfer{}
		f.landed = &PushResult{TxID: "t-1", Root: "home://src/api", Files: []wire.ManifestFile{}, Excluded: []wire.Excluded{}, Staged: staged, Bytes: 1820}
		ctx := WithPrincipal(context.Background(), owner, true)
		cs := connect(t, ctx, f)
		_, obj, text := call(t, cs, ctx, ToolPush, map[string]any{"target": "mac-studio", "src": "home://src/api", "txId": "t-1", "confirmHash": "sha256:aa"})
		var got PushResult
		if err := json.Unmarshal([]byte(text), &got); err != nil || got.Cwd != want || got.Staged != staged || got.Bytes != 1820 {
			t.Errorf("staged %q: cwd %q, want %q: %s", staged, got.Cwd, want, text)
		}
		_ = obj
	}
	// A confirmation step has landed nothing and names no cwd.
	f := &fakeTransfer{}
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, f)
	_, obj, _ := call(t, cs, ctx, ToolPush, map[string]any{"target": "mac-studio", "src": "home://src/api"})
	if _, ok := obj["cwd"]; ok {
		t.Fatalf("a confirmation step answered a cwd: %s", obj["cwd"])
	}
}

// push's first step answers the manifest summary and whether a human must
// confirm it, and nothing about a landing.
func TestPushStepOneAnswersTheManifestSummary(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	f := &fakeTransfer{}
	cs := connect(t, ctx, f)
	res, obj, text := call(t, cs, ctx, ToolPush, map[string]any{"target": "mac-studio", "src": "home://src/api", "ignore": []any{"**/node_modules"}})
	if res.IsError {
		t.Fatalf("push: %s", text)
	}
	if string(obj["txId"]) != `"t-1"` || string(obj["needsConfirm"]) != `true` || string(obj["manifestHash"]) != `"sha256:aa"` || string(obj["root"]) != `"home://src/api"` {
		t.Fatalf("push step one %v", obj)
	}
	if _, landed := obj["staged"]; landed {
		t.Fatalf("a confirmation step answered a landing: %v", obj)
	}
	var excluded []wire.Excluded
	if err := json.Unmarshal(obj["excluded"], &excluded); err != nil || len(excluded) != 1 || excluded[0].Path != ".env.local" {
		t.Fatalf("excluded %v", obj["excluded"])
	}
	if f.push.Target != "mac-studio" || f.push.Src != "home://src/api" || len(f.push.Ignore) != 1 || f.push.Ignore[0] != "**/node_modules" {
		t.Fatalf("the backend was asked %+v", f.push)
	}
	// Step two names the transfer and the hash it confirms with.
	if _, _, _ = call(t, cs, ctx, ToolPush, map[string]any{"target": "mac-studio", "src": "home://src/api", "txId": "t-1", "confirmHash": "sha256:aa"}); f.push.TxID != "t-1" || f.push.ConfirmHash != "sha256:aa" {
		t.Fatalf("step two was asked as %+v", f.push)
	}
}

// pull answers the files it wrote; fetch answers a Job like exec.
func TestPullAnswersFilesAndFetchAJob(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	f := &fakeTransfer{}
	cs := connect(t, ctx, f)
	res, obj, text := call(t, cs, ctx, ToolPull, map[string]any{"target": "mac-studio", "jobId": "j-8f3", "glob": "**/*.txt", "dest": "home://inbox/j-8f3"})
	if res.IsError {
		t.Fatalf("pull: %s", text)
	}
	var files []PullFile
	if err := json.Unmarshal(obj["files"], &files); err != nil || len(files) != 1 || files[0].Path != "out/a.txt" || files[0].Size != 4 || files[0].Downloaded != 4 || files[0].SHA256 != "sha256:dd" {
		t.Fatalf("files %v", obj)
	}
	if string(obj["status"]) != `"done"` || string(obj["txId"]) != `"t-1"` || string(obj["bytes"]) != `{"done":4,"total":4}` {
		t.Fatalf("answer %v", obj)
	}
	if f.pull.Target != "mac-studio" || f.pull.JobID != "j-8f3" || f.pull.Glob != "**/*.txt" || f.pull.Dest != "home://inbox/j-8f3" || len(f.pull.Paths) != 0 || f.pull.Cwd != "" {
		t.Fatalf("the backend was asked %+v", f.pull)
	}
	res, obj, text = call(t, cs, ctx, ToolFetch, map[string]any{"target": "mac-studio", "url": "https://example.com/x.tar", "dest": "home://inbox/x.tar", "sha256": "sha256:ee"})
	if res.IsError {
		t.Fatalf("fetch: %s", text)
	}
	if string(obj["jobId"]) != `"j-1"` || f.fetch.URL != "https://example.com/x.tar" || f.fetch.SHA256 != "sha256:ee" {
		t.Fatalf("fetch %v / asked %+v", obj, f.fetch)
	}
}

// A face whose backend has no transfer half lists the tools and refuses
// them by name: push and pull run on the proxy, fetch where it is shipped.
func TestTransferToolsOnAFaceWithoutThemAreRefusedByName(t *testing.T) {
	ctx := WithPrincipal(context.Background(), owner, true)
	cs := connect(t, ctx, &fakeBackend{})
	args := map[string]map[string]any{
		ToolPush:  {"target": "mac-studio", "src": "home://src/api"},
		ToolPull:  {"target": "mac-studio", "jobId": "j-1", "glob": "**/*", "dest": "home://x"},
		ToolFetch: {"target": "mac-studio", "url": "https://example.com/x", "dest": "home://x", "sha256": "sha256:ee"},
	}
	for _, name := range []string{ToolPush, ToolPull, ToolFetch} {
		res, obj, _ := call(t, cs, ctx, name, args[name])
		if !res.IsError {
			t.Fatalf("%s ran on a face without it", name)
		}
		var env struct {
			Error *wire.Error `json:"error"`
		}
		if err := json.Unmarshal(obj["error"], &env.Error); err != nil {
			t.Fatal(err)
		}
		reason := "proxy_only"
		if name == ToolFetch {
			reason = "transfer_unsupported"
		}
		if env.Error.Code != wire.CodeMethodNotFound || env.Error.Data.Reason != reason {
			t.Fatalf("%s: %+v", name, env.Error)
		}
	}
}
