package mcpface

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// fakeTransfer is a Backend with the transfer tools, remembering what it
// was asked so a test sees the arguments the face handed over.
type fakeTransfer struct {
	fakeBackend
	push  PushRequest
	pull  PullRequest
	fetch FetchRequest
}

func (f *fakeTransfer) Push(_ context.Context, p wire.Principal, r PushRequest) (PushResult, error) {
	f.seen(p)
	f.push = r
	return PushResult{TxID: "t-1", NeedsConfirm: true, ManifestHash: "sha256:aa", Root: "home://src/api", Files: []wire.ManifestFile{{Path: "Program.cs", Size: 1820, SHA256: "sha256:cc"}}, TotalBytes: 1820, Excluded: []wire.Excluded{{Path: ".env.local", Reason: "secret-pattern"}}}, nil
}

func (f *fakeTransfer) Pull(_ context.Context, p wire.Principal, r PullRequest) (PullResult, error) {
	f.seen(p)
	f.pull = r
	return PullResult{Files: []wire.ManifestFile{{Path: "out/a.txt", Size: 4, SHA256: "sha256:dd"}}}, nil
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
		ToolPull:  {"target", "jobId", "glob", "dest"},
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
		for _, r := range schema["required"].([]any) {
			req = append(req, r.(string))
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
	var files []wire.ManifestFile
	if err := json.Unmarshal(obj["files"], &files); err != nil || len(files) != 1 || files[0].Path != "out/a.txt" {
		t.Fatalf("files %v", obj)
	}
	if f.pull != (PullRequest{Target: "mac-studio", JobID: "j-8f3", Glob: "**/*.txt", Dest: "home://inbox/j-8f3"}) {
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
