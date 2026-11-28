package mcpx

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/transfer"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// fetchSHA is a well-formed digest for the fetch tests.
const fetchSHA = "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

// The backend is the face's transfer half.
func TestBackendImplementsTheTransferFace(t *testing.T) {
	var _ mcpface.TransferBackend = (*Backend)(nil)
}

// connectFace wires a client to the face over b, in memory, with the
// principal on the connection's context as the daemon's face has it.
func connectFace(t *testing.T, ctx context.Context, b *Backend) *mcp.ClientSession {
	t.Helper()
	ct, st := mcp.NewInMemoryTransports()
	ss, err := mcpface.New(b, "0.0.0-test").Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Wait() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

// callFace is one tool call, answering the structured object as raw JSON.
func callFace(t *testing.T, cs *mcp.ClientSession, ctx context.Context, name string, args map[string]any) (*mcp.CallToolResult, map[string]json.RawMessage) {
	t.Helper()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var obj map[string]json.RawMessage
	if res.StructuredContent != nil {
		raw, err := json.Marshal(res.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Fatalf("%s: structuredContent %s", name, raw)
		}
	}
	return res, obj
}

// Push through the face: the proxy walks the local tree, sends the
// manifest to the daemon, and a manifest the daemon holds for a
// confirmation comes back as the step-one object, with nothing uploaded.
func TestPushThroughTheFace(t *testing.T) {
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "Program.cs"), []byte("class C {}"), 0o644); err != nil {
		t.Fatal(err)
	}
	puts := 0
	f := startFakeDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.describe":
			return thisNode, nil
		case "reeve.transfer.manifest":
			if _, ok := params["txId"]; ok {
				return nil, wire.Errf(wire.CodeInvalidParams, "manifest_hash", "not confirmed")
			}
			m, _ := params["manifest"].(map[string]any)
			files, _ := m["files"].([]any)
			if len(files) != 1 || m["root"] != src || m["totalBytes"] != float64(10) || m["chunkSize"] != float64(transfer.ChunkSize) {
				return nil, wire.Errf(wire.CodeInvalidParams, "manifest", "manifest %v", m)
			}
			if len(m["chunks"].([]any)) != 1 {
				return nil, wire.Errf(wire.CodeInvalidParams, "chunks", "chunks %v", m["chunks"])
			}
			return map[string]any{"txId": "t-1", "state": "confirming", "manifestHash": "sha256:aa", "needsConfirm": true, "uploadBase": "/v1/transfer/t-1/chunk/", "excluded": []wire.Excluded{{Path: ".env.local", Reason: "secret-pattern"}}, "missing": []int{0}, "manifest": m}, nil
		default:
			puts++
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
	b := f.backend(t)
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	cs := connectFace(t, ctx, b)
	res, obj := callFace(t, cs, ctx, mcpface.ToolPush, map[string]any{"target": "", "src": src, "ignore": []any{"*.md"}})
	if res.IsError {
		t.Fatalf("push: %+v", obj)
	}
	if string(obj["txId"]) != `"t-1"` || string(obj["needsConfirm"]) != "true" || string(obj["manifestHash"]) != `"sha256:aa"` || asPath(t, obj["root"]) != src || string(obj["totalBytes"]) != "10" {
		t.Fatalf("step one %v", obj)
	}
	if _, landed := obj["staged"]; landed {
		t.Fatalf("a confirmation step answered a landing: %v", obj)
	}
	if puts != 0 || !slices.Equal(f.methods(), []string{"reeve.transfer.manifest"}) {
		t.Fatalf("the proxy did more than the manifest call: %v", f.methods())
	}
	// An empty target is this node without asking, a name naming it the
	// same; only the manifest call is made.
	callFace(t, cs, ctx, mcpface.ToolPush, map[string]any{"src": src, "target": ""})
	callFace(t, cs, ctx, mcpface.ToolPush, map[string]any{"src": src, "target": "testbox"})
	if want := []string{"reeve.transfer.manifest", "reeve.transfer.manifest", "reeve.describe", "reeve.transfer.manifest"}; !slices.Equal(f.methods(), want) {
		t.Fatalf("calls %v", f.methods())
	}
	// A relative src is refused before the daemon is asked.
	n := len(f.methods())
	res, obj = callFace(t, cs, ctx, mcpface.ToolPush, map[string]any{"target": "", "src": "relative"})
	if !res.IsError || !strings.Contains(string(obj["error"]), `"reason":"src"`) || !strings.Contains(string(obj["error"]), "-32602") {
		t.Fatalf("a relative src through the face: %+v", obj)
	}
	if len(f.methods()) != n {
		t.Fatalf("a refused push reached the daemon: %v", f.methods())
	}
	// The daemon's refusal comes back with its code and reason.
	denied := wire.NewError(wire.CodePolicyDenied, "policy_denied", "policy.transfer.sensitive")
	f.handle = func(string, map[string]any) (any, *wire.Error) { return nil, denied }
	res, obj = callFace(t, cs, ctx, mcpface.ToolPush, map[string]any{"target": "", "src": src})
	if !res.IsError || !strings.Contains(string(obj["error"]), denied.Message) || !strings.Contains(string(obj["error"]), "-32002") {
		t.Fatalf("the daemon's refusal through the face: %+v", obj)
	}
}

// Push and pull resolve the target as Exec does: a daemon nothing
// answers locally is daemon_unreachable naming the home; a remote node
// without a credential is not_paired; with one, the manifest call goes
// there and the local daemon sees the lookup only.
func TestTransferResolvesTheTargetLikeExec(t *testing.T) {
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	// No local daemon.
	home := shortHome(t)
	c, err := rpcclient.Control(home)
	if err != nil {
		t.Fatal(err)
	}
	b := New(c, home, slog.New(slog.NewTextHandler(io.Discard, nil)))
	var we *wire.Error
	_, err = b.Push(context.Background(), owner, mcpface.PushRequest{Src: src})
	if !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || we.Data.Reason != "daemon_unreachable" || !strings.Contains(err.Error(), "reeve serve") {
		t.Fatalf("push with no daemon: %v", err)
	}
	_, err = b.Pull(context.Background(), owner, mcpface.PullRequest{JobID: "j-1", Glob: "**/*", Dest: t.TempDir()})
	if !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || we.Data.Reason != "daemon_unreachable" {
		t.Fatalf("pull with no daemon: %v", err)
	}
	_, err = b.Fetch(context.Background(), owner, mcpface.FetchRequest{URL: "https://example.com/x", Dest: "home://x", SHA256: fetchSHA})
	if !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || we.Data.Reason != "daemon_unreachable" {
		t.Fatalf("fetch with no daemon: %v", err)
	}
	// A remote target without a credential names pairing.
	f := startFakeDaemon(t, fleetHandler)
	b = f.backend(t)
	_, err = b.Push(context.Background(), owner, mcpface.PushRequest{Target: "mac-studio", Src: src})
	if !errors.As(err, &we) || we.Data.Reason != "not_paired" {
		t.Fatalf("push without a credential: %v", err)
	}
	// With one, the transfer runs there; the local daemon sees the lookup.
	remote := startRemoteDaemon(t, false)
	remote.handle = func(method string, params map[string]any) (any, *wire.Error) {
		if method != "reeve.transfer.manifest" {
			return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
		}
		m, _ := params["manifest"].(map[string]any)
		return map[string]any{"txId": "t-r", "state": "receiving", "manifestHash": "sha256:bb", "needsConfirm": false, "uploadBase": "/v1/transfer/t-r/chunk/", "excluded": []wire.Excluded{}, "missing": []int{0}, "manifest": m}, nil
	}
	storeCredential(t, f.home, remote)
	res, err := b.Push(context.Background(), owner, mcpface.PushRequest{Target: "mac-studio", Src: src})
	// The remote fake speaks JSON-RPC only: the chunk upload has no
	// version-answered endpoint there, so the push stops at the upload
	// with the daemon's error, after the manifest reached it.
	if err == nil && res.TxID != "t-r" {
		t.Fatalf("remote push: %+v", res)
	}
	if last := remote.last("reeve.transfer.manifest"); last.Method == "" {
		t.Fatalf("the manifest did not reach the remote node: %v", remote.methods())
	}
	if strings.Join(f.methods(), ",") != "reeve.describe,reeve.fleet,reeve.fleet" {
		t.Fatalf("the local daemon was asked for more than the lookups: %v", f.methods())
	}
}

// Fetch validates its input before any RPC, sends reeve.transfer.fetch
// to the target and answers the Job; a job waiting for a decision
// answers approval_required with the request nobody has decided.
func TestFetchRunsOnTheTarget(t *testing.T) {
	var job wire.Job
	f := startFakeDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.transfer.fetch":
			if !reflect.DeepEqual(params, map[string]any{"url": "https://example.com/x.tar", "dest": "home://inbox/x.tar", "sha256": fetchSHA}) {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "params %v", params)
			}
			return job, nil
		case "reeve.jobs.get":
			return job, nil
		case "reeve.approvals.list":
			if params["jobId"] != "j-f" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "jobId %v", params["jobId"])
			}
			return []map[string]any{{"jobId": "j-f", "request": wire.ApprovalRequest{RequestID: "r-1", Kind: "fetch", Title: "download x.tar"}, "decided": false}}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
	b := f.backend(t)
	ctx := context.Background()
	job = wire.Job{JobID: "j-f", Op: "transfer.push", State: wire.JobWorking}
	res, err := b.Fetch(ctx, owner, mcpface.FetchRequest{URL: "https://example.com/x.tar", Dest: "home://inbox/x.tar", SHA256: fetchSHA})
	if err != nil || res.Job == nil || res.Job.JobID != "j-f" || res.Approval != nil {
		t.Fatalf("fetch: %+v %v", res, err)
	}
	if want := []string{"reeve.transfer.fetch"}; !slices.Equal(f.methods(), want) {
		t.Fatalf("calls %v, want %v", f.methods(), want)
	}
	// The job is remembered with its node: events follow it there.
	if c := b.clientFor("j-f"); c != b.client {
		t.Fatalf("a local fetch job was remembered as remote")
	}
	// A job the policy pauses answers the request, once it is paused.
	f.calls = nil
	job = wire.Job{JobID: "j-f", Op: "transfer.push", State: wire.JobInputRequired}
	res, err = b.Fetch(ctx, owner, mcpface.FetchRequest{URL: "https://example.com/x.tar", Dest: "home://inbox/x.tar", SHA256: fetchSHA})
	if err != nil || res.Approval == nil || res.Approval.RequestID != "r-1" || res.Job.State != wire.JobInputRequired {
		t.Fatalf("a paused fetch: %+v %v", res, err)
	}
	if want := []string{"reeve.transfer.fetch", "reeve.approvals.list"}; !slices.Equal(f.methods(), want) {
		t.Fatalf("calls %v, want %v", f.methods(), want)
	}
	// One still submitted is awaited like Exec does; one that goes
	// terminal on the way answers without a request.
	f.calls = nil
	gets := 0
	f.handle = func(method string, _ map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.transfer.fetch":
			return wire.Job{JobID: "j-f", Op: "transfer.push", State: wire.JobSubmitted}, nil
		case "reeve.jobs.get":
			gets++
			if gets < 2 {
				return wire.Job{JobID: "j-f", State: wire.JobWorking}, nil
			}
			return wire.Job{JobID: "j-f", State: wire.JobFailed}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	}
	res, err = b.Fetch(ctx, owner, mcpface.FetchRequest{URL: "https://example.com/x.tar", Dest: "home://inbox/x.tar", SHA256: fetchSHA})
	if err != nil || res.Job.State != wire.JobFailed || res.Approval != nil || gets != 2 {
		t.Fatalf("a failed fetch: %+v %v gets=%d", res, err, gets)
	}
	if slices.Contains(f.methods(), "reeve.approvals.list") {
		t.Fatalf("a terminal job had its approvals listed: %v", f.methods())
	}
	// Bad input is refused before any RPC.
	f.calls = nil
	var we *wire.Error
	for _, bad := range []struct {
		reason string
		r      mcpface.FetchRequest
	}{
		{"url", mcpface.FetchRequest{URL: "ftp://example.com/x", Dest: "home://x", SHA256: fetchSHA}},
		{"url", mcpface.FetchRequest{URL: "https:///x", Dest: "home://x", SHA256: fetchSHA}},
		{"dest", mcpface.FetchRequest{URL: "https://example.com/x", Dest: "", SHA256: fetchSHA}},
		{"sha256", mcpface.FetchRequest{URL: "https://example.com/x", Dest: "home://x", SHA256: "ee"}},
	} {
		_, err = b.Fetch(ctx, owner, bad.r)
		if !errors.As(err, &we) || we.Code != wire.CodeInvalidParams || we.Data.Reason != bad.reason {
			t.Errorf("%s: %v", bad.reason, err)
		}
	}
	if len(f.methods()) != 0 {
		t.Fatalf("an invalid fetch reached the daemon: %v", f.methods())
	}
	// Bare hex is accepted and sent as the caller spelled it.
	job = wire.Job{JobID: "j-f", State: wire.JobCompleted}
	f.handle = func(method string, params map[string]any) (any, *wire.Error) {
		if method != "reeve.transfer.fetch" || params["sha256"] != strings.Repeat("ab", 32) {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
		}
		return job, nil
	}
	if _, err = b.Fetch(ctx, owner, mcpface.FetchRequest{URL: "http://example.com/x", Dest: "home://x", SHA256: strings.Repeat("ab", 32)}); err != nil {
		t.Fatalf("bare hex: %v", err)
	}
	// The daemon's error passes through unchanged.
	want := wire.NewError(wire.CodePolicyDenied, "policy_denied", "egress is not allowed")
	f.handle = func(string, map[string]any) (any, *wire.Error) { return nil, want }
	if _, err = b.Fetch(ctx, owner, mcpface.FetchRequest{URL: "https://example.com/x", Dest: "home://x", SHA256: fetchSHA}); !sameError(err, want) {
		t.Fatalf("the daemon's error did not come back unchanged: %v", err)
	}
	// Through the face: a Job, or approval_required.
	cs := connectFace(t, mcpface.WithPrincipal(ctx, owner, true), b)
	f.handle = func(method string, _ map[string]any) (any, *wire.Error) {
		if method == "reeve.transfer.fetch" {
			return wire.Job{JobID: "j-f", State: wire.JobCompleted}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	}
	r, obj := callFace(t, cs, mcpface.WithPrincipal(ctx, owner, true), mcpface.ToolFetch, map[string]any{"target": "", "url": "https://example.com/x", "dest": "home://x", "sha256": fetchSHA})
	if r.IsError || string(obj["jobId"]) != `"j-f"` {
		t.Fatalf("fetch through the face: %+v", obj)
	}
	if len(f.calls) == 0 || f.last("reeve.transfer.fetch").Params["url"] != "https://example.com/x" {
		t.Fatalf("the face's fetch did not reach the daemon: %v", f.calls)
	}
}

// Fetch on another node runs there, and the job is remembered with it.
func TestFetchOnAnotherNodeRunsThere(t *testing.T) {
	f := startFakeDaemon(t, fleetHandler)
	b := f.backend(t)
	remote := startRemoteDaemon(t, false)
	remote.handle = func(method string, params map[string]any) (any, *wire.Error) {
		if method != "reeve.transfer.fetch" || params["target"] != nil {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
		}
		return wire.Job{JobID: "j-r", State: wire.JobWorking}, nil
	}
	storeCredential(t, f.home, remote)
	res, err := b.Fetch(context.Background(), owner, mcpface.FetchRequest{Target: "mac-studio", URL: "https://example.com/x", Dest: "home://x", SHA256: fetchSHA})
	if err != nil || res.Job == nil || res.Job.JobID != "j-r" {
		t.Fatalf("remote fetch: %+v %v", res, err)
	}
	if strings.Join(f.methods(), ",") != "reeve.describe,reeve.fleet" {
		t.Fatalf("the local daemon was asked for more than the lookup: %v", f.methods())
	}
	if last := remote.last("reeve.transfer.fetch"); last.Method == "" || last.Params["url"] != "https://example.com/x" {
		t.Fatalf("the remote daemon was not asked to fetch: %v", remote.methods())
	}
	if c := b.clientFor("j-r"); c == b.client {
		t.Fatal("the remote job was not remembered with its node")
	}
	// An unreachable remote is named by its target: a socket that is not
	// there on unix, a pipe that is not there on Windows.
	unreachable, needle := "unix://"+filepath.Join(t.TempDir(), "none.sock"), "none.sock"
	if runtime.GOOS == "windows" {
		unreachable, needle = "pipe:"+control.PipePrefix+"none-"+strconv.FormatInt(time.Now().UnixNano(), 10), "none-"
	}
	pairings, _ := identity.ReadPairings(f.home)
	pairings[peer.NodeID] = identity.Pairing{URL: unreachable, Token: "t", Name: peer.Name}
	if err := identity.WritePairings(f.home, pairings); err != nil {
		t.Fatal(err)
	}
	var we *wire.Error
	_, err = b.Fetch(context.Background(), owner, mcpface.FetchRequest{Target: "mac-studio", URL: "https://example.com/x", Dest: "home://x", SHA256: fetchSHA})
	if !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || we.Data.Reason != "daemon_unreachable" || !strings.Contains(err.Error(), needle) {
		t.Fatalf("an unreachable remote: %v", err)
	}
}

// asPath is a JSON string that names a path: compared after decoding,
// since a separator is escaped on the wire.
func asPath(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("a path %s: %v", raw, err)
	}
	return filepath.Clean(s)
}
