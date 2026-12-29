package mcpx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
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

// waitSec is an explicit waitSec in a PullRequest.
func waitSec(n int) *int { return &n }

// The backend is the face's transfer half.
func TestBackendImplementsTheTransferFace(t *testing.T) {
	var _ mcpface.TransferBackend = (*Backend)(nil)
}

// connectFace wires a client to the face over b, in memory, with the
// principal on the connection's context as the daemon's face has it.
func connectFace(t *testing.T, ctx context.Context, b *Backend) *mcp.ClientSession {
	t.Helper()
	return connectFaceOpts(t, ctx, b, nil)
}

// connectFaceOpts is connectFace with the client's options, for a test
// that receives what the face sends outside the call, progress included.
func connectFaceOpts(t *testing.T, ctx context.Context, b *Backend, clientOpts *mcp.ClientOptions) *mcp.ClientSession {
	t.Helper()
	ct, st := mcp.NewInMemoryTransports()
	ss, err := mcpface.New(b, "0.0.0-test").Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Wait() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, clientOpts).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

// callFace is one tool call, answering the structured object as raw JSON.
func callFace(t *testing.T, cs *mcp.ClientSession, ctx context.Context, name string, args map[string]any) (*mcp.CallToolResult, map[string]json.RawMessage) {
	t.Helper()
	return callFaceParams(t, cs, ctx, &mcp.CallToolParams{Name: name, Arguments: args})
}

// callFaceParams is callFace with the parameters as the test wrote
// them, a progress token included.
func callFaceParams(t *testing.T, cs *mcp.ClientSession, ctx context.Context, params *mcp.CallToolParams) (*mcp.CallToolResult, map[string]json.RawMessage) {
	t.Helper()
	res, err := cs.CallTool(ctx, params)
	if err != nil {
		t.Fatalf("%s: %v", params.Name, err)
	}
	var obj map[string]json.RawMessage
	if res.StructuredContent != nil {
		raw, err := json.Marshal(res.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Fatalf("%s: structuredContent %s", params.Name, raw)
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
	// A pull nobody serves ends failed with the same error in its
	// answer: the pull runs on its own, and the call reports its end.
	pres, err := b.Pull(context.Background(), owner, mcpface.PullRequest{JobID: "j-1", Glob: "**/*", Dest: t.TempDir()})
	if err != nil || pres.Status != mcpface.PullFailed || pres.Error == nil || pres.Error.Code != wire.CodeTargetUnavailable || pres.Error.Data == nil || pres.Error.Data.Reason != "daemon_unreachable" {
		t.Fatalf("pull with no daemon: %+v %v", pres, err)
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
	if c := b.clientFor(ctx, "j-f"); c != b.client {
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
	if strings.Join(f.methods(), ",") != "reeve.describe,reeve.fleet,reeve.jobs.track" {
		t.Fatalf("the local daemon was asked for more than the lookup and the track: %v", f.methods())
	}
	if last := remote.last("reeve.transfer.fetch"); last.Method == "" || last.Params["url"] != "https://example.com/x" {
		t.Fatalf("the remote daemon was not asked to fetch: %v", remote.methods())
	}
	if c := b.clientFor(context.Background(), "j-r"); c == b.client {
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

// pullTxID is the transfer every pull of the fake answers.
const pullTxID = "t-1"

// pullChunk is how much the pull fake writes before it flushes.
const pullChunk = 64 << 10

// pullFile is one file the pull fake serves: its manifest path and body.
type pullFile struct {
	path string
	body []byte
}

// pullDaemon is the fake daemon with the files a pull downloads:
// reeve.transfer.pull answers a snapshotted manifest of the files the
// source names, and a GET of a file's url streams its body in flushed
// 64 KiB chunks delay apart, so a pull of a few MiB takes a visible
// while. A GET may be made to fail. Every other request is the fake
// daemon's JSON-RPC.
type pullDaemon struct {
	*fakeDaemon
	mu      sync.Mutex
	files   []pullFile
	delay   time.Duration
	gets    []string
	failGet bool
}

// startPullDaemon serves files over a short data root's control
// endpoint, delay between two chunks.
func startPullDaemon(t *testing.T, files []pullFile, delay time.Duration) *pullDaemon {
	t.Helper()
	home := shortHome(t)
	ln, err := control.Listen(home)
	if err != nil {
		t.Fatal(err)
	}
	d := &pullDaemon{fakeDaemon: &fakeDaemon{home: home}, files: files, delay: delay}
	d.handle = d.answer
	srv := &http.Server{Handler: d}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return d
}

func (d *pullDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		d.fakeDaemon.ServeHTTP(w, r)
		return
	}
	p := r.URL.Query().Get("path")
	d.mu.Lock()
	d.gets = append(d.gets, p)
	fail := d.failGet
	d.mu.Unlock()
	w.Header().Set("Reeve-Protocol-Version", wire.ProtocolVersion)
	if fail {
		http.Error(w, "the file is gone", http.StatusInternalServerError)
		return
	}
	for _, f := range d.files {
		if f.path != p {
			continue
		}
		for off := 0; off < len(f.body); off += pullChunk {
			time.Sleep(d.delay)
			if _, err := w.Write(f.body[off:min(off+pullChunk, len(f.body))]); err != nil {
				return
			}
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
		}
		return
	}
	http.NotFound(w, r)
}

// failGets makes every GET answer 500.
func (d *pullDaemon) failGets() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.failGet = true
}

// asked is the paths the GETs named.
func (d *pullDaemon) asked() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.gets)
}

// answer is the fake's JSON-RPC: this node, and the pull's manifest.
func (d *pullDaemon) answer(method string, params map[string]any) (any, *wire.Error) {
	switch method {
	case "reeve.describe":
		return thisNode, nil
	case "reeve.transfer.pull":
		return d.manifest(params), nil
	}
	return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
}

// manifest is the target's answer to a pull: a snapshot of the files
// the source names, each with a signed url the fake serves.
func (d *pullDaemon) manifest(params map[string]any) map[string]any {
	var files []wire.ManifestFile
	var urls []map[string]any
	var total int64
	for _, f := range d.files {
		if !names(params, f.path) {
			continue
		}
		sum := sha256.Sum256(f.body)
		digest := "sha256:" + hex.EncodeToString(sum[:])
		files = append(files, wire.ManifestFile{Path: f.path, Size: int64(len(f.body)), SHA256: digest, Mode: 0o644})
		urls = append(urls, map[string]any{"path": f.path, "size": len(f.body), "sha256": digest, "url": "/v1/transfer/" + pullTxID + "/file?path=" + url.QueryEscape(f.path)})
		total += int64(len(f.body))
	}
	return map[string]any{
		"txId":         pullTxID,
		"state":        "committed",
		"expiresAt":    time.Now().Add(time.Hour).UTC(),
		"downloadBase": "/v1/transfer/" + pullTxID + "/",
		"snapshot":     true,
		"manifest":     transfer.Manifest{Files: files, TotalBytes: total, ChunkSize: transfer.ChunkSize},
		"urls":         urls,
	}
}

// names reports whether the pull's source names the path: a job names
// every file, a paths entry the path itself or a glob it matches.
func names(params map[string]any, p string) bool {
	entries, _ := params["paths"].([]any)
	if len(entries) == 0 {
		return true
	}
	for _, e := range entries {
		s, _ := e.(string)
		if ok, _ := path.Match(s, p); ok || s == p {
			return true
		}
	}
	return false
}

// filler is a body of size bytes that differs per seed, so two files
// never share a sha256.
func filler(size int, seed byte) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = byte(i*7+int(seed)*13) ^ byte(i>>8)
	}
	return b
}

// slowFiles is a few MiB over three files: at 5 ms a chunk a pull takes
// a few hundred ms, at 20 ms a chunk over a second.
func slowFiles() []pullFile {
	return []pullFile{
		{"out/a.bin", filler(2<<20, 1)},
		{"out/b.bin", filler(1<<20+12345, 2)},
		{"out/c.bin", filler(512<<10, 3)},
	}
}

// assertLanded is the file on disk with its bytes and no partial beside it.
func assertLanded(t *testing.T, name string, body []byte) {
	t.Helper()
	got, err := os.ReadFile(name) //nolint:gosec // the test's own file
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("%s: %v (%d bytes, want %d)", name, err, len(got), len(body))
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(name), ".*.part")); len(left) > 0 {
		t.Fatalf("partials left beside %s: %v", name, left)
	}
}

// landedFiles checks every file of a done answer and the disk under it.
func landedFiles(t *testing.T, res mcpface.PullResult, files []pullFile, dest string) {
	t.Helper()
	if len(res.Files) != len(files) {
		t.Fatalf("%d files, want %d: %+v", len(res.Files), len(files), res.Files)
	}
	for i, f := range res.Files {
		if f.Path != files[i].path || f.Downloaded != f.Size || f.Size != int64(len(files[i].body)) {
			t.Fatalf("file %d: %+v", i, f)
		}
		assertLanded(t, filepath.Join(dest, filepath.FromSlash(files[i].path)), files[i].body)
	}
}

// A pull by paths sends {paths, cwd} and no jobId, waits for the last
// byte within waitSec, and answers done with the txId, the snapshot and
// the file downloaded whole; the file is on disk under dest with its
// bytes, and a file the paths did not name is not pulled.
func TestPullByPathsLandsTheFiles(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	files := []pullFile{{"out/a.txt", []byte("the answer\n")}, {"out/b.txt", []byte("the other one\n")}}
	d := startPullDaemon(t, files, time.Millisecond)
	b := d.backend(t)
	dest := filepath.Join(t.TempDir(), "dest")
	res, err := b.Pull(context.Background(), owner, mcpface.PullRequest{Target: "testbox", Dest: dest, Paths: []string{"out/a.txt"}, Cwd: "home://jobs/t-1", WaitSec: waitSec(10)})
	if err != nil || res.Status != mcpface.PullDone || res.TxID != pullTxID || !res.Snapshot || res.Error != nil {
		t.Fatalf("pull by paths: %+v %v", res, err)
	}
	if len(res.Files) != 1 || res.Files[0].URL == "" || res.Files[0].SHA256 == "" || res.Files[0].Mode != 0o644 {
		t.Fatalf("files %+v", res.Files)
	}
	landedFiles(t, res, files[:1], dest)
	if _, err := os.Stat(filepath.Join(dest, "out", "b.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a file the paths did not name landed: %v", err)
	}
	if got := d.last("reeve.transfer.pull").Params; !reflect.DeepEqual(got, map[string]any{"paths": []any{"out/a.txt"}, "cwd": "home://jobs/t-1"}) {
		t.Fatalf("the pull params %v", got)
	}
	if got := d.asked(); !slices.Equal(got, []string{"out/a.txt"}) {
		t.Fatalf("the files asked %v", got)
	}
	// The call by txId afterwards answers done again, from the memory.
	res, err = b.Pull(context.Background(), owner, mcpface.PullRequest{TxID: pullTxID})
	if err != nil || res.Status != mcpface.PullDone || len(res.Files) != 1 || res.Files[0].Downloaded != res.Files[0].Size {
		t.Fatalf("done again by txId: %+v %v", res, err)
	}
}

// With waitSec 0 the call answers once the manifest is known:
// downloading, with the txId, the files, their urls and the bytes so
// far; the call by txId then waits for the end and answers done with
// every file on disk.
func TestPullAnswersDownloadingThenDone(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	files := slowFiles()
	d := startPullDaemon(t, files, 5*time.Millisecond)
	b := d.backend(t)
	dest := filepath.Join(t.TempDir(), "dest")
	start := time.Now()
	res, err := b.Pull(context.Background(), owner, mcpface.PullRequest{Dest: dest, Paths: []string{"out/*"}, Cwd: "home://jobs/t-1", WaitSec: waitSec(0)})
	if err != nil || res.Status != mcpface.PullDownloading || res.TxID != pullTxID || !res.Snapshot || res.Error != nil || len(res.Files) != len(files) {
		t.Fatalf("the first answer: %+v %v", res, err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("the first answer waited for the end: %v", time.Since(start))
	}
	partial := false
	for i, f := range res.Files {
		if f.Path != files[i].path || f.Size != int64(len(files[i].body)) || f.SHA256 == "" || f.URL == "" || f.Downloaded > f.Size {
			t.Fatalf("file %d: %+v", i, f)
		}
		partial = partial || f.Downloaded < f.Size
	}
	if !partial {
		t.Fatalf("nothing was still downloading: %+v", res.Files)
	}
	res, err = b.Pull(context.Background(), owner, mcpface.PullRequest{TxID: pullTxID, WaitSec: waitSec(10)})
	if err != nil || res.Status != mcpface.PullDone || res.TxID != pullTxID || res.Error != nil {
		t.Fatalf("the answer by txId: %+v %v", res, err)
	}
	landedFiles(t, res, files, dest)
}

// A txId this proxy does not hold is invalid_params naming txId and the
// way out, to pull again, which resumes; nothing reaches the daemon,
// and the face answers the same error.
func TestPullByTxIDRefusesAnUnknownOne(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	d := startPullDaemon(t, nil, 0)
	b := d.backend(t)
	_, err := b.Pull(context.Background(), owner, mcpface.PullRequest{TxID: "t-none"})
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodeInvalidParams || we.Data == nil || we.Data.Reason != "txId" || !strings.Contains(err.Error(), "no pull t-none") {
		t.Fatalf("an unknown txId: %v", err)
	}
	if len(d.methods()) != 0 {
		t.Fatalf("an unknown txId reached the daemon: %v", d.methods())
	}
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	cs := connectFace(t, ctx, b)
	res, obj := callFace(t, cs, ctx, mcpface.ToolPull, map[string]any{"txId": "t-none"})
	if !res.IsError || !strings.Contains(string(obj["error"]), "-32602") || !strings.Contains(string(obj["error"]), "no pull") {
		t.Fatalf("an unknown txId through the face: %+v", obj)
	}
}

// A download the target refuses ends the pull failed with the daemon's
// error in the answer, nothing lands, and a call by txId afterwards
// answers failed again, the face serving the failed object.
func TestPullAnswersFailedWithTheError(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	files := []pullFile{{"out/a.txt", filler(128<<10, 4)}}
	d := startPullDaemon(t, files, time.Millisecond)
	d.failGets()
	b := d.backend(t)
	dest := filepath.Join(t.TempDir(), "dest")
	res, err := b.Pull(context.Background(), owner, mcpface.PullRequest{JobID: "j-1", Glob: "**/*", Dest: dest, WaitSec: waitSec(10)})
	if err != nil || res.Status != mcpface.PullFailed || res.TxID != pullTxID || res.Error == nil || res.Error.Code != wire.CodeTransferFailed {
		t.Fatalf("a failed pull: %+v %v", res, err)
	}
	if _, err := os.Stat(filepath.Join(dest, "out", "a.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a file landed from a failed pull: %v", err)
	}
	if got := d.asked(); !slices.Equal(got, []string{"out/a.txt"}) {
		t.Fatalf("the files asked %v", got)
	}
	res, err = b.Pull(context.Background(), owner, mcpface.PullRequest{TxID: pullTxID})
	if err != nil || res.Status != mcpface.PullFailed || res.Error == nil || res.Error.Code != wire.CodeTransferFailed {
		t.Fatalf("failed again by txId: %+v %v", res, err)
	}
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	cs := connectFace(t, ctx, b)
	r, obj := callFace(t, cs, ctx, mcpface.ToolPull, map[string]any{"txId": pullTxID})
	if r.IsError || string(obj["status"]) != `"`+mcpface.PullFailed+`"` || !strings.Contains(string(obj["error"]), "-32008") {
		t.Fatalf("a failed pull through the face: %+v", obj)
	}
}

// The download is the proxy's, not the call's: a call whose context
// ends at 50 ms answers downloading, and the pull goes on to done.
func TestPullGoesOnAfterTheCallEnds(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	files := slowFiles()
	d := startPullDaemon(t, files, 5*time.Millisecond)
	b := d.backend(t)
	dest := filepath.Join(t.TempDir(), "dest")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	res, err := b.Pull(ctx, owner, mcpface.PullRequest{Dest: dest, Paths: []string{"out/*"}, Cwd: "home://jobs/t-1", WaitSec: waitSec(1)})
	if err != nil || res.Status != mcpface.PullDownloading || res.TxID != pullTxID {
		t.Fatalf("the first answer: %+v %v", res, err)
	}
	if el := time.Since(start); el > time.Second {
		t.Fatalf("the call outlived its context: %v", el)
	}
	<-ctx.Done()
	res, err = b.Pull(context.Background(), owner, mcpface.PullRequest{TxID: pullTxID, WaitSec: waitSec(5)})
	if err != nil || res.Status != mcpface.PullDone || res.Error != nil {
		t.Fatalf("after the call ended: %+v %v", res, err)
	}
	landedFiles(t, res, files, dest)
}

// Progress reaches the caller as notifications under the token the call
// named: a first one at once, none faster than one per 500 ms, and a
// last one with progress == total once the pull is done.
func TestPullSendsProgress(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	files := slowFiles()
	d := startPullDaemon(t, files, 20*time.Millisecond)
	b := d.backend(t)
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	var mu sync.Mutex
	var got []mcp.ProgressNotificationParams
	var at []time.Time
	cs := connectFaceOpts(t, ctx, b, &mcp.ClientOptions{
		ProgressNotificationHandler: func(_ context.Context, r *mcp.ProgressNotificationClientRequest) {
			mu.Lock()
			defer mu.Unlock()
			got = append(got, *r.Params)
			at = append(at, time.Now())
		},
	})
	dest := filepath.Join(t.TempDir(), "dest")
	params := &mcp.CallToolParams{Name: mcpface.ToolPull, Arguments: map[string]any{"target": "testbox", "dest": dest, "paths": []any{"out/*"}, "cwd": "home://jobs/t-1", "waitSec": 0}}
	params.SetProgressToken("tok")
	res, obj := callFaceParams(t, cs, ctx, params)
	if res.IsError || string(obj["status"]) != `"`+mcpface.PullDownloading+`"` || string(obj["txId"]) != `"`+pullTxID+`"` {
		t.Fatalf("the pull: %+v", obj)
	}
	_, obj = callFace(t, cs, ctx, mcpface.ToolPull, map[string]any{"txId": pullTxID, "waitSec": 10})
	if string(obj["status"]) != `"`+mcpface.PullDone+`"` {
		t.Fatalf("the pull by txId: %+v", obj)
	}
	landedFiles(t, mcpface.PullResult{Files: filesOf(t, obj)}, files, dest)
	// The final notification left before done was answered; it arrives
	// within a moment.
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n, last := len(got), mcp.ProgressNotificationParams{}
		if n > 0 {
			last = got[n-1]
		}
		mu.Unlock()
		if n >= 2 && last.Progress > 0 && last.Progress == last.Total || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) < 2 {
		t.Fatalf("%d notifications: %+v", len(got), got)
	}
	for i, n := range got {
		if n.ProgressToken == nil {
			t.Errorf("notification %d carries no token: %+v", i, n)
		}
		if n.Total != got[0].Total || n.Progress <= 0 && i > 0 || n.Progress > n.Total {
			t.Errorf("notification %d out of order: %+v", i, n)
		}
		if i > 0 && i < len(got)-1 && at[i].Sub(at[i-1]) < 400*time.Millisecond {
			t.Errorf("notifications %d and %d came %v apart, under the 500 ms tick", i-1, i, at[i].Sub(at[i-1]))
		}
	}
	if last := got[len(got)-1]; last.Progress != last.Total || last.Message == "" {
		t.Fatalf("the last notification is not the final tick: %+v", last)
	}
	if got[0].Progress >= lastProgress(got) {
		t.Fatalf("the first notification already had everything: %+v", got[0])
	}
}

// lastProgress is the progress of the last notification.
func lastProgress(got []mcp.ProgressNotificationParams) float64 {
	return got[len(got)-1].Progress
}

// filesOf is the files of a pull answer as the face served it.
func filesOf(t *testing.T, obj map[string]json.RawMessage) []mcpface.PullFile {
	t.Helper()
	var files []mcpface.PullFile
	if err := json.Unmarshal(obj["files"], &files); err != nil {
		t.Fatalf("files %s: %v", obj["files"], err)
	}
	return files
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
