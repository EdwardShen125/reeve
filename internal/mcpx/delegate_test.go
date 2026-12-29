package mcpx

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The backend is the face's delegate half.
func TestBackendImplementsTheDelegateFace(t *testing.T) {
	var _ mcpface.DelegateBackend = (*Backend)(nil)
}

// marshal is v on the wire, to compare a Job that crossed the daemon
// with the one it was answered from.
func marshal(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// fullDelegate is a delegate request with every field set, and fullParams
// the params the wire carries for it: a key only when non-empty. A repo
// with sync none is the target's own business, sent as spelled; wip and
// head bundle the repository here first (the tests below).
var fullDelegate = mcpface.DelegateRequest{
	Target: "testbox", Task: "run dotnet test and make it pass", Agent: "codex", Profile: "gateway",
	Repo: "home://src/api", Sync: "none", SessionID: "s-1", TimeoutSec: 900,
}

func fullParams(target bool) map[string]any {
	m := map[string]any{
		"task": fullDelegate.Task, "agent": "codex", "profile": "gateway", "repo": "home://src/api",
		"sync": "none", "sessionId": "s-1", "timeoutSec": float64(900),
	}
	if target {
		m["target"] = "testbox"
	}
	return m
}

// Delegate is one reeve.delegate to the local daemon for this node, with
// exactly the non-empty params; the Job comes back decoded, a local job is
// not remembered as remote, and through the face the tool is listed and
// answers the Job.
func TestDelegateSendsTheNonEmptyParamsToTheLocalDaemon(t *testing.T) {
	job := wire.Job{JobID: "j-d", Target: "testbox", Op: wire.OpDelegate, PlanID: "p-1a2b", State: wire.JobWorking, Phase: "syncing"}
	f := startFakeDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.describe":
			return thisNode, nil
		case "reeve.delegate":
			if !reflect.DeepEqual(params, fullParams(true)) {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "params %v", params)
			}
			return job, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
	b := f.backend(t)
	ctx := context.Background()
	got, err := b.Delegate(ctx, owner, fullDelegate)
	if err != nil {
		t.Fatalf("delegate: %v", err)
	}
	if gb, jb := marshal(t, got), marshal(t, job); gb != jb {
		t.Fatalf("delegate: %s, want %s", gb, jb)
	}
	if want := []string{"reeve.describe", "reeve.delegate"}; !slices.Equal(f.methods(), want) {
		t.Fatalf("calls %v, want %v", f.methods(), want)
	}
	if c := b.clientFor(ctx, "j-d"); c != b.client {
		t.Fatal("a local delegate job was remembered as remote")
	}
	// An empty target is this node without asking, and only the non-empty
	// fields cross: no target, agent, profile, repo, sessionId or
	// timeoutSec the caller left out.
	f.calls = nil
	f.handle = func(method string, params map[string]any) (any, *wire.Error) {
		if method != "reeve.delegate" || !reflect.DeepEqual(params, map[string]any{"task": "x", "sync": "head"}) {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
		}
		return job, nil
	}
	if _, err = b.Delegate(ctx, owner, mcpface.DelegateRequest{Task: "x", Sync: "head"}); err != nil {
		t.Fatalf("delegate without a target: %v", err)
	}
	if want := []string{"reeve.delegate"}; !slices.Equal(f.methods(), want) {
		t.Fatalf("calls %v, want %v", f.methods(), want)
	}
	// Through the face: delegate is listed, and the Job is the answer.
	f.handle = func(method string, params map[string]any) (any, *wire.Error) {
		if method != "reeve.delegate" {
			return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
		}
		return job, nil
	}
	fctx := mcpface.WithPrincipal(ctx, owner, true)
	cs := connectFace(t, fctx, b)
	tools, err := cs.ListTools(fctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
	}
	if !slices.Contains(names, mcpface.ToolDelegate) {
		t.Fatalf("the proxy's face does not list delegate: %v", names)
	}
	r, obj := callFace(t, cs, fctx, mcpface.ToolDelegate, map[string]any{"target": "", "task": "x", "agent": "codex"})
	if r.IsError || string(obj["jobId"]) != `"j-d"` || string(obj["state"]) != `"working"` || string(obj["phase"]) != `"syncing"` {
		t.Fatalf("delegate through the face: %+v", obj)
	}
	if last := f.last("reeve.delegate"); last.Params["agent"] != "codex" || last.Params["target"] != nil {
		t.Fatalf("the face's delegate did not reach the daemon as sent: %v", last.Params)
	}
}

// A target on another node runs there: the local daemon sees the lookup
// only, the remote daemon gets the params without the target (for it the
// job is local), the job is remembered with that node so job_events and
// approve follow it, a node without a credential names the way out, and
// an unreachable remote is named by its target.
func TestDelegateOnAnotherNodeRunsThereAndIsRemembered(t *testing.T) {
	f := startFakeDaemon(t, fleetHandler)
	b := f.backend(t)
	remote := startRemoteDaemon(t, false)
	remote.handle = func(method string, params map[string]any) (any, *wire.Error) {
		if method != "reeve.delegate" || !reflect.DeepEqual(params, fullParams(false)) {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
		}
		return wire.Job{JobID: "j-r", Op: wire.OpDelegate, State: wire.JobWorking, Phase: "syncing"}, nil
	}
	req := fullDelegate
	req.Target = "mac-studio"
	ctx := context.Background()
	// Without a credential for the node, nothing reaches either delegate.
	_, err := b.Delegate(ctx, owner, req)
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || we.Data.Reason != "not_paired" {
		t.Fatalf("delegate without a credential: %v", err)
	}
	if strings.Join(f.methods(), ",") != "reeve.describe,reeve.fleet" || len(remote.methods()) != 0 {
		t.Fatalf("lookups: local %v, remote %v", f.methods(), remote.methods())
	}
	// With one, the job runs there; this node's card is read once, so the
	// second lookup is the fleet alone; the local daemon is told the job.
	storeCredential(t, f.home, remote)
	got, err := b.Delegate(ctx, owner, req)
	if err != nil || got.JobID != "j-r" || got.Op != wire.OpDelegate || got.Phase != "syncing" {
		t.Fatalf("remote delegate: %+v %v", got, err)
	}
	if strings.Join(f.methods(), ",") != "reeve.describe,reeve.fleet,reeve.fleet,reeve.jobs.track" {
		t.Fatalf("the local daemon was asked for more than the lookups: %v", f.methods())
	}
	if want := []string{"reeve.delegate"}; !slices.Equal(remote.methods(), want) {
		t.Fatalf("the remote daemon was asked %v, want %v", remote.methods(), want)
	}
	if c := b.clientFor(ctx, "j-r"); c == b.client {
		t.Fatal("the remote job was not remembered with its node")
	}
	// An unknown target is the lookup's refusal, as for exec.
	_, err = b.Delegate(ctx, owner, mcpface.DelegateRequest{Target: "nowhere", Task: "x"})
	if !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || we.Data.Reason != "target_unavailable" || !strings.Contains(err.Error(), `unknown target "nowhere"`) {
		t.Fatalf("unknown target: %v", err)
	}
	// An unreachable remote is named by its target: a socket that is not
	// there on unix, a pipe that is not there on Windows.
	unreachable, needle := unreachableTarget(t)
	pairings, _ := identity.ReadPairings(f.home)
	pairings[peer.NodeID] = identity.Pairing{URL: unreachable, Token: "t", Name: peer.Name, PairedAt: time.Now().UTC()}
	if err := identity.WritePairings(f.home, pairings); err != nil {
		t.Fatal(err)
	}
	_, err = b.Delegate(ctx, owner, req)
	if !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || we.Data.Reason != "daemon_unreachable" || !strings.Contains(err.Error(), "reeve serve") || !strings.Contains(err.Error(), needle) {
		t.Fatalf("an unreachable remote: %v", err)
	}
}

// The daemon's errors pass through with their code and reason (a daemon
// that does not serve delegate says method_not_found the same way),
// anything else is internal_error, and no local daemon is the named
// target_unavailable with the way out.
func TestDelegateErrorsPassThroughAndNameTheDaemon(t *testing.T) {
	// No local daemon.
	home := shortHome(t)
	c, err := rpcclient.Control(home)
	if err != nil {
		t.Fatal(err)
	}
	b := New(c, home, slog.New(slog.NewTextHandler(io.Discard, nil)))
	var we *wire.Error
	_, err = b.Delegate(context.Background(), owner, mcpface.DelegateRequest{Task: "x"})
	if !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || we.Data.Reason != "daemon_unreachable" || !strings.Contains(err.Error(), "reeve serve") || !strings.Contains(err.Error(), home) {
		t.Fatalf("delegate with no daemon: %v", err)
	}
	// The daemon's refusal, with its code, reason and rule.
	want := wire.NewError(wire.CodePolicyDenied, "policy_denied", "policy denied: policy.delegate")
	want.Data.Rule = "policy.delegate"
	f := startFakeDaemon(t, func(method string, _ map[string]any) (any, *wire.Error) {
		if method == "reeve.describe" {
			return thisNode, nil
		}
		return nil, want
	})
	b = f.backend(t)
	if _, err = b.Delegate(context.Background(), owner, fullDelegate); !sameError(err, want) {
		t.Fatalf("the daemon's refusal did not come back unchanged: %v", err)
	}
	// A daemon that does not serve delegate: its method_not_found as it is.
	f.handle = fleetHandler
	if _, err = b.Delegate(context.Background(), owner, mcpface.DelegateRequest{Task: "x"}); !sameError(err, wire.NewError(wire.CodeMethodNotFound, "method_not_found", `method "reeve.delegate"`)) {
		t.Fatalf("an unshipped delegate: %v", err)
	}
	// A result that is not a Job is the daemon's fault.
	f.handle = func(string, map[string]any) (any, *wire.Error) { return "not a job", nil }
	_, err = b.Delegate(context.Background(), owner, mcpface.DelegateRequest{Task: "x"})
	if !errors.As(err, &we) || we.Code != wire.CodeInternalError || we.Data.Reason != "internal_error" {
		t.Fatalf("a result that does not decode: %v", err)
	}
}

// pushAnswer is how a daemon that already holds every chunk answers the
// RPCs a push makes: the manifest is opened as tx (needsConfirm as
// asked), status wants nothing uploaded, finalize lands it. The manifests
// are kept for the test. A method that is not one of the three is
// method_not_found.
func pushAnswer(method string, params map[string]any, tx string, needsConfirm bool, manifests *[]map[string]any) (any, *wire.Error) {
	state := "receiving"
	if needsConfirm {
		state = "confirming"
	}
	switch method {
	case "reeve.transfer.manifest":
		m, _ := params["manifest"].(map[string]any)
		*manifests = append(*manifests, m)
		return map[string]any{"txId": tx, "state": state, "manifestHash": "sha256:bb", "needsConfirm": needsConfirm, "uploadBase": "/v1/transfer/" + tx + "/chunk/", "excluded": []wire.Excluded{}, "missing": []int{}, "manifest": m}, nil
	case "reeve.transfer.status":
		if needsConfirm {
			return nil, wire.Errf(wire.CodeTransferFailed, "tx_expired", "nothing to upload before a confirmation")
		}
		return map[string]any{"txId": tx, "state": state, "manifestHash": "sha256:bb", "missing": []int{}}, nil
	case "reeve.transfer.finalize":
		m, _ := params["manifestHash"].(string)
		if m != "sha256:bb" {
			return nil, wire.Errf(wire.CodeTransferFailed, "manifest_hash", "manifestHash %v", m)
		}
		return map[string]any{"txId": tx, "staged": "inbox/" + tx, "files": float64(1), "bytes": float64(1024)}, nil
	}
	return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
}

// pushMethods are the RPCs one push makes, in order.
var pushMethods = []string{"reeve.transfer.manifest", "reeve.transfer.status", "reeve.transfer.finalize"}

// bundleRoot points the proxy's bundle area at a directory the test can
// see emptied; the test restores it.
func bundleRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	old := bundleTempRoot
	bundleTempRoot = root
	t.Cleanup(func() { bundleTempRoot = old })
	return root
}

// assertEmpty is that root holds nothing: the bundle and its clone are
// gone, after a success as after a refusal.
func assertEmpty(t *testing.T, root, when string) {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("the bundle's temp dir was left behind %s: %v %v", when, err, entries)
	}
}

// homeRepo makes a git repository under home://<rel> with one commit,
// dirty as asked, with home:// resolving to a home of the test's own (HOME
// and USERPROFILE both, as os.UserHomeDir reads them by platform); it
// answers the commit's id. Git on PATH is a prerequisite, never a skip.
func homeRepo(t *testing.T, rel string, dirty bool) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("git on PATH is a prerequisite of the delegate bundle tests: %v", err)
	}
	run := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command(git, append([]string{"-C", dir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s in %s: %v\n%s", strings.Join(args, " "), dir, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	repo := filepath.Join(home, filepath.FromSlash(rel))
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	run(repo, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run(repo, "add", "-A")
	run(repo, "-c", "user.name=reeve test", "-c", "user.email=reeve@test", "commit", "-q", "-m", "one")
	if dirty {
		if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("two\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return run(repo, "rev-parse", "HEAD")
}

// A delegate with a repository and sync wip bundles the repository here,
// pushes the bundle's directory (one file, repo.bundle) to the node that
// runs the job with the push tool's path, and sends one reeve.delegate
// with repo as spelled, sync, the push's txId and the WIP commit as
// baseCommit; the temp dir is gone. A bundleTx the client tries to send
// itself never reaches the daemon.
func TestDelegateWithWIPPushesTheBundleThenDelegates(t *testing.T) {
	root := bundleRoot(t)
	head := homeRepo(t, "src/api", true)
	job := wire.Job{JobID: "j-w", Target: "testbox", Op: wire.OpDelegate, State: wire.JobWorking, Phase: "syncing"}
	var manifests []map[string]any
	var delegated []map[string]any
	f := startFakeDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.describe":
			return thisNode, nil
		case "reeve.transfer.manifest", "reeve.transfer.status", "reeve.transfer.finalize":
			return pushAnswer(method, params, "t-w", false, &manifests)
		case "reeve.delegate":
			delegated = append(delegated, params)
			return job, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
	b := f.backend(t)
	ctx := context.Background()
	got, err := b.Delegate(ctx, owner, mcpface.DelegateRequest{Target: "testbox", Task: "make the tests pass", Repo: "home://src/api", Sync: "wip"})
	if err != nil || marshal(t, got) != marshal(t, job) {
		t.Fatalf("delegate wip: %+v %v", got, err)
	}
	if want := append([]string{"reeve.describe"}, append(slices.Clone(pushMethods), "reeve.delegate")...); !slices.Equal(f.methods(), want) {
		t.Fatalf("calls %v, want %v", f.methods(), want)
	}
	// The push: the bundle's directory, one file, nothing else.
	if len(manifests) != 1 {
		t.Fatalf("manifests %v", manifests)
	}
	m := manifests[0]
	files, _ := m["files"].([]any)
	if len(files) != 1 {
		t.Fatalf("the pushed manifest is not one file: %v", m)
	}
	file, _ := files[0].(map[string]any)
	if file["path"] != "repo.bundle" || file["size"] == float64(0) {
		t.Fatalf("the pushed file %v", file)
	}
	pushed, _ := m["root"].(string)
	if dir := filepath.Clean(pushed); !filepath.IsAbs(dir) || !strings.HasPrefix(dir, filepath.Clean(root)+string(filepath.Separator)) {
		t.Fatalf("the pushed root %q is not a directory under the bundle area %s", pushed, root)
	}
	// The delegate: repo as spelled, sync, the push's txId and a WIP
	// commit that is not HEAD.
	if len(delegated) != 1 {
		t.Fatalf("delegates %v", delegated)
	}
	p := delegated[0]
	base, _ := p["baseCommit"].(string)
	if p["repo"] != "home://src/api" || p["sync"] != "wip" || p["bundleTx"] != "t-w" || p["target"] != "testbox" || p["task"] != "make the tests pass" {
		t.Fatalf("delegate params %v", p)
	}
	if len(base) != 40 || base == head || strings.ToLower(base) != base {
		t.Fatalf("baseCommit %q, want a WIP commit beside HEAD %s", base, head)
	}
	if keys := len(p); keys != 6 {
		t.Fatalf("delegate params carry more than target, task, repo, sync, bundleTx and baseCommit: %v", p)
	}
	assertEmpty(t, root, "after the job")
	// Through the face: a bundleTx or baseCommit the client sends is
	// not the daemon's business. The schema refuses what it does not
	// know, so nothing reaches the daemon; were it passed along, the
	// daemon would still see the push's txId.
	f.calls = nil
	delegated = nil
	cs := connectFace(t, mcpface.WithPrincipal(ctx, owner, true), b)
	r, _ := callFace(t, cs, mcpface.WithPrincipal(ctx, owner, true), mcpface.ToolDelegate, map[string]any{
		"target": "", "task": "x", "repo": "home://src/api", "sync": "wip", "bundleTx": "t-forged", "baseCommit": strings.Repeat("0", 40),
	})
	text := ""
	for _, c := range r.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			text += t.Text
		}
	}
	if !r.IsError || len(delegated) != 0 || !strings.Contains(text, "bundleTx") {
		t.Fatalf("a client's bundleTx through the face: isError=%v delegated=%d text=%q", r.IsError, len(delegated), text)
	}
	assertEmpty(t, root, "after the face's call")
}

// The bundle goes where the job runs: for another node the push and the
// delegate are the remote daemon's, the local one sees the lookup only;
// sync head makes baseCommit HEAD, and the remote delegate carries no
// target, as before.
func TestDelegateWithHEADPushesTheBundleToTheRemoteNode(t *testing.T) {
	root := bundleRoot(t)
	head := homeRepo(t, "src/api", false)
	f := startFakeDaemon(t, fleetHandler)
	b := f.backend(t)
	remote := startRemoteDaemon(t, false)
	var manifests []map[string]any
	remote.handle = func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.transfer.manifest", "reeve.transfer.status", "reeve.transfer.finalize":
			return pushAnswer(method, params, "t-r", false, &manifests)
		case "reeve.delegate":
			if !reflect.DeepEqual(params, map[string]any{
				"task": "x", "repo": "home://src/api", "sync": "head", "bundleTx": "t-r", "baseCommit": head,
			}) {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "params %v", params)
			}
			return wire.Job{JobID: "j-r", Op: wire.OpDelegate, State: wire.JobWorking, Phase: "syncing"}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	}
	storeCredential(t, f.home, remote)
	got, err := b.Delegate(context.Background(), owner, mcpface.DelegateRequest{Target: "mac-studio", Task: "x", Repo: "home://src/api", Sync: "head"})
	if err != nil || got.JobID != "j-r" || got.Phase != "syncing" {
		t.Fatalf("remote delegate: %+v %v", got, err)
	}
	if m := f.methods(); strings.Join(m, ",") != "reeve.describe,reeve.fleet,reeve.jobs.track" {
		t.Fatalf("the local daemon was asked for more than the lookup and the track: %v", m)
	}
	if want := append(slices.Clone(pushMethods), "reeve.delegate"); !slices.Equal(remote.methods(), want) {
		t.Fatalf("the remote daemon was asked %v, want %v", remote.methods(), want)
	}
	if len(manifests) != 1 {
		t.Fatalf("manifests %v", manifests)
	}
	if c := b.clientFor(context.Background(), "j-r"); c == b.client {
		t.Fatal("the remote job was not remembered with its node")
	}
	assertEmpty(t, root, "after the job")
}

// A repo that is not a repository on this machine is invalid_params repo
// before anything is pushed or delegated: a path that does not exist, a
// file, a repository without a commit; the bundle area is left empty.
func TestDelegateRefusesARepoThatIsNotARepository(t *testing.T) {
	root := bundleRoot(t)
	homeRepo(t, "src/api", false)
	file := filepath.Join(os.Getenv("HOME"), "a file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(os.Getenv("HOME"), "src", "empty")
	if err := os.MkdirAll(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	f := startFakeDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		if method == "reeve.describe" {
			return thisNode, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
	b := f.backend(t)
	var we *wire.Error
	for _, c := range []struct{ repo, needle string }{
		{"home://src/missing", "home://src/missing is not a git repository"},
		{"home://a file", "home://a file is not a git repository"},
		{"home://src/empty", "home://src/empty"},
		{"~/src/../elsewhere", "~/src/../elsewhere is not a git repository"},
	} {
		f.calls = nil
		_, err := b.Delegate(context.Background(), owner, mcpface.DelegateRequest{Task: "x", Repo: c.repo, Sync: "wip"})
		if !errors.As(err, &we) || we.Code != wire.CodeInvalidParams || we.Data == nil || we.Data.Reason != "repo" || !strings.Contains(err.Error(), c.needle) {
			t.Errorf("%s: %v", c.repo, err)
		}
		if m := f.methods(); len(m) != 0 {
			t.Errorf("%s: the daemon was asked %v", c.repo, m)
		}
	}
	assertEmpty(t, root, "after the refusals")
}

// A push that needs a confirmation (policy.transfer.confirmBytes) is
// policy_denied transfer.confirm_bytes naming the bytes and the transfer
// id: the repository is too large to send unconfirmed, delegate does not
// confirm and nothing can attach a hand-confirmed bundle yet; no job is
// started, and the temp dir is gone. A push the
// daemon refuses passes its error through, the same way.
func TestDelegateAnswersAPushThatNeedsConfirmWithoutAJob(t *testing.T) {
	root := bundleRoot(t)
	homeRepo(t, "src/api", false)
	var manifests []map[string]any
	delegates := 0
	f := startFakeDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.describe":
			return thisNode, nil
		case "reeve.transfer.manifest", "reeve.transfer.status", "reeve.transfer.finalize":
			return pushAnswer(method, params, "t-c", true, &manifests)
		case "reeve.delegate":
			delegates++
			return nil, wire.Errf(wire.CodeInternalError, "internal_error", "no job")
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
	b := f.backend(t)
	_, err := b.Delegate(context.Background(), owner, mcpface.DelegateRequest{Task: "x", Repo: "home://src/api", Sync: "wip"})
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodePolicyDenied || we.Data == nil || we.Data.Reason != "transfer.confirm_bytes" {
		t.Fatalf("a push needing confirmation: %v", err)
	}
	if len(manifests) != 1 {
		t.Fatalf("manifests %v", manifests)
	}
	total := manifests[0]["totalBytes"].(float64)
	if total == 0 || !strings.Contains(err.Error(), strconv.FormatInt(int64(total), 10)) || !strings.Contains(err.Error(), "t-c") {
		t.Fatalf("the refusal does not name the bytes (%v) and the transfer: %v", total, err)
	}
	if want := []string{"reeve.transfer.manifest"}; !slices.Equal(f.methods(), want) {
		t.Fatalf("calls %v, want %v", f.methods(), want)
	}
	if delegates != 0 {
		t.Fatal("a job was started for an unconfirmed bundle")
	}
	assertEmpty(t, root, "after the refusal")
	// A push the daemon refuses: its error as the push tool answers it,
	// and nothing delegated.
	refused := wire.NewError(wire.CodeTransferFailed, "manifest", "no manifest of yours")
	f.handle = func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.describe":
			return thisNode, nil
		case "reeve.transfer.manifest":
			return nil, refused
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	}
	f.calls = nil
	_, err = b.Delegate(context.Background(), owner, mcpface.DelegateRequest{Task: "x", Repo: "home://src/api", Sync: "head"})
	if !sameError(err, refused) {
		t.Fatalf("the daemon's refusal did not come back unchanged: %v", err)
	}
	if want := []string{"reeve.transfer.manifest"}; !slices.Equal(f.methods(), want) {
		t.Fatalf("calls %v, want %v", f.methods(), want)
	}
	assertEmpty(t, root, "after the refused push")
	// A delegate the daemon refuses after the push: its error, and the
	// temp dir is gone all the same.
	denied := wire.NewError(wire.CodePolicyDenied, "policy_denied", "policy.delegate")
	f.handle = func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.transfer.manifest", "reeve.transfer.status", "reeve.transfer.finalize":
			return pushAnswer(method, params, "t-d", false, &manifests)
		case "reeve.delegate":
			return nil, denied
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	}
	f.calls = nil
	_, err = b.Delegate(context.Background(), owner, mcpface.DelegateRequest{Task: "x", Repo: "home://src/api", Sync: "head"})
	if !sameError(err, denied) || !slices.Equal(f.methods(), append(slices.Clone(pushMethods), "reeve.delegate")) {
		t.Fatalf("a refused delegate: %v %v", err, f.methods())
	}
	assertEmpty(t, root, "after the refused delegate")
}
