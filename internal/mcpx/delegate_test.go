package mcpx

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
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
// the params the wire carries for it: a key only when non-empty.
var fullDelegate = mcpface.DelegateRequest{
	Target: "testbox", Task: "run dotnet test and make it pass", Agent: "codex", Profile: "gateway",
	Repo: "home://src/api", Sync: "wip", SessionID: "s-1", TimeoutSec: 900,
}

func fullParams(target bool) map[string]any {
	m := map[string]any{
		"task": fullDelegate.Task, "agent": "codex", "profile": "gateway", "repo": "home://src/api",
		"sync": "wip", "sessionId": "s-1", "timeoutSec": float64(900),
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
	if c := b.clientFor("j-d"); c != b.client {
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
	// second lookup is the fleet alone.
	storeCredential(t, f.home, remote)
	got, err := b.Delegate(ctx, owner, req)
	if err != nil || got.JobID != "j-r" || got.Op != wire.OpDelegate || got.Phase != "syncing" {
		t.Fatalf("remote delegate: %+v %v", got, err)
	}
	if strings.Join(f.methods(), ",") != "reeve.describe,reeve.fleet,reeve.fleet" {
		t.Fatalf("the local daemon was asked for more than the lookups: %v", f.methods())
	}
	if want := []string{"reeve.delegate"}; !slices.Equal(remote.methods(), want) {
		t.Fatalf("the remote daemon was asked %v, want %v", remote.methods(), want)
	}
	if c := b.clientFor("j-r"); c == b.client {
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
