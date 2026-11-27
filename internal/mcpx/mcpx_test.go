package mcpx

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// call is one RPC the backend made, as the fake daemon saw it.
type call struct {
	Method string
	Params map[string]any
}

// fakeDaemon answers the reeve.* RPC over a control endpoint the way the
// daemon would, from a handler the test writes. Every call is recorded.
type fakeDaemon struct {
	mu     sync.Mutex
	calls  []call
	handle func(method string, params map[string]any) (any, *wire.Error)
	home   string
}

// shortHome is a data root with a short path (the unix socket cap).
func shortHome(t *testing.T) string {
	t.Helper()
	home, err := os.MkdirTemp("/tmp", "reeve-mcpx-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	return home
}

func startFakeDaemon(t *testing.T, handle func(method string, params map[string]any) (any, *wire.Error)) *fakeDaemon {
	t.Helper()
	home := shortHome(t)
	ln, err := control.Listen(home)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeDaemon{handle: handle, home: home}
	srv := &http.Server{Handler: f}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return f
}

func (f *fakeDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var req wire.Request
	if err := json.Unmarshal(raw, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var params map[string]any
	if len(req.Params) > 0 {
		_ = json.Unmarshal(req.Params, &params)
	}
	f.mu.Lock()
	f.calls = append(f.calls, call{Method: req.Method, Params: params})
	f.mu.Unlock()
	result, werr := f.handle(req.Method, params)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Reeve-Protocol-Version", wire.ProtocolVersion)
	resp := wire.Response{JSONRPC: "2.0", ID: req.ID, Result: result, Error: werr}
	_ = json.NewEncoder(w).Encode(resp)
}

func (f *fakeDaemon) methods() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		out = append(out, c.Method)
	}
	return out
}

func (f *fakeDaemon) last(method string) call {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.calls) - 1; i >= 0; i-- {
		if f.calls[i].Method == method {
			return f.calls[i]
		}
	}
	return call{}
}

func (f *fakeDaemon) backend(t *testing.T) *Backend {
	t.Helper()
	c, err := rpcclient.Control(f.home)
	if err != nil {
		t.Fatal(err)
	}
	return New(c, f.home, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

var (
	thisNode = wire.Card{Schema: wire.CardSchema, NodeID: "ed19:9c1a7f04", Name: "testbox", OS: "darwin", Arch: "arm64"}
	peer     = wire.Card{Schema: wire.CardSchema, NodeID: "ed19:0a0b", Name: "mac-studio", OS: "macos", Arch: "arm64", Load: wire.Load{CPU1m: 0.1}}
)

var owner = wire.Principal{Subject: "local", Kind: "owner", Owner: true}

// sameError is whether err is the daemon's error as the fake sent it:
// the same code, message and data, which is all that crosses the wire.
func sameError(err error, want *wire.Error) bool {
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != want.Code || we.Message != want.Message {
		return false
	}
	switch {
	case we.Data == nil && want.Data == nil:
		return true
	case we.Data == nil || want.Data == nil:
		return false
	}
	return *we.Data == *want.Data
}

// Describe is reeve.describe for this node and a reeve.fleet lookup by name
// or node id for anyone else; a stale card is refused unless includeStale.
func TestDescribeThisNodeAndFleetCards(t *testing.T) {
	stalePeer := peer
	stalePeer.Stale, stalePeer.ExpiresAt = true, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	stalePeer.Name, stalePeer.NodeID = "old-box", "ed19:0c0d"
	f := startFakeDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.describe":
			if params["target"] != "" {
				return nil, wire.Errf(wire.CodeTargetUnavailable, "target_unavailable", "unknown target %v", params["target"])
			}
			return thisNode, nil
		case "reeve.fleet":
			return []wire.Card{thisNode, peer, stalePeer}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", method)
	})
	b := f.backend(t)
	c, err := b.Describe(context.Background(), owner, "", false)
	if err != nil || c.Name != "testbox" {
		t.Fatalf("describe this node: %+v %v", c, err)
	}
	if got := f.last("reeve.describe").Params; !reflect.DeepEqual(got, map[string]any{"target": ""}) {
		t.Fatalf("describe params %v", got)
	}
	// A name or a node id is looked up in the fleet, where this node is
	// listed too, so this node by name comes back the same way.
	for _, target := range []string{"testbox", "ed19:9c1a7f04", "mac-studio", "ed19:0a0b"} {
		if c, err = b.Describe(context.Background(), owner, target, false); err != nil || (c.Name != "testbox" && c.Name != "mac-studio") {
			t.Fatalf("describe %q: %+v %v", target, c, err)
		}
	}
	if got := f.last("reeve.fleet").Params; !reflect.DeepEqual(got, map[string]any{"depth": float64(1)}) {
		t.Fatalf("fleet params %v", got)
	}
	// Unknown: the daemon's own wording and code.
	_, err = b.Describe(context.Background(), owner, "nowhere", false)
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || !strings.Contains(err.Error(), `unknown target "nowhere"`) {
		t.Fatalf("unknown target: %v", err)
	}
	// Stale without includeStale is stale_card; with it the card comes.
	_, err = b.Describe(context.Background(), owner, "ed19:0c0d", false)
	if !errors.As(err, &we) || we.Code != wire.CodeStaleCard || !strings.Contains(err.Error(), "includeStale") || !strings.Contains(err.Error(), "2026-01-02T03:04:05Z") {
		t.Fatalf("stale card: %v", err)
	}
	if c, err = b.Describe(context.Background(), owner, "ed19:0c0d", true); err != nil || !c.Stale || c.Name != "old-box" {
		t.Fatalf("stale card with includeStale: %+v %v", c, err)
	}
}

// Place evaluates the Filter over reeve.fleet; an invalid filter is the
// evaluator's invalid_params.
func TestPlaceEvaluatesTheFleet(t *testing.T) {
	f := startFakeDaemon(t, func(method string, _ map[string]any) (any, *wire.Error) {
		if method == "reeve.fleet" {
			return []wire.Card{{Name: "busy", Load: wire.Load{CPU1m: 2}}, {Name: "idle", Load: wire.Load{CPU1m: 0.1}}}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
	b := f.backend(t)
	got, err := b.Place(context.Background(), owner, wire.Filter{All: []wire.Condition{}}, 1)
	if err != nil || len(got) != 1 || got[0].Card.Name != "idle" || got[0].Reason == "" {
		t.Fatalf("place: %+v %v", got, err)
	}
	_, err = b.Place(context.Background(), owner, wire.Filter{All: []wire.Condition{{Field: "os", Op: "matches"}}}, 0)
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodeInvalidParams {
		t.Fatalf("invalid operator: %v", err)
	}
	// A daemon error passes through unchanged.
	f.handle = func(method string, _ map[string]any) (any, *wire.Error) {
		return nil, wire.NewError(wire.CodePrincipalUnknown, "principal_unknown", "no identity")
	}
	want := wire.NewError(wire.CodeTargetUnavailable, "target_unavailable", "no fleet here")
	f.handle = func(string, map[string]any) (any, *wire.Error) { return nil, want }
	if _, err = b.Place(context.Background(), owner, wire.Filter{}, 0); !sameError(err, want) {
		t.Fatalf("the daemon's error did not come back unchanged: %v", err)
	}
}

// Exec is prepare and run; a pre-approved plan answers the job as run
// returned it, and no approval is looked up.
func TestExecPreApprovedAnswersTheJob(t *testing.T) {
	f := startFakeDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.describe":
			return thisNode, nil
		case "reeve.exec.prepare":
			if params["target"] != "testbox" || params["cmd"] != "go version" || params["cwd"] != "home://" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "params %v", params)
			}
			env, _ := params["env"].(map[string]any)
			if env["K"] != "V" || params["timeoutSec"] != float64(30) || params["egress"] != true {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "params %v", params)
			}
			return wire.Plan{PlanID: "p-1", Op: "exec", Target: "testbox"}, nil
		case "reeve.exec.run":
			if params["planId"] != "p-1" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "planId %v", params["planId"])
			}
			return wire.Job{JobID: "j-1", State: wire.JobSubmitted, Op: "exec"}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
	b := f.backend(t)
	res, err := b.Exec(context.Background(), owner, mcpface.ExecRequest{Target: "testbox", Cmd: "go version", Cwd: "home://", Env: map[string]string{"K": "V"}, TimeoutSec: 30, Egress: true})
	if err != nil || res.Job == nil || res.Job.JobID != "j-1" || res.Approval != nil {
		t.Fatalf("exec: %+v %v", res, err)
	}
	if want := []string{"reeve.describe", "reeve.exec.prepare", "reeve.exec.run"}; !slices.Equal(f.methods(), want) {
		t.Fatalf("calls %v, want %v", f.methods(), want)
	}
	// A policy denial at prepare is the daemon's error, and nothing runs.
	denied := wire.NewError(wire.CodePolicyDenied, "policy_denied", "denied by policy")
	f.handle = func(string, map[string]any) (any, *wire.Error) { return nil, denied }
	if _, err = b.Exec(context.Background(), owner, mcpface.ExecRequest{Cmd: "go version"}); !sameError(err, denied) {
		t.Fatalf("denied: %v", err)
	}
	// An empty target is this node's without asking; a named one is checked once.
	if want := []string{"reeve.describe", "reeve.exec.prepare", "reeve.exec.run", "reeve.exec.prepare"}; !slices.Equal(f.methods(), want) {
		t.Fatalf("after a denial run was called too: %v", f.methods())
	}
}

// A plan that needs approval waits for the job to reach auth-required and
// answers with the request nobody has decided; a job that goes terminal
// on the way answers without one.
func TestExecNeedingApprovalAnswersTheRequest(t *testing.T) {
	gets := 0
	f := startFakeDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.describe":
			return thisNode, nil
		case "reeve.exec.prepare":
			return wire.Plan{PlanID: "p-2", NeedsApproval: true, ApprovalKinds: []string{"exec"}}, nil
		case "reeve.exec.run":
			return wire.Job{JobID: "j-2", State: wire.JobSubmitted}, nil
		case "reeve.jobs.get":
			if params["jobId"] != "j-2" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "jobId %v", params["jobId"])
			}
			gets++
			if gets < 3 {
				return wire.Job{JobID: "j-2", State: wire.JobWorking}, nil
			}
			return wire.Job{JobID: "j-2", State: wire.JobAuthRequired}, nil
		case "reeve.approvals.list":
			if params["jobId"] != "j-2" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "jobId %v", params["jobId"])
			}
			return []map[string]any{
				{"jobId": "j-2", "request": wire.ApprovalRequest{RequestID: "r-0"}, "decided": true},
				{"jobId": "j-2", "request": wire.ApprovalRequest{RequestID: "r-1", Kind: "exec", Title: "run go version", Options: []wire.ApprovalOption{{OptionID: "allow-once"}}}, "decided": false},
			}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
	b := f.backend(t)
	res, err := b.Exec(context.Background(), owner, mcpface.ExecRequest{Cmd: "go version"})
	if err != nil || res.Job == nil || res.Job.State != wire.JobAuthRequired || res.Approval == nil || res.Approval.RequestID != "r-1" || res.Approval.Title != "run go version" {
		t.Fatalf("exec: %+v %v", res, err)
	}
	if gets != 3 || !slices.Equal(f.methods(), []string{"reeve.exec.prepare", "reeve.exec.run", "reeve.jobs.get", "reeve.jobs.get", "reeve.jobs.get", "reeve.approvals.list"}) {
		t.Fatalf("calls %v", f.methods())
	}
	// Terminal on the way: no request is looked up.
	f.calls = nil
	f.handle = func(method string, _ map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.describe":
			return thisNode, nil
		case "reeve.exec.prepare":
			return wire.Plan{PlanID: "p-3", NeedsApproval: true}, nil
		case "reeve.exec.run":
			return wire.Job{JobID: "j-3", State: wire.JobSubmitted}, nil
		case "reeve.jobs.get":
			return wire.Job{JobID: "j-3", State: wire.JobRejected}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	}
	if res, err = b.Exec(context.Background(), owner, mcpface.ExecRequest{Cmd: "go version"}); err != nil || res.Job.State != wire.JobRejected || res.Approval != nil {
		t.Fatalf("rejected on the way: %+v %v", res, err)
	}
	if slices.Contains(f.methods(), "reeve.approvals.list") {
		t.Fatalf("a rejected job had its approvals listed: %v", f.methods())
	}
	// A canceled caller stops waiting; the grace itself is bounded by the
	// test's deadline rather than by the five seconds.
	f.calls = nil
	f.handle = func(method string, _ map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.describe":
			return thisNode, nil
		case "reeve.exec.prepare":
			return wire.Plan{PlanID: "p-4", NeedsApproval: true}, nil
		case "reeve.exec.run":
			return wire.Job{JobID: "j-4", State: wire.JobSubmitted}, nil
		case "reeve.jobs.get":
			return wire.Job{JobID: "j-4", State: wire.JobWorking}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	start := time.Now()
	if res, err = b.Exec(ctx, owner, mcpface.ExecRequest{Cmd: "go version"}); err != nil || res.Job.State != wire.JobWorking || res.Approval != nil {
		t.Fatalf("canceled wait: %+v %v", res, err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("the wait outlived the caller: %v", time.Since(start))
	}
}

// A target that is not this node names what is missing: reaching another
// node arrives with pairing (M2.5) and TLS (M2.6).
func TestExecOnAnotherNodeNamesTheMilestone(t *testing.T) {
	f := startFakeDaemon(t, func(method string, _ map[string]any) (any, *wire.Error) {
		if method == "reeve.describe" {
			return thisNode, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
	b := f.backend(t)
	for _, target := range []string{"mac-studio", "ed19:0a0b", "nowhere"} {
		_, err := b.Exec(context.Background(), owner, mcpface.ExecRequest{Target: target, Cmd: "go version"})
		var we *wire.Error
		if !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || we.Data.Reason == "" {
			t.Fatalf("remote target %q: %v", target, err)
		}
		for _, want := range []string{target, "another node", "pairing (M2.5)", "TLS (M2.6)"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("remote target %q: %q missing from %q", target, want, err.Error())
			}
		}
	}
	// By node id and empty it is this node, and the daemon is asked.
	if !slices.Equal(f.methods(), []string{"reeve.describe"}) {
		t.Fatalf("a remote exec reached the daemon: %v", f.methods())
	}
	f.handle = func(method string, _ map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.describe":
			return thisNode, nil
		case "reeve.exec.prepare":
			return wire.Plan{PlanID: "p-5"}, nil
		case "reeve.exec.run":
			return wire.Job{JobID: "j-5", State: wire.JobSubmitted}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	}
	for _, target := range []string{"", "testbox", "ed19:9c1a7f04"} {
		if _, err := b.Exec(context.Background(), owner, mcpface.ExecRequest{Target: target, Cmd: "go version"}); err != nil {
			t.Fatalf("local exec %q: %v", target, err)
		}
	}
	if n := len(f.methods()); n != 1+3*2 {
		t.Fatalf("%d calls, want %d: %v", n, 7, f.methods())
	}
}

// JobEvents is reeve.jobs.events with the cursor parsed from its decimal
// string and formatted back; once terminal, the job comes along.
func TestJobEventsCarriesTheCursorAndTheJob(t *testing.T) {
	f := startFakeDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.jobs.events":
			if params["jobId"] != "j-9" || params["cursor"] != float64(7) || params["limit"] != float64(50) || params["waitMs"] != float64(250) {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "params %v", params)
			}
			return map[string]any{"events": []wire.Event{{Seq: 8}, {Seq: 12}}, "nextCursor": 12, "state": wire.JobCompleted}, nil
		case "reeve.jobs.get":
			return wire.Job{JobID: "j-9", State: wire.JobCompleted, LastSeq: 12}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
	b := f.backend(t)
	page, err := b.JobEvents(context.Background(), owner, "j-9", "7", 50, 250)
	if err != nil || len(page.Events) != 2 || page.NextCursor != "12" || page.State != wire.JobCompleted || page.Job == nil || page.Job.LastSeq != 12 {
		t.Fatalf("job_events: %+v %v", page, err)
	}
	// A page that is not terminal carries no job; the cursor starts at 0.
	f.handle = func(method string, params map[string]any) (any, *wire.Error) {
		if method == "reeve.jobs.events" {
			if params["cursor"] != float64(0) {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "cursor %v", params["cursor"])
			}
			return map[string]any{"events": []any{}, "nextCursor": 0, "state": wire.JobWorking}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	}
	if page, err = b.JobEvents(context.Background(), owner, "j-9", "", 0, 0); err != nil || page.Job != nil || page.NextCursor != "0" {
		t.Fatalf("working page: %+v %v", page, err)
	}
	_, err = b.JobEvents(context.Background(), owner, "j-9", "seven", 0, 0)
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodeInvalidParams || !strings.Contains(err.Error(), `"seven"`) {
		t.Fatalf("a non-decimal cursor: %v", err)
	}
	// A wait longer than the client's timeout is capped, silently, so the
	// call cannot time out on the way.
	f.handle = func(method string, params map[string]any) (any, *wire.Error) {
		if params["waitMs"] != float64(maxWaitMs) {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "waitMs %v", params["waitMs"])
		}
		return map[string]any{"events": []any{}, "nextCursor": 0, "state": wire.JobWorking}, nil
	}
	if _, err = b.JobEvents(context.Background(), owner, "j-9", "", 0, 30_000); err != nil {
		t.Fatalf("a 30 s wait: %v", err)
	}
	// The daemon's error for an unknown job passes through.
	want := wire.NewError(wire.CodeInvalidParams, "invalid_params", `unknown job "j-9"`)
	f.handle = func(string, map[string]any) (any, *wire.Error) { return nil, want }
	if _, err = b.JobEvents(context.Background(), owner, "j-9", "", 0, 0); !sameError(err, want) {
		t.Fatalf("the daemon's error did not come back unchanged: %v", err)
	}
}

// Approve is reeve.approvals.decide with the outcome as given.
func TestApproveDecides(t *testing.T) {
	decides := 0
	f := startFakeDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		if method != "reeve.approvals.decide" || params["jobId"] != "j-1" || params["requestId"] != "r-1" {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
		}
		o, _ := params["outcome"].(map[string]any)
		decides++
		switch decides {
		case 1:
			if o["outcome"] != wire.ApprovalSelected || o["optionId"] != "allow-once" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "outcome %v", o)
			}
		default:
			if o["outcome"] != wire.ApprovalCancelled || len(o) != 1 {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "outcome %v", o)
			}
		}
		return wire.Job{JobID: "j-1", State: wire.JobWorking}, nil
	})
	b := f.backend(t)
	j, err := b.Approve(context.Background(), owner, "j-1", "r-1", wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow-once"})
	if err != nil || j.State != wire.JobWorking {
		t.Fatalf("approve: %+v %v", j, err)
	}
	cancelled := wire.ApprovalOutcome{Outcome: wire.ApprovalCancelled}
	if _, err = b.Approve(context.Background(), owner, "j-1", "r-1", cancelled); err != nil {
		t.Fatal(err)
	}
	if got := f.last("reeve.approvals.decide").Params["outcome"].(map[string]any)["optionId"]; got != nil {
		t.Fatalf("a cancelled outcome carried an option: %v", got)
	}
}

// With no daemon on the control endpoint, every method names the home and
// the way out, as target_unavailable, rather than an internal error.
func TestNoDaemonIsNamed(t *testing.T) {
	home := shortHome(t)
	c, err := rpcclient.Control(home)
	if err != nil {
		t.Fatal(err)
	}
	b := New(c, home, slog.New(slog.NewTextHandler(io.Discard, nil)))
	for _, err := range []error{
		func() error { _, err := b.Describe(context.Background(), owner, "", false); return err }(),
		func() error { _, err := b.Place(context.Background(), owner, wire.Filter{}, 0); return err }(),
		func() error {
			_, err := b.Exec(context.Background(), owner, mcpface.ExecRequest{Cmd: "go version"})
			return err
		}(),
		func() error { _, err := b.JobEvents(context.Background(), owner, "j-1", "", 0, 0); return err }(),
		func() error {
			_, err := b.Approve(context.Background(), owner, "j-1", "r-1", wire.ApprovalOutcome{Outcome: wire.ApprovalCancelled})
			return err
		}(),
	} {
		var we *wire.Error
		var de *rpcclient.DialError
		if !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || !strings.Contains(err.Error(), filepath.Join(home, "run")) || !strings.Contains(err.Error(), "reeve serve") {
			t.Fatalf("no daemon: %v", err)
		}
		if errors.As(err, &de) {
			t.Fatalf("the dial error leaked as itself: %v", err)
		}
	}
}

// The backend is the face's Backend.
func TestBackendImplementsTheFace(t *testing.T) {
	var _ mcpface.Backend = (*Backend)(nil)
}
