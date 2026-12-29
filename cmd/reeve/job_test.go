package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// The follow tests' job, followJobID: the local daemon knows none of it,
// and the peer runs it. followPeer is the peer's node id in the pairings
// file, and "b" the name stored with the pairing.
const (
	followJobID = "j-b"
	followPeer  = "ed19:0a0b0c0d0e0f1011"
)

// unknownJobErr is a daemon's answer for a job that is not in its store,
// worded as internal/daemon/exec.go words it: -32602, `unknown job %q`.
func unknownJobErr(id any) *wire.Error {
	return wire.Errf(wire.CodeInvalidParams, "invalid_params", "unknown job %q", id)
}

// notAMethod is -32601, as an old daemon answers a method it does not have.
func notAMethod(method string) *wire.Error {
	return wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q not found", method)
}

// remoteRunsJob is the node that runs followJobID: its record, its events
// (two pages past the first, then an empty one) and the decision on its
// one request r-1. Any other job is unknown.
func remoteRunsJob(method string, params map[string]any) (any, *wire.Error) {
	if id, _ := params["jobId"].(string); id != "" && id != followJobID {
		return nil, unknownJobErr(id)
	}
	switch method {
	case "reeve.jobs.get":
		return wire.Job{JobID: followJobID, Op: "exec", PlanID: "p-b", State: wire.JobCompleted, LastSeq: 2}, nil
	case "reeve.jobs.events":
		cursor, _ := params["cursor"].(float64)
		pages := []map[string]any{
			{"events": []wire.Event{{Seq: 1, Kind: wire.EvJobPhase, Payload: json.RawMessage(`{"phase":"working"}`)}}, "nextCursor": 1, "state": wire.JobCompleted},
			{"events": []wire.Event{{Seq: 2, Kind: wire.EvJobPhase, Payload: json.RawMessage(`{"phase":"completed"}`)}}, "nextCursor": 2, "state": wire.JobCompleted},
			{"events": []wire.Event{}, "nextCursor": 2, "state": wire.JobCompleted},
		}
		return pages[min(int(cursor), len(pages)-1)], nil
	case "reeve.approvals.decide":
		if params["requestId"] != "r-1" {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
		}
		if o, _ := params["outcome"].(map[string]any); o["optionId"] != "allow-once" {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "outcome %v", o)
		}
		return wire.Job{JobID: followJobID, State: wire.JobWorking}, nil
	}
	return nil, notAMethod(method)
}

// followPair is the two daemons of the follow tests. local is the daemon
// under home: it runs nothing and knows no job, and answers
// reeve.jobs.where as the test decides. remote is the node that runs
// followJobID, which home's pairings file reaches under followPeer at its
// control socket — the way the --target tests pair a node. Both record
// their calls.
type followPair struct {
	home          string
	target        string // remote's control target, as where reports it
	local, remote *fakeRPCDaemon
}

// startFollowPair builds the pair, with where answering reeve.jobs.where.
func startFollowPair(t *testing.T, where func(p *followPair, params map[string]any) (any, *wire.Error)) *followPair {
	t.Helper()
	p := &followPair{}
	p.remote = startFakeRPCDaemon(t, remoteRunsJob)
	p.local = startFakeRPCDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.jobs.get", "reeve.jobs.events", "reeve.approvals.decide":
			return nil, unknownJobErr(params["jobId"])
		case "reeve.jobs.where":
			return where(p, params)
		}
		return nil, notAMethod(method)
	})
	c, err := rpcclient.Control(p.remote.home)
	if err != nil {
		t.Fatal(err)
	}
	p.home, p.target = p.local.home, c.Target()
	pairings := identity.PairingsFile{followPeer: {URL: p.target, Token: "t-b", Name: "b", Surfaces: []string{"exec"}, PairedAt: time.Now().UTC()}}
	if err := identity.WritePairings(p.home, pairings); err != nil {
		t.Fatal(err)
	}
	return p
}

// trackedElsewhere is where's answer for a job this machine's proxy
// started on the peer: not local, the peer's node id, and the address it
// was reached at.
func trackedElsewhere(p *followPair, _ map[string]any) (any, *wire.Error) {
	return map[string]any{"local": false, "nodeId": followPeer, "target": p.target}, nil
}

// runRootStderr is runRoot with stderr captured too: the follow's one
// line goes there, before the record.
func runRootStderr(t *testing.T, args ...string) (out, stderr string, err error) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	root := newRootCmd(&outBuf)
	root.SetErr(&errBuf)
	root.SetArgs(args)
	err = root.ExecuteContext(context.Background())
	return outBuf.String(), errBuf.String(), err
}

// followLine is the one stderr line of a follow, decoded: the job, the
// node it runs on and the address where named. Any other stderr is a
// failure, and the decoded fields are what a failure prints.
func followLine(t *testing.T, stderr string) (nodeID, target string) {
	t.Helper()
	const prefix, suffix = "job " + followJobID + " runs on ", "; following it there"
	lines := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
	if len(lines) != 1 || !strings.HasPrefix(lines[0], prefix) || !strings.HasSuffix(lines[0], suffix) {
		t.Fatalf("stderr is not the one follow line %q…%q:\n%q", prefix, suffix, stderr)
	}
	mid := strings.TrimSuffix(strings.TrimPrefix(lines[0], prefix), suffix) // <nodeId> (<target>)
	nodeID, target, ok := strings.Cut(mid, " (")
	if !ok || !strings.HasSuffix(target, ")") {
		t.Fatalf("the follow line's node and address do not read as `<nodeId> (<target>)`: %q", mid)
	}
	return nodeID, strings.TrimSuffix(target, ")")
}

// `reeve job <id>` without --target, on a daemon that does not know the
// job: the daemon is asked reeve.jobs.where, and when it names the node
// that runs the job, the record is read there — one stderr line says so
// first — and the daemon is never asked for the events; --events pages
// from that node too, cursor by cursor.
func TestJobFollowsTheNodeThatRunsIt(t *testing.T) {
	p := startFollowPair(t, trackedElsewhere)
	out, stderr, err := runRootStderr(t, "job", followJobID, "--home", p.home)
	if err != nil {
		t.Fatalf("job %s: %v\n%s", followJobID, err, out)
	}
	// The record is the node's, not the local daemon's.
	var j wire.Job
	if err := json.Unmarshal([]byte(out), &j); err != nil || j.JobID != followJobID || j.PlanID != "p-b" || j.State != wire.JobCompleted {
		t.Fatalf("the record is not the node's: %+v %v\n%s", j, err, out)
	}
	nodeID, target := followLine(t, stderr)
	if nodeID != followPeer || target != p.target {
		t.Fatalf("the follow line names node %q at %q, want %q at %q", nodeID, target, followPeer, p.target)
	}
	// The local daemon was asked the job and where it runs, never its
	// events; the node was asked the job.
	if want := []string{"reeve.jobs.get", "reeve.jobs.where"}; !slices.Equal(p.local.methods(), want) {
		t.Fatalf("the local daemon was asked %v, want %v", p.local.methods(), want)
	}
	if got := p.local.last("reeve.jobs.where"); !reflect.DeepEqual(got, map[string]any{"jobId": followJobID}) {
		t.Fatalf("where was asked %v, want jobId %q only", got, followJobID)
	}
	if want := []string{"reeve.jobs.get"}; !slices.Equal(p.remote.methods(), want) {
		t.Fatalf("the node was asked %v, want %v", p.remote.methods(), want)
	}
}

// `reeve job <id> --events` follows the same way, and the pages come from
// the node too — cursor by cursor, until one is empty — while the local
// daemon still sees no events call.
func TestJobEventsFollowsTheJobToo(t *testing.T) {
	p := startFollowPair(t, trackedElsewhere)
	out, stderr, err := runRootStderr(t, "job", followJobID, "--events", "--home", p.home)
	if err != nil {
		t.Fatalf("job %s --events: %v\n%s", followJobID, err, out)
	}
	followLine(t, stderr)
	// The event lines are compact JSON (the record is the indented one).
	for _, want := range []string{`"planId": "p-b"`, `{"phase":"working"}`, `{"phase":"completed"}`} {
		if n := strings.Count(out, want); n != 1 {
			t.Fatalf("output has %q %d times, want once:\n%s", want, n, out)
		}
	}
	// The record first, then the events in order.
	record, working, completed := strings.Index(out, `"planId"`), strings.Index(out, `{"phase":"working"}`), strings.Index(out, `{"phase":"completed"}`)
	if record >= working || working >= completed {
		t.Fatalf("the record and the events are out of order:\n%s", out)
	}
	if want := []string{"reeve.jobs.get", "reeve.jobs.where"}; !slices.Equal(p.local.methods(), want) {
		t.Fatalf("with --events the local daemon was asked %v, want %v", p.local.methods(), want)
	}
	var cursors []any
	for _, params := range p.remote.all("reeve.jobs.events") {
		cursors = append(cursors, params["cursor"])
	}
	if want := []any{float64(0), float64(1), float64(2)}; !slices.Equal(cursors, want) {
		t.Fatalf("the node was asked the events at cursors %v, want %v", cursors, want)
	}
	if got := p.remote.methods(); len(got) != 4 || got[0] != "reeve.jobs.get" {
		t.Fatalf("the node was asked %v, want the job then three event pages", got)
	}
}

// With --target the verb never asks where: the record comes from the node
// named, and a node that does not know the job answers for itself — the
// unknown-job error, with no lookup anywhere — for job and approve alike.
func TestJobAndApproveFollowsOnlyWithoutTarget(t *testing.T) {
	p := startFollowPair(t, trackedElsewhere)
	out, stderr, err := runRootStderr(t, "job", followJobID, "--target", "b", "--home", p.home)
	if err != nil || !strings.Contains(out, `"planId": "p-b"`) {
		t.Fatalf("job --target b: %v\n%s", err, out)
	}
	if stderr != "" {
		t.Fatalf("a --target read printed to stderr: %q", stderr)
	}
	if want := []string{"reeve.jobs.get"}; !slices.Equal(p.remote.methods(), want) {
		t.Fatalf("the node was asked %v, want %v", p.remote.methods(), want)
	}
	if got := p.local.methods(); len(got) != 0 {
		t.Fatalf("with --target the local daemon was asked %v, want nothing", got)
	}
	// A second paired node that knows nothing of the job.
	const otherPeer = "ed19:0000000000000002"
	other := startFakeRPCDaemon(t, func(_ string, params map[string]any) (any, *wire.Error) {
		return nil, unknownJobErr(params["jobId"])
	})
	oc, err := rpcclient.Control(other.home)
	if err != nil {
		t.Fatal(err)
	}
	pairings := identity.PairingsFile{
		followPeer: {URL: p.target, Token: "t-b", Name: "b"},
		otherPeer:  {URL: oc.Target(), Token: "t-c", Name: "c"},
	}
	if err := identity.WritePairings(p.home, pairings); err != nil {
		t.Fatal(err)
	}
	_, stderr, err = runRootStderr(t, "job", followJobID, "--target", "c", "--home", p.home)
	if err == nil || !strings.Contains(err.Error(), `unknown job "j-b"`) {
		t.Fatalf("a --target node without the job: %v", err)
	}
	if stderr != "" {
		t.Fatalf("a --target read of an unknown job printed to stderr: %q", stderr)
	}
	if want := []string{"reeve.jobs.get"}; !slices.Equal(other.methods(), want) {
		t.Fatalf("the node c was asked %v, want %v: --target never asks where", other.methods(), want)
	}
	_, stderr, err = runRootStderr(t, "approve", followJobID, "r-1", "--option", "allow-once", "--target", "c", "--home", p.home)
	if err == nil || !strings.Contains(err.Error(), `unknown job "j-b"`) {
		t.Fatalf("approve --target c: %v", err)
	}
	if stderr != "" {
		t.Fatalf("a --target approve of an unknown job printed to stderr: %q", stderr)
	}
	if want := []string{"reeve.jobs.get", "reeve.approvals.decide"}; !slices.Equal(other.methods(), want) {
		t.Fatalf("the node c was asked %v, want %v: --target never asks where", other.methods(), want)
	}
	if got := p.local.methods(); len(got) != 0 {
		t.Fatalf("with --target the local daemon was asked %v, want nothing", got)
	}
}

// Where naming nobody — no proxy recorded the job, which is what the
// local daemon's unknown job meant before any record existed — leaves the
// verb on the daemon's own error, and nothing is dialed a second time.
func TestAJobFollowsNoFurtherWhereTheRecordNamesNobody(t *testing.T) {
	p := startFollowPair(t, func(*followPair, map[string]any) (any, *wire.Error) {
		return map[string]any{"local": false, "nodeId": "", "target": ""}, nil
	})
	_, stderr, err := runRootStderr(t, "job", followJobID, "--events", "--home", p.home)
	if err == nil || !strings.Contains(err.Error(), `unknown job "j-b"`) {
		t.Fatalf("where naming nobody: %v", err)
	}
	if stderr != "" {
		t.Fatalf("a job nobody recorded printed to stderr: %q", stderr)
	}
	if want := []string{"reeve.jobs.get", "reeve.jobs.where"}; !slices.Equal(p.local.methods(), want) {
		t.Fatalf("the local daemon was asked %v, want %v", p.local.methods(), want)
	}
	if got := p.remote.methods(); len(got) != 0 {
		t.Fatalf("the node was asked %v, want nothing", got)
	}
}

// An old daemon answers -32601 for reeve.jobs.where: the job stays its
// own to answer for, once where is out of the way, and the verb's error
// is the daemon's unknown job, not the method_not_found — for job and
// approve alike.
func TestAJobFollowsNoFurtherOnAnOldDaemon(t *testing.T) {
	p := startFollowPair(t, func(*followPair, map[string]any) (any, *wire.Error) {
		return nil, notAMethod("reeve.jobs.where")
	})
	_, stderr, err := runRootStderr(t, "job", followJobID, "--home", p.home)
	if err == nil || !strings.Contains(err.Error(), `unknown job "j-b"`) {
		t.Fatalf("an old daemon's job: %v", err)
	}
	if stderr != "" {
		t.Fatalf("a job on an old daemon printed to stderr: %q", stderr)
	}
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodeInvalidParams {
		t.Fatalf("the error is not the daemon's unknown job: %v", err)
	}
	_, stderr, err = runRootStderr(t, "approve", followJobID, "r-1", "--option", "allow-once", "--home", p.home)
	if err == nil || !strings.Contains(err.Error(), `unknown job "j-b"`) {
		t.Fatalf("an old daemon's approve: %v", err)
	}
	if stderr != "" {
		t.Fatalf("a job on an old daemon printed to stderr: %q", stderr)
	}
	if want := []string{"reeve.jobs.get", "reeve.jobs.where", "reeve.approvals.decide", "reeve.jobs.where"}; !slices.Equal(p.local.methods(), want) {
		t.Fatalf("the local daemon was asked %v, want %v", p.local.methods(), want)
	}
	if got := p.remote.methods(); len(got) != 0 {
		t.Fatalf("the node was asked %v, want nothing", got)
	}
}

// A node the record names that this machine holds no pairing for is said
// so, with the way out; the job is read nowhere.
func TestAJobFollowsNoFurtherWithoutAPairing(t *testing.T) {
	p := startFollowPair(t, trackedElsewhere)
	if err := identity.WritePairings(p.home, identity.PairingsFile{}); err != nil {
		t.Fatal(err)
	}
	_, stderr, err := runRootStderr(t, "job", followJobID, "--home", p.home)
	if err == nil || !strings.Contains(err.Error(), `not paired with "`+followPeer+`"`) || !strings.Contains(err.Error(), "reeve pair request") {
		t.Fatalf("a node without a pairing: %v", err)
	}
	if stderr != "" {
		t.Fatalf("a job on an unpaired node printed to stderr: %q", stderr)
	}
	if got := p.remote.methods(); len(got) != 0 {
		t.Fatalf("the node was asked %v, want nothing", got)
	}
}

// `reeve approve` follows the same way: the local daemon does not know
// the job, where names the node, and the decision is made there — the
// job, the request and the option as given — with the node's job answered.
func TestApproveFollowsTheNodeThatRunsIt(t *testing.T) {
	p := startFollowPair(t, trackedElsewhere)
	out, stderr, err := runRootStderr(t, "approve", followJobID, "r-1", "--option", "allow-once", "--home", p.home)
	if err != nil || !strings.Contains(out, "decided: allow-once") {
		t.Fatalf("approve %s: %v\n%s", followJobID, err, out)
	}
	nodeID, target := followLine(t, stderr)
	if nodeID != followPeer || target != p.target {
		t.Fatalf("the follow line names node %q at %q, want %q at %q", nodeID, target, followPeer, p.target)
	}
	// The local daemon was asked to decide and where the job runs, and
	// never asked again; the decision reached the node.
	if want := []string{"reeve.approvals.decide", "reeve.jobs.where"}; !slices.Equal(p.local.methods(), want) {
		t.Fatalf("the local daemon was asked %v, want %v", p.local.methods(), want)
	}
	if want := []string{"reeve.approvals.decide"}; !slices.Equal(p.remote.methods(), want) {
		t.Fatalf("the node was asked %v, want %v", p.remote.methods(), want)
	}
	got := p.remote.last("reeve.approvals.decide")
	o, _ := got["outcome"].(map[string]any)
	if got["jobId"] != followJobID || got["requestId"] != "r-1" || o["optionId"] != "allow-once" || o["outcome"] != wire.ApprovalSelected {
		t.Fatalf("the decision reached the node as jobId=%v requestId=%v outcome=%v", got["jobId"], got["requestId"], got["outcome"])
	}
}
