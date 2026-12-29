package daemon

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// whereAnswer decodes reeve.jobs.where's answer as a client sees it.
func whereAnswer(t *testing.T, resp *wire.Response) whereResult {
	t.Helper()
	var w whereResult
	if err := json.Unmarshal(okResult(t, resp), &w); err != nil {
		t.Fatal(err)
	}
	return w
}

// wantInvalidParams checks a -32602 invalid_params whose message names
// the parameter, and that nothing was stored for the job.
func wantInvalidParams(t *testing.T, resp *wire.Response, ts execSrv, jobID, param string) {
	t.Helper()
	e := wantError(t, resp, nil)
	if e.Code != wire.CodeInvalidParams || e.Data.Reason != "invalid_params" {
		t.Fatalf("%s: %+v", param, e)
	}
	if !strings.Contains(e.Message, param) {
		t.Fatalf("the message does not name %s: %q", param, e.Message)
	}
	if r, ok, _ := ts.s.opt.Jobs.RemoteJob(jobID); ok {
		t.Fatalf("a refused track stored %+v", r)
	}
}

// localJob puts a job this daemon runs into the store, as exec.run does.
func localJob(t *testing.T, ts execSrv, id string) wire.Job {
	t.Helper()
	j := wire.Job{JobID: id, Target: "win11-pro", Op: "exec", PlanID: "p-" + id, State: wire.JobSubmitted, Principal: "local", CreatedAt: time.Now().UTC()}
	if err := ts.s.opt.Jobs.PutJob(j); err != nil {
		t.Fatal(err)
	}
	return j
}

// The owner over the control endpoint records where a remote job runs and
// asks it back: the node and the target as tracked, stamped with the
// daemon's clock, with an empty answer for the track itself. A key sent
// on a method that needs none changes nothing.
func TestJobsTrackAndWhereAsTheOwner(t *testing.T) {
	ts := newExecServer(t, onRisk(), &fakeRunner{result: exec.Result{ExitCode: 0}}, time.Minute)
	stamp := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	ts.s.opt.Now = func() time.Time { return stamp }

	// Before any track the job is nobody's: not local, no node.
	_, resp := rpc(t, ts.ctl, "", methodJobsWhere, map[string]any{"jobId": "j-remote"}, nil)
	if w := whereAnswer(t, resp); w.Local || w.NodeID != "" || w.Target != "" {
		t.Fatalf("an untracked job: %+v", w)
	}

	_, resp = rpc(t, ts.ctl, "", methodJobsTrack, map[string]any{"jobId": "j-remote", "nodeId": "ed19:0b77ccdd", "target": "mac-studio"}, nil)
	var tracked map[string]any
	if err := json.Unmarshal(okResult(t, resp), &tracked); err != nil || tracked == nil || len(tracked) != 0 {
		t.Fatalf("track answered %s (%v), want {}", okResult(t, resp), err)
	}
	r, ok, err := ts.s.opt.Jobs.RemoteJob("j-remote")
	if err != nil || !ok {
		t.Fatalf("the record: ok=%v err=%v", ok, err)
	}
	if want := (jobs.RemoteJob{JobID: "j-remote", NodeID: "ed19:0b77ccdd", Target: "mac-studio", TrackedAt: stamp}); r != want {
		t.Fatalf("the record is %+v, want %+v", r, want)
	}

	_, resp = rpc(t, ts.ctl, "", methodJobsWhere, map[string]any{"jobId": "j-remote"}, nil)
	if w := whereAnswer(t, resp); w.Local || w.NodeID != "ed19:0b77ccdd" || w.Target != "mac-studio" {
		t.Fatalf("where: %+v", w)
	}
	// Target is optional: a track without it answers "" for it.
	_, resp = rpc(t, ts.ctl, "", methodJobsTrack, map[string]any{"jobId": "j-remote2", "nodeId": "ed19:0b77ccdd"}, map[string]string{idempotencyHeader: newID("k")})
	if err := json.Unmarshal(okResult(t, resp), &tracked); err != nil {
		t.Fatal(err)
	}
	_, resp = rpc(t, ts.ctl, "", methodJobsWhere, map[string]any{"jobId": "j-remote2"}, nil)
	if w := whereAnswer(t, resp); w.Local || w.NodeID != "ed19:0b77ccdd" || w.Target != "" {
		t.Fatalf("where without a target: %+v", w)
	}
	// The record is the owner's bookkeeping, not a policy decision: no
	// audit row was written for it.
	if rows := auditRows(t, ts.home); len(rows) != 0 {
		t.Fatalf("audit rows %+v", rows)
	}
}

// A job this daemon runs is where's local:true, with no node and target,
// whether or not a record claims it: the jobs bucket is read first.
func TestJobsWhereSaysLocalForAJobTheDaemonRuns(t *testing.T) {
	ts := newExecServer(t, onRisk(), &fakeRunner{result: exec.Result{ExitCode: 0}}, time.Minute)
	localJob(t, ts, "j-here")
	_, resp := rpc(t, ts.ctl, "", methodJobsWhere, map[string]any{"jobId": "j-here"}, nil)
	if w := whereAnswer(t, resp); !w.Local || w.NodeID != "" || w.Target != "" {
		t.Fatalf("a local job: %+v", w)
	}
	// On the wire the three fields are always there, as the proxy reads
	// them: {"local":true,"nodeId":"","target":""}.
	if raw := string(okResult(t, resp)); !strings.Contains(raw, `"local":true`) || !strings.Contains(raw, `"nodeId":""`) || !strings.Contains(raw, `"target":""`) {
		t.Fatalf("where on the wire: %s", raw)
	}
	// A record written under a local job's id is not what where answers.
	if err := ts.s.opt.Jobs.PutRemoteJob(jobs.RemoteJob{JobID: "j-here", NodeID: "ed19:0b77ccdd"}); err != nil {
		t.Fatal(err)
	}
	_, resp = rpc(t, ts.ctl, "", methodJobsWhere, map[string]any{"jobId": "j-here"}, nil)
	if w := whereAnswer(t, resp); !w.Local || w.NodeID != "" || w.Target != "" {
		t.Fatalf("a local job with a stale record: %+v", w)
	}
}

// A job the daemon itself runs is never recorded as remote: track answers
// -32602 naming the job, with the way out (every refusal names one: a
// job that runs here is read here, not tracked for another node), and the
// store keeps no record of it.
func TestJobsTrackRefusesAJobThatRunsHere(t *testing.T) {
	ts := newExecServer(t, onRisk(), &fakeRunner{result: exec.Result{ExitCode: 0}}, time.Minute)
	localJob(t, ts, "j-here")
	_, resp := rpc(t, ts.ctl, "", methodJobsTrack, map[string]any{"jobId": "j-here", "nodeId": "ed19:0b77ccdd"}, nil)
	e := wantError(t, resp, nil)
	if e.Code != wire.CodeInvalidParams || e.Data.Reason != "invalid_params" || e.Message != `job "j-here" runs here: nothing to track; read it from this daemon (`+"`reeve jobs`"+`, or `+"`reeve job j-here`"+`)` {
		t.Fatalf("track of a local job: %+v", e)
	}
	if r, ok, _ := ts.s.opt.Jobs.RemoteJob("j-here"); ok {
		t.Fatalf("a local job was recorded as remote: %+v", r)
	}
}

// Both methods are the owner's: a paired principal the resolver admits on
// the network face gets method_not_found for each, as for a method that
// does not exist, and nothing is stored; the owner still gets through.
func TestJobsTrackAndWhereAreTheOwners(t *testing.T) {
	ts := newExecServerAs(t, pairResolver{}, onRisk(), &fakeRunner{result: exec.Result{ExitCode: 0}}, time.Minute)
	calls := []struct {
		method string
		params map[string]any
	}{
		{methodJobsTrack, map[string]any{"jobId": "j-remote", "nodeId": "ed19:0b77ccdd"}},
		{methodJobsWhere, map[string]any{"jobId": "j-remote"}},
	}
	for _, c := range calls {
		_, resp := rpc(t, ts.h, "127.0.0.1:9", c.method, c.params, nil)
		e := wantError(t, resp, nil)
		if e.Code != wire.CodeMethodNotFound || e.Data.Reason != "method_not_found" || e.Message != fmt.Sprintf("method %q not found", c.method) {
			t.Fatalf("%s on the network face: %+v", c.method, e)
		}
	}
	if r, ok, _ := ts.s.opt.Jobs.RemoteJob("j-remote"); ok {
		t.Fatalf("a paired principal's track was stored: %+v", r)
	}
	_, resp := rpc(t, ts.ctl, "", methodJobsTrack, map[string]any{"jobId": "j-remote", "nodeId": "ed19:0b77ccdd"}, nil)
	if raw := okResult(t, resp); string(raw) != "{}" {
		t.Fatalf("the owner's track answered %s", raw)
	}
	_, resp = rpc(t, ts.h, "127.0.0.1:9", methodJobsWhere, map[string]any{"jobId": "j-remote"}, nil)
	if e := wantError(t, resp, nil); e.Code != wire.CodeMethodNotFound {
		t.Fatalf("where on the network face after the owner's track: %+v", e)
	}
}

// Without a store there is nothing to keep the record in: both methods
// answer method_not_found themselves, on either face, as the lease and
// assist methods do.
func TestJobsTrackAndWhereNeedAStore(t *testing.T) {
	for name, r := range map[string]identity.Resolver{"control": identity.Chain{}, "paired-owner": fakeResolver{owner: true}} {
		ts := newServerWith(t, r)
		for _, c := range []struct {
			method string
			params map[string]any
		}{
			{methodJobsTrack, map[string]any{"jobId": "j-remote", "nodeId": "ed19:0b77ccdd"}},
			{methodJobsWhere, map[string]any{"jobId": "j-remote"}},
		} {
			_, resp := rpc(t, ts.ctl, "", c.method, c.params, nil)
			e := wantError(t, resp, nil)
			if e.Code != wire.CodeMethodNotFound || e.Data.Reason != "method_not_found" {
				t.Fatalf("%s (%s) without a store: %+v", c.method, name, e)
			}
		}
	}
}

// An empty id is -32602 invalid_params with the parameter named in the
// message: jobId and nodeId for track, jobId for where. Params that do
// not decode are the codec's -32602.
func TestJobsTrackAndWhereNameTheMissingParameter(t *testing.T) {
	ts := newExecServer(t, onRisk(), &fakeRunner{result: exec.Result{ExitCode: 0}}, time.Minute)
	_, resp := rpc(t, ts.ctl, "", methodJobsTrack, map[string]any{"nodeId": "ed19:0b77ccdd"}, nil)
	wantInvalidParams(t, resp, ts, "", "jobId")
	_, resp = rpc(t, ts.ctl, "", methodJobsTrack, map[string]any{"jobId": "j-remote"}, nil)
	wantInvalidParams(t, resp, ts, "j-remote", "nodeId")
	_, resp = rpc(t, ts.ctl, "", methodJobsWhere, map[string]any{}, nil)
	wantInvalidParams(t, resp, ts, "", "jobId")
	_, resp = rpc(t, ts.ctl, "", methodJobsWhere, nil, nil)
	wantInvalidParams(t, resp, ts, "", "jobId")
	_, resp = rpc(t, ts.ctl, "", methodJobsTrack, map[string]any{"jobId": 7, "nodeId": "ed19:0b77ccdd"}, nil)
	if e := wantError(t, resp, nil); e.Code != wire.CodeInvalidParams || e.Data.Reason != "invalid_params" {
		t.Fatalf("a jobId that is not a string: %+v", e)
	}
	if r, ok, _ := ts.s.opt.Jobs.RemoteJob("j-remote"); ok {
		t.Fatalf("a refused track stored %+v", r)
	}
}

// The record lives in the store, not in the Server: one written through a
// Server is read by a second Server over the same home after the store is
// closed and opened again, as a daemon's restart does it.
func TestJobsWhereReadsWhatAnotherServerTracked(t *testing.T) {
	first := newExecServer(t, onRisk(), &fakeRunner{result: exec.Result{ExitCode: 0}}, time.Minute)
	stamp := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	first.s.opt.Now = func() time.Time { return stamp }
	_, resp := rpc(t, first.ctl, "", methodJobsTrack, map[string]any{"jobId": "j-remote", "nodeId": "ed19:0b77ccdd", "target": "mac-studio"}, nil)
	if raw := okResult(t, resp); string(raw) != "{}" {
		t.Fatalf("the first server's track answered %s", raw)
	}
	// The daemon restarts: the same home, the store opened afresh, a new
	// Server over it. The first Server's memory is gone with it.
	if err := first.s.opt.Jobs.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := jobs.Open(first.home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	second := newServerWith(t, identity.Chain{})
	second.s.opt.Jobs, second.s.opt.Home = reopened, first.home

	_, resp = rpc(t, second.ctl, "", methodJobsWhere, map[string]any{"jobId": "j-remote"}, nil)
	if w := whereAnswer(t, resp); w.Local || w.NodeID != "ed19:0b77ccdd" || w.Target != "mac-studio" {
		t.Fatalf("the second server's where: %+v", w)
	}
	if r, ok, err := reopened.RemoteJob("j-remote"); err != nil || !ok || !r.TrackedAt.Equal(stamp) {
		t.Fatalf("the record after the reopen: ok=%v err=%v %+v", ok, err, r)
	}
	_, resp = rpc(t, second.ctl, "", methodJobsWhere, map[string]any{"jobId": "j-nobody"}, nil)
	if w := whereAnswer(t, resp); w.Local || w.NodeID != "" || w.Target != "" {
		t.Fatalf("an untracked job after the reopen: %+v", w)
	}
}

// Neither method is advertised: hello's serverInfo.methods lacks them on
// a daemon New built with its store — so the store's own methods are on
// the list — and on one without, and neither takes an Idempotency-Key,
// so the daemon's list of the methods that do lacks them too.
func TestJobsTrackAndWhereAreNeverAdvertised(t *testing.T) {
	with := newPairSrv(t, nil)
	without := newServerWith(t, identity.Chain{})
	for name, h := range map[string]http.Handler{"with-a-store": with.ctl, "no-store": without.ctl} {
		_, resp := rpc(t, h, "", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
		var out wire.HelloResult
		if err := resultInto(t, resp, &out); err != nil {
			t.Fatal(err)
		}
		if got := slices.Contains(out.ServerInfo.Methods, "reeve.jobs.get"); got != (name == "with-a-store") {
			t.Fatalf("%s: the store's methods are not advertised as expected: %v", name, out.ServerInfo.Methods)
		}
		for _, m := range []string{methodJobsTrack, methodJobsWhere} {
			if slices.Contains(out.ServerInfo.Methods, m) || slices.Contains(out.Capabilities, m) {
				t.Errorf("%s: hello advertises %s: %v %v", name, m, out.ServerInfo.Methods, out.Capabilities)
			}
		}
	}
	for _, m := range []string{methodJobsTrack, methodJobsWhere} {
		if slices.Contains(idempotentMethods, m) {
			t.Errorf("%s takes an Idempotency-Key: %v", m, idempotentMethods)
		}
	}
}
