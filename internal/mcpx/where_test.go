package mcpx

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// trackedHandler is the local daemon of the restart tests: fleetHandler,
// plus reeve.jobs.where answering that jobID runs on the node nodeID,
// reached at target, and nothing else about it. Every call is recorded
// by the fake.
func trackedHandler(jobID, nodeID, target string) func(method string, params map[string]any) (any, *wire.Error) {
	return func(method string, params map[string]any) (any, *wire.Error) {
		if method == "reeve.jobs.where" {
			if params["jobId"] != jobID {
				return nil, wire.Errf(wire.CodeInvalidParams, "unknown_job", "unknown job %v", params["jobId"])
			}
			return map[string]any{"local": false, "nodeId": nodeID, "target": target}, nil
		}
		return fleetHandler(method, params)
	}
}

// assertTracked is that the local fake's last reeve.jobs.track carried
// exactly the job, the node that runs it and the address it was reached
// at, and that the fake saw count tracks in all.
func assertTracked(t *testing.T, f *fakeDaemon, jobID, target string, count int) {
	t.Helper()
	if got := f.count("reeve.jobs.track"); got != count {
		t.Fatalf("the local daemon was asked reeve.jobs.track %d times, want %d: %v", got, count, f.methods())
	}
	got := f.last("reeve.jobs.track").Params
	want := wireShape(t, map[string]any{"jobId": jobID, "nodeId": peer.NodeID, "target": target})
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("track params jobId=%v nodeId=%v target=%v, want jobId=%v nodeId=%v target=%v",
			got["jobId"], got["nodeId"], got["target"], want["jobId"], want["nodeId"], want["target"])
	}
}

// A proxy that restarted (a fresh Backend over the same local daemon,
// which ran nothing itself) follows a job another node runs by its id:
// the local daemon is asked where the job is, once; the node is reached
// by its id, so the address comes from the fleet and the pairings file
// and never from the target the daemon tracked; events and the job come
// from that node, and the local daemon is not asked for them.
func TestJobEventsFollowsATrackedJobAfterARestart(t *testing.T) {
	remote := startRemoteDaemon(t, false)
	f := startFakeDaemon(t, trackedHandler("j-b", peer.NodeID, controlTarget(t, remote.home)))
	storeCredential(t, f.home, remote)
	ctx := context.Background()

	b := f.backend(t) // the restarted proxy: it never ran j-b
	page, err := b.JobEvents(ctx, owner, "j-b", "", 50, 0)
	if err != nil || page.State != wire.JobCompleted || page.Job == nil || page.Job.JobID != "j-b" || len(page.Events) != 1 {
		t.Fatalf("job_events after the restart: state=%q job=%+v events=%d err=%v", page.State, page.Job, len(page.Events), err)
	}
	if last := remote.last("reeve.jobs.events"); last.Method == "" || last.Params["jobId"] != "j-b" {
		t.Fatalf("the node that runs the job was not asked its events: %v", remote.methods())
	}
	if last := remote.last("reeve.jobs.get"); last.Method == "" || last.Params["jobId"] != "j-b" {
		t.Fatalf("the node that runs the job was not asked the job: %v", remote.methods())
	}
	if p := f.last("reeve.jobs.where").Params; !reflect.DeepEqual(p, map[string]any{"jobId": "j-b"}) {
		t.Fatalf("where params %v", p)
	}
	if want := []string{"reeve.jobs.where", "reeve.fleet"}; !slices.Equal(f.methods(), want) {
		t.Fatalf("the local daemon was asked %v, want %v", f.methods(), want)
	}
	// The job is asked for once per proxy life: a second read goes to the
	// node straight away.
	if _, err = b.JobEvents(ctx, owner, "j-b", "1", 50, 0); err != nil {
		t.Fatal(err)
	}
	assertOnce := f.count("reeve.jobs.where")
	if assertOnce != 1 || f.count("reeve.jobs.events") != 0 || f.count("reeve.fleet") != 1 {
		t.Fatalf("where=%d events=%d fleet=%d, want 1, 0, 1: %v", assertOnce, f.count("reeve.jobs.events"), f.count("reeve.fleet"), f.methods())
	}
	if remote.count("reeve.jobs.events") != 2 {
		t.Fatalf("the node was asked events %d times, want 2", remote.count("reeve.jobs.events"))
	}
	// The tracked target is for humans and the CLI: a daemon that tracked
	// an address nothing serves is still followed, by the node's id.
	f.handle = trackedHandler("j-c", peer.NodeID, "unix:///nowhere/at/all")
	page, err = b.JobEvents(ctx, owner, "j-c", "", 50, 0)
	if err != nil || page.State != wire.JobCompleted {
		t.Fatalf("job_events for a job tracked at a dead address: %+v %v", page, err)
	}
	if last := remote.last("reeve.jobs.events"); last.Params["jobId"] != "j-c" {
		t.Fatalf("the node was not asked for j-c: %v", remote.methods())
	}
	if f.count("reeve.jobs.where") != 2 || f.count("reeve.jobs.events") != 0 {
		t.Fatalf("where=%d events=%d, want 2 and 0: %v", f.count("reeve.jobs.where"), f.count("reeve.jobs.events"), f.methods())
	}
}

// The same for approve: the restarted proxy asks the local daemon where
// the job is, once, and the decision reaches the node that runs it; the
// local daemon is never asked to decide.
func TestApproveFollowsATrackedJobAfterARestart(t *testing.T) {
	remote := startRemoteDaemon(t, false)
	remote.handle = func(method string, params map[string]any) (any, *wire.Error) {
		if method == "reeve.approvals.decide" {
			if params["jobId"] != "j-b" || params["requestId"] != "r-1" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
			}
			o, _ := params["outcome"].(map[string]any)
			if o["optionId"] != "allow-once" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "outcome %v", o)
			}
			return wire.Job{JobID: "j-b", State: wire.JobWorking}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	}
	f := startFakeDaemon(t, trackedHandler("j-b", peer.NodeID, controlTarget(t, remote.home)))
	storeCredential(t, f.home, remote)
	ctx := context.Background()

	b := f.backend(t) // the restarted proxy
	allow := wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow-once"}
	j, err := b.Approve(ctx, owner, "j-b", "r-1", allow)
	if err != nil || j.JobID != "j-b" || j.State != wire.JobWorking {
		t.Fatalf("approve after the restart: jobId=%q state=%q err=%v", j.JobID, j.State, err)
	}
	if want := []string{"reeve.jobs.where", "reeve.fleet"}; !slices.Equal(f.methods(), want) {
		t.Fatalf("the local daemon was asked %v, want %v", f.methods(), want)
	}
	// A second decision for the same job is not looked up again.
	if _, err = b.Approve(ctx, owner, "j-b", "r-1", allow); err != nil {
		t.Fatal(err)
	}
	if f.count("reeve.jobs.where") != 1 || remote.count("reeve.approvals.decide") != 2 {
		t.Fatalf("where=%d decide=%d, want 1 and 2: local %v remote %v", f.count("reeve.jobs.where"), remote.count("reeve.approvals.decide"), f.methods(), remote.methods())
	}
}

// A daemon without reeve.jobs.where (an old one) answers method_not_found:
// the job stays the local daemon's, as before, the daemon is asked where
// once per job, and the only error is the one the daemon answers for the
// job itself.
func TestAnOldDaemonKeepsJobsLocal(t *testing.T) {
	unknown := wire.NewError(wire.CodeInvalidParams, "unknown_job", `unknown job "j-old"`)
	f := startFakeDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.jobs.where":
			return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
		case "reeve.jobs.events":
			return map[string]any{"events": []wire.Event{{Seq: 1}}, "nextCursor": 1, "state": wire.JobCompleted}, nil
		case "reeve.jobs.get":
			return wire.Job{JobID: "j-old", State: wire.JobCompleted, LastSeq: 1}, nil
		case "reeve.approvals.decide":
			return nil, unknown
		case "reeve.resources.list":
			return map[string]any{"jobs": []mcpface.JobArtifacts{}}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
	ctx := context.Background()
	b := f.backend(t)
	page, err := b.JobEvents(ctx, owner, "j-old", "", 50, 0)
	if err != nil || page.State != wire.JobCompleted || page.Job == nil || page.Job.JobID != "j-old" {
		t.Fatalf("job_events against an old daemon: state=%q job=%+v err=%v", page.State, page.Job, err)
	}
	if want := []string{"reeve.jobs.where", "reeve.jobs.events", "reeve.jobs.get"}; !slices.Equal(f.methods(), want) {
		t.Fatalf("the local daemon was asked %v, want %v", f.methods(), want)
	}
	// The refusal came from the daemon, once where was out of the way, and
	// a second ask of the job is not looked up again.
	if _, err = b.Approve(ctx, owner, "j-old", "r-1", wire.ApprovalOutcome{}); !sameError(err, unknown) {
		t.Fatalf("the daemon's own error did not come back unchanged: %v", err)
	}
	if f.count("reeve.jobs.where") != 1 || f.count("reeve.jobs.events") != 1 || f.count("reeve.approvals.decide") != 1 {
		t.Fatalf("where=%d events=%d decide=%d, want 1, 1, 1: %v", f.count("reeve.jobs.where"), f.count("reeve.jobs.events"), f.count("reeve.approvals.decide"), f.methods())
	}
	// The caller's list (no job id) never asks where.
	f.calls = nil
	if _, err = b.Artifacts(ctx, owner, ""); err != nil {
		t.Fatalf("the caller's artifacts against an old daemon: %v", err)
	}
	if want := []string{"reeve.resources.list"}; !slices.Equal(f.methods(), want) {
		t.Fatalf("the caller's list was asked %v, want %v", f.methods(), want)
	}
}

// Every submit that runs a job on another node tells the local daemon
// reeve.jobs.track which job runs on which node, at the address it was
// reached at: exec, delegate, agent login, agent configure, fetch and
// the upgrade run, once each.
func TestEveryRemoteSubmitTracksTheNode(t *testing.T) {
	f := startFakeDaemon(t, fleetHandler)
	b := f.backend(t)
	remote := startRemoteDaemon(t, false)
	jobs := map[string]string{
		"reeve.exec.run": "j-exec", "reeve.delegate": "j-delegate", "reeve.agent.login": "j-login",
		"reeve.agent.configure": "j-configure", "reeve.transfer.fetch": "j-fetch", "reeve.upgrade.run": "j-upgrade",
	}
	remote.handle = func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.exec.prepare":
			return wire.Plan{PlanID: "p-t"}, nil
		case "reeve.jobs.get":
			return wire.Job{JobID: params["jobId"].(string), State: wire.JobCompleted}, nil
		}
		if id, ok := jobs[method]; ok {
			return wire.Job{JobID: id, State: wire.JobCompleted}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	}
	storeCredential(t, f.home, remote)
	target := controlTarget(t, remote.home)
	ctx := context.Background()
	for i, submit := range []struct {
		job string
		run func() error
	}{
		{"j-exec", func() error {
			res, err := b.Exec(ctx, owner, mcpface.ExecRequest{Target: "mac-studio", Cmd: "go version"})
			if err == nil && (res.Job == nil || res.Job.JobID != "j-exec") {
				err = errors.New("exec answered " + res.Job.JobID)
			}
			return err
		}},
		{"j-delegate", func() error {
			job, err := b.Delegate(ctx, owner, mcpface.DelegateRequest{Target: "ed19:0a0b", Task: "x"})
			if err == nil && job.JobID != "j-delegate" {
				err = errors.New("delegate answered " + job.JobID)
			}
			return err
		}},
		{"j-login", func() error {
			job, err := b.AgentLogin(ctx, owner, "mac-studio", "codex")
			if err == nil && job.JobID != "j-login" {
				err = errors.New("login answered " + job.JobID)
			}
			return err
		}},
		{"j-configure", func() error {
			job, err := b.AgentConfigure(ctx, owner, "mac-studio", "gateway", false)
			if err == nil && job.JobID != "j-configure" {
				err = errors.New("configure answered " + job.JobID)
			}
			return err
		}},
		{"j-fetch", func() error {
			res, err := b.Fetch(ctx, owner, mcpface.FetchRequest{Target: "mac-studio", URL: "https://example.com/x", Dest: "home://x", SHA256: fetchSHA})
			if err == nil && (res.Job == nil || res.Job.JobID != "j-fetch") {
				err = errors.New("fetch answered " + res.Job.JobID)
			}
			return err
		}},
		{"j-upgrade", func() error {
			res, err := b.UpgradeRun(ctx, owner, "mac-studio", wire.Plan{PlanID: "p-up"})
			if err == nil && (res.Job == nil || res.Job.JobID != "j-upgrade") {
				err = errors.New("upgrade answered " + res.Job.JobID)
			}
			return err
		}},
	} {
		if err := submit.run(); err != nil {
			t.Fatalf("%s on the other node: %v", submit.job, err)
		}
		assertTracked(t, f, submit.job, target, i+1)
		if c := b.clientFor(ctx, submit.job); c == b.client {
			t.Fatalf("%s was not remembered with its node", submit.job)
		}
	}
	// A local submit tracks nothing: the local daemon runs the job and
	// knows it.
	f.calls = nil
	f.handle = func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.exec.prepare":
			return wire.Plan{PlanID: "p-here"}, nil
		case "reeve.exec.run":
			return wire.Job{JobID: "j-here", State: wire.JobCompleted}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	}
	if res, err := b.Exec(ctx, owner, mcpface.ExecRequest{Cmd: "go version"}); err != nil || res.Job == nil || res.Job.JobID != "j-here" {
		t.Fatalf("a local exec: %+v %v", res, err)
	}
	if want := []string{"reeve.exec.prepare", "reeve.exec.run"}; !slices.Equal(f.methods(), want) {
		t.Fatalf("a local submit was asked %v, want %v", f.methods(), want)
	}
}

// A track the local daemon refuses (an old one's method_not_found, a
// refusal) never fails the submit: the job is answered as the node
// answered it, and it is remembered here all the same, so the node is
// asked for it next without a lookup.
func TestATrackFailureNeverFailsTheCall(t *testing.T) {
	f := startFakeDaemon(t, func(method string, _ map[string]any) (any, *wire.Error) {
		if method == "reeve.jobs.track" {
			return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
		}
		return fleetHandler(method, nil)
	})
	b := f.backend(t)
	remote := startRemoteDaemon(t, false)
	storeCredential(t, f.home, remote)
	ctx := context.Background()
	res, err := b.Exec(ctx, owner, mcpface.ExecRequest{Target: "mac-studio", Cmd: "go version"})
	if err != nil || res.Job == nil || res.Job.JobID != "j-b" || remote.runs != 1 {
		t.Fatalf("exec with an old daemon: job=%+v runs=%d err=%v", res.Job, remote.runs, err)
	}
	assertTracked(t, f, "j-b", controlTarget(t, remote.home), 1)
	// A refusal the daemon words itself is the same: the job is answered.
	f.handle = func(method string, params map[string]any) (any, *wire.Error) {
		if method == "reeve.jobs.track" {
			return nil, wire.NewError(wire.CodeInternalError, "track_refused", "the daemon keeps no record")
		}
		return fleetHandler(method, params)
	}
	base := remote.handle
	remote.handle = func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.exec.prepare":
			return wire.Plan{PlanID: "p-c"}, nil
		case "reeve.exec.run":
			remote.runs++
			return wire.Job{JobID: "j-c", State: wire.JobCompleted}, nil
		}
		return base(method, params) // the events and the job, as before
	}
	if res, err = b.Exec(ctx, owner, mcpface.ExecRequest{Target: "ed19:0a0b", Cmd: "go version"}); err != nil || res.Job == nil || res.Job.JobID != "j-c" || remote.runs != 2 {
		t.Fatalf("exec with a refusing daemon: job=%+v runs=%d err=%v", res.Job, remote.runs, err)
	}
	assertTracked(t, f, "j-c", controlTarget(t, remote.home), 2)
	// Both jobs are remembered here: their events go to the node without
	// a lookup, even though the daemon was told nothing it kept.
	for _, id := range []string{"j-b", "j-c"} {
		if _, err = b.JobEvents(ctx, owner, id, "", 50, 0); err != nil {
			t.Fatalf("job_events %s after a refused track: %v", id, err)
		}
		if last := remote.last("reeve.jobs.events"); last.Params["jobId"] != id {
			t.Fatalf("the node was not asked %s's events: %v", id, remote.methods())
		}
	}
	if f.count("reeve.jobs.where") != 0 || f.count("reeve.jobs.events") != 0 {
		t.Fatalf("the local daemon was asked where=%d events=%d, want 0 and 0: %v", f.count("reeve.jobs.where"), f.count("reeve.jobs.events"), f.methods())
	}
}

// A local daemon that is down when where is asked is a transport failure,
// not an answer: nothing is noted, so the job is not read locally for this
// proxy's life, and once the daemon is back (its listener closed, and
// listening again 300 ms later) the next read asks where again and
// follows the node that runs the job. A daemon that answered (a where, or
// an old daemon's method_not_found) is another matter, as above.
func TestFollowAsksAgainAfterADialError(t *testing.T) {
	remote := startRemoteDaemon(t, false)
	f := startFakeDaemon(t, trackedHandler("j-b", peer.NodeID, controlTarget(t, remote.home)))
	storeCredential(t, f.home, remote)
	ctx := context.Background()

	b := f.backend(t) // the restarted proxy: it never ran j-b
	back := f.restart(t)
	_, err := b.JobEvents(ctx, owner, "j-b", "", 50, 0)
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || we.Data.Reason != "daemon_unreachable" {
		t.Fatalf("a daemon that is down is not daemon_unreachable: %v", err)
	}
	if f.count("reeve.jobs.where") != 0 {
		t.Fatalf("the daemon was down, yet answered where: %v", f.methods())
	}
	if _, ok := b.remembered("j-b"); ok {
		t.Fatal("the job was noted with the local client on a dial error: it would be read locally for this proxy's life")
	}
	select {
	case <-back:
	case <-time.After(5 * time.Second):
		t.Fatal("the daemon did not listen again")
	}
	page, err := b.JobEvents(ctx, owner, "j-b", "", 50, 0)
	if err != nil || page.State != wire.JobCompleted || page.Job == nil || page.Job.JobID != "j-b" || len(page.Events) != 1 {
		t.Fatalf("job_events once the daemon is back: state=%q job=%+v events=%d err=%v", page.State, page.Job, len(page.Events), err)
	}
	if last := remote.last("reeve.jobs.events"); last.Method == "" || last.Params["jobId"] != "j-b" {
		t.Fatalf("the node that runs the job was not asked its events: %v", remote.methods())
	}
	if f.count("reeve.jobs.where") != 1 || f.count("reeve.jobs.events") != 0 {
		t.Fatalf("where=%d events=%d, want 1 and 0: %v", f.count("reeve.jobs.where"), f.count("reeve.jobs.events"), f.methods())
	}
	// Answered now, so remembered: a second read asks the daemon nothing.
	if _, err = b.JobEvents(ctx, owner, "j-b", "1", 50, 0); err != nil {
		t.Fatal(err)
	}
	if f.count("reeve.jobs.where") != 1 || f.count("reeve.fleet") != 1 || remote.count("reeve.jobs.events") != 2 {
		t.Fatalf("where=%d fleet=%d remote events=%d, want 1, 1, 2: %v", f.count("reeve.jobs.where"), f.count("reeve.fleet"), remote.count("reeve.jobs.events"), f.methods())
	}
}

// A node id is matched before a name: a card NAMED like another node's id
// (ed19:0a0b) and listed before the node whose id that is must not shadow
// it. With a credential for the real ed19:0a0b only, the lookup by that
// string reaches that node; the decoy is still found by its own id, and
// answers not_paired, as a node without a credential does.
func TestClientMatchesANodeIDBeforeAName(t *testing.T) {
	decoy := wire.Card{Schema: wire.CardSchema, NodeID: "ed19:cccc", Name: peer.NodeID, OS: "macos", Arch: "arm64"}
	remote := startRemoteDaemon(t, false)
	home := shortHome(t)
	pairings, err := identity.ReadPairings(home)
	if err != nil {
		t.Fatal(err)
	}
	pairings[peer.NodeID] = identity.Pairing{URL: controlTarget(t, remote.home), Token: "t-b", Name: peer.Name, Surfaces: []string{"exec"}, PairedAt: time.Now().UTC()}
	if err := identity.WritePairings(home, pairings); err != nil {
		t.Fatal(err)
	}
	r := &PairingRemote{Home: home, Fleet: func(context.Context) ([]wire.Card, error) {
		return []wire.Card{decoy, peer}, nil
	}}
	ctx := context.Background()

	c, nodeID, err := r.Client(ctx, peer.NodeID)
	if err != nil {
		t.Fatalf("a node id that is another card's name: %v", err)
	}
	if nodeID != peer.NodeID || c.Target() != controlTarget(t, remote.home) {
		t.Fatalf("the id matched the decoy: node=%s target=%s", nodeID, c.Target())
	}
	// The decoy by its own id: the same card, and no credential for it.
	_, nodeID, err = r.Client(ctx, decoy.NodeID)
	var we *wire.Error
	if !errors.As(err, &we) || we.Data.Reason != "not_paired" || nodeID != "" {
		t.Fatalf("the decoy by its id: node=%q err=%v", nodeID, err)
	}
	// The decoy's NAME is the real node's id, so by it the real node is
	// the one reached: an id is matched before a name, whichever way the
	// fleet lists them. The decoy is reached by its own id alone.
	if _, nodeID, err = r.Client(ctx, decoy.Name); err != nil || nodeID != peer.NodeID {
		t.Fatalf("a name that is another node's id: node=%q err=%v", nodeID, err)
	}
	// And the real node by its own name still reaches it.
	if _, nodeID, err = r.Client(ctx, peer.Name); err != nil || nodeID != peer.NodeID {
		t.Fatalf("the node by its name: node=%q err=%v", nodeID, err)
	}
	// describe looks a target up in the fleet the same way: the card
	// whose id it is, not the one named like it.
	f := startFakeDaemon(t, func(method string, _ map[string]any) (any, *wire.Error) {
		if method == "reeve.fleet" {
			return []wire.Card{decoy, peer}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
	card, err := f.backend(t).Describe(ctx, owner, peer.NodeID, false)
	if err != nil || card.NodeID != peer.NodeID || card.Name != peer.Name {
		t.Fatalf("describe by an id another card is named like: %+v %v", card, err)
	}
}
