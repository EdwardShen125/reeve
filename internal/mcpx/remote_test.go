package mcpx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// fleetHandler is the local daemon of these tests: it is testbox, its
// fleet lists mac-studio, and it takes the track of a job submitted to
// another node ({}), as a daemon that ships reeve.jobs.track does;
// everything else is method_not_found.
func fleetHandler(method string, _ map[string]any) (any, *wire.Error) {
	switch method {
	case "reeve.describe":
		return thisNode, nil
	case "reeve.fleet":
		return []wire.Card{thisNode, peer}, nil
	case "reeve.jobs.track":
		return map[string]any{}, nil
	}
	return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
}

// A target that is another node is looked up in the fleet the local daemon
// caches; one listed without a credential under identity/pairings.json
// answers target_unavailable naming the pair command, one not listed at all
// is unknown, and neither reaches a daemon's exec.
func TestExecOnAnotherNodeWithoutACredentialNamesPairing(t *testing.T) {
	f := startFakeDaemon(t, fleetHandler)
	b := f.backend(t)
	_, err := b.Exec(context.Background(), owner, mcpface.ExecRequest{Target: "mac-studio", Cmd: "go version"})
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || we.Data.Reason != "not_paired" {
		t.Fatalf("no credential: %v", err)
	}
	for _, want := range []string{"mac-studio", "ed19:0a0b", "reeve pair request --to https://mac-studio:4747 --surface exec"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("%q missing from %q", want, err.Error())
		}
	}
	// By node id it is the same node and the same answer.
	_, err = b.Exec(context.Background(), owner, mcpface.ExecRequest{Target: "ed19:0a0b", Cmd: "go version"})
	if !errors.As(err, &we) || we.Data.Reason != "not_paired" {
		t.Fatalf("no credential by node id: %v", err)
	}
	_, err = b.Exec(context.Background(), owner, mcpface.ExecRequest{Target: "nowhere", Cmd: "go version"})
	if !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || we.Data.Reason != "target_unavailable" || !strings.Contains(err.Error(), "unknown target \"nowhere\"") {
		t.Fatalf("unknown target: %v", err)
	}
	// Only the lookup touched the local daemon.
	if m := f.methods(); strings.Join(m, ",") != "reeve.describe,reeve.fleet,reeve.fleet,reeve.fleet" {
		t.Fatalf("a remote exec reached the daemon: %v", m)
	}
	// A damaged pairings file is an internal error, never "not paired",
	// which would hide pairings the owner approved.
	if err := os.MkdirAll(filepath.Join(f.home, "identity"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(identity.PairingsPath(f.home), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = b.Exec(context.Background(), owner, mcpface.ExecRequest{Target: "mac-studio", Cmd: "go version"})
	if !errors.As(err, &we) || we.Code != wire.CodeInternalError {
		t.Fatalf("damaged pairings: %v", err)
	}
}

// remoteDaemon is the other node: a fake daemon over its own control
// endpoint that records what it was asked, with the job it runs.
type remoteDaemon struct {
	*fakeDaemon
	runs int
}

func startRemoteDaemon(t *testing.T, approve bool) *remoteDaemon {
	t.Helper()
	r := &remoteDaemon{}
	r.fakeDaemon = startFakeDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.exec.prepare":
			if params["target"] != "" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "the remote run must be local: target %v", params["target"])
			}
			return wire.Plan{PlanID: "p-b", NeedsApproval: approve}, nil
		case "reeve.exec.run":
			r.runs++
			return wire.Job{JobID: "j-b", State: wire.JobSubmitted}, nil
		case "reeve.jobs.get":
			return wire.Job{JobID: "j-b", State: wire.JobAuthRequired}, nil
		case "reeve.jobs.events":
			return map[string]any{"events": []wire.Event{{Seq: 1}}, "nextCursor": 1, "state": wire.JobCompleted}, nil
		case "reeve.approvals.list":
			return []map[string]any{{"jobId": "j-b", "request": wire.ApprovalRequest{RequestID: "r-1"}, "decided": false}}, nil
		case "reeve.approvals.decide":
			return nil, wire.NewError(wire.CodePolicyDenied, "surface.owner", "approvals.decide is the owner's surface")
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
	return r
}

// controlTarget is how the daemon serving home is reached over its control
// endpoint, as a credential's url is written.
func controlTarget(t *testing.T, home string) string {
	t.Helper()
	c, err := rpcclient.Control(home)
	if err != nil {
		t.Fatal(err)
	}
	return c.Target()
}

// storeCredential writes the credential for nodeId under home, pointing at
// the remote daemon's control endpoint.
func storeCredential(t *testing.T, home string, remote *remoteDaemon) {
	t.Helper()
	pairings, err := identity.ReadPairings(home)
	if err != nil {
		t.Fatal(err)
	}
	pairings[peer.NodeID] = identity.Pairing{URL: controlTarget(t, remote.home), Token: "t-b", Name: peer.Name, Surfaces: []string{"exec"}, PairedAt: time.Now().UTC()}
	if err := identity.WritePairings(home, pairings); err != nil {
		t.Fatal(err)
	}
}

// With a credential for the node the target names, prepare and run happen
// there (the local daemon sees the lookup only), the job is remembered
// with that node so job_events and approve follow it, and an approval the
// remote daemon refuses comes back with the sentence that says where the
// decision has to be made, under the daemon's own code and reason.
func TestExecOnAnotherNodeRunsThereAndEventsAndApprovalsFollow(t *testing.T) {
	f := startFakeDaemon(t, fleetHandler)
	b := f.backend(t)
	remote := startRemoteDaemon(t, true)
	storeCredential(t, f.home, remote)

	res, err := b.Exec(context.Background(), owner, mcpface.ExecRequest{Target: "mac-studio", Cmd: "go version"})
	if err != nil || res.Job == nil || res.Job.JobID != "j-b" || remote.runs != 1 {
		t.Fatalf("remote exec: %+v %v runs=%d", res, err, remote.runs)
	}
	if res.Approval == nil || res.Approval.RequestID != "r-1" {
		t.Fatalf("the paused job carries no request: %+v", res)
	}
	// The local daemon answered the lookup and the track, and nothing
	// else; the remote ran prepare, run, the pause reads and the
	// approvals list.
	if m := f.methods(); strings.Join(m, ",") != "reeve.describe,reeve.fleet,reeve.jobs.track" {
		t.Fatalf("the local daemon was asked for more than the lookup and the track: %v", m)
	}
	for _, want := range []string{"reeve.exec.prepare", "reeve.exec.run", "reeve.jobs.get", "reeve.approvals.list"} {
		if last := remote.last(want); last.Method == "" {
			t.Fatalf("the remote daemon was not asked %s: %v", want, remote.methods())
		}
	}
	if p := remote.last("reeve.exec.prepare").Params; p["cmd"] != "go version" || p["target"] != "" {
		t.Fatalf("remote prepare %v", p)
	}

	// Events follow the job to the remote node; the job comes along.
	page, err := b.JobEvents(context.Background(), owner, "j-b", "", 50, 0)
	if err != nil || page.State != wire.JobCompleted || page.Job == nil || page.Job.JobID != "j-b" {
		t.Fatalf("job_events: %+v %v", page, err)
	}
	if strings.Join(remote.methods(), ",") == "" || remote.last("reeve.jobs.events").Method == "" {
		t.Fatal("job_events did not reach the remote node")
	}

	// The approval is the owner's surface on the target: the daemon's
	// refusal, with the way out and its own code and reason.
	_, err = b.Approve(context.Background(), owner, "j-b", "r-1", wire.ApprovalOutcome{})
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodePolicyDenied || we.Data.Reason != "surface.owner" {
		t.Fatalf("remote approve: %v", err)
	}
	for _, want := range []string{"owner's surface", "approve on the target with `reeve approve`", "pair with --owner"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("%q missing from %q", want, err.Error())
		}
	}
	// An unknown job is local: the local daemon is asked.
	if _, err := b.JobEvents(context.Background(), owner, "j-local", "", 50, 0); err == nil {
		t.Fatal("the local fake answers method_not_found for jobs.events")
	}
	if last := f.last("reeve.jobs.events"); last.Method == "" || last.Params["jobId"] != "j-local" {
		t.Fatalf("an unknown job did not go to the local daemon: %v", f.methods())
	}

	// A job that needs no approval answers at once, still run there.
	remote.handle = func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.exec.prepare":
			return wire.Plan{PlanID: "p-c"}, nil
		case "reeve.exec.run":
			remote.runs++
			return wire.Job{JobID: "j-c", State: wire.JobCompleted}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	}
	res, err = b.Exec(context.Background(), owner, mcpface.ExecRequest{Target: "ed19:0a0b", Cmd: "go version"})
	if err != nil || res.Job == nil || res.Job.JobID != "j-c" || res.Approval != nil || remote.runs != 2 {
		t.Fatalf("remote exec by node id: %+v %v runs=%d", res, err, remote.runs)
	}
}

// A remote daemon nothing answers is named by its target, as the local one
// is by its home.
func TestRemoteDaemonUnreachableIsNamed(t *testing.T) {
	f := startFakeDaemon(t, fleetHandler)
	b := f.backend(t)
	// A target nothing serves: a socket that is not there on unix, a pipe
	// that is not there on Windows.
	unreachable, needle := "unix://"+filepath.Join(t.TempDir(), "none.sock"), "none.sock"
	if runtime.GOOS == "windows" {
		unreachable, needle = "pipe:"+control.PipePrefix+"none-"+strconv.FormatInt(time.Now().UnixNano(), 10), "none-"
	}
	pairings, _ := identity.ReadPairings(f.home)
	pairings[peer.NodeID] = identity.Pairing{URL: unreachable, Token: "t", Name: peer.Name, PairedAt: time.Now().UTC()}
	if err := identity.WritePairings(f.home, pairings); err != nil {
		t.Fatal(err)
	}
	_, err := b.Exec(context.Background(), owner, mcpface.ExecRequest{Target: "mac-studio", Cmd: "go version"})
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || !strings.Contains(err.Error(), "reeve serve") || !strings.Contains(err.Error(), needle) {
		t.Fatalf("unreachable remote: %v", err)
	}
}
