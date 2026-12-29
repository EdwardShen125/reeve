package mcpx

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// section87Handler is a daemon that answers the RPCs of section 8.7 for
// this node and the job plumbing behind them, checking that an empty
// target is not sent and that this node's name is; everything else is
// fleetHandler's.
func section87Handler(method string, params map[string]any) (any, *wire.Error) {
	switch method {
	case "reeve.doctor":
		if t, sent := params["target"]; sent && t != "testbox" {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "doctor: an empty target was sent: %v", params)
		}
		return map[string]any{"findings": []mcpface.Finding{{Subject: "codex", State: "missing", Fix: "brew install --cask codex"}}}, nil
	case "reeve.setup.prepare":
		if params["agent"] != "codex" {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "setup.prepare %v", params)
		}
		return wire.Plan{PlanID: "p-inst", Op: wire.OpExec, Target: "testbox", Exec: &wire.ExecPlan{Cmd: "brew install --cask codex"}, NeedsApproval: true, ApprovalKinds: []string{"install"}}, nil
	case "reeve.exec.run":
		if !reflect.DeepEqual(params, map[string]any{"planId": "p-inst"}) {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "exec.run %v", params)
		}
		return wire.Job{JobID: "j-inst", Op: wire.OpSetup, State: wire.JobSubmitted, PlanID: "p-inst"}, nil
	case "reeve.jobs.get":
		if params["jobId"] == "j-login" {
			return wire.Job{JobID: "j-login", Op: wire.OpLogin, State: wire.JobAuthRequired}, nil
		}
		return wire.Job{JobID: "j-inst", Op: wire.OpSetup, State: wire.JobAuthRequired, PlanID: "p-inst"}, nil
	case "reeve.approvals.list":
		return []map[string]any{{"jobId": "j-inst", "request": wire.ApprovalRequest{RequestID: "q-inst", Kind: "install", PlanID: "p-inst", Title: "Install Codex"}, "decided": false}}, nil
	case "reeve.jobs.events":
		return map[string]any{"events": []wire.Event{{Seq: 1, Kind: wire.EvAuthRequired, Payload: []byte(`{"agent":"codex","url":"https://github.com/login/device","code":"ABCD-1234","expiresInSec":900}`)}}, "nextCursor": 1, "state": wire.JobAuthRequired}, nil
	case "reeve.agent.login":
		if params["agent"] != "codex" {
			return nil, wire.Errf(wire.CodeInvalidParams, "agent", `unknown agent %v`, params["agent"])
		}
		return wire.Job{JobID: "j-login", Op: wire.OpLogin, State: wire.JobSubmitted}, nil
	}
	return fleetHandler(method, params)
}

// doctor, setup and login are one call each to the local daemon, with the
// target only when it names this node; setup's plan is run by id through
// exec.run and awaited to auth-required with its pending request, and a
// login job is awaited the same way so the face reads the URL off its
// events.
func TestDoctorSetupAndLoginOnThisNode(t *testing.T) {
	f := startFakeDaemon(t, section87Handler)
	b := f.backend(t)
	ctx := context.Background()
	findings, err := b.Doctor(ctx, owner, "")
	if err != nil || len(findings) != 1 || findings[0].Fix != "brew install --cask codex" {
		t.Fatalf("doctor: %+v %v", findings, err)
	}
	if got := f.last("reeve.doctor").Params; !reflect.DeepEqual(got, map[string]any{}) {
		t.Fatalf("doctor params %v", got)
	}
	if _, err = b.Doctor(ctx, owner, "testbox"); err != nil {
		t.Fatal(err)
	}
	if got := f.last("reeve.doctor").Params; !reflect.DeepEqual(got, map[string]any{"target": "testbox"}) {
		t.Fatalf("doctor params for this node by name %v", got)
	}

	plan, err := b.SetupPrepare(ctx, owner, "testbox", "codex")
	if err != nil || plan == nil || plan.PlanID != "p-inst" || !plan.NeedsApproval {
		t.Fatalf("setup prepare: %+v %v", plan, err)
	}
	if got := f.last("reeve.setup.prepare").Params; !reflect.DeepEqual(got, map[string]any{"target": "testbox", "agent": "codex"}) {
		t.Fatalf("setup.prepare params %v", got)
	}
	res, err := b.RunPlan(ctx, owner, "testbox", *plan)
	if err != nil || res.Job == nil || res.Job.JobID != "j-inst" || res.Job.State != wire.JobAuthRequired || res.Approval == nil || res.Approval.RequestID != "q-inst" || res.Approval.Kind != "install" {
		t.Fatalf("run plan: %+v %v", res, err)
	}
	if c := b.clientFor(ctx, "j-inst"); c != b.client {
		t.Fatal("a local job was remembered as remote")
	}
	// A plan that needs no approval is not awaited.
	f.calls = nil
	plan.NeedsApproval = false
	if res, err = b.RunPlan(ctx, owner, "", *plan); err != nil || res.Approval != nil || res.Job.State != wire.JobSubmitted {
		t.Fatalf("a plan without approval: %+v %v", res, err)
	}
	if slices.Contains(f.methods(), "reeve.jobs.get") {
		t.Fatalf("a plan without approval was awaited: %v", f.methods())
	}

	job, err := b.AgentLogin(ctx, owner, "", "codex")
	if err != nil || job == nil || job.JobID != "j-login" || job.State != wire.JobAuthRequired {
		t.Fatalf("agent login: %+v %v", job, err)
	}
	if got := f.last("reeve.agent.login").Params; !reflect.DeepEqual(got, map[string]any{"agent": "codex"}) {
		t.Fatalf("agent.login params %v", got)
	}
	if want := []string{"reeve.exec.run", "reeve.agent.login", "reeve.jobs.get"}; !slices.Equal(f.methods(), want) {
		t.Fatalf("calls %v, want %v", f.methods(), want)
	}
	// Through the face: the install plan runs and the answer carries it
	// with the request; the login text carries the URL and the code.
	face := b.Face(ctx)
	cs := connectBackend(t, mcpface.WithPrincipal(ctx, owner, true), face)
	r, obj := callFace(t, cs, ctx, mcpface.ToolSetup, map[string]any{"target": "", "agent": "codex"})
	if r.IsError || string(obj["status"]) != `"approval_required"` || string(obj["jobId"]) != `"j-inst"` || !strings.Contains(string(obj["plan"]), `"p-inst"`) {
		t.Fatalf("setup through the face: %+v %s", r.Content, obj["plan"])
	}
	login, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: mcpface.ToolAgentLogin, Arguments: map[string]any{"target": "", "agent": "codex"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(login.Content) != 2 {
		t.Fatalf("login contents %+v", login.Content)
	}
	for _, want := range []string{"https://github.com/login/device", "ABCD-1234"} {
		if text, _ := login.Content[1].(*mcp.TextContent); !strings.Contains(text.Text, want) {
			t.Errorf("the login text lacks %q: %q", want, text.Text)
		}
	}
	// A daemon's refusal comes back unchanged, and a job that fails at
	// once (Claude Code) is answered terminal.
	refused := wire.NewError(wire.CodeInvalidParams, "agent", `unknown agent "claude" on this platform`)
	f2 := startFakeDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		if method == "reeve.agent.login" && params["agent"] == "claude" {
			return wire.Job{JobID: "j-cl", Op: wire.OpLogin, State: wire.JobFailed}, nil
		}
		if method == "reeve.setup.prepare" {
			return nil, refused
		}
		return section87Handler(method, params)
	})
	b2 := f2.backend(t)
	job, err = b2.AgentLogin(ctx, owner, "", "claude")
	if err != nil || job.State != wire.JobFailed || slices.Contains(f2.methods(), "reeve.jobs.get") {
		t.Fatalf("a login that failed at once: %+v %v %v", job, err, f2.methods())
	}
	if _, err = b2.SetupPrepare(ctx, owner, "", "claude"); !sameError(err, refused) {
		t.Fatalf("the daemon's refusal did not come back unchanged: %v", err)
	}
}

// On another node the three run there, over the pairing credential, with
// the target left out, and the jobs are remembered with that node; an
// unknown target is the lookup's refusal and reaches no daemon.
func TestDoctorSetupAndLoginOnAnotherNodeRunThere(t *testing.T) {
	f := startFakeDaemon(t, fleetHandler)
	b := f.backend(t)
	remote := startRemoteDaemon(t, false)
	remote.handle = func(method string, params map[string]any) (any, *wire.Error) {
		if _, sent := params["target"]; sent {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "the remote call must be local: target %v", params["target"])
		}
		switch method {
		case "reeve.doctor":
			return map[string]any{"findings": []mcpface.Finding{{Subject: "claude", State: "missing"}}}, nil
		case "reeve.setup.prepare":
			return wire.Plan{PlanID: "p-r", Op: wire.OpExec, NeedsApproval: false}, nil
		case "reeve.exec.run":
			return wire.Job{JobID: "j-r", Op: wire.OpSetup, State: wire.JobWorking}, nil
		case "reeve.agent.login":
			return wire.Job{JobID: "j-l", Op: wire.OpLogin, State: wire.JobFailed}, nil
		}
		return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
	}
	ctx := context.Background()
	var we *wire.Error
	if _, err := b.Doctor(ctx, owner, "mac-studio"); !errors.As(err, &we) || we.Data.Reason != "not_paired" {
		t.Fatalf("doctor without a credential: %v", err)
	}
	storeCredential(t, f.home, remote)
	findings, err := b.Doctor(ctx, owner, "mac-studio")
	if err != nil || len(findings) != 1 || findings[0].Subject != "claude" {
		t.Fatalf("remote doctor: %+v %v", findings, err)
	}
	plan, err := b.SetupPrepare(ctx, owner, "mac-studio", "claude")
	if err != nil || plan.PlanID != "p-r" {
		t.Fatalf("remote setup prepare: %+v %v", plan, err)
	}
	if res, err := b.RunPlan(ctx, owner, "mac-studio", *plan); err != nil || res.Job.JobID != "j-r" {
		t.Fatalf("remote run: %+v %v", res, err)
	}
	if job, err := b.AgentLogin(ctx, owner, "mac-studio", "claude"); err != nil || job.JobID != "j-l" || job.State != wire.JobFailed {
		t.Fatalf("remote login: %+v %v", job, err)
	}
	if want := []string{"reeve.doctor", "reeve.setup.prepare", "reeve.exec.run", "reeve.agent.login"}; !slices.Equal(remote.methods(), want) {
		t.Fatalf("the remote daemon was asked %v, want %v", remote.methods(), want)
	}
	for _, id := range []string{"j-r", "j-l"} {
		if c := b.clientFor(ctx, id); c == b.client {
			t.Errorf("job %s was not remembered with its node", id)
		}
	}
	// Lookups, and the track of each job: describe once, then the fleet
	// for each of the five calls (the first without a credential), and
	// the track after each of the two that started a job there.
	if want := []string{"reeve.describe", "reeve.fleet", "reeve.fleet", "reeve.fleet", "reeve.fleet", "reeve.jobs.track", "reeve.fleet", "reeve.jobs.track"}; !slices.Equal(f.methods(), want) {
		t.Fatalf("the local daemon was asked %v, want %v", f.methods(), want)
	}
	if _, err = b.Doctor(ctx, owner, "nowhere"); !errors.As(err, &we) || we.Data.Reason != "target_unavailable" {
		t.Fatalf("unknown target: %v", err)
	}
	if _, err = b.SetupPrepare(ctx, owner, "nowhere", "codex"); !errors.As(err, &we) || we.Data.Reason != "target_unavailable" {
		t.Fatalf("unknown target for setup: %v", err)
	}
}

// Without a daemon the three name it, with the way out.
func TestDoctorSetupAndLoginWithoutADaemon(t *testing.T) {
	home := shortHome(t)
	c, err := rpcclient.Control(home)
	if err != nil {
		t.Fatal(err)
	}
	b := New(c, home, quiet())
	var we *wire.Error
	for _, call := range []func() error{
		func() error { _, err := b.Doctor(context.Background(), owner, ""); return err },
		func() error { _, err := b.SetupPrepare(context.Background(), owner, "", "codex"); return err },
		func() error { _, err := b.AgentLogin(context.Background(), owner, "", "codex"); return err },
	} {
		if err := call(); !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || we.Data.Reason != "daemon_unreachable" || !strings.Contains(err.Error(), "reeve serve") {
			t.Fatalf("with no daemon: %v", err)
		}
	}
}

// Through the face each of the three is listed only when the daemon's
// hello advertises its RPC, each on its own; setup needs reeve.exec.run
// behind setup.prepare too; a daemon that cannot be asked keeps them all.
func TestFaceListsDoctorSetupAndLoginOnlyWhenHelloAdvertisesTheRPC(t *testing.T) {
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	has := func(methods ...string) (names []string, fb mcpface.Backend) {
		f := startFakeDaemon(t, helloHandler(methods...))
		b := f.backend(t)
		fb = b.Face(ctx)
		names = faceTools(t, fb)
		if want := []string{"reeve.hello"}; !slices.Equal(f.methods(), want) {
			t.Fatalf("calls %v, want %v", f.methods(), want)
		}
		return names, fb
	}
	for _, tc := range []struct {
		methods   []string
		doctor    bool
		setup     bool
		login     bool
		configure bool
	}{
		{methods: nil},
		{methods: []string{"reeve.doctor"}, doctor: true},
		{methods: []string{"reeve.setup.prepare"}},
		{methods: []string{"reeve.exec.run"}},
		{methods: []string{"reeve.setup.prepare", "reeve.exec.run"}, setup: true},
		{methods: []string{"reeve.agent.login"}, login: true},
		{methods: []string{"reeve.agent.configure"}, configure: true},
		{methods: []string{"reeve.doctor", "reeve.setup.prepare", "reeve.exec.run", "reeve.agent.login", "reeve.profile.set", "reeve.agent.configure"}, doctor: true, setup: true, login: true, configure: true},
	} {
		names, fb := has(tc.methods...)
		check := func(tool string, want bool) {
			if slices.Contains(names, tool) != want {
				t.Errorf("hello %v: %s listed %v, want %v (tools %v)", tc.methods, tool, !want, want, names)
			}
		}
		check(mcpface.ToolDoctor, tc.doctor)
		check(mcpface.ToolSetup, tc.setup)
		check(mcpface.ToolAgentLogin, tc.login)
		check(mcpface.ToolAgentConfigure, tc.configure)
		for _, base := range []string{mcpface.ToolDescribe, mcpface.ToolExec, mcpface.ToolDelegate} {
			check(base, true)
		}
		if !tc.doctor {
			// Not listed: the half is still there (a daemon down must
			// not lose it), the word says why, and a call is refused
			// by name.
			if o, ok := fb.(mcpface.Optional); !ok || o.Serves(mcpface.ToolDoctor) {
				t.Errorf("hello %v: the backend says it serves doctor", tc.methods)
			}
			if _, ok := fb.(mcpface.DoctorBackend); !ok {
				t.Errorf("hello %v: the doctor half was dropped", tc.methods)
			}
		}
	}
	// A daemon that cannot be asked keeps every half.
	home := shortHome(t)
	c, err := rpcclient.Control(home)
	if err != nil {
		t.Fatal(err)
	}
	down := New(c, home, quiet()).Face(ctx)
	for tool := range mcpface.OptionalToolNames {
		if o, ok := down.(mcpface.Optional); !ok || !o.Serves(tool) {
			t.Errorf("a daemon down dropped %s", tool)
		}
	}
	if _, ok := down.(mcpface.SetupBackend); !ok {
		t.Fatal("a daemon down dropped the setup half")
	}
}
