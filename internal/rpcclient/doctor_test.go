package rpcclient

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// The three RPCs of section 8.7 carry their params as the protocol spells
// them (target only when given, agent always) and decode their answers:
// the findings, the plan and the job.
func TestDoctorSetupAndLoginCarryTheirParamsAndDecodeTheirAnswers(t *testing.T) {
	findings := []mcpface.Finding{{Subject: "codex", State: "missing", Fix: "brew install --cask codex"}, {Subject: "claude", State: "auth expired", Fix: "claude setup-token"}}
	plan := wire.Plan{PlanID: "p-inst", Hash: "sha256:9f2c", Op: wire.OpExec, Target: "testbox", NeedsApproval: true, ApprovalKinds: []string{"install"}}
	job := wire.Job{JobID: "j-login", Op: wire.OpLogin, State: wire.JobAuthRequired, Target: "testbox"}
	f := startFakeRPC(t, func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.doctor":
			if !reflect.DeepEqual(params, map[string]any{}) && !reflect.DeepEqual(params, map[string]any{"target": "mac-studio"}) {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "doctor %v", params)
			}
			return map[string]any{"findings": findings}, nil
		case "reeve.setup.prepare":
			if !reflect.DeepEqual(params, map[string]any{"agent": "codex"}) && !reflect.DeepEqual(params, map[string]any{"target": "testbox", "agent": "codex"}) {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "setup %v", params)
			}
			return plan, nil
		case "reeve.agent.login":
			if !reflect.DeepEqual(params, map[string]any{"target": "mac-studio", "agent": "claude"}) {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "login %v", params)
			}
			return job, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
	c := f.client(t)
	ctx := context.Background()
	got, err := c.Doctor(ctx, "")
	if err != nil || !reflect.DeepEqual(got, findings) || got[1].Fix != "claude setup-token" {
		t.Fatalf("doctor: %+v %v", got, err)
	}
	if got, err = c.Doctor(ctx, "mac-studio"); err != nil || len(got) != 2 {
		t.Fatalf("doctor with a target: %+v %v", got, err)
	}
	gotPlan, err := c.SetupPrepare(ctx, "", "codex")
	if err != nil || gotPlan == nil || gotPlan.PlanID != "p-inst" || !gotPlan.NeedsApproval || !reflect.DeepEqual(gotPlan.ApprovalKinds, []string{"install"}) {
		t.Fatalf("setup prepare: %+v %v", gotPlan, err)
	}
	if p := f.last("reeve.setup.prepare"); p["target"] != nil {
		t.Fatalf("an empty target was sent: %v", p)
	}
	if _, err = c.SetupPrepare(ctx, "testbox", "codex"); err != nil {
		t.Fatal(err)
	}
	gotJob, err := c.AgentLogin(ctx, "mac-studio", "claude")
	if err != nil || gotJob == nil || gotJob.JobID != "j-login" || gotJob.State != wire.JobAuthRequired {
		t.Fatalf("agent login: %+v %v", gotJob, err)
	}
	if want := []string{"reeve.doctor", "reeve.doctor", "reeve.setup.prepare", "reeve.setup.prepare", "reeve.agent.login"}; !reflect.DeepEqual(f.methods(), want) {
		t.Fatalf("calls %v, want %v", f.methods(), want)
	}
}

// A finding without a fix carries no fix key; one with a fix carries it
// verbatim.
func TestFindingJSONShape(t *testing.T) {
	raw, err := json.Marshal([]mcpface.Finding{{Subject: "network", State: "no tls"}, {Subject: "codex", State: "missing", Fix: "winget install -e --id OpenAI.Codex"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := `[{"subject":"network","state":"no tls"},{"subject":"codex","state":"missing","fix":"winget install -e --id OpenAI.Codex"}]`; string(raw) != want {
		t.Fatalf("%s, want %s", raw, want)
	}
}

// A daemon's error answer comes back as the *wire.Error with its code
// and reason (an unknown agent is the daemon's invalid_params), and no
// daemon is a DialError.
func TestDoctorSetupAndLoginReturnTheDaemonsErrorAndADialError(t *testing.T) {
	unknown := wire.NewError(wire.CodeInvalidParams, "agent", `unknown agent "gemini"`)
	f := startFakeRPC(t, func(method string, _ map[string]any) (any, *wire.Error) {
		return nil, unknown
	})
	c := f.client(t)
	ctx := context.Background()
	for _, call := range []func() error{
		func() error { _, err := c.Doctor(ctx, ""); return err },
		func() error { _, err := c.SetupPrepare(ctx, "", "codex"); return err },
		func() error { _, err := c.AgentLogin(ctx, "", "gemini"); return err },
	} {
		var we *wire.Error
		if err := call(); !errors.As(err, &we) || we.Code != wire.CodeInvalidParams || we.Data.Reason != "agent" || we.Message != unknown.Message {
			t.Fatalf("the daemon's error did not come back: %v", err)
		}
	}
	// A daemon that answers nothing: a DialError, not a decoded plan.
	closed, err := New("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	var de *DialError
	if _, err = closed.Doctor(ctx, ""); !errors.As(err, &de) {
		t.Fatalf("no daemon is not a DialError: %v", err)
	}
	if p, _ := closed.SetupPrepare(ctx, "", "codex"); p != nil {
		t.Fatal("a plan came back from nowhere")
	}
}
