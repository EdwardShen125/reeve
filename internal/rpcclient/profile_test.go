package rpcclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// fakeRPC is a JSON-RPC daemon over http answering from a handler and
// recording every call's method and params as the wire carried them.
type fakeRPC struct {
	mu    sync.Mutex
	calls []struct {
		Method string
		Params map[string]any
	}
	handle func(method string, params map[string]any) (any, *wire.Error)
	srv    *httptest.Server
}

func startFakeRPC(t *testing.T, handle func(method string, params map[string]any) (any, *wire.Error)) *fakeRPC {
	t.Helper()
	f := &fakeRPC{handle: handle}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		f.calls = append(f.calls, struct {
			Method string
			Params map[string]any
		}{req.Method, params})
		f.mu.Unlock()
		result, werr := f.handle(req.Method, params)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Reeve-Protocol-Version", wire.ProtocolVersion)
		_ = json.NewEncoder(w).Encode(wire.Response{JSONRPC: "2.0", ID: req.ID, Result: result, Error: werr})
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeRPC) client(t *testing.T) *Client {
	t.Helper()
	c, err := New(f.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (f *fakeRPC) last(method string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.calls) - 1; i >= 0; i-- {
		if f.calls[i].Method == method {
			return f.calls[i].Params
		}
	}
	return nil
}

func (f *fakeRPC) methods() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		out = append(out, c.Method)
	}
	return out
}

// The three profile RPCs carry their params as the protocol spells them
// (target only when given, verify always, spec as the object it is) and
// decode their answers: the profiles, the card and the job.
func TestProfileRPCsCarryTheirParamsAndDecodeTheirAnswers(t *testing.T) {
	profiles := []ProfileEntry{
		{Name: "gateway", Origin: "file", Default: true, Codex: &ProfileSection{Model: "gpt-6.1-sol", Provider: &ProfileProvider{ID: "gw", BaseURL: "https://llm.internal", EnvKey: "LLAM_KEY", WireAPI: "responses"}, Extra: map[string]string{"model_reasoning_effort": "high"}}, Claude: &ProfileSection{Model: "claude-sonnet-5", Env: map[string]string{"ANTHROPIC_BASE_URL": "https://llm.internal", "ANTHROPIC_AUTH_TOKEN_FROM": "LLAM_KEY"}}},
		{Name: "fast", Origin: "set"},
	}
	card := wire.Card{Schema: wire.CardSchema, NodeID: "ed19:9c1a7f04", Name: "testbox", Agents: []wire.AgentInfo{{Name: "codex", Auth: "ok", Profile: "gateway"}}}
	job := wire.Job{JobID: "j-cfg", Op: "agent.configure", State: wire.JobWorking, Phase: "finalizing"}
	spec := json.RawMessage(`{"claude":{"model":"claude-sonnet-5"}}`)
	f := startFakeRPC(t, func(method string, params map[string]any) (any, *wire.Error) {
		switch method {
		case "reeve.profile.list":
			if !reflect.DeepEqual(params, map[string]any{"target": "mac-studio"}) {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "list %v", params)
			}
			return map[string]any{"profiles": profiles}, nil
		case "reeve.profile.set":
			if !reflect.DeepEqual(params, map[string]any{"name": "gateway", "spec": map[string]any{"claude": map[string]any{"model": "claude-sonnet-5"}}}) {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "set %v", params)
			}
			return card, nil
		case "reeve.agent.configure":
			if !reflect.DeepEqual(params, map[string]any{"profile": "gateway", "verify": false}) && !reflect.DeepEqual(params, map[string]any{"profile": "gateway", "target": "testbox", "verify": true}) {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "configure %v", params)
			}
			return job, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
	c := f.client(t)
	ctx := context.Background()
	got, err := c.ProfileList(ctx, "mac-studio")
	if err != nil || len(got) != 2 || got[0].Name != "gateway" || !got[0].Default || got[0].Codex.Provider.EnvKey != "LLAM_KEY" || got[0].Claude.Env["ANTHROPIC_AUTH_TOKEN_FROM"] != "LLAM_KEY" || got[1].Origin != "set" || got[1].Codex != nil {
		t.Fatalf("profile list: %+v %v", got, err)
	}
	gotCard, err := c.ProfileSet(ctx, "", "gateway", spec)
	if err != nil || gotCard == nil || gotCard.NodeID != card.NodeID || len(gotCard.Agents) != 1 {
		t.Fatalf("profile set: %+v %v", gotCard, err)
	}
	if p := f.last("reeve.profile.set"); p["target"] != nil {
		t.Fatalf("an empty target was sent: %v", p)
	}
	gotJob, err := c.AgentConfigure(ctx, "", "gateway", false)
	if err != nil || gotJob == nil || gotJob.JobID != "j-cfg" || gotJob.Phase != "finalizing" {
		t.Fatalf("agent configure: %+v %v", gotJob, err)
	}
	if _, err = c.AgentConfigure(ctx, "testbox", "gateway", true); err != nil {
		t.Fatal(err)
	}
	if want := []string{"reeve.profile.list", "reeve.profile.set", "reeve.agent.configure", "reeve.agent.configure"}; !reflect.DeepEqual(f.methods(), want) {
		t.Fatalf("calls %v, want %v", f.methods(), want)
	}
}

// A daemon's error answer comes back as the *wire.Error with its code
// and reason (profile_unknown), and a daemon that is not there is a
// DialError, so a verb can tell the two apart.
func TestProfileRPCsReturnTheDaemonsErrorAndADialError(t *testing.T) {
	unknown := wire.NewError(wire.CodeInvalidParams, "profile_unknown", `no profile "gw"`)
	f := startFakeRPC(t, func(string, map[string]any) (any, *wire.Error) { return nil, unknown })
	c := f.client(t)
	ctx := context.Background()
	for _, call := range []func() error{
		func() error { _, err := c.ProfileList(ctx, ""); return err },
		func() error { _, err := c.ProfileSet(ctx, "", "gateway", json.RawMessage(`{}`)); return err },
		func() error { _, err := c.AgentConfigure(ctx, "", "gw", true); return err },
	} {
		var we *wire.Error
		if err := call(); !errors.As(err, &we) || we.Code != wire.CodeInvalidParams || we.Data.Reason != "profile_unknown" || we.Message != unknown.Message {
			t.Fatalf("the daemon's error did not come back: %v", err)
		}
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	gone, err := New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	var de *DialError
	if _, err := gone.ProfileList(ctx, ""); errors.As(err, &de) {
		t.Fatalf("a daemon without the header is a DialError: %v", err)
	}
	srv.Close()
	if _, err := gone.ProfileList(ctx, ""); !errors.As(err, &de) {
		t.Fatalf("no daemon is not a DialError: %v", err)
	}
}
