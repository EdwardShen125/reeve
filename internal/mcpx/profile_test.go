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

	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// quiet is a logger the tests can ignore.
func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// connectBackend is connectFace for any mcpface.Backend (the gated ones
// are not a *Backend).
func connectBackend(t *testing.T, ctx context.Context, b mcpface.Backend) *mcp.ClientSession {
	t.Helper()
	ct, st := mcp.NewInMemoryTransports()
	ss, err := mcpface.New(b, "0.0.0-test").Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Wait() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

// The backend is the face's profile halves.
func TestBackendImplementsTheProfileFaces(t *testing.T) {
	var (
		_ mcpface.ProfileSetBackend = (*Backend)(nil)
		_ mcpface.ConfigureBackend  = (*Backend)(nil)
	)
}

var gatewaySpec = json.RawMessage(`{"codex":{"model":"gpt-6.1-sol"},"claude":{"model":"claude-sonnet-5"}}`)

// gatewayParams are reeve.profile.set's params as the wire carries them
// for the gateway spec: target only when it is sent.
func gatewayParams(target bool) map[string]any {
	m := map[string]any{"name": "gateway", "spec": map[string]any{
		"codex":  map[string]any{"model": "gpt-6.1-sol"},
		"claude": map[string]any{"model": "claude-sonnet-5"},
	}}
	if target {
		m["target"] = "testbox"
	}
	return m
}

var gatewayCard = wire.Card{Schema: wire.CardSchema, NodeID: "ed19:9c1a7f04", Name: "testbox", Agents: []wire.AgentInfo{{Name: "codex", Auth: "ok", Profile: "gateway", Model: "gpt-6.1-sol"}}}

// profileHandler answers the profile RPCs for this node, checking the
// params, and refuses everything else.
func profileHandler(method string, params map[string]any) (any, *wire.Error) {
	switch method {
	case "reeve.describe":
		return thisNode, nil
	case "reeve.profile.set":
		return gatewayCard, nil
	case "reeve.agent.configure":
		if params["profile"] != "gateway" || params["target"] != nil {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "configure params %v", params)
		}
		return wire.Job{JobID: "j-cfg", Op: "agent.configure", State: wire.JobWorking, Phase: "finalizing"}, nil
	}
	return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
}

// ProfileSet is one reeve.profile.set to the local daemon for this node,
// with the target as sent and the spec as the JSON it is; an empty
// target is this node without asking and without the param.
func TestProfileSetSendsNameAndSpecToTheLocalDaemon(t *testing.T) {
	f := startFakeDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		if method == "reeve.profile.set" {
			if !reflectDeepEqual(params, gatewayParams(true)) && !reflectDeepEqual(params, gatewayParams(false)) {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "params %v", params)
			}
			return gatewayCard, nil
		}
		return profileHandler(method, params)
	})
	b := f.backend(t)
	ctx := context.Background()
	card, err := b.ProfileSet(ctx, wire.Principal{}, "testbox", "gateway", gatewaySpec)
	if err != nil || card == nil || card.NodeID != gatewayCard.NodeID || card.Name != gatewayCard.Name || len(card.Agents) != 1 || card.Agents[0].Profile != "gateway" {
		t.Fatalf("profile set: %+v %v", card, err)
	}
	if want := []string{"reeve.describe", "reeve.profile.set"}; !slices.Equal(f.methods(), want) {
		t.Fatalf("calls %v, want %v", f.methods(), want)
	}
	f.calls = nil
	if _, err = b.ProfileSet(ctx, wire.Principal{}, "", "gateway", gatewaySpec); err != nil {
		t.Fatalf("profile set without a target: %v", err)
	}
	if last := f.last("reeve.profile.set"); !reflectDeepEqual(last.Params, gatewayParams(false)) {
		t.Fatalf("params %v", last.Params)
	}
	if want := []string{"reeve.profile.set"}; !slices.Equal(f.methods(), want) {
		t.Fatalf("calls %v, want %v", f.methods(), want)
	}
}

func reflectDeepEqual(a, b map[string]any) bool { return reflect.DeepEqual(a, b) }

// On another node the profile is set there, over the pairing credential,
// with the target left out (for that daemon the call is local), and the
// job of a configure is remembered with that node so job_events follows
// it; a node without a credential names the way out; an unknown target
// is the lookup's refusal.
func TestProfileToolsOnAnotherNodeRunThere(t *testing.T) {
	f := startFakeDaemon(t, fleetHandler)
	b := f.backend(t)
	remote := startRemoteDaemon(t, false)
	remote.handle = func(method string, params map[string]any) (any, *wire.Error) {
		if method == "reeve.profile.set" && reflectDeepEqual(params, gatewayParams(false)) {
			return peer, nil
		}
		if method == "reeve.agent.configure" && params["profile"] == "gateway" && params["target"] == nil && params["verify"] == false {
			return wire.Job{JobID: "j-r", Op: "agent.configure", State: wire.JobWorking, Phase: "finalizing"}, nil
		}
		return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
	}
	ctx := context.Background()
	var we *wire.Error
	_, err := b.ProfileSet(ctx, wire.Principal{}, "mac-studio", "gateway", gatewaySpec)
	if !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || we.Data.Reason != "not_paired" {
		t.Fatalf("profile set without a credential: %v", err)
	}
	storeCredential(t, f.home, remote)
	card, err := b.ProfileSet(ctx, wire.Principal{}, "mac-studio", "gateway", gatewaySpec)
	if err != nil || card == nil || card.NodeID != peer.NodeID {
		t.Fatalf("remote profile set: %+v %v", card, err)
	}
	job, err := b.AgentConfigure(ctx, wire.Principal{}, "mac-studio", "gateway", false)
	if err != nil || job == nil || job.JobID != "j-r" {
		t.Fatalf("remote configure: %+v %v", job, err)
	}
	if want := []string{"reeve.profile.set", "reeve.agent.configure"}; !slices.Equal(remote.methods(), want) {
		t.Fatalf("the remote daemon was asked %v, want %v", remote.methods(), want)
	}
	// Lookups, and the track of the job: describe once, then the fleet for
	// each of the three lookups (without a credential, with one, and the
	// unknown target), the track after the configure.
	if _, err := b.AgentConfigure(ctx, wire.Principal{}, "nowhere", "gateway", true); !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || we.Data.Reason != "target_unavailable" {
		t.Fatalf("unknown target: %v", err)
	}
	if strings.Join(f.methods(), ",") != "reeve.describe,reeve.fleet,reeve.fleet,reeve.fleet,reeve.jobs.track,reeve.fleet" {
		t.Fatalf("the local daemon was asked for more than the lookups and the track: %v", f.methods())
	}
	if c := b.clientFor(ctx, "j-r"); c == b.client {
		t.Fatal("the remote configure job was not remembered with its node")
	}
}

// AgentConfigure sends verify as given (true when wanted, a false as a
// false) and the job as the daemon answered it; a local job is not
// remembered as remote.
func TestAgentConfigureSendsVerifyAndAnswersTheJob(t *testing.T) {
	f := startFakeDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		if method == "reeve.agent.configure" {
			if params["verify"] != true || params["profile"] != "gateway" || params["target"] != nil {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "params %v", params)
			}
			return wire.Job{JobID: "j-cfg", Op: "agent.configure", State: wire.JobWorking, Phase: "finalizing"}, nil
		}
		return profileHandler(method, params)
	})
	b := f.backend(t)
	job, err := b.AgentConfigure(context.Background(), wire.Principal{}, "", "gateway", true)
	if err != nil || job == nil || job.JobID != "j-cfg" || job.Phase != "finalizing" {
		t.Fatalf("configure: %+v %v", job, err)
	}
	if c := b.clientFor(context.Background(), "j-cfg"); c != b.client {
		t.Fatal("a local configure job was remembered as remote")
	}
	if want := []string{"reeve.agent.configure"}; !slices.Equal(f.methods(), want) {
		t.Fatalf("calls %v, want %v", f.methods(), want)
	}
}

// The daemon's errors pass through with their code and reason
// (profile_unknown, method_not_found for a daemon without the RPC), and
// no local daemon is the named target_unavailable with the way out.
func TestProfileToolErrorsPassThroughAndNameTheDaemon(t *testing.T) {
	home := shortHome(t)
	c, err := rpcclient.Control(home)
	if err != nil {
		t.Fatal(err)
	}
	b := New(c, home, quiet())
	var we *wire.Error
	if _, err = b.ProfileSet(context.Background(), wire.Principal{}, "", "gateway", gatewaySpec); !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || we.Data.Reason != "daemon_unreachable" || !strings.Contains(err.Error(), "reeve serve") {
		t.Fatalf("profile set with no daemon: %v", err)
	}
	if _, err = b.AgentConfigure(context.Background(), wire.Principal{}, "", "gateway", true); !errors.As(err, &we) || we.Code != wire.CodeTargetUnavailable || we.Data.Reason != "daemon_unreachable" {
		t.Fatalf("configure with no daemon: %v", err)
	}
	unknown := wire.NewError(wire.CodeInvalidParams, "profile_unknown", `no profile "gw"`)
	f := startFakeDaemon(t, func(method string, _ map[string]any) (any, *wire.Error) {
		if method == "reeve.describe" {
			return thisNode, nil
		}
		return nil, unknown
	})
	b = f.backend(t)
	if _, err = b.AgentConfigure(context.Background(), wire.Principal{}, "testbox", "gw", true); !sameError(err, unknown) {
		t.Fatalf("the daemon's refusal did not come back unchanged: %v", err)
	}
	if _, err = b.ProfileSet(context.Background(), wire.Principal{}, "", "gw", gatewaySpec); !sameError(err, unknown) {
		t.Fatalf("the daemon's refusal did not come back unchanged: %v", err)
	}
}

// helloHandler is a daemon whose hello advertises methods (and only
// them) and which otherwise answers profileHandler.
func helloHandler(methods ...string) func(string, map[string]any) (any, *wire.Error) {
	return func(method string, params map[string]any) (any, *wire.Error) {
		if method == "reeve.hello" {
			return wire.HelloResult{ServerInfo: wire.ServerInfo{Name: "reeve", Version: "0", NodeID: thisNode.NodeID, Methods: methods}, Principal: wire.Principal{Subject: "local", Owner: true}}, nil
		}
		return profileHandler(method, params)
	}
}

// faceTools are the tool names the face over fb lists.
func faceTools(t *testing.T, fb mcpface.Backend) []string {
	t.Helper()
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	cs := connectBackend(t, ctx, fb)
	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
	}
	return names
}

// Through the face each tool is listed only when the daemon's hello
// advertises its RPC, each on its own, and is then callable; a daemon
// that advertises neither lists neither, and a call to an unlisted tool
// is refused. A spec with a literal secret is refused by the proxy before
// the daemon is asked.
func TestFaceListsEachToolOnlyWhenHelloAdvertisesTheRPC(t *testing.T) {
	f := startFakeDaemon(t, helloHandler("reeve.profile.set", "reeve.agent.configure"))
	b := f.backend(t)
	ctx := mcpface.WithPrincipal(context.Background(), owner, true)
	cs := connectBackend(t, ctx, b.Face(ctx))
	names := faceTools(t, b.Face(ctx))
	for _, want := range []string{mcpface.ToolProfileSet, mcpface.ToolAgentConfigure, mcpface.ToolDelegate, mcpface.ToolDescribe} {
		if !slices.Contains(names, want) {
			t.Fatalf("both advertised, %s is not listed: %v", want, names)
		}
	}
	r, obj := callFace(t, cs, ctx, mcpface.ToolProfileSet, map[string]any{"target": "", "name": "gateway", "spec": map[string]any{"claude": map[string]any{"model": "claude-sonnet-5"}}})
	if r.IsError || string(obj["nodeId"]) != `"ed19:9c1a7f04"` {
		t.Fatalf("profile_set through the face: %+v %s", obj, r.Content)
	}
	r, obj = callFace(t, cs, ctx, mcpface.ToolAgentConfigure, map[string]any{"target": "", "profile": "gateway"})
	if r.IsError || string(obj["jobId"]) != `"j-cfg"` {
		t.Fatalf("agent_configure through the face: %+v", obj)
	}
	if last := f.last("reeve.agent.configure"); last.Params["verify"] != true {
		t.Fatalf("verify defaulted to %v", last.Params["verify"])
	}
	// The secret refusal, before anything is sent.
	before := len(f.methods())
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: mcpface.ToolProfileSet, Arguments: map[string]any{"target": "", "name": "gateway", "spec": map[string]any{"claude": map[string]any{"env": map[string]any{"ANTHROPIC_API_KEY": "sk-live-9f3aQWERTYUiop"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	text, _ := res.Content[0].(*mcp.TextContent)
	if !res.IsError || !strings.Contains(text.Text, "spec.claude.env.ANTHROPIC_API_KEY") || strings.Contains(text.Text, "sk-live") {
		t.Fatalf("a literal secret was not refused by the proxy: %+v", res)
	}
	if len(f.methods()) != before {
		t.Fatalf("a refused spec reached the daemon: %v", f.methods()[before:])
	}

	// One RPC advertised: one tool listed, and the other is not callable.
	f2 := startFakeDaemon(t, helloHandler("reeve.profile.set"))
	b2 := f2.backend(t)
	gated := b2.Face(ctx)
	names = faceTools(t, gated)
	if !slices.Contains(names, mcpface.ToolProfileSet) || slices.Contains(names, mcpface.ToolAgentConfigure) {
		t.Fatalf("only profile.set advertised, listed %v", names)
	}
	cs2 := connectBackend(t, ctx, gated)
	if _, err := cs2.CallTool(ctx, &mcp.CallToolParams{Name: mcpface.ToolAgentConfigure, Arguments: map[string]any{"target": "", "profile": "gateway"}}); err == nil {
		t.Fatal("agent_configure was accepted on a face that does not list it")
	}
	if want := []string{"reeve.hello"}; !slices.Equal(f2.methods(), want) {
		t.Fatalf("calls %v, want %v", f2.methods(), want)
	}
	// Neither advertised: neither listed; the base tools are.
	f3 := startFakeDaemon(t, helloHandler())
	b3 := f3.backend(t)
	names = faceTools(t, b3.Face(ctx))
	if slices.Contains(names, mcpface.ToolProfileSet) || slices.Contains(names, mcpface.ToolAgentConfigure) || !slices.Contains(names, mcpface.ToolDescribe) || !slices.Contains(names, mcpface.ToolDelegate) {
		t.Fatalf("nothing advertised, listed %v", names)
	}
	// A daemon that cannot be asked keeps both: a daemon down is named
	// in each answer once a tool is called, as for every tool.
	home := shortHome(t)
	c, err := rpcclient.Control(home)
	if err != nil {
		t.Fatal(err)
	}
	down := New(c, home, quiet())
	if _, ok := down.Face(ctx).(mcpface.ProfileSetBackend); !ok {
		t.Fatal("a daemon down dropped profile_set")
	}
	if _, ok := down.Face(ctx).(mcpface.ConfigureBackend); !ok {
		t.Fatal("a daemon down dropped agent_configure")
	}
	if _, ok := down.Face(ctx).(mcpface.DelegateBackend); !ok {
		t.Fatal("a daemon down dropped delegate")
	}
}
