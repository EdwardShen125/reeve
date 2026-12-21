package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// newProfileServer is newDelegateServer with the overlay under its home and
// the card projected and signed again, as a daemon started with everything
// wired has them: the fixture wires the config and the home after New.
func newProfileServer(t *testing.T, res identity.Resolver, r policy.Rules, ad agents.Adapter, cfg func(*config.Config)) execSrv {
	t.Helper()
	ts := newDelegateServer(t, res, r, ad, cfg)
	st, err := OpenProfiles(ts.home)
	if err != nil {
		t.Fatal(err)
	}
	ts.s.profiles = st
	ts.s.SetCard(ts.s.Card())
	return ts
}

// listedProfile is one entry of reeve.profile.list as a client reads it.
type listedProfile struct {
	Name    string         `json:"name"`
	Origin  string         `json:"origin"`
	Default bool           `json:"default"`
	Codex   map[string]any `json:"codex"`
	Claude  map[string]any `json:"claude"`
}

func profileList(t *testing.T, h http.Handler, params any) []listedProfile {
	t.Helper()
	_, resp := rpc(t, h, "", "reeve.profile.list", params, nil)
	var r struct {
		Profiles []listedProfile `json:"profiles"`
	}
	if err := json.Unmarshal(okResult(t, resp), &r); err != nil {
		t.Fatal(err)
	}
	return r.Profiles
}

// profileSet is reeve.profile.set as the owner over the control face: the
// raw answer (the card) or the error.
func profileSet(t *testing.T, h http.Handler, params map[string]any) (json.RawMessage, *wire.Error) {
	t.Helper()
	_, resp := rpc(t, h, "", "reeve.profile.set", params, nil)
	if resp.Error != nil {
		return nil, resp.Error
	}
	return okResult(t, resp), nil
}

func profileNames(list []listedProfile) []string {
	out := make([]string, 0, len(list))
	for _, p := range list {
		out = append(out, p.Name+":"+p.Origin)
	}
	return out
}

// fileProfileConfig is two file profiles: gateway for both vendors, and
// one for claude only.
func fileProfileConfig(c *config.Config) {
	c.AgentProfiles = map[string]config.Profile{"gateway": gatewayProfile(), "claude-only": {Claude: gatewayProfile().Claude}}
}

// reeve.profile.list is every profile by name, the file's and the
// overlay's, an overlay profile shadowing a file profile of the same
// name; the sections travel as the config declares them (names and URLs,
// never a value); the default is marked. With nothing it is an empty list.
func TestProfileListMergesFileAndOverlaySorted(t *testing.T) {
	fa := &fakeAdapter{name: "codex", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newProfileServer(t, identity.Chain{}, profileRules(), fa, func(c *config.Config) {
		fileProfileConfig(c)
		c.Policy.Delegate.DefaultProfile = "gateway"
	})
	list := profileList(t, ts.ctl, nil)
	if got := strings.Join(profileNames(list), ","); got != "claude-only:file,gateway:file" {
		t.Fatalf("list %v", got)
	}
	gw := list[1]
	if !gw.Default || list[0].Default || gw.Codex["model"] != "gpt-6.1-sol" || gw.Claude["model"] != "claude-sonnet-5" || list[0].Codex != nil {
		t.Fatalf("gateway %+v claude-only %+v", gw, list[0])
	}
	// The sections are the config's shape: the provider's keys, the env's
	// secret by name only.
	provider, _ := gw.Codex["provider"].(map[string]any)
	if provider["id"] != "gw" || provider["base_url"] != "https://llm.internal" || provider["env_key"] != "LLAM_KEY" || provider["wire_api"] != "responses" {
		t.Fatalf("provider %v", provider)
	}
	env, _ := gw.Claude["env"].(map[string]any)
	if env["ANTHROPIC_AUTH_TOKEN_FROM"] != "LLAM_KEY" || env["ANTHROPIC_BASE_URL"] != "https://llm.internal" {
		t.Fatalf("env %v", env)
	}
	// Set: an overlay profile lands sorted, and one named like a file
	// profile shadows it.
	if _, e := profileSet(t, ts.ctl, map[string]any{"name": "alpha", "spec": map[string]any{"claude": map[string]any{"model": "c"}}}); e != nil {
		t.Fatalf("set alpha: %+v", e)
	}
	if _, e := profileSet(t, ts.ctl, map[string]any{"name": "gateway", "spec": map[string]any{"codex": map[string]any{"model": "new"}}}); e != nil {
		t.Fatalf("set gateway: %+v", e)
	}
	list = profileList(t, ts.ctl, map[string]any{"target": ""})
	if got := strings.Join(profileNames(list), ","); got != "alpha:set,claude-only:file,gateway:set" {
		t.Fatalf("list %v", got)
	}
	if gw := list[2]; gw.Codex["model"] != "new" || gw.Claude != nil || !gw.Default {
		t.Fatalf("shadowed gateway %+v", gw)
	}
	if p, origin, ok := ts.s.ProfileFor("gateway"); !ok || origin != "set" || p.Claude != nil || p.Codex == nil || p.Codex.Model != "new" {
		t.Fatalf("ProfileFor gateway: %+v %s %v", p, origin, ok)
	}
	if p, origin, ok := ts.s.ProfileFor("claude-only"); !ok || origin != "file" || p.Codex != nil {
		t.Fatalf("ProfileFor claude-only: %+v %s %v", p, origin, ok)
	}
	if _, _, ok := ts.s.ProfileFor("nope"); ok {
		t.Fatal("ProfileFor knows a profile that is not there")
	}
	if n := len(ts.s.Profiles()); n != 3 {
		t.Fatalf("Profiles() %d", n)
	}
	// A daemon with nothing: an empty list, never null.
	empty := newProfileServer(t, identity.Chain{}, profileRules(), fa, nil)
	_, resp := rpc(t, empty.ctl, "", "reeve.profile.list", nil, nil)
	if raw := string(okResult(t, resp)); raw != `{"profiles":[]}` {
		t.Fatalf("empty list %s", raw)
	}
}

// reeve.profile.set holds the name and the spec to the config's own rules
// (config.ValidateProfile): every refusal the file has, answered as
// invalid_params spec with the config's text, which names keys and sizes
// and never the value; nothing is kept of a refused spec.
func TestProfileSetHoldsTheConfigRules(t *testing.T) {
	fa := &fakeAdapter{name: "codex", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newProfileServer(t, identity.Chain{}, profileRules(), fa, fileProfileConfig)
	cases := []struct {
		name, has string
		params    map[string]any
	}{
		{
			name: "a secret-looking claude env key with a literal", has: "names a secret: write it as ANTHROPIC_API_KEY_FROM",
			params: map[string]any{"name": "p", "spec": map[string]any{"claude": map[string]any{"env": map[string]string{"ANTHROPIC_API_KEY": "sk-live-0123456789"}}}},
		},
		{
			name: "a codex extra that looks like a secret", has: "extra.api_key names a secret",
			params: map[string]any{"name": "p", "spec": map[string]any{"codex": map[string]any{"extra": map[string]string{"api_key": "sk-live-0123456789"}}}},
		},
		{
			name: "approval_policy never", has: "extra.approval_policy=never would switch off Codex's own gate",
			params: map[string]any{"name": "p", "spec": map[string]any{"codex": map[string]any{"extra": map[string]string{"approval_policy": "never"}}}},
		},
		{
			name: "a bad wire_api", has: `provider.wire_api: "grpc" is not responses`,
			params: map[string]any{"name": "p", "spec": map[string]any{"codex": map[string]any{"provider": map[string]string{"id": "gw", "base_url": "https://x.test", "wire_api": "grpc"}}}},
		},
		{
			// The value the tutorials still carry: codex removed it in
			// 0.95.0 and refuses the whole config over it.
			name: "the removed chat wire_api", has: `provider.wire_api: "chat" is not responses; codex removed "chat" in 0.95.0`,
			params: map[string]any{"name": "p", "spec": map[string]any{"codex": map[string]any{"provider": map[string]string{"id": "gw", "base_url": "https://x.test", "wire_api": "chat"}}}},
		},
		{
			name: "no section", has: "agent_profiles.p: a profile names codex, claude or both",
			params: map[string]any{"name": "p", "spec": map[string]any{}},
		},
		{
			name: "a bad name", has: "agent_profiles.with space: a profile name is 1..40 chars",
			params: map[string]any{"name": "with space", "spec": map[string]any{"codex": map[string]any{"model": "m"}}},
		},
		{
			name: "an unknown key", has: `spec has no key "mdel"`,
			params: map[string]any{"name": "p", "spec": map[string]any{"codex": map[string]any{"mdel": "m"}}},
		},
		{
			name: "a value of the wrong type", has: "does not match a profile",
			params: map[string]any{"name": "p", "spec": map[string]any{"codex": map[string]any{"model": 5}}},
		},
		{
			name: "no spec", has: "spec is required",
			params: map[string]any{"name": "p"},
		},
	}
	for _, c := range cases {
		_, e := profileSet(t, ts.ctl, c.params)
		if e == nil {
			t.Fatalf("%s: answered a card", c.name)
		}
		if e.Code != wire.CodeInvalidParams || e.Data.Reason != "invalid_params" || e.Data.Detail != "spec" || !strings.Contains(e.Message, c.has) || strings.Contains(e.Message, "sk-live") {
			t.Fatalf("%s: %+v", c.name, e)
		}
	}
	if _, err := os.Stat(filepath.Join(ts.home, profilesFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused set wrote the overlay: %v", err)
	}
	if got := strings.Join(profileNames(profileList(t, ts.ctl, nil)), ","); got != "claude-only:file,gateway:file" {
		t.Fatalf("list after refusals %v", got)
	}
	// A valid one: the provider's wire_api default is filled as the file's
	// is, and the overlay lands 0600 as the config's shape.
	if _, e := profileSet(t, ts.ctl, map[string]any{"name": "fast", "spec": map[string]any{"codex": map[string]any{"model": "m", "provider": map[string]string{"id": "gw", "base_url": "https://llm.internal:8443/v1"}}}}); e != nil {
		t.Fatalf("set fast: %+v", e)
	}
	list := profileList(t, ts.ctl, nil)
	if got := strings.Join(profileNames(list), ","); got != "claude-only:file,fast:set,gateway:file" {
		t.Fatalf("list %v", got)
	}
	if provider, _ := list[1].Codex["provider"].(map[string]any); provider["wire_api"] != "responses" {
		t.Fatalf("provider %v", provider)
	}
	path := filepath.Join(ts.home, profilesFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(raw), `{"profiles":{"fast":{"codex":{"model":"m","provider":`) {
		t.Fatalf("overlay %s", raw)
	}
	if fi, _ := os.Stat(path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("overlay mode %v", fi.Mode())
	}
}

// A profile set over RPC is a profile: delegate compiles it for the job
// that names it, as a file profile; a name neither holds is
// profile_unknown.
func TestDelegateCompilesAnOverlayProfile(t *testing.T) {
	fa := &fakeAdapter{name: "codex", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newProfileServer(t, identity.Chain{}, profileRules(), fa, fileProfileConfig)
	if _, e := profileSet(t, ts.ctl, map[string]any{"name": "fast", "spec": map[string]any{"codex": map[string]any{"model": "m", "extra": map[string]string{"model_reasoning_effort": "low"}}}}); e != nil {
		t.Fatalf("set: %+v", e)
	}
	j := waitTerminal(t, ts, delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": "codex", "profile": "fast"}).JobID)
	if s := fa.last(); j.State != wire.JobCompleted || s.Profile != "fast" || strings.Join(s.Args, " ") != "-c model=m -c model_reasoning_effort=low" || len(s.Env) != 0 {
		t.Fatalf("overlay profile: %s profile %q args %q env keys %v", j.State, s.Profile, s.Args, envKeys(s.Env))
	}
	if sp, ok, _ := ts.s.opt.Jobs.Plan(j.PlanID); !ok || sp.Plan.Delegate.Profile != "fast" {
		t.Fatalf("stored plan %+v", sp.Plan.Delegate)
	}
	e := delegateFail(t, ts.ctl, map[string]any{"task": "x", "agent": "codex", "profile": "nope"})
	if e == nil || e.Data.Reason != "profile_unknown" || !strings.Contains(e.Message, `"nope"`) {
		t.Fatalf("unknown: %+v", e)
	}
}

// pairWithDelegate pairs a fresh caller with the given surfaces and
// answers its client over the network face.
func pairedClient(t *testing.T, srv pairSrv, surfaces []string) *rpcclient.Client {
	t.Helper()
	a := newCaller(t)
	id := a.request(t, srv.url, surfaces)
	if _, err := approve(t, srv, id, surfaces, false); err != nil {
		t.Fatal(err)
	}
	token, _, err := a.poll(t, srv.url, id)
	if err != nil {
		t.Fatal(err)
	}
	return a.client(t, srv.url, token)
}

// Both profile methods, on both faces, pass the owner; a paired principal
// needs the delegate surface (the refusal delegate has), and then
// policy.configure: under owner a peer is refused with configure.owner,
// under approval with configure.approval, since a profile is set by the
// owner on the machine and is not a job that can wait for an approval.
func TestProfileMethodsGate(t *testing.T) {
	setParams := map[string]any{"name": "p", "spec": map[string]any{"codex": map[string]any{"model": "m"}}}
	ownerOnly := newPairSrv(t, func(c *config.Config) { c.Policy.Configure = config.ConfigureOwner })
	approval := newPairSrv(t, nil) // Default(): approval
	calls := []struct {
		method string
		params map[string]any
	}{{"reeve.profile.list", map[string]any{}}, {"reeve.profile.set", setParams}}
	var we *wire.Error
	// Without the delegate surface: -32002 surface.exec, whatever configure says.
	c := pairedClient(t, ownerOnly, []string{"exec"})
	for _, call := range calls {
		err := c.Call(context.Background(), call.method, call.params, nil)
		if !errors.As(err, &we) || we.Code != wire.CodePolicyDenied || we.Data.Reason != "surface.exec" || !strings.Contains(err.Error(), "delegate is not a surface granted to") {
			t.Fatalf("%s without the surface: %v", call.method, err)
		}
	}
	// With the surface, under owner: -32002 rule configure.owner.
	c = pairedClient(t, ownerOnly, []string{"delegate"})
	for _, call := range calls {
		err := c.Call(context.Background(), call.method, call.params, nil)
		if !errors.As(err, &we) || we.Code != wire.CodePolicyDenied || we.Data.Reason != "policy_denied" || we.Data.Rule != "configure.owner" {
			t.Fatalf("%s under configure owner: %v", call.method, err)
		}
	}
	// With the surface, under approval: -32002 rule configure.approval, said
	// in so many words.
	c = pairedClient(t, approval, []string{"delegate"})
	for _, call := range calls {
		err := c.Call(context.Background(), call.method, call.params, nil)
		if !errors.As(err, &we) || we.Code != wire.CodePolicyDenied || we.Data.Rule != "configure.approval" || !strings.Contains(err.Error(), "`reeve profile set`") {
			t.Fatalf("%s under configure approval: %v", call.method, err)
		}
	}
	// Nothing was kept or recorded for a peer.
	if _, err := os.Stat(filepath.Join(ownerOnly.home, profilesFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a peer's set wrote the overlay: %v", err)
	}
	if rows := auditRows(t, ownerOnly.home); len(rows) != 2 { // the two pairings
		t.Fatalf("audit rows %+v", rows)
	}
	// The owner passes, over the control endpoint, under either policy.
	for _, srv := range []pairSrv{ownerOnly, approval} {
		var list profileListResult
		resp, err := call(t, srv.ctl, "reeve.profile.list", map[string]any{})
		if err != nil {
			t.Fatalf("owner list: %+v", resp.Error)
		}
		if err := json.Unmarshal(mustOK(t, resp, err), &list); err != nil || list.Profiles == nil {
			t.Fatalf("owner list: %v %+v", err, list)
		}
		var c wire.Card
		resp, err = call(t, srv.ctl, "reeve.profile.set", setParams)
		if err != nil {
			t.Fatalf("owner set: %+v", resp.Error)
		}
		if err := json.Unmarshal(mustOK(t, resp, err), &c); err != nil || c.NodeID == "" {
			t.Fatalf("owner set: %v %+v", err, c)
		}
	}
}

// target naming another node is invalid_params target: a fleet change is
// routed through the proxy, node by node. This node's name and id pass.
func TestProfileMethodsRefuseAnotherTarget(t *testing.T) {
	fa := &fakeAdapter{name: "codex", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newProfileServer(t, identity.Chain{}, profileRules(), fa, nil)
	for _, method := range profileMethods {
		_, resp := rpc(t, ts.ctl, "", method, map[string]any{"target": "mac-studio", "name": "p", "spec": map[string]any{"codex": map[string]any{"model": "m"}}}, nil)
		e := wantError(t, resp, nil)
		if e.Code != wire.CodeInvalidParams || e.Data.Reason != "invalid_params" || e.Data.Detail != "target" || !strings.Contains(e.Message, "route it through the proxy") || !strings.Contains(e.Message, "mac-studio") {
			t.Fatalf("%s: %+v", method, e)
		}
	}
	for _, target := range []string{"", "win11-pro", ts.s.Card().NodeID} {
		if list := profileList(t, ts.ctl, map[string]any{"target": target}); list == nil {
			t.Fatalf("target %q: nil list", target)
		}
		if _, e := profileSet(t, ts.ctl, map[string]any{"target": target, "name": "p", "spec": map[string]any{"codex": map[string]any{"model": "m"}}}); e != nil {
			t.Fatalf("target %q: %+v", target, e)
		}
	}
}

// profile.set is a policy mutation: the audit chain gets a row of kind
// policy_mutation with the profile's name and nothing of the spec, and the
// answer is the node's card re-signed: what describe answers the owner,
// signature included.
func TestProfileSetIsAuditedAndAnswersTheResignedCard(t *testing.T) {
	fa := &fakeAdapter{name: "codex", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newProfileServer(t, identity.Chain{}, profileRules(), fa, fileProfileConfig)
	before := ts.s.Card().Sig.Value
	raw, e := profileSet(t, ts.ctl, map[string]any{"name": "fast", "spec": map[string]any{"codex": map[string]any{"model": "m"}}})
	if e != nil {
		t.Fatalf("set: %+v", e)
	}
	var c wire.Card
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if c.NodeID != ts.s.Card().NodeID || c.Sig == nil || c.Sig.Value == before {
		t.Fatalf("answer card %+v", c)
	}
	if err := card.Verify(c, ts.pub); err != nil {
		t.Fatalf("the answer does not verify: %v", err)
	}
	if _, resp := rpc(t, ts.ctl, "", "reeve.describe", nil, nil); resp.Error != nil {
		t.Fatal(resp.Error)
	} else {
		var d wire.Card
		if err := json.Unmarshal(okResult(t, resp), &d); err != nil || d.Sig.Value != c.Sig.Value {
			t.Fatalf("describe after set: %v %v", err, d.Sig)
		}
	}
	rows := auditRows(t, ts.home)
	var found bool
	for _, r := range rows {
		if r.Kind == "policy_mutation" && r.Op == "profile.set" && r.Outcome == "allowed" && r.Principal == "local" && r.Detail == "profile fast" {
			found = true
		}
		if strings.Contains(r.Detail, `"model"`) {
			t.Fatalf("the spec is in the audit chain: %+v", r)
		}
	}
	if !found || len(rows) != 1 {
		t.Fatalf("audit rows %+v", rows)
	}
}

// The overlay is a file under the data home: a daemon opened again over
// the same home holds the profiles, as set, and the delegate's lookup
// with them.
func TestProfileOverlaySurvivesARestart(t *testing.T) {
	fa := &fakeAdapter{name: "codex", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newProfileServer(t, identity.Chain{}, profileRules(), fa, fileProfileConfig)
	if _, e := profileSet(t, ts.ctl, map[string]any{"name": "gateway", "spec": map[string]any{"codex": map[string]any{"model": "new"}}}); e != nil {
		t.Fatal(e)
	}
	if _, e := profileSet(t, ts.ctl, map[string]any{"name": "fast", "spec": map[string]any{"claude": map[string]any{"model": "c"}}}); e != nil {
		t.Fatal(e)
	}
	st, err := OpenProfiles(ts.home)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(st.overlay()); n != 2 || st.overlay()["gateway"].Codex.Model != "new" {
		t.Fatalf("overlay %v", st.overlay())
	}
	// The daemon itself, opened again with nothing but the home and the
	// config: the file's profiles plus the overlay's.
	cfg := config.Default()
	cfg.Node.Name = "win11-pro"
	fileProfileConfig(cfg)
	s2 := New(Options{
		Config: cfg, Key: ts.priv, Card: builtCard(time.Now().UTC()), Version: "0.0.0-test", Methods: testMethods,
		Capabilities: []string{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Home: ts.home,
	})
	if _, origin, ok := s2.ProfileFor("fast"); !ok || origin != "set" {
		t.Fatalf("reopened: %s %v", origin, ok)
	}
	if p, origin, _ := s2.ProfileFor("gateway"); origin != "set" || p.Claude != nil {
		t.Fatalf("reopened gateway: %+v %s", p, origin)
	}
	if p, origin, _ := s2.ProfileFor("claude-only"); origin != "file" || p.Claude == nil {
		t.Fatalf("reopened claude-only: %+v %s", p, origin)
	}
	rec := httptest.NewRecorder()
	s2.ControlHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/rpc", strings.NewReader(`{"jsonrpc":"2.0","id":"t-1","method":"reeve.profile.list","params":{}}`)))
	var resp wire.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Error != nil {
		t.Fatalf("list: %v %+v %s", err, resp.Error, rec.Body.String())
	}
	var list profileListResult
	if err := json.Unmarshal(mustMarshal(t, resp.Result), &list); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range list.Profiles {
		names = append(names, p.Name+":"+p.Origin)
	}
	if strings.Join(names, ",") != "claude-only:file,fast:set,gateway:set" {
		t.Fatalf("reopened list %v", names)
	}
}

// The card says what the daemon applies at spawn: for each agent, the
// profile a delegate that names none gets (the machine default, else the
// file's) when it has a section for the agent, its model and the host of
// its base URL. On the owner's card the three keys are present, null for a
// default; on a peer's they are absent, and both signatures verify.
func TestProfileCardProjectionPerTier(t *testing.T) {
	fa := &fakeAdapter{name: "codex", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	ts := newProfileServer(t, pairResolver{}, profileRules(), fa, func(c *config.Config) {
		fileProfileConfig(c)
		c.Policy.Delegate.DefaultProfile = "gateway"
	})
	ts.s.opt.Agents.Register(&fakeAdapter{name: "claude", status: agents.Status{Installed: true, Auth: agents.AuthReady}})
	gateway := gatewayProfile()
	gateway.Codex.Provider.BaseURL = "https://user:pw@llm.internal:8443/v1"
	gateway.Claude.Env["ANTHROPIC_BASE_URL"] = "https://claude.internal"
	ts.s.opt.Config.AgentProfiles["gateway"] = gateway
	if _, e := profileSet(t, ts.ctl, map[string]any{"name": "fast", "spec": map[string]any{"codex": map[string]any{"model": "m"}}}); e != nil {
		t.Fatal(e)
	}
	c := builtCard(time.Now().UTC())
	c.Agents = append(c.Agents, wire.AgentInfo{Name: "claude", Version: "2.1", Auth: "ok"})
	c.Capabilities = append(c.Capabilities, wire.Capability{ID: card.CapPrefix + "agent.claude", Version: "2.1", Status: "ok", Auth: "ok"})
	ts.s.SetCard(c)

	describe := func(h http.Handler) (wire.Card, string) {
		t.Helper()
		rec, resp := rpc(t, h, "10.0.0.9:1", "reeve.describe", nil, nil)
		var c wire.Card
		if err := json.Unmarshal(okResult(t, resp), &c); err != nil {
			t.Fatal(err)
		}
		return c, rec.Body.String()
	}
	agent := func(c wire.Card, name string) wire.AgentInfo {
		for _, a := range c.Agents {
			if a.Name == name {
				return a
			}
		}
		t.Fatalf("no agent %s", name)
		return wire.AgentInfo{}
	}
	capOf := func(c wire.Card, id string) wire.Capability {
		for _, k := range c.Capabilities {
			if k.ID == id {
				return k
			}
		}
		t.Fatalf("no capability %s", id)
		return wire.Capability{}
	}
	// The owner: both agents under the file default, the host without
	// its port and credentials; the agent.* capabilities agree.
	owner, body := describe(ts.ctl)
	if a := agent(owner, "codex"); a.Profile != "gateway" || a.Model != "gpt-6.1-sol" || a.Endpoint != "llm.internal" {
		t.Fatalf("owner codex %+v", a)
	}
	if a := agent(owner, "claude"); a.Profile != "gateway" || a.Model != "claude-sonnet-5" || a.Endpoint != "claude.internal" {
		t.Fatalf("owner claude %+v", a)
	}
	if k := capOf(owner, card.CapPrefix+"agent.claude"); k.Profile != "gateway" || k.Model != "claude-sonnet-5" || k.Endpoint != "claude.internal" {
		t.Fatalf("owner capability %+v", k)
	}
	if !strings.Contains(body, `"profile":"gateway","model":"gpt-6.1-sol","endpoint":"llm.internal"`) || strings.Contains(body, "user:pw") {
		t.Fatalf("owner body %s", body)
	}
	if err := card.Verify(owner, ts.pub); err != nil {
		t.Fatalf("owner card does not verify: %v", err)
	}
	// A peer: the same card without the three keys, anywhere; signed on
	// its own.
	peer, body := describe(ts.h)
	if strings.Contains(body, `"profile"`) || strings.Contains(body, `"endpoint"`) || len(peer.Agents) != 2 || peer.Sig == nil || peer.Sig.Value == owner.Sig.Value {
		t.Fatalf("peer body %s", body)
	}
	if err := card.Verify(peer, ts.pub); err != nil {
		t.Fatalf("peer card does not verify: %v", err)
	}
	// Cached: the same card again.
	if again, _ := describe(ts.h); again.Sig.Value != peer.Sig.Value {
		t.Fatal("the peer card is not cached")
	}
	// The machine default: an overlay profile for codex only. Codex runs
	// under it; claude, which it does not cover, under the file default.
	if err := os.WriteFile(filepath.Join(ts.home, agentDefaultFile), []byte(`{"profile":"fast"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ts.s.resign()
	owner, body = describe(ts.ctl)
	if a := agent(owner, "codex"); a.Profile != "fast" || a.Model != "m" || a.Endpoint != "" {
		t.Fatalf("owner codex under the machine default %+v", a)
	}
	if a := agent(owner, "claude"); a.Profile != "gateway" || a.Endpoint != "claude.internal" {
		t.Fatalf("owner claude under a codex-only machine default %+v", a)
	}
	if !strings.Contains(body, `"profile":"fast","model":"m","endpoint":null`) {
		t.Fatalf("owner body %s", body)
	}
	if k := capOf(owner, card.CapPrefix+"agent.codex"); k.Profile != "fast" || k.Model != "m" || k.Endpoint != "" {
		t.Fatalf("owner capability %+v", k)
	}
	if err := card.Verify(owner, ts.pub); err != nil {
		t.Fatalf("owner card does not verify: %v", err)
	}
	if peer, body = describe(ts.h); strings.Contains(body, `"profile"`) || !strings.Contains(body, `"model":"m"`) == false && strings.Contains(body, `"model":"m","`) {
		t.Fatalf("peer body under the machine default %s", body)
	}
	// No default at all: nulls on the owner's card.
	if err := os.Remove(filepath.Join(ts.home, agentDefaultFile)); err != nil {
		t.Fatal(err)
	}
	ts.s.opt.Config.Policy.Delegate.DefaultProfile = ""
	ts.s.resign()
	owner, body = describe(ts.ctl)
	if a := agent(owner, "codex"); a.Profile != "" || a.Model != "" || a.Endpoint != "" || !strings.Contains(body, `"name":"codex","version":"0.62.0","auth":"unknown","profile":null,"model":null,"endpoint":null`) {
		t.Fatalf("owner without a default %+v body %s", a, body)
	}
	if err := card.Verify(owner, ts.pub); err != nil {
		t.Fatalf("owner card does not verify: %v", err)
	}
}

// hello advertises the profile methods with reeve.delegate, by a daemon
// that has an agent; without one, none of them.
func TestHelloAdvertisesTheProfileMethods(t *testing.T) {
	fa := &fakeAdapter{name: "codex", status: agents.Status{Installed: true, Auth: agents.AuthReady}}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, ad := range []agents.Adapter{fa, nil} {
		store, err := jobs.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		reg := &agents.Registry{}
		if ad != nil {
			reg.Register(ad)
		}
		s := New(Options{
			Config: &config.Config{Node: config.Node{Name: "win11-pro"}}, Key: priv, Card: builtCard(time.Now().UTC()), Version: "0.0.0-test",
			Methods: testMethods, Capabilities: []string{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Jobs: store, Agents: reg,
		})
		_, resp := rpc(t, s.ControlHandler(), "", "reeve.hello", wire.HelloParams{ProtocolVersion: "1"}, nil)
		var hello wire.HelloResult
		if err := resultInto(t, resp, &hello); err != nil {
			t.Fatal(err)
		}
		for _, m := range []string{"reeve.delegate", "reeve.profile.list", "reeve.profile.set"} {
			if got := slices.Contains(hello.ServerInfo.Methods, m); got != (ad != nil) {
				t.Fatalf("agent %v: %s advertised %v", ad != nil, m, got)
			}
		}
	}
}

// An overlay that does not parse, or holds a profile the config's rules
// refuse, is an error naming the file at start; a daemon opened over it
// says so in its log and answers no profile method until it is fixed.
func TestProfileOverlayCorruptAtStart(t *testing.T) {
	for _, tc := range []struct{ name, body, has string }{
		{"not json", `{"profiles": [`, "profiles.json"},
		{"a wrong shape", `{"profiles": {"p": 5}}`, "profiles.json"},
		{"against the rules", `{"profiles": {"p": {"codex": {"extra": {"approval_policy": "never"}}}}}`, "would switch off Codex's own gate"},
	} {
		home := t.TempDir()
		path := filepath.Join(home, profilesFile)
		if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		st, err := OpenProfiles(home)
		if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), tc.has) || len(st.overlay()) != 0 {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var buf strings.Builder
		s := New(Options{
			Config: config.Default(), Key: nil, Card: builtCard(time.Now().UTC()), Methods: testMethods, Capabilities: []string{},
			Log: slog.New(slog.NewTextHandler(&buf, nil)), Home: home,
		})
		// The log quotes the path with JSON escaping (a backslash doubled on
		// Windows), so the file is looked for by name and the root by its
		// base.
		if log := buf.String(); !strings.Contains(log, profilesFile) || !strings.Contains(log, filepath.Base(home)) {
			t.Fatalf("%s: the daemon's log does not name the file: %s", tc.name, log)
		}
		_, resp := rpc(t, s.ControlHandler(), "", "reeve.profile.list", nil, nil)
		if e := wantError(t, resp, nil); e.Code != wire.CodeInternalError || e.Data.Reason != "internal_error" {
			t.Fatalf("%s: list answered %+v", tc.name, e)
		}
		_, resp = rpc(t, s.ControlHandler(), "", "reeve.profile.set", map[string]any{"name": "p", "spec": map[string]any{"codex": map[string]any{"model": "m"}}}, nil)
		if e := wantError(t, resp, nil); e.Code != wire.CodeInternalError {
			t.Fatalf("%s: set answered %+v", tc.name, e)
		}
	}
}
