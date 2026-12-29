package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// fakeRPCDaemon answers the reeve.* RPC over a control endpoint the way
// the daemon would, from a handler the test writes, and records every
// call. It stands in for the RPCs the daemon side of this milestone is
// landing in parallel (the profile RPCs), so the verbs are tested against
// the contract and not against an implementation.
type fakeRPCDaemon struct {
	mu    sync.Mutex
	calls []struct {
		Method string
		Params map[string]any
	}
	handle func(method string, params map[string]any) (any, *wire.Error)
	home   string
}

func startFakeRPCDaemon(t *testing.T, handle func(method string, params map[string]any) (any, *wire.Error)) *fakeRPCDaemon {
	t.Helper()
	home := t.TempDir()
	if runtime.GOOS != "windows" {
		var err error
		if home, err = os.MkdirTemp("/tmp", "reeve-cli-"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(home) })
	}
	ln, err := control.Listen(home)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRPCDaemon{handle: handle, home: home}
	srv := &http.Server{Handler: f}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return f
}

func (f *fakeRPCDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
}

func (f *fakeRPCDaemon) methods() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		out = append(out, c.Method)
	}
	return out
}

func (f *fakeRPCDaemon) last(method string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.calls) - 1; i >= 0; i-- {
		if f.calls[i].Method == method {
			return f.calls[i].Params
		}
	}
	return nil
}

// all is the params of every call of method, in the order they came.
func (f *fakeRPCDaemon) all(method string) []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []map[string]any
	for _, c := range f.calls {
		if c.Method == method {
			out = append(out, c.Params)
		}
	}
	return out
}

// gatewaySpec is the profile's sections as the wire carries them, from a
// JSON file or a YAML one.
var gatewaySpec = map[string]any{
	"codex": map[string]any{"model": "gpt-6.1-sol", "provider": map[string]any{"id": "gw", "base_url": "https://llm.internal", "env_key": "LLAM_KEY", "wire_api": "responses"}},
	"claude": map[string]any{
		"model": "claude-sonnet-5",
		"env":   map[string]any{"ANTHROPIC_BASE_URL": "https://llm.internal", "ANTHROPIC_AUTH_TOKEN_FROM": "LLAM_KEY"},
	},
}

var gatewayCard = wire.Card{Schema: wire.CardSchema, NodeID: "ed19:9c1a7f04", Name: "testbox", Agents: []wire.AgentInfo{
	{Name: "codex", Version: "0.62.0", Auth: "ok", Profile: "gateway", Model: "gpt-6.1-sol", Endpoint: "llm.internal"},
	{Name: "claude", Version: "2.1.4", Auth: "ok", Profile: "gateway", Model: "claude-sonnet-5", Endpoint: "llm.internal"},
	{Name: "gemini", Version: "1.0", Auth: "ok"},
}}

// `reeve profile list` prints one line per profile: the name, the origin,
// a * for the default, and each section's model and endpoint host; the
// target goes to the daemon as given.
func TestProfileListPrintsOneLinePerProfile(t *testing.T) {
	f := startFakeRPCDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		if method != "reeve.profile.list" {
			return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
		}
		return map[string]any{"profiles": []map[string]any{
			{"name": "gateway", "origin": "file", "default": true, "codex": gatewaySpec["codex"], "claude": gatewaySpec["claude"]},
			{"name": "fast", "origin": "set", "claude": map[string]any{"model": "claude-haiku-5"}},
		}}, nil
	})
	out, err := runRoot(t, "profile", "list", "--home", f.home, "--target", "mac-studio")
	if err != nil {
		t.Fatalf("profile list: %v", err)
	}
	lines := nonEmptyLines(out)
	if len(lines) != 2 {
		t.Fatalf("%d lines, want 2:\n%s", len(lines), out)
	}
	for _, want := range []string{"* gateway", "file", "codex gpt-6.1-sol @ llm.internal", "claude claude-sonnet-5 @ llm.internal"} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("missing %q in %q", want, lines[0])
		}
	}
	for _, want := range []string{"fast", "set", "claude claude-haiku-5"} {
		if !strings.Contains(lines[1], want) {
			t.Errorf("missing %q in %q", want, lines[1])
		}
	}
	if strings.HasPrefix(lines[1], "*") {
		t.Errorf("a profile that is not the default is starred: %q", lines[1])
	}
	if strings.Contains(out, "LLAM_KEY") || strings.Contains(out, "env_key") {
		t.Errorf("the list names secrets: %q", out)
	}
	if p := f.last("reeve.profile.list"); p["target"] != "mac-studio" {
		t.Fatalf("target %v", p)
	}
	// Without a target the daemon is asked for this node, and a daemon
	// error is the verb's error.
	f2 := startFakeRPCDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		if method != "reeve.profile.list" || params["target"] != nil {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
		}
		return map[string]any{"profiles": []any{}}, nil
	})
	if out, err = runRoot(t, "profile", "list", "--home", f2.home); err != nil || out != "" {
		t.Fatalf("no profiles: %q %v", out, err)
	}
	f3 := startFakeRPCDaemon(t, func(string, map[string]any) (any, *wire.Error) {
		return nil, wire.NewError(wire.CodeTargetUnavailable, "target_unavailable", `unknown target "nowhere"`)
	})
	if _, err = runRoot(t, "profile", "list", "--home", f3.home, "--target", "nowhere"); err == nil || !strings.Contains(err.Error(), `unknown target "nowhere"`) {
		t.Fatalf("an unknown target: %v", err)
	}
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

// `reeve profile set NAME FILE` reads a JSON or a YAML object, sends it
// as the spec, prints `profile NAME set` and the card's line for each
// agent the profile covers; a file with a literal under a secret-looking
// key is refused before anything is sent, naming the key and never the
// value.
func TestProfileSetReadsJSONOrYAMLAndRefusesASecret(t *testing.T) {
	const value = "sk-live-9f3aQWERTYUiop"
	f := startFakeRPCDaemon(t, func(method string, params map[string]any) (any, *wire.Error) {
		if method != "reeve.profile.set" || params["name"] != "gateway" || !reflect.DeepEqual(params["spec"], gatewaySpec) {
			return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
		}
		return gatewayCard, nil
	})
	dir := t.TempDir()
	jsonFile := filepath.Join(dir, "gateway.json")
	yamlFile := filepath.Join(dir, "gateway.yaml")
	if err := os.WriteFile(jsonFile, []byte(`{"codex":{"model":"gpt-6.1-sol","provider":{"id":"gw","base_url":"https://llm.internal","env_key":"LLAM_KEY","wire_api":"responses"}},"claude":{"model":"claude-sonnet-5","env":{"ANTHROPIC_BASE_URL":"https://llm.internal","ANTHROPIC_AUTH_TOKEN_FROM":"LLAM_KEY"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	yamlText := "codex:\n  model: gpt-6.1-sol\n  provider:\n    id: gw\n    base_url: https://llm.internal\n    env_key: LLAM_KEY\n    wire_api: responses\nclaude:\n  model: claude-sonnet-5\n  env:\n    ANTHROPIC_BASE_URL: https://llm.internal\n    ANTHROPIC_AUTH_TOKEN_FROM: LLAM_KEY\n"
	if err := os.WriteFile(yamlFile, []byte(yamlText), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{jsonFile, yamlFile} {
		out, err := runRoot(t, "profile", "set", "gateway", file, "--home", f.home)
		if err != nil {
			t.Fatalf("profile set %s: %v", filepath.Ext(file), err)
		}
		lines := nonEmptyLines(out)
		if len(lines) != 3 || lines[0] != "profile gateway set" {
			t.Fatalf("%d lines, want the set line and two agents:\n%s", len(lines), out)
		}
		for _, want := range []string{"codex  profile gateway  model gpt-6.1-sol  endpoint llm.internal", "claude  profile gateway  model claude-sonnet-5  endpoint llm.internal"} {
			if !containsLine(lines, want) {
				t.Errorf("missing %q in:\n%s", want, out)
			}
		}
		if strings.Contains(out, "gemini") {
			t.Errorf("an agent the profile does not cover is printed: %q", out)
		}
	}
	// The secret: refused with the proxy's rule, by name, before the
	// daemon is asked; the value is in neither the output nor the error.
	secretFile := filepath.Join(dir, "secret.json")
	if err := os.WriteFile(secretFile, []byte(`{"claude":{"env":{"ANTHROPIC_AUTH_TOKEN":"`+value+`"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	before := len(f.methods())
	out, err := runRoot(t, "profile", "set", "gateway", secretFile, "--home", f.home)
	if err == nil || !strings.Contains(err.Error(), "claude.env.ANTHROPIC_AUTH_TOKEN") || !strings.Contains(err.Error(), "profiles name secrets (ANTHROPIC_AUTH_TOKEN_FROM)") || !strings.Contains(err.Error(), "`reeve secret set`") {
		t.Fatalf("a literal secret was not refused with the rule: %v", err)
	}
	if strings.Contains(err.Error()+out, value) {
		t.Fatal("the value is in the error or the output")
	}
	if len(f.methods()) != before {
		t.Fatalf("a refused spec reached the daemon: %v", f.methods()[before:])
	}
	// A YAML file with the same literal is refused the same way.
	secretYAML := filepath.Join(dir, "secret.yaml")
	if err := os.WriteFile(secretYAML, []byte("claude:\n  env:\n    ANTHROPIC_API_KEY: "+value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = runRoot(t, "profile", "set", "gateway", secretYAML, "--home", f.home); err == nil || !strings.Contains(err.Error(), "claude.env.ANTHROPIC_API_KEY") || strings.Contains(err.Error(), value) {
		t.Fatalf("a YAML literal secret: %v", err)
	}
	if len(f.methods()) != before {
		t.Fatalf("a refused YAML spec reached the daemon: %v", f.methods()[before:])
	}
	// A file that is not an object, a missing file, and a daemon's refusal.
	notObject := filepath.Join(dir, "list.json")
	if err := os.WriteFile(notObject, []byte(`["codex"]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = runRoot(t, "profile", "set", "gateway", notObject, "--home", f.home); err == nil {
		t.Fatal("an array was accepted as a spec")
	}
	if _, err = runRoot(t, "profile", "set", "gateway", filepath.Join(dir, "missing.json"), "--home", f.home); err == nil {
		t.Fatal("a missing file was accepted")
	}
	f2 := startFakeRPCDaemon(t, func(string, map[string]any) (any, *wire.Error) {
		return nil, wire.NewError(wire.CodePolicyDenied, "policy_denied", "policy denied: policy.configure")
	})
	if _, err = runRoot(t, "profile", "set", "gateway", jsonFile, "--home", f2.home); err == nil || !strings.Contains(err.Error(), "policy denied: policy.configure") {
		t.Fatalf("the daemon's refusal: %v", err)
	}
}

func containsLine(lines []string, want string) bool {
	for _, l := range lines {
		if strings.Contains(l, want) {
			return true
		}
	}
	return false
}

// Without a daemon the verbs name it, with the way out.
func TestProfileVerbsWithoutADaemon(t *testing.T) {
	home := t.TempDir()
	if runtime.GOOS != "windows" {
		var err error
		if home, err = os.MkdirTemp("/tmp", "reeve-nodaemon-"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(home) })
	}
	for _, args := range [][]string{
		{"profile", "list", "--home", home},
		{"profile", "set", "gateway", "x.json", "--home", home},
		{"agent", "configure", "gateway", "--home", home},
	} {
		if args[0] == "profile" && args[1] == "set" {
			// The file is read first and passes the rule, so the daemon
			// is asked and found missing.
			if err := os.WriteFile(filepath.Join(home, "x.json"), []byte(`{"codex":{"model":"m"}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			args[3] = filepath.Join(home, "x.json")
		}
		_, err := runRoot(t, args...)
		if err == nil || !strings.Contains(err.Error(), "no daemon is serving") {
			t.Errorf("%v: %v", args, err)
		}
	}
}
