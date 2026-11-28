package daemon

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// doctor is reeve.doctor as a client reads it.
func doctor(t *testing.T, ts execSrv, network bool, params map[string]any) (DoctorResult, *wire.Error) {
	t.Helper()
	h := ts.ctl
	if network {
		h = ts.h
	}
	_, resp := rpc(t, h, "", methodDoctor, params, nil)
	if resp.Error != nil {
		return DoctorResult{}, resp.Error
	}
	var r DoctorResult
	if err := json.Unmarshal(okResult(t, resp), &r); err != nil {
		t.Fatal(err)
	}
	return r, nil
}

// gatewayConfig is the profile of PROTOCOL section 8.6 with its endpoints,
// each an http host:port (port 80 by default): the codex provider on dead,
// the claude base URL on live, and a secret the target does not hold.
func gatewayConfig(c *config.Config, dead, live string) {
	c.AgentProfiles = map[string]config.Profile{
		"gateway": {
			Codex:  &config.CodexProfile{Model: "gpt-6.1-sol", Provider: &config.Provider{ID: "gw", BaseURL: "http://" + dead + "/v1", EnvKey: "LLAM_KEY", WireAPI: "responses"}},
			Claude: &config.ClaudeProfile{Model: "claude-sonnet-5", Env: map[string]string{"ANTHROPIC_BASE_URL": "http://" + live, "ANTHROPIC_AUTH_TOKEN_FROM": "LLAM_KEY"}},
		},
	}
}

// hostPort is a test server's host:port.
func hostPort(s *httptest.Server) string { return strings.TrimPrefix(s.URL, "http://") }

// Every finding with its exact fix, sorted by subject: codex missing with
// the platform's installer and reeve setup, claude needing a login with
// the vendor's command, plaintext on a non-loopback listen with the key,
// a profile endpoint that does not answer with the host:port, and a named
// secret not set with the command that sets it. A reachable endpoint and
// a held secret say nothing.
func TestDoctorReportsEveryFindingWithItsFix(t *testing.T) {
	live := httptest.NewServer(nil)
	defer live.Close()
	dead := closedPort(t)
	// The network face resolves a paired principal; the control face is
	// the owner's whatever the resolver says.
	ts := newAssistServer(t, pairResolver{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	platform(t, "darwin", "brew")
	register(ts,
		&probeAdapter{name: agentCodex, st: agents.Status{Auth: agents.AuthUnknown, Detail: "codex: not found"}},
		&probeAdapter{name: agentClaude, st: agents.Status{Installed: true, Version: "2.1.4", Auth: agents.AuthLoginRequired}},
	)
	gatewayConfig(ts.s.opt.Config, dead, hostPort(live))
	ts.s.opt.Secrets = memSecrets{}
	ts.s.opt.Config.Listen, ts.s.opt.Config.Network = "0.0.0.0:4747", config.Network{TLS: config.TLSOff}
	ts.s.opt.Config.Policy.Repos.Allow = []string{"home://"}
	r, e := doctor(t, ts, false, map[string]any{"target": "win11-pro"})
	if e != nil {
		t.Fatal(e)
	}
	want := []Finding{
		{Subject: "agent.claude", State: "auth-expired", Fix: "claude auth login on this machine if it has a browser; else claude setup-token on a machine with a browser, then CLAUDE_CODE_OAUTH_TOKEN_FROM in a profile's claude.env (reeve secret set); reeve agent login claude says why it cannot run here"},
		{Subject: "agent.codex", State: "missing", Fix: "brew install --cask codex, or: reeve setup codex"},
		{Subject: "network.tls", State: "plaintext", Fix: "network.tls: auto (the listener is not loopback and speaks plaintext; or network.trusted: true on a network that already encrypts)"},
		{Subject: "profile.gateway", State: "endpoint-unreachable"},
		{Subject: "profile.gateway", State: "secret-missing", Fix: "reeve secret set LLAM_KEY"},
	}
	if len(r.Findings) != len(want) {
		t.Fatalf("findings %+v", r.Findings)
	}
	for i, w := range want {
		if r.Findings[i].Subject != w.Subject || r.Findings[i].State != w.State {
			t.Fatalf("finding %d %+v, want %+v", i, r.Findings[i], w)
		}
		if w.Fix != "" && r.Findings[i].Fix != w.Fix {
			t.Fatalf("finding %d fix %q, want %q", i, r.Findings[i].Fix, w.Fix)
		}
	}
	// The endpoint finding names the host:port that did not answer, and
	// only the dead one: the live claude endpoint is a 200 server.
	if f := r.Findings[3]; !strings.HasPrefix(f.Fix, dead+" does not answer: ") {
		t.Fatalf("endpoint fix %q", f.Fix)
	}
	// The fix is the vendor's line on another platform too.
	platform(t, "windows", "winget")
	r, _ = doctor(t, ts, false, nil)
	if r.Findings[1].Fix != "winget install -e --id OpenAI.Codex, or: reeve setup codex" {
		t.Fatalf("windows fix %q", r.Findings[1].Fix)
	}
	// The secret, once set, is no finding; the endpoint, once trusted or
	// TLS, is none either.
	ts.s.opt.Secrets = memSecrets{"LLAM_KEY": "x"}
	ts.s.opt.Config.Network = config.Network{TLS: config.TLSAuto, Trusted: false}
	r, _ = doctor(t, ts, false, nil)
	if len(r.Findings) != 3 || r.Findings[2].Subject != "profile.gateway" {
		t.Fatalf("findings %+v", r.Findings)
	}
	// A paired principal reads the findings as it reads a card.
	if _, e := doctor(t, ts, true, nil); e != nil {
		t.Fatalf("paired: %+v", e)
	}
}

// Nothing wrong: an empty list, never null.
func TestDoctorIsCleanWhenNothingIsWrong(t *testing.T) {
	live := httptest.NewServer(nil)
	defer live.Close()
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	register(ts,
		&probeAdapter{name: agentCodex, st: agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthReady}},
		&probeAdapter{name: agentClaude, st: agents.Status{Installed: true, Version: "2.1.4", Auth: agents.AuthReady}},
	)
	gatewayConfig(ts.s.opt.Config, hostPort(live), hostPort(live))
	ts.s.opt.Config.Policy.Repos.Allow = []string{"home://"}
	ts.s.opt.Secrets = memSecrets{"LLAM_KEY": "x"}
	_, resp := rpc(t, ts.ctl, "", methodDoctor, nil, nil)
	if body := resp.Result; body == nil {
		t.Fatal("no result")
	} else if !strings.Contains(string(okResult(t, resp)), `"findings":[]`) {
		t.Fatalf("findings %s", okResult(t, resp))
	}
}

// A file that allows no root refuses every exec plan; the finding names
// the key, and goes away once a root is allowed.
func TestDoctorNamesEmptyRoots(t *testing.T) {
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	register(ts, &probeAdapter{name: agentCodex, st: agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthReady}})
	r, _ := doctor(t, ts, false, nil)
	var f *Finding
	for i := range r.Findings {
		if r.Findings[i].Subject == subjectRepos {
			f = &r.Findings[i]
		}
	}
	if f == nil || f.State != stateEmpty || !strings.Contains(f.Fix, "repos: { allow: [home://] }") {
		t.Fatalf("roots finding %+v (all: %+v)", f, r.Findings)
	}
	ts.s.opt.Config.Policy.Repos.Allow = []string{"home://src"}
	r, _ = doctor(t, ts, false, nil)
	for _, x := range r.Findings {
		if x.Subject == subjectRepos {
			t.Fatalf("still a finding with a root: %+v", x)
		}
	}
}

// The target rule and the gate: another node is invalid_params target, a
// stranger is principal_unknown, the owner and a paired principal pass.
func TestDoctorTargetAndGate(t *testing.T) {
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	stranger := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	stranger.s.opt.Resolver = identity.Chain{}
	_, e := doctor(t, ts, false, map[string]any{"target": "mac-studio"})
	if e == nil || e.Code != wire.CodeInvalidParams || e.Data.Detail != "target" {
		t.Fatalf("other target: %+v", e)
	}
	_, resp := rpc(t, stranger.h, "", methodDoctor, nil, nil)
	if e := wantError(t, resp, nil); e.Code != wire.CodePrincipalUnknown {
		t.Fatalf("stranger: %+v", e)
	}
	// Without a job store doctor is still answered.
	bare := newServerWith(t, identity.Chain{})
	_, resp = rpc(t, bare.ctl, "", methodDoctor, nil, nil)
	if resp.Error != nil {
		t.Fatalf("no store: %+v", resp.Error)
	}
}
