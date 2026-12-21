package daemon

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// The bug this file pins: a node whose codex talks to a third-party
// provider was reported as needing a ChatGPT login, because the only
// credential Detect read was the vendor's login. The credential of an
// agent is whatever a delegate run would use — the vendor's login, a
// provider's key or an API key in the environment — so Detect runs in the
// environment a delegate run would get, and doctor, agent.login and the
// card speak of the provider's key when that is the way in.
//
// keyAdapter stands for an adapter that reads its credential from a
// variable it names, as both real ones do, and answers Detect from the
// environment it was detected in.
type keyAdapter struct {
	fakeAdapter
	mu   sync.Mutex
	seen agents.Env
}

func (k *keyAdapter) Keys(agents.Env) []string { return []string{"PROBE_KEY"} }

func (k *keyAdapter) Detect(_ context.Context, env agents.Env) (agents.Status, error) {
	k.mu.Lock()
	k.seen = env
	k.mu.Unlock()
	st := agents.Status{Installed: true, Version: "1.0.0", Auth: agents.AuthSecretMissing, Provider: "third", EnvKey: "PROBE_KEY", Detail: "provider third reads its key from PROBE_KEY"}
	if env["PROBE_KEY"] != "" {
		st.Auth, st.Detail = agents.AuthReady, "provider third; its key is in PROBE_KEY"
	}
	return st, nil
}

func (k *keyAdapter) saw(key string) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.seen[key]
}

// Detect runs in the environment a delegate run would get: the daemon's
// own, a profile's compiled env, and the held secrets named as the agent
// reads its credential. Nothing else in the store flows.
func TestDetectRunsInADelegatesEnvironment(t *testing.T) {
	t.Setenv("PROBE_KEY", "")
	ts := newDelegateServer(t, identity.Chain{}, delegateRules(), nil, nil)
	k := &keyAdapter{fakeAdapter: fakeAdapter{name: agentCodex}}
	register(ts, k)

	// Nothing held: the key is missing, and the daemon's own environment
	// is what Detect saw.
	st, ok := ts.s.detectStatus(context.Background(), agentCodex)
	if !ok || st.Auth != agents.AuthSecretMissing {
		t.Fatalf("nothing held: %+v %v", st, ok)
	}
	if k.saw("PATH") != os.Getenv("PATH") {
		t.Fatalf("Detect did not run in the daemon's environment")
	}

	// A held secret under the variable's name is passed without a profile
	// naming it, and no other secret is.
	ts.s.opt.Secrets = memSecrets{"PROBE_KEY": "held", "UNRELATED": "no"}
	st, _ = ts.s.detectStatus(context.Background(), agentCodex)
	if st.Auth != agents.AuthReady || k.saw("PROBE_KEY") != "held" || k.saw("UNRELATED") != "" {
		t.Fatalf("held secret: %+v saw %q unrelated %q", st, k.saw("PROBE_KEY"), k.saw("UNRELATED"))
	}

	// The daemon's own environment wins over the store.
	t.Setenv("PROBE_KEY", "from-the-shell")
	if st, _ = ts.s.detectStatus(context.Background(), agentCodex); st.Auth != agents.AuthReady || k.saw("PROBE_KEY") != "from-the-shell" {
		t.Fatalf("shell value: %+v saw %q", st, k.saw("PROBE_KEY"))
	}
	t.Setenv("PROBE_KEY", "")

	// A profile that names the provider's key compiles into the same
	// environment, so a delegate with that profile and a delegate without
	// one are judged alike.
	ts.s.opt.Config.AgentProfiles = map[string]config.Profile{
		"zai": {Codex: &config.CodexProfile{Provider: &config.Provider{ID: "third", BaseURL: "https://example.test/v1", EnvKey: "PROBE_KEY"}}},
	}
	ts.s.opt.Secrets = memSecrets{"PROBE_KEY": "by-profile"}
	if st, _ = ts.s.detectStatus(context.Background(), agentCodex); st.Auth != agents.AuthReady || k.saw("PROBE_KEY") != "by-profile" {
		t.Fatalf("profile's key: %+v saw %q", st, k.saw("PROBE_KEY"))
	}

	// A profile naming a secret this target does not hold is its own
	// finding (doctor's secret-missing); Detect still runs, without it.
	ts.s.opt.Secrets = memSecrets{}
	ts.s.opt.Config.AgentProfiles = map[string]config.Profile{
		"zai": {Codex: &config.CodexProfile{Provider: &config.Provider{ID: "third", BaseURL: "https://example.test/v1", EnvKey: "GONE"}}},
	}
	if st, ok = ts.s.detectStatus(context.Background(), agentCodex); !ok || st.Auth != agents.AuthSecretMissing || k.saw("GONE") != "" {
		t.Fatalf("profile without its secret: %+v %v saw %q", st, ok, k.saw("GONE"))
	}
}

// A delegate run gets the held secret the agent reads, as Detect saw it;
// without it, the job ends before a turn with the key's name in a log
// line, as a missing login does.
func TestADelegateRunCarriesTheHeldSecretTheAgentReads(t *testing.T) {
	t.Setenv("PROBE_KEY", "")
	rules := delegateRules()
	rules.DelegateAllow = []string{agentCodex}
	var got agents.Session
	k := &keyAdapter{fakeAdapter: fakeAdapter{name: agentCodex}}
	k.script = func(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Result, error) {
		got = s
		return agents.Result{SessionID: "s-1", Message: "done"}, nil
	}
	ts := newDelegateServer(t, identity.Chain{}, rules, k, nil)
	ts.s.opt.Secrets = memSecrets{"PROBE_KEY": "held"}
	j := delegateRPC(t, ts.ctl, map[string]any{"task": "x", "agent": agentCodex})
	if j = waitTerminal(t, ts, j.JobID); j.State != wire.JobCompleted {
		t.Fatalf("with the held secret: %s %+v", j.State, j.Result)
	}
	if got.Env["PROBE_KEY"] != "held" {
		t.Fatalf("the run's environment lacks the held secret: %v", got.Env)
	}

	bare := newDelegateServer(t, identity.Chain{}, rules, &keyAdapter{fakeAdapter: fakeAdapter{name: agentCodex}}, nil)
	j = delegateRPC(t, bare.ctl, map[string]any{"task": "x", "agent": agentCodex})
	if j = waitTerminal(t, bare, j.JobID); j.State != wire.JobFailed {
		t.Fatalf("without the key: %s", j.State)
	}
	evs := events(t, bare, j.JobID)
	if ps := decodePhase(t, terminalPhase(t, evs)); ps.Phase != wire.JobFailed || ps.Reason != reasonAuth {
		t.Fatalf("terminal phase %+v", ps)
	}
	named := false
	for _, e := range evs {
		if e.Kind == wire.EvLogLine && strings.Contains(string(e.Payload), "PROBE_KEY") {
			named = true
		}
	}
	if !named {
		t.Fatalf("no log line names the key: %+v", evs)
	}
}

// doctor names a missing provider key as that — not a login — and the fix
// is the one command that supplies it.
func TestDoctorNamesAMissingProviderKey(t *testing.T) {
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	register(ts, &probeAdapter{name: agentCodex, st: agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthSecretMissing, Provider: "zai", EnvKey: "ZAI_API_KEY", Detail: "provider zai reads its key from ZAI_API_KEY"}})
	r, e := doctor(t, ts, false, map[string]any{"target": "win11-pro"})
	if e != nil {
		t.Fatal(e)
	}
	var found []Finding
	for _, f := range r.Findings {
		if f.Subject == "agent.codex" {
			found = append(found, f)
		}
	}
	if len(found) != 1 || found[0].State != stateSecretMissing || found[0].Fix != "reeve secret set ZAI_API_KEY, or put ZAI_API_KEY in the daemon's environment: codex's provider zai reads its key from it, and needs no ChatGPT login" {
		t.Fatalf("findings for agent.codex: %+v", found)
	}
	// Ready over a third-party provider: nothing to fix, no finding.
	register(ts, &probeAdapter{name: agentCodex, st: agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthReady, Provider: "zai", EnvKey: "ZAI_API_KEY"}})
	r, _ = doctor(t, ts, false, map[string]any{"target": "win11-pro"})
	for _, f := range r.Findings {
		if f.Subject == "agent.codex" {
			t.Fatalf("a ready provider is a finding: %+v", f)
		}
	}
}

// agent.login is refused on a node whose codex talks to a third-party
// provider: the login is not its credential, and running it there met a
// 403 from auth.openai.com. The refusal names the provider; with the key
// missing it names the key instead.
func TestAgentLoginIsRefusedForAThirdPartyProvider(t *testing.T) {
	fr := &fakeRunner{result: exec.Result{ExitCode: 0}}
	ready := &probeAdapter{name: agentCodex, st: agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthReady, Provider: "zai", EnvKey: "ZAI_API_KEY"}}
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), fr.run, time.Minute)
	register(ts, ready)
	_, e := loginRPC(t, ts, false, map[string]any{"agent": agentCodex})
	if e == nil || e.Code != wire.CodeInvalidParams || e.Data.Detail != "agent" || !strings.Contains(e.Message, "provider zai") || !strings.Contains(e.Message, "no ChatGPT login") {
		t.Fatalf("third-party provider: %+v", e)
	}
	if fr.calls != 0 {
		t.Fatalf("the vendor's login ran %d time(s)", fr.calls)
	}

	missing := &probeAdapter{name: agentCodex, st: agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthSecretMissing, Provider: "zai", EnvKey: "ZAI_API_KEY", Detail: "provider zai reads its key from ZAI_API_KEY, which the environment does not have; reeve secret set ZAI_API_KEY, or the variable in the daemon's environment"}}
	register(ts, missing)
	_, e = loginRPC(t, ts, false, map[string]any{"agent": agentCodex})
	if e == nil || e.Code != wire.CodeInvalidParams || !strings.Contains(e.Message, "reeve secret set ZAI_API_KEY") || !strings.Contains(e.Message, "provider zai") {
		t.Fatalf("provider without its key: %+v", e)
	}
	if fr.calls != 0 {
		t.Fatalf("the vendor's login ran %d time(s)", fr.calls)
	}
}

// A device login the vendor refuses by region ends with that reason and
// the ways that need no login, not as a failed login.
func TestAgentLoginNamesARegionRefusal(t *testing.T) {
	r := &scriptRunner{lines: []string{"device code request failed with status 403 Forbidden"}, code: 1}
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), r.run, time.Minute)
	register(ts, &probeAdapter{name: agentCodex, st: agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthLoginRequired, Provider: "openai"}})
	j, e := loginRPC(t, ts, false, map[string]any{"agent": agentCodex})
	if e != nil {
		t.Fatal(e)
	}
	j = waitTerminal(t, ts, j.JobID)
	evs := events(t, ts, j.JobID)
	ps := decodePhase(t, terminalPhase(t, evs))
	if j.State != wire.JobFailed || ps.Reason != reasonRegionBlocked {
		t.Fatalf("state %s phase %+v", j.State, ps)
	}
	if j.Result == nil || !strings.Contains(j.Result.FinalMessage, "403 Forbidden") || !strings.Contains(j.Result.FinalMessage, "network or region") || !strings.Contains(j.Result.FinalMessage, "model_provider") {
		t.Fatalf("text %+v", j.Result)
	}
}

// The card's agents[] says who the agent talks to, and a missing key reads
// as expired there: the credential is not usable, which is what a placer
// needs to know.
func TestTheCardCarriesTheProvider(t *testing.T) {
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	register(ts, &probeAdapter{name: agentCodex, st: agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthReady, Provider: "zai", EnvKey: "ZAI_API_KEY"}})
	ts.s.reprobe(agentCodex)
	var entry *wire.AgentInfo
	for i, a := range ts.s.Card().Agents {
		if a.Name == agentCodex {
			entry = &ts.s.Card().Agents[i]
		}
	}
	if entry == nil || entry.Auth != card.AuthOK || entry.Provider != "zai" {
		t.Fatalf("card entry %+v", entry)
	}
	b, err := entry.MarshalJSON()
	if err != nil || !strings.Contains(string(b), `"provider":"zai"`) {
		t.Fatalf("json %s %v", b, err)
	}
	register(ts, &probeAdapter{name: agentCodex, st: agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthSecretMissing, Provider: "zai", EnvKey: "ZAI_API_KEY"}})
	ts.s.reprobe(agentCodex)
	for _, a := range ts.s.Card().Agents {
		if a.Name == agentCodex && a.Auth != card.AuthExpired {
			t.Fatalf("a missing key on the card: %+v", a)
		}
	}
}

// The refusal, by branch: a missing key names the key; a configuration the
// vendor refuses is named so, since a login stores nothing the owner
// configured; a credential that is not the login, when the adapter said
// which, names it; an adapter that only said ready (an ACP agent), a login
// the agent needs, or an unknown keeps the job.
func TestAgentNeedsNoLoginByBranch(t *testing.T) {
	cases := []struct {
		st     agents.Status
		want   string
		refuse bool
	}{
		{agents.Status{Auth: agents.AuthSecretMissing, Provider: "zai", EnvKey: "ZAI_API_KEY", Detail: "provider zai reads its key from ZAI_API_KEY"}, "codex needs ZAI_API_KEY, not a login: provider zai reads its key from ZAI_API_KEY", true},
		{agents.Status{Auth: agents.AuthConfigRefused, Provider: "zai", Detail: "Error loading configuration: `wire_api = \"chat\"` is no longer supported."}, "codex cannot run as configured, and a login does not change that: Error loading configuration: `wire_api = \"chat\"` is no longer supported.", true},
		{agents.Status{Auth: agents.AuthReady, Provider: "zai", EnvKey: "ZAI_API_KEY"}, "codex talks to provider zai, which needs no ChatGPT login; a delegate runs as it is", true},
		{agents.Status{Auth: agents.AuthReady, EnvKey: "OPENAI_API_KEY"}, "codex talks to a credential in the environment, which needs no ChatGPT login; a delegate runs as it is", true},
		{agents.Status{Auth: agents.AuthReady, Provider: "bedrock"}, "claude talks to provider bedrock, which needs no Claude login; a delegate runs as it is", true},
		{agents.Status{Auth: agents.AuthReady, ViaLogin: true, Provider: "openai"}, "", false},
		{agents.Status{Auth: agents.AuthReady}, "", false},
		{agents.Status{Auth: agents.AuthLoginRequired}, "", false},
		{agents.Status{Auth: agents.AuthUnknown}, "", false},
	}
	for i, c := range cases {
		agent := agentCodex
		if c.st.Provider == "bedrock" {
			agent = agentClaude
		}
		if got, refuse := agentNeedsNoLogin(agent, c.st); refuse != c.refuse || got != c.want {
			t.Errorf("%d: got %q %v, want %q %v", i, got, refuse, c.want, c.refuse)
		}
	}
}

// The re-probe after a login or an install detects in the same
// environment, so a key held under the agent's name puts ok on the card.
func TestReprobeDetectsInADelegatesEnvironment(t *testing.T) {
	t.Setenv("PROBE_KEY", "")
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	register(ts, &keyAdapter{fakeAdapter: fakeAdapter{name: agentCodex}})
	ts.s.opt.Secrets = memSecrets{"PROBE_KEY": "held"}
	ts.s.reprobe(agentCodex)
	for _, a := range ts.s.Card().Agents {
		if a.Name == agentCodex && (a.Auth != card.AuthOK || a.Provider != "third") {
			t.Fatalf("after the re-probe: %+v", a)
		}
	}
	found := false
	for _, a := range ts.s.Card().Agents {
		if a.Name == agentCodex {
			found = true
		}
	}
	if !found {
		t.Fatalf("the card lacks the agent: %+v", ts.s.Card().Agents)
	}
}

// A node whose codex refuses its own config.toml — one line the vendor no
// longer takes, a provider it cannot find — would run a delegate on the
// vendor's defaults, not the owner's provider. Doctor names the refusal in
// the vendor's words, a delegate ends before a turn with the agent's
// reason and not auth_required, agent.login is refused (a login changes
// nothing the owner configured), and the card says the agent is not
// usable.
func TestAConfigTheVendorRefusesIsNamedAsThat(t *testing.T) {
	vendor := "Error loading configuration: C:\\Users\\o\\.codex\\config.toml:10:12: `wire_api = \"chat\"` is no longer supported. How to fix: set `wire_api = \"responses\"` in your provider config."
	refused := &probeAdapter{name: agentCodex, st: agents.Status{Installed: true, Version: "0.179.0", Auth: agents.AuthConfigRefused, Provider: "zai", Detail: vendor}}

	fr := &fakeRunner{result: exec.Result{ExitCode: 0}}
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), fr.run, time.Minute)
	register(ts, refused)
	r, e := doctor(t, ts, false, map[string]any{"target": "win11-pro"})
	if e != nil {
		t.Fatal(e)
	}
	var found []Finding
	for _, f := range r.Findings {
		if f.Subject == "agent.codex" {
			found = append(found, f)
		}
	}
	if len(found) != 1 || found[0].State != "config-refused" || found[0].Fix != vendor {
		t.Fatalf("findings for agent.codex: %+v", found)
	}
	_, e = loginRPC(t, ts, false, map[string]any{"agent": agentCodex})
	if e == nil || e.Code != wire.CodeInvalidParams || !strings.Contains(e.Message, "cannot run as configured") || !strings.Contains(e.Message, "wire_api") {
		t.Fatalf("agent.login over a refused config: %+v", e)
	}
	if fr.calls != 0 {
		t.Fatalf("the vendor's login ran %d time(s)", fr.calls)
	}

	rules := delegateRules()
	rules.DelegateAllow = []string{agentCodex}
	dts := newDelegateServer(t, identity.Chain{}, rules, refused, nil)
	j := delegateRPC(t, dts.ctl, map[string]any{"task": "x", "agent": agentCodex})
	if j = waitTerminal(t, dts, j.JobID); j.State != wire.JobFailed {
		t.Fatalf("over a refused config: %s", j.State)
	}
	evs := events(t, dts, j.JobID)
	if ps := decodePhase(t, terminalPhase(t, evs)); ps.Phase != wire.JobFailed || ps.Reason != reasonAgent {
		t.Fatalf("terminal phase %+v", ps)
	}
	named := false
	for _, e := range evs {
		// The line is JSON on the wire; its words are what to look for.
		if e.Kind == wire.EvLogLine && strings.Contains(string(e.Payload), "cannot run as configured") && strings.Contains(string(e.Payload), "How to fix") {
			named = true
		}
	}
	if !named {
		t.Fatalf("no log line carries the vendor's text: %+v", evs)
	}
	if card.AuthOf(agents.AuthConfigRefused) != card.AuthExpired {
		t.Fatalf("the card reads a refused config as %q", card.AuthOf(agents.AuthConfigRefused))
	}
}
