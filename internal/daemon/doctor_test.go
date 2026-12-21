package daemon

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/upgrade/upgradetest"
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
		{Subject: "agent.claude", State: "auth-expired", Fix: "claude auth login on this machine if it has a browser; else claude setup-token on a machine with a browser, then reeve secret set CLAUDE_CODE_OAUTH_TOKEN (or CLAUDE_CODE_OAUTH_TOKEN_FROM in a profile's claude.env); or, for an API key or a gateway, reeve secret set ANTHROPIC_API_KEY, or ANTHROPIC_AUTH_TOKEN with ANTHROPIC_BASE_URL in a profile's claude.env; reeve agent login claude says why it cannot run here"},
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
	// The fix is the vendor's line on another platform too, and on
	// Windows the listener others reach brings the firewall row with it.
	platform(t, "windows", "winget")
	r, _ = doctor(t, ts, false, nil)
	if r.Findings[1].Fix != "winget install -e --id OpenAI.Codex, or: reeve setup codex" {
		t.Fatalf("windows fix %q", r.Findings[1].Fix)
	}
	if f := r.Findings[2]; f.Subject != "firewall" || f.State != "unknown" || !strings.Contains(f.Fix, "this program on tcp/4747") {
		t.Fatalf("the firewall row: %+v", f)
	}
	platform(t, "darwin", "brew")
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

// An agent whose binary is there but too old for the adapter is
// unsupported, with the adapter's reason as the fix and the vendor's
// installer after it — never "missing", which would send the owner to
// install what is installed. An agent newer than the adapter's verified
// version is unverified, with the note as the fix; a delegate runs either
// way, and the adapters read strictly.
func TestDoctorNamesAnAgentsRealReason(t *testing.T) {
	ts := newAssistServer(t, pairResolver{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	platform(t, "darwin", "brew")
	old := "codex-cli 0.140.1 is older than the app-server protocol the adapter speaks (>= 0.144.0); upgrade codex"
	note := "Claude Code 2.2.1 is newer than the adapter's verified 2.1.296; delegate runs"
	register(ts,
		&probeAdapter{name: agentCodex, st: agents.Status{Version: "0.140.1", Auth: agents.AuthUnknown, Detail: old}},
		&probeAdapter{name: agentClaude, st: agents.Status{Installed: true, Version: "2.2.1", Auth: agents.AuthReady, Note: note}},
	)
	r, e := doctor(t, ts, false, nil)
	if e != nil {
		t.Fatal(e)
	}
	var got []Finding
	for _, f := range r.Findings {
		if strings.HasPrefix(f.Subject, "agent.") {
			got = append(got, f)
		}
	}
	want := []Finding{
		{Subject: "agent.claude", State: "unverified", Fix: note},
		{Subject: "agent.codex", State: "unsupported", Fix: old + " — brew install --cask codex, or: reeve setup codex"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("agent findings %+v, want %+v", got, want)
	}
	// An agent with no note and a version the adapter speaks is no finding.
	register(ts, &probeAdapter{name: agentCodex, st: agents.Status{Installed: true, Version: "0.180.0", Auth: agents.AuthReady}})
	r, _ = doctor(t, ts, false, nil)
	for _, f := range r.Findings {
		if f.Subject == "agent.codex" {
			t.Fatalf("a spoken version with no note is a finding: %+v", f)
		}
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
// the key, and goes away once a root is allowed. A list that leaves the
// home out is said so too: an exec with no cwd runs in home:// and is
// refused, though the installer's plan is not asked for a root.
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
	f = nil
	for i := range r.Findings {
		if r.Findings[i].Subject == subjectRepos {
			f = &r.Findings[i]
		}
	}
	if f == nil || f.State != stateNarrow || !strings.Contains(f.Fix, "home://") || !strings.Contains(f.Fix, "home://src") || !strings.Contains(f.Fix, "installer") {
		t.Fatalf("a list without the home is not said so: %+v", f)
	}
	for _, roots := range [][]string{{"home://"}, {"*"}, {"home://src/*", "home://"}} {
		ts.s.opt.Config.Policy.Repos.Allow = roots
		r, _ = doctor(t, ts, false, nil)
		for _, x := range r.Findings {
			if x.Subject == subjectRepos {
				t.Fatalf("still a finding with roots %v: %+v", roots, x)
			}
		}
	}
}

// A delegate.allow that names no agent this node has closes delegate with
// a denial that does not say why; the finding names the list, the agents
// the node has, and the way out. The shipped policy — no list — is every
// agent, and a list that names one of them is a fence, not a finding.
func TestDoctorNamesADelegateListNoAgentMatches(t *testing.T) {
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	register(ts, &probeAdapter{name: agentCodex, st: agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthReady}})
	ts.s.opt.Config.Policy.Delegate.Allow = []string{"claude", "acp:gemini"}
	r, _ := doctor(t, ts, false, nil)
	var f *Finding
	for i := range r.Findings {
		if r.Findings[i].Subject == subjectDelegate {
			f = &r.Findings[i]
		}
	}
	if f == nil || f.State != stateEmpty || !strings.Contains(f.Fix, "claude, acp:gemini") || !strings.Contains(f.Fix, "codex") || !strings.Contains(f.Fix, "leave the list out") {
		t.Fatalf("delegate finding %+v (all: %+v)", f, r.Findings)
	}
	for _, list := range [][]string{nil, {}, {"*"}, {"codex"}, {"codex", "claude"}} {
		ts.s.opt.Config.Policy.Delegate.Allow = list
		r, _ = doctor(t, ts, false, nil)
		for _, x := range r.Findings {
			if x.Subject == subjectDelegate {
				t.Fatalf("still a finding with the list %v: %+v", list, x)
			}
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

// releaseServer is a signed release of version for this platform, as
// upgradetest makes one, with its key pinned on the daemon and its
// manifest at the daemon's upgrade.manifestURL: everything doctor's
// release check (PROTOCOL section 8.9) needs to see a newer release.
func releaseServer(t *testing.T, ts execSrv, version string) *upgradetest.Release {
	t.Helper()
	rel := upgradetest.NewRelease(t, version, []upgradetest.Archive{upgradetest.BinaryArchive(t, runtime.GOOS, runtime.GOARCH, []byte("#!/bin/sh\n"))})
	ts.s.opt.UpgradeKey = rel.Pub
	ts.s.opt.Config.Upgrade.ManifestURL = rel.URL()
	return rel
}

// outdatedFinding is the finding of a newer release: the fix, and the two
// versions in the fix's text.
func outdatedFinding(want, current string) Finding {
	return Finding{Subject: subjectReeve, State: stateOutdated, Fix: "reeve upgrade: reeve " + want + " is available (this node runs " + current + ")"}
}

// findSubject is the one finding with the subject, or none.
func findSubject(r DoctorResult, subject string) (Finding, bool) {
	for _, f := range r.Findings {
		if f.Subject == subject {
			return f, true
		}
	}
	return Finding{}, false
}

// With upgrade.check on (the default), a manifest newer than the daemon's
// version is one finding, subject reeve, state outdated, the fix `reeve
// upgrade` with both versions; it is sorted with the rest and is asked of
// the manifest at upgrade.manifestURL once per doctor call.
func TestDoctorReportsANewerRelease(t *testing.T) {
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	rel := releaseServer(t, ts, "1.2.0")
	ts.s.opt.Version = "1.1.0"
	r, e := doctor(t, ts, false, nil)
	if e != nil {
		t.Fatal(e)
	}
	f, ok := findSubject(r, subjectReeve)
	if !ok || f != outdatedFinding("1.2.0", "1.1.0") {
		t.Fatalf("outdated finding %+v (all: %+v)", f, r.Findings)
	}
	// Sorted with the rest: after the profiles, before nothing else here.
	if last := r.Findings[len(r.Findings)-1]; last.Subject != subjectReeve {
		t.Fatalf("the reeve finding is not last: %+v", r.Findings)
	}
	// Once per doctor call: the manifest and its signature, nothing else
	// (the asset's name costs one resolve of its own, counted first).
	assetName := rel.Asset(t).Name
	manifest, sig := rel.Hits("/manifest.json"), rel.Hits("/manifest.json.minisig")
	if manifest != 2 || sig != 2 || rel.Hits("/"+assetName) != 0 {
		t.Fatalf("hits: manifest %d, signature %d", manifest, sig)
	}
	if _, e := doctor(t, ts, false, nil); e != nil {
		t.Fatal(e)
	}
	if rel.Hits("/manifest.json") != manifest+1 || rel.Hits("/"+assetName) != 0 {
		t.Fatalf("the second doctor call did not ask the manifest once: %d hits", rel.Hits("/manifest.json"))
	}
}

// Equal, older, odd, off, unreachable, unsigned or unpinned: no finding and
// no error. An update server that cannot be reached says nothing about
// this machine, and a daemon with no release key pinned never asks.
func TestDoctorIsQuietWithoutANewerRelease(t *testing.T) {
	no := func(ts execSrv, rel *upgradetest.Release, version string) {
		t.Helper()
		ts.s.opt.Version = version
		r, e := doctor(t, ts, false, nil)
		if e != nil {
			t.Fatal(e)
		}
		if f, ok := findSubject(r, subjectReeve); ok {
			t.Fatalf("a finding for %s against %s: %+v", version, rel.Version, f)
		}
	}
	// Equal and older than the daemon.
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	rel := releaseServer(t, ts, "1.1.0")
	no(ts, rel, "1.1.0")
	no(ts, rel, "1.2.0")
	no(ts, rel, "2.0.0")
	// Odd: the daemon's version is not semver (a dev build's string).
	no(ts, rel, "dev")
	// A pre-release below the running release is not newer either.
	ts2 := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	rel2 := releaseServer(t, ts2, "1.2.0-rc.1")
	no(ts2, rel2, "1.2.0")
	// upgrade.check false: nothing is asked.
	ts3 := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	rel3 := releaseServer(t, ts3, "9.0.0")
	off := false
	ts3.s.opt.Config.Upgrade.Check = &off
	ts3.s.opt.Version = "1.0.0"
	no(ts3, rel3, "1.0.0")
	if rel3.Hits("/manifest.json") != 0 {
		t.Fatalf("check off, yet the manifest was asked %d times", rel3.Hits("/manifest.json"))
	}
	// No release key pinned: nothing is asked, so a dev build's doctor
	// never touches the network.
	ts4 := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	rel4 := releaseServer(t, ts4, "9.0.0")
	ts4.s.opt.UpgradeKey = ""
	ts4.s.opt.Config.Upgrade.ManifestURL = rel4.URL()
	no(ts4, rel4, "1.0.0")
	if rel4.Hits("/manifest.json") != 0 {
		t.Fatalf("no key, yet the manifest was asked %d times", rel4.Hits("/manifest.json"))
	}
	// Another key pinned: the signature does not hold.
	ts5 := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	rel5 := releaseServer(t, ts5, "9.0.0")
	other := upgradetest.NewRelease(t, "0.0.1", nil)
	ts5.s.opt.UpgradeKey = other.Pub
	no(ts5, rel5, "1.0.0")
	// The server down: a closed port, and a server that answered before
	// it was closed.
	ts6 := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	rel6 := releaseServer(t, ts6, "9.0.0")
	rel6.Close()
	no(ts6, rel6, "1.0.0")
	ts7 := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	releaseServer(t, ts7, "9.0.0")
	ts7.s.opt.Config.Upgrade.ManifestURL = "http://" + closedPort(t) + "/manifest.json"
	no(ts7, nil, "1.0.0")
}

// The release check is bounded by its own timeout, well under doctor's
// budget: a manifest server that never answers costs doctor that timeout,
// not the 20 s budget, and is no finding.
func TestDoctorReleaseCheckIsBounded(t *testing.T) {
	hit := make(chan struct{}, 1)
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case hit <- struct{}{}:
		default:
		}
		<-r.Context().Done() // the client gives up at the timeout
	}))
	defer hang.Close()
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	// The key pinned, then the url pointed at the server that hangs.
	releaseServer(t, ts, "9.0.0")
	ts.s.opt.Config.Upgrade.ManifestURL = hang.URL + "/manifest.json"
	ts.s.opt.Version = "1.0.0"
	old := releaseCheckTimeout
	releaseCheckTimeout = 300 * time.Millisecond
	t.Cleanup(func() { releaseCheckTimeout = old })
	begin := time.Now()
	r, e := doctor(t, ts, false, nil)
	if e != nil {
		t.Fatal(e)
	}
	if elapsed := time.Since(begin); elapsed > 3*time.Second {
		t.Fatalf("doctor took %v against a %v check", elapsed, releaseCheckTimeout)
	}
	select {
	case <-hit:
	default:
		t.Fatal("the hanging server was never asked")
	}
	if f, ok := findSubject(r, subjectReeve); ok {
		t.Fatalf("a finding against a server that never answered: %+v", f)
	}
}

// newerVersion is semver precedence: major.minor.patch numerically, a
// pre-release below the release it precedes, pre-release identifiers left
// to right (numeric before alphanumeric), build metadata ignored, and
// anything that is not bare semver on either side is never newer.
func TestNewerVersionOrdersSemver(t *testing.T) {
	for _, tc := range []struct {
		want, current string
		newer         bool
	}{
		{"1.2.0", "1.1.0", true},
		{"1.1.0", "1.2.0", false},
		{"1.1.0", "1.1.0", false},
		{"1.1.1", "1.1.0", true},
		{"1.10.0", "1.9.0", true},
		{"2.0.0", "1.99.99", true},
		{"1.1.0", "1.1.0-rc.1", true},
		{"1.1.0-rc.1", "1.1.0", false},
		{"1.1.0-rc.2", "1.1.0-rc.1", true},
		{"1.1.0-rc.1", "1.1.0-rc.1", false},
		{"1.1.0-alpha", "1.1.0-rc.1", false},
		{"1.1.0-rc.1", "1.1.0-alpha", true},
		{"1.1.0-1", "1.1.0-alpha", false},
		{"1.1.0-alpha", "1.1.0-1", true},
		{"1.1.0-alpha", "1.1.0-alpha.1", false},
		{"1.1.0-alpha.1", "1.1.0-alpha", true},
		{"1.1.0+build.5", "1.1.0", false},
		{"1.1.0", "1.1.0+build.5", false},
		{"1.1.0-rc.1+b1", "1.1.0-rc.1+b2", false},
		{"1.1.0-rc.1+b1", "1.1.0-rc.0+b2", true},
		{"v1.2.0", "1.1.0", false},
		{"1.2", "1.1.0", false},
		{"1.2.0", "1.1", false},
		{"1.2.0", "dev", false},
		{"", "1.1.0", false},
		{"1.2.0", "", false},
		{"01.2.0", "1.1.0", false},
		{"1.2.0-", "1.1.0", false},
		{"1.2.0-01", "1.1.0", false},
	} {
		if got := newerVersion(tc.want, tc.current); got != tc.newer {
			t.Errorf("newerVersion(%q, %q) = %v, want %v", tc.want, tc.current, got, tc.newer)
		}
	}
}
