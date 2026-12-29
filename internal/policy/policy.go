// Package policy is the four gates (DESIGN section "Four gates"): pairing,
// command surface (what the node offers, and what a paired caller was
// granted), node policy (allowlists over roots, commands, agents,
// durations and egress) and exec approval. An operation is prepared into a
// Plan, the gates are evaluated on that plan, and the verdict is either a
// denial that names the rule or an allowance that says whether a human must
// approve before the stored plan runs.
//
// Pure: no I/O, no clocks. The daemon loads reeve.yaml into Rules and calls
// Evaluate; what the plan says after that is bound by its hash.
package policy

import (
	"fmt"
	"path"
	"runtime"
	"slices"
	"strings"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// Approval kinds a plan can carry.
const (
	KindCommand = "command"
	KindEgress  = "egress"
	// KindInstall is the approval an agent install always needs
	// (PROTOCOL section 8.7), whatever the policy says of the command:
	// the daemon adds it to the kinds the policy asks for.
	KindInstall = "install"
	// KindUpgrade is the approval a self-update always needs (PROTOCOL
	// section 8.9), whatever the policy says: the daemon adds it first,
	// and execApproval never removes it.
	KindUpgrade = "upgrade"
)

// Surfaces a pairing can grant (PROTOCOL section 8.8): what a node may call.
const (
	SurfaceExec     = "exec"
	SurfaceDelegate = "delegate"
	SurfaceTransfer = "transfer"
)

// SurfaceFor is the surface an operation needs: exec, upgrade and delegate
// are their own (an upgrade is the exec surface's, section 8.9), a transfer
// needs transfer, and an operation no surface grants needs none (the
// node-policy gates decide those).
func SurfaceFor(op string) string {
	switch op {
	case wire.OpExec, wire.OpUpgrade:
		return SurfaceExec
	case wire.OpDelegate:
		return SurfaceDelegate
	case wire.OpTransferPush, wire.OpTransferPull, wire.OpTransferFetch:
		return SurfaceTransfer
	}
	return ""
}

// principalName is how a denial names the caller: its subject, or "the
// caller" when it has none.
func principalName(p wire.Principal) string {
	if p.Subject == "" {
		return "the caller"
	}
	return p.Subject
}

// Rules is the node policy as configured (ARCHITECTURE section 8, policy:).
// Repos and commands are globs, and an empty list allows nothing. The
// delegate list is exact agent names, and empty allows every agent.
type Rules struct {
	// Repos are allowed roots, as globs over paths: home://src/*, /opt/*,
	// C:/work/*. `*` alone is every directory, the shipped default
	// (config.Default): the approval is the gate, and the list is what an
	// owner writes to fence a machine in.
	Repos []string
	// CommandsAllow are command prefix globs: "dotnet *", "go test*". Under
	// execApproval on-risk a match is the owner's pre-approval.
	CommandsAllow []string
	// CommandsDeny wins over CommandsAllow.
	CommandsDeny []string
	// DelegateAllow is the fence: exactly the agents a delegate plan may
	// name. Empty, or `*`, is every agent — the shipped policy — since the
	// pairing, the delegate surface and the target's own installed check
	// have already been asked; the list is what an owner writes to narrow
	// that to some agents.
	DelegateAllow []string
	// MaxSec caps a plan's timeoutSec; 0 = no cap.
	MaxSec int
	// Egress: allow | ask | deny.
	Egress string
	// ExecApproval: allow | never | on-risk | always. allow is the shipped
	// policy: every plan runs and nothing asks — the pairing is the gate.
	// never runs only the allow list and asks for nothing; on-risk asks for
	// what the allow list did not pre-approve; always asks for every
	// command. commands.deny, repos.allow and the honest-line rules hold
	// in every mode.
	ExecApproval string
}

// Engine evaluates the gates for one node.
type Engine struct{ r Rules }

// New builds the engine for a rule set.
func New(r Rules) *Engine { return &Engine{r: r} }

// Decision is the verdict on one plan.
type Decision struct {
	Allowed bool
	// Rule is the rule that denied, e.g. "repos.allow": what the owner edits.
	// On an allowed plan that needs approval, it is the rule that asks.
	Rule string
	// Detail says what was wrong in terms of the plan.
	Detail string
	// NeedsApproval says a human must approve before the plan runs.
	NeedsApproval bool
	// ApprovalKinds names what a human approves: "command", "egress".
	ApprovalKinds []string
	// TimeoutSec is the timeout the daemon enforces on an allowed plan: the
	// plan's own, capped at durations.maxSec, which also bounds a plan that
	// names none. 0 = neither the plan nor the policy sets one.
	TimeoutSec int
}

func deny(rule, format string, args ...any) Decision {
	return Decision{Rule: rule, Detail: fmt.Sprintf(format, args...)}
}

// Err is the protocol's policy_denied error for this decision, or nil when
// the plan is allowed. The message is Denial: the rule, the detail and the
// way out, which is what a model reads where the data is not at hand.
func (d Decision) Err(planID string) error {
	if d.Allowed {
		return nil
	}
	e := wire.NewError(wire.CodePolicyDenied, "policy_denied", Denial(d.Rule, d.Detail))
	e.Data.Rule, e.Data.Detail, e.Data.PlanID = d.Rule, d.Detail, planID
	return e
}

// Evaluate runs the four gates in order and stops at the first denial.
func (e *Engine) Evaluate(p wire.Principal, plan wire.Plan) Decision {
	// Gate 1, pairing: a known principal, or the owner at the control endpoint.
	if !p.Owner && p.Subject == "" {
		return deny("pairing", "the caller is not a known principal on this node")
	}
	// Gate 2, command surface: exec, upgrade and delegate are what this node
	// offers, and a principal that is not the owner may call only the
	// surfaces its pairing granted (PROTOCOL section 8.8). The owner may
	// call both.
	switch plan.Op {
	case wire.OpExec, wire.OpDelegate, wire.OpUpgrade:
		if !p.Owner && !slices.Contains(p.Surfaces, SurfaceFor(plan.Op)) {
			return deny("surface.exec", "%s is not a surface granted to %s", SurfaceFor(plan.Op), principalName(p))
		}
	case wire.OpTransferPush, wire.OpTransferPull, wire.OpTransferFetch:
		if !p.Owner && !slices.Contains(p.Surfaces, SurfaceFor(plan.Op)) {
			return deny("surface.transfer", "%s is not a surface granted to %s", SurfaceFor(plan.Op), principalName(p))
		}
	case "":
		return deny("surface", "the plan names no operation")
	default:
		return deny("surface", "%q is not an operation this node offers", plan.Op)
	}
	timeout := planTimeout(plan)
	if e.r.MaxSec > 0 && timeout > e.r.MaxSec {
		return deny("durations.maxSec", "timeoutSec %d exceeds policy.durations.maxSec %d", timeout, e.r.MaxSec)
	}
	// Gate 3 and 4, on the operation.
	var d Decision
	switch plan.Op {
	case "exec":
		d = e.exec(plan.Exec, plan.Setup != nil)
	case wire.OpUpgrade:
		d = e.upgrade(plan.Upgrade)
	case wire.OpTransferPush, wire.OpTransferPull, wire.OpTransferFetch:
		d = e.transfer(plan.Op, plan.Transfer)
	default:
		d = e.delegate(plan.Delegate)
	}
	if d.Allowed {
		d.TimeoutSec = e.timeoutCap(timeout)
	}
	return d
}

// transfer is gate 3 for a file transfer: a push lands only under an
// allowed root, a pull reads only under one, and a fetch (which downloads)
// lands under one and needs egress, which the egress policy decides as it
// does for an exec: deny is a denial, ask is a human's approval. There is
// no command; the bytes themselves are checked by the transfer store or,
// for a fetch, against the plan's sha256.
func (e *Engine) transfer(op string, x *wire.TransferPlan) Decision {
	if x == nil {
		return deny("surface", "a transfer plan without a direction")
	}
	if x.Direction != op {
		return deny("surface", "the plan is a %s but its transfer is a %s", op, x.Direction)
	}
	switch x.Direction {
	case wire.OpTransferPush, wire.OpTransferFetch:
		if x.Dest == "" {
			return deny("repos.allow", "the %s names no destination", op)
		}
		if !underAnyRoot(x.Dest, e.r.Repos) {
			return deny("repos.allow", "%s is not an allowed root (policy.repos.allow)", x.Dest)
		}
	case wire.OpTransferPull:
		if len(x.Paths) == 0 {
			return deny("repos.allow", "the pull names no paths")
		}
		for _, p := range x.Paths {
			if !underAnyRoot(p, e.r.Repos) {
				return deny("repos.allow", "%s is not an allowed root (policy.repos.allow)", p)
			}
		}
	default:
		return deny("surface", "%q is not a transfer direction", x.Direction)
	}
	d := Decision{Allowed: true}
	if x.Direction == wire.OpTransferFetch {
		// A fetch is egress by definition: the plan has no flag to clear.
		switch e.r.Egress {
		case "deny":
			return deny("egress", "a fetch needs egress and policy.egress is deny")
		case "ask":
			d.ApprovalKinds = append(d.ApprovalKinds, KindEgress)
			d.NeedsApproval = true
		}
	}
	return d
}

// upgrade is gate 3 for a self-update (PROTOCOL section 8.9): no command,
// no cwd and no repository, so neither commands.* nor repos.allow; the one
// thing the policy decides is the download, which is egress by definition
// and decides as a fetch's does. The upgrade approval itself is not the
// policy's to grant or withhold: the daemon adds KindUpgrade to every
// upgrade plan whatever execApproval says, so this never sets it.
func (e *Engine) upgrade(x *wire.UpgradePlan) Decision {
	if x == nil {
		return deny("surface", "an upgrade plan without a release")
	}
	d := Decision{Allowed: true}
	switch e.r.Egress {
	case "deny":
		return deny("egress", "an upgrade downloads its release and policy.egress is deny")
	case "ask":
		d.ApprovalKinds = append(d.ApprovalKinds, KindEgress)
		d.NeedsApproval = true
	}
	return d
}

// timeoutCap is the timeout the daemon enforces: the plan's own, unless
// durations.maxSec is lower or the plan names none.
func (e *Engine) timeoutCap(planSec int) int {
	if e.r.MaxSec > 0 && (planSec == 0 || planSec > e.r.MaxSec) {
		return e.r.MaxSec
	}
	return planSec
}

// exec is gate 3 for an exec plan. An installer's (one the setup tool
// prepared, plan.Setup set) runs in home:// because the vendor's
// installer expects the user's home, which is the daemon's choice and not
// the caller's, so the roots are not asked of it: an owner who narrowed
// repos.allow to their source trees still installs the agent, and the
// install approval (always) is the gate that stays.
func (e *Engine) exec(x *wire.ExecPlan, installer bool) Decision {
	if x == nil {
		return deny("surface", "an exec plan without a command")
	}
	cwd := x.Cwd
	if cwd == "" {
		cwd = "home://"
	}
	if !installer && !underAnyRoot(cwd, e.r.Repos) {
		return deny("repos.allow", "%s is not an allowed root (policy.repos.allow)", cwd)
	}
	if g := matchAny(x.Cmd, e.r.CommandsDeny); g != "" {
		return deny("commands.deny", "the command matches %q (policy.commands.deny)", g)
	}
	preApproved := ""
	if x.Shell {
		// A shell plan hands its line to the platform shell whole, so the
		// rules that keep a line with no shell honest — a control
		// character, a batch script — do not apply: the shell is there to
		// parse them. And no glob pre-approves it, since a prefix cannot
		// see past an &&: only an exact commands.allow entry for the whole
		// line does. Anything else asks.
		preApproved = exactAllow(x.Cmd, e.r.CommandsAllow)
	} else {
		if c := shellControl(x.Cmd); c != "" && !matchWith(x.Cmd, e.r.CommandsAllow, c) {
			return deny("commands.shell", "the command contains %q, a shell control character; allow this exact shape in policy.commands.allow or run the steps as separate commands", c)
		}
		if p := program(x.Cmd); isBatch(p) && !allowsBatch(e.r.CommandsAllow) {
			return deny("commands.shell", "%s is a batch script, which cmd.exe runs with its own parsing of the whole line; allow it by name in policy.commands.allow if the owner wants it", p)
		}
		preApproved = matchAny(x.Cmd, e.r.CommandsAllow)
	}
	d := Decision{Allowed: true}
	switch e.r.Egress {
	case "deny":
		if x.Egress {
			return deny("egress", "the plan needs egress and policy.egress is deny")
		}
	case "ask":
		if x.Egress {
			d.ApprovalKinds = append(d.ApprovalKinds, KindEgress)
		}
	}
	redirect := redirectKey(x.Env)
	if redirect != "" && e.r.ExecApproval == "never" {
		return deny("env.redirect", "policy.execApproval is never, so no plan may set %s, which redirects what the command runs or loads", redirect)
	}
	needsCommand := redirect != ""
	switch e.r.ExecApproval {
	case "allow":
		// The shipped policy: the pairing is the gate. The command, a shell
		// line and an environment that redirects execution all run with no
		// human asked; commands.deny and repos.allow above still refuse.
		needsCommand = false
	case "always":
		needsCommand = true
	case "never":
		if preApproved == "" {
			if x.Shell {
				return deny("commands.shell", "policy.execApproval is never, so a shell line runs only when policy.commands.allow names the whole line; %q is not in it", x.Cmd)
			}
			return deny("commands.allow", "policy.execApproval is never, so only policy.commands.allow runs; %q is not in it", x.Cmd)
		}
	default: // on-risk
		if preApproved == "" {
			needsCommand = true
		}
	}
	if needsCommand {
		d.ApprovalKinds = append([]string{KindCommand}, d.ApprovalKinds...)
		if redirect != "" {
			d.Rule, d.Detail = "env.redirect", fmt.Sprintf("the plan sets %s, which redirects what the command runs or loads; a human approves that", redirect)
		}
	}
	d.NeedsApproval = len(d.ApprovalKinds) > 0
	return d
}

func (e *Engine) delegate(x *wire.DelegatePlan) Decision {
	if x == nil {
		return deny("surface", "a delegate plan without an agent")
	}
	if !delegateAllowed(x.Agent, e.r.DelegateAllow) {
		return deny("delegate.allow", "agent %q is not in policy.delegate.allow (%s); leave the list out to allow every agent", x.Agent, strings.Join(e.r.DelegateAllow, ", "))
	}
	// A repository must be an allowed root; no repository is a scratch
	// worktree under the daemon's own data root, which guards nothing of
	// the user's.
	if x.Repo != "" && !underAnyRoot(x.Repo, e.r.Repos) {
		return deny("repos.allow", "%s is not an allowed root (policy.repos.allow)", x.Repo)
	}
	// No approval up front: the target agent's own permission requests come
	// back as approval_required on the job (PROTOCOL section 8).
	return Decision{Allowed: true}
}

// delegateAllowed reports whether the agent may be delegated to: with no
// list, or `*` in it, every agent — the shipped policy, where the pairing,
// the delegate surface and the target's own installed check have already
// been asked, and a third "which agents" answered none by default; with a
// list, exactly the agents it names, a glob being a name and not a pattern
// (the list is short and spelled by hand).
func delegateAllowed(agent string, list []string) bool {
	return AllowsEveryAgent(list) || slices.Contains(list, agent)
}

// AllowsEveryAgent reports whether a delegate.allow list is the shipped
// open policy: empty, or `*`.
func AllowsEveryAgent(list []string) bool {
	return len(list) == 0 || slices.Contains(list, "*")
}

// AllowsHome reports whether the roots cover home://, the user's home: the
// cwd of an exec that names none, and of a pull from the home. The
// installer's plan is not asked for a root (exec), so this is not about
// setup.
func AllowsHome(roots []string) bool {
	return underAnyRoot("home://", roots)
}

// shellControl returns the first shell control character in a command, or
// "". Redirection, piping, chaining, substitution and newline separators
// turn one allowed prefix into several commands.
func shellControl(cmd string) string {
	const controls = "\n;|&`$<>"
	if i := strings.IndexAny(cmd, controls); i >= 0 {
		return cmd[i : i+1]
	}
	return ""
}

// program is the first word of a command, without the quotes that keep it
// together: what the runner would execute.
func program(cmd string) string {
	s := strings.TrimLeft(cmd, " 	")
	if s == "" {
		return ""
	}
	if q := s[0]; q == '"' || q == '\'' {
		if i := strings.IndexByte(s[1:], q); i >= 0 {
			return s[1 : 1+i]
		}
		return s[1:]
	}
	if i := strings.IndexAny(s, " 	"); i >= 0 {
		return s[:i]
	}
	return s
}

// isBatch reports whether a program is a batch script, which cmd.exe
// runs, parsing the whole command line again on its own rules.
func isBatch(prog string) bool {
	return strings.HasSuffix(strings.ToLower(prog), ".bat") || strings.HasSuffix(strings.ToLower(prog), ".cmd")
}

// allowsBatch reports whether an allow pattern names a batch script: the
// owner allowed that one on purpose, so the normal rules apply to it.
func allowsBatch(patterns []string) bool {
	for _, p := range patterns {
		if isBatch(program(p)) {
			return true
		}
	}
	return false
}

// redirectKeys are environment keys that change what a command runs or
// loads: the dynamic loader, an interpreter's startup files, the ssh a
// git uses. A plan that sets one needs a human even when its command is
// on the allow list. PATH is first: it is the one to name when several
// are set.
var redirectKeys = []string{
	"PATH",
	"LD_PRELOAD",
	"LD_LIBRARY_PATH",
	"LD_AUDIT",
	"DYLD_INSERT_LIBRARIES",
	"DYLD_LIBRARY_PATH",
	"DYLD_FRAMEWORK_PATH",
	"GIT_SSH_COMMAND",
	"GIT_SSH",
	"SSH_ASKPASS",
	"NODE_OPTIONS",
	"GOFLAGS",
	"PYTHONPATH",
	"PYTHONSTARTUP",
	"RUBYOPT",
	"PERL5OPT",
	"PERL5LIB",
	"BASH_ENV",
	"ENV",
	"PROMPT_COMMAND",
}

// redirectKey returns the first key in the plan's environment that
// redirects execution, in redirectKeys order, or "". Windows environment
// names are case-insensitive, so there the comparison is too.
func redirectKey(env map[string]string) string {
	for _, k := range redirectKeys {
		for name := range env {
			if name == k || (runtime.GOOS == "windows" && strings.EqualFold(name, k)) {
				return k
			}
		}
	}
	return ""
}

// planTimeout is the longest timeout a plan asks for: the top-level one,
// or the exec plan's own (PROTOCOL section "Plan").
func planTimeout(plan wire.Plan) int {
	t := plan.TimeoutSec
	if plan.Exec != nil && plan.Exec.TimeoutSec > t {
		t = plan.Exec.TimeoutSec
	}
	return t
}

// matchWith reports whether a pattern that itself contains c matches s: the
// owner wrote a control character into the allow list on purpose.
func matchWith(s string, patterns []string, c string) bool {
	for _, p := range patterns {
		if strings.Contains(p, c) && glob(p, s) {
			return true
		}
	}
	return false
}

// matchAny returns the first pattern that matches s, or "".
func matchAny(s string, patterns []string) string {
	for _, p := range patterns {
		if glob(p, s) {
			return p
		}
	}
	return ""
}

// exactAllow is the commands.allow entry that names s whole, or "": a
// pattern with no glob character in it, equal to the line (glob is
// case-insensitive where the file system is). It is what may pre-approve
// a shell line, which a pattern with a wildcard never does.
func exactAllow(s string, patterns []string) string {
	for _, p := range patterns {
		if !strings.ContainsAny(p, "*?") && glob(p, s) {
			return p
		}
	}
	return ""
}

// underAnyRoot reports whether p is, or is under, a path matched by one of
// the roots. home:// is the user's home directory. A pattern also allows the
// directory it descends from: home://src/* allows home://src itself, or no
// command could run at the root of an allowed tree. Traversal is resolved
// before matching, so src/api/../../private is tested as private.
func underAnyRoot(p string, roots []string) bool {
	if p == "" {
		return false
	}
	cur := slashPath(p)
	for {
		for _, root := range roots {
			if underPattern(cur, slashPath(root)) {
				return true
			}
		}
		i := strings.LastIndex(cur, "/")
		if i < 0 {
			return false
		}
		cur = cur[:i]
	}
}

// underPattern: cur matches the glob; or, when the pattern is a literal
// (with no wildcard, or exactly a literal followed by /*), cur is that
// literal or lies under it. Any other pattern admits only what its glob
// matches: the part before its first wildcard is not a root.
func underPattern(cur, pattern string) bool {
	if glob(pattern, cur) {
		return true
	}
	stem := strings.TrimSuffix(pattern, "/*")
	if strings.ContainsAny(stem, "*?") {
		return false
	}
	stem = strings.TrimRight(stem, "/")
	if stem == "" || stem == cur {
		return stem == cur
	}
	return strings.HasPrefix(cur, stem+"/")
}

// slashPath is the form paths are matched in: forward slashes, ~ as
// home://, traversal resolved. A path that climbs out of its root comes
// back as "/" plus the cleaned tail, which no home-relative and no
// absolute pattern matches: path.Clean would otherwise clamp it at the
// root and home://../../etc would read as home://etc.
func slashPath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	switch {
	case strings.HasPrefix(p, "home://"):
	case p == "~" || strings.HasPrefix(p, "~/"):
		// Only ~ and ~/ name the home directory; ~src is a plain name.
		p = "home://" + strings.TrimPrefix(p[1:], "/")
	}
	// path.Clean would collapse home:// to home:, so clean the tail only.
	scheme := ""
	if i := strings.Index(p, "://"); i >= 0 {
		scheme, p = p[:i+3], strings.TrimLeft(p[i+3:], "/")
	} else if strings.HasPrefix(p, "/") {
		scheme = "/"
	}
	cleaned := path.Clean(p)
	switch {
	case scheme == "/": // already rooted, and clamped at / is where it belongs
	case cleaned == ".":
		cleaned = ""
	case cleaned == ".." || strings.HasPrefix(cleaned, "../"):
		cleaned, scheme = "/"+cleaned, ""
	}
	p = scheme + cleaned
	if runtime.GOOS == "windows" {
		p = strings.ToLower(p)
	}
	return p
}

// glob matches with * (any run) and ? (any one); everything else is literal.
func glob(pattern, s string) bool {
	if runtime.GOOS == "windows" {
		pattern, s = strings.ToLower(pattern), strings.ToLower(s)
	}
	px, sx, starSx, star := 0, 0, 0, -1
	for sx < len(s) {
		switch {
		case px < len(pattern) && (pattern[px] == '?' || pattern[px] == s[sx]):
			px++
			sx++
		case px < len(pattern) && pattern[px] == '*':
			star = px
			px++
		case star >= 0:
			starSx++
			sx = starSx
			px = star + 1
		default:
			return false
		}
	}
	for px < len(pattern) && pattern[px] == '*' {
		px++
	}
	return px == len(pattern)
}
