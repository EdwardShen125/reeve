// Package policy is the four gates (DESIGN section "Four gates"): pairing,
// command surface, node policy (allowlists over roots, commands, agents,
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
)

// Rules is the node policy as configured (ARCHITECTURE section 8, policy:).
// Every list is a glob; an empty list allows nothing.
type Rules struct {
	// Repos are allowed roots, as globs over home:// paths: home://src/*.
	Repos []string
	// CommandsAllow are command prefix globs: "dotnet *", "go test*". Under
	// execApproval on-risk a match is the owner's pre-approval.
	CommandsAllow []string
	// CommandsDeny wins over CommandsAllow.
	CommandsDeny []string
	// DelegateAllow is the agents a delegate plan may name; empty = none.
	DelegateAllow []string
	// MaxSec caps a plan's timeoutSec; 0 = no cap.
	MaxSec int
	// Egress: allow | ask | deny.
	Egress string
	// ExecApproval: never | on-risk | always. never runs only the allow list
	// and asks for nothing; on-risk asks for what the allow list did not
	// pre-approve; always asks for every command.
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
	Rule string
	// Detail says what was wrong in terms of the plan.
	Detail        string
	NeedsApproval bool
	// ApprovalKinds names what a human approves: "command", "egress".
	ApprovalKinds []string
}

func deny(rule, format string, args ...any) Decision {
	return Decision{Rule: rule, Detail: fmt.Sprintf(format, args...)}
}

// Err is the protocol's policy_denied error for this decision, or nil when
// the plan is allowed.
func (d Decision) Err(planID string) error {
	if d.Allowed {
		return nil
	}
	e := wire.NewError(wire.CodePolicyDenied, "policy_denied", "policy denied: "+d.Rule)
	e.Data.Rule, e.Data.Detail, e.Data.PlanID = d.Rule, d.Detail, planID
	return e
}

// Evaluate runs the four gates in order and stops at the first denial.
func (e *Engine) Evaluate(p wire.Principal, plan wire.Plan) Decision {
	// Gate 1, pairing: a known principal, or the owner at the control endpoint.
	if !p.Owner && p.Subject == "" {
		return deny("pairing", "the caller is not a known principal on this node")
	}
	// Gate 2, command surface: exec and delegate are what this node offers.
	switch plan.Op {
	case "exec", "delegate":
	case "":
		return deny("surface", "the plan names no operation")
	default:
		return deny("surface", "%q is not an operation this node offers", plan.Op)
	}
	if timeout := planTimeout(plan); e.r.MaxSec > 0 && timeout > e.r.MaxSec {
		return deny("durations.maxSec", "timeoutSec %d exceeds policy.durations.maxSec %d", timeout, e.r.MaxSec)
	}
	// Gate 3 and 4, on the operation.
	if plan.Op == "exec" {
		return e.exec(plan.Exec)
	}
	return e.delegate(plan.Delegate)
}

func (e *Engine) exec(x *wire.ExecPlan) Decision {
	if x == nil {
		return deny("surface", "an exec plan without a command")
	}
	cwd := x.Cwd
	if cwd == "" {
		cwd = "home://"
	}
	if !underAnyRoot(cwd, e.r.Repos) {
		return deny("repos.allow", "%s is not an allowed root (policy.repos.allow)", cwd)
	}
	if g := matchAny(x.Cmd, e.r.CommandsDeny); g != "" {
		return deny("commands.deny", "the command matches %q (policy.commands.deny)", g)
	}
	if c := shellControl(x.Cmd); c != "" && !matchWith(x.Cmd, e.r.CommandsAllow, c) {
		return deny("commands.shell", "the command contains %q, a shell control character; allow this exact shape in policy.commands.allow or run the steps as separate commands", c)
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
	preApproved := matchAny(x.Cmd, e.r.CommandsAllow) != ""
	switch e.r.ExecApproval {
	case "always":
		d.ApprovalKinds = append([]string{KindCommand}, d.ApprovalKinds...)
	case "never":
		if !preApproved {
			return deny("commands.allow", "policy.execApproval is never, so only policy.commands.allow runs; %q is not in it", x.Cmd)
		}
	default: // on-risk
		if !preApproved {
			d.ApprovalKinds = append([]string{KindCommand}, d.ApprovalKinds...)
		}
	}
	d.NeedsApproval = len(d.ApprovalKinds) > 0
	return d
}

func (e *Engine) delegate(x *wire.DelegatePlan) Decision {
	if x == nil {
		return deny("surface", "a delegate plan without an agent")
	}
	if !slices.Contains(e.r.DelegateAllow, x.Agent) {
		return deny("delegate.allow", "agent %q is not in policy.delegate.allow", x.Agent)
	}
	if !underAnyRoot(x.Repo, e.r.Repos) {
		return deny("repos.allow", "%s is not an allowed root (policy.repos.allow)", x.Repo)
	}
	// No approval up front: the target agent's own permission requests come
	// back as approval_required on the job (PROTOCOL section 8).
	return Decision{Allowed: true}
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

// underPattern: cur matches the glob, or cur is the pattern's literal stem
// (the part before its first wildcard) or lies under it.
func underPattern(cur, pattern string) bool {
	if glob(pattern, cur) {
		return true
	}
	stem := pattern
	if i := strings.IndexAny(pattern, "*?"); i >= 0 {
		stem = pattern[:i]
	}
	stem = strings.TrimRight(stem, "/")
	if stem == "" || stem == cur {
		return stem == cur
	}
	return strings.HasPrefix(cur, stem+"/")
}

func slashPath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	switch {
	case strings.HasPrefix(p, "home://"):
		p = "home://" + p[len("home://"):]
	case strings.HasPrefix(p, "~"):
		p = "home://" + strings.TrimPrefix(strings.TrimPrefix(p, "~"), "/")
	}
	// path.Clean would collapse home:// to home:, so clean the tail only.
	scheme := ""
	if i := strings.Index(p, "://"); i >= 0 {
		scheme, p = p[:i+3], p[i+3:]
	} else if strings.HasPrefix(p, "/") {
		scheme = "/"
	}
	cleaned := path.Clean("/" + p) // a leading slash keeps rooted paths rooted and relative ones relative
	cleaned = strings.TrimPrefix(cleaned, "/")
	if scheme == "/" && cleaned != "" {
		cleaned = "/" + cleaned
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
