package policy

import "strings"

// advice is the way out per rule name: what the caller does next when a
// plan is denied under that rule. A denial met at the first call is the
// bug: the message the model reads carries this after the rule and the
// detail (Denial), so the model edits the right list, pairs with the
// right surface or runs the job from the right session instead of
// guessing or stopping to ask. A CLI verb is in backticks, as the repo
// spells a command in a message.
//
// Two families. The engine's rules, as Evaluate and its gates deny them;
// and the daemon's own, which it denies through its policyDenied with
// data.rule set the same way (plan.principal, job.principal, lease.holder,
// transfer.*, bundle_tx, configure.*, cwd, url_*) and the proxy's one
// (transfer.confirm_bytes). The daemon's sweep test reads every literal
// rule the daemon hands policyDenied and asks this table for advice.
var advice = map[string]string{
	// The engine's rules (policy.go, deny).
	"pairing":          "pair with this node first: `reeve pair request --to <url> --surface exec`, or call over the control endpoint as the owner",
	"surface":          "name an operation this node offers (exec, delegate, upgrade or a transfer); `reeve hello` lists the methods it answers",
	"surface.exec":     "pair with the surface granted: `reeve pair request --to <url> --surface exec`",
	"surface.transfer": "pair with the surface granted: `reeve pair request --to <url> --surface transfer`",
	"durations.maxSec": "lower timeoutSec to policy.durations.maxSec or below, or have the owner raise the cap in reeve.yaml",
	"repos.allow":      "add the root to repos.allow in reeve.yaml, or `reeve policy explain` to see which rule a command trips",
	"commands.deny":    "run a command no commands.deny entry matches, or have the owner remove the entry from reeve.yaml",
	"commands.shell":   "allow this exact shape in policy.commands.allow, or run the steps as separate commands",
	"commands.allow":   "add the command to commands.allow in reeve.yaml, or run under an execApproval that asks a human (on-risk, always)",
	"egress":           "set egress to allow or ask in reeve.yaml, or run a plan that needs no network",
	"env.redirect":     "drop the redirecting environment key from the plan, or run under an execApproval other than never, so a human can approve it",
	"delegate.allow":   "add the agent to delegate.allow in reeve.yaml, or leave the list out to allow every agent",
	// The daemon's rules (internal/daemon, policyDenied and the gates).
	"plan.principal":         "run the plan from the session that prepared it, or prepare a new plan from this one (`reeve exec`, `reeve upgrade`)",
	"job.principal":          "decide or cancel the job from the session that started it, or as the owner",
	"lease.holder":           "wait for the lease to expire, or have its holder or the owner release it (reeve.lease.release)",
	"transfer.principal":     "touch the transfer from the principal that started it, or as the owner",
	"transfer.maxFiles":      "narrow the glob, or raise policy.transfer.maxFiles in reeve.yaml",
	"transfer.sensitive":     "exclude the path from the pull, or allow it in policy.transfer.sensitiveExtra in reeve.yaml",
	"transfer.confirm_bytes": "raise policy.transfer.confirmBytes on the target for a repository this size, or delegate from a smaller checkout",
	"bundle_tx":              "push the bundle from the session that delegates it (the proxy's delegate tool pushes its own), or as the owner",
	"configure.owner":        "the machine default is set by the owner on the machine (`reeve agent configure`)",
	"configure.approval":     "a profile is set by the owner on the machine (`reeve profile set`); policy.configure is approval, and a profile is configuration, not a job that can wait for one",
	"cwd":                    "prepare the plan again with a cwd that exists and is under an allowed root",
	"url_signature":          "use the url the daemon signed, unchanged",
	"url_expired":            "read the artifact again for a fresh signed url",
}

// Advice is the way out for a rule, as a sentence to follow the rule and
// the detail in a denial's message; "" for a rule the table does not
// know, so a caller never appends an empty clause.
func Advice(rule string) string { return advice[rule] }

// Denial is the message of a policy_denied error for rule: the rule, the
// detail of what was wrong with the plan, and the way out. "policy
// denied: repos.allow" alone says what was refused and not what to do;
// this is what the model reads.
func Denial(rule, detail string) string {
	msg := "policy denied: " + rule
	if detail != "" {
		msg += ": " + detail
	}
	if a := Advice(rule); a != "" {
		msg += "; " + a
	}
	return msg
}

// HasAdvice reports whether the table knows rule; the daemon's tests
// ask it of every rule the daemon denies under.
func HasAdvice(rule string) bool { return strings.TrimSpace(advice[rule]) != "" }
