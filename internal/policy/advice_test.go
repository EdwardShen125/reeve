package policy

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"testing"
)

// engineRules reads the engine's source and lists every rule it can
// deny under: the first literal of each deny(...) call, and every literal
// assigned to a Decision's Rule (d.Rule = "env.redirect"). The table is
// asked for advice on each, so a rule added to the engine without advice
// fails here, not at a model's first call.
func engineRules(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "policy.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var rules []string
	lit := func(e ast.Expr) (string, bool) {
		if b, ok := e.(*ast.BasicLit); ok && b.Kind == token.STRING {
			s, err := strconv.Unquote(b.Value)
			return s, err == nil
		}
		return "", false
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.CallExpr:
			if id, ok := v.Fun.(*ast.Ident); ok && id.Name == "deny" && len(v.Args) > 0 {
				if r, ok := lit(v.Args[0]); ok {
					rules = append(rules, r)
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range v.Lhs {
				if i >= len(v.Rhs) {
					break
				}
				if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "Rule" {
					if r, ok := lit(v.Rhs[i]); ok {
						rules = append(rules, r)
					}
				}
			}
		}
		return true
	})
	if len(rules) < 12 {
		t.Fatalf("the engine's source yielded %d rules, want at least 12: the reader is broken", len(rules))
	}
	return rules
}

// Every rule the engine can deny under has advice, read from the
// engine's source and not from a list kept beside it; the daemon's and
// the proxy's rules, denied under the same table, each have advice too;
// a rule the table does not know answers "" so no caller appends an
// empty clause.
func TestEveryRuleHasAdvice(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range engineRules(t) {
		seen[r] = true
		if Advice(r) == "" {
			t.Errorf("the engine denies under %q and the table has no advice for it", r)
		}
	}
	for _, r := range []string{
		// The daemon's rules: internal/daemon's policyDenied(...) calls
		// and the gates that set data.rule themselves; the daemon's
		// sweep reads the literals and asks this table, so a rule added
		// there fails there.
		"plan.principal", "job.principal", "lease.holder", "transfer.principal", "transfer.maxFiles",
		"transfer.sensitive", "bundle_tx", "configure.owner", "configure.approval", "cwd", "url_signature", "url_expired",
		// The proxy's one (internal/mcpx/delegate.go).
		"transfer.confirm_bytes",
	} {
		if Advice(r) == "" {
			t.Errorf("the daemon denies under %q and the table has no advice for it", r)
		}
	}
	for _, unknown := range []string{"", "no.such.rule", "repos", "Policy.Denied"} {
		if Advice(unknown) != "" || HasAdvice(unknown) {
			t.Errorf("Advice(%q) is %q, want empty", unknown, Advice(unknown))
		}
	}
	// Every entry reads as a way out: a sentence, never the rule restated.
	for r, a := range advice {
		if len(a) < 20 {
			t.Errorf("advice for %q is %q, too short to be a way out", r, a)
		}
	}
}

// Denial is the message the model reads: the rule, the detail, and the
// way out; a detail or an advice that is missing leaves no dangling
// clause.
func TestDenialNamesTheRuleTheDetailAndTheWayOut(t *testing.T) {
	got := Denial("repos.allow", "home://private is not an allowed root (policy.repos.allow)")
	want := "policy denied: repos.allow: home://private is not an allowed root (policy.repos.allow); add the root to repos.allow in reeve.yaml, or `reeve policy explain` to see which rule a command trips"
	if got != want {
		t.Fatalf("Denial:\n%s\nwant:\n%s", got, want)
	}
	if d := Denial("no.such.rule", "x"); d != "policy denied: no.such.rule: x" {
		t.Fatalf("an unknown rule: %q", d)
	}
	if d := Denial("pairing", ""); d != "policy denied: pairing; "+Advice("pairing") {
		t.Fatalf("no detail: %q", d)
	}
}
