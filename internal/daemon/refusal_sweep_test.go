package daemon

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/policy"
)

// The refusal sweep. A refusal met at the first call is the bug: every
// refusal the daemon, the policy engine, the proxy and the MCP face hand
// a model names the way out, in the message the model reads (the text of
// a daemon's *wire.Error passes through the proxy unchanged, and the face
// prints it). The sweep reads the source of the four packages and finds
// every wire.Errf / wire.NewError whose code is a refusal, every
// 'unknown job' answer, and every local helper that builds one
// (upgradeFailed, policyDenied), and requires the format literal to carry
// a way out: a backticked `reeve ...` verb, a bare reeve verb, or one of
// the phrases wayOutPhrases names, which are the ways out that are no CLI
// verb (call again with includeStale, wait for a lease, prepare the plan
// again). A bare "policy denied: repos.allow" carries none and fails.
//
// A site whose format is not a literal at all is not checked by its text;
// it must be named in refusalAllowlist with the reason, so the list is
// read as the inventory of the sites the sweep cannot see into.

// refusalCodes are the wire codes whose every message names a way out:
// the refusals a model meets and must know what to do about.
var refusalCodes = map[string]bool{
	"CodePolicyDenied":           true,
	"CodeTargetUnavailable":      true,
	"CodePrincipalUnknown":       true,
	"CodeLeaseBusy":              true,
	"CodeApprovalMismatch":       true,
	"CodeApprovalOutcomeInvalid": true,
	"CodeStaleCard":              true,
	"CodeUpgradeFailed":          true,
}

// The local helpers that build a refusal from a format string of the
// caller's (upgradeFailed, policyDenied) are swept by name below, each
// caller's literal the way wire.Errf's own is; policyDenied is checked
// differently: its way out is Advice(rule), so the rule it is given must
// have advice.

// refusalAllowlist names the sites whose format is not a literal, with
// the reason the sweep cannot see into them. Keyed by file and function,
// so an edit above the site does not silence it. Each is a helper whose
// message is policy.Denial(rule, detail), whose way out is
// policy.Advice(rule); the sweep reads every call's rule literal and asks
// the advice table, so a rule without advice fails there.
var refusalAllowlist = map[string]string{
	"upgrade.go:upgradeFailed": "the helper's format is its callers'; the sweep reads each upgradeFailed(...) call's literal",
	"exec.go:policyDenied":     "the message is policy.Denial(rule, detail); the sweep reads each policyDenied(...) call's rule literal and asks policy.Advice for it",
	"policy.go:Err":            "the message is Denial(d.Rule, d.Detail); TestEveryRuleHasAdvice reads every rule the engine denies under and asks the table",
}

// refusalDirs are the packages swept, relative to this one's directory:
// the daemon itself, the policy engine, the proxy and the MCP face.
var refusalDirs = []string{".", "../policy", "../mcpx", "../mcpface"}

var (
	// backtickedReeve is a `reeve ...` verb in backticks, the repo's
	// spelling of a command in a message.
	backtickedReeve = regexp.MustCompile("`reeve [^`]*`")
	// bareReeve is a reeve verb without backticks, as not_paired spells it.
	bareReeve = regexp.MustCompile(`\breeve [a-z]`)
)

// wayOutPhrases are the ways out that name no CLI verb: the condition to
// meet or the call to make again. Each is specific enough that a bare
// denial does not carry it.
var wayOutPhrases = []string{
	"includeStale", // call again with includeStale (stale_card)
	"wait for",     // a lease to expire, an upgrade in flight, a pairing decision
	"prepare it again",
	"prepare the plan again",
	"poll again",
	"through the proxy",
	"from the session that", // run the plan from the session that prepared it
	"on the node that runs the job",
	"narrow it or raise",
	"exclude it or allow it in",
	"reeve.yaml",        // the file the owner edits, named as where the list is raised
	"the daemon signed", // a download url: the one the daemon signed, unchanged
}

// namesAWayOut reports whether a message literal carries a way out.
func namesAWayOut(text string) bool {
	if backtickedReeve.MatchString(text) || bareReeve.MatchString(text) {
		return true
	}
	for _, p := range wayOutPhrases {
		if strings.Contains(text, p) {
			return true
		}
	}
	return false
}

// The checker itself: a bare denial fails, with or without its rule, and
// each form of way out passes.
func TestRefusalSweepChecker(t *testing.T) {
	for _, bare := range []string{
		"policy denied: repos.allow",
		"policy denied: %s",
		"policy denied: ",
		"exec and approvals are the owner's surface",
		"%s is not a surface granted to %s",
		"unknown job %q",
		"no identity for %s",
		"the pairing request was denied",
		"an upgrade is in flight on this node",
		"this daemon runs on %q; %q is another node's",
	} {
		if namesAWayOut(bare) {
			t.Errorf("a bare denial passes the sweep: %q", bare)
		}
	}
	for _, out := range []string{
		"policy denied: repos.allow: home://private is not an allowed root; add the root to repos.allow in reeve.yaml, or `reeve policy explain` to see which rule a command trips",
		"unknown job %q: `reeve jobs` lists the jobs this daemon runs",
		"no credential for %s (%s): pair with it first: reeve pair request --to https://%s:4747 --surface exec",
		"the card for %q expired at %s; call again with includeStale",
		"%s is leased until %s; wait for it to expire",
		"the stored plan does not match its hash; prepare it again",
	} {
		if !namesAWayOut(out) {
			t.Errorf("a message with a way out fails the sweep: %q", out)
		}
	}
}

// site is one refusal the sweep found.
type site struct {
	pos  string // file:line
	what string // the code or helper, and the literal as written
}

// literalText is the string literals concatenated in e ("a" + x + "b"
// gives "ab"), and whether e is made of literals at all. An identifier
// resolves through resolve, the file's string consts, so a format kept in
// a const is read as what it says.
func literalText(e ast.Expr, resolve func(string) ast.Expr) (string, bool) {
	return literalDepth(e, resolve, 0)
}

func literalDepth(e ast.Expr, resolve func(string) ast.Expr, depth int) (string, bool) {
	if depth > 8 {
		return "", false
	}
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(v.Value)
		return s, err == nil
	case *ast.Ident:
		if resolve == nil {
			return "", false
		}
		if val := resolve(v.Name); val != nil {
			return literalDepth(val, resolve, depth+1)
		}
		return "", false
	case *ast.ParenExpr:
		return literalDepth(v.X, resolve, depth+1)
	case *ast.BinaryExpr:
		if v.Op != token.ADD {
			return "", false
		}
		a, ok := literalDepth(v.X, resolve, depth+1)
		if !ok {
			return "", false
		}
		b, ok := literalDepth(v.Y, resolve, depth+1)
		return a + b, ok
	case *ast.CallExpr:
		// fmt.Sprintf("...", ...) and the like: the format is the
		// literal the caller reads.
		if len(v.Args) == 0 {
			return "", false
		}
		return literalDepth(v.Args[0], resolve, depth+1)
	}
	return "", false
}

// stringConsts is the file's string consts and vars, by name.
func stringConsts(f *ast.File) map[string]ast.Expr {
	out := map[string]ast.Expr{}
	for _, decl := range f.Decls {
		g, ok := decl.(*ast.GenDecl)
		if !ok || (g.Tok != token.CONST && g.Tok != token.VAR) {
			continue
		}
		for _, spec := range g.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if i < len(vs.Values) {
					out[name.Name] = vs.Values[i]
				}
			}
		}
	}
	return out
}

// TestEveryRefusalNamesAWayOut is the sweep over the four packages.
func TestEveryRefusalNamesAWayOut(t *testing.T) {
	_, this, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("the sweep cannot find its own file")
	}
	dir := filepath.Dir(this)
	var found, bad []site
	allowUsed := map[string]bool{}
	for _, rel := range refusalDirs {
		d := filepath.Join(dir, rel)
		entries, err := os.ReadDir(d)
		if err != nil {
			t.Fatal(err)
		}
		for _, ent := range entries {
			name := ent.Name()
			if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			path := filepath.Join(d, name)
			found, bad, allowUsed = sweepFile(t, path, found, bad, allowUsed)
		}
	}
	if len(found) < 50 {
		t.Errorf("the sweep found %d refusal sites, want at least 50: the walker is broken", len(found))
	}
	for _, s := range bad {
		t.Errorf("refusal without a way out at %s: %s", s.pos, s.what)
	}
	for key := range refusalAllowlist {
		if !allowUsed[key] {
			t.Errorf("refusalAllowlist names %s, which has no non-literal refusal any more: drop the entry", key)
		}
	}
	if len(bad) > 0 {
		t.Errorf("%d of %d refusal sites name no way out", len(bad), len(found))
	}
}

// sweepFile sweeps one file; it returns the sites found and the offending
// ones appended to what it was given.
func sweepFile(t *testing.T, path string, found, bad []site, allowUsed map[string]bool) ([]site, []site, map[string]bool) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(filepath.Dir(filepath.Dir(path)), path)
	if err != nil {
		t.Fatal(err)
	}
	consts := stringConsts(f)
	text := func(e ast.Expr) (string, bool) {
		return literalText(e, func(name string) ast.Expr { return consts[name] })
	}
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		key := filepath.Base(path) + ":" + fn.Name.Name
		at := func(n ast.Node) string { return rel + ":" + strconv.Itoa(fset.Position(n.Pos()).Line) }
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			pkg, name := callee(call.Fun)
			if pkg == "wire" && (name == "Errf" || name == "NewError" || name == "Errorf") && len(call.Args) >= 3 {
				code := selectorName(call.Args[0])
				lit, isLit := text(call.Args[2])
				swept := refusalCodes[code] || strings.Contains(lit, "unknown job")
				if !swept {
					return true
				}
				s := site{pos: at(call), what: "wire." + name + "(" + code + ") " + strconv.Quote(lit)}
				found = append(found, s)
				if !isLit {
					if refusalAllowlist[key] != "" {
						allowUsed[key] = true
						return true
					}
					bad = append(bad, s)
					return true
				}
				if !namesAWayOut(lit) {
					bad = append(bad, s)
				}
				return true
			}
			if pkg != "" {
				return true
			}
			switch name {
			case "upgradeFailed":
				if len(call.Args) == 0 {
					return true
				}
				lit, isLit := text(call.Args[0])
				s := site{pos: at(call), what: "upgradeFailed() " + strconv.Quote(lit)}
				found = append(found, s)
				if !isLit {
					if refusalAllowlist[key] != "" {
						allowUsed[key] = true
						return true
					}
					bad = append(bad, s)
					return true
				}
				if !namesAWayOut(lit) {
					bad = append(bad, s)
				}
			case "policyDenied":
				if len(call.Args) == 0 {
					return true
				}
				rule, isLit := text(call.Args[0])
				s := site{pos: at(call), what: "policyDenied(" + strconv.Quote(rule) + ", ...)"}
				found = append(found, s)
				if !isLit {
					if refusalAllowlist[key] != "" {
						allowUsed[key] = true
						return true
					}
					bad = append(bad, s)
					return true
				}
				if policy.Advice(rule) == "" {
					bad = append(bad, site{pos: s.pos, what: "policyDenied rule " + strconv.Quote(rule) + " has no advice"})
				}
			}
			return true
		})
	}
	return found, bad, allowUsed
}

// callee splits a callee into its package ("" for a local function) and
// its name.
func callee(fun ast.Expr) (pkg, name string) {
	switch f := fun.(type) {
	case *ast.SelectorExpr:
		if id, ok := f.X.(*ast.Ident); ok {
			return id.Name, f.Sel.Name
		}
	case *ast.Ident:
		return "", f.Name
	}
	return "", ""
}

// selectorName is the name a wire.CodeX selector selects, or "".
func selectorName(e ast.Expr) string {
	if sel, ok := e.(*ast.SelectorExpr); ok {
		return sel.Sel.Name
	}
	return ""
}
