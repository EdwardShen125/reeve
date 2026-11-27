package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/audit"
)

// writeChain writes n rows under home and returns the file they landed in.
func writeChain(t *testing.T, home string, n int) string {
	t.Helper()
	w, err := audit.Open(home, "ed19:9c1a7f04", nil)
	if err != nil {
		t.Fatal(err)
	}
	for range n {
		if _, err := w.Append(audit.Row{Kind: "decision", Op: "exec", Outcome: "allowed", Rule: "commands.allow", Principal: "local", Detail: "go test"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(home, "audit", "*.jsonl"))
	if len(files) != 1 {
		t.Fatalf("audit files %v", files)
	}
	return files[0]
}

// `reeve audit verify` on an intact chain says how much it checked and exits
// zero; on an edited line it names the line and exits non-zero (AC19).
func TestAuditVerify(t *testing.T) {
	home := t.TempDir()
	file := writeChain(t, home, 3)

	out, err := runRoot(t, "audit", "verify", "--home", home)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "3 rows in 1 file") || !strings.Contains(out, "intact") {
		t.Fatalf("intact chain output: %q", out)
	}

	// Tamper with the second line only, so the verdict must name line 2.
	data, _ := os.ReadFile(file)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 3 {
		t.Fatalf("lines %d", len(lines))
	}
	lines[1] = strings.Replace(lines[1], "go test", "go tset", 1)
	if err := os.WriteFile(file, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = runRoot(t, "audit", "verify", "--home", home)
	if err == nil {
		t.Fatalf("an edited chain verified: %q", out)
	}
	if !strings.Contains(err.Error(), "audit/"+filepath.Base(file)+":2") || !strings.Contains(err.Error(), "hash does not match") {
		t.Fatalf("the broken line is not named: %v", err)
	}
}

// No audit directory yet is an intact empty chain, not an error.
func TestAuditVerifyOnAFreshHome(t *testing.T) {
	out, err := runRoot(t, "audit", "verify", "--home", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "0 rows in 0 files") {
		t.Fatalf("fresh home output: %q", out)
	}
}
