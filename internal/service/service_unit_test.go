//go:build darwin || linux

package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/service/servicetest"
)

// unitFixture is testdata/<name> with its placeholders filled: the
// binary, the data root, the listen address, the user's home directory and
// the PATH the unit carries. The files are -text in .gitattributes, so the
// comparison is byte for byte on every checkout.
func unitFixture(t *testing.T, name string, d Definition, replacements map[string]string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name)) // #nosec G304 -- the unit fixtures under testdata, by their fixed names
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	for _, ph := range []string{"@BINARY@", "@HOME@", "@LISTEN@", "@USERHOME@", "@PATH@"} {
		v, ok := replacements[ph]
		if !ok {
			t.Fatalf("%s: no replacement for %s", name, ph)
		}
		text = strings.ReplaceAll(text, ph, v)
	}
	return text
}

// fixtureValues are the placeholder values for a definition under a user
// home: the PATH is the test's own (the stub directory).
func fixtureValues(d Definition, userHome string) map[string]string {
	return map[string]string{
		"@BINARY@":   d.Binary,
		"@HOME@":     d.Home,
		"@LISTEN@":   d.Listen,
		"@USERHOME@": userHome,
		"@PATH@":     os.Getenv("PATH"),
	}
}

// callLines are the calls as `name arg arg` lines, for an exact comparison.
func callLines(stubs *servicetest.Stubs) []string {
	var lines []string
	for _, c := range stubs.Calls() {
		lines = append(lines, strings.Join(append([]string{c.Name}, c.Args...), " "))
	}
	return lines
}

// wantCalls fails unless the calls that ran are exactly these lines.
func wantCalls(t *testing.T, stubs *servicetest.Stubs, want ...string) {
	t.Helper()
	got := callLines(stubs)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
