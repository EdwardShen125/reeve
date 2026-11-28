package transferclient

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/transfer"
)

// ignoredBy is what one .gitignore holding text decides about path, a
// directory or not, relative to the file's directory.
func ignoredBy(text, path string, isDir bool) bool {
	_, ignore := parseGitignore([]byte(text)).ignored(strings.Split(path, "/"), isDir)
	return ignore
}

// The pattern rules of a .gitignore, one file: what gitignore(5) says,
// checked against git check-ignore.
func TestGitignorePatternRules(t *testing.T) {
	cases := []struct {
		name, file, path string
		isDir            bool
		want             bool
	}{
		{"last matching pattern wins", "*.log\n!keep.log\n", "keep.log", false, false},
		{"a later pattern can exclude again", "*.log\n!keep.log\nkeep.log\n", "keep.log", false, true},
		{"a pattern that does not match changes nothing", "*.log\n!keep.log\n", "trace.log", false, true},
		{"negation alone excludes nothing", "!*.log\n", "x.log", false, false},
		{"a trailing slash: a directory", "build/\n", "build", true, true},
		{"a trailing slash: a file of that name", "build/\n", "build", false, false},
		{"a trailing slash: the directory at any depth", "build/\n", "a/build", true, true},
		{"a trailing slash: not what is inside", "build/\n", "build/x.o", false, false},
		{"a leading slash: the root only", "/build\n", "build", false, true},
		{"a leading slash: not deeper", "/build\n", "a/build", false, false},
		{"a middle slash anchors", "out/*.log\n", "out/x.log", false, true},
		{"a middle slash: not deeper", "out/*.log\n", "a/out/x.log", false, false},
		{"a middle slash: not the directory itself", "out/*.log\n", "out", true, false},
		{"a bare name matches at any depth", "*.log\n", "a/b/x.log", false, true},
		{"* does not cross a slash", "*/x.log\n", "a/x.log", false, true},
		{"* does not cross a slash: two down", "*/x.log\n", "a/b/x.log", false, false},
		{"**/ crosses slashes", "**/x.log\n", "a/b/x.log", false, true},
		{"**/ also matches at the root", "**/x.log\n", "x.log", false, true},
		{"/** is what is inside", "logs/**\n", "logs/a/b.log", false, true},
		{"/** is not the directory itself", "logs/**\n", "logs", true, false},
		{"** in the middle: no directory", "a/**/b\n", "a/b", false, true},
		{"** in the middle: several", "a/**/b\n", "a/x/y/b", false, true},
		{"** in the middle: outside", "a/**/b\n", "b/a/b", false, false},
		{"** alone names everything", "**\n", "a/b.log", false, true},
		{"a run of stars inside a name is one star", "a**b.log\n", "a/x.log", false, false},
		{"? is one character", "a?c\n", "abc", false, true},
		{"? is not two", "a?c\n", "abbc", false, false},
		{"? is not none", "a?c\n", "ac", false, false},
		{"an escaped # is a name", "\\#notes\n", "#notes", false, true},
		{"an escaped ! is a name", "\\!notes\n", "!notes", false, true},
		{"an escaped * is a name", "\\*notes\n", "*notes", false, true},
		{"an escaped * is not a wildcard", "\\*notes\n", "xnotes", false, false},
		{"an escaped backslash is one", "a\\\\b\n", `a\b`, false, true},
		{"# is a comment", "# *.log\n", "x.log", false, false},
		{"an indented # is a name, not a comment", "  #notes\n", "#notes", false, false},
		{"trailing spaces are not part of the name", "foo   \n", "foo", false, true},
		{"an escaped space is", "foo\\ \n", "foo ", false, true},
		{"an escaped space is not dropped", "foo\\ \n", "foo", false, false},
		{"blank lines are nothing", "\n\n  \n", "x", false, false},
		{"CRLF ends a line", "*.log\r\n", "x.log", false, true},
		{"a lone ! is nothing", "!\n", "x", false, false},
		{"a lone / is nothing", "/\n", "x", false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ignoredBy(c.file, c.path, c.isDir); got != c.want {
				t.Errorf("%q over %q (dir %t): ignored %t, want %t", c.file, c.path, c.isDir, got, c.want)
			}
		})
	}
}

// Across directories the deeper .gitignore decides, whatever the shallower
// one said; a level without a file decides nothing.
func TestGitignoreDeeperFileDecides(t *testing.T) {
	root := parseGitignore([]byte("*.log\n!keep.log\n"))
	sub := parseGitignore([]byte("keep.log\n!trace.log\n"))
	levels := []*gitignore{root, nil, sub} // the root, a directory without a file, sub
	for path, want := range map[string]bool{
		"a/sub/keep.log":  true,  // the deeper file excludes what the root re-included
		"a/sub/trace.log": false, // the deeper file re-includes what the root excluded
		"a/sub/x.log":     true,  // the deeper file is silent, the root decides through the empty level
	} {
		if got := gitignoreIgnored(levels, strings.Split(path, "/"), false); got != want {
			t.Errorf("%s: ignored %t, want %t", path, got, want)
		}
	}
	for path, want := range map[string]bool{"keep.log": false, "trace.log": true} {
		if got := gitignoreIgnored([]*gitignore{root}, strings.Split(path, "/"), false); got != want {
			t.Errorf("%s under the root alone: ignored %t, want %t", path, got, want)
		}
	}
}

// tree writes files under a fresh temp dir and returns its real path: a
// temp dir may be spelled through a symlink, and the walk enters the root
// through its real name only.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for p, body := range files {
		name := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// pushed is what the walk of root sends and what it lists for the target
// to confirm, over the real secret deny list and the call's ignore globs.
func pushed(t *testing.T, root string, ignore ...string) (files, excluded []string) {
	t.Helper()
	c := &Client{sensitive: transfer.Open("", transfer.Config{}).SensitivePath}
	m, err := c.walk(root, root, ignore)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range m.Files {
		files = append(files, f.Path)
	}
	for _, e := range m.Excluded {
		excluded = append(excluded, e.Path+":"+e.Reason)
	}
	return files, excluded
}

func wantFiles(t *testing.T, got []string, want ...string) {
	t.Helper()
	if slices.Compare(got, want) != 0 {
		t.Errorf("files %v, want %v", got, want)
	}
}

// A .gitignore deeper in the tree decides over the root one; both files
// are sent as ordinary files.
func TestWalkDeeperGitignoreDecides(t *testing.T) {
	root := tree(t, map[string]string{
		".gitignore":     "*.log\n",
		"sub/.gitignore": "!debug.log\nkeep.log\n",
		"README":         "r",
		"root.log":       "x",
		"sub/debug.log":  "d",
		"sub/keep.log":   "k",
		"sub/other.log":  "o",
	})
	files, excluded := pushed(t, root)
	wantFiles(t, files, ".gitignore", "README", "sub/.gitignore", "sub/debug.log")
	if len(excluded) != 0 {
		t.Errorf("excluded %v", excluded)
	}
}

// An ignored directory is pruned whole: nothing inside is walked, not
// even its own .gitignore; a pattern with a trailing slash leaves a file
// of that name alone.
func TestWalkPrunesAnIgnoredDirectory(t *testing.T) {
	root := tree(t, map[string]string{
		".gitignore":                "build/\nnode_modules/\nvendor/\n",
		"build/x.o":                 "o",
		"node_modules/.gitignore":   "!*\n",
		"node_modules/pkg/index.js": "js",
		"vendor":                    "a file, not a directory",
		"keep.txt":                  "k",
	})
	files, _ := pushed(t, root)
	wantFiles(t, files, ".gitignore", "keep.txt", "vendor")
}

// What an ignored directory holds can be re-included while the directory
// itself is not excluded: git descends into it and the last pattern wins.
func TestWalkReincludesInsideAnIgnoredDirectory(t *testing.T) {
	root := tree(t, map[string]string{
		".gitignore":     "build/*\n!build/keep.txt\n",
		"build/keep.txt": "k",
		"build/sub/y.o":  "y",
		"build/x.o":      "x",
		"keep.txt":       "k",
	})
	files, _ := pushed(t, root)
	wantFiles(t, files, ".gitignore", "build/keep.txt", "keep.txt")
}

// The limit git has too: a directory a pattern with a trailing slash
// excludes is pruned, so a negation under it re-includes nothing.
func TestWalkCannotReincludeUnderAPrunedDirectory(t *testing.T) {
	root := tree(t, map[string]string{
		".gitignore":     "build/\n!build/keep.txt\n",
		"build/keep.txt": "k",
		"keep.txt":       "k",
	})
	files, _ := pushed(t, root)
	wantFiles(t, files, ".gitignore", "keep.txt")
}

// An ignored file is simply not part of what is sent: not in the manifest
// and not in Excluded either, even when the secret deny list names it.
// .reeveignore and the call's globs go on working next to it.
func TestWalkAnIgnoredFileIsNeitherSentNorExcluded(t *testing.T) {
	root := tree(t, map[string]string{
		".gitignore":      ".env\n*.tmp\n",
		".reeveignore":    "skip.me\n",
		".env":            "TOKEN=secret\n",
		"call.txt":        "c",
		"junk.tmp":        "j",
		"keep.txt":        "k",
		"keys/server.pem": "pem",
		"skip.me":         "s",
	})
	files, excluded := pushed(t, root, "call.txt")
	wantFiles(t, files, ".gitignore", ".reeveignore", "keep.txt")
	if slices.Compare(excluded, []string{"keys/server.pem:" + excludedReason}) != 0 {
		t.Errorf("excluded %v", excluded)
	}
}

// An ignored directory holding a secret-looking file is neither sent nor
// listed for the confirmation: it is not walked at all.
func TestWalkAnIgnoredDirectoryIsNotListedAsExcluded(t *testing.T) {
	root := tree(t, map[string]string{
		".gitignore":     "secrets/\n",
		"keep.txt":       "k",
		"secrets/id_rsa": "key",
	})
	files, excluded := pushed(t, root)
	wantFiles(t, files, ".gitignore", "keep.txt")
	if len(excluded) != 0 {
		t.Errorf("excluded %v", excluded)
	}
}
