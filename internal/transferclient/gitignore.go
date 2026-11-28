package transferclient

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// A push honors the .gitignore files of the tree as git does, as far as a
// walk can (gitignore(5)):
//
//   - A file's patterns apply to its directory and everything below it;
//     where two files name a path the deeper one decides, and within one
//     file the last pattern that matches decides.
//   - "!pattern" re-includes what an earlier pattern excluded.
//   - A trailing "/" matches directories only. A pattern with a "/" in it
//     is anchored to the file's directory; a bare name matches at any
//     depth below it.
//   - "*" does not cross a "/", a whole "**" segment does ("**/" leading,
//     "/**" trailing, "/**/" in the middle); "?" is one character; a
//     backslash makes the next character literal, so "\#x", "\!x" and
//     "\*x" are names; "#" starts a comment; trailing spaces are not part
//     of a name unless escaped; a blank line is nothing. Character
//     classes "[...]" are not read: a "[" is a literal one.
//
// The limit is git's own: an ignored directory is pruned whole, so a
// negation under it re-includes nothing. Git cannot re-include a file
// under an excluded directory either, since it never descends into one;
// the way round is to exclude its contents ("build/*" and "!build/keep")
// rather than the directory ("build/").
//
// An ignored file is not part of what is sent at all: neither in the
// manifest nor under excluded, which is only what the target must
// confirm. The .gitignore files themselves are sent as ordinary files.

// gitignore holds the patterns of one .gitignore file, in file order.
type gitignore struct {
	patterns []gitignorePattern
}

// gitignorePattern is one line of a .gitignore: negated re-includes,
// dirOnly is a trailing "/", anchored is a "/" anywhere but at the end
// (the pattern is relative to the file's directory, otherwise it matches
// the name at any depth), and parts is the pattern cut on "/", each part
// a glob over one name or the whole part "**".
type gitignorePattern struct {
	negated  bool
	dirOnly  bool
	anchored bool
	parts    []string
}

// parseGitignore reads the patterns of a .gitignore file's bytes.
func parseGitignore(raw []byte) *gitignore {
	g := &gitignore{}
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if p, ok := parseGitignoreLine(line); ok {
			g.patterns = append(g.patterns, p)
		}
	}
	return g
}

// parseGitignoreLine is one line: a comment or a blank line is nothing,
// then the trailing spaces go, then a leading "!" and a trailing "/" are
// flags rather than characters.
func parseGitignoreLine(line string) (gitignorePattern, bool) {
	if line == "" || line[0] == '#' {
		return gitignorePattern{}, false
	}
	line = trimTrailingSpaces(line)
	var p gitignorePattern
	if strings.HasPrefix(line, "!") {
		p.negated, line = true, line[1:]
	}
	if strings.HasSuffix(line, "/") {
		p.dirOnly, line = true, line[:len(line)-1]
	}
	if line == "" {
		return gitignorePattern{}, false
	}
	p.anchored = strings.Contains(line, "/")
	p.parts = strings.Split(strings.TrimPrefix(line, "/"), "/")
	return p, true
}

// trimTrailingSpaces cuts the spaces at the end of a .gitignore line,
// stopping at an escaped one; a backslash at the very end is kept.
func trimTrailingSpaces(s string) string {
	last := -1
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ':
			if last < 0 {
				last = i
			}
			continue
		case '\\':
			i++
		}
		last = -1
	}
	if last < 0 {
		return s
	}
	return s[:last]
}

// readGitignore is the .gitignore of dir, or nil when there is none. A
// directory or a symlink of that name is none: the first is not a file to
// read and the walk refuses the second as an entry. Anything else that
// stops the read fails, since sending what a pattern meant to leave out
// is the worse half.
func readGitignore(dir string) (*gitignore, error) {
	name := filepath.Join(dir, ".gitignore")
	info, err := os.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil
	}
	raw, err := os.ReadFile(name) // #nosec G304 -- the push's own tree
	if err != nil {
		return nil, err
	}
	return parseGitignore(raw), nil
}

// ignored is the file's decision over the path, parts being its names
// relative to the file's directory: the last pattern that matches
// decides, so match is whether one did and ignore its verdict.
func (g *gitignore) ignored(parts []string, isDir bool) (match, ignore bool) {
	if g == nil {
		return false, false
	}
	for i := len(g.patterns) - 1; i >= 0; i-- {
		if g.patterns[i].matches(parts, isDir) {
			return true, !g.patterns[i].negated
		}
	}
	return false, false
}

// matches reports whether the pattern names the path under its file's
// directory.
func (p gitignorePattern) matches(parts []string, isDir bool) bool {
	if p.dirOnly && !isDir {
		return false
	}
	pat := p.parts
	if !p.anchored {
		pat = append([]string{"**"}, pat...)
	}
	return globSegments(pat, parts)
}

// gitignoreIgnored is what the .gitignore files of the directories over
// a path say: levels[i] is the file of the directory i names up from the
// path's own (nil is none), len(levels) being len(parts), so the path is
// parts[i:] to the file of levels[i]. The deepest file that says
// something decides.
func gitignoreIgnored(levels []*gitignore, parts []string, isDir bool) bool {
	for i := len(levels) - 1; i >= 0; i-- {
		if match, ignore := levels[i].ignored(parts[i:], isDir); match {
			return ignore
		}
	}
	return false
}

// globSegments reports whether pat names path, a name each: a "**" part
// takes any run of names, none included, except that a trailing "/**"
// is what is inside the directory and not the directory itself.
func globSegments(pat, path []string) bool {
	if len(pat) == 0 {
		return len(path) == 0
	}
	if pat[0] == "**" {
		if len(pat) == 1 && len(path) == 0 {
			return false
		}
		for n := 0; n <= len(path); n++ {
			if globSegments(pat[1:], path[n:]) {
				return true
			}
		}
		return false
	}
	if len(path) == 0 || !globName(pat[0], path[0]) {
		return false
	}
	return globSegments(pat[1:], path[1:])
}

// globName reports whether one part of a pattern names one name: "*" is
// any run of characters (a run of stars is one), "?" is one character, a
// backslash makes the next character literal and a trailing one is a
// backslash. The last star met is backtracked to when the rest fails.
func globName(pat, name string) bool {
	runes := []rune(name)
	var p, n int // offset into pat, into runes
	starP, starN := -1, 0
	for n < len(runes) {
		matched := false
		if p < len(pat) {
			switch pat[p] {
			case '*':
				for p < len(pat) && pat[p] == '*' {
					p++
				}
				starP, starN = p, n
				continue
			case '?':
				p, n, matched = p+1, n+1, true
			default:
				if pat[p] == '\\' && p+1 < len(pat) {
					p++
				}
				c, w := utf8.DecodeRuneInString(pat[p:])
				if matched = c == runes[n]; matched {
					p, n = p+w, n+1
				}
			}
		}
		if !matched {
			if starP < 0 {
				return false
			}
			starN++
			p, n = starP, starN
		}
	}
	for p < len(pat) && pat[p] == '*' {
		p++
	}
	return p == len(pat)
}
