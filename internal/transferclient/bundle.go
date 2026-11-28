package transferclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// ErrNotRepo is a path that is not a git work tree: not a repository, a
// bare one, or not a directory at all.
var ErrNotRepo = errors.New("not a git work tree")

// ErrNoHead is a repository whose HEAD is unborn: there is nothing to
// bundle.
var ErrNoHead = errors.New("the repository has no commit")

// wipRef is the ref the WIP commit is written to, in the temporary clone
// only: it never exists in the user's repository.
const wipRef = "refs/heads/reeve-wip"

// Bundle turns a git repository into a git bundle (PROTOCOL section
// 8.3): sync "head" is HEAD alone; sync "wip" is HEAD plus the working
// tree's uncommitted changes as one commit on top of HEAD, message
// "reeve: WIP"; when the tree is clean that commit is HEAD itself. The
// user's repository is only read: the commit is built in a temporary
// shared clone (alternates, nothing copied) over a temporary index, so
// the user's index, HEAD and refs are never touched, and a commit's rules
// decide what travels (.gitignore and the repository's exclude file;
// ignored files are not sent).
//
// repo is an absolute path inside the work tree (a subdirectory of one
// names the whole of it) and tmp a directory the caller owns and
// removes. The answer is the bundle's path, a file alone in its own
// directory under tmp so that directory pushes as one file, and base,
// the commit the agent's work is diffed against: the WIP commit for wip,
// HEAD for head, an object the bundle carries either way. ErrNotRepo and
// ErrNoHead name the two refusals; anything else is git's own failure,
// with its stderr, and a caller that went away gets its context's error.
func Bundle(ctx context.Context, repo, sync, tmp string) (path, base string, err error) {
	if sync != "wip" && sync != "head" {
		return "", "", fmt.Errorf("transferclient: bundle: sync %q is neither wip nor head", sync)
	}
	env := gitEnv()
	// refusal is a lookup that failed: the caller's context error when
	// the caller went away, else the named refusal with git's reason.
	refusal := func(err, named error, what string) error {
		if ctx.Err() != nil {
			return fmt.Errorf("transferclient: bundle: %s: %w", repo, ctx.Err())
		}
		return fmt.Errorf("%w: %s: %s", named, repo, reason(err, what))
	}
	// The repository, as a work tree: known by its top from here on.
	out, err := git(ctx, env, "", repo, "rev-parse", "--is-inside-work-tree")
	if err != nil || strings.TrimSpace(out) != "true" {
		return "", "", refusal(err, ErrNotRepo, "not a work tree")
	}
	top, err := git(ctx, env, "", repo, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", "", refusal(err, ErrNotRepo, "not a work tree")
	}
	top = filepath.FromSlash(strings.TrimSpace(top))
	head, err := git(ctx, env, "", top, "rev-parse", "--verify", "HEAD")
	if err != nil {
		// rev-parse refuses an unborn HEAD: nothing to bundle.
		return "", "", refusal(err, ErrNoHead, "HEAD names no commit")
	}
	head = strings.TrimSpace(head)
	dir := filepath.Join(tmp, "bundle")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("transferclient: bundle: %s: %w", dir, err)
	}
	path = filepath.Join(dir, "repo.bundle")
	if sync == "head" {
		return path, head, createBundle(ctx, env, "", top, path, headRefs(ctx, env, top))
	}

	// wip: the shared clone holds the WIP commit; the original tree is
	// staged into a temporary index through the clone's git directory,
	// with the repository's own exclude file, as a commit there would
	// see it.
	src := filepath.Join(tmp, "src")
	if _, err := git(ctx, env, "", "", "clone", "--quiet", "--shared", "--no-checkout", top, src); err != nil {
		return "", "", fmt.Errorf("transferclient: bundle: clone: %w", err)
	}
	gitDir := filepath.Join(src, ".git")
	staging := append(gitEnv(), "GIT_INDEX_FILE="+filepath.Join(tmp, "index"))
	exclude := excludeFile(ctx, env, top)
	if _, err := git(ctx, staging, gitDir, top, "-c", "core.excludesFile="+exclude, "add", "-A"); err != nil {
		return "", "", fmt.Errorf("transferclient: bundle: add: %w", err)
	}
	tree, err := git(ctx, staging, gitDir, "", "write-tree")
	if err != nil {
		return "", "", fmt.Errorf("transferclient: bundle: write-tree: %w", err)
	}
	committed, _ := git(ctx, env, "", top, "rev-parse", "HEAD^{tree}")
	refs := headRefs(ctx, env, top)
	if strings.TrimSpace(tree) == strings.TrimSpace(committed) {
		// Clean: the WIP commit is HEAD.
		return path, head, createBundle(ctx, env, "", top, path, refs)
	}
	wip, err := git(ctx, withIdent(ctx, env, top), gitDir, "", "commit-tree", strings.TrimSpace(tree), "-p", head, "-m", "reeve: WIP")
	if err != nil {
		return "", "", fmt.Errorf("transferclient: bundle: commit-tree: %w", err)
	}
	base = strings.TrimSpace(wip)
	if _, err := git(ctx, env, gitDir, "", "update-ref", wipRef, base); err != nil {
		return "", "", fmt.Errorf("transferclient: bundle: update-ref: %w", err)
	}
	if err := createBundle(ctx, env, gitDir, "", path, append(refs, wipRef)); err != nil {
		return "", "", fmt.Errorf("transferclient: bundle: bundle create: %w", err)
	}
	return path, base, nil
}

// headRefs is how HEAD is bundled: as HEAD, plus the branch it names
// when it is a symbolic ref, so a clone of the bundle checks that branch
// out. HEAD alone would leave the clone to guess its branch from its own
// configuration (init.defaultBranch), and a guess that misses leaves it
// with nothing checked out.
func headRefs(ctx context.Context, env []string, repo string) []string {
	refs := []string{"HEAD"}
	if named, err := git(ctx, env, "", repo, "symbolic-ref", "-q", "HEAD"); err == nil && strings.TrimSpace(named) != "" {
		refs = append(refs, strings.TrimSpace(named))
	}
	return refs
}

// createBundle writes the refs to path, as git names them.
func createBundle(ctx context.Context, env []string, gitDir, repo, path string, refs []string) error {
	args := append([]string{"bundle", "create", "--quiet", path}, refs...)
	if _, err := git(ctx, env, gitDir, repo, args...); err != nil {
		return fmt.Errorf("transferclient: bundle: bundle create: %w", err)
	}
	return nil
}

// excludeFile is the repository's own exclude file, which the clone does
// not carry: the staging reads it where the repository keeps it.
func excludeFile(ctx context.Context, env []string, repo string) string {
	p, err := git(ctx, env, "", repo, "rev-parse", "--git-path", "info/exclude")
	if err != nil {
		return filepath.Join(repo, ".git", "info", "exclude")
	}
	p = filepath.FromSlash(strings.TrimSpace(p))
	if !filepath.IsAbs(p) {
		p = filepath.Join(repo, p)
	}
	return p
}

// withIdent is env with GIT_AUTHOR_NAME, GIT_AUTHOR_EMAIL,
// GIT_COMMITTER_NAME and GIT_COMMITTER_EMAIL filled in where the
// environment does not carry them, from the repository's configuration
// when it names them and else as reeve: commit-tree refuses an empty
// identity, and a machine without user.email still has work to send.
func withIdent(ctx context.Context, env []string, repo string) []string {
	has := func(keys ...string) bool {
		for _, k := range keys {
			if _, ok := lookupEnv(env, k); !ok {
				return false
			}
		}
		return true
	}
	name, email := "reeve", "reeve@localhost"
	if !has("GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME") {
		if v, err := git(ctx, env, "", repo, "config", "--get", "user.name"); err == nil && strings.TrimSpace(v) != "" {
			name = strings.TrimSpace(v)
		}
	}
	if !has("GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL") {
		if v, err := git(ctx, env, "", repo, "config", "--get", "user.email"); err == nil && strings.TrimSpace(v) != "" {
			email = strings.TrimSpace(v)
		}
	}
	for _, kv := range [][2]string{{"GIT_AUTHOR_NAME", name}, {"GIT_COMMITTER_NAME", name}, {"GIT_AUTHOR_EMAIL", email}, {"GIT_COMMITTER_EMAIL", email}} {
		if _, ok := lookupEnv(env, kv[0]); !ok {
			env = append(env, kv[0]+"="+kv[1])
		}
	}
	return env
}

// gitEnv is the proxy's environment without the git variables a caller
// may carry: every call here names its git directory, work tree and index
// itself, and an inherited one would point git at another repository.
func gitEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if strings.EqualFold(k, "GIT_DIR") || strings.EqualFold(k, "GIT_WORK_TREE") || strings.EqualFold(k, "GIT_INDEX_FILE") {
			continue
		}
		env = append(env, kv)
	}
	return env
}

// lookupEnv is os.LookupEnv over env; names compare without case, as
// Windows reads them.
func lookupEnv(env []string, key string) (string, bool) {
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && strings.EqualFold(k, key) {
			return v, true
		}
	}
	return "", false
}

// git runs one git command bounded by ctx, without a shell, and answers
// its stdout. With gitDir it runs over that git directory, with the work
// tree tree when one is named (the staging calls); else over the
// directory dir (-C; none when empty). A failure carries git's stderr; a
// caller that went away gets its context's error.
func git(ctx context.Context, env []string, gitDir, dir string, args ...string) (string, error) {
	full := make([]string, 0, len(args)+4)
	switch {
	case gitDir != "":
		full = append(full, "--git-dir="+gitDir)
		if dir != "" {
			full = append(full, "--work-tree="+dir)
		}
	case dir != "":
		full = append(full, "-C", dir)
	}
	full = append(full, args...)
	cmd := exec.CommandContext(ctx, "git", full...) // #nosec G204 -- fixed git subcommands over the caller's paths, no shell.
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		return "", fmt.Errorf("git %s: %w", strings.Join(args, " "), ctx.Err())
	}
	if err != nil {
		return stdout.String(), fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// reason is the last line of err's text (git's stderr as it was kept),
// else fallback.
func reason(err error, fallback string) string {
	if err == nil {
		return fallback
	}
	lines := strings.Split(strings.TrimSpace(err.Error()), "\n")
	return lines[len(lines)-1]
}
