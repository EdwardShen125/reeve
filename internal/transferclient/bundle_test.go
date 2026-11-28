package transferclient

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// put writes body to p, creating its directory.
func put(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// gitT is one git command over dir, answering its trimmed stdout; the
// test fails on a git that is missing or refuses. Git on PATH is a
// prerequisite of these tests, never a skip.
func gitT(t *testing.T, dir string, args ...string) string {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("git on PATH is a prerequisite of the bundle tests: %v", err)
	}
	cmd := exec.Command(git, append([]string{"-C", dir}, args...)...)
	cmd.Env = plainEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s in %s: %v\n%s", strings.Join(args, " "), dir, err, out)
	}
	return strings.TrimSpace(string(out))
}

// plainEnv is the test's own git environment: the process's, without the
// git variables a test plants to prove the bundle ignores them.
func plainEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if k == "GIT_DIR" || k == "GIT_WORK_TREE" || k == "GIT_INDEX_FILE" {
			continue
		}
		env = append(env, kv)
	}
	return env
}

// ident is how the fixture commits: a name and an email on every call,
// since the fixture's home holds no git configuration.
var ident = []string{"-c", "user.name=reeve test", "-c", "user.email=reeve@test"}

// commit runs one git command with the fixture's identity.
func commit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	return gitT(t, dir, append(append([]string{}, ident...), args...)...)
}

// gitHome keeps the fixture's git away from the developer's own
// configuration: HOME and USERPROFILE both, since git reads one or the
// other by platform, and XDG_CONFIG_HOME for git's second look.
func gitHome(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
}

// repoFixture is a repository with one commit, under a directory whose
// name has a space (the commands run without a shell).
type repoFixture struct {
	repo string // the work tree
	head string
}

func newRepoFixture(t *testing.T) *repoFixture {
	t.Helper()
	gitHome(t)
	repo := filepath.Join(t.TempDir(), "my repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	gitT(t, repo, "init", "-q", "-b", "main")
	put(t, filepath.Join(repo, ".gitignore"), "ignored.log\n")
	put(t, filepath.Join(repo, "tracked.txt"), "one\n")
	gitT(t, repo, "add", "-A")
	commit(t, repo, "commit", "-q", "-m", "one")
	return &repoFixture{repo: repo, head: gitT(t, repo, "rev-parse", "HEAD")}
}

// dirty adds the changes a WIP commit carries: a tracked file changed and
// an untracked file, and an ignored one that must not travel.
func (r *repoFixture) dirty(t *testing.T) {
	t.Helper()
	put(t, filepath.Join(r.repo, "tracked.txt"), "two\n")
	put(t, filepath.Join(r.repo, "untracked.txt"), "new\n")
	put(t, filepath.Join(r.repo, "ignored.log"), "noise\n")
}

// gitExit is the exit status of one git command over dir; 1 is a normal
// answer of --quiet, so it is returned rather than fatal.
func gitExit(t *testing.T, dir string, args ...string) int {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("git on PATH is a prerequisite of the bundle tests: %v", err)
	}
	cmd := exec.Command(git, append([]string{"-C", dir}, args...)...)
	cmd.Env = plainEnv()
	err = cmd.Run()
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	t.Fatalf("git %s in %s: %v", strings.Join(args, " "), dir, err)
	return -1
}

// repoState is what the user's repository must be left as: its status,
// HEAD, the index file's bytes and its refs.
type repoState struct {
	status string
	head   string
	index  []byte
	refs   string
}

func (r *repoFixture) state(t *testing.T) repoState {
	t.Helper()
	// status refreshes the index's stat cache itself, so it runs before
	// the index is read: a later change is the bundle's, not status's.
	st := repoState{
		status: gitT(t, r.repo, "status", "--porcelain"),
		head:   gitT(t, r.repo, "rev-parse", "HEAD"),
		refs:   gitT(t, r.repo, "for-each-ref", "--format=%(refname) %(objectname)"),
	}
	index, err := os.ReadFile(filepath.Join(r.repo, ".git", "index"))
	if err != nil {
		t.Fatal(err)
	}
	st.index = index
	return st
}

// cloneOf clones the bundle into a fresh directory, as the target
// materializes it.
func cloneOf(t *testing.T, bundle string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "worktree")
	// Not --quiet: a clone that found nothing to check out exits 0, and
	// only its warning says so. The bytes are the bundle's, as the target
	// materializes them: no line-ending conversion by the local git.
	gitT(t, filepath.Dir(dst), "-c", "core.autocrlf=false", "clone", bundle, dst)
	// Recorded in the clone too, as the target records it in the worktree,
	// so a later checkout there keeps the bytes.
	gitT(t, dst, "config", "core.autocrlf", "false")
	if gitT(t, dst, "rev-parse", "-q", "--verify", "HEAD") == "" {
		t.Fatalf("a clone of %s has nothing checked out", bundle)
	}
	return dst
}

// bundleHeads is `git bundle list-heads` as ref → sha.
func bundleHeads(t *testing.T, bundle string) map[string]string {
	t.Helper()
	heads := map[string]string{}
	for _, line := range strings.Split(gitT(t, t.TempDir(), "bundle", "list-heads", bundle), "\n") {
		sha, ref, ok := strings.Cut(line, " ")
		if !ok || sha == "" || ref == "" {
			t.Fatalf("list-heads line %q", line)
		}
		heads[ref] = sha
	}
	return heads
}

// assertOnlyFile is that the bundle is a non-empty regular file, alone in
// its directory: that directory is what the proxy pushes as one file.
func assertOnlyFile(t *testing.T, path string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || !entries[0].Type().IsRegular() || entries[0].Name() != filepath.Base(path) {
		t.Fatalf("the bundle's directory holds more than the bundle: %v", entries)
	}
	if info, err := os.Stat(path); err != nil || info.Size() == 0 {
		t.Fatalf("the bundle %s: %v", path, err)
	}
}

// WIP: HEAD plus the dirty tree as a commit on top, with the untracked
// file and without the ignored one, in a bundle that lists HEAD and
// refs/heads/reeve-wip; the user's repository is as it was: same status,
// HEAD, index and refs, and nothing left under .git. A caller's GIT_DIR,
// GIT_WORK_TREE and GIT_INDEX_FILE do not reach git.
func TestBundleWIPCarriesTheDirtyTreeAndLeavesTheRepositoryAlone(t *testing.T) {
	r := newRepoFixture(t)
	r.dirty(t)
	t.Setenv("GIT_DIR", filepath.Join(t.TempDir(), "nowhere"))
	t.Setenv("GIT_WORK_TREE", filepath.Join(t.TempDir(), "elsewhere"))
	t.Setenv("GIT_INDEX_FILE", filepath.Join(t.TempDir(), "other-index"))
	before := r.state(t)

	tmp := t.TempDir()
	path, base, err := Bundle(t.Context(), r.repo, "wip", tmp)
	if err != nil {
		t.Fatalf("bundle wip: %v", err)
	}
	if !filepath.IsAbs(path) || filepath.Dir(filepath.Dir(path)) != filepath.Clean(tmp) {
		t.Fatalf("the bundle is not under %s: %s", tmp, path)
	}
	assertOnlyFile(t, path)
	if base == r.head || len(base) != 40 || strings.ToLower(base) != base {
		t.Fatalf("base %q is not a new commit", base)
	}
	heads := bundleHeads(t, path)
	if heads["HEAD"] != r.head || heads["refs/heads/reeve-wip"] != base {
		t.Fatalf("the bundle's heads %v, want HEAD %s and reeve-wip %s", heads, r.head, base)
	}
	// The target's checkout of the WIP commit: the change and the new
	// file, not the ignored one; the commit is on HEAD with the message
	// the proxy writes.
	wt := cloneOf(t, path)
	gitT(t, wt, "checkout", "--quiet", base)
	for p, want := range map[string]string{"tracked.txt": "two\n", "untracked.txt": "new\n", ".gitignore": "ignored.log\n"} {
		got, err := os.ReadFile(filepath.Join(wt, p))
		if err != nil || string(got) != want {
			t.Errorf("%s in the checkout: %q, want %q (%v)", p, got, want, err)
		}
	}
	if _, err := os.Stat(filepath.Join(wt, "ignored.log")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the ignored file travelled: %v", err)
	}
	if parent := gitT(t, wt, "rev-parse", base+"^"); parent != r.head {
		t.Errorf("the WIP commit's parent is %s, want HEAD %s", parent, r.head)
	}
	if msg := gitT(t, wt, "log", "-1", "--format=%s", base); msg != "reeve: WIP" {
		t.Errorf("the WIP commit's message is %q", msg)
	}
	after := r.state(t)
	if !reflect.DeepEqual(after, before) {
		t.Fatalf("the user's repository changed:\n before %+v\n after  %+v", before, after)
	}
	if strings.Contains(after.refs, "reeve-wip") {
		t.Fatalf("a reeve-wip ref was left in the user's repository: %s", after.refs)
	}
	// The index is HEAD's: nothing of the WIP commit was staged there.
	if exit := gitExit(t, r.repo, "diff", "--cached", "--quiet"); exit != 0 {
		t.Fatalf("git diff --cached --quiet exited %d", exit)
	}
}

// WIP over a clean tree: the WIP commit is HEAD, so base is HEAD and the
// bundle is bundled as for head (the branch, no second commit).
func TestBundleWIPOnACleanTreeIsHEAD(t *testing.T) {
	r := newRepoFixture(t)
	before := r.state(t)
	path, base, err := Bundle(t.Context(), r.repo, "wip", t.TempDir())
	if err != nil {
		t.Fatalf("bundle wip: %v", err)
	}
	assertOnlyFile(t, path)
	if base != r.head {
		t.Fatalf("base %s, want HEAD %s", base, r.head)
	}
	// Bundled as for head: HEAD and the branch it names, and no second
	// commit. HEAD is spelled out so a clone never guesses its branch.
	if heads := bundleHeads(t, path); !reflect.DeepEqual(heads, map[string]string{"HEAD": r.head, "refs/heads/main": r.head}) {
		t.Fatalf("the bundle's heads %v, want HEAD and main at %s alone", heads, r.head)
	}
	if wt := cloneOf(t, path); gitT(t, wt, "rev-parse", "HEAD") != r.head {
		t.Fatalf("the checkout is at %s", gitT(t, wt, "rev-parse", "HEAD"))
	}
	if after := r.state(t); !reflect.DeepEqual(after, before) {
		t.Fatalf("the user's repository changed: %+v", after)
	}
}

// HEAD only: base is HEAD and the bundle carries HEAD, from a branch HEAD
// (bundled as the branch it names, so the checkout is on it) and from a
// detached one; the working tree's changes do not travel, and a
// subdirectory of the repository is its work tree too.
func TestBundleHeadCarriesHEADFromABranchAndFromADetachedHEAD(t *testing.T) {
	for _, detached := range []bool{false, true} {
		r := newRepoFixture(t)
		r.dirty(t)
		if detached {
			gitT(t, r.repo, "checkout", "--quiet", "--detach", "HEAD")
		}
		before := r.state(t)
		path, base, err := Bundle(t.Context(), r.repo, "head", t.TempDir())
		if err != nil {
			t.Fatalf("bundle head (detached %v): %v", detached, err)
		}
		assertOnlyFile(t, path)
		if base != r.head {
			t.Errorf("base %s, want HEAD %s", base, r.head)
		}
		want := map[string]string{"HEAD": r.head}
		if !detached {
			// A branch is bundled beside HEAD, so the clone is on it.
			want["refs/heads/main"] = r.head
		}
		if heads := bundleHeads(t, path); !reflect.DeepEqual(heads, want) {
			t.Errorf("the bundle's heads %v, want %v", heads, want)
		}
		wt := cloneOf(t, path)
		if !detached && gitT(t, wt, "symbolic-ref", "-q", "HEAD") != "refs/heads/main" {
			t.Errorf("the clone's HEAD is not on main")
		}
		if got := gitT(t, wt, "rev-parse", "HEAD"); got != r.head {
			t.Errorf("the checkout is at %s, want %s", got, r.head)
		}
		if got, _ := os.ReadFile(filepath.Join(wt, "tracked.txt")); string(got) != "one\n" {
			t.Errorf("tracked.txt in the checkout: %q", got)
		}
		if _, err := os.Stat(filepath.Join(wt, "untracked.txt")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the dirty tree travelled with head: %v", err)
		}
		if after := r.state(t); !reflect.DeepEqual(after, before) {
			t.Errorf("the user's repository changed: %+v", after)
		}
	}
	// A subdirectory of the work tree names the repository.
	r := newRepoFixture(t)
	sub := filepath.Join(r.repo, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, base, err := Bundle(t.Context(), sub, "head", t.TempDir()); err != nil || base != r.head {
		t.Fatalf("bundle from a subdirectory: %s %v", base, err)
	}
}

// What cannot be bundled is named, by path: a path that is a file, a
// directory that is not a repository and a bare repository are ErrNotRepo;
// a repository without a commit is ErrNoHead for either sync. A sync that
// is neither is refused, and a canceled caller gets its error, with no
// bundle; the index bytes are compared as bytes (a status that refreshed
// the stat cache is not a change).
func TestBundleNamesWhatItCannotBundle(t *testing.T) {
	gitHome(t)
	file := filepath.Join(t.TempDir(), "a file")
	put(t, file, "x")
	plain := t.TempDir()
	bare := filepath.Join(t.TempDir(), "bare.git")
	gitT(t, filepath.Dir(bare), "init", "-q", "--bare", bare)
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.MkdirAll(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	gitT(t, empty, "init", "-q", "-b", "main")
	r := newRepoFixture(t)

	for _, sync := range []string{"wip", "head"} {
		for _, c := range []struct {
			name, dir string
			want      error
		}{
			{"a file", file, ErrNotRepo},
			{"not a repository", plain, ErrNotRepo},
			{"a bare repository", bare, ErrNotRepo},
			{"no commit", empty, ErrNoHead},
		} {
			tmp := t.TempDir()
			path, base, err := Bundle(t.Context(), c.dir, sync, tmp)
			if !errors.Is(err, c.want) || !strings.Contains(err.Error(), c.dir) {
				t.Errorf("%s (%s): %v, want %v naming the path", c.name, sync, err, c.want)
			}
			if path != "" || base != "" {
				t.Errorf("%s (%s): answered %q %q with an error", c.name, sync, path, base)
			}
		}
	}
	if _, _, err := Bundle(t.Context(), r.repo, "none", t.TempDir()); err == nil || !strings.Contains(err.Error(), `"none"`) {
		t.Errorf("sync none: %v", err)
	}
	tmp := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if path, _, err := Bundle(ctx, r.repo, "head", tmp); !errors.Is(err, context.Canceled) || path != "" {
		t.Errorf("a canceled caller: %s %v", path, err)
	}
	// The original index is still the bytes it was.
	if index, err := os.ReadFile(filepath.Join(r.repo, ".git", "index")); err != nil || !bytes.Equal(index, r.state(t).index) {
		t.Errorf("the index changed: %v", err)
	}
}
