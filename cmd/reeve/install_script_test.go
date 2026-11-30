//go:build !windows

package main

// scripts/install.sh against the release install_script_fixture_test.go
// makes. The script runs with a PATH holding only the tools it needs, each
// a symlink to this machine's: no minisign and no gh unless a test puts
// them there (a stub gh recording its arguments, a stub or the real
// minisign; no CI runner has the real one, and that test's skip is the
// capability gate: the hash-checked path is what every runner verifies).

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// installStub is the `reeve` the test archive holds: a shell script that
// answers `version` with the line the tests look for.
var installStub = []byte(`#!/bin/sh
if [ "${1:-}" = version ]; then
	echo "reeve test ` + installTestVersion + `"
	exit 0
fi
echo "install stub: not reeve: $*" >&2
exit 1
`)

// toolPath is a PATH holding only what install.sh needs (each a symlink to
// this machine's copy), plus the files named in extra under their base
// names: a stub gh, or a minisign.
func toolPath(t *testing.T, extra ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"curl", "tar", "gzip", "awk", "tr", "uname", "mktemp", "rm", "mkdir", "cp", "mv", "chmod", "cat", "shasum", "sha256sum"} {
		p, err := exec.LookPath(name)
		if err != nil {
			continue // shasum or sha256sum by platform; the script refuses when neither is there
		}
		if err := os.Symlink(p, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range extra {
		if err := os.Symlink(p, filepath.Join(dir, filepath.Base(p))); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// runInstall runs scripts/install.sh under sh with path as PATH and the
// environment the scripts read: the release's manifest and key, installDir
// as REEVE_INSTALL_DIR, and overrides beside them (a key of overrides
// replaces the default). It returns the combined output and the exit code:
// a script that ran and failed is a result, not a test error.
func runInstall(t *testing.T, path, installDir string, r *installRelease, overrides map[string]string, args ...string) (string, int) {
	t.Helper()
	home := t.TempDir()
	cmd := exec.Command("/bin/sh", append([]string{filepath.Join("..", "..", "scripts", "install.sh")}, args...)...)
	env := map[string]string{
		"PATH":               path,
		"HOME":               home,
		"TMPDIR":             home,
		"REEVE_INSTALL_DIR":  installDir,
		"REEVE_MANIFEST_URL": r.URL + "/manifest.json",
		"REEVE_RELEASE_KEY":  r.KeyLine,
	}
	for k, v := range overrides {
		env[k] = v
	}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("running install.sh: %v\n%s", err, out)
	}
	return string(out), ee.ExitCode()
}

// ghStub is a gh that records its arguments to REEVE_TEST_GH_LOG and serves
// `release download` from REEVE_TEST_RELEASE_DIR: the private repository's
// way in, without a GitHub.
func ghStub(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gh")
	script := `#!/bin/sh
set -eu
echo "$@" >> "$REEVE_TEST_GH_LOG"
[ "$1" = auth ] && exit 0
tag=""
dir=""
patterns=""
while [ $# -gt 0 ]; do
	case "$1" in
	release | download | --repo | --clobber) ;;
	--pattern)
		patterns="$patterns $2"
		shift
		;;
	--dir)
		dir="$2"
		shift
		;;
	*)
		tag="$1"
		;;
	esac
	shift
done
for p in $patterns; do cp "$REEVE_TEST_RELEASE_DIR/$p" "$dir/$p"; done
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// minisignStub is a minisign that records its arguments to
// REEVE_TEST_MINISIGN_LOG and refuses when REEVE_TEST_MINISIGN_FAIL is 1.
func minisignStub(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "minisign")
	script := `#!/bin/sh
echo "$@" >> "$REEVE_TEST_MINISIGN_LOG"
[ "${REEVE_TEST_MINISIGN_FAIL:-}" = 1 ] && exit 1
exit 0
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// lastLine is the script's last output line: an error is one line from
// install.sh and exit 1, so it is the die's.
func lastLine(out string) string {
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	return lines[len(lines)-1]
}

// The documented path on a machine without minisign: the manifest's
// signature cannot be checked, the archive's hash is, the warning says so,
// and the install completes: the binary in place with mode 755, its version
// line, the PATH line when the directory is not on PATH, the next steps.
func TestInstallScriptHashChecked(t *testing.T) {
	r := newInstallRelease(t, installStub)
	installDir := filepath.Join(t.TempDir(), "bin")
	out, code := runInstall(t, toolPath(t), installDir, r, nil)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, want := range []string{
		"warning: manifest not signed-verified (minisign not found); archive hash checked",
		"reeve " + installTestVersion + " installed: " + installDir + "/reeve",
		"reeve test " + installTestVersion,
		`export PATH="` + installDir + `:$PATH"`,
		"reeve doctor",
		"reeve service install",
		"reeve setup",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	assertInstalled(t, installDir, installStub)
	// The manifest, its signature and this platform's archive were fetched,
	// and nothing else.
	hits := strings.Join(r.Hits(), "\n")
	for _, want := range []string{"/manifest.json", "/manifest.json.minisig", "/" + r.Archive} {
		if !strings.Contains(hits, want) {
			t.Errorf("not fetched: %s in:\n%s", want, hits)
		}
	}
}

// With the directory already on PATH the PATH line is not printed.
func TestInstallScriptNoPATHLineWhenOnPATH(t *testing.T) {
	r := newInstallRelease(t, installStub)
	installDir := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(installDir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := toolPath(t) + string(os.PathListSeparator) + installDir
	out, code := runInstall(t, path, installDir, r, nil)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if strings.Contains(out, "export PATH") {
		t.Errorf("the PATH line was printed though the directory is on PATH:\n%s", out)
	}
}

// A tampered archive fails the hash check, names the mismatch in the one
// error line, exits 1, and installs nothing.
func TestInstallScriptTamperedArchive(t *testing.T) {
	r := newInstallRelease(t, installStub)
	r.Tamper("/"+r.Archive, []byte("not the archive"))
	installDir := filepath.Join(t.TempDir(), "bin")
	out, code := runInstall(t, toolPath(t), installDir, r, nil)
	if code != 1 {
		t.Fatalf("exit %d, want 1:\n%s", code, out)
	}
	if last := lastLine(out); !strings.HasPrefix(last, "install.sh: sha256 mismatch for "+r.Archive) {
		t.Errorf("the mismatch is not the one error line:\n%s", out)
	}
	if _, err := os.Stat(installDir); !os.IsNotExist(err) {
		t.Errorf("the install directory was created: %v", err)
	}
}

// A private repository answers 404 to every anonymous download; without gh
// the script says so, names `gh auth login`, and exits 1 before installing.
func TestInstallScriptPrivateRepositoryWithoutGH(t *testing.T) {
	r := newInstallRelease(t, installStub)
	r.Private()
	installDir := filepath.Join(t.TempDir(), "bin")
	out, code := runInstall(t, toolPath(t), installDir, r, nil)
	if code != 1 {
		t.Fatalf("exit %d, want 1:\n%s", code, out)
	}
	last := lastLine(out)
	if !strings.HasPrefix(last, "install.sh: ") || !strings.Contains(last, "gh auth login") || !strings.Contains(last, "private") {
		t.Errorf("the private-repo message is not the one error line naming the way in:\n%s", out)
	}
	if _, err := os.Stat(installDir); !os.IsNotExist(err) {
		t.Errorf("the install directory was created: %v", err)
	}
}

// The private repository with gh: the manifest, its signature and the
// archive come through `gh release download` of the tag asked for, with the
// exact names, and the install completes.
func TestInstallScriptGHFallback(t *testing.T) {
	r := newInstallRelease(t, installStub)
	r.Private()
	installDir := filepath.Join(t.TempDir(), "bin")
	log := filepath.Join(t.TempDir(), "gh.log")
	out, code := runInstall(t, toolPath(t, ghStub(t)), installDir, r, map[string]string{
		"REEVE_TEST_GH_LOG": log, "REEVE_TEST_RELEASE_DIR": r.Dist,
	}, "--version", "v"+installTestVersion)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	assertInstalled(t, installDir, installStub)
	// One `auth status`, then one download per file: the tag, the exact
	// pattern and the repo on each.
	recorded, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	calls := strings.Split(strings.TrimRight(string(recorded), "\n"), "\n")
	if len(calls) != 4 {
		t.Fatalf("gh was called %d times:\n%s", len(calls), recorded)
	}
	if calls[0] != "auth status" {
		t.Errorf("first call %q", calls[0])
	}
	for i, name := range []string{"manifest.json", "manifest.json.minisig", r.Archive} {
		want := "release download v" + installTestVersion + " --pattern " + name + " --dir "
		if !strings.HasPrefix(calls[i+1], want) || !strings.HasSuffix(calls[i+1], " --clobber --repo EdwardShen125/reeve") {
			t.Errorf("call %d = %q, want %q… --clobber --repo EdwardShen125/reeve", i+1, calls[i+1], want)
		}
	}
}

// The latest release through gh carries no tag.
func TestInstallScriptGHFallbackLatest(t *testing.T) {
	r := newInstallRelease(t, installStub)
	r.Private()
	log := filepath.Join(t.TempDir(), "gh.log")
	out, code := runInstall(t, toolPath(t, ghStub(t)), filepath.Join(t.TempDir(), "bin"), r, map[string]string{
		"REEVE_TEST_GH_LOG": log, "REEVE_TEST_RELEASE_DIR": r.Dist,
	})
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	recorded, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(recorded), "\nrelease download --pattern manifest.json --dir ") {
		t.Errorf("the latest release's download names no tag:\n%s", recorded)
	}
	if strings.Contains(string(recorded), "download v") {
		t.Errorf("the latest release's download names a tag:\n%s", recorded)
	}
}

// gh present but not logged in: the message names `gh auth login` too.
func TestInstallScriptPrivateRepositoryGHNotLoggedIn(t *testing.T) {
	r := newInstallRelease(t, installStub)
	r.Private()
	gh := filepath.Join(t.TempDir(), "gh")
	if err := os.WriteFile(gh, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, code := runInstall(t, toolPath(t, gh), filepath.Join(t.TempDir(), "bin"), r, nil)
	if code != 1 || !strings.Contains(lastLine(out), "gh auth login") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

// --version: the tag maps to the manifest, and a manifest of another
// version is refused before anything is installed.
func TestInstallScriptVersion(t *testing.T) {
	r := newInstallRelease(t, installStub)
	installDir := filepath.Join(t.TempDir(), "bin")
	out, code := runInstall(t, toolPath(t), installDir, r, nil, "--version", "v"+installTestVersion)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	installDir = filepath.Join(t.TempDir(), "bin")
	out, code = runInstall(t, toolPath(t), installDir, r, nil, "--version", "9.9.8")
	if code != 1 || !strings.Contains(lastLine(out), "manifest is "+installTestVersion+", you asked for 9.9.8") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if _, err := os.Stat(installDir); !os.IsNotExist(err) {
		t.Errorf("installed anyway: %v", err)
	}
}

// --dir installs there; REEVE_VERSION is the option's environment.
func TestInstallScriptDir(t *testing.T) {
	r := newInstallRelease(t, installStub)
	installDir := filepath.Join(t.TempDir(), "elsewhere")
	out, code := runInstall(t, toolPath(t), filepath.Join(t.TempDir(), "unused"), r, map[string]string{"REEVE_VERSION": installTestVersion}, "--dir", installDir)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	assertInstalled(t, installDir, installStub)
}

// --help prints the usage and exits 0 without touching the network.
func TestInstallScriptHelp(t *testing.T) {
	r := newInstallRelease(t, installStub)
	out, code := runInstall(t, toolPath(t), filepath.Join(t.TempDir(), "bin"), r, nil, "--help")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, want := range []string{"usage: install.sh", "--version VERSION", "--dir DIR", "REEVE_INSTALL_DIR"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if len(r.Hits()) != 0 {
		t.Errorf("--help fetched %v", r.Hits())
	}
}

// An unknown argument is refused with one line.
func TestInstallScriptUnknownArgument(t *testing.T) {
	r := newInstallRelease(t, installStub)
	out, code := runInstall(t, toolPath(t), filepath.Join(t.TempDir(), "bin"), r, nil, "--nope")
	if code != 1 || !strings.Contains(lastLine(out), "unknown argument: --nope") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

// A stub minisign proves the call: with minisign on PATH the script runs
// `minisign -Vm <manifest> -P <the pinned key>` and prints no warning; a
// minisign that refuses ends the install before anything is written.
func TestInstallScriptMinisignCalled(t *testing.T) {
	r := newInstallRelease(t, installStub)
	stub := minisignStub(t)
	log := filepath.Join(t.TempDir(), "minisign.log")
	env := map[string]string{"REEVE_TEST_MINISIGN_LOG": log}
	installDir := filepath.Join(t.TempDir(), "bin")
	out, code := runInstall(t, toolPath(t, stub), installDir, r, env)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if strings.Contains(out, "warning: manifest not signed-verified") {
		t.Errorf("the no-minisign warning was printed with minisign on PATH:\n%s", out)
	}
	recorded, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	// The manifest is the temp directory's; the key is the one pinned.
	call := strings.TrimSuffix(string(recorded), "\n")
	if !strings.HasPrefix(call, "-Vm ") || !strings.HasSuffix(call, "/manifest.json -P "+r.KeyLine) || strings.Count(call, "\n") != 0 {
		t.Errorf("minisign was called as %q", recorded)
	}
	// A refusing minisign (a signature under another key) ends the install.
	installDir = filepath.Join(t.TempDir(), "bin")
	env["REEVE_TEST_MINISIGN_FAIL"] = "1"
	out, code = runInstall(t, toolPath(t, stub), installDir, r, env)
	if code != 1 || !strings.Contains(lastLine(out), "signature") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if _, err := os.Stat(installDir); !os.IsNotExist(err) {
		t.Errorf("installed behind a refused signature: %v", err)
	}
}

// The real minisign, when this machine has one (no CI runner does: the skip
// is that capability gate, the hash-checked path above is what every runner
// verifies): the manifest signed here verifies under the key pinned through
// REEVE_RELEASE_KEY and no warning is printed; the key the script ships
// with refuses it, as does a tampered manifest under the right key.
func TestInstallScriptSigned(t *testing.T) {
	minisign, err := exec.LookPath("minisign")
	if err != nil {
		t.Skip("minisign not installed; signed-manifest path untested here")
	}
	r := newInstallRelease(t, installStub)
	path := toolPath(t, minisign)
	installDir := filepath.Join(t.TempDir(), "bin")
	out, code := runInstall(t, path, installDir, r, nil)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if strings.Contains(out, "warning: manifest not signed-verified") || !strings.Contains(out, "Signature and comment signature verified") {
		t.Errorf("the signed path:\n%s", out)
	}
	assertInstalled(t, installDir, installStub)
	// The shipped key: the manifest was signed under another one.
	installDir = filepath.Join(t.TempDir(), "bin")
	out, code = runInstall(t, path, installDir, r, map[string]string{"REEVE_RELEASE_KEY": "RWRGFipeO5jWuG3AsCaGSp1t21grrUJHKW+l1REz1lUcufcItYaI19ys"})
	if code != 1 || !strings.Contains(lastLine(out), "signature") {
		t.Fatalf("a manifest under another key: exit %d:\n%s", code, out)
	}
	if _, err := os.Stat(installDir); !os.IsNotExist(err) {
		t.Errorf("installed behind a refused signature: %v", err)
	}
	// A tampered manifest under the right key.
	manifest, err := os.ReadFile(filepath.Join(r.Dist, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	r.Tamper("/manifest.json", append(manifest, ' '))
	installDir = filepath.Join(t.TempDir(), "bin")
	out, code = runInstall(t, path, installDir, r, nil)
	if code != 1 || !strings.Contains(lastLine(out), "signature") {
		t.Fatalf("a tampered manifest: exit %d:\n%s", code, out)
	}
}
