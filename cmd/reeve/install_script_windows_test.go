//go:build windows

package main

// scripts/install.ps1 against the release install_script_fixture_test.go
// makes, run the way the README does: powershell -NoProfile -ExecutionPolicy
// Bypass -File scripts/install.ps1. The archive holds this test binary as
// reeve.exe, which answers `version` as the stub through TestMain. The
// child's PATH is the system directories alone (a runner's PATH carries gh
// and more): no minisign and no gh unless a test puts a stub there.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestMain: run as the installed `reeve.exe version` with the stub variable
// in the environment (what install.ps1 hands its children), this binary is
// the stub; otherwise it is the tests.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "version" && os.Getenv("REEVE_INSTALL_TEST_STUB") == "1" {
		fmt.Println("reeve test " + installTestVersion)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// windowsSystemPath is the PATH the script's PowerShell runs with: the
// system directories, plus extra (a directory holding a stub gh).
func windowsSystemPath(t *testing.T, extra ...string) string {
	t.Helper()
	windir := os.Getenv("WINDIR")
	if windir == "" {
		windir = `C:\Windows`
	}
	parts := []string{filepath.Join(windir, "System32"), windir, filepath.Join(windir, "System32", "WindowsPowerShell", "v1.0"), filepath.Join(windir, "System32", "Wbem")}
	return strings.Join(append(parts, extra...), string(os.PathListSeparator))
}

// newInstallDir is a directory for REEVE_INSTALL_DIR that is not a
// t.TempDir: the installed reeve.exe ran, and Windows keeps an executable
// mapped for a moment after its process ends, which would fail the TempDir
// cleanup. It is removed with retries when the test ends, best effort.
func newInstallDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "reeve-install-dir-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for i := 0; i < 50; i++ {
			if os.RemoveAll(dir) == nil {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
	})
	return dir
}

// runInstallPS1 runs scripts/install.ps1 with the parameters and environment
// the script reads: path as PATH, the release's manifest and key, installDir
// as REEVE_INSTALL_DIR, overrides beside them (a key of overrides replaces
// the default), and args as the script's parameters. It returns the combined
// output and the exit code.
func runInstallPS1(t *testing.T, path, installDir string, r *installRelease, overrides map[string]string, args ...string) (string, int) {
	t.Helper()
	windir := os.Getenv("WINDIR")
	if windir == "" {
		windir = `C:\Windows`
	}
	ps := filepath.Join(windir, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "install.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	temp := t.TempDir()
	cmd := exec.Command(ps, append([]string{"-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script}, args...)...)
	// The child's environment: this one's without the variables the script
	// reads or a runner's PATH carries, then the test's own.
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "REEVE_") || strings.HasPrefix(k, "GH_") || strings.HasPrefix(k, "GITHUB_") || k == "PATH" || k == "TEMP" || k == "TMP" {
			continue
		}
		cmd.Env = append(cmd.Env, kv)
	}
	env := map[string]string{
		"PATH":                    path,
		"TEMP":                    temp,
		"TMP":                     temp,
		"REEVE_INSTALL_DIR":       installDir,
		"REEVE_MANIFEST_URL":      r.URL + "/manifest.json",
		"REEVE_RELEASE_KEY":       r.KeyLine,
		"REEVE_INSTALL_TEST_STUB": "1",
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
		t.Fatalf("running install.ps1: %v\n%s", err, out)
	}
	return string(out), ee.ExitCode()
}

// lastLine is the script's last output line: an error is one line from
// install.ps1 and exit 1, so it is the Fail's.
func lastLine(out string) string {
	lines := strings.Split(strings.TrimRight(out, "\r\n"), "\n")
	return strings.TrimRight(lines[len(lines)-1], "\r")
}

// ghStubPS1 is a gh that records its arguments to REEVE_TEST_GH_LOG and
// serves `release download` from REEVE_TEST_RELEASE_DIR: the private
// repository's way in, without a GitHub. PowerShell resolves a `gh.ps1` on
// PATH as `gh`. No param block: $args takes the long options verbatim, where
// a ValueFromRemainingArguments parameter would refuse `--pattern`. The
// directory is returned, for the PATH.
func ghStubPS1(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	script := `Add-Content -LiteralPath $env:REEVE_TEST_GH_LOG -Value ($args -join ' ')
if ($args.Count -gt 0 -and $args[0] -eq 'auth') { exit 0 }
$Dir = $null
$Patterns = @()
for ($i = 0; $i -lt $args.Count; $i++) {
	if ($args[$i] -eq '--dir') { $Dir = $args[$i + 1]; $i++ }
	elseif ($args[$i] -eq '--pattern') { $Patterns += $args[$i + 1]; $i++ }
}
foreach ($p in $Patterns) {
	Copy-Item -LiteralPath (Join-Path $env:REEVE_TEST_RELEASE_DIR $p) -Destination (Join-Path $Dir $p) -Force
}
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "gh.ps1"), []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// stubBinary is this test binary's bytes: what the archive holds as
// reeve.exe, re-executed as the stub by TestMain.
func stubBinary(t *testing.T) []byte {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The documented path on a machine without minisign: the manifest's
// signature cannot be checked, the archive's hash is, the warning says so,
// and the install completes: reeve.exe in place, its version line, the PATH
// command when the directory is not on PATH, the next steps.
func TestInstallScriptPS1HashChecked(t *testing.T) {
	stub := stubBinary(t)
	r := newInstallRelease(t, stub)
	installDir := filepath.Join(newInstallDir(t), "bin")
	out, code := runInstallPS1(t, windowsSystemPath(t), installDir, r, nil, "-Version", "v"+installTestVersion)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, want := range []string{
		"warning: manifest not signed-verified (minisign not found); archive hash checked",
		"reeve " + installTestVersion + " installed: " + installDir + `\reeve.exe`,
		"reeve test " + installTestVersion,
		`[Environment]::SetEnvironmentVariable("Path", [Environment]::GetEnvironmentVariable("Path", "User") + ";` + installDir + `", "User")`,
		"reeve doctor",
		"reeve service install",
		"reeve setup",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	assertInstalled(t, installDir, stub)
	hits := strings.Join(r.Hits(), "\n")
	for _, want := range []string{"/manifest.json", "/manifest.json.minisig", "/" + r.Archive} {
		if !strings.Contains(hits, want) {
			t.Errorf("not fetched: %s in:\n%s", want, hits)
		}
	}
}

// A tampered archive fails the hash check, names the mismatch in the one
// error line, exits 1, and installs nothing.
func TestInstallScriptPS1TamperedArchive(t *testing.T) {
	r := newInstallRelease(t, []byte("a stub is never extracted here"))
	r.Tamper("/"+r.Archive, []byte("not the archive"))
	installDir := filepath.Join(newInstallDir(t), "bin")
	out, code := runInstallPS1(t, windowsSystemPath(t), installDir, r, nil)
	if code != 1 {
		t.Fatalf("exit %d, want 1:\n%s", code, out)
	}
	if last := lastLine(out); !strings.HasPrefix(last, "install.ps1: sha256 mismatch for "+r.Archive) {
		t.Errorf("the mismatch is not the one error line:\n%s", out)
	}
	if _, err := os.Stat(installDir); !os.IsNotExist(err) {
		t.Errorf("the install directory was created: %v", err)
	}
}

// A private repository answers 404 to every anonymous download; without gh
// the script says so, names `gh auth login`, and exits 1 before installing.
func TestInstallScriptPS1PrivateRepositoryWithoutGH(t *testing.T) {
	r := newInstallRelease(t, []byte("a stub is never extracted here"))
	r.Private()
	installDir := filepath.Join(newInstallDir(t), "bin")
	out, code := runInstallPS1(t, windowsSystemPath(t), installDir, r, nil)
	if code != 1 {
		t.Fatalf("exit %d, want 1:\n%s", code, out)
	}
	last := lastLine(out)
	if !strings.HasPrefix(last, "install.ps1: ") || !strings.Contains(last, "gh auth login") || !strings.Contains(last, "private") {
		t.Errorf("the private-repo message is not the one error line naming the way in:\n%s", out)
	}
	if _, err := os.Stat(installDir); !os.IsNotExist(err) {
		t.Errorf("the install directory was created: %v", err)
	}
}

// The private repository with gh: the manifest, its signature and the
// archive come through `gh release download` of the tag asked for, with the
// exact names, and the install completes.
func TestInstallScriptPS1GHFallback(t *testing.T) {
	stub := stubBinary(t)
	r := newInstallRelease(t, stub)
	r.Private()
	installDir := filepath.Join(newInstallDir(t), "bin")
	log := filepath.Join(t.TempDir(), "gh.log")
	out, code := runInstallPS1(t, windowsSystemPath(t, ghStubPS1(t)), installDir, r, map[string]string{
		"REEVE_TEST_GH_LOG": log, "REEVE_TEST_RELEASE_DIR": r.Dist,
	}, "-Version", "v"+installTestVersion)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	assertInstalled(t, installDir, stub)
	recorded, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	calls := strings.Split(strings.TrimRight(string(recorded), "\r\n"), "\n")
	for i := range calls {
		calls[i] = strings.TrimRight(calls[i], "\r")
	}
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

// -Version: the tag maps to the manifest, and a manifest of another version
// is refused before anything is installed.
func TestInstallScriptPS1Version(t *testing.T) {
	r := newInstallRelease(t, []byte("a stub is never extracted here"))
	installDir := filepath.Join(newInstallDir(t), "bin")
	out, code := runInstallPS1(t, windowsSystemPath(t), installDir, r, nil, "-Version", "9.9.8")
	if code != 1 || !strings.Contains(lastLine(out), "manifest is "+installTestVersion+", you asked for 9.9.8") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if _, err := os.Stat(installDir); !os.IsNotExist(err) {
		t.Errorf("installed anyway: %v", err)
	}
}

// -Help prints the usage and exits 0 without touching the network.
func TestInstallScriptPS1Help(t *testing.T) {
	r := newInstallRelease(t, []byte("a stub is never extracted here"))
	out, code := runInstallPS1(t, windowsSystemPath(t), filepath.Join(newInstallDir(t), "bin"), r, nil, "-Help")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, want := range []string{"usage: install.ps1", "-Version VERSION", "-InstallDir DIR", "REEVE_INSTALL_DIR"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if len(r.Hits()) != 0 {
		t.Errorf("-Help fetched %v", r.Hits())
	}
}

// The real minisign, when this machine has one (no CI runner does: the skip
// is that capability gate, the hash-checked path above is what every runner
// verifies): the manifest signed here verifies under the key pinned through
// REEVE_RELEASE_KEY and no warning is printed.
func TestInstallScriptPS1Signed(t *testing.T) {
	minisign, err := exec.LookPath("minisign")
	if err != nil {
		t.Skip("minisign not installed; signed-manifest path untested here")
	}
	stub := stubBinary(t)
	r := newInstallRelease(t, stub)
	installDir := filepath.Join(newInstallDir(t), "bin")
	out, code := runInstallPS1(t, windowsSystemPath(t, filepath.Dir(minisign)), installDir, r, nil)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if strings.Contains(out, "warning: manifest not signed-verified") || !strings.Contains(out, "Signature and comment signature verified") {
		t.Errorf("the signed path:\n%s", out)
	}
	assertInstalled(t, installDir, stub)
}
