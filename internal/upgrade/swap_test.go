package upgrade

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The stub: this test binary re-executed as `reeve`, the technique the
// codex and claude adapters' stubs use, without test flags so the binary
// can sit anywhere. Controlled by the environment only:
//
//	REEVE_UPGRADE_STUB=1                 makes the binary the stub
//	REEVE_UPGRADE_STUB_VERSION=<text>    what `version` prints (stdout)
//	REEVE_UPGRADE_STUB_EXIT=<code>       what it exits with (default 0)
//	REEVE_UPGRADE_STUB_STDERR=<text>     written to stderr first
//	REEVE_UPGRADE_STUB_HANG=1            sleeps 30 s before answering
//
// The copy is made once in TestMain, under a package-level directory
// removed after the run: Windows refuses to unlink an executable whose
// process has only just ended, so a t.TempDir() cleanup would fail the
// test that used it.
var (
	stubRoot string
	stubPath string
)

func TestMain(m *testing.M) {
	if os.Getenv("REEVE_UPGRADE_STUB") == "1" {
		os.Exit(stubMain())
	}
	root, err := os.MkdirTemp("", "reeve-upgrade-stub-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "stub root:", err)
		os.Exit(1)
	}
	stubRoot = root
	stubPath = filepath.Join(root, "reeve")
	if runtime.GOOS == "windows" {
		stubPath += ".exe"
	}
	if err := copyExecutable(stubPath); err != nil {
		fmt.Fprintln(os.Stderr, "stub copy:", err)
		os.Exit(1)
	}
	code := m.Run()
	// The last stub may still be mapped for a moment: retry a little, and
	// leave the directory rather than fail the run over it.
	for range 40 {
		if os.RemoveAll(stubRoot) == nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	os.Exit(code)
}

func stubMain() int {
	if os.Getenv("REEVE_UPGRADE_STUB_HANG") == "1" {
		time.Sleep(30 * time.Second)
	}
	if s := os.Getenv("REEVE_UPGRADE_STUB_STDERR"); s != "" {
		fmt.Fprintln(os.Stderr, s)
	}
	if v := os.Getenv("REEVE_UPGRADE_STUB_VERSION"); v != "" {
		fmt.Println(v)
	}
	code := 0
	if c := os.Getenv("REEVE_UPGRADE_STUB_EXIT"); c != "" {
		fmt.Sscan(c, &code)
	}
	return code
}

func copyExecutable(dst string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	in, err := os.Open(exe)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// stub answers `version` with version and exits with exit, after writing
// stderr; the environment is the only channel.
func stub(t *testing.T, version string, exit int, stderr string) string {
	t.Helper()
	t.Setenv("REEVE_UPGRADE_STUB", "1")
	t.Setenv("REEVE_UPGRADE_STUB_VERSION", version)
	t.Setenv("REEVE_UPGRADE_STUB_EXIT", fmt.Sprint(exit))
	t.Setenv("REEVE_UPGRADE_STUB_STDERR", stderr)
	t.Setenv("REEVE_UPGRADE_STUB_HANG", "")
	return stubPath
}

func TestCheckVersionRunsTheNewBinary(t *testing.T) {
	if err := CheckVersion(context.Background(), stub(t, "1.2.3\n", 0, ""), "1.2.3"); err != nil {
		t.Fatalf("the new binary's answer was refused: %v", err)
	}
	// The answer is trimmed; only the version is compared.
	if err := CheckVersion(context.Background(), stub(t, "  1.2.3 \n\n", 0, ""), "1.2.3"); err != nil {
		t.Errorf("a padded answer: %v", err)
	}
	// The command is exactly `version`, and stderr is not the answer.
	if err := CheckVersion(context.Background(), stub(t, "1.2.3", 0, "a warning on stderr"), "1.2.3"); err != nil {
		t.Errorf("stderr is noise, not the answer: %v", err)
	}
}

func TestCheckVersionRefusesAnotherVersion(t *testing.T) {
	err := CheckVersion(context.Background(), stub(t, "1.2.4", 0, ""), "1.2.3")
	if !errors.Is(err, ErrVersion) {
		t.Fatalf("err = %v, want ErrVersion", err)
	}
	for _, want := range []string{"1.2.4", "1.2.3"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want it to name %s", err, want)
		}
	}
	// Two lines are not a version either.
	if err := CheckVersion(context.Background(), stub(t, "reeve 1.2.3\n1.2.3", 0, ""), "1.2.3"); !errors.Is(err, ErrVersion) {
		t.Errorf("a two-line answer: err = %v, want ErrVersion", err)
	}
}

func TestCheckVersionNamesAFailedBinary(t *testing.T) {
	err := CheckVersion(context.Background(), stub(t, "1.2.3", 3, "this binary cannot run here"), "1.2.3")
	if err == nil || errors.Is(err, ErrVersion) {
		t.Fatalf("err = %v, want a failure that is not a version mismatch", err)
	}
	for _, want := range []string{"3", "this binary cannot run here"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want it to name %q", err, want)
		}
	}
	if err := CheckVersion(context.Background(), filepath.Join(t.TempDir(), "reeve"), "1.2.3"); err == nil {
		t.Error("a missing binary was accepted")
	}
	// A file that is not executable (unix).
	if runtime.GOOS != "windows" {
		dead := filepath.Join(t.TempDir(), "reeve")
		if err := os.WriteFile(dead, []byte("not a program"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := CheckVersion(context.Background(), dead, "1.2.3"); err == nil {
			t.Error("a non-executable file was accepted")
		}
	}
}

func TestCheckVersionEndsAHangingBinary(t *testing.T) {
	t.Setenv("REEVE_UPGRADE_STUB", "1")
	t.Setenv("REEVE_UPGRADE_STUB_HANG", "1")
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	err := CheckVersion(ctx, stubPath, "1.2.3")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the context's deadline", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("the hanging binary held the check for %v", elapsed)
	}
}

// writeFile is a test's binary: dir-relative, with a mode.
func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSwapReplacesTheBinaryAndKeepsThePrevious(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "reeve")
	writeFile(t, bin, "the running binary", 0o755)
	writeFile(t, bin+".new", "the new binary", 0o600)
	prev, err := Swap(bin)
	if err != nil {
		t.Fatal(err)
	}
	if want := bin + ".prev"; prev != want {
		t.Errorf("prev = %s, want %s", prev, want)
	}
	if got := readFile(t, bin); got != "the new binary" {
		t.Errorf("bin holds %q", got)
	}
	if got := readFile(t, prev); got != "the running binary" {
		t.Errorf("prev holds %q", got)
	}
	if _, err := os.Stat(bin + ".new"); !os.IsNotExist(err) {
		t.Errorf("bin.new is still there: %v", err)
	}
	// The new binary is executable whatever mode it was written with:
	// the mode of the file that landed, checked on the file that landed.
	assertMode(t, bin, 0o755)
}

func TestSwapFsyncsTheNewBinaryBeforeRenamingIt(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "reeve")
	writeFile(t, bin, "the running binary", 0o755)
	writeFile(t, bin+".new", "the new binary", 0o755)
	var synced []string
	saved := syncFile
	syncFile = func(f *os.File) error {
		synced = append(synced, filepath.Base(f.Name()))
		return f.Sync()
	}
	t.Cleanup(func() { syncFile = saved })
	if _, err := Swap(bin); err != nil {
		t.Fatal(err)
	}
	if strings.Join(synced, ",") != "reeve.new" {
		t.Errorf("fsynced %v, want exactly reeve.new", synced)
	}
	// A failed fsync refuses the swap with nothing moved.
	syncFile = func(*os.File) error { return errors.New("disk gone") }
	writeFile(t, bin+".new", "the next binary", 0o755)
	if _, err := Swap(bin); err == nil || !strings.Contains(err.Error(), "disk gone") {
		t.Fatalf("err = %v, want the fsync's failure", err)
	}
	if got := readFile(t, bin); got != "the new binary" {
		t.Errorf("bin holds %q after a refused swap", got)
	}
	if got := readFile(t, bin+".prev"); got != "the running binary" {
		t.Errorf("prev holds %q after a refused swap", got)
	}
	if _, err := os.Stat(bin + ".new"); err != nil {
		t.Errorf("bin.new is gone after a refused swap: %v", err)
	}
}

func TestSwapReplacesAnOlderPrev(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "reeve")
	writeFile(t, bin, "the running binary", 0o755)
	writeFile(t, bin+".prev", "an older binary", 0o755)
	writeFile(t, bin+".new", "the new binary", 0o755)
	prev, err := Swap(bin)
	if err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, prev); got != "the running binary" {
		t.Errorf("prev holds %q, want the running binary", got)
	}
	if got := dirEntries(t, dir); len(got) != 2 {
		t.Errorf("dir holds %v, want reeve and reeve.prev", got)
	}
}

func TestSwapWithoutANewBinaryMovesNothing(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "reeve")
	writeFile(t, bin, "the running binary", 0o755)
	if _, err := Swap(bin); err == nil {
		t.Fatal("Swap ran without bin.new")
	}
	if got := readFile(t, bin); got != "the running binary" {
		t.Errorf("bin holds %q", got)
	}
	if _, err := os.Stat(bin + ".prev"); !os.IsNotExist(err) {
		t.Errorf("a prev was made: %v", err)
	}
	// A directory, or a missing binary, is refused the same way.
	if err := os.Mkdir(bin+".new", 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Swap(bin); err == nil {
		t.Error("a directory was accepted as bin.new")
	}
	empty := filepath.Join(t.TempDir(), "reeve")
	writeFile(t, empty+".new", "the new binary", 0o755)
	if _, err := Swap(empty); err == nil {
		t.Error("Swap ran without a binary to keep")
	}
	if got := readFile(t, empty+".new"); got != "the new binary" {
		t.Errorf("bin.new holds %q, want it untouched", got)
	}
}

func TestRollbackRestoresThePreviousBinary(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "reeve")
	writeFile(t, bin, "the running binary", 0o755)
	writeFile(t, bin+".new", "the new binary", 0o755)
	if _, err := Swap(bin); err != nil {
		t.Fatal(err)
	}
	if err := Rollback(bin); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, bin); got != "the running binary" {
		t.Errorf("bin holds %q, want the running binary back", got)
	}
	if got := readFile(t, bin+".failed"); got != "the new binary" {
		t.Errorf("bin.failed holds %q, want the binary that failed", got)
	}
	if _, err := os.Stat(bin + ".prev"); !os.IsNotExist(err) {
		t.Errorf("prev is still there: %v", err)
	}
	assertMode(t, bin, 0o755)
	// Nothing to roll back to now, and nothing moved.
	if err := Rollback(bin); err == nil {
		t.Fatal("Rollback ran without bin.prev")
	}
	if got := readFile(t, bin); got != "the running binary" {
		t.Errorf("bin holds %q after a refused rollback", got)
	}
	if got := readFile(t, bin+".failed"); got != "the new binary" {
		t.Errorf("bin.failed holds %q after a refused rollback", got)
	}
}

func TestRollbackReplacesAnOlderFailedAndHandlesAMissingBinary(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "reeve")
	writeFile(t, bin, "the running binary", 0o755)
	writeFile(t, bin+".prev", "the binary before", 0o755)
	writeFile(t, bin+".failed", "an older failed binary", 0o755)
	if err := Rollback(bin); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, bin); got != "the binary before" {
		t.Errorf("bin holds %q", got)
	}
	if got := readFile(t, bin+".failed"); got != "the running binary" {
		t.Errorf("bin.failed holds %q", got)
	}
	// The new binary never landed (the swap's second half failed): the
	// previous one is still put back.
	if err := os.Remove(bin); err != nil {
		t.Fatal(err)
	}
	writeFile(t, bin+".prev", "the binary before", 0o755)
	if err := Rollback(bin); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, bin); got != "the binary before" {
		t.Errorf("bin holds %q", got)
	}
	if _, err := os.Stat(bin + ".prev"); !os.IsNotExist(err) {
		t.Errorf("prev is still there: %v", err)
	}
}
