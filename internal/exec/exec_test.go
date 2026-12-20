package exec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// helper runs this test binary as the child, which acts on REEVE_HELPER_MODE.
func helper(mode string, extra ...string) string {
	return fmt.Sprintf("%s -test.run=^TestHelperProcess$ -- %s %s", os.Args[0], mode, strings.Join(extra, " "))
}

// TestHelperProcess is the child side. It is not a test of this package.
// writePidFile publishes the grandchild's pid atomically: a test polling
// the file must never see it created but still empty (os.WriteFile creates
// first and writes after, which under load read as an empty pid).
func writePidFile(path string, pid int) {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.Itoa(pid)), 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
}

func TestHelperProcess(t *testing.T) {
	if os.Getenv("REEVE_HELPER") != "1" {
		return
	}
	args := []string{}
	for i, a := range os.Args {
		if a == "--" && i+1 < len(os.Args) {
			args = os.Args[i+1:]
		}
	}
	mode := ""
	if len(args) > 0 {
		mode = args[0]
	}
	switch mode {
	case "echo":
		fmt.Fprintln(os.Stdout, "out-1")
		fmt.Fprintln(os.Stderr, "err-1")
		fmt.Fprintln(os.Stdout, "out-2")
	case "exit3":
		os.Exit(3)
	case "sleep":
		time.Sleep(30 * time.Second)
	case "tree":
		// A grandchild that must die with the tree.
		cmd := osexec.Command("sleep", "30")
		if runtime.GOOS == "windows" {
			cmd = osexec.Command("cmd", "/c", "ping -n 30 127.0.0.1 > NUL")
		}
		if err := cmd.Start(); err != nil {
			os.Exit(9)
		}
		writePidFile(os.Getenv("REEVE_HELPER_PIDFILE"), cmd.Process.Pid)
		time.Sleep(30 * time.Second)
	case "orphan":
		// A grandchild that inherits the pipes and outlives a child that
		// exits 0 at once.
		cmd := osexec.Command("sleep", "30")
		if runtime.GOOS == "windows" {
			cmd = osexec.Command("cmd", "/c", "ping -n 30 127.0.0.1 > NUL")
		}
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Start(); err != nil {
			os.Exit(9)
		}
		writePidFile(os.Getenv("REEVE_HELPER_PIDFILE"), cmd.Process.Pid)
		os.Exit(0)
	case "flood":
		// Output without end: only a cancel stops it.
		for {
			fmt.Fprintln(os.Stdout, "flood line")
		}
	case "longline":
		// One line far past any sane buffer, then a marker.
		_, _ = os.Stdout.Write(bytes.Repeat([]byte("x"), 2<<20))
		fmt.Fprintln(os.Stdout)
		fmt.Fprintln(os.Stdout, "after-long-line")
	case "pwd":
		wd, _ := os.Getwd()
		fmt.Fprintln(os.Stdout, wd)
	case "env":
		home, _ := os.UserHomeDir()
		fmt.Fprintln(os.Stdout, os.Getenv("REEVE_TEST_X")+"|"+home)
	}
	os.Exit(0)
}

func plan(cmd string, timeoutSec int) wire.ExecPlan {
	return wire.ExecPlan{Cmd: cmd, TimeoutSec: timeoutSec, Env: map[string]string{"REEVE_HELPER": "1"}}
}

func TestRunStreamsOutputAndReportsTheExitCode(t *testing.T) {
	var lines []string
	res, err := Run(context.Background(), plan(helper("echo"), 10), Options{Lines: func(line string) { lines = append(lines, line) }})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.TimedOut || res.Duration <= 0 {
		t.Fatalf("result %+v", res)
	}
	// Each stream keeps its own order; the two streams are not ordered
	// against each other.
	var outs, errs []string
	for _, l := range lines {
		if strings.HasPrefix(l, "out-") {
			outs = append(outs, l)
		} else {
			errs = append(errs, l)
		}
	}
	if strings.Join(outs, ",") != "out-1,out-2" || strings.Join(errs, ",") != "err-1" || len(lines) != 3 {
		t.Fatalf("lines %v", lines)
	}
	if res.StdoutTail != "out-1\nout-2" || res.StderrTail != "err-1" {
		t.Fatalf("tails %q %q", res.StdoutTail, res.StderrTail)
	}
	res, err = Run(context.Background(), plan(helper("exit3"), 10), Options{})
	if err != nil || res.ExitCode != 3 {
		t.Fatalf("exit 3: %+v %v", res, err)
	}
}

// A shell plan hands the line to the platform shell whole — here /bin/sh,
// so an && and a pipe are the shell's to parse and both sides run.
func TestRunGivesAShellLineToTheShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("see TestRunGivesAShellLineToCmd")
	}
	p := plan("printf one && printf two", 10)
	p.Shell, p.Env = true, nil
	res, err := Run(context.Background(), p, Options{})
	if err != nil || res.ExitCode != 0 || res.StdoutTail != "onetwo" {
		t.Fatalf("&& through the shell: %+v %v", res, err)
	}
	p.Cmd = "printf one | tr a-z A-Z"
	if res, err = Run(context.Background(), p, Options{}); err != nil || res.ExitCode != 0 || res.StdoutTail != "ONE" {
		t.Fatalf("a pipe through the shell: %+v %v", res, err)
	}
	p.Cmd = "exit 3"
	if res, err = Run(context.Background(), p, Options{}); err != nil || res.ExitCode != 3 {
		t.Fatalf("the shell's exit code: %+v %v", res, err)
	}
}

// On Windows the shell is cmd.exe, so its builtins run as they are
// spelled: ver needs no cmd /c in front of it.
func TestRunGivesAShellLineToCmd(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the shell here is cmd.exe")
	}
	p := plan("ver", 10)
	p.Shell, p.Env = true, nil
	res, err := Run(context.Background(), p, Options{})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.StdoutTail, "Windows") {
		t.Fatalf("ver through cmd.exe: %+v %v", res, err)
	}
	p.Cmd = "echo one && echo two"
	if res, err = Run(context.Background(), p, Options{}); err != nil || res.ExitCode != 0 || !strings.Contains(res.StdoutTail, "one") || !strings.Contains(res.StdoutTail, "two") {
		t.Fatalf("&& through cmd.exe: %+v %v", res, err)
	}
}

func TestRunTimesOutAndKillsTheProcess(t *testing.T) {
	start := time.Now()
	res, err := Run(context.Background(), plan(helper("sleep"), 1), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.TimedOut || res.Duration > 5*time.Second || time.Since(start) > 5*time.Second {
		t.Fatalf("a timed-out run %+v took %v", res, time.Since(start))
	}
}

func TestRunResolvesTheWorkingDirectoryAndTheEnvironment(t *testing.T) {
	home, _ := os.UserHomeDir()
	t.Setenv("REEVE_TEST_X", "plan-env")
	x := plan(helper("env"), 10)
	x.Cwd = "home://"
	x.Env["REEVE_TEST_X"] = "plan-env"
	var lines []string
	if _, err := Run(context.Background(), x, Options{Lines: func(l string) { lines = append(lines, l) }}); err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 || lines[0] != "plan-env|"+home {
		t.Fatalf("env/home line %q", lines)
	}
	x = plan(helper("pwd"), 10)
	x.Cwd = "home://"
	lines = nil
	if _, err := Run(context.Background(), x, Options{Lines: func(l string) { lines = append(lines, l) }}); err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(home)
	if err != nil {
		want = home
	}
	got := strings.TrimSpace(strings.Join(lines, ""))
	if g, _ := filepath.EvalSymlinks(got); err == nil {
		got = g
	}
	if got != want {
		t.Fatalf("cwd: ran in %q, want %q", got, want)
	}
	x.Cwd = "home://no-such-dir-reeve-test"
	if _, err := Run(context.Background(), x, Options{}); err == nil || !strings.Contains(err.Error(), "no-such-dir-reeve-test") {
		t.Fatalf("a missing working directory: %v", err)
	}
}

func TestSplitArgsKeepsQuotedWordsTogether(t *testing.T) {
	got, err := splitArgs(`git commit -m "feat: x" --author='A B'`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, "|") != "git|commit|-m|feat: x|--author=A B" {
		t.Fatalf("%q", got)
	}
	if _, err := splitArgs(`echo "open`); err == nil {
		t.Fatal("an unterminated quote parsed")
	}
	// A backslash escapes only inside double quotes; outside it is itself,
	// and a single quote cannot appear inside single quotes at all.
	got, _ = splitArgs(`say "a\"b" c\\d 'e\f'`)
	if strings.Join(got, "|") != `say|a"b|c\\d|e\f` {
		t.Fatalf("%q", got)
	}
}

// JoinArgs is the inverse of splitArgs: what the CLI joins is what the
// runner splits, whatever an argument holds.
func TestJoinArgsRoundTripsThroughSplitArgs(t *testing.T) {
	argv := []string{
		"", "plain", "two words", "tab	here", `it's`, `say "hi"`, `both ' and "`,
		`back\slash`, `c:\path with space\x`, "héllo wörld", `'`, `''`, `"`, `a'b"c`, `\`, `\'`,
	}
	got, err := splitArgs(JoinArgs(argv))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, "\x00") != strings.Join(argv, "\x00") {
		t.Fatalf("round trip:\n got %q\nwant %q", got, argv)
	}
	if s := JoinArgs([]string{"sh", "-c", "exit 3"}); s != `sh -c 'exit 3'` {
		t.Fatalf("a quoted argument is quoted once: %q", s)
	}
	if s := JoinArgs([]string{"go", "test", "./..."}); s != "go test ./..." {
		t.Fatalf("a plain argv is not quoted: %q", s)
	}
	if s := JoinArgs(nil); s != "" {
		t.Fatalf("no argv, no command line: %q", s)
	}
}

// A child that keeps printing while the caller cancels: Run must return,
// with the cancel as its error, instead of waiting on output nobody reads.
func TestRunReturnsWhenCanceledWhileOutputIsPending(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := Run(ctx, plan(helper("flood"), 60), Options{})
		done <- err
	}()
	time.Sleep(200 * time.Millisecond)
	canceledAt := time.Now()
	cancel()
	select {
	case err := <-done:
		if err == nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("a canceled run: %v", err)
		}
		if took := time.Since(canceledAt); took > 3*time.Second {
			t.Fatalf("the cancel took %v to end the run", took)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return within 3 s of the cancel")
	}
}

// A line past any buffer is not a lost stream: it arrives in pieces, each
// its own event, and what follows it still arrives.
func TestRunStreamsAHugeLineInPieces(t *testing.T) {
	var lines []string
	res, err := Run(context.Background(), plan(helper("longline"), 20), Options{Lines: func(l string) { lines = append(lines, l) }})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if !strings.HasSuffix(res.StdoutTail, "after-long-line") {
		t.Fatalf("the tail does not end with what followed the long line: %d bytes, ends %q", len(res.StdoutTail), res.StdoutTail[len(res.StdoutTail)-40:])
	}
	if len(lines) == 0 || lines[len(lines)-1] != "after-long-line" {
		t.Fatalf("the last event is %q, want after-long-line", lines[len(lines)-1:])
	}
	pieces := 0
	for _, l := range lines[:len(lines)-1] {
		if len(l) > 64*1024 || strings.Trim(l, "x") != "" {
			t.Fatalf("a piece of the long line is %d bytes or not all x: %q", len(l), l[:min(len(l), 20)])
		}
		pieces++
	}
	if want := (2 << 20) / (64 * 1024); pieces != want {
		t.Fatalf("%d pieces, want %d", pieces, want)
	}
}

// A plan that cannot start leaves nothing behind: no goroutine stays
// blocked on a channel nobody will close.
func TestRunAStartFailureLeaksNoGoroutines(t *testing.T) {
	before := runtime.NumGoroutine()
	for range 5 {
		if _, err := Run(context.Background(), plan("reeve-no-such-program-xyz --flag", 10), Options{}); err == nil {
			t.Fatal("a program that is not on PATH started")
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		after := runtime.NumGoroutine()
		if after <= before+2 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines before five failed starts, %d after", before, after)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// ResolveDir agrees with the policy's view of the home directory and is
// symlink-aware: a path that leads out of the home directory through a
// symlink is refused; an absolute path is resolved but otherwise trusted
// (whether it is allowed is the policy's business).
func TestResolveDirKeepsTheChildUnderTheHomeDirectory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", home)
	}
	if err := os.Mkdir(filepath.Join(home, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	realHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"", "home://", "~", "home://.", "~/"} {
		if got, err := ResolveDir(c); err != nil || got != realHome {
			t.Errorf("ResolveDir(%q) = %q, %v; want %q", c, got, err, realHome)
		}
	}
	wantSrc := filepath.Join(realHome, "src")
	if got, err := ResolveDir("home://src"); err != nil || got != wantSrc {
		t.Errorf("ResolveDir(home://src) = %q, %v; want %q", got, err, wantSrc)
	}
	if got, err := ResolveDir("~/src"); err != nil || got != wantSrc {
		t.Errorf("ResolveDir(~/src) = %q, %v; want %q", got, err, wantSrc)
	}
	if got, err := ResolveDir("src"); err != nil || got != wantSrc {
		t.Errorf("ResolveDir(src) = %q, %v; want %q", got, err, wantSrc)
	}
	for _, c := range []string{"home://../../etc", "home://src/../..", "../..", "~/../.."} {
		_, err := ResolveDir(c)
		if err == nil || !strings.Contains(err.Error(), "outside the home directory") {
			t.Errorf("ResolveDir(%q) = %v; want an escape error", c, err)
		}
	}
	if _, err := ResolveDir("~src"); err == nil || !strings.Contains(err.Error(), "only ~ and ~/") {
		t.Errorf("ResolveDir(~src) = %v; want the ~ error", err)
	}
	if _, err := ResolveDir("home://no-such-dir"); err == nil {
		t.Error("a missing directory resolved")
	}
	outside := t.TempDir()
	realOutside, err := filepath.EvalSymlinks(outside)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ResolveDir(outside); err != nil || got != realOutside {
		t.Errorf("ResolveDir(absolute) = %q, %v; want %q", got, err, realOutside)
	}
	if runtime.GOOS == "windows" {
		return // symlinks need a privilege this test does not assume
	}
	if err := os.Symlink(outside, filepath.Join(home, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveDir("home://link"); err == nil || !strings.Contains(err.Error(), "outside the home directory") {
		t.Errorf("a symlink out of the home directory resolved: %v", err)
	}
	// A symlink that stays inside the home directory is fine.
	if err := os.Symlink("src", filepath.Join(home, "alias")); err != nil {
		t.Fatal(err)
	}
	if got, err := ResolveDir("home://alias"); err != nil || got != wantSrc {
		t.Errorf("ResolveDir(home://alias) = %q, %v; want %q", got, err, wantSrc)
	}
}
