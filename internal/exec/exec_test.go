package exec

import (
	"context"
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
		_ = os.WriteFile(os.Getenv("REEVE_HELPER_PIDFILE"), []byte(strconv.Itoa(cmd.Process.Pid)), 0o600)
		time.Sleep(30 * time.Second)
	case "pwd":
		wd, _ := os.Getwd()
		fmt.Fprintln(os.Stdout, wd)
	case "env":
		fmt.Fprintln(os.Stdout, os.Getenv("REEVE_TEST_X")+"|"+os.Getenv("HOME")+os.Getenv("USERPROFILE"))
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
}
