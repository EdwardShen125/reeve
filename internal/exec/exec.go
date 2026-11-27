// Package exec runs a prepared exec plan as a child process, with no shell
// (ARCHITECTURE section 5, Runner). The plan's command is split into words;
// quoting is the caller's. Output streams line by line to a sink while the
// last 1 MiB of each stream is kept for the job record (PROTOCOL section 15).
// A timeout or a cancel kills the whole process tree: a process group on
// unix, a job object with kill-on-close on Windows.
package exec

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// TailCap is how much of each output stream a result keeps inline.
const TailCap = 1 << 20

// Options is how a run reports.
type Options struct {
	// Lines receives every output line as it arrives, from one goroutine,
	// each stream in order.
	Lines func(line string)
	// Stdout and Stderr, when set, receive the full streams (the job's
	// artifact files); the result still keeps the tails.
	Stdout, Stderr io.Writer
	// Stdin feeds the child.
	Stdin io.Reader
}

// Result is what a finished run reports.
type Result struct {
	ExitCode   int
	TimedOut   bool
	Duration   time.Duration
	StdoutTail string
	StderrTail string
	Truncated  bool
	FailReason string
}

// Run runs the plan to completion, until its timeout, or until ctx is done.
// A non-zero exit and a timeout are results, not errors: the job record
// says what happened. A plan that cannot start is an error, and so is a
// cancel by the caller (ctx.Err()).
func Run(ctx context.Context, x wire.ExecPlan, o Options) (Result, error) {
	res := Result{ExitCode: -1}
	argv, err := splitArgs(x.Cmd)
	if err != nil || len(argv) == 0 {
		return res, fmt.Errorf("exec: command %q: %w", x.Cmd, err)
	}
	dir, err := ResolveDir(x.Cwd)
	if err != nil {
		return res, err
	}
	env, err := environ(x.Env)
	if err != nil {
		return res, err
	}
	if x.TimeoutSec > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(x.TimeoutSec)*time.Second)
		defer cancel()
	}
	// #nosec G204 -- the command is a prepared plan that passed the policy gates; this is the one place a process starts, with no shell.
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir, cmd.Env, cmd.Stdin = dir, env, o.Stdin
	cmd.WaitDelay = 2 * time.Second
	k, err := prepare(cmd)
	if err != nil {
		return res, err
	}
	cmd.Cancel = k.kill
	outR, outW := io.Pipe()
	errR, errW := io.Pipe()
	cmd.Stdout, cmd.Stderr = outW, errW

	lines := make(chan string, 256)
	var tailOut, tailErr tail
	var wg sync.WaitGroup
	pump := func(r io.Reader, t *tail, full io.Writer) {
		defer wg.Done()
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
		for sc.Scan() {
			l := sc.Text()
			t.add(l)
			if full != nil {
				_, _ = io.WriteString(full, l+"\n")
			}
			select {
			case lines <- l:
			case <-ctx.Done():
				return
			}
		}
	}
	wg.Add(2)
	go pump(outR, &tailOut, o.Stdout)
	go pump(errR, &tailErr, o.Stderr)
	done := make(chan struct{})
	go func() {
		for l := range lines {
			if o.Lines != nil {
				o.Lines(l)
			}
		}
		close(done)
	}()

	start := time.Now()
	if err := cmd.Start(); err != nil {
		_ = outW.Close()
		_ = errW.Close()
		return res, fmt.Errorf("exec: start %s: %w", argv[0], err)
	}
	if err := k.started(); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return res, err
	}
	defer k.close()
	waitErr := cmd.Wait()
	// os/exec closes its own pipes after the copy, not the writers we handed
	// it; the pumps see EOF only once we do.
	_ = outW.Close()
	_ = errW.Close()
	res.Duration = time.Since(start)
	wg.Wait()
	close(lines)
	<-done
	res.StdoutTail, res.StderrTail, res.Truncated = tailOut.String(), tailErr.String(), tailOut.truncated || tailErr.truncated
	if ctxErr := ctx.Err(); ctxErr != nil {
		// Running out of time is a result, like a non-zero exit; only a
		// cancel by the caller is an error.
		res.TimedOut = errors.Is(ctxErr, context.DeadlineExceeded)
		if res.TimedOut {
			res.FailReason = "timeout"
			return res, nil
		}
		res.FailReason = "canceled"
		return res, ctxErr
	}
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			res.ExitCode = ee.ExitCode()
			return res, nil
		}
		res.FailReason = "wait"
		return res, fmt.Errorf("exec: %s: %w", argv[0], waitErr)
	}
	res.ExitCode = 0
	return res, nil
}

// tail keeps the last Cap bytes of a stream.
type tail struct {
	b         strings.Builder
	truncated bool
}

func (t *tail) add(line string) {
	if t.b.Len() > TailCap {
		// Keep the newest part: what a human needs to see is how it ended.
		s := t.b.String()
		s = s[len(s)-TailCap/2:]
		t.b.Reset()
		t.b.WriteString(s)
		t.truncated = true
	}
	t.b.WriteString(line)
	t.b.WriteByte('\n')
}

func (t *tail) String() string {
	s := t.b.String()
	s = strings.TrimSuffix(s, "\n")
	if len(s) > TailCap {
		return s[len(s)-TailCap:]
	}
	return s
}

// ResolveDir turns a plan's cwd into a directory path: home:// and ~ are
// the user's home; a relative path is under it; an absolute one is itself.
// A directory that does not exist is an error before anything starts.
func ResolveDir(cwd string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("exec: home directory: %w", err)
	}
	p := strings.ReplaceAll(cwd, "\\", "/")
	switch {
	case p == "" || p == "home://" || p == "~":
		p = home
	case strings.HasPrefix(p, "home://"):
		p = filepath.Join(home, filepath.FromSlash(p[len("home://"):]))
	case strings.HasPrefix(p, "~/"):
		p = filepath.Join(home, filepath.FromSlash(p[2:]))
	case filepath.IsAbs(p):
	default:
		p = filepath.Join(home, filepath.FromSlash(p))
	}
	st, err := os.Stat(p)
	if err != nil || !st.IsDir() {
		return "", fmt.Errorf("exec: working directory %s: not a directory", cwd)
	}
	return p, nil
}

func environ(overrides map[string]string) ([]string, error) {
	env := os.Environ()
	for k, v := range overrides {
		if k == "" || strings.ContainsAny(k, "=\x00") {
			return nil, fmt.Errorf("exec: environment key %q", k)
		}
		if strings.ContainsRune(v, 0) {
			return nil, fmt.Errorf("exec: environment value for %q has a NUL", k)
		}
		env = append(env, k+"="+v)
	}
	return env, nil
}

// splitArgs splits a command line into words without a shell: spaces
// separate, single and double quotes keep words together, a backslash
// escapes the next character outside single quotes.
func splitArgs(s string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inWord := false
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
				continue
			}
			if c == '\\' && quote == '"' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				continue
			}
			cur.WriteByte(c)
		case c == '"' || c == '\'':
			quote, inWord = c, true
		case c == ' ' || c == '\t':
			if inWord {
				args = append(args, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	if quote != 0 {
		return nil, errors.New("unterminated quote")
	}
	if inWord {
		args = append(args, cur.String())
	}
	return args, nil
}
