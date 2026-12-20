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
	"runtime"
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
	var (
		argv []string
		err  error
	)
	if x.Shell {
		argv = shellArgv(x.Cmd)
	} else {
		argv, err = splitArgs(x.Cmd)
		if err != nil || len(argv) == 0 {
			return res, fmt.Errorf("exec: command %q: %w", x.Cmd, err)
		}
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
	// #nosec G204 -- the command is a prepared plan that passed the policy gates; this is the one place a process starts, with no shell unless the plan says so, and a plan that does is read as a shell line by the policy (shell: true).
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
	pump := func(r *io.PipeReader, t *tail, full io.Writer) {
		defer wg.Done()
		// Closing the reader releases os/exec's copy goroutine wherever it
		// is blocked in Write, so Wait can return.
		defer func() { _ = r.Close() }()
		br := bufio.NewReaderSize(r, pieceCap)
		continuing := false // the previous piece was cut off by the buffer
		for {
			piece, ended, rerr := nextPiece(br)
			// A newline that ends a line cut in pieces is not a line of
			// its own.
			if piece != "" || (ended && !continuing) {
				t.add(piece)
				if full != nil {
					_, _ = io.WriteString(full, piece)
				}
				if ctx.Err() == nil {
					select {
					case lines <- piece:
					case <-ctx.Done():
					}
				}
			}
			if full != nil && ended {
				_, _ = io.WriteString(full, "\n")
			}
			// After ctx is done the pump keeps reading, only without
			// forwarding: the child must never block on output nobody
			// takes, and Wait must never wait on us.
			if rerr == nil {
				continuing = false
				continue
			}
			if errors.Is(rerr, bufio.ErrBufferFull) {
				continuing = true
				continue
			}
			// EOF, a closed pipe or a read error: the stream is over.
			return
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
	// Every exit path from here ends the pumps, closes the lines channel
	// and lets the consumer go: a run leaves no goroutine behind.
	var once sync.Once
	release := func() {
		once.Do(func() {
			// os/exec closes its own pipes after the copy, not the writers
			// we handed it; the pumps see EOF only once we do.
			_ = outW.Close()
			_ = errW.Close()
			wg.Wait()
			close(lines)
			<-done
		})
	}
	defer release()

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return res, fmt.Errorf("exec: start %s: %w", argv[0], err)
	}
	if err := k.started(); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return res, err
	}
	defer k.close()
	waitErr := cmd.Wait()
	release()
	res.Duration = time.Since(start)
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
	if errors.Is(waitErr, exec.ErrWaitDelay) && cmd.ProcessState != nil {
		// The process exited; something it left behind still held the
		// pipes after WaitDelay. That is the process's result, not a
		// runner failure.
		res.ExitCode = cmd.ProcessState.ExitCode()
		return res, nil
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

// pieceCap is the read buffer of an output pump, and so the longest piece
// a line is cut into.
const pieceCap = 64 * 1024

// nextPiece reads the next piece of a stream through br: a line without
// its newline (and without the carriage return before it), or a full
// buffer of a line that is longer. ended says the piece ends at a
// newline. The error is bufio.ErrBufferFull when the line goes on, io.EOF
// or a read error when the stream is over, nil otherwise.
func nextPiece(br *bufio.Reader) (piece string, ended bool, err error) {
	b, err := br.ReadSlice('\n')
	if len(b) > 0 && b[len(b)-1] == '\n' {
		ended = true
		b = b[:len(b)-1]
		if len(b) > 0 && b[len(b)-1] == '\r' {
			b = b[:len(b)-1]
		}
	}
	return string(b), ended, err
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

// ResolveDir turns a plan's cwd into the real directory the child runs
// in, agreeing with the policy's view of it: home://, ~, home://x, ~/x and
// a relative path are under the user's home directory, and a symlink on
// the way must not lead out of it (the policy matched the path, not where
// it points). An absolute path is resolved through its symlinks and must
// be a directory; whether it is allowed is the policy's business. The
// path returned is the real one, and a directory that does not exist is
// an error before anything starts.
func ResolveDir(cwd string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("exec: home directory: %w", err)
	}
	p := strings.ReplaceAll(cwd, "\\", "/")
	switch {
	case p == "" || p == "home://" || p == "~":
		p = ""
	case strings.HasPrefix(p, "home://"):
		p = strings.TrimLeft(p[len("home://"):], "/")
	case strings.HasPrefix(p, "~/"):
		p = p[2:]
	case strings.HasPrefix(p, "~"):
		// ~src is a plain name here, not the home directory.
		return "", fmt.Errorf("exec: working directory %s: only ~ and ~/ name the home directory", cwd)
	case filepath.IsAbs(p):
		return realDir(cwd, filepath.FromSlash(p))
	default:
		// A relative path is under the home directory.
	}
	abs := filepath.Join(home, filepath.FromSlash(p))
	if escapes(home, abs) {
		return "", outsideHome(cwd)
	}
	real, err := realDir(cwd, abs)
	if err != nil {
		return "", err
	}
	// The policy matched the path, not where its symlinks point.
	realHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		return "", fmt.Errorf("exec: home directory: %w", err)
	}
	if escapes(realHome, real) {
		return "", outsideHome(cwd)
	}
	return real, nil
}

func outsideHome(cwd string) error {
	return fmt.Errorf("exec: working directory %s resolves outside the home directory", cwd)
}

// escapes reports whether p is not under root: filepath.Rel gives a path
// that climbs, or none at all.
func escapes(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	return err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// realDir resolves p through its symlinks and checks it is a directory.
func realDir(cwd, p string) (string, error) {
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", fmt.Errorf("exec: working directory %s: %w", cwd, err)
	}
	st, err := os.Stat(real)
	if err != nil || !st.IsDir() {
		return "", fmt.Errorf("exec: working directory %s: not a directory", cwd)
	}
	return real, nil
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

// shellArgv is the platform shell given the line whole: on Windows
// cmd.exe with /d (no AutoRun script) and /s (the line, quoted by Go for
// the argument, is taken as written and not re-parsed); elsewhere
// /bin/sh, the one shell every POSIX machine has. The line is the
// plan's, hashed and approved as it is; the shell only parses it.
func shellArgv(line string) []string {
	if runtime.GOOS == "windows" {
		return []string{"cmd.exe", "/d", "/s", "/c", line}
	}
	return []string{"/bin/sh", "-c", line}
}

// splitArgs splits a command line into words without a shell: spaces
// separate, single and double quotes keep words together, and a backslash
// escapes the next character only inside double quotes (everywhere else
// it is itself).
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

// JoinArgs is the inverse of splitArgs: it joins an argv into the one
// string a plan carries, quoting each argument exactly as splitArgs
// parses it, so `reeve exec -- sh -c "exit 3"` reaches the daemon as
// sh -c 'exit 3' and not as sh -c exit 3. An argument that needs quotes
// and holds no single quote goes in single quotes, where nothing is
// escaped; one that holds a single quote goes in double quotes, with
// its backslashes and double quotes escaped (the shell's way of ending a
// single-quoted word, backslash, quote, reopening cannot be used here:
// outside double quotes a backslash is itself, to this splitter).
func JoinArgs(args []string) string {
	parts := make([]string, len(args))
	for i, a := range args {
		switch {
		case a == "" || (strings.ContainsAny(a, " 	\"") && !strings.Contains(a, "'")):
			parts[i] = "'" + a + "'"
		case strings.ContainsAny(a, " 	'"):
			parts[i] = `"` + quoted.Replace(a) + `"`
		default:
			parts[i] = a
		}
	}
	return strings.Join(parts, " ")
}

// quoted escapes what a double quote escapes, for an argument inside
// double quotes.
var quoted = strings.NewReplacer(`\`, `\\`, `"`, `\"`)
