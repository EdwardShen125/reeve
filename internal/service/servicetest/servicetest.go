// Package servicetest puts the service managers' stubs on the PATH for the
// tests of what runs them (internal/service, cmd/reeve's `reeve service`):
// the test binary itself, copied under each manager's name (launchctl,
// systemctl, schtasks, netsh, ps) through Main, so the argv a test reads is the
// real one, byte for byte, on every platform and without a shell script.
// Each stub records its call as one JSON line in the Stubs' log and
// answers as the test's script says. Production code never imports it.
package servicetest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The environment a stub reads: the log it appends to and the script it
// answers from. Put sets both; the stubs inherit them.
const (
	logEnv    = "REEVE_SERVICETEST_LOG"
	scriptEnv = "REEVE_SERVICETEST_SCRIPT"
)

// The names a test binary may be started under: the service managers,
// netsh (the firewall's client, Windows), and ps, which reads a running
// daemon's start time on macOS.
var stubNames = []string{"launchctl", "systemctl", "schtasks", "netsh", "ps"}

// Call is one run of a stub: the name it was started under and its argv.
type Call struct {
	Name string   `json:"name"`
	Args []string `json:"args"`
}

// answer is one queued answer of the script: for a call whose argv starts
// with Args, the exit code and the two streams.
type answer struct {
	Args   []string `json:"args"`
	Exit   int      `json:"exit"`
	Stdout string   `json:"stdout"`
	Stderr string   `json:"stderr"`
}

// Stubs are the stubs on the PATH: where they log their calls and where
// their script is. Answer queues into it; Calls reads the log.
type Stubs struct {
	// Log is the file the calls are appended to, one JSON line each.
	Log string
	// Script is the file the answers are written to.
	Script string

	t      testing.TB
	mu     sync.Mutex
	script []answer
}

// root is the one directory the stub copies live in, made on first use
// and removed after the tests: a stub copied into a test's TempDir would
// stay mapped on Windows for a moment after its process ends and fail the
// cleanup.
var root struct {
	sync.Mutex
	dir   string
	names map[string]bool
}

// Main is the TestMain of a package whose tests use Put: started under a
// manager's name, the test binary is the stub; otherwise the tests run,
// and the stub copies are removed after them, with retries for Windows.
func Main(m *testing.M) {
	if name := stubName(); name != "" {
		os.Exit(runStub(name))
	}
	code := m.Run()
	removeRoot()
	os.Exit(code)
}

// stubName is the manager the test binary was started as, or none.
func stubName() string {
	base := filepath.Base(os.Args[0])
	if runtime.GOOS == "windows" {
		base = strings.TrimSuffix(base, ".exe")
	}
	if slices.Contains(stubNames, base) {
		return base
	}
	return ""
}

// Put puts a stub for each name on the PATH, and nothing else: a real
// launchctl, systemctl or schtasks is unreachable from the test, and so is
// anything else. With no name the PATH is an empty directory: the manager
// is absent.
func Put(t testing.TB, names ...string) *Stubs {
	t.Helper()
	dir := t.TempDir()
	if len(names) > 0 {
		dir = stubRoot(t)
		for _, name := range names {
			copyStub(t, name)
		}
	}
	t.Setenv("PATH", dir)
	// The guard: every stubbed name resolves to the stub directory, and
	// no manager name resolves that was not stubbed.
	for _, name := range stubNames {
		path, err := exec.LookPath(name)
		switch {
		case slices.Contains(names, name) && (err != nil || filepath.Dir(path) != dir):
			t.Fatalf("%s does not resolve to the stub (%q, %v): refusing to run the test", name, path, err)
		case !slices.Contains(names, name) && err == nil:
			t.Fatalf("a real %s is reachable at %s: refusing to run the test", name, path)
		}
	}
	s := &Stubs{Log: filepath.Join(t.TempDir(), "calls.jsonl"), Script: filepath.Join(t.TempDir(), "script.json"), t: t}
	t.Setenv(logEnv, s.Log)
	t.Setenv(scriptEnv, s.Script)
	return s
}

// Answer queues what a call whose argv starts with args answers: the exit
// code and the two streams. A call takes the first queued answer that fits
// it and that no earlier call with the same argv took; once the answers
// that fit are spent the last one is used again (a poll sees the same
// answer every time). A call with no answer that fits exits 0 and prints
// nothing.
func (s *Stubs) Answer(exit int, stdout, stderr string, args ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.script = append(s.script, answer{Args: args, Exit: exit, Stdout: stdout, Stderr: stderr})
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for _, a := range s.script {
		if err := enc.Encode(a); err != nil {
			s.t.Fatalf("servicetest: the script: %v", err)
		}
	}
	if err := os.WriteFile(s.Script, b.Bytes(), 0o600); err != nil {
		s.t.Fatalf("servicetest: writing the script: %v", err)
	}
}

// Calls are the calls that ran, in order.
func (s *Stubs) Calls() []Call {
	raw, err := os.ReadFile(s.Log) // #nosec G304 -- the test's own log
	if err != nil {
		return nil
	}
	var calls []Call
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var c Call
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			s.t.Fatalf("servicetest: reading the log: %v", err)
		}
		calls = append(calls, c)
	}
	return calls
}

// stubRoot is the directory the stub copies live in, made on first use.
func stubRoot(t testing.TB) string {
	t.Helper()
	root.Lock()
	defer root.Unlock()
	if root.dir == "" {
		dir, err := os.MkdirTemp("", "reeve-servicestub-")
		if err != nil {
			t.Fatal(err)
		}
		root.dir, root.names = dir, map[string]bool{}
	}
	return root.dir
}

// copyStub copies the test binary under the name into the stub root, once.
func copyStub(t testing.TB, name string) {
	t.Helper()
	root.Lock()
	defer root.Unlock()
	if root.names[name] {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(exe) // #nosec G304 -- the test binary itself
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(root.dir, name)
	if runtime.GOOS == "windows" {
		dst += ".exe"
	}
	// #nosec G306,G703 -- a stub must be executable; the directory and the name are this package's own, under the temp dir.
	if err := os.WriteFile(dst, b, 0o755); err != nil {
		t.Fatal(err)
	}
	root.names[name] = true
}

// removeRoot removes the stub root, retrying for a moment: Windows keeps
// an executable mapped for a moment after its process ends.
func removeRoot() {
	root.Lock()
	dir := root.dir
	root.Unlock()
	for i := 0; i < 50 && dir != ""; i++ {
		if err := os.RemoveAll(dir); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// runStub is the stub: it records its call, answers as the script says,
// and exits with the script's code.
func runStub(name string) int {
	call := Call{Name: name, Args: os.Args[1:]}
	log, script := os.Getenv(logEnv), os.Getenv(scriptEnv)
	if b, err := json.Marshal(call); err == nil && log != "" {
		// #nosec G304,G703 -- the test's own log, a path Put made under the temp dir.
		if f, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			_, _ = f.Write(append(b, '\n'))
			_ = f.Close()
		}
	}
	a := answerFor(call, log, script)
	fmt.Fprint(os.Stdout, a.Stdout)
	fmt.Fprint(os.Stderr, a.Stderr)
	return a.Exit
}

// answerFor is the script's answer for the call: among the answers whose
// Args prefix the call's argv, the one at the index of this call among the
// logged calls with the same argv (the log already holds this call), the
// last one once those are spent.
func answerFor(call Call, log, script string) answer {
	var fitting []answer
	// #nosec G304,G703 -- the test's own script, a path Put made under the temp dir.
	if b, err := os.ReadFile(script); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			var a answer
			if json.Unmarshal([]byte(line), &a) == nil && len(a.Args) <= len(call.Args) && slices.Equal(call.Args[:len(a.Args)], a.Args) {
				fitting = append(fitting, a)
			}
		}
	}
	if len(fitting) == 0 {
		return answer{}
	}
	// The log holds this call already: it is the index-th with this argv
	// (one when the log could not be read).
	index := 0
	// #nosec G304,G703 -- the test's own log, a path Put made under the temp dir.
	if b, err := os.ReadFile(log); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			var c Call
			if json.Unmarshal([]byte(line), &c) == nil && slices.Equal(c.Args, call.Args) {
				index++
			}
		}
	}
	return fitting[min(max(index, 1)-1, len(fitting)-1)]
}
