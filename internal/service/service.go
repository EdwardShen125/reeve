// Package service registers the daemon with the user's service manager
// (PROTOCOL section 8.9, "Running as a service"), so nobody starts
// `reeve serve` by hand: a LaunchAgent on macOS (launchd), a user unit on
// Linux (systemd --user), a Scheduled Task at logon on Windows (the Task
// Scheduler's XML through schtasks, taskdefinition.go). Per user only, no
// administrator: the unit runs the reeve that installed it, by absolute
// path, as `serve --home <root>`, under the user's own session, so the
// data root, the keychain and the vendor CLIs are the user's. Each
// platform's file holds its manager's words; this one holds what they
// share: the definition, the result, the arguments of the unit, and the
// way a manager's failure is reported, with the command to run by hand.
package service

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// The grace install gives the manager to start the daemon before status
// reads it (the start is asynchronous), and how often it looks. Vars for
// the tests.
var (
	startGrace = 5 * time.Second
	startEvery = 250 * time.Millisecond
)

// Definition is the service to install, remove or ask about.
type Definition struct {
	// Binary is the reeve the unit runs: an absolute path, the running
	// reeve with its symlinks resolved, never a name off the PATH (the
	// manager's PATH is not the installer's).
	Binary string
	// Home is the data root `serve --home` is given.
	Home string
	// Listen is a listen address for the unit only when the installer
	// gave one; empty means the daemon reads <Home>/config/reeve.yaml as
	// `reeve serve` does.
	Listen string
	// Conhost is the console host the Windows task starts the daemon
	// through, an absolute path (ConsoleHost): `conhost.exe --headless
	// <Binary> serve …`, so the daemon's console opens no window at
	// logon and at every restart. Empty, the task runs the daemon
	// directly and its console window shows (taskdefinition.go). Nothing
	// reads it on the other platforms.
	Conhost string
}

// Result is what Install, Uninstall and Status answer.
type Result struct {
	// Registered is whether the service manager holds the daemon's unit.
	Registered bool
	// Running is whether the daemon runs under the manager now.
	Running bool
	// PID is the daemon's process under the manager; 0 when none runs or
	// the manager does not say (schtasks).
	PID int
	// Since is when the manager started the daemon, in its own words;
	// empty when it does not say.
	Since string
	// Path is the unit file when the manager keeps one and it is there;
	// empty otherwise.
	Path string
	// Note is one line more: the manager's name, what uninstall did, or
	// why nothing is registered.
	Note string
	// More is what the install leaves for the owner, text to print after
	// the status with its lines as they are: what needed an administrator
	// and did not get one (on Windows, the firewall rule for a listener
	// other machines reach), with the commands to run from an elevated
	// terminal. Empty when nothing is left.
	More string
}

// args is the unit's command after the binary: `serve --home <Home>`
// and `--listen <Listen>` only when given.
func (d Definition) args() []string {
	args := []string{"serve", "--home", d.Home}
	if d.Listen != "" {
		args = append(args, "--listen", d.Listen)
	}
	return args
}

// validate refuses a definition no manager can run, before anything is
// written: a relative binary path (the manager's cwd is not the
// installer's), a relative or empty data root, a relative console host,
// a listen address that is not host:port.
func (d Definition) validate() error {
	if d.Binary == "" {
		return errors.New("service: no binary to run: the reeve that installs the service is its binary")
	}
	if !filepath.IsAbs(d.Binary) {
		return fmt.Errorf("service: the binary path %q is not absolute", d.Binary)
	}
	if d.Home == "" {
		return errors.New("service: no data root for the daemon")
	}
	if !filepath.IsAbs(d.Home) {
		return fmt.Errorf("service: the data root %q is not absolute", d.Home)
	}
	if d.Conhost != "" && !filepath.IsAbs(d.Conhost) {
		return fmt.Errorf("service: the console host path %q is not absolute", d.Conhost)
	}
	if d.Listen != "" {
		if _, _, err := net.SplitHostPort(d.Listen); err != nil {
			return fmt.Errorf("service: listen %q is not host:port", d.Listen)
		}
	}
	return nil
}

// recordName is the file under the data root that names the manager put
// in charge of the daemon (launchd, systemd), which serve reads to know
// that a self-update is restarted by the manager rather than by a
// process of its own (daemon.Options.ServiceManager). Written only once
// the manager has been told; gone with the unit.
const recordName = "service.json"

// recordPath is where the record lives under a data root.
func recordPath(home string) string { return filepath.Join(home, recordName) }

// Record names the manager in charge of the daemon at home.
func Record(home, manager string) error {
	if err := os.MkdirAll(home, 0o700); err != nil { // #nosec G302 -- a directory needs the owner's exec bit; 0700 keeps others out.
		return fmt.Errorf("service: %s: %w", home, err)
	}
	return writeFile(recordPath(home), []byte(`{"manager":"`+manager+`"}`), 0o600) // #nosec G306 -- the owner alone.
}

// Forget removes the record; none there is not an error, and no home is
// nothing to do.
func Forget(home string) error {
	if home == "" {
		return nil
	}
	if err := os.Remove(recordPath(home)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("service: %s: %w", recordPath(home), err)
	}
	return nil
}

// Detect is the manager named under home, empty when there is none or it
// cannot be read; the daemon decides which names it honours.
func Detect(home string) string {
	if home == "" {
		return ""
	}
	b, err := os.ReadFile(recordPath(home))
	if err != nil {
		return ""
	}
	var rec struct {
		Manager string `json:"manager"`
	}
	if json.Unmarshal(b, &rec) != nil {
		return ""
	}
	return rec.Manager
}

// prepare creates the data root and its run directory, where the unit's
// log goes and where serve puts its control socket.
func (d Definition) prepare() error {
	for _, dir := range []string{d.Home, filepath.Join(d.Home, "run")} {
		if err := os.MkdirAll(dir, 0o700); err != nil { // #nosec G302 -- a directory needs the owner's exec bit; 0700 keeps others out.
			return fmt.Errorf("service: %s: %w", dir, err)
		}
	}
	return nil
}

// writeFile writes a unit atomically: a temp file in the unit's directory,
// fsynced and renamed into place, so a manager reading it never sees half
// of it; the mode is the one asked whatever was there before.
func writeFile(path string, text []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("service: %s: %w", dir, err)
	}
	name := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(name)
	}()
	if _, err := tmp.Write(text); err != nil {
		return fmt.Errorf("service: %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("service: %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("service: %s: %w", path, err)
	}
	if err := os.Chmod(name, mode); err != nil {
		return fmt.Errorf("service: %s: %w", name, err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("service: %s: %w", path, err)
	}
	return nil
}

// run runs one command of the service manager and answers its streams;
// err is the exec's, a non-zero exit included.
func run(name string, args ...string) (stdout, stderr string, err error) {
	// #nosec G204 -- the program is the platform's own manager by its fixed name, and the arguments are reeve's own.
	cmd := exec.Command(name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	return out.String(), errb.String(), err
}

// commandLine spells a command for a human, to paste into their shell:
// the words bare, a word with a space or a quote quoted the way the
// platform's shell reads it (quoteWord).
func commandLine(name string, args ...string) string {
	words := []string{name}
	for _, w := range args {
		words = append(words, quoteWord(w))
	}
	return strings.Join(words, " ")
}

// manual is the error of a manager command that did not succeed: the
// command line, the manager's own words (its stderr, else the exit), where
// the unit is (when the manager keeps a file), and the command to run by
// hand, each on its own line so a terminal shows the way out whole.
func manual(name string, args []string, stderr string, err error, unit, byHand string) error {
	reason := strings.TrimSpace(stderr)
	if reason == "" {
		reason = err.Error()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "service: %s failed: %s", commandLine(name, args...), reason)
	if unit != "" {
		fmt.Fprintf(&b, "\n  the unit is at %s", unit)
	}
	fmt.Fprintf(&b, "\n  run it by hand: %s", byHand)
	return errors.New(b.String())
}

// awaitRunning is the status polled until the daemon runs under the
// manager, for at most startGrace: the manager starts it asynchronously
// after the unit is loaded. Whatever the status is at the end is the
// answer; a status that fails fails at once.
func awaitRunning(status func() (Result, error)) (Result, error) {
	deadline := time.Now().Add(startGrace)
	for {
		r, err := status()
		if err != nil || r.Running || time.Now().After(deadline) {
			return r, err
		}
		time.Sleep(startEvery)
	}
}
