//go:build linux

package service

// systemd: the daemon as a user unit (~/.config/systemd/user/reeve.service,
// or $XDG_CONFIG_HOME/systemd/user), managed with `systemctl --user`, the
// per-user way on Linux that needs no administrator and the root of a
// `systemctl --user` without sudo. The unit runs the reeve that installed
// it as `serve --home <root>`; the manager restarts it on failure after
// 5 s, starts it at login (WantedBy=default.target) and from the enable's
// --now. The unit carries the installer's PATH, since the manager hands a
// unit a sparse environment and the daemon finds the vendor CLIs on the
// PATH. A user manager exists only in a login session (XDG_RUNTIME_DIR and
// the bus it names): without one the unit is written and the error names
// the commands to run from a session, never a cron @reboot fallback.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// The unit's name as systemd knows it.
const unitName = "reeve.service"

// systemctl is the manager's client, always for the user's manager.
func systemctl(args ...string) (string, string, error) {
	return run("systemctl", append([]string{"--user"}, args...)...)
}

// unitPath is the unit's file under the user's config, where the user
// manager reads units from.
func unitPath() (string, error) {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return "", errors.New("service: cannot determine the user home directory for ~/.config/systemd/user; set HOME or XDG_CONFIG_HOME")
		}
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "systemd", "user", unitName), nil
}

// enable is the command that makes the manager start the unit now and at
// every login; byHand is what to run from a login session when the
// manager could not be told: reload the unit it may never have seen, then
// enable it.
var (
	enable = []string{"--user", "enable", "--now", unitName}
	byHand = "systemctl --user daemon-reload && systemctl --user enable --now " + unitName
)

// quoteWord is a word for a shell on this platform: bare when plain, else
// in single quotes, the shell's own way with a quote inside.
func quoteWord(w string) string {
	if strings.ContainsAny(w, " '") {
		return "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
	}
	return w
}

// hasSystemctl is whether the manager's client is on the PATH at all.
func hasSystemctl() bool {
	_, err := exec.LookPath("systemctl")
	return err == nil
}

// noSystemctl is the error of a machine without the manager's client.
func noSystemctl() error {
	return errors.New("service: no systemctl on the PATH, so there is no systemd user manager here (a container, Alpine, WSL 1)")
}

// Install writes the user unit and starts it: the data root and its run
// directory created, the unit (atomically, 0644) under
// ~/.config/systemd/user, the manager told to read its units again, and
// the unit enabled with --now, which starts it at once. Without systemctl
// nothing is written and the error names the daemon's own command to run
// by hand; without a user bus the unit is written and the error names the
// commands to run from a login session. A systemctl command that fails is
// an error naming the command to run by hand. The answer is the unit's
// status once the manager has started it.
func Install(d Definition) (Result, error) {
	if err := d.validate(); err != nil {
		return Result{}, err
	}
	if !hasSystemctl() {
		return Result{}, fmt.Errorf("%w; start the daemon by hand: %s", noSystemctl(), commandLine(d.Binary, d.args()...))
	}
	path, err := unitPath()
	if err != nil {
		return Result{}, err
	}
	if err := d.prepare(); err != nil {
		return Result{}, err
	}
	// #nosec G301 -- the user's own config directory, read by the user's manager as the user.
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return Result{}, fmt.Errorf("service: %s: %w", filepath.Dir(path), err)
	}
	if err := writeFile(path, unit(d, os.Getenv("PATH")), 0o644); err != nil { // #nosec G306 -- the user manager reads the unit as the user; 0644 is the convention.
		return Result{}, err
	}
	if os.Getenv("XDG_RUNTIME_DIR") == "" {
		return Result{Path: path}, fmt.Errorf("service: the unit is written to %s, but the systemd user bus is not reachable from here: XDG_RUNTIME_DIR is not set (no login session: ssh without pam_systemd, cron, a container). From a login session run: %s", path, byHand)
	}
	// The daemon `enable --now` starts reads the record at its start, so
	// it is written first; a step that fails takes it back, since the
	// manager was not put in charge.
	if err := Record(d.Home, "systemd"); err != nil {
		return Result{Path: path}, err
	}
	reload := []string{"--user", "daemon-reload"}
	if _, stderr, err := systemctl("daemon-reload"); err != nil {
		_ = Forget(d.Home)
		return Result{Path: path}, manual("systemctl", reload, stderr, err, path, byHand)
	}
	if _, stderr, err := run("systemctl", enable...); err != nil {
		_ = Forget(d.Home)
		return Result{Path: path}, manual("systemctl", enable, stderr, err, path, byHand)
	}
	r, err := awaitRunning(func() (Result, error) { return Status(d) })
	r.Note = "systemd"
	return r, err
}

// Uninstall disables the unit (which stops it) and removes the file and
// the record; nothing registered is `not registered`, not an error.
// Without systemctl the file is removed and the note says the manager
// was not told. A disable that fails names the command and leaves the
// file.
func Uninstall(d Definition) (Result, error) {
	// Whatever systemctl answers, the manager is no longer in charge of
	// a daemon this uninstall stops: the record goes first.
	if err := Forget(d.Home); err != nil {
		return Result{}, err
	}
	path, _ := unitPath()
	_, statErr := os.Stat(path)
	if !hasSystemctl() {
		if statErr != nil {
			return Result{Note: "not registered"}, nil
		}
		if err := os.Remove(path); err != nil {
			return Result{Path: path}, fmt.Errorf("service: remove %s: %w", path, err)
		}
		return Result{Note: "removed the unit at " + path + "; systemctl is not on the PATH, so the manager was not told. From a login session run: systemctl --user disable --now " + unitName}, nil
	}
	out, _, _ := systemctl("is-active", unitName)
	state := strings.TrimSpace(out)
	known := state != "" && state != "inactive"
	if !known && statErr != nil {
		return Result{Note: "not registered"}, nil
	}
	if known || statErr == nil {
		disable := []string{"--user", "disable", "--now", unitName}
		if _, stderr, err := run("systemctl", disable...); err != nil {
			return Result{Registered: true, Path: path}, manual("systemctl", disable, stderr, err, path, commandLine("systemctl", disable...))
		}
	}
	if statErr == nil {
		if err := os.Remove(path); err != nil {
			return Result{Registered: true, Path: path}, fmt.Errorf("service: remove %s: %w", path, err)
		}
	}
	return Result{Note: "removed"}, nil
}

// Status reads the unit from systemd and starts nothing: not registered
// (an unknown unit and no file), registered and not running (the file
// alone, a unit that is inactive or failed), running with its pid and the
// time it entered the state. Without systemctl, or when the manager
// cannot be reached, it is an error naming the command, never "not
// registered".
func Status(_ Definition) (Result, error) {
	path, _ := unitPath()
	r := Result{Note: "systemd"}
	if !hasSystemctl() {
		return Result{Note: "systemd"}, noSystemctl()
	}
	ask := []string{"--user", "is-active", unitName}
	out, stderr, err := systemctl("is-active", unitName)
	state := strings.TrimSpace(out)
	switch {
	case err == nil:
		// active, or activating: the unit is the manager's.
		r.Registered = true
		r.Running = state == "active"
	case state != "" && state != "inactive":
		// failed, deactivating: known to the manager, not running.
		r.Registered = true
	case state == "inactive":
		// The manager's word for a unit it does not know; registered
		// iff the file is there.
	default:
		return Result{Note: "systemd"}, manual("systemctl", ask, stderr, err, path, commandLine("systemctl", ask...))
	}
	if _, statErr := os.Stat(path); statErr == nil {
		r.Registered, r.Path = true, path
	}
	if !r.Running {
		return r, nil
	}
	show, _, err := systemctl("show", "--property=MainPID,ActiveEnterTimestamp", unitName)
	if err != nil {
		return r, nil
	}
	r.PID, _ = strconv.Atoi(systemdField(show, "MainPID"))
	r.Since = systemdField(show, "ActiveEnterTimestamp")
	return r, nil
}

// unit is the user unit: what it is, the command with the binary by
// absolute path, the restart policy, the installer's PATH, and the target
// that starts it at login. A word with a space or a quote is quoted the
// way systemd reads it, and a % is doubled, since otherwise it starts a
// specifier.
func unit(d Definition, pathEnv string) []byte {
	words := make([]string, 0, 8)
	for _, w := range append([]string{d.Binary}, d.args()...) {
		words = append(words, unitWord(w))
	}
	var b strings.Builder
	b.WriteString("[Unit]\nDescription=reeve device daemon\n\n[Service]\nExecStart=")
	b.WriteString(strings.Join(words, " "))
	b.WriteString("\nRestart=always\nRestartSec=5\nEnvironment=PATH=")
	b.WriteString(unitWord(pathEnv))
	b.WriteString("\n\n[Install]\nWantedBy=default.target\n")
	return []byte(b.String())
}

// systemdField reads a `Key=value` line of systemctl's show output.
func systemdField(text, key string) string {
	for _, line := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// unitWord is a word for a unit's command line: bare when plain, else in
// double quotes with the quotes and backslashes inside escaped and every
// % doubled (a specifier otherwise).
func unitWord(w string) string {
	if strings.ContainsAny(w, " \t\"\\%") {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%").Replace(w) + `"`
	}
	return w
}
