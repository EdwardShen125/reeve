//go:build linux

package service

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/service/servicetest"
)

// systemctl's words: the states is-active prints, a daemon-reload that
// could not reach the bus, and the show of a running unit.
const (
	inactive   = "inactive\n"
	busMissing = "Failed to connect to bus: No medium found\n"
	noUnit     = "Failed to enable unit: Unit file reeve.service does not exist.\n"
	byHandLine = "systemctl --user daemon-reload && systemctl --user enable --now reeve.service"
)

// showOutput is what `systemctl --user show --property=MainPID,
// ActiveEnterTimestamp reeve.service` answers for a running unit.
func showOutput(pid int) string {
	return "MainPID=" + strconv.Itoa(pid) + "\nActiveEnterTimestamp=Mon 2026-11-30 10:00:00 CST\n"
}

// linuxFixture is a user home with nothing registered, a user bus, the
// stub of systemctl alone on the PATH, and a definition under that home.
func linuxFixture(t *testing.T) (string, Definition, *servicetest.Stubs) {
	t.Helper()
	userHome := t.TempDir()
	t.Setenv("HOME", userHome)
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")
	// A runner may export XDG_CONFIG_HOME (GitHub's ubuntu-latest does): the
	// unit must go under the fixture's home, not the runner's.
	t.Setenv("XDG_CONFIG_HOME", "")
	stubs := servicetest.Put(t, "systemctl")
	return userHome, Definition{Binary: "/opt/reeve/bin/reeve", Home: filepath.Join(userHome, "reeve-data")}, stubs
}

// runningAfterEnable is the script of a user manager that enables the unit
// and starts it at once: is-active answers active, show the pid and the
// time. (Every answer's words are the stub's argv: systemctl --user
// <verb>.)
func runningAfterEnable(s *servicetest.Stubs) {
	s.Answer(0, "active\n", "", "--user", "is-active")
	s.Answer(0, showOutput(4242), "", "--user", "show")
}

// writeUnit is a unit file left behind by an earlier install.
func writeUnit(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("unit"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Install writes the user unit, byte for byte as testdata/reeve.service
// with the paths filled in, creates the data root, reloads the manager and
// enables the unit with --now, which starts it: the result is the running
// daemon with its pid and start time, and nothing else was asked.
func TestInstallWritesTheUnitAndEnablesIt(t *testing.T) {
	userHome, def, stubs := linuxFixture(t)
	stubs.Answer(0, "", "", "--user", "daemon-reload")
	stubs.Answer(0, "Created symlink\n", "", "--user", "enable")
	runningAfterEnable(stubs)
	r, err := Install(def)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(userHome, ".config", "systemd", "user", "reeve.service")
	want := Result{Registered: true, Running: true, PID: 4242, Since: "Mon 2026-11-30 10:00:00 CST", Path: path, Note: "systemd"}
	if r != want {
		t.Fatalf("result %+v, want %+v", r, want)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if text := string(got); text != unitFixture(t, "reeve.service", def, fixtureValues(def, userHome)) {
		t.Fatalf("the unit:\n%s\nwant:\n%s", text, unitFixture(t, "reeve.service", def, fixtureValues(def, userHome)))
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("unit mode: %v %v", info, err)
	}
	if info, err := os.Stat(def.Home); err != nil || !info.IsDir() {
		t.Fatalf("data root: %v %v", info, err)
	}
	wantCalls(t, stubs,
		"systemctl --user daemon-reload",
		"systemctl --user enable --now reeve.service",
		"systemctl --user is-active reeve.service",
		"systemctl --user show --property=MainPID,ActiveEnterTimestamp reeve.service",
	)
	// The daemon the manager started is told it runs under systemd, so
	// a self-update stops for the manager's restart instead of spawning
	// a handoff beside it.
	if m := Detect(def.Home); m != "systemd" {
		t.Fatalf("the record says %q, want systemd", m)
	}
}

// A --listen goes into ExecStart after the data root; XDG_CONFIG_HOME
// moves the unit where systemd looks for it.
func TestInstallCarriesTheListenAddressAndHonoursXDGConfigHome(t *testing.T) {
	userHome, def, stubs := linuxFixture(t)
	def.Listen = "127.0.0.1:4748"
	xdg := filepath.Join(userHome, "xdg-config")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	stubs.Answer(0, "", "", "--user", "daemon-reload")
	stubs.Answer(0, "", "", "--user", "enable")
	runningAfterEnable(stubs)
	r, err := Install(def)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(xdg, "systemd", "user", "reeve.service")
	if r.Path != path {
		t.Fatalf("unit at %s, want %s", r.Path, path)
	}
	got, _ := os.ReadFile(path)
	if text := string(got); text != unitFixture(t, "reeve-listen.service", def, fixtureValues(def, userHome)) {
		t.Fatalf("the unit:\n%s", text)
	}
}

// A word with a space or a quote is quoted the way systemd reads it, and a
// % is doubled (a specifier otherwise); the fixture carries all three.
func TestUnitQuotesWordsWithSpaces(t *testing.T) {
	d := Definition{Binary: "/opt/app bin/reeve", Home: "/Users/x y/reeve", Listen: "127.0.0.1:4747"}
	got := string(unit(d, "/opt/a b/bin:/usr/bin"))
	want := unitFixture(t, "reeve-quoted.service", d, map[string]string{
		"@BINARY@": d.Binary, "@HOME@": d.Home, "@LISTEN@": d.Listen, "@USERHOME@": "", "@PATH@": `"/opt/a b/bin:/usr/bin"`, // the fixture shows it quoted, as systemd reads it
	})
	if got != want {
		t.Fatalf("the unit:\n%s\nwant:\n%s", got, want)
	}
	// A path that needs no quotes gets none.
	d = Definition{Binary: "/bin/reeve", Home: "/h"}
	if got, want := string(unit(d, "/usr/bin")), unitFixture(t, "reeve.service", d, map[string]string{
		"@BINARY@": d.Binary, "@HOME@": d.Home, "@LISTEN@": "", "@USERHOME@": "", "@PATH@": "/usr/bin",
	}); got != want {
		t.Fatalf("the unit:\n%s\nwant:\n%s", got, want)
	}
}

// Without systemctl on the PATH there is no user manager to register with:
// the error says so and names the daemon's command to run by hand, and no
// unit is written. Without a user bus (XDG_RUNTIME_DIR unset) the unit is
// written and the error names the variable and the commands to run from a
// login session; the manager is asked nothing. A daemon-reload or an
// enable that fails is the same error shape, with systemctl's own words.
func TestInstallNamesTheWayOutWhenSystemdIsMissingOrFails(t *testing.T) {
	userHome, def, _ := linuxFixture(t)
	stubs := servicetest.Put(t)
	if _, err := Install(def); err == nil || !strings.Contains(err.Error(), "no systemctl on the PATH") || !strings.Contains(err.Error(), "/opt/reeve/bin/reeve serve --home "+def.Home) {
		t.Fatalf("no systemctl: %v", err)
	}
	wantCalls(t, stubs)
	if _, err := os.Stat(filepath.Join(userHome, ".config", "systemd", "user", "reeve.service")); !os.IsNotExist(err) {
		t.Fatalf("a unit was written without a manager: %v", err)
	}
	// No user bus.
	userHome, def, stubs = linuxFixture(t)
	t.Setenv("XDG_RUNTIME_DIR", "")
	_, err := Install(def)
	if err == nil || !strings.Contains(err.Error(), "XDG_RUNTIME_DIR is not set") || !strings.Contains(err.Error(), byHandLine) || !strings.Contains(err.Error(), filepath.Join(userHome, ".config", "systemd", "user", "reeve.service")) {
		t.Fatalf("no bus: %v", err)
	}
	wantCalls(t, stubs)
	// daemon-reload fails.
	_, def, stubs = linuxFixture(t)
	stubs.Answer(1, "", busMissing, "--user", "daemon-reload")
	_, err = Install(def)
	if err == nil || !strings.Contains(err.Error(), "systemctl --user daemon-reload failed: Failed to connect to bus: No medium found") || !strings.Contains(err.Error(), "run it by hand: "+byHandLine) {
		t.Fatalf("daemon-reload failure: %v", err)
	}
	wantCalls(t, stubs, "systemctl --user daemon-reload")
	// The manager was not put in charge, so the daemon is not told it
	// was: a self-update must not stop for a restart nobody makes.
	if m := Detect(def.Home); m != "" {
		t.Fatalf("the record says %q after a failed daemon-reload, want none", m)
	}
	// enable fails.
	_, def, stubs = linuxFixture(t)
	stubs.Answer(0, "", "", "--user", "daemon-reload")
	stubs.Answer(1, "", noUnit, "--user", "enable")
	_, err = Install(def)
	if err == nil || !strings.Contains(err.Error(), "systemctl --user enable --now reeve.service failed: Failed to enable unit: Unit file reeve.service does not exist.") || !strings.Contains(err.Error(), "run it by hand: "+byHandLine) {
		t.Fatalf("enable failure: %v", err)
	}
	wantCalls(t, stubs, "systemctl --user daemon-reload", "systemctl --user enable --now reeve.service")
	if m := Detect(def.Home); m != "" {
		t.Fatalf("the record says %q after a failed enable, want none", m)
	}
}

// Uninstall disables and stops the unit and removes the file; with nothing
// registered it says so and exits cleanly, with the file alone it removes
// it and tells the manager, without systemctl it removes the file and
// says the manager was not told, and a disable that fails names the
// command and leaves the file.
func TestUninstallRemovesTheUnitAndIsIdempotent(t *testing.T) {
	userHome, _, stubs := linuxFixture(t)
	path := filepath.Join(userHome, ".config", "systemd", "user", "reeve.service")
	// Nothing registered: an unknown unit is inactive to is-active.
	stubs.Answer(4, inactive, "", "--user", "is-active")
	r, err := Uninstall(Definition{})
	if err != nil || r != (Result{Note: "not registered"}) {
		t.Fatalf("nothing registered: %+v %v", r, err)
	}
	wantCalls(t, stubs, "systemctl --user is-active reeve.service")
	// The file alone: disabled anyway, then removed.
	writeUnit(t, path)
	stubs.Answer(4, inactive, "", "--user", "is-active")
	stubs.Answer(0, "", "", "--user", "disable")
	r, err = Uninstall(Definition{})
	if err != nil || r != (Result{Note: "removed"}) {
		t.Fatalf("the file alone: %+v %v", r, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the unit is still there: %v", err)
	}
	wantCalls(t, stubs, "systemctl --user is-active reeve.service", "systemctl --user is-active reeve.service", "systemctl --user disable --now reeve.service")
	// Registered and running.
	writeUnit(t, path)
	stubs.Answer(0, "active\n", "", "--user", "is-active")
	stubs.Answer(0, "Removed\n", "", "--user", "disable")
	r, err = Uninstall(Definition{})
	if err != nil || r != (Result{Note: "removed"}) {
		t.Fatalf("running: %+v %v", r, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the unit is still there: %v", err)
	}
	// A disable that fails names the command and leaves the file.
	writeUnit(t, path)
	stubs.Answer(0, "active\n", "", "--user", "is-active")
	stubs.Answer(1, "", busMissing, "--user", "disable")
	_, err = Uninstall(Definition{})
	if err == nil || !strings.Contains(err.Error(), "systemctl --user disable --now reeve.service failed: Failed to connect to bus") || !strings.Contains(err.Error(), "run it by hand: systemctl --user disable --now reeve.service") {
		t.Fatalf("a failed disable: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the unit was removed under a running daemon: %v", err)
	}
	wantCalls(t, stubs,
		"systemctl --user is-active reeve.service", "systemctl --user is-active reeve.service", "systemctl --user disable --now reeve.service",
		"systemctl --user is-active reeve.service", "systemctl --user disable --now reeve.service",
		"systemctl --user is-active reeve.service", "systemctl --user disable --now reeve.service",
	)
	// Without systemctl: nothing registered stays nothing; a file is
	// removed and the note says the manager was not told.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	stubs = servicetest.Put(t)
	r, err = Uninstall(Definition{})
	if err != nil || r != (Result{Note: "not registered"}) {
		t.Fatalf("nothing registered without systemctl: %+v %v", r, err)
	}
	wantCalls(t, stubs)
	writeUnit(t, path)
	r, err = Uninstall(Definition{})
	if err != nil || !strings.Contains(r.Note, "removed") || !strings.Contains(r.Note, "systemctl is not on the PATH") || !strings.Contains(r.Note, "systemctl --user disable --now reeve.service") {
		t.Fatalf("a file without systemctl: %+v %v", r, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the unit is still there: %v", err)
	}
}

// Status reads systemd and starts nothing: not registered (an unknown unit
// and no file), registered and not running (the file alone, a unit that is
// inactive, one that failed), running with its pid and the time it entered
// that state; a manager that cannot be reached is an error, not "not
// registered".
func TestStatusReadsSystemdAndStartsNothing(t *testing.T) {
	userHome, _, stubs := linuxFixture(t)
	path := filepath.Join(userHome, ".config", "systemd", "user", "reeve.service")
	stubs.Answer(4, inactive, "", "--user", "is-active")
	r, err := Status(Definition{})
	if err != nil || r != (Result{Note: "systemd"}) {
		t.Fatalf("not registered: %+v %v", r, err)
	}
	// The file alone.
	writeUnit(t, path)
	stubs.Answer(3, inactive, "", "--user", "is-active")
	r, err = Status(Definition{})
	if err != nil || r != (Result{Registered: true, Path: path, Note: "systemd"}) {
		t.Fatalf("the file alone: %+v %v", r, err)
	}
	// A unit that failed is registered and not running.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	stubs.Answer(3, "failed\n", "", "--user", "is-active")
	r, err = Status(Definition{})
	if err != nil || r != (Result{Registered: true, Note: "systemd"}) {
		t.Fatalf("failed: %+v %v", r, err)
	}
	// Running.
	stubs.Answer(0, "active\n", "", "--user", "is-active")
	stubs.Answer(0, showOutput(4242), "", "--user", "show")
	r, err = Status(Definition{})
	if err != nil || r != (Result{Registered: true, Running: true, PID: 4242, Since: "Mon 2026-11-30 10:00:00 CST", Note: "systemd"}) {
		t.Fatalf("running: %+v %v", r, err)
	}
	// No bus: an error naming the command.
	stubs.Answer(1, "", busMissing, "--user", "is-active")
	_, err = Status(Definition{})
	if err == nil || !strings.Contains(err.Error(), "systemctl --user is-active reeve.service failed: Failed to connect to bus: No medium found") {
		t.Fatalf("no bus: %v", err)
	}
	wantCalls(t, stubs,
		"systemctl --user is-active reeve.service",
		"systemctl --user is-active reeve.service",
		"systemctl --user is-active reeve.service",
		"systemctl --user is-active reeve.service", "systemctl --user show --property=MainPID,ActiveEnterTimestamp reeve.service",
		"systemctl --user is-active reeve.service",
	)
	// Without systemctl: an error, never "not registered".
	stubs = servicetest.Put(t)
	if _, err := Status(Definition{}); err == nil || !strings.Contains(err.Error(), "no systemctl on the PATH") {
		t.Fatalf("status without systemctl: %v", err)
	}
	wantCalls(t, stubs)
}
