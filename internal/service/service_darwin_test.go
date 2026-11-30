//go:build darwin

package service

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/service/servicetest"
)

// The service target as launchd spells it, and launchd's words for an
// agent that is not loaded.
var (
	uid        = strconv.Itoa(os.Getuid())
	svcDomain  = "gui/" + uid
	svcTarget  = svcDomain + "/" + launchdLabel
	notFound   = "Could not find service \"dev.reeve.serve\" in domain for user gui: " + uid + "\n"
	bootFailed = "Bootstrap failed: 5: Input/output error\n"
	outFailed  = "Boot-out failed: 1: Operation not permitted\n"
)

// plistPath is where the LaunchAgent lives under a user home.
func plistPath(userHome string) string {
	return filepath.Join(userHome, "Library", "LaunchAgents", launchdPlist)
}

// launchdPrint is what `launchctl print gui/<uid>/dev.reeve.serve` answers
// for a loaded agent: the fields the code reads at launchd's own depth,
// with a deeper `state = active` of an endpoint that must not be taken
// for the agent's. pid 0 is an agent that is loaded and not running.
func launchdPrint(pid int) string {
	var b strings.Builder
	b.WriteString("gui/" + uid + "/dev.reeve.serve = {\n\tactive count = 1\n\tpath = /Users/x/Library/LaunchAgents/dev.reeve.serve.plist\n\tstate = running\n\n\tdefault location = /opt/reeve/bin\n\tprogram = /opt/reeve/bin/reeve\n\targuments = {\n\t\t/opt/reeve/bin/reeve\n\t\tserve\n\t}\n\n\truns = 1\n")
	if pid > 0 {
		b.WriteString("	pid = " + strconv.Itoa(pid) + "\n")
	} else {
		b.WriteString("\tstate = not running\n")
	}
	b.WriteString("\n\tservice records = {\n\t\t{\n\t\t\tstate = active\n\t\t}\n\t}\n}\n")
	return b.String()
}

// darwinFixture is a user home with nothing registered, the stubs of
// launchctl and ps alone on the PATH, and a definition under that home.
func darwinFixture(t *testing.T) (string, Definition, *servicetest.Stubs) {
	t.Helper()
	userHome := t.TempDir()
	t.Setenv("HOME", userHome)
	stubs := servicetest.Put(t, "launchctl", "ps")
	return userHome, Definition{Binary: "/opt/reeve/bin/reeve", Home: filepath.Join(userHome, "reeve-data")}, stubs
}

// runningAfterBootstrap is the script of an agent launchd starts at once:
// bootstrap succeeds and print answers a pid, which ps dates.
func runningAfterBootstrap(s *servicetest.Stubs) {
	s.Answer(0, "", "", "bootstrap")
	s.Answer(0, launchdPrint(4242), "", "print")
	s.Answer(0, "Mon Nov 30 10:00:00 2026\n", "", "-o", "lstart=")
}

// writePlist is a LaunchAgent file left behind by an earlier install.
func writePlist(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("plist"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Install writes the LaunchAgent, byte for byte as testdata/launchd.plist
// with the paths filled in, creates the data root and its run directory,
// and bootstraps the agent into the user's session, which starts it: the
// result is the running agent with its pid and start time. Nothing else
// ran: the manager is asked twice with print (once to see whether an agent
// is loaded, once for the status) and once with bootstrap.
func TestInstallWritesThePlistAndBootstrapsIt(t *testing.T) {
	userHome, def, stubs := darwinFixture(t)
	stubs.Answer(113, "", notFound, "print")
	runningAfterBootstrap(stubs)
	r, err := Install(def)
	if err != nil {
		t.Fatal(err)
	}
	path := plistPath(userHome)
	want := Result{Registered: true, Running: true, PID: 4242, Since: "Mon Nov 30 10:00:00 2026", Path: path, Note: "launchd"}
	if r != want {
		t.Fatalf("result %+v, want %+v", r, want)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if text := string(got); text != unitFixture(t, "launchd.plist", def, fixtureValues(def, userHome)) {
		t.Fatalf("the plist:\n%s\nwant:\n%s", text, unitFixture(t, "launchd.plist", def, fixtureValues(def, userHome)))
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("plist mode: %v %v", info, err)
	}
	// The data root and the log directory exist, closed to others.
	for _, dir := range []string{def.Home, filepath.Join(def.Home, "run")} {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("%s: %v %v", dir, info, err)
		}
	}
	wantCalls(t, stubs,
		"launchctl print "+svcTarget,
		"launchctl bootstrap "+svcDomain+" "+path,
		"launchctl print "+svcTarget,
		"ps -o lstart= -p 4242",
	)
	// The daemon the agent starts is told it runs under launchd, so a
	// self-update stops for the manager's restart instead of spawning
	// a handoff beside it.
	if m := Detect(def.Home); m != "launchd" {
		t.Fatalf("the record says %q, want launchd", m)
	}
	rec, err := os.ReadFile(recordPath(def.Home))
	if err != nil || string(rec) != `{"manager":"launchd"}` {
		t.Fatalf("the record: %q %v", rec, err)
	}
	if info, err := os.Stat(recordPath(def.Home)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("record mode: %v %v", info, err)
	}
}

// A --listen goes into the agent's arguments after the data root.
func TestInstallCarriesTheListenAddress(t *testing.T) {
	userHome, def, stubs := darwinFixture(t)
	def.Listen = "127.0.0.1:4748"
	stubs.Answer(113, "", notFound, "print")
	runningAfterBootstrap(stubs)
	if _, err := Install(def); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(plistPath(userHome))
	if text := string(got); text != unitFixture(t, "launchd-listen.plist", def, fixtureValues(def, userHome)) {
		t.Fatalf("the plist:\n%s", text)
	}
}

// An agent loaded already is booted out before the new one is
// bootstrapped: launchd refuses to load the same label twice.
func TestInstallBootsOutALoadedAgentFirst(t *testing.T) {
	userHome, def, stubs := darwinFixture(t)
	writePlist(t, plistPath(userHome))
	stubs.Answer(0, launchdPrint(1111), "", "print")
	stubs.Answer(0, "", "", "bootout")
	runningAfterBootstrap(stubs)
	r, err := Install(def)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Running || r.PID != 4242 {
		t.Fatalf("result %+v", r)
	}
	wantCalls(t, stubs,
		"launchctl print "+svcTarget,
		"launchctl bootout "+svcTarget,
		"launchctl bootstrap "+svcDomain+" "+plistPath(userHome),
		"launchctl print "+svcTarget,
		"ps -o lstart= -p 4242",
	)
}

// A launchctl command that fails is an error naming the command to run by
// hand, and the plist stays for it: bootstrap's failure, then bootout's.
func TestInstallNamesTheCommandWhenLaunchctlFails(t *testing.T) {
	userHome, def, stubs := darwinFixture(t)
	path := plistPath(userHome)
	stubs.Answer(113, "", notFound, "print")
	stubs.Answer(5, "", bootFailed, "bootstrap")
	_, err := Install(def)
	if err == nil {
		t.Fatal("bootstrap failed and install did not")
	}
	for _, want := range []string{"launchctl bootstrap " + svcDomain + " " + path + " failed: Bootstrap failed: 5: Input/output error", "the unit is at " + path, "run it by hand: launchctl bootstrap " + svcDomain + " " + path} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error lacks %q:\n%v", want, err)
		}
	}
	wantCalls(t, stubs, "launchctl print "+svcTarget, "launchctl bootstrap "+svcDomain+" "+path)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the plist is not left for the manual command: %v", err)
	}
	// The manager was not put in charge, so the daemon is not told it
	// was: a self-update must not stop for a restart nobody makes.
	if m := Detect(def.Home); m != "" {
		t.Fatalf("the record says %q after a failed bootstrap, want none", m)
	}
	// The bootout of the loaded agent.
	stubs = servicetest.Put(t, "launchctl", "ps")
	stubs.Answer(0, launchdPrint(1111), "", "print")
	stubs.Answer(1, "", outFailed, "bootout")
	_, err = Install(def)
	if err == nil || !strings.Contains(err.Error(), "launchctl bootout "+svcTarget+" failed: Boot-out failed: 1: Operation not permitted") || !strings.Contains(err.Error(), "run it by hand: launchctl bootout "+svcTarget) {
		t.Fatalf("bootout failure: %v", err)
	}
	wantCalls(t, stubs, "launchctl print "+svcTarget, "launchctl bootout "+svcTarget)
}

// A definition no manager can run is refused before launchctl is asked.
func TestInstallRefusesABadDefinitionBeforeAskingLaunchd(t *testing.T) {
	_, def, stubs := darwinFixture(t)
	def.Binary = "reeve"
	if _, err := Install(def); err == nil || !strings.Contains(err.Error(), `"reeve" is not absolute`) {
		t.Fatalf("a relative binary: %v", err)
	}
	wantCalls(t, stubs)
}

// Uninstall boots the agent out and removes the plist; with nothing
// registered it says so and exits cleanly, with the plist alone (never
// bootstrapped) it removes it and asks launchctl for nothing but print. A
// bootout that fails names the command and leaves the plist.
func TestUninstallRemovesTheAgentAndIsIdempotent(t *testing.T) {
	userHome, _, stubs := darwinFixture(t)
	path := plistPath(userHome)
	// Nothing registered.
	stubs.Answer(113, "", notFound, "print")
	r, err := Uninstall(Definition{})
	if err != nil || r != (Result{Note: "not registered"}) {
		t.Fatalf("nothing registered: %+v %v", r, err)
	}
	wantCalls(t, stubs, "launchctl print "+svcTarget)
	// The plist alone.
	writePlist(t, path)
	stubs.Answer(113, "", notFound, "print")
	r, err = Uninstall(Definition{})
	if err != nil || r != (Result{Note: "removed"}) {
		t.Fatalf("the plist alone: %+v %v", r, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the plist is still there: %v", err)
	}
	wantCalls(t, stubs, "launchctl print "+svcTarget, "launchctl print "+svcTarget)
	// Loaded and running: booted out, then the file removed.
	writePlist(t, path)
	stubs.Answer(0, launchdPrint(4242), "", "print")
	stubs.Answer(0, "", "", "bootout")
	r, err = Uninstall(Definition{})
	if err != nil || r != (Result{Note: "removed"}) {
		t.Fatalf("loaded: %+v %v", r, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the plist is still there: %v", err)
	}
	wantCalls(t, stubs, "launchctl print "+svcTarget, "launchctl print "+svcTarget, "launchctl print "+svcTarget, "launchctl bootout "+svcTarget)
	// A bootout that fails names the command and leaves the plist.
	writePlist(t, path)
	stubs.Answer(0, launchdPrint(4242), "", "print")
	stubs.Answer(1, "", outFailed, "bootout")
	_, err = Uninstall(Definition{})
	if err == nil || !strings.Contains(err.Error(), "launchctl bootout "+svcTarget+" failed") || !strings.Contains(err.Error(), "run it by hand: launchctl bootout "+svcTarget) {
		t.Fatalf("a failed bootout: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the plist was removed under a loaded agent: %v", err)
	}
}

// Status reads launchd and starts nothing: not registered (no agent, no
// plist), registered and not running (a plist that was never bootstrapped,
// or an agent that is loaded and stopped), running with its pid and start
// time; a launchctl that cannot answer is an error, not "not registered".
func TestUninstallForgetsTheManager(t *testing.T) {
	_, def, stubs := darwinFixture(t)
	if err := Record(def.Home, "launchd"); err != nil {
		t.Fatal(err)
	}
	stubs.Answer(0, launchdPrint(4242), "", "print")
	stubs.Answer(0, "", "", "bootout")
	r, err := Uninstall(def)
	if err != nil || r != (Result{Note: "removed"}) {
		t.Fatalf("uninstall: %+v %v", r, err)
	}
	if m := Detect(def.Home); m != "" {
		t.Fatalf("the record says %q after uninstall, want none", m)
	}
	// Even when the bootout fails and the agent stays, the record goes:
	// a daemon left running by hand is not one the manager restarts.
	if err := Record(def.Home, "launchd"); err != nil {
		t.Fatal(err)
	}
	stubs.Answer(0, launchdPrint(4242), "", "print")
	stubs.Answer(1, "", outFailed, "bootout")
	if _, err := Uninstall(def); err == nil {
		t.Fatal("a failed bootout did not fail uninstall")
	}
	if m := Detect(def.Home); m != "" {
		t.Fatalf("the record says %q after a failed uninstall, want none", m)
	}
}

func TestStatusReadsLaunchdAndStartsNothing(t *testing.T) {
	userHome, _, stubs := darwinFixture(t)
	path := plistPath(userHome)
	stubs.Answer(113, "", notFound, "print")
	r, err := Status(Definition{})
	if err != nil || r != (Result{Note: "launchd"}) {
		t.Fatalf("not registered: %+v %v", r, err)
	}
	// A plist that was never bootstrapped.
	writePlist(t, path)
	stubs.Answer(113, "", notFound, "print")
	r, err = Status(Definition{})
	if err != nil || r != (Result{Registered: true, Path: path, Note: "launchd"}) {
		t.Fatalf("a plist alone: %+v %v", r, err)
	}
	// Loaded, not running.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	stubs.Answer(0, launchdPrint(0), "", "print")
	r, err = Status(Definition{})
	if err != nil || r != (Result{Registered: true, Path: path, Note: "launchd"}) {
		t.Fatalf("loaded and stopped: %+v %v", r, err)
	}
	// Running: the pid, and the start time from ps.
	stubs.Answer(0, launchdPrint(4242), "", "print")
	stubs.Answer(0, "Mon Nov 30 10:00:00 2026\n", "", "-o", "lstart=")
	r, err = Status(Definition{})
	if err != nil || r != (Result{Registered: true, Running: true, PID: 4242, Since: "Mon Nov 30 10:00:00 2026", Path: path, Note: "launchd"}) {
		t.Fatalf("running: %+v %v", r, err)
	}
	// A launchctl that cannot answer is an error naming the command.
	stubs.Answer(1, "", "Could not find domain for\n", "print")
	_, err = Status(Definition{})
	if err == nil || !strings.Contains(err.Error(), "launchctl print "+svcTarget+" failed: Could not find domain for") {
		t.Fatalf("a launchctl that cannot answer: %v", err)
	}
	wantCalls(t, stubs,
		"launchctl print "+svcTarget,
		"launchctl print "+svcTarget,
		"launchctl print "+svcTarget,
		"launchctl print "+svcTarget,
		"ps -o lstart= -p 4242",
		"launchctl print "+svcTarget,
	)
}
