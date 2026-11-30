package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/service"
)

// serviceHooks replaces the three verbs with one that records the
// definition it is given and answers the result; restored at the end.
func serviceHooks(t *testing.T, result service.Result, err error) *[]service.Definition {
	t.Helper()
	var got []service.Definition
	install, uninstall, status := serviceInstall, serviceUninstall, serviceStatus
	t.Cleanup(func() { serviceInstall, serviceUninstall, serviceStatus = install, uninstall, status })
	record := func(d service.Definition) (service.Result, error) {
		got = append(got, d)
		return result, err
	}
	serviceInstall, serviceUninstall, serviceStatus = record, record, record
	return &got
}

// thisBinary is this test binary with its symlinks resolved: what the
// service must run, never a name off the PATH.
func thisBinary(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return exe
}

// `reeve service install --home H --listen A` hands the verbs the
// definition the unit needs (this binary resolved, the data root absolute,
// the listen address only when given) and prints one line per fact: the
// manager, the status, the unit's file.
func TestServiceInstallPrintsTheFacts(t *testing.T) {
	running := service.Result{Registered: true, Running: true, PID: 4242, Since: "Mon Nov 30 10:00:00 2026", Path: "/Users/x/Library/LaunchAgents/dev.reeve.serve.plist", Note: "launchd"}
	got := serviceHooks(t, running, nil)
	out, err := runRoot(t, "service", "install", "--home", "/Users/x/reeve-data", "--listen", "127.0.0.1:4748")
	if err != nil {
		t.Fatal(err)
	}
	if want := "installed (launchd)\nrunning (pid 4242, since Mon Nov 30 10:00:00 2026)\nunit: /Users/x/Library/LaunchAgents/dev.reeve.serve.plist\n"; out != want {
		t.Fatalf("output:\n%s\nwant:\n%s", out, want)
	}
	root, _ := filepath.Abs("/Users/x/reeve-data")
	if len(*got) != 1 || (*got)[0] != (service.Definition{Binary: thisBinary(t), Home: root, Listen: "127.0.0.1:4748"}) {
		t.Fatalf("definitions: %+v", *got)
	}
	// Without --listen the daemon reads its config; without --home the
	// default root is $REEVE_HOME, absolute; a relative one is made
	// absolute (the manager's working directory is not this one).
	*got = nil
	_, err = runRoot(t, "service", "install", "--home", "reeve-rel")
	if err != nil {
		t.Fatal(err)
	}
	cwd, _ := os.Getwd()
	if want := filepath.Join(cwd, "reeve-rel"); len(*got) != 1 || (*got)[0].Home != want || (*got)[0].Listen != "" {
		t.Fatalf("a relative home: %+v, want home %s", *got, want)
	}
	t.Setenv("REEVE_HOME", "/Users/x/elsewhere")
	*got = nil
	if _, err = runRoot(t, "service", "install"); err != nil {
		t.Fatal(err)
	}
	elsewhere, _ := filepath.Abs("/Users/x/elsewhere")
	if len(*got) != 1 || (*got)[0].Home != elsewhere || (*got)[0].Binary != thisBinary(t) {
		t.Fatalf("the default home: %+v", *got)
	}
	// A manager that started nothing yet: registered, not running, no
	// unit line when the manager keeps no file (schtasks).
	serviceHooks(t, service.Result{Registered: true, Note: "schtasks"}, nil)
	out, err = runRoot(t, "service", "install", "--home", "/h")
	if err != nil || out != "installed (schtasks)\nregistered, not running\n" {
		t.Fatalf("not running: %v\n%s", err, out)
	}
	// A running daemon whose manager gives no pid: running alone.
	serviceHooks(t, service.Result{Registered: true, Running: true, PID: 77, Note: "systemd"}, nil)
	out, err = runRoot(t, "service", "install", "--home", "/h")
	if err != nil || out != "installed (systemd)\nrunning (pid 77)\n" {
		t.Fatalf("a pid alone: %v\n%s", err, out)
	}
}

// A verb's error is the verb's: passed through whole, so the way out it
// names reaches the user.
func TestServicePassesTheVerbsErrorThrough(t *testing.T) {
	serviceHooks(t, service.Result{}, errors.New("service: launchctl bootstrap failed: Bootstrap failed: 5: Input/output error\n  run it by hand: launchctl bootstrap gui/501 /x.plist"))
	for _, verb := range []string{"install", "uninstall", "status"} {
		_, err := runRoot(t, "service", verb, "--home", "/h")
		var xe *exitError
		if err == nil || !strings.Contains(err.Error(), "run it by hand: launchctl bootstrap gui/501 /x.plist") || errors.As(err, &xe) {
			t.Fatalf("%s: %v", verb, err)
		}
	}
}

// `reeve service uninstall` prints what it did: `removed`, or `not
// registered` when there was nothing, which is not an error.
func TestServiceUninstallPrintsWhatItDid(t *testing.T) {
	serviceHooks(t, service.Result{Note: "removed"}, nil)
	out, err := runRoot(t, "service", "uninstall", "--home", "/h")
	if err != nil || out != "removed\n" {
		t.Fatalf("removed: %v\n%s", err, out)
	}
	serviceHooks(t, service.Result{Note: "not registered"}, nil)
	out, err = runRoot(t, "service", "uninstall", "--home", "/h")
	if err != nil || out != "not registered\n" {
		t.Fatalf("not registered: %v\n%s", err, out)
	}
	serviceHooks(t, service.Result{Note: "removed the unit at /x/reeve.service; systemctl is not on the PATH"}, nil)
	out, err = runRoot(t, "service", "uninstall", "--home", "/h")
	if err != nil || out != "removed the unit at /x/reeve.service; systemctl is not on the PATH\n" {
		t.Fatalf("a note: %v\n%s", err, out)
	}
}

// `reeve service status` prints one line and exits 0 running, 1
// registered and not running, 3 not registered (the exit an exitError
// carries, as the exec verb's), with the way out on stderr; it starts
// nothing (the status verb alone is called). The codes are the contract's
// literals here, not the constants, so a mutated constant fails.
func TestServiceStatusLineAndExitCodes(t *testing.T) {
	got := serviceHooks(t, service.Result{Registered: true, Running: true, PID: 4242, Since: "Mon 2026-11-30 10:00:00 CST", Note: "systemd"}, nil)
	out, err := runRoot(t, "service", "status", "--home", "/h")
	if err != nil || out != "running (pid 4242, since Mon 2026-11-30 10:00:00 CST)\n" {
		t.Fatalf("running: %v\n%s", err, out)
	}
	serviceHooks(t, service.Result{Registered: true, Note: "launchd"}, nil)
	_, err = runRoot(t, "service", "status", "--home", "/h")
	var xe *exitError
	if err == nil || !errors.As(err, &xe) || xe.code != 1 || !strings.Contains(err.Error(), "registered and not running") {
		t.Fatalf("registered, not running: %v", err)
	}
	serviceHooks(t, service.Result{Note: "launchd"}, nil)
	out, err = runRoot(t, "service", "status", "--home", "/h")
	if err == nil || !errors.As(err, &xe) || xe.code != 3 || !strings.Contains(err.Error(), "not registered as a service") || out != "not registered\n" {
		t.Fatalf("not registered: %v\n%s", err, out)
	}
	absH, _ := filepath.Abs("/h")
	if len(*got) != 1 || (*got)[0].Home != absH || (*got)[0].Binary != thisBinary(t) {
		t.Fatalf("the status verb's definition: %+v", *got)
	}
}

// `reeve service` with no verb prints the usage, with the three verbs in
// it, and is not an error; an unknown verb is.
func TestServiceWithNoVerbPrintsUsage(t *testing.T) {
	serviceHooks(t, service.Result{}, errors.New("no verb may run"))
	out, err := runRoot(t, "service")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Usage:", "install", "uninstall", "status"} {
		if !strings.Contains(out, want) {
			t.Errorf("the usage lacks %q:\n%s", want, out)
		}
	}
	if _, err := runRoot(t, "service", "bogus"); err == nil || !strings.Contains(err.Error(), `"bogus"`) {
		t.Fatalf("an unknown verb: %v", err)
	}
}
