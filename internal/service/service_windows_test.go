//go:build windows

package service

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/service/servicetest"
)

// schtasks's and netsh's words for a refusal; the sid and the start the
// fixture's placeholders take; two CSV listings, without the task and
// with it, their status columns in Chinese since the scheduler's words
// are never read.
const (
	denied    = "ERROR: Access is denied.\r\n"
	notRun    = "ERROR: The task is not running.\r\n"
	sid       = "S-1-5-21-7"
	start     = "2026-12-20T09:00:00"
	listOther = "\"\\Microsoft\\Windows\\Foo\",\"N/A\",\"就绪\"\r\n"
	listTask  = listOther + "\"\\reeve serve\",\"N/A\",\"正在运行\"\r\n"
)

// The commands as the stubs record them: the name they ran under and the
// argv, the XML's path the only variable.
func endCall() servicetest.Call {
	return servicetest.Call{Name: "schtasks", Args: []string{"/End", "/TN", "reeve serve"}}
}

func createCall(path string) servicetest.Call {
	return servicetest.Call{Name: "schtasks", Args: []string{"/Create", "/F", "/TN", "reeve serve", "/XML", path}}
}

func runCall() servicetest.Call {
	return servicetest.Call{Name: "schtasks", Args: []string{"/Run", "/TN", "reeve serve"}}
}

func queryCall() servicetest.Call {
	return servicetest.Call{Name: "schtasks", Args: []string{"/Query", "/FO", "CSV", "/NH"}}
}

func deleteCall() servicetest.Call {
	return servicetest.Call{Name: "schtasks", Args: []string{"/Delete", "/F", "/TN", "reeve serve"}}
}

func netshCall(args ...string) servicetest.Call {
	return servicetest.Call{Name: "netsh", Args: args}
}

// windowsFixture is a data root under the temp dir (a real C:\reeve-data
// would be made otherwise), the stubs of schtasks and netsh alone on the
// PATH (both are real on Windows), the vars a test reads set to the
// fixture's values, and a definition. Elevated false, the daemon not
// alive, until a test says otherwise.
func windowsFixture(t *testing.T) (Definition, *servicetest.Stubs) {
	t.Helper()
	userHome := t.TempDir()
	t.Setenv("USERPROFILE", userHome)
	t.Setenv("HOME", userHome)
	stubs := servicetest.Put(t, "schtasks", "netsh")
	sidFn, elevFn, nowFn, aliveFn := userSID, elevated, now, alive
	t.Cleanup(func() { userSID, elevated, now, alive = sidFn, elevFn, nowFn, aliveFn })
	userSID, elevated, now, alive = func() string { return sid }, func() bool { return false },
		func() time.Time { return time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC) }, func(string) bool { return false }
	return Definition{Binary: `C:\reeve\reeve.exe`, Home: filepath.Join(userHome, "reeve-data")}, stubs
}

// xmlPath is where Install writes the task's XML under the root.
func xmlPath(d Definition) string { return filepath.Join(d.Home, taskFile) }

// wantXML fails unless the XML at path is the fixture for d, in UTF-16
// LE with the mark, with its placeholders filled for d: the headless
// form when d names a console host, the direct one otherwise.
func wantXML(t *testing.T, d Definition, path string) {
	t.Helper()
	want := fixtureXML(t)
	if d.Conhost != "" {
		want = fixtureNamedXML(t, "reeve-task-headless.xml")
		want = strings.ReplaceAll(want, "@CONHOST@", d.Conhost)
	}
	// The fixture carries `--listen @LISTEN@`; an install without a
	// listen address has no --listen word at all (the daemon's own
	// default), and the addresses the tests use need no quotes.
	listen := ""
	if d.Listen != "" {
		listen = " --listen " + d.Listen
	}
	want = strings.ReplaceAll(want, " --listen @LISTEN@", listen)
	for ph, v := range map[string]string{"@BINARY@": d.Binary, "@HOME@": d.Home, "@SID@": sid, "@START@": start} {
		want = strings.ReplaceAll(want, ph, v)
	}
	got, err := os.ReadFile(path) // #nosec G304 -- the XML Install wrote under the test's data root
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, utf16LE(want)) {
		t.Fatalf("the XML at %s is not the fixture in UTF-16 LE with the mark:\n%q\nwant:\n%q", path, got, utf16LE(want))
	}
}

// The real schtasks takes the file Install writes. The stubs answer
// the arguments and never open the XML, so a UTF-8 file passed every
// test here and the scheduler refused it on the first real machine
// (`The task XML is malformed. (1,40): cannot switch encoding`). The
// test runs where REEVE_REAL_SCHTASKS is 1, the Windows CI runner with
// the real schtasks and no stub on its PATH: it registers the XML
// under a name of its own, reads the task back, and deletes it — in
// the shape that ships, the daemon started through the machine's own
// conhost.exe. The action is whoami, which takes `serve --home` for
// the error it is if the minute's trigger fires before the task is
// gone. That no window opens is a desktop's to say, not a runner's:
// the first real machine checked it by hand (conhost --headless, no
// window in thirty seconds).
func TestTheRealSchtasksTakesTheXML(t *testing.T) {
	if os.Getenv("REEVE_REAL_SCHTASKS") != "1" {
		t.Skip("REEVE_REAL_SCHTASKS is not 1: not the machine with the real schtasks")
	}
	d := Definition{Binary: filepath.Join(os.Getenv("SystemRoot"), "System32", "whoami.exe"), Home: filepath.Join(t.TempDir(), "reeve-data"), Conhost: ConsoleHost(os.Getenv("SystemRoot"))}
	if d.Conhost == "" {
		t.Fatal("the Windows runner has no conhost.exe under its SystemRoot")
	}
	path := xmlPath(d)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(path, taskXMLBytes(taskXML(d, userSID(), time.Now())), 0o600); err != nil {
		t.Fatal(err)
	}
	name := "reeve serve test " + strconv.Itoa(os.Getpid())
	t.Cleanup(func() {
		_, _, _ = schtasks("/End", "/TN", name)
		_, _, _ = schtasks("/Delete", "/F", "/TN", name)
	})
	args := []string{"/Create", "/F", "/TN", name, "/XML", path}
	if stdout, stderr, err := schtasks(args...); err != nil {
		t.Fatalf("schtasks %s: %v\n%s%s", strings.Join(args, " "), err, stdout, stderr)
	}
	// The export comes in the scheduler's own encoding, UTF-16 on most
	// machines; the NULs out, the command's path is in it.
	stdout, stderr, err := schtasks("/Query", "/TN", name, "/XML")
	if err != nil {
		t.Fatalf("schtasks /Query: %v\n%s%s", err, stdout, stderr)
	}
	if text := strings.ReplaceAll(stdout, "\x00", ""); !strings.Contains(strings.ToLower(text), strings.ToLower(d.Binary)) || !strings.Contains(strings.ToLower(text), "conhost.exe") {
		t.Fatalf("the task as the scheduler keeps it names neither %s nor the console host:\n%s", d.Binary, text)
	}
}

// wantArgv fails unless the calls that ran are exactly these, name and
// argv: a line of text would lose where a word with spaces begins.
func wantArgv(t *testing.T, stubs *servicetest.Stubs, want ...servicetest.Call) {
	t.Helper()
	got := stubs.Calls()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("calls:\n%q\nwant:\n%q", got, want)
	}
}

// Install ends the task's running instance (whatever a task not running
// answers), registers the XML (the fixture, with the sid and the root),
// records the manager, runs the task, and waits for the daemon to answer
// on its control endpoint: the first poll misses, the second sees it. The
// result is registered and running, no pid or time, no unit path; the
// record names schtasks and the XML stays under the root.
func TestInstallEndsTheOldInstanceRegistersTheXMLAndRunsIt(t *testing.T) {
	def, stubs := windowsFixture(t)
	stubs.Answer(1, "", notRun, "/End")
	stubs.Answer(0, "", "", "/Create")
	stubs.Answer(0, "", "", "/Run")
	stubs.Answer(0, listTask, "", "/Query")
	polls := 0
	alive = func(string) bool { polls++; return polls > 1 }
	r, err := Install(def)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Result{Registered: true, Running: true, Note: "schtasks"}); r != want {
		t.Fatalf("result %+v, want %+v", r, want)
	}
	if polls < 2 {
		t.Fatalf("the await did not poll the endpoint: %d polls", polls)
	}
	for _, dir := range []string{def.Home, filepath.Join(def.Home, "run")} {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			t.Fatalf("%s: %v %v", dir, info, err)
		}
	}
	wantXML(t, def, xmlPath(def))
	if got := Detect(def.Home); got != "schtasks" {
		t.Fatalf("the record names %q", got)
	}
	wantArgv(t, stubs, endCall(), createCall(xmlPath(def)), runCall(), queryCall())
}

// A --listen goes into the XML's arguments after the data root; loopback
// needs no firewall rule, so netsh is never asked; the console host the
// definition names is the Exec's command, so the XML Install writes is
// the headless fixture; and a definition no scheduler can run is
// refused before anything runs.
func TestInstallCarriesTheListenAddressAndRefusesABadDefinition(t *testing.T) {
	def, stubs := windowsFixture(t)
	def.Listen = "127.0.0.1:4747"
	def.Conhost = `C:\Windows\System32\conhost.exe`
	stubs.Answer(0, "", "", "/Create")
	stubs.Answer(0, "", "", "/Run")
	stubs.Answer(0, listTask, "", "/Query")
	r, err := Install(def)
	if err != nil || r.More != "" {
		t.Fatalf("loopback: %+v %v", r, err)
	}
	wantXML(t, def, xmlPath(def))
	wantArgv(t, stubs, endCall(), createCall(xmlPath(def)), runCall(), queryCall())
	// A relative binary is refused before anything runs.
	_, stubs = windowsFixture(t)
	def.Binary = "reeve.exe"
	if _, err := Install(def); err == nil {
		t.Fatal("a relative binary was installed")
	}
	wantArgv(t, stubs)
}

// Elevated, a listener other machines reach gets its firewall rule from
// netsh before the task is run: every inbound rule for the program goes
// (a dismissed prompt's block rules with them), then the allow rule on
// the address's port for private and domain networks. Nothing is left
// for the owner.
func TestInstallMakesTheFirewallRuleWhenElevated(t *testing.T) {
	def, stubs := windowsFixture(t)
	def.Listen = "0.0.0.0:4747"
	elevated = func() bool { return true }
	stubs.Answer(0, "", "", "/Create")
	stubs.Answer(0, "", "", "/Run")
	stubs.Answer(0, listTask, "", "/Query")
	stubs.Answer(0, "Ok.", "", "advfirewall")
	r, err := Install(def)
	if err != nil || r != (Result{Registered: true, Note: "schtasks"}) {
		t.Fatalf("%+v %v", r, err)
	}
	wantArgv(t, stubs, endCall(), createCall(xmlPath(def)),
		netshCall("advfirewall", "firewall", "delete", "rule", "name=all", "dir=in", `program=C:\reeve\reeve.exe`),
		netshCall("advfirewall", "firewall", "add", "rule", "name=reeve serve", "dir=in", "action=allow", "enable=yes", "profile=private,domain", `program=C:\reeve\reeve.exe`, "protocol=TCP", "localport=4747"),
		runCall(), queryCall())
	wantXML(t, def, xmlPath(def))
}

// Not elevated, netsh is never asked and the lines for an elevated
// terminal go into More, with why the first clears the program's rules.
func TestInstallLeavesTheFirewallLinesWhenNotElevated(t *testing.T) {
	def, stubs := windowsFixture(t)
	def.Listen = "0.0.0.0:4747"
	stubs.Answer(0, "", "", "/Create")
	stubs.Answer(0, "", "", "/Run")
	stubs.Answer(0, listTask, "", "/Query")
	r, err := Install(def)
	if err != nil {
		t.Fatal(err)
	}
	want := "the daemon listens on 0.0.0.0:4747: Windows Firewall drops what other machines send until an allow rule names the program, and the rule needs an administrator. From an elevated terminal (a dismissed firewall prompt leaves a block rule, which beats any allow rule until it is deleted; the first line clears them):\n" +
		"  netsh advfirewall firewall delete rule name=all dir=in program=C:\\reeve\\reeve.exe\n" +
		"  netsh advfirewall firewall add rule \"name=reeve serve\" dir=in action=allow enable=yes profile=private,domain program=C:\\reeve\\reeve.exe protocol=TCP localport=4747\n"
	if r.More != want {
		t.Fatalf("More:\n%s\nwant:\n%s", r.More, want)
	}
	wantArgv(t, stubs, endCall(), createCall(xmlPath(def)), runCall(), queryCall())
}

// A netsh that fails is said in More with the line to run by hand, and
// the install goes on: the task is registered and the daemon started.
func TestInstallReportsANetshThatFails(t *testing.T) {
	def, stubs := windowsFixture(t)
	def.Listen = "0.0.0.0:4747"
	elevated = func() bool { return true }
	stubs.Answer(0, "", "", "/Create")
	stubs.Answer(0, "", "", "/Run")
	stubs.Answer(0, listTask, "", "/Query")
	stubs.Answer(1, "", denied, "advfirewall", "firewall", "add")
	r, err := Install(def)
	if err != nil || !r.Registered {
		t.Fatalf("%+v %v", r, err)
	}
	for _, want := range []string{
		"the firewall rule was not made: netsh advfirewall firewall add rule name=reeve serve dir=in action=allow enable=yes profile=private,domain program=C:\\reeve\\reeve.exe protocol=TCP localport=4747 failed: ERROR: Access is denied.\n",
		"run it by hand: netsh advfirewall firewall add rule \"name=reeve serve\" dir=in action=allow enable=yes profile=private,domain program=C:\\reeve\\reeve.exe protocol=TCP localport=4747\n",
	} {
		if !strings.Contains(r.More, want) {
			t.Errorf("More lacks %q:\n%s", want, r.More)
		}
	}
	wantArgv(t, stubs, endCall(), createCall(xmlPath(def)),
		netshCall("advfirewall", "firewall", "delete", "rule", "name=all", "dir=in", `program=C:\reeve\reeve.exe`),
		netshCall("advfirewall", "firewall", "add", "rule", "name=reeve serve", "dir=in", "action=allow", "enable=yes", "profile=private,domain", `program=C:\reeve\reeve.exe`, "protocol=TCP", "localport=4747"),
		runCall(), queryCall())
}

// A schtasks command that fails is an error naming the command to run by
// hand and where the XML is: the create's failure (the XML stays, no
// record is written, nothing else runs), then the run's (the record is
// written, since the scheduler holds the task).
func TestInstallNamesTheCommandWhenSchtasksFails(t *testing.T) {
	def, stubs := windowsFixture(t)
	stubs.Answer(1, "", denied, "/Create")
	_, err := Install(def)
	if err == nil {
		t.Fatal("the create failed and install did not")
	}
	for _, want := range []string{
		`failed: ERROR: Access is denied.`,
		"the unit is at " + xmlPath(def),
		`run it by hand: schtasks /Create /F /TN "reeve serve" /XML "` + xmlPath(def) + `"`,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error lacks %q:\n%v", want, err)
		}
	}
	if _, err := os.Stat(xmlPath(def)); err != nil {
		t.Fatalf("the XML a run by hand needs is gone: %v", err)
	}
	if got := Detect(def.Home); got != "" {
		t.Fatalf("a failed create recorded %q", got)
	}
	wantArgv(t, stubs, endCall(), createCall(xmlPath(def)))
	// The run's failure.
	_, stubs = windowsFixture(t)
	stubs.Answer(0, "", "", "/Create")
	stubs.Answer(1, "", denied, "/Run")
	_, err = Install(def)
	if err == nil || !strings.Contains(err.Error(), `schtasks /Run /TN "reeve serve" failed: ERROR: Access is denied.`) {
		t.Fatalf("the run failure: %v", err)
	}
	if got := Detect(def.Home); got != "schtasks" {
		t.Fatalf("a registered task's record names %q", got)
	}
	wantArgv(t, stubs, endCall(), createCall(xmlPath(def)), runCall())
}

// Uninstall with no task is `not registered`, not an error, and takes
// a stale record and XML away all the same; with the task, the record
// goes first, the instance ends, the task and the XML go, and the
// firewall rule goes when elevated (the line for an elevated terminal
// otherwise); a delete that fails names the command, and a schtasks that
// cannot answer is an error, never `not registered`.
func TestUninstallEndsDeletesAndIsIdempotent(t *testing.T) {
	def, stubs := windowsFixture(t)
	if err := Record(def.Home, managerWindows); err != nil {
		t.Fatal(err)
	}
	// A stale XML from an install: under the run directory an install
	// makes (prepare), which Record alone does not.
	if err := os.MkdirAll(filepath.Dir(xmlPath(def)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(xmlPath(def), []byte("<Task/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	stubs.Answer(0, listOther, "", "/Query")
	r, err := Uninstall(def)
	if err != nil || r != (Result{Note: "not registered"}) {
		t.Fatalf("nothing registered: %+v %v", r, err)
	}
	if Detect(def.Home) != "" {
		t.Fatal("the record stayed with no task")
	}
	if _, err := os.Stat(xmlPath(def)); !os.IsNotExist(err) {
		t.Fatalf("the XML stayed with no task: %v", err)
	}
	wantArgv(t, stubs, queryCall())
	// Removed, elevated: the rule goes too.
	stubs.Answer(0, listTask, "", "/Query")
	elevated = func() bool { return true }
	stubs.Answer(0, "Ok.", "", "advfirewall")
	if err := Record(def.Home, managerWindows); err != nil {
		t.Fatal(err)
	}
	r, err = Uninstall(def)
	if err != nil || r != (Result{Note: "removed"}) {
		t.Fatalf("removed: %+v %v", r, err)
	}
	if Detect(def.Home) != "" {
		t.Fatal("the record stayed after the removal")
	}
	wantArgv(t, stubs, queryCall(), queryCall(), endCall(), deleteCall(), netshCall("advfirewall", "firewall", "delete", "rule", "name=reeve serve"))
	// Not elevated: the line for the rule.
	elevated = func() bool { return false }
	r, err = Uninstall(def)
	if err != nil || r.Note != "removed" || !strings.Contains(r.More, `from an elevated terminal: netsh advfirewall firewall delete rule "name=reeve serve"`) {
		t.Fatalf("not elevated: %+v %v", r, err)
	}
	// A failed delete, then a scheduler that cannot answer.
	stubs.Answer(1, "", denied, "/Delete")
	_, err = Uninstall(def)
	if err == nil || !strings.Contains(err.Error(), `schtasks /Delete /F /TN "reeve serve" failed: ERROR: Access is denied.`) {
		t.Fatalf("a failed delete: %v", err)
	}
	stubs.Answer(1, "", denied, "/Query")
	_, err = Uninstall(def)
	if err == nil || !strings.Contains(err.Error(), `schtasks /Query /FO CSV /NH failed: ERROR: Access is denied.`) {
		t.Fatalf("a schtasks that cannot answer: %v", err)
	}
}

// Status lists the tasks and dials the control endpoint, and starts
// nothing: running (a row and an answer, whatever the status column's
// language), registered and not running (a row, no answer), not
// registered (no row, though a daemon outside the task answers); a
// schtasks that cannot answer is an error naming the command.
func TestStatusReadsTheListingAndTheEndpoint(t *testing.T) {
	_, stubs := windowsFixture(t)
	alive = func(string) bool { return true }
	stubs.Answer(0, listTask, "", "/Query")
	r, err := Status(Definition{Home: `C:\reeve-data`})
	if err != nil || r != (Result{Registered: true, Running: true, Note: "schtasks"}) {
		t.Fatalf("running: %+v %v", r, err)
	}
	alive = func(string) bool { return false }
	r, err = Status(Definition{Home: `C:\reeve-data`})
	if err != nil || r != (Result{Registered: true, Note: "schtasks"}) {
		t.Fatalf("registered, not running: %+v %v", r, err)
	}
	stubs.Answer(0, listOther, "", "/Query")
	alive = func(string) bool { return true }
	r, err = Status(Definition{Home: `C:\reeve-data`})
	if err != nil || r != (Result{Note: "schtasks"}) {
		t.Fatalf("a daemon outside the task: %+v %v", r, err)
	}
	stubs.Answer(1, "", denied, "/Query")
	_, err = Status(Definition{})
	if err == nil || !strings.Contains(err.Error(), `schtasks /Query /FO CSV /NH failed: ERROR: Access is denied.`) {
		t.Fatalf("a schtasks that cannot answer: %v", err)
	}
	wantArgv(t, stubs, queryCall(), queryCall(), queryCall(), queryCall())
}
