//go:build windows

package service

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/service/servicetest"
)

// schtasks's words: a task that does not exist, and a delete the user may
// not make.
const (
	noTask   = "ERROR: The system cannot find the file specified.\r\n"
	denied   = "ERROR: Access is denied.\r\n"
	trAction = `"C:\reeve\reeve.exe" serve --home "C:\reeve-data"`
)

// createCall, runCall, queryCall and deleteCall are the schtasks commands
// as the stub records them: the name under which it ran and the argv, the
// /TR value one word with its quotes inside.
func createCall(action string) servicetest.Call {
	return servicetest.Call{Name: "schtasks", Args: []string{"/Create", "/F", "/SC", "ONLOGON", "/TN", "reeve serve", "/TR", action}}
}

func runCall() servicetest.Call {
	return servicetest.Call{Name: "schtasks", Args: []string{"/Run", "/TN", "reeve serve"}}
}

func queryCall() servicetest.Call {
	return servicetest.Call{Name: "schtasks", Args: []string{"/Query", "/TN", "reeve serve", "/FO", "LIST"}}
}

func deleteCall() servicetest.Call {
	return servicetest.Call{Name: "schtasks", Args: []string{"/Delete", "/F", "/TN", "reeve serve"}}
}

// queryOutput is what `schtasks /Query /TN "reeve serve" /FO LIST`
// answers for a task the user made: the Status line carries the state.
func queryOutput(status string) string {
	return "Folder: \\\\\r\nHostName:                              HOST\r\nTaskName:                              \\reeve serve\r\nNext Run Time:                         N/A\r\nStatus:                                " + status + "\r\nLogon Mode:                            Interactive only\r\n"
}

// windowsFixture is a user home (both variables, since the pitfalls say
// so), the stub of schtasks alone on the PATH, and a definition.
func windowsFixture(t *testing.T) (Definition, *servicetest.Stubs) {
	t.Helper()
	userHome := t.TempDir()
	t.Setenv("USERPROFILE", userHome)
	t.Setenv("HOME", userHome)
	stubs := servicetest.Put(t, "schtasks")
	return Definition{Binary: `C:\reeve\reeve.exe`, Home: `C:\reeve-data`}, stubs
}

// runningAfterRun is the script of a scheduler that starts the task on
// /Run: the first status still says Ready, the next Running.
func runningAfterRun(s *servicetest.Stubs) {
	s.Answer(0, queryOutput("Ready"), "", "/Query")
	s.Answer(0, queryOutput("Running"), "", "/Query")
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

// Install creates the task with the daemon's command (the binary by
// absolute path in quotes, `serve --home <root>`, overwriting a task of
// the same name), creates the data root, and runs the task, which starts
// the daemon; the status is read until it runs. The result is the running
// task: registered and running, no pid or time (schtasks gives neither),
// no file (the scheduler holds the task).
func TestInstallCreatesTheTaskAndRunsIt(t *testing.T) {
	def, stubs := windowsFixture(t)
	stubs.Answer(0, "", "", "/Create")
	stubs.Answer(0, "", "", "/Run")
	runningAfterRun(stubs)
	r, err := Install(def)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Result{Registered: true, Running: true, Note: "schtasks"}); r != want {
		t.Fatalf("result %+v, want %+v", r, want)
	}
	for _, dir := range []string{def.Home, def.Home + `\run`} {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			t.Fatalf("%s: %v %v", dir, info, err)
		}
	}
	wantArgv(t, stubs, createCall(`"C:\reeve\reeve.exe" serve --home "C:\reeve-data"`), runCall(), queryCall(), queryCall())
}

// A --listen goes into the task's command after the data root, and a
// definition no scheduler can run is refused before schtasks is asked.
func TestInstallCarriesTheListenAddressAndRefusesABadDefinition(t *testing.T) {
	def, stubs := windowsFixture(t)
	def.Listen = "127.0.0.1:4747"
	stubs.Answer(0, "", "", "/Create")
	stubs.Answer(0, "", "", "/Run")
	stubs.Answer(0, queryOutput("Running"), "", "/Query")
	if _, err := Install(def); err != nil {
		t.Fatal(err)
	}
	wantArgv(t, stubs, createCall(`"C:\reeve\reeve.exe" serve --home "C:\reeve-data" --listen 127.0.0.1:4747`), runCall(), queryCall())
	// A relative binary is refused before anything runs.
	_, stubs = windowsFixture(t)
	def.Binary = "reeve.exe"
	if _, err := Install(def); err == nil {
		t.Fatal("a relative binary was installed")
	}
	wantArgv(t, stubs)
}

// A schtasks command that fails is an error naming the command to run by
// hand, with the /TR value whole: the create's failure, then the run's.
func TestInstallNamesTheCommandWhenSchtasksFails(t *testing.T) {
	_, stubs := windowsFixture(t)
	stubs.Answer(1, "", denied, "/Create")
	_, err := Install(Definition{Binary: `C:\reeve\reeve.exe`, Home: `C:\reeve-data`})
	if err == nil {
		t.Fatal("the create failed and install did not")
	}
	for _, want := range []string{
		`failed: ERROR: Access is denied.`,
		`run it by hand: schtasks /Create /F /SC ONLOGON /TN "reeve serve" /TR "` + strings.ReplaceAll(trAction, `"`, `\"`) + `"`,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error lacks %q:\n%v", want, err)
		}
	}
	wantArgv(t, stubs, createCall(`"C:\reeve\reeve.exe" serve --home "C:\reeve-data"`))
	// The run's failure.
	_, stubs = windowsFixture(t)
	stubs.Answer(0, "", "", "/Create")
	stubs.Answer(1, "", denied, "/Run")
	_, err = Install(Definition{Binary: `C:\reeve\reeve.exe`, Home: `C:\reeve-data`})
	if err == nil || !strings.Contains(err.Error(), `schtasks /Run /TN "reeve serve" failed: ERROR: Access is denied.`) {
		t.Fatalf("the run failure: %v", err)
	}
	wantArgv(t, stubs, createCall(`"C:\reeve\reeve.exe" serve --home "C:\reeve-data"`), runCall())
}

// Uninstall deletes the task; a task that does not exist is `not
// registered`, not an error; a delete that fails names the command.
func TestUninstallDeletesTheTaskAndIsIdempotent(t *testing.T) {
	_, stubs := windowsFixture(t)
	stubs.Answer(1, "", noTask, "/Delete")
	r, err := Uninstall(Definition{})
	if err != nil || r != (Result{Note: "not registered"}) {
		t.Fatalf("nothing registered: %+v %v", r, err)
	}
	stubs.Answer(0, "", "", "/Delete")
	r, err = Uninstall(Definition{})
	if err != nil || r != (Result{Note: "removed"}) {
		t.Fatalf("removed: %+v %v", r, err)
	}
	stubs.Answer(1, "", denied, "/Delete")
	_, err = Uninstall(Definition{})
	if err == nil || !strings.Contains(err.Error(), `schtasks /Delete /F /TN "reeve serve" failed: ERROR: Access is denied.`) || !strings.Contains(err.Error(), `run it by hand: schtasks /Delete /F /TN "reeve serve"`) {
		t.Fatalf("a failed delete: %v", err)
	}
	wantArgv(t, stubs, deleteCall(), deleteCall(), deleteCall())
}

// Status reads the scheduler and starts nothing: running (Status:
// Running), registered and not running (Ready, or a word in another
// language), not registered (the task does not exist); a schtasks that
// cannot answer is an error naming the command, never "not registered".
func TestStatusReadsSchtasksAndStartsNothing(t *testing.T) {
	_, stubs := windowsFixture(t)
	stubs.Answer(0, queryOutput("Running"), "", "/Query")
	r, err := Status(Definition{})
	if err != nil || r != (Result{Registered: true, Running: true, Note: "schtasks"}) {
		t.Fatalf("running: %+v %v", r, err)
	}
	stubs.Answer(0, queryOutput("Ready"), "", "/Query")
	r, err = Status(Definition{})
	if err != nil || r != (Result{Registered: true, Note: "schtasks"}) {
		t.Fatalf("ready: %+v %v", r, err)
	}
	stubs.Answer(0, queryOutput("Listo"), "", "/Query")
	r, err = Status(Definition{})
	if err != nil || r != (Result{Registered: true, Note: "schtasks"}) {
		t.Fatalf("another language: %+v %v", r, err)
	}
	stubs.Answer(1, "", noTask, "/Query")
	r, err = Status(Definition{})
	if err != nil || r != (Result{Note: "schtasks"}) {
		t.Fatalf("not registered: %+v %v", r, err)
	}
	stubs.Answer(1, "", denied, "/Query")
	_, err = Status(Definition{})
	if err == nil || !strings.Contains(err.Error(), `schtasks /Query /TN "reeve serve" /FO LIST failed: ERROR: Access is denied.`) {
		t.Fatalf("a schtasks that cannot answer: %v", err)
	}
	wantArgv(t, stubs, queryCall(), queryCall(), queryCall(), queryCall(), queryCall())
}
