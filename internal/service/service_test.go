package service

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/service/servicetest"
)

// The stubs of the service managers are this test binary under their
// names (servicetest.Main).
func TestMain(m *testing.M) { servicetest.Main(m) }

// A definition is what the unit runs: the binary, then `serve --home
// <root>`, with `--listen <addr>` only when one was given; and a
// definition no manager can run is refused before anything is written:
// a relative binary path (it would mean another reeve once the manager's
// cwd differs), a relative data root, an empty one, a listen address that
// is not host:port.
func TestDefinitionArgsAndValidation(t *testing.T) {
	tmp := t.TempDir()
	bin, home := filepath.Join(tmp, "bin", "reeve"), filepath.Join(tmp, "reeve")
	d := Definition{Binary: bin, Home: home}
	if got, want := strings.Join(d.args(), " "), "serve --home "+home; got != want {
		t.Fatalf("args %q, want %q", got, want)
	}
	if err := d.validate(); err != nil {
		t.Fatalf("a good definition: %v", err)
	}
	d.Listen = "127.0.0.1:4747"
	if got, want := strings.Join(d.args(), " "), "serve --home "+home+" --listen 127.0.0.1:4747"; got != want {
		t.Fatalf("args with listen %q, want %q", got, want)
	}
	for _, tc := range []struct {
		def  Definition
		want string
	}{
		{Definition{Home: home}, "no binary"},
		{Definition{Binary: "reeve", Home: home}, "\"reeve\" is not absolute"},
		{Definition{Binary: bin}, "no data root"},
		{Definition{Binary: bin, Home: "reeve"}, "\"reeve\" is not absolute"},
		{Definition{Binary: bin, Home: home, Listen: "4747"}, "is not host:port"},
		{Definition{Binary: bin, Home: home, Conhost: "conhost.exe"}, "\"conhost.exe\" is not absolute"},
	} {
		err := tc.def.validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v, want an error naming %q", tc.def, err, tc.want)
		}
	}
	// prepare creates the data root and its run directory, closed to
	// others, where the unit's log goes.
	root := filepath.Join(t.TempDir(), "data", "root")
	if err := (Definition{Binary: bin, Home: root}).prepare(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(root, "run"))
	if err != nil || !info.IsDir() {
		t.Fatalf("run directory: %v %v", info, err)
	}
	// Windows reports every writable directory as 0777 (Go's Chmod there
	// only toggles the read-only attribute), so the mode is unix's to check.
	if perm := info.Mode().Perm(); runtime.GOOS != "windows" && perm != 0o700 {
		t.Fatalf("run directory mode %o, want 700", perm)
	}
	// A file where a directory should be is the error, named.
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (Definition{Binary: "/bin/reeve", Home: filepath.Join(blocker, "run")}).prepare(); err == nil || !strings.Contains(err.Error(), blocker) {
		t.Fatalf("a home under a file: %v", err)
	}
	// The unit is written atomically and completely: the file is replaced
	// in one rename, so a reader never sees half of it, and its mode is
	// the one asked whatever was there before.
	unit := filepath.Join(t.TempDir(), "unit")
	if err := writeFile(unit, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(unit, []byte("second, longer"), 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(unit)
	if err != nil || string(b) != "second, longer" {
		t.Fatalf("the unit after a second write: %q %v", b, err)
	}
	// (On Windows a writable file reads back as 0666 whatever was asked.)
	if info, _ := os.Stat(unit); runtime.GOOS != "windows" && info.Mode().Perm() != 0o644 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	if entries, _ := os.ReadDir(filepath.Dir(unit)); len(entries) != 1 {
		t.Fatalf("a temp file was left behind: %v", entries)
	}
	if err := writeFile(filepath.Join(t.TempDir(), "gone", "unit"), []byte("x"), 0o644); err == nil || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a unit in a directory that is not there: %v", err)
	}
	// manual names the command, the manager's words, the unit and the way
	// out, on their own lines.
	exit := errors.New("exit status 5")
	got := manual("launchctl", []string{"bootstrap", "gui/501", "/p"}, "Bootstrap failed: 5: Input/output error\n", exit, "/p", "launchctl bootstrap gui/501 /p").Error()
	for _, want := range []string{"launchctl bootstrap gui/501 /p failed: Bootstrap failed: 5: Input/output error", "the unit is at /p", "run it by hand: launchctl bootstrap gui/501 /p"} {
		if !strings.Contains(got, want) {
			t.Errorf("manual error lacks %q:\n%s", want, got)
		}
	}
	// Without stderr the exit is the reason.
	if got := manual("systemctl", []string{"--user", "daemon-reload"}, "", exit, "/u", "hint").Error(); !strings.Contains(got, "failed: exit status 5") {
		t.Fatalf("manual error without stderr: %s", got)
	}
	// commandLine quotes a word with a space and spells the rest bare (a
	// single quote for a shell, a double quote for cmd.exe and schtasks).
	q := "'"
	if runtime.GOOS == "windows" {
		q = `"`
	}
	if got, want := commandLine("launchctl", "bootstrap", "gui/501", "/Users/x y/p"), "launchctl bootstrap gui/501 "+q+"/Users/x y/p"+q; got != want {
		t.Fatalf("commandLine %q, want %q", got, want)
	}
	// awaitRunning polls the status until the daemon runs, then answers
	// it; a daemon that never runs costs the grace, and the last status
	// is the answer.
	old := startGrace
	startGrace = 300 * time.Millisecond
	t.Cleanup(func() { startGrace = old })
	calls := 0
	r, err := awaitRunning(func() (Result, error) {
		calls++
		return Result{Registered: true, Running: calls >= 3}, nil
	})
	if err != nil || !r.Running || calls != 3 {
		t.Fatalf("awaitRunning: %+v %v after %d calls", r, err, calls)
	}
	calls = 0
	r, err = awaitRunning(func() (Result, error) {
		calls++
		return Result{Registered: true}, nil
	})
	if err != nil || r.Running || calls < 2 {
		t.Fatalf("awaitRunning on a daemon that never runs: %+v %v after %d calls", r, err, calls)
	}
	if _, err := awaitRunning(func() (Result, error) { return Result{}, exit }); err == nil {
		t.Fatal("awaitRunning swallowed the status error")
	}
}
