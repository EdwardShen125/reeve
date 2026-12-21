package service

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// The task's XML is compared byte for byte with testdata/reeve-task.xml,
// as the file schtasks reads it (taskXMLBytes: UTF-16 LE with the mark),
// so every element the real machine cost stays in it: the logon trigger
// scoped to the sid, the minute's repetition, the least-privilege
// interactive principal, no execution time limit, no battery stops, the
// one-instance policy, and the daemon's command with its root quoted.
func TestTaskXMLIsTheFixture(t *testing.T) {
	def := Definition{Binary: `C:\reeve\reeve.exe`, Home: `C:\reeve-data`, Listen: "0.0.0.0:4747"}
	sid := "S-1-5-21-1-2-3-1001"
	at := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	want := fixtureXML(t)
	for ph, v := range map[string]string{"@BINARY@": def.Binary, "@HOME@": def.Home, "@LISTEN@": def.Listen, "@SID@": sid, "@START@": "2026-12-20T09:00:00"} {
		want = strings.ReplaceAll(want, ph, v)
	}
	if got := taskXMLBytes(taskXML(def, sid, at)); !bytes.Equal(got, utf16LE(want)) {
		t.Fatalf("the task's XML:\n%s\nwant:\n%s", taskXML(def, sid, at), want)
	}
	// The mutation the fixture is for: the trigger scoped to nobody is
	// what a non-elevated token cannot register.
	if !strings.Contains(want, "<UserId>S-1-5-21-1-2-3-1001</UserId>\n    </LogonTrigger>") {
		t.Fatal("the logon trigger is not scoped to the user")
	}
}

// utf16LE is the file's encoding spelled here again, apart from
// taskXMLBytes: the comparisons are against these bytes, so a change to
// the mark or the byte order under test is a failure and not a change
// both sides make together.
func utf16LE(text string) []byte {
	units := utf16.Encode([]rune(text))
	b := []byte{0xff, 0xfe}
	for _, u := range units {
		b = append(b, byte(u), byte(u>>8))
	}
	return b
}

// fixtureXML is the fixture as text: UTF-16 LE after its byte-order
// mark, read the way the file spells it. The mark is checked first: an
// editor that re-saved the file as UTF-8 would make every comparison
// with it a comparison of the wrong bytes.
func fixtureXML(t *testing.T) string {
	t.Helper()
	return fixtureNamedXML(t, "reeve-task.xml")
}

// fixtureNamedXML is a task fixture under testdata by its name, as
// fixtureXML reads it.
func fixtureNamedXML(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name)) // #nosec G304 -- the task fixtures under testdata, by their fixed names
	if err != nil {
		t.Fatal(err)
	}
	if len(b) < 2 || b[0] != 0xff || b[1] != 0xfe {
		t.Fatalf("%s opens with % x, want the UTF-16 LE mark ff fe", name, b[:min(2, len(b))])
	}
	units := make([]uint16, (len(b)-2)/2)
	for i := range units {
		units[i] = uint16(b[2+2*i]) | uint16(b[3+2*i])<<8
	}
	return string(utf16.Decode(units))
}

// The task a machine with a console host gets is compared byte for
// byte with testdata/reeve-task-headless.xml: the Exec's command is
// conhost.exe under the SystemRoot and its arguments `--headless
// <binary> serve …`, so the daemon's console opens no window at logon
// and at every restart — the binary is still a console program, the
// CLI's output untouched. A binary path with a space in it is one word
// on that command line; with no console host the task is the direct
// form of the fixture above.
func TestTheTaskStartsThroughAHeadlessConsoleHost(t *testing.T) {
	def := Definition{Binary: `C:\reeve\reeve.exe`, Home: `C:\reeve-data`, Listen: "0.0.0.0:4747", Conhost: `C:\Windows\System32\conhost.exe`}
	sid := "S-1-5-21-1-2-3-1001"
	at := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	want := fixtureNamedXML(t, "reeve-task-headless.xml")
	for ph, v := range map[string]string{"@CONHOST@": def.Conhost, "@BINARY@": def.Binary, "@HOME@": def.Home, "@LISTEN@": def.Listen, "@SID@": sid, "@START@": "2026-12-20T09:00:00"} {
		want = strings.ReplaceAll(want, ph, v)
	}
	if got := taskXMLBytes(taskXML(def, sid, at)); !bytes.Equal(got, utf16LE(want)) {
		t.Fatalf("the task's XML:\n%s\nwant:\n%s", taskXML(def, sid, at), want)
	}
	def.Binary = `C:\reeve bin\reeve.exe`
	if got := taskXML(def, sid, at); !strings.Contains(got, "<Arguments>--headless &#34;C:\\reeve bin\\reeve.exe&#34; serve --home") {
		t.Fatalf("the binary is not one word on the console host's command line:\n%s", got)
	}
	def.Conhost = ""
	if got := taskXML(def, sid, at); strings.Contains(got, "headless") || !strings.Contains(got, "<Command>"+def.Binary+"</Command>") {
		t.Fatalf("with no console host the daemon is the Exec's own command:\n%s", got)
	}
}

// The console host is conhost.exe under the SystemRoot when the file is
// there, and nothing otherwise: no SystemRoot, or a root without the
// file, leaves the task its direct form rather than naming a host that
// is not there.
func TestConsoleHostIsTheFileUnderTheSystemRootOrNothing(t *testing.T) {
	if ConsoleHost("") != "" {
		t.Fatal("a console host without a SystemRoot")
	}
	root := t.TempDir()
	if ConsoleHost(root) != "" {
		t.Fatalf("a console host under %s, which has none", root)
	}
	p := filepath.Join(root, "System32", "conhost.exe")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("not read"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ConsoleHost(root); got != p {
		t.Fatalf("the console host is %q, want %s", got, p)
	}
}

// The XML file is UTF-16 LE with the mark and says so: the real
// schtasks refused the UTF-8 file every test was content with, on the
// first real machine to run it (TestTheRealSchtasksTakesTheXML, in the
// Windows tests, hands the scheduler the file). This is the check that
// fails if the bytes go back, on every platform, without a scheduler.
func TestTheTaskXMLFileIsUTF16LEWithAMark(t *testing.T) {
	def := Definition{Binary: `C:\reeve\reeve.exe`, Home: `C:\reeve-data`}
	got := taskXMLBytes(taskXML(def, "S-1-5-21-1", time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)))
	if len(got) < 2 || got[0] != 0xff || got[1] != 0xfe {
		t.Fatalf("the file opens with % x, want the UTF-16 LE mark ff fe", got[:min(2, len(got))])
	}
	if len(got)%2 != 0 {
		t.Fatalf("%d bytes: not a whole number of UTF-16 units", len(got))
	}
	units := make([]uint16, (len(got)-2)/2)
	for i := range units {
		units[i] = uint16(got[2+2*i]) | uint16(got[3+2*i])<<8
	}
	text := string(utf16.Decode(units))
	if !strings.HasPrefix(text, `<?xml version="1.0" encoding="UTF-16"?>`) {
		t.Fatalf("the declaration names another encoding: %q", text[:min(44, len(text))])
	}
	if !strings.Contains(text, "serve --home") {
		t.Fatal("the text lost its arguments on the way to UTF-16")
	}
	if !bytes.Equal(got, utf16LE(text)) {
		t.Fatal("the bytes are not the text in UTF-16 LE after the mark")
	}
}

// The Exec's arguments are the unit's after the binary, each word quoted
// the way a command line reads it: a root with a space is one word, a
// plain one is bare, and no --listen when none was given. Text with an
// ampersand or a quote is escaped for the element.
func TestTaskArgumentsAndEscaping(t *testing.T) {
	def := Definition{Binary: `C:\reeve\reeve.exe`, Home: `C:\reeve data`, Listen: `[::]:4747`}
	if got := taskArguments(def); got != `serve --home "C:\reeve data" --listen [::]:4747` {
		t.Fatalf("arguments: %q", got)
	}
	def.Listen = ""
	if got := taskArguments(def); got != `serve --home "C:\reeve data"` {
		t.Fatalf("arguments without a listen: %q", got)
	}
	def.Home = `C:\reeve&co`
	got := taskXML(def, "S-1-5-21-1", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if !strings.Contains(got, "daemon for C:\\reeve&amp;co;") || !strings.Contains(got, "<Arguments>serve --home &#34;C:\\reeve&amp;co&#34;</Arguments>") {
		t.Fatalf("an ampersand is not escaped:\n%s", got)
	}
	if strings.Contains(got, "@") {
		t.Fatalf("a placeholder stayed in the XML:\n%s", got)
	}
}

// Whether the task exists is read from the first column of the CSV
// listing, whatever language the scheduler's other columns speak; a task
// whose name merely starts the same is not this one.
func TestCSVHasTaskReadsTheNameColumnInAnyLanguage(t *testing.T) {
	for _, listing := range []string{
		"\"\\reeve serve\",\"N/A\",\"Ready\"\r\n",
		"\"reeve serve\",\"N/A\",\"Running\"\n",
		"\"\\Microsoft\\Windows\\Foo\",\"N/A\",\"Ready\"\r\n\"\\reeve serve\",\"N/A\",\"就绪\"\r\n",
	} {
		if !csvHasTask(listing) {
			t.Errorf("the listing holds the task and was read as without it: %q", listing)
		}
	}
	for _, listing := range []string{
		"", "\r\n",
		"\"\\reeve serve 2\",\"N/A\",\"Ready\"\r\n",
		"\"\\Other\",\"reeve serve\",\"Ready\"\r\n",
		"\"TaskName\",\"Next Run Time\",\"Status\"\r\n",
	} {
		if csvHasTask(listing) {
			t.Errorf("the listing holds no such task and was read as with it: %q", listing)
		}
	}
}

// The firewall rule is two netsh commands for a listener other machines
// reach, none for loopback or for a daemon that reads its config; the
// by-hand lines are the same commands spelled for a terminal, and the
// rule's removal is by its name.
func TestFirewallArgvAndLines(t *testing.T) {
	clear, add := firewallArgv(`C:\reeve\reeve.exe`, "0.0.0.0:4747")
	if strings.Join(clear, " ") != `advfirewall firewall delete rule name=all dir=in program=C:\reeve\reeve.exe` {
		t.Fatalf("the clear: %q", clear)
	}
	if strings.Join(add, " ") != `advfirewall firewall add rule name=reeve serve dir=in action=allow enable=yes profile=private,domain program=C:\reeve\reeve.exe protocol=TCP localport=4747` {
		t.Fatalf("the add: %q", add)
	}
	for _, listen := range []string{"", "127.0.0.1:4747", "[::1]:4747"} {
		if c, a := firewallArgv(`C:\reeve\reeve.exe`, listen); c != nil || a != nil {
			t.Fatalf("listen %q: a firewall rule was made (%q, %q)", listen, c, a)
		}
	}
	if got := FirewallLines(`C:\reeve\reeve.exe`, "0.0.0.0:4747"); len(got) != 2 ||
		got[0] != `netsh advfirewall firewall delete rule name=all dir=in program=C:\reeve\reeve.exe` ||
		got[1] != `netsh advfirewall firewall add rule "name=reeve serve" dir=in action=allow enable=yes profile=private,domain program=C:\reeve\reeve.exe protocol=TCP localport=4747` {
		t.Fatalf("the lines: %q", got)
	}
	// A program under a path with a space is one quoted word, as a terminal reads it.
	if got := FirewallLines(`C:\Program Files\reeve\reeve.exe`, "0.0.0.0:4747")[0]; got != `netsh advfirewall firewall delete rule name=all dir=in "program=C:\Program Files\reeve\reeve.exe"` {
		t.Fatalf("a path with a space: %q", got)
	}
	if got := FirewallLines(`C:\reeve\reeve.exe`, "127.0.0.1:4747"); got != nil {
		t.Fatalf("loopback lines: %q", got)
	}
	if got := strings.Join(firewallRemoveArgv(), " "); got != "advfirewall firewall delete rule name=reeve serve" {
		t.Fatalf("the removal: %q", got)
	}
}
