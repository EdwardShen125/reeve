package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The task's XML is compared byte for byte with testdata/reeve-task.xml,
// so every element the real machine cost stays in it: the logon trigger
// scoped to the sid, the minute's repetition, the least-privilege
// interactive principal, no execution time limit, no battery stops, the
// one-instance policy, and the daemon's command with its root quoted.
func TestTaskXMLIsTheFixture(t *testing.T) {
	def := Definition{Binary: `C:\reeve\reeve.exe`, Home: `C:\reeve-data`, Listen: "0.0.0.0:4747"}
	sid := "S-1-5-21-1-2-3-1001"
	at := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	b, err := os.ReadFile(filepath.Join("testdata", "reeve-task.xml")) // #nosec G304 -- the task fixture under testdata, by its fixed name
	if err != nil {
		t.Fatal(err)
	}
	want := string(b)
	for ph, v := range map[string]string{"@BINARY@": def.Binary, "@HOME@": def.Home, "@LISTEN@": def.Listen, "@SID@": sid, "@START@": "2026-12-20T09:00:00"} {
		want = strings.ReplaceAll(want, ph, v)
	}
	if got := taskXML(def, sid, at); got != want {
		t.Fatalf("the task's XML:\n%s\nwant:\n%s", got, want)
	}
	// The mutation the fixture is for: the trigger scoped to nobody is
	// what a non-elevated token cannot register.
	if !strings.Contains(want, "<UserId>S-1-5-21-1-2-3-1001</UserId>\n    </LogonTrigger>") {
		t.Fatal("the logon trigger is not scoped to the user")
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
