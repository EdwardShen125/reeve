package service

// The Windows task's definition, as the Task Scheduler's XML (PROTOCOL
// section 8.9), and the firewall rule that goes with a listener other
// machines reach. Pure functions of a Definition, the user's sid and a
// time, so the XML is compared byte for byte with testdata on every
// platform; the schtasks and netsh calls are in service_windows.go.
//
// What the XML carries, each element for a reason a real machine cost:
//
//   - LogonTrigger/UserId is the installing user's sid. An unscoped logon
//     trigger means "any user logs on", and a non-elevated token (the
//     UAC-filtered one every ordinary terminal has) is refused it with
//     Access is denied, whatever the tool: schtasks /SC ONLOGON, schtasks
//     /XML, Register-ScheduledTask. Scoped, the task registers without
//     an administrator. The sid, not the name: a domain account's
//     backslash and an AzureAD prefix are no trouble in an element, but
//     the sid is what the principal needs too.
//   - The principal is that user with InteractiveToken at
//     LeastPrivilege: the daemon runs in the user's session, with their
//     own token, never elevated (ARCHITECTURE section 1).
//   - Settings/ExecutionTimeLimit PT0S: the schema's default is PT72H,
//     and a task created without the element is stopped after three
//     days, with no logon to start it again.
//   - DisallowStartIfOnBatteries and StopIfGoingOnBatteries false: both
//     default true, so a laptop on battery starts no daemon and stops
//     the one running when the plug is pulled.
//   - MultipleInstancesPolicy IgnoreNew, the default written out: the
//     scheduler never starts a second instance while one runs. That and
//     the control endpoint's first-instance pipe are the daemon's single
//     instance on Windows.
//   - A second trigger, once at registration and every minute after,
//     which is the daemon's restart. RestartOnFailure is not one for a
//     daemon: it retries a launch that failed, never a process that
//     exited, whatever its code. The repetition starts the task when
//     nothing runs and is ignored when something does, so a crash or a
//     self-update's stop is followed by a start within the minute (the
//     handoff through the marker, daemon.Server.managed).
//   - The Exec's command is the machine's conhost.exe with --headless
//     and the daemon's command line after it, when the definition names
//     one (ConsoleHost). reeve is a console program — one binary is the
//     CLI too, so it is not built as a windowless one — and a console
//     program started in the interactive session gets a console window:
//     at every logon, at every restart, and closing it killed the
//     daemon. The scheduler has no setting for a hidden window (Hidden
//     hides the task from its own list), and a task that runs without
//     the user logged on would leave the owner's session, where the
//     agents' logins and the human's presence live. A headless console
//     host gives the daemon its console and no window, and lives as
//     long as the daemon does, so the one-instance policy reads the
//     same. (Its exit code is its own 0, not the daemon's:
//     microsoft/terminal#17178; the task's last result says nothing
//     about why the daemon left.) The first real machine saw no window
//     in thirty seconds of `conhost.exe --headless cmd /c "timeout /t
//     30"`.
//
// The file's bytes are part of the definition (taskXMLBytes): schtasks
// parses the encoding out of them before it reads a word, and the XML a
// test compared with a fixture was accepted by no real scheduler until
// the bytes were the scheduler's own.
//
// The scheduler's own words are never read: schtasks prints them in the
// system's language (Status: is 状态: on a Chinese Windows, and a missing
// task's error is translated too), so whether the task exists is the
// first column of its CSV listing and whether the daemon runs is the
// control endpoint answering (control.Alive).

import (
	"encoding/xml"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf16"
)

// taskName is the task's name as the Task Scheduler knows it, and the
// firewall rule's name with it: what the owner sees in both places.
const taskName = "reeve serve"

// xmlHeader opens the XML; the declaration names UTF-16 because the
// file is written in it (taskXMLBytes).
const xmlHeader = `<?xml version="1.0" encoding="UTF-16"?>` + "\n"

// taskXML is the task the scheduler is given for d: a logon trigger
// scoped to sid, the minute's repetition from at on, the settings above,
// and the action `serve --home <root>` (`--listen <addr>` when given) by
// the installing binary's absolute path, quoted the way the scheduler's
// command line reads it — through the console host d names when it
// names one.
func taskXML(d Definition, sid string, at time.Time) string {
	var b strings.Builder
	b.WriteString(xmlHeader)
	b.WriteString(`<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">` + "\n")
	b.WriteString("  <RegistrationInfo>\n    <Description>")
	description := "reeve serve: the reeve daemon for " + d.Home + "; reeve service install wrote this task, re-run it to change the command"
	if d.Conhost != "" {
		description = "reeve serve: the reeve daemon for " + d.Home + ", started through a console host with no window; reeve service install wrote this task, re-run it to change the command"
	}
	xmlEscape(&b, description)
	b.WriteString("</Description>\n  </RegistrationInfo>\n")
	b.WriteString("  <Triggers>\n")
	b.WriteString("    <LogonTrigger>\n      <Enabled>true</Enabled>\n      <UserId>")
	xmlEscape(&b, sid)
	b.WriteString("</UserId>\n    </LogonTrigger>\n")
	b.WriteString("    <TimeTrigger>\n      <StartBoundary>" + at.Format("2006-01-02T15:04:05") + "</StartBoundary>\n")
	b.WriteString("      <Enabled>true</Enabled>\n      <Repetition>\n        <Interval>PT1M</Interval>\n        <StopAtDurationEnd>false</StopAtDurationEnd>\n      </Repetition>\n    </TimeTrigger>\n")
	b.WriteString("  </Triggers>\n")
	b.WriteString("  <Principals>\n    <Principal id=\"Author\">\n      <UserId>")
	xmlEscape(&b, sid)
	b.WriteString("</UserId>\n      <LogonType>InteractiveToken</LogonType>\n      <RunLevel>LeastPrivilege</RunLevel>\n    </Principal>\n  </Principals>\n")
	b.WriteString("  <Settings>\n")
	b.WriteString("    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n")
	b.WriteString("    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n")
	b.WriteString("    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n")
	b.WriteString("    <AllowHardTerminate>true</AllowHardTerminate>\n")
	b.WriteString("    <StartWhenAvailable>true</StartWhenAvailable>\n")
	b.WriteString("    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n")
	b.WriteString("    <Enabled>true</Enabled>\n")
	b.WriteString("    <Hidden>false</Hidden>\n")
	b.WriteString("    <RunOnlyIfIdle>false</RunOnlyIfIdle>\n")
	b.WriteString("    <IdleSettings>\n      <StopOnIdleEnd>false</StopOnIdleEnd>\n      <RestartOnIdle>false</RestartOnIdle>\n    </IdleSettings>\n")
	b.WriteString("  </Settings>\n")
	b.WriteString("  <Actions Context=\"Author\">\n    <Exec>\n      <Command>")
	command, arguments := d.Binary, taskArguments(d)
	if d.Conhost != "" {
		// The daemon's console without a window: the host's command line
		// is the daemon's own after --headless, the binary one word.
		command, arguments = d.Conhost, "--headless "+quoteArgument(d.Binary)+" "+taskArguments(d)
	}
	xmlEscape(&b, command)
	b.WriteString("</Command>\n      <Arguments>")
	xmlEscape(&b, arguments)
	b.WriteString("</Arguments>\n    </Exec>\n  </Actions>\n")
	b.WriteString("</Task>\n")
	return b.String()
}

// ConsoleHost is the console host the Windows task starts the daemon
// through: conhost.exe under the SystemRoot when the file is there,
// else "" and the task runs the daemon directly, with its window. A
// machine without it has not been seen (every Windows since 7 ships
// it), and a definition that names it is still validated for an
// absolute path like the binary.
func ConsoleHost(systemRoot string) string {
	if systemRoot == "" {
		return ""
	}
	p := filepath.Join(systemRoot, "System32", "conhost.exe")
	if _, err := os.Stat(p); err != nil {
		return ""
	}
	return p
}

// taskXMLBytes is the XML as the file schtasks reads: a UTF-16 LE byte
// order mark, then the text in UTF-16 LE. schtasks reads a file's bytes
// and decides the encoding from them before it reads the declaration,
// and UTF-8 — with the mark or without — it refuses on many a machine:
// `The task XML is malformed. (1,40): cannot switch encoding` at the
// declaration's encoding attribute (无法切换编码 on a Chinese Windows,
// the first real machine to run this). UTF-16 LE with the mark is what
// the scheduler itself exports and every locale takes, where ANSI with
// the attribute removed takes ASCII paths only.
func taskXMLBytes(text string) []byte {
	units := utf16.Encode([]rune(text))
	b := make([]byte, 2+2*len(units))
	b[0], b[1] = 0xff, 0xfe
	for i, u := range units {
		b[2+2*i] = byte(u)      // #nosec G115 -- the low byte of a UTF-16 unit, narrowed on purpose
		b[3+2*i] = byte(u >> 8) // #nosec G115 -- and its high byte
	}
	return b
}

// taskArguments is the Exec's arguments: `serve --home "<root>"`, the
// root always in double quotes as the binary was in the old /TR form
// (the scheduler cuts a path with a space in it in two, and a root that
// has none today may have one tomorrow), then `--listen <addr>` when
// given, quoted only when it needs it.
func taskArguments(d Definition) string {
	words := []string{"serve", "--home", quoted(d.Home)}
	if d.Listen != "" {
		words = append(words, "--listen", quoteArgument(d.Listen))
	}
	return strings.Join(words, " ")
}

// windowsCommandLine spells a command for a Windows terminal (cmd.exe
// and PowerShell read the same quoting for an executable's arguments):
// the words bare or in double quotes, quoteArgument. The shared
// commandLine spells it the installer's own shell reads, which on this
// platform is the same thing.
func windowsCommandLine(name string, args ...string) string {
	words := []string{name}
	for _, w := range args {
		words = append(words, quoteArgument(w))
	}
	return strings.Join(words, " ")
}

// quoteArgument is a word for a Windows command line (CommandLineToArgvW,
// which the scheduler applies to Arguments): bare when plain, else in
// double quotes with a quote inside escaped and a trailing backslash
// doubled so it does not escape the closing quote (quoted).
func quoteArgument(w string) string {
	if !strings.ContainsAny(w, " 	\"") {
		return w
	}
	return quoted(w)
}

// quoted is a word in double quotes whatever it holds: a quote inside
// escaped, a trailing backslash doubled.
func quoted(w string) string {
	w = strings.ReplaceAll(w, `"`, `\"`)
	if strings.HasSuffix(w, `\`) {
		w += `\`
	}
	return `"` + w + `"`
}

// xmlEscape writes text into an element: an ampersand in a path is the
// one that would otherwise end the XML.
func xmlEscape(b *strings.Builder, text string) {
	var w strings.Builder
	_ = xml.EscapeText(&w, []byte(text))
	b.WriteString(w.String())
}

// csvHasTask is whether the CSV listing of the scheduler's tasks
// (`schtasks /Query /FO CSV /NH`) holds this task: the name is the first
// field of a row, with or without the root folder's backslash, the one
// column whose text is the task's own and not the scheduler's words.
func csvHasTask(listing string) bool {
	for _, line := range strings.Split(listing, "\n") {
		line = strings.TrimSuffix(line, "\r")
		for _, name := range []string{`"` + taskName + `"`, `"\` + taskName + `"`} {
			if line == name || strings.HasPrefix(line, name+",") {
				return true
			}
		}
	}
	return false
}

// firewallArgv is the two netsh commands of a listener's firewall rule,
// in the order they run: every inbound rule for this program goes first
// (a dismissed firewall prompt leaves block rules, and a block rule beats
// any allow rule), then one allow rule for the program on the address's
// TCP port, private and domain networks only. Both nil when the firewall
// has nothing to do: no address (the daemon reads its config), or
// loopback, which the firewall lets through whatever its rules say.
func firewallArgv(binary, listen string) (clear, add []string) {
	if listen == "" {
		return nil, nil
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil || isLoopback(host) {
		return nil, nil
	}
	clear = []string{"advfirewall", "firewall", "delete", "rule", "name=all", "dir=in", "program=" + binary}
	add = []string{
		"advfirewall", "firewall", "add", "rule", "name=" + taskName, "dir=in", "action=allow", "enable=yes",
		"profile=private,domain", "program=" + binary, "protocol=TCP", "localport=" + port,
	}
	return clear, add
}

// FirewallLines is what the owner runs from an elevated terminal so other
// machines reach a daemon on listen (ARCHITECTURE, the platform limits
// row "Windows Firewall"): the two netsh lines, to paste as they are.
// Empty when the firewall has nothing to do. `reeve service install`
// prints them when it is not elevated, and doctor's finding carries
// them.
func FirewallLines(binary, listen string) []string {
	clear, add := firewallArgv(binary, listen)
	if add == nil {
		return nil
	}
	return []string{windowsCommandLine("netsh", clear...), windowsCommandLine("netsh", add...)}
}

// firewallRemoveArgv is netsh taking the rule this install made out
// again: by its name, so a rule the owner made by hand for the program
// stays.
func firewallRemoveArgv() []string {
	return []string{"advfirewall", "firewall", "delete", "rule", "name=" + taskName}
}

// isLoopback is whether a listen host is a loopback address literal.
func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
