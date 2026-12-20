//go:build windows

package service

// schtasks registers the daemon as a Scheduled Task from the Task
// Scheduler's XML (taskdefinition.go): a logon trigger scoped to the
// installing user, which is what registers without an administrator; the
// minute's repetition, which is the daemon's restart; the settings a
// daemon needs against the schema's short-job defaults. A real Windows
// service needs a wrapper that talks to the service control manager,
// which a Go daemon started as a plain process is not; the task is the
// documented shape. It runs the reeve that installed it as `serve --home
// <root>` under the user's own logon, never elevated. The scheduler holds
// the task, so there is no unit file of the manager's own (Path is empty;
// the XML sent to it stays under the data root), and the result carries
// neither a pid nor a start time. The scheduler's words are localized
// and never read: the task's existence is the first column of its CSV
// listing, the daemon's liveness the control endpoint answering.
//
// The firewall rule for a listener other machines reach is made here too,
// since it has to be in place before the task's first start: elevated,
// netsh runs; not elevated, the lines go into Result.More for an elevated
// terminal.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"github.com/EdwardShen125/reeve/internal/control"
)

// managerWindows is the manager `service install` records under the data
// root (service.json): the daemon reads it to know that the task's
// repetition restarts it, so a self-update leaves the marker and stops
// instead of starting a child the scheduler's job would take with the
// old process.
const managerWindows = "schtasks"

// taskFile is the task's XML under the data root once registered: what
// was sent to the scheduler, kept so the command to run by hand names a
// file that is there.
const taskFile = "run/task.xml"

// The schtasks commands, each a prefix of the words an error names: end
// stops the task's instance, create registers the XML (/F over a task of
// the same name), run starts it now (the logon trigger fires at logons
// only), query lists every task as CSV rows without the header, delete
// removes it.
var (
	end    = []string{"/End", "/TN", taskName}
	create = []string{"/Create", "/F", "/TN", taskName, "/XML"}
	runNow = []string{"/Run", "/TN", taskName}
	query  = []string{"/Query", "/FO", "CSV", "/NH"}
	del    = []string{"/Delete", "/F", "/TN", taskName}
)

// Vars for the tests: the installing user's sid, whether this process is
// elevated, the clock the repetition starts from, and the daemon's
// liveness under a data root.
var (
	userSID  = control.UserSID
	elevated = isElevated
	now      = time.Now
	alive    = control.Alive
)

// isElevated is whether this process's token is elevated (an administrator
// who said yes to UAC): what the firewall rule needs.
func isElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// schtasks and netsh run the Task Scheduler's and the firewall's clients.
func schtasks(args ...string) (stdout, stderr string, err error) { return run("schtasks", args...) }
func netsh(args ...string) (stdout, stderr string, err error)    { return run("netsh", args...) }

// Install ends an instance of an earlier definition, registers the task
// from its XML (overwriting a task of the same name), records the
// manager under the data root, makes the firewall rule when the listen
// address needs one and this process may, runs the task now, and waits
// for the daemon to answer on its control endpoint; the answer is the
// task's status then. A schtasks command that fails is an error naming
// the command to run by hand; the XML stays under the data root, so the
// command names a file that is there.
func Install(d Definition) (Result, error) {
	if err := d.validate(); err != nil {
		return Result{}, err
	}
	if err := d.prepare(); err != nil {
		return Result{}, err
	}
	// The scheduler ignores /Run while an instance runs, so a daemon
	// started by an earlier install would go on with the old command;
	// its instance ends first. A task that is not there, or not running,
	// answers an error, which is nothing to act on: the daemon itself is
	// the CLI's to stop first (reeve.stop), and one outside the task,
	// a handoff's child, is reached by that alone.
	_, _, _ = schtasks(end...)
	path := filepath.Join(d.Home, taskFile)
	if err := writeFile(path, taskXMLBytes(taskXML(d, userSID(), now())), 0o600); err != nil {
		return Result{}, err
	}
	createArgs := append(append([]string(nil), create...), path)
	if _, stderr, err := schtasks(createArgs...); err != nil {
		// The XML's path goes in quotes whatever it holds: a home with
		// a space in it is one word to schtasks and many to a terminal.
		return Result{}, manual("schtasks", createArgs, stderr, err, path, commandLine("schtasks", create...)+" "+quoted(path))
	}
	if err := Record(d.Home, managerWindows); err != nil {
		return Result{}, err
	}
	more := firewall(d)
	if _, stderr, err := schtasks(runNow...); err != nil {
		return Result{}, manual("schtasks", runNow, stderr, err, "", commandLine("schtasks", runNow...))
	}
	// Liveness is the control endpoint answering, never the scheduler's
	// word for its instance: a daemon that fails its bind exits at once
	// and the task reads Ready a moment later, while a daemon started
	// outside the task answers hello with an address of its own.
	ran, _ := awaitRunning(func() (Result, error) { return Result{Running: d.Home != "" && alive(d.Home)}, nil })
	r, err := Status(d)
	if err != nil {
		return Result{}, err
	}
	r.Running = r.Running || ran.Running
	r.More = more
	return r, nil
}

// Uninstall removes the record first (a daemon the task will no longer
// restart must not stop for a restart), ends the task's instance, deletes
// the task and the XML under the data root, and takes the firewall rule
// out when this process may; nothing registered is `not registered`, not
// an error, with the record and the file gone all the same. A delete that
// fails names the command.
func Uninstall(d Definition) (Result, error) {
	out, stderr, err := schtasks(query...)
	if err != nil {
		return Result{Note: "schtasks"}, manual("schtasks", query, stderr, err, "", commandLine("schtasks", query...))
	}
	if !csvHasTask(out) {
		if err := Forget(d.Home); err != nil {
			return Result{}, err
		}
		_ = os.Remove(filepath.Join(d.Home, taskFile))
		return Result{Note: "not registered"}, nil
	}
	if err := Forget(d.Home); err != nil {
		return Result{Registered: true}, err
	}
	_, _, _ = schtasks(end...)
	if _, stderr, err := schtasks(del...); err != nil {
		return Result{Registered: true}, manual("schtasks", del, stderr, err, "", commandLine("schtasks", del...))
	}
	_ = os.Remove(filepath.Join(d.Home, taskFile))
	return Result{Note: "removed", More: firewallRemoved()}, nil
}

// Status lists the scheduler's tasks and dials the control endpoint, and
// starts nothing: not registered (no row names the task), registered and
// not running (a row, no answer), running (a row and an answer; an
// answer without a row is a daemon outside the task, which the line
// says nothing about: not registered). A schtasks that cannot answer is
// an error naming the command, never "not registered".
func Status(d Definition) (Result, error) {
	out, stderr, err := schtasks(query...)
	if err != nil {
		return Result{Note: "schtasks"}, manual("schtasks", query, stderr, err, "", commandLine("schtasks", query...))
	}
	registered := csvHasTask(out)
	return Result{Registered: registered, Running: registered && d.Home != "" && alive(d.Home), Note: "schtasks"}, nil
}

// firewall lets other machines reach a listener that is not loopback, as
// far as this process may: elevated, the two netsh commands run (every
// inbound rule for the program goes, so a dismissed prompt's block rules
// go with them, then the allow rule); not elevated, the lines go into
// More for an elevated terminal. The rule is in place before the task is
// run, so the daemon's first listen meets no prompt. A netsh that fails
// is said in More the same way, never an error: the task is registered
// and the daemon starts, and the rule is the owner's to make.
func firewall(d Definition) string {
	clear, add := firewallArgv(d.Binary, d.Listen)
	if add == nil {
		return ""
	}
	if elevated() {
		if _, stderr, err := netsh(clear...); err != nil {
			return firewallManual(clear, stderr, err)
		}
		if _, stderr, err := netsh(add...); err != nil {
			return firewallManual(add, stderr, err)
		}
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "the daemon listens on %s: Windows Firewall drops what other machines send until an allow rule names the program, and the rule needs an administrator. From an elevated terminal (a dismissed firewall prompt leaves a block rule, which beats any allow rule until it is deleted; the first line clears them):\n", d.Listen)
	for _, line := range FirewallLines(d.Binary, d.Listen) {
		fmt.Fprintf(&b, "  %s\n", line)
	}
	return b.String()
}

// firewallRemoved takes the rule a former install made out, elevated;
// not elevated, the line for an elevated terminal. A rule that was never
// made is nothing netsh finds, and nothing to report.
func firewallRemoved() string {
	if elevated() {
		_, _, _ = netsh(firewallRemoveArgv()...)
		return ""
	}
	return "the firewall rule named \"reeve serve\", if an elevated install made one, stays: from an elevated terminal: " + windowsCommandLine("netsh", firewallRemoveArgv()...) + "\n"
}

// firewallManual is a netsh command that did not succeed, for More: the
// command's own words and the line to run by hand.
func firewallManual(args []string, stderr string, err error) string {
	reason := strings.TrimSpace(stderr)
	if reason == "" {
		reason = err.Error()
	}
	return fmt.Sprintf("the firewall rule was not made: netsh %s failed: %s\n  run it by hand: %s\n", strings.Join(args, " "), reason, windowsCommandLine("netsh", args...))
}

// quoteWord is a word for cmd.exe and the scheduler on this platform:
// bare when plain, else in double quotes (quoteArgument).
func quoteWord(w string) string { return quoteArgument(w) }
