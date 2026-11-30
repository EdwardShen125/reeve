//go:build windows

package service

// schtasks: the daemon as a Scheduled Task that runs at logon (\schtasks
// /SC ONLOGON), the per-user way on Windows that needs no administrator.
// A real Windows service needs a wrapper that talks to the service control
// manager, which a Go daemon started as a plain process is not; the task is
// the documented shape. It runs the reeve that installed it as
// `serve --home <root>` under the user's own logon. The task is held by
// the Task Scheduler, so there is no unit file: Path is empty and the
// result carries neither a pid nor a start time, since schtasks gives
// neither. Its words are the English ones (the Status line of its LIST
// output, the error of a task that does not exist); on a Windows in another
// language a running task reads as registered and not running, and a
// missing one as an error, never as "not registered" by mistake.

import "strings"

// The task's name as the Task Scheduler knows it.
const taskName = "reeve serve"

// schtasks's words for a task that does not exist.
const notRegistered = "cannot find the file specified"

// schtasks runs the Task Scheduler's client.
func schtasks(args ...string) (string, string, error) { return run("schtasks", args...) }

// create, run, query and delete are the commands the verbs run, each a
// prefix of the words the error names.
var (
	create = []string{"/Create", "/F", "/SC", "ONLOGON", "/TN", taskName}
	runNow = []string{"/Run", "/TN", taskName}
	query  = []string{"/Query", "/TN", taskName, "/FO", "LIST"}
	del    = []string{"/Delete", "/F", "/TN", taskName}
)

// Install creates the task (overwriting one of the same name, /F) with the
// daemon's command, creates the data root and its run directory, and runs
// the task now, which starts the daemon; it runs again at every logon. A
// schtasks command that fails is an error naming the command to run by
// hand. The answer is the task's status once the scheduler has started it.
func Install(d Definition) (Result, error) {
	if err := d.validate(); err != nil {
		return Result{}, err
	}
	if err := d.prepare(); err != nil {
		return Result{}, err
	}
	createArgs := append(append([]string(nil), create...), "/TR", taskCommand(d))
	if _, stderr, err := schtasks(createArgs...); err != nil {
		return Result{}, manual("schtasks", createArgs, stderr, err, "", commandLine("schtasks", createArgs...))
	}
	if _, stderr, err := schtasks(runNow...); err != nil {
		return Result{}, manual("schtasks", runNow, stderr, err, "", commandLine("schtasks", runNow...))
	}
	r, err := awaitRunning(func() (Result, error) { return Status(d) })
	r.Note = "schtasks"
	return r, err
}

// Uninstall deletes the task; a task that does not exist is `not
// registered`, not an error. A delete that fails names the command.
func Uninstall(_ Definition) (Result, error) {
	_, stderr, err := schtasks(del...)
	if err == nil {
		return Result{Note: "removed"}, nil
	}
	if strings.Contains(stderr, notRegistered) {
		return Result{Note: "not registered"}, nil
	}
	return Result{Registered: true}, manual("schtasks", del, stderr, err, "", commandLine("schtasks", del...))
}

// Status reads the task from the scheduler and starts nothing: not
// registered (the task does not exist), registered and not running (a
// task whose status is Ready, Disabled, or anything but Running), running
// (Status: Running). A schtasks that cannot answer is an error naming the
// command, never "not registered".
func Status(_ Definition) (Result, error) {
	out, stderr, err := schtasks(query...)
	if err != nil {
		if strings.Contains(stderr, notRegistered) {
			return Result{Note: "schtasks"}, nil
		}
		return Result{Note: "schtasks"}, manual("schtasks", query, stderr, err, "", commandLine("schtasks", query...))
	}
	r := Result{Registered: true, Note: "schtasks"}
	if statusField(out) == "Running" {
		r.Running = true
	}
	return r, nil
}

// taskCommand is the task's /TR value: the command the scheduler runs as
// the user's command line reads it, the binary and the data root by
// absolute path in double quotes (a path with a space in it is otherwise
// cut in two) and the listen address quoted when it needs it.
func taskCommand(d Definition) string {
	quoted := func(w string) string { return `"` + strings.ReplaceAll(w, `"`, `\"`) + `"` }
	words := []string{quoted(d.Binary), "serve", "--home", quoted(d.Home)}
	if d.Listen != "" {
		words = append(words, "--listen", quoteWord(d.Listen))
	}
	return strings.Join(words, " ")
}

// statusField reads the Status line of schtasks's LIST output (`Status:`
// and the value, padded with spaces), empty when there is none.
func statusField(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(line, "Status:"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// quoteWord is a word for cmd.exe and the scheduler on this platform: bare
// when plain, else in double quotes with a quote inside escaped and a
// trailing backslash doubled so it does not escape the closing quote.
func quoteWord(w string) string {
	if !strings.ContainsAny(w, " \t\"") {
		return w
	}
	w = strings.ReplaceAll(w, `"`, `\"`)
	if strings.HasSuffix(w, `\`) {
		w += `\`
	}
	return `"` + w + `"`
}
