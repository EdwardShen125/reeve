//go:build darwin

package service

// launchd: the daemon as a LaunchAgent of the user's session (the gui
// domain of the user's uid), the per-user way on macOS that needs no
// administrator. The agent runs the reeve that installed it as
// `serve --home <root>`; launchd starts it at load and at login, keeps it
// alive (restarted within 5 s of an exit), and writes its output to
// <root>/run/service.log. The agent carries the installer's PATH, since
// launchd hands an agent /usr/bin:/bin:/usr/sbin:/sbin alone and the
// daemon finds the vendor CLIs on the PATH.

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The agent's name as launchd knows it, and the domain a user's agents
// live in.
const (
	launchdLabel  = "dev.reeve.serve"
	launchdPlist  = launchdLabel + ".plist"
	launchdDomain = "gui"
)

// launchctl runs launchd's client.
func launchctl(args ...string) (string, string, error) { return run("launchctl", args...) }

// unitPath is the LaunchAgent's file under the user's home.
func unitPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", errors.New("service: cannot determine the user home directory for ~/Library/LaunchAgents; set HOME")
	}
	return filepath.Join(home, "Library", "LaunchAgents", launchdPlist), nil
}

// domain is the launchd domain a user's agents live in: gui/<uid>.
func domain() string { return launchdDomain + "/" + strconv.Itoa(os.Getuid()) }

// target is the agent's service target: gui/<uid>/dev.reeve.serve.
func target() string { return domain() + "/" + launchdLabel }

// quoteWord is a word for a shell on this platform: bare when plain, else
// in single quotes, the shell's own way with a quote inside.
func quoteWord(w string) string {
	if strings.ContainsAny(w, " '") {
		return "'" + strings.ReplaceAll(w, "'", `'\''`) + "'"
	}
	return w
}

// Install writes the LaunchAgent and starts it: the data root and its run
// directory created, the plist (atomically, 0644) under
// ~/Library/LaunchAgents, an agent loaded already booted out first (launchd
// refuses a label twice), then bootstrapped into the user's session, which
// starts it at once (RunAtLoad). A launchctl command that fails is an
// error naming the command to run by hand, and the plist stays for it.
// The answer is the agent's status once launchd has started it.
func Install(d Definition) (Result, error) {
	if err := d.validate(); err != nil {
		return Result{}, err
	}
	path, err := unitPath()
	if err != nil {
		return Result{}, err
	}
	if err := d.prepare(); err != nil {
		return Result{}, err
	}
	text, err := plist(d)
	if err != nil {
		return Result{}, err
	}
	// #nosec G301 -- LaunchAgents is the user's own directory, read by launchd as the user.
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return Result{}, fmt.Errorf("service: %s: %w", filepath.Dir(path), err)
	}
	if err := writeFile(path, text, 0o644); err != nil { // #nosec G306 -- launchd reads the plist as the user; 0644 is the convention.
		return Result{}, err
	}
	if _, _, err := launchctl("print", target()); err == nil {
		if _, stderr, err := launchctl("bootout", target()); err != nil {
			return Result{Path: path}, manual("launchctl", []string{"bootout", target()}, stderr, err, path, "launchctl bootout "+target())
		}
	}
	bootstrap := []string{"bootstrap", domain(), path}
	// The daemon the bootstrap starts reads the record at its start, so
	// it is written first; a bootstrap that fails takes it back, since
	// the manager was not put in charge.
	if err := Record(d.Home, "launchd"); err != nil {
		return Result{Path: path}, err
	}
	if _, stderr, err := launchctl(bootstrap...); err != nil {
		_ = Forget(d.Home)
		return Result{Path: path}, manual("launchctl", bootstrap, stderr, err, path, commandLine("launchctl", bootstrap...))
	}
	r, err := awaitRunning(func() (Result, error) { return Status(d) })
	r.Note = "launchd"
	return r, err
}

// Uninstall boots the agent out, if it is loaded, and removes the plist,
// if it is there, and the record with it; nothing registered is `not
// registered`, not an error. A bootout that fails names the command and
// leaves the plist.
func Uninstall(d Definition) (Result, error) {
	// Whatever launchctl answers, the manager is no longer in charge of
	// a daemon this uninstall stops: the record goes first.
	if err := Forget(d.Home); err != nil {
		return Result{}, err
	}
	path, _ := unitPath()
	_, _, err := launchctl("print", target())
	loaded := err == nil
	if loaded {
		if _, stderr, err := launchctl("bootout", target()); err != nil {
			return Result{Registered: true, Path: path}, manual("launchctl", []string{"bootout", target()}, stderr, err, path, "launchctl bootout "+target())
		}
	}
	_, statErr := os.Stat(path)
	if statErr == nil {
		if err := os.Remove(path); err != nil {
			return Result{Path: path}, fmt.Errorf("service: remove %s: %w", path, err)
		}
	}
	if loaded || statErr == nil {
		return Result{Note: "removed"}, nil
	}
	return Result{Note: "not registered"}, nil
}

// Status reads the agent from launchd and starts nothing: not registered
// (no agent loaded and no plist), registered and not running (a plist
// that was never bootstrapped, or an agent that is loaded and stopped),
// running with its pid and its start time (ps, since launchd's print
// gives no time). A launchctl that cannot answer is an error naming the
// command, never "not registered".
func Status(_ Definition) (Result, error) {
	path, _ := unitPath()
	r := Result{Note: "launchd"}
	out, stderr, err := launchctl("print", target())
	if err != nil {
		if !strings.Contains(stderr, "Could not find service") {
			return Result{Note: "launchd"}, manual("launchctl", []string{"print", target()}, stderr, err, path, "launchctl print "+target())
		}
		if _, statErr := os.Stat(path); statErr == nil {
			r.Registered, r.Path = true, path
		}
		return r, nil
	}
	r.Registered, r.Path = true, path
	if pid := numberField(out, "pid"); pid > 0 {
		r.Running, r.PID = true, pid
		if since, _, err := run("ps", "-o", "lstart=", "-p", strconv.Itoa(pid)); err == nil {
			r.Since = strings.TrimSpace(since)
		}
	}
	return r, nil
}

// plist is the LaunchAgent: the label, the program with its arguments,
// RunAtLoad and KeepAlive with a 5 s throttle, the working directory (the
// user's home, the daemon's home://), the log under the data root's run
// directory, and the installer's PATH.
func plist(d Definition) ([]byte, error) {
	userHome, err := os.UserHomeDir()
	if err != nil || userHome == "" {
		return nil, errors.New("service: cannot determine the user home directory for the agent's working directory; set HOME")
	}
	var b strings.Builder
	b.WriteString(xml.Header)
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>`)
	xmlString(&b, launchdLabel)
	b.WriteString(`</string>
	<key>ProgramArguments</key>
	<array>
`)
	for _, arg := range append([]string{d.Binary}, d.args()...) {
		b.WriteString("\t\t<string>")
		xmlString(&b, arg)
		b.WriteString("</string>\n")
	}
	b.WriteString(`	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>5</integer>
	<key>WorkingDirectory</key>
	<string>`)
	xmlString(&b, userHome)
	b.WriteString(`</string>
	<key>StandardOutPath</key>
	<string>`)
	xmlString(&b, filepath.Join(d.Home, "run", "service.log"))
	b.WriteString(`</string>
	<key>StandardErrorPath</key>
	<string>`)
	xmlString(&b, filepath.Join(d.Home, "run", "service.log"))
	b.WriteString(`</string>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>`)
	xmlString(&b, os.Getenv("PATH"))
	b.WriteString(`</string>
	</dict>
</dict>
</plist>
`)
	return []byte(b.String()), nil
}

// xmlString writes text as XML content with the escapes the plist's
// grammar needs, so a path with an ampersand or a quote is still one
// string to launchd.
func xmlString(b *strings.Builder, s string) {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	b.WriteString(buf.String())
}

// field reads `key = value` lines of a manager's text at the depth of one
// tab: launchctl's print indents nested records deeper, and their state
// is not the agent's.
func field(text, key string) string {
	for _, line := range strings.Split(text, "\n") {
		if rest, ok := strings.CutPrefix(line, "\t"+key+" = "); ok && !strings.HasPrefix(rest, "\t") {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

// numberField is field as an int, 0 when absent or not a number.
func numberField(text, key string) int {
	n, err := strconv.Atoi(field(text, key))
	if err != nil {
		return 0
	}
	return n
}
