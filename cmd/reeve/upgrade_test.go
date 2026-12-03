package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// upgradePlan is the plan reeve.upgrade.prepare answers.
var upgradePlan = wire.Plan{
	PlanID: "p-up", Hash: "sha256:9f2c", Op: wire.OpUpgrade, Target: "mac-studio",
	Upgrade:       &wire.UpgradePlan{Version: "1.2.3", ManifestHash: "sha256:5b1e", Binary: "/Users/me/reeve/bin/reeve", Asset: wire.ReleaseAsset{OS: "darwin", Arch: "arm64", Name: "reeve_1.2.3_darwin_arm64.tar.gz", URL: "https://example.invalid/reeve_1.2.3_darwin_arm64.tar.gz", SHA256: strings.Repeat("ab", 32), Size: 15000003}},
	NeedsApproval: true, ApprovalKinds: []string{"upgrade"}, Summary: "upgrade reeve to 1.2.3 on mac-studio",
}

// upgradeRequest is the approval the upgrade job pauses on.
var upgradeRequest = wire.ApprovalRequest{RequestID: "q-up", Kind: "upgrade", PlanID: "p-up", Title: "upgrade reeve to 1.2.3 on testbox", Options: []wire.ApprovalOption{{OptionID: "allow-once", Name: "Allow once", Kind: wire.ApprovalKindAllowOnce}, {OptionID: "reject-once", Name: "Reject", Kind: wire.ApprovalKindRejectOnce}}}

// upgradeDaemon is the fake daemon behind `reeve upgrade`: it can also do
// what a self-update does to a client, close its control endpoint and
// come back on it, so the verb's stream is seen resuming.
type upgradeDaemon struct {
	fakeRPCDaemon
	mu        sync.Mutex
	srv       *http.Server
	ln        net.Listener
	restarted bool
	// gone is set once the restart was announced: the old server cuts
	// a request it receives after that off, as a dead daemon would.
	gone bool
	// ended is set once the terminal events page was served.
	ended bool
}

// callsOf is the params of every call to the method.
func (d *upgradeDaemon) callsOf(method string) []map[string]any {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []map[string]any
	for _, c := range d.calls {
		if c.Method == method {
			out = append(out, c.Params)
		}
	}
	return out
}

// startUpgradeDaemon is startFakeRPCDaemon whose handler gets the daemon,
// so it can restart it mid-stream.
func startUpgradeDaemon(t *testing.T, handle func(method string, params map[string]any, d *upgradeDaemon) (any, *wire.Error)) *upgradeDaemon {
	t.Helper()
	home := t.TempDir()
	if runtime.GOOS != "windows" {
		var err error
		if home, err = os.MkdirTemp("/tmp", "reeve-upg-"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(home) })
	}
	d := &upgradeDaemon{}
	d.home = home
	d.handle = func(method string, params map[string]any) (any, *wire.Error) { return handle(method, params, d) }
	ln, err := control.Listen(home)
	if err != nil {
		t.Fatal(err)
	}
	d.ln = ln
	d.srv = &http.Server{Handler: d}
	go func() { _ = d.srv.Serve(ln) }()
	t.Cleanup(func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		_ = d.srv.Close()
	})
	return d
}

// ServeHTTP is the old server's face: a request that reaches it once the
// restart was announced is cut off without an answer, as a daemon that is
// gone cuts one, whatever connection it came on.
func (d *upgradeDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	gone := d.gone
	d.mu.Unlock()
	if !gone {
		d.fakeRPCDaemon.ServeHTTP(w, r)
		return
	}
	if hj, ok := w.(http.Hijacker); ok {
		if conn, _, err := hj.Hijack(); err == nil {
			_ = conn.Close()
			return
		}
	}
	w.WriteHeader(http.StatusServiceUnavailable)
}

// restart closes the control endpoint and opens it again, as the daemon a
// self-update started does: a client's next call fails until it is back.
func (d *upgradeDaemon) restart() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.restarted {
		return
	}
	d.restarted = true
	// The listener closes here, under the page that announced the restart,
	// so no call after that page is answered by the old server whatever the
	// scheduler does; a connection kept alive from before is cut off by
	// ServeHTTP, gone as the old server now is.
	d.gone = true
	_ = d.ln.Close()
	old := d.srv
	go func() {
		_ = old.Close()
		// The endpoint is gone for a moment: the client's next call must
		// find no listener, so the new one comes up only after the page
		// that announced the restart has surely been read and asked after.
		time.Sleep(300 * time.Millisecond)
		ln, err := control.Listen(d.home)
		if err != nil {
			return
		}
		d.mu.Lock()
		d.ln, d.gone = ln, false
		d.srv = &http.Server{Handler: d}
		d.mu.Unlock()
		_ = d.srv.Serve(ln)
	}()
}

// upgradeDaemonFor answers the RPCs behind `reeve upgrade`: the plan, the
// run by id, the events page by page (the approval request, the phases
// with their detail, the endpoint going away once as the daemon restarts,
// then the terminal page in state end), and the job for the final text.
func upgradeDaemonFor(t *testing.T, end, lastPayload, finalMessage string) *upgradeDaemon {
	t.Helper()
	return startUpgradeDaemon(t, func(method string, params map[string]any, d *upgradeDaemon) (any, *wire.Error) {
		switch method {
		case "reeve.upgrade.prepare":
			if target, sent := params["target"]; sent && target != "mac-studio" {
				return nil, wire.Errf(wire.CodeInvalidParams, "target", "this daemon runs on %q", target)
			}
			return upgradePlan, nil
		case "reeve.upgrade.run":
			if params["planId"] != "p-up" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "upgrade.run %v", params)
			}
			return wire.Job{JobID: "j-up", Op: wire.OpUpgrade, State: wire.JobSubmitted, PlanID: "p-up"}, nil
		case "reeve.jobs.events":
			if params["jobId"] != "j-up" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
			}
			cursor, _ := params["cursor"].(float64)
			switch int(cursor) {
			case 0:
				return map[string]any{"events": []wire.Event{{Seq: 1, Kind: wire.EvApprovalRequested, Payload: mustJSON(upgradeRequest)}}, "nextCursor": 1, "state": wire.JobWorking}, nil
			case 1:
				return map[string]any{"events": []wire.Event{phaseEvent(2, `{"phase":"downloading","detail":"downloading reeve_1.2.3_darwin_arm64.tar.gz"}`)}, "nextCursor": 2, "state": wire.JobWorking}, nil
			case 2:
				// The daemon swaps and restarts: the endpoint goes away
				// after this page, and comes back as the new binary.
				go d.restart()
				return map[string]any{"events": []wire.Event{phaseEvent(3, `{"phase":"restarting","detail":"restarting as the new binary"}`)}, "nextCursor": 3, "state": wire.JobWorking}, nil
			default:
				d.mu.Lock()
				d.ended = true
				d.mu.Unlock()
				return map[string]any{"events": []wire.Event{phaseEvent(4, lastPayload)}, "nextCursor": 4, "state": end}, nil
			}
		case "reeve.jobs.get":
			if params["jobId"] != "j-up" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
			}
			d.mu.Lock()
			defer d.mu.Unlock()
			state := wire.JobWorking
			if d.ended {
				state = end
			}
			return wire.Job{JobID: "j-up", Op: wire.OpUpgrade, State: state, PlanID: "p-up", Result: &wire.JobResult{FinalMessage: finalMessage}}, nil
		case "reeve.upgrade.rollback":
			if target, sent := params["target"]; sent && target != "mac-studio" {
				return nil, wire.Errf(wire.CodeInvalidParams, "target", "this daemon runs on %q", target)
			}
			return wire.UpgradeRollbackResult{Binary: "/Users/me/reeve/bin/reeve", Previous: "/Users/me/reeve/bin/reeve.prev", Restarting: true}, nil
		}
		return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
	})
}

// The verb prepares, runs, prints the plan and the approval, streams the
// phases with their detail, rides out the restart (a call fails, the
// daemon comes back, the stream resumes by the cursor), and ends with the
// job's text and state.
func TestUpgradeStreamsThroughTheRestart(t *testing.T) {
	f := upgradeDaemonFor(t, wire.JobCompleted, `{"phase":"completed","detail":"reeve 1.2.3 is serving"}`, "reeve 1.2.3 is serving; the previous binary is kept as /Users/me/reeve/bin/reeve.prev until the next upgrade")
	out, err := runRoot(t, "upgrade", "1.2.3", "--home", f.home)
	if err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	for _, want := range []string{
		"plan p-up  upgrade reeve to 1.2.3 on mac-studio  reeve_1.2.3_darwin_arm64.tar.gz → /Users/me/reeve/bin/reeve",
		"needs approval: upgrade",
		"approval requested: upgrade reeve to 1.2.3 on testbox  (upgrade)",
		"approve from another terminal: reeve approve j-up q-up --option allow-once",
		"▸ downloading  downloading reeve_1.2.3_darwin_arm64.tar.gz",
		"▸ restarting  restarting as the new binary",
		"▸ reconnecting: the daemon is restarting as the new binary",
		"reeve 1.2.3 is serving; the previous binary is kept as",
		"job j-up  completed",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Count(out, "reconnecting") != 1 {
		t.Errorf("the reconnect line is printed once:\n%s", out)
	}
	if p := f.last("reeve.upgrade.prepare"); p["version"] != "1.2.3" {
		t.Fatalf("prepare params %v", p)
	}
	// The stream resumed by the cursor the failure left off at: the
	// terminal page was asked for after the restart, not the first again.
	// The stream resumes by the cursor the failure left off at, never from
	// the first page again: the cursors climb from 0 to the terminal page,
	// and a page cut by the restart may be asked for once more, not the
	// ones before it.
	var cursors []int
	for _, c := range f.callsOf("reeve.jobs.events") {
		n, err := strconv.Atoi(fmt.Sprint(c["cursor"]))
		if err != nil {
			t.Fatalf("cursor %v", c["cursor"])
		}
		cursors = append(cursors, n)
	}
	if len(cursors) < 4 || cursors[0] != 0 || cursors[len(cursors)-1] != 3 {
		t.Fatalf("events cursors %v", cursors)
	}
	for i := 1; i < len(cursors); i++ {
		if cursors[i] < cursors[i-1] || cursors[i] > cursors[i-1]+1 {
			t.Fatalf("events cursors %v: not a resume", cursors)
		}
	}
	if !strings.Contains(strings.Join(f.methods(), ","), "reeve.jobs.get") {
		t.Fatalf("the restart was not polled by jobs.get: %v", f.methods())
	}
	// A failed upgrade: the job's text, the state, a non-zero exit.
	f = upgradeDaemonFor(t, wire.JobFailed, `{"phase":"failed","reason":"upgrade_failed","detail":"download: verification failed"}`, "download: verification failed")
	out, err = runRoot(t, "upgrade", "--home", f.home)
	if err == nil || !strings.Contains(err.Error(), "job j-up failed") {
		t.Fatalf("a failed upgrade exited with %v", err)
	}
	for _, want := range []string{"upgrade reeve to 1.2.3 on mac-studio", "download: verification failed"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	// No --target: the daemon's own node, so the parameter is absent.
	if p := f.last("reeve.upgrade.prepare"); p["target"] != nil || p["version"] != nil {
		t.Fatalf("prepare params %v", p)
	}
}

// --no-wait prints the plan, the approval and the job id, and reads no
// events.
func TestUpgradeNoWaitReturnsAfterTheJobID(t *testing.T) {
	f := upgradeDaemonFor(t, wire.JobCompleted, `{"phase":"completed"}`, "")
	out, err := runRoot(t, "upgrade", "--no-wait", "--home", f.home)
	if err != nil {
		t.Fatalf("upgrade --no-wait: %v\n%s", err, out)
	}
	lines := nonEmptyLines(out)
	if len(lines) != 4 || !strings.Contains(lines[2], "job j-up  submitted") || !strings.Contains(lines[3], "reeve approve") {
		t.Fatalf("--no-wait printed:\n%s", out)
	}
	if want := "reeve.upgrade.prepare,reeve.upgrade.run"; strings.Join(f.methods(), ",") != want {
		t.Fatalf("--no-wait calls %v, want %s", f.methods(), want)
	}
}

// --rollback is the previous binary put back and the daemon restarting;
// the owner's call, so a daemon's refusal comes through as the error.
func TestUpgradeRollbackPutsThePreviousBinaryBack(t *testing.T) {
	rollbacks := 0
	f := startUpgradeDaemon(t, func(method string, params map[string]any, _ *upgradeDaemon) (any, *wire.Error) {
		if method != "reeve.upgrade.rollback" {
			return nil, wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", method)
		}
		rollbacks++
		if rollbacks > 1 {
			// The second call: the previous binary is gone by now.
			return nil, wire.Errf(wire.CodeUpgradeFailed, "upgrade_failed", "nothing to roll back to at /Users/me/reeve/bin/reeve.prev")
		}
		return wire.UpgradeRollbackResult{Binary: "/Users/me/reeve/bin/reeve", Previous: "/Users/me/reeve/bin/reeve.prev", Restarting: true}, nil
	})
	out, err := runRoot(t, "upgrade", "--rollback", "--home", f.home)
	if err != nil {
		t.Fatalf("upgrade --rollback: %v\n%s", err, out)
	}
	if want := "rolled back: /Users/me/reeve/bin/reeve.prev → /Users/me/reeve/bin/reeve  the daemon is restarting as the previous binary"; !strings.Contains(out, want) {
		t.Errorf("missing %q in:\n%s", want, out)
	}
	if strings.Join(f.methods(), ",") != "reeve.upgrade.rollback" {
		t.Fatalf("calls %v", f.methods())
	}
	_, err = runRoot(t, "upgrade", "--rollback", "--home", f.home)
	if err == nil || !strings.Contains(err.Error(), "nothing to roll back to") {
		t.Fatalf("a refused rollback exited with %v", err)
	}
	// The flags: --rollback takes no version and no --wait; without a
	// daemon the way out is named.
	if _, err := runRoot(t, "upgrade", "1.2.3", "--rollback", "--home", f.home); err == nil || !strings.Contains(err.Error(), "--rollback takes no VERSION") {
		t.Fatalf("--rollback with a version: %v", err)
	}
	if _, err := runRoot(t, "upgrade", "--rollback", "--wait", "--home", f.home); err == nil || !strings.Contains(err.Error(), "--rollback takes no") {
		t.Fatalf("--rollback --wait: %v", err)
	}
	_, err = runRoot(t, "upgrade", "--home", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "no daemon is serving") {
		t.Fatalf("no daemon: %v", err)
	}
	// A prepare the daemon refuses is the verb's error, with the text.
	f = startUpgradeDaemon(t, func(method string, params map[string]any, _ *upgradeDaemon) (any, *wire.Error) {
		return nil, wire.Errf(wire.CodeUpgradeFailed, "upgrade_failed", "verification failed: a signature file has 4 lines, this one has 3")
	})
	_, err = runRoot(t, "upgrade", "--home", f.home)
	if err == nil || !strings.Contains(err.Error(), "verification failed") {
		t.Fatalf("a refused prepare: %v", err)
	}
}
