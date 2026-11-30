//go:build !windows

package daemon

// The handoff end to end, on unix (the detached start is Setsid here;
// the Windows leg is the build check): the real spawn, the stub daemon
// (upgrade_stub_test.go) as the new binary, the old daemon's listeners
// closing, and the job ended by the new daemon, completed or rolled back.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/upgrade/upgradetest"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// waitHandoff polls until cond holds, for thirty seconds (the new process
// has to start, open the store and run its self-check; a loaded machine
// needs more than ten for it, and the wait is slow only when it never holds).
func waitHandoff(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// readStub reads one of the stub's files, when it exists.
func readStub(t *testing.T, home, name string, v any) bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(home, name))
	if err != nil {
		return false
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return true
}

// jobOverControl reads the job from the daemon serving home's control
// endpoint, as a CLI does; ok is false while it cannot be asked.
func jobOverControl(t *testing.T, home, jobID string) (wire.Job, bool) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "t", "method": "reeve.jobs.get", "params": map[string]any{"jobId": jobID}})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return control.DialContext(ctx, home) }},
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://control/v1/rpc", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Reeve-Protocol-Version", wire.ProtocolVersion)
	resp, err := client.Do(req)
	if err != nil {
		return wire.Job{}, false
	}
	defer func() { _ = resp.Body.Close() }()
	var rpc wire.Response
	if err := json.NewDecoder(resp.Body).Decode(&rpc); err != nil || rpc.Error != nil {
		return wire.Job{}, false
	}
	raw, _ := json.Marshal(rpc.Result)
	var j wire.Job
	if err := json.Unmarshal(raw, &j); err != nil {
		t.Fatal(err)
	}
	return j, true
}

// killStub ends the stub daemon (its own session, so it outlives the
// test unless killed) and waits for it to be gone.
func killStub(t *testing.T, pid int) {
	t.Helper()
	if pid <= 0 {
		return
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	waitHandoff(t, "the stub to exit", func() bool {
		err := syscall.Kill(pid, 0)
		return err != nil && !strings.Contains(err.Error(), "operation not permitted")
	})
}

func TestUpgradeRunHandsOverToTheNewBinary(t *testing.T) {
	cases := []struct {
		name      string
		hello     string // what the new daemon's hello answers
		wantState string
	}{
		{"the new binary answers hello with the new version and the job completes", "1.2.3", wire.JobCompleted},
		{"the new binary answers another version, the previous one is put back and the job fails", "9.9.9", wire.JobFailed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// The stub: this test binary, printing 1.2.3 for `version` (the
			// check before the swap), answering hello as the case says.
			t.Setenv("REEVE_UPGRADE_STUB", "1.2.3")
			t.Setenv("REEVE_UPGRADE_STUB_HELLO", c.hello)
			this := upgradetest.ThisBinary(t)
			rel := upgradetest.NewRelease(t, "1.2.3", []upgradetest.Archive{upgradetest.BinaryArchive(t, runtime.GOOS, runtime.GOARCH, this)})
			// The old daemon's listener, on an address the new process is
			// told to take over; the harness closes it on stop, as serve
			// does.
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := ln.Addr().String()
			old := []byte("#!/bin/sh\necho old\n")
			// The new daemon's control socket lives under the data root,
			// and a unix socket path is short: the home is made under a
			// short temporary directory.
			short, err := os.MkdirTemp("", "rv-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(short) })
			ts := newUpgradeServerIn(t, filepath.Join(short, "h"), identity.Chain{}, upgradeRules("allow", "never"), rel.URL(), rel.Pub, old)
			ts.s.opt.UpgradeListen = addr
			ts.s.opt.UpgradeSpawn = nil // the real, detached start
			srv := httptest.NewUnstartedServer(ts.s.Handler())
			_ = srv.Listener.Close()
			srv.Listener = ln
			srv.Start()
			t.Cleanup(srv.Close)
			stopped := false
			t.Cleanup(func() {
				// The old daemon's shutdown: the listener and the store, so
				// the new one can take both.
				if stopped {
					return
				}
				srv.Close()
				_ = ts.store.Close()
			})
			plan, e := upgradePrepareRPC(t, ts.ctl, wire.UpgradePrepareParams{})
			if e != nil {
				t.Fatal(e)
			}
			j, e := upgradeRunRPC(t, ts.ctl, plan.PlanID)
			if e != nil {
				t.Fatal(e)
			}
			waitHandoff(t, "the approval request", func() bool { return storedJob(t, ts, j.JobID).State == wire.JobAuthRequired })
			decideUpgrade(t, ts, j.JobID, pendingUpgradeRequest(t, ts, j.JobID).RequestID, "allow-once")
			// The old daemon: the swap, the spawn, the stop. The window
			// covers download, verification, extraction and the new binary's
			// `version` run, which a loaded machine needs more than ten
			// seconds for; it is slow only when the stop never comes.
			select {
			case <-ts.stop:
			case <-time.After(30 * time.Second):
				t.Fatalf("the daemon was not asked to stop; job %+v", storedJob(t, ts, j.JobID))
			}
			j = storedJob(t, ts, j.JobID)
			if j.State != wire.JobWorking || j.Phase != phaseRestarting {
				t.Fatalf("job before the exit: %+v", j)
			}
			if got := fileBytes(t, ts.bin+".prev"); string(got) != string(old) {
				t.Fatalf("reeve.prev holds %q", got)
			}
			if got := fileBytes(t, ts.bin); string(got) != string(this) {
				t.Fatalf("the binary holds %d bytes, want the new one's %d", len(got), len(this))
			}
			// The old daemon's shutdown path, as serve runs it on Stop.
			srv.Close()
			_ = ts.store.Close()
			stopped = true
			// The new process: started with the handoff variable, on the
			// address, and the self-check ended the job.
			var rec stubRecord
			waitHandoff(t, "the stub's record", func() bool { return readStub(t, ts.home, stubRecordFile, &rec) })
			t.Cleanup(func() { killStub(t, rec.PID) })
			if rec.Handoff != j.JobID || rec.Listen != addr || rec.Version != c.hello || len(rec.Argv) < 2 || rec.Argv[1] != "serve" {
				t.Fatalf("the new process was started as %+v", rec)
			}
			var res stubResult
			waitHandoff(t, "the stub's self-check", func() bool { return readStub(t, ts.home, stubResultFile, &res) })
			if res.Err != "" && c.wantState == wire.JobCompleted {
				t.Fatalf("the self-check: %s", res.Err)
			}
			// The job, as the new daemon ended it: read through the new
			// daemon's own control endpoint while it keeps serving (a
			// completed handoff), or off the store once it has stopped and
			// gone (a rollback, where the previous binary was started).
			var ended wire.Job
			if c.wantState == wire.JobCompleted {
				waitHandoff(t, "the job to end", func() bool {
					got, ok := jobOverControl(t, ts.home, j.JobID)
					ended = got
					return ok && terminal(got.State)
				})
			} else {
				waitHandoff(t, "the stub to stop itself", func() bool {
					err := syscall.Kill(rec.PID, 0)
					return err != nil
				})
				st, err := jobs.Open(ts.home)
				if err != nil {
					t.Fatal(err)
				}
				ended, _, _ = st.Job(j.JobID)
				_ = st.Close()
			}
			if ended.State != c.wantState {
				t.Fatalf("job ended %s/%s: %+v", ended.State, ended.Phase, ended.Result)
			}
			if ended.Result == nil {
				t.Fatalf("no result: %+v", ended)
			}
			switch c.wantState {
			case wire.JobCompleted:
				if !strings.Contains(ended.Result.FinalMessage, "reeve 1.2.3 is serving") {
					t.Fatalf("final message %q", ended.Result.FinalMessage)
				}
				// The new process holds the address: its card is served.
				client := &http.Client{Timeout: 2 * time.Second}
				resp, err := client.Get("http://" + addr + "/v1/card")
				if err != nil {
					t.Fatalf("the new daemon does not serve %s: %v", addr, err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK || resp.Header.Get("Reeve-Protocol-Version") == "" {
					t.Fatalf("the new daemon's card: %d %v", resp.StatusCode, resp.Header)
				}
			case wire.JobFailed:
				if !strings.Contains(ended.Result.FinalMessage, `9.9.9`) || !strings.Contains(ended.Result.FinalMessage, "rolled back") {
					t.Fatalf("final message %q", ended.Result.FinalMessage)
				}
				// Rolled back: the previous binary is back in place, the
				// new one kept as .failed, and the stub asked to stop (so
				// it is gone or going).
				if got := fileBytes(t, ts.bin); string(got) != string(old) {
					t.Fatalf("after the rollback the binary holds %d bytes", len(got))
				}
				if got := fileBytes(t, ts.bin+".failed"); string(got) != string(this) {
					t.Fatalf("the failed binary holds %d bytes", len(got))
				}
				if _, err := os.Stat(ts.bin + ".prev"); !os.IsNotExist(err) {
					t.Fatalf("prev left after the rollback: %v", err)
				}
			}
		})
	}
}
