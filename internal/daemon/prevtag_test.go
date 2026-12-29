//go:build prevtag

package daemon

// The previous-release fixture. The CI step 'previous tag daemon' builds
// the newest tag whose commit is not HEAD's and hands its reeve to the
// test below as REEVE_PREV_BIN. The file is behind a build tag and never
// calls t.Skip: it is out of every default build, so the matrix's skip
// audit (a grep for '--- SKIP') never sees it, and the step that runs it
// is red when the variable is missing rather than green on a skip.

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// prevTagLog is the previous daemon's stdout and stderr: every write a
// line of the test log, so what the daemon said sits beside what the test
// said. Those lines are slog JSON, which quotes paths; the assertions
// below read decoded fields, never a path out of a log line.
type prevTagLog struct{ t *testing.T }

func (w prevTagLog) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// TestPreviousTagDaemonAnswersTheCurrentClient runs the previous release's
// reeve and drives it with the CURRENT client, as `reeve hello`, `reeve
// job` and the proxy's local client do: the shapes the current wire
// decodes must be the shapes the old daemon answers, and the one method
// the old daemon does not know (reeve.jobs.where) must be the -32601 the
// proxy treats as 'local'. A release is checked by building the old tag
// here, not by hand.
func TestPreviousTagDaemonAnswersTheCurrentClient(t *testing.T) {
	bin := os.Getenv("REEVE_PREV_BIN")
	if bin == "" {
		t.Fatal("REEVE_PREV_BIN is empty: the 'previous tag daemon' step builds the previous tag's reeve and sets it (a skip here would hide a misconfigured step)")
	}
	// A unix socket path is capped at 104 bytes, and t.TempDir's is
	// longer: a short home under /tmp, as the rpcclient tests use.
	home, err := os.MkdirTemp("/tmp", "reeve-prev-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	// A loopback port nothing holds: listened on for a moment, then left
	// for the daemon to bind.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	cmd := exec.Command(bin, "serve", "--home", home, "--listen", addr)
	cmd.Stdout, cmd.Stderr = prevTagLog{t}, prevTagLog{t}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s serve: %v", bin, err)
	}
	exited := make(chan struct{})
	var exitErr error
	go func() { exitErr = cmd.Wait(); close(exited) }()
	t.Cleanup(func() {
		// The daemon is this test's: stopped here, never left serving.
		_ = cmd.Process.Kill()
		<-exited
		_ = os.RemoveAll(home)
	})

	// The control endpoint opens a few seconds into the daemon's start;
	// before it, a call answers 'no daemon is serving'.
	sock := filepath.Join(home, "run", "control.sock")
	for deadline := time.Now().Add(6 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		select {
		case <-exited:
			t.Fatalf("%s serve ended before %s opened: %v", bin, sock, exitErr)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s serve did not open %s within 6s", bin, sock)
		}
	}

	c, err := rpcclient.Control(home)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	// a. hello, the first call every client makes, sent as `reeve hello`
	// sends it: with the protocol version the current client speaks.
	var hello wire.HelloResult
	if err := c.Call(ctx, "reeve.hello", wire.HelloParams{ProtocolVersion: wire.ProtocolVersion}, &hello); err != nil {
		t.Fatalf("reeve.hello: %v", err)
	}
	info := hello.ServerInfo
	if info.Name != "reeve" || info.NodeID == "" {
		t.Fatalf("serverInfo %+v", info)
	}
	for _, m := range []string{"reeve.exec.prepare", "reeve.jobs.get", "reeve.fleet"} {
		if !slices.Contains(info.Methods, m) {
			t.Errorf("serverInfo.methods has no %s: %v", m, info.Methods)
		}
	}
	t.Logf("hello: %s %s, node %s, %d methods", info.Name, info.Version, info.NodeID, len(info.Methods))

	// b. describe: the owner's full card, the node hello named.
	var card wire.Card
	if err := c.Call(ctx, "reeve.describe", struct{}{}, &card); err != nil {
		t.Fatalf("reeve.describe: %v", err)
	}
	if card.NodeID != info.NodeID {
		t.Errorf("describe: nodeId %q, hello's %q", card.NodeID, info.NodeID)
	}
	if card.Trimmed {
		t.Error("describe: the owner was answered the trimmed card")
	}

	// c. jobs.list decodes into the current Job: an empty store is an
	// empty list (a null decodes as one too).
	var list []wire.Job
	if err := c.Call(ctx, "reeve.jobs.list", struct{}{}, &list); err != nil {
		t.Fatalf("reeve.jobs.list: %v", err)
	}
	t.Logf("jobs.list: %d job(s)", len(list))

	// d. The proxy's clientFor asks the local daemon reeve.jobs.where for a
	// job id it does not remember. A daemon of the previous release has no
	// such method, and its -32601 method_not_found is what the proxy treats
	// as 'local' (the job is this machine's, read from the local store);
	// any other code would reach the caller as an error, so exactly this
	// one is asserted.
	err = c.Call(ctx, "reeve.jobs.where", struct {
		JobID string `json:"jobId"`
	}{"x"}, nil)
	var rpcErr *wire.Error
	if !errors.As(err, &rpcErr) || rpcErr.Code != wire.CodeMethodNotFound {
		t.Fatalf("reeve.jobs.where on the previous release: got %v (%T), want code %d method_not_found", err, err, wire.CodeMethodNotFound)
	}

	// e. exec: the shipped policy pre-approves `go version`
	// (commands.allow), so the plan runs unattended; the Idempotency-Key
	// on exec.run is Call's.
	var plan wire.Plan
	if err := c.Call(ctx, "reeve.exec.prepare", struct {
		Cmd string `json:"cmd"`
	}{"go version"}, &plan); err != nil {
		t.Fatalf("reeve.exec.prepare: %v", err)
	}
	if plan.PlanID == "" {
		t.Fatal("exec.prepare answered no planId")
	}
	var job wire.Job
	if err := c.Call(ctx, "reeve.exec.run", struct {
		PlanID string `json:"planId"`
	}{plan.PlanID}, &job); err != nil {
		t.Fatalf("reeve.exec.run: %v", err)
	}
	if job.JobID == "" {
		t.Fatal("exec.run answered no jobId")
	}
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if err := c.Call(ctx, "reeve.jobs.get", struct {
			JobID string `json:"jobId"`
		}{job.JobID}, &job); err != nil {
			t.Fatalf("reeve.jobs.get: %v", err)
		}
		if terminal(job.State) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %s is still %s after 60s", job.JobID, job.State)
		}
	}
	if job.State != wire.JobCompleted || job.Result == nil || job.Result.ExitCode == nil || *job.Result.ExitCode != 0 {
		t.Fatalf("job %s: state %s, result %+v", job.JobID, job.State, job.Result)
	}
	t.Logf("exec: job %s %s, exit %d: %s", job.JobID, job.State, *job.Result.ExitCode, strings.TrimSpace(job.Result.StdoutTail))

	// f. A courtesy before the cleanup's Kill, as `reeve service stop`
	// does it: the daemon answers first and may close the endpoint before
	// the answer arrives, so its error is not the test's.
	_, _ = c.Stop(ctx)
}
