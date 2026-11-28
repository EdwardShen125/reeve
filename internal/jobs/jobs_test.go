package jobs

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

func open(t *testing.T) *Store {
	t.Helper()
	home := t.TempDir()
	s, err := Open(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func plan(id, cmd string) StoredPlan {
	return StoredPlan{
		Plan:      wire.Plan{PlanID: id, Hash: "sha256:abc", Op: "exec", Exec: &wire.ExecPlan{Cmd: cmd}},
		Principal: wire.Principal{Subject: "local", Owner: true},
	}
}

func job(id, planID string) wire.Job {
	return wire.Job{JobID: id, Target: "mac", Op: "exec", PlanID: planID, State: wire.JobSubmitted, Principal: "local", CreatedAt: time.Unix(1, 0).UTC()}
}

// A plan round-trips with the principal that prepared it; the file is private.
func TestAPlanRoundTripsWithItsPrincipalAndTheFileIsPrivate(t *testing.T) {
	s := open(t)
	if err := s.PutPlan(plan("p-1", "go test")); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.Plan("p-1")
	if err != nil || !ok {
		t.Fatalf("plan: ok=%v err=%v", ok, err)
	}
	if got.Plan.Exec.Cmd != "go test" || !got.Principal.Owner || got.CreatedAt.IsZero() {
		t.Fatalf("plan came back %+v", got)
	}
	if _, ok, _ = s.Plan("p-2"); ok {
		t.Fatal("an unknown plan was found")
	}
	info, err := filepath.Glob(filepath.Join(s.home, "state.db"))
	if err != nil || len(info) != 1 {
		t.Fatalf("state.db: %v %v", info, err)
	}
	st, err := os.Stat(filepath.Join(s.home, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	// Windows has no mode bits: an ACL guards the file, not 0600.
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		t.Fatalf("state.db is %v, want owner-only", st.Mode().Perm())
	}
}

// Jobs upsert, list newest first, and filter by state.
func TestJobsUpsertListNewestFirstAndFilterByState(t *testing.T) {
	s := open(t)
	for i, id := range []string{"j-1", "j-2", "j-3"} {
		j := job(id, "p-1")
		j.CreatedAt = time.Unix(int64(i+1), 0).UTC()
		if id == "j-2" {
			j.State = wire.JobCompleted
		}
		if err := s.PutJob(j); err != nil {
			t.Fatal(err)
		}
	}
	j := job("j-3", "p-1")
	j.CreatedAt = time.Unix(3, 0).UTC()
	j.State = wire.JobWorking
	if err := s.PutJob(j); err != nil {
		t.Fatal(err)
	}
	all, err := s.Jobs("")
	if err != nil || len(all) != 3 {
		t.Fatalf("all: %v %v", all, err)
	}
	if all[0].JobID != "j-3" || all[0].State != wire.JobWorking {
		t.Fatalf("newest first, upserted: %+v", all[0])
	}
	done, err := s.Jobs(wire.JobCompleted)
	if err != nil || len(done) != 1 || done[0].JobID != "j-2" {
		t.Fatalf("completed: %+v %v", done, err)
	}
}

// Events append with a per-job seq, move the job's lastEventSeq and
// updatedAt in the same write, and read back after a cursor with a limit.
func TestEventsChainPerJobAndMoveTheJobsCursor(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	s := open(t)
	s.now = func() time.Time { return now }
	if err := s.PutJob(job("j-1", "p-1")); err != nil {
		t.Fatal(err)
	}
	if err := s.PutJob(job("j-2", "p-1")); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{wire.EvJobPhase, wire.EvApprovalRequested} {
		now = now.Add(time.Second)
		e, err := s.AppendEvent("j-1", kind, map[string]any{"x": 1})
		if err != nil {
			t.Fatal(err)
		}
		if e.Seq == 0 || e.Kind != kind || !e.TS.Equal(now) {
			t.Fatalf("event %+v", e)
		}
	}
	e, err := s.AppendEvent("j-2", wire.EvJobPhase, nil)
	if err != nil || e.Seq != 1 {
		t.Fatalf("j-2 seq restarts per job: %+v %v", e, err)
	}
	j, _, _ := s.Job("j-1")
	if j.LastSeq != 2 || !j.UpdatedAt.Equal(now) {
		t.Fatalf("job cursor: seq %d updated %v", j.LastSeq, j.UpdatedAt)
	}
	evs, err := s.Events("j-1", 1, 10)
	if err != nil || len(evs) != 1 || evs[0].Seq != 2 {
		t.Fatalf("after cursor 1: %+v %v", evs, err)
	}
	if evs, _ = s.Events("j-1", 2, 10); len(evs) != 0 {
		t.Fatalf("past the end: %+v", evs)
	}
	if evs, _ = s.Events("j-1", 0, 1); len(evs) != 1 || evs[0].Seq != 1 {
		t.Fatalf("limit: %+v", evs)
	}
	if _, err := s.AppendEvent("j-9", wire.EvJobPhase, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an event on an unknown job: %v", err)
	}
}

// An approval is pending until decided; a decision is recorded once and
// reads back with the request.
func TestAnApprovalIsPendingUntilDecidedOnce(t *testing.T) {
	s := open(t)
	if err := s.PutJob(job("j-1", "p-1")); err != nil {
		t.Fatal(err)
	}
	req := wire.ApprovalRequest{RequestID: "q-1", Kind: "command", Title: "go test", Options: []wire.ApprovalOption{{OptionID: "allow-once", Kind: wire.ApprovalKindAllowOnce}}}
	if err := s.PutApproval("j-1", req); err != nil {
		t.Fatal(err)
	}
	a, ok, err := s.Approval("j-1", "q-1")
	if err != nil || !ok || a.Decided() {
		t.Fatalf("pending: ok=%v %+v %v", ok, a, err)
	}
	if err := s.DecideApproval("j-1", "q-1", wire.ApprovalOutcome{Outcome: "selected", OptionID: "allow-once"}); err != nil {
		t.Fatal(err)
	}
	a, _, _ = s.Approval("j-1", "q-1")
	if !a.Decided() || a.Outcome.OptionID != "allow-once" || a.ResolvedAt.IsZero() {
		t.Fatalf("decided: %+v", a)
	}
	if err := s.DecideApproval("j-1", "q-1", wire.ApprovalOutcome{Outcome: "cancelled"}); !errors.Is(err, ErrAlreadyDecided) {
		t.Fatalf("a second decision: %v", err)
	}
	pending, err := s.Approvals("")
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending list after a decision: %+v %v", pending, err)
	}
	all, err := s.Approvals("j-1")
	if err != nil || len(all) != 1 {
		t.Fatalf("all for the job: %+v %v", all, err)
	}
	if err := s.PutApproval("j-9", req); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an approval on an unknown job: %v", err)
	}
}

// A batch lands in one write: the seqs are contiguous and in order, every
// event carries the batch's one timestamp, and the job's cursor and
// updatedAt move once, not once per event.
func TestAppendEventsWritesABatchAsOne(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	s := open(t)
	s.now = func() time.Time { return now }
	if err := s.PutJob(job("j-1", "p-1")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AppendEvent("j-1", wire.EvJobPhase, nil); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	lines := []string{"a", "b", "c"}
	payloads := make([]any, len(lines))
	for i, l := range lines {
		payloads[i] = map[string]string{"line": l}
	}
	evs, err := s.AppendEvents("j-1", wire.EvLogLine, payloads...)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 3 {
		t.Fatalf("events %d, want 3", len(evs))
	}
	for i, e := range evs {
		if e.Seq != uint64(i+2) || e.Kind != wire.EvLogLine || !e.TS.Equal(now) {
			t.Fatalf("event %d: %+v", i, e)
		}
	}
	j, _, _ := s.Job("j-1")
	if j.LastSeq != 4 || !j.UpdatedAt.Equal(now) {
		t.Fatalf("job cursor: seq %d updated %v, want 4 %v", j.LastSeq, j.UpdatedAt, now)
	}
	stored, err := s.Events("j-1", 1, 0)
	if err != nil || len(stored) != 3 {
		t.Fatalf("stored: %+v %v", stored, err)
	}
	for i, e := range stored {
		var p struct {
			Line string `json:"line"`
		}
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			t.Fatal(err)
		}
		if e.Seq != uint64(i+2) || p.Line != lines[i] {
			t.Fatalf("stored event %d out of order: %+v %q", i, e, p.Line)
		}
	}
}

// Nothing to append is no write at all: the cursor and updatedAt stay put.
func TestAppendEventsWithNothingIsANoOp(t *testing.T) {
	s := open(t)
	if err := s.PutJob(job("j-1", "p-1")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AppendEvent("j-1", wire.EvJobPhase, nil); err != nil {
		t.Fatal(err)
	}
	before, _, _ := s.Job("j-1")
	evs, err := s.AppendEvents("j-1", wire.EvLogLine)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 0 {
		t.Fatalf("events %+v, want none", evs)
	}
	if after, _, _ := s.Job("j-1"); after.LastSeq != before.LastSeq || !after.UpdatedAt.Equal(before.UpdatedAt) {
		t.Fatalf("an empty batch moved the job: %+v -> %+v", before, after)
	}
}

// A batch is all or nothing: one payload that cannot be encoded fails the
// call before anything is written, and an unknown job is ErrNotFound.
func TestAppendEventsWritesAllOrNothing(t *testing.T) {
	s := open(t)
	if err := s.PutJob(job("j-1", "p-1")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AppendEvents("j-1", wire.EvLogLine, "ok", make(chan int)); err == nil || !strings.Contains(err.Error(), "payload") {
		t.Fatalf("an unencodable payload was accepted: %v", err)
	}
	if j, _, _ := s.Job("j-1"); j.LastSeq != 0 {
		t.Fatalf("half a batch landed: seq %d", j.LastSeq)
	}
	if _, err := s.AppendEvents("j-9", wire.EvLogLine, "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a batch on an unknown job: %v", err)
	}
}

// A daemon that dies leaves jobs non-terminal with approvals nobody will
// answer. Reopening fails them with one job.phase event each and cancels
// what was pending; a job already terminal is not touched, and a second
// pass changes nothing.
func TestReopenFailsTheJobsADeadDaemonLeftRunning(t *testing.T) {
	home := t.TempDir()
	s, err := Open(home)
	if err != nil {
		t.Fatal(err)
	}
	old := time.Unix(100, 0).UTC()
	s.now = func() time.Time { return old }
	running := job("j-1", "p-1")
	running.State = wire.JobWorking
	if err := s.PutJob(running); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AppendEvent("j-1", wire.EvJobPhase, nil); err != nil {
		t.Fatal(err)
	}
	decided := wire.ApprovalRequest{RequestID: "q-0", Kind: "command", Title: "go test"}
	if err := s.PutApproval("j-1", decided); err != nil {
		t.Fatal(err)
	}
	if err := s.DecideApproval("j-1", "q-0", wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow-once"}); err != nil {
		t.Fatal(err)
	}
	pending := wire.ApprovalRequest{RequestID: "q-1", Kind: "command", Title: "rm -rf"}
	if err := s.PutApproval("j-1", pending); err != nil {
		t.Fatal(err)
	}
	done := job("j-2", "p-1")
	done.State, done.LastSeq = wire.JobCompleted, 7
	if err := s.PutJob(done); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	before := time.Now()
	s, err = Open(home)
	if err != nil {
		t.Fatalf("reopen over a crashed daemon's store: %v", err)
	}
	defer s.Close()

	j, ok, err := s.Job("j-1")
	if err != nil || !ok {
		t.Fatalf("job: ok=%v err=%v", ok, err)
	}
	if j.State != wire.JobFailed {
		t.Fatalf("state %q, want failed", j.State)
	}
	if j.UpdatedAt.Before(before) || j.UpdatedAt.After(time.Now()) {
		t.Fatalf("updatedAt %v was not stamped at reopen (around %v)", j.UpdatedAt, before)
	}
	evs, err := s.Events("j-1", 1, 0)
	if err != nil || len(evs) != 2 || evs[0].Kind != wire.EvJobPhase {
		t.Fatalf("events after the crash: %+v %v", evs, err)
	}
	var p PhasePayload
	if evs[0].Kind != wire.EvJobPhase || json.Unmarshal(evs[0].Payload, &p) != nil {
		t.Fatalf("reconcile event: %+v", evs[0])
	}
	if p.Phase != wire.JobFailed || p.Reason != "daemon restarted" {
		t.Fatalf("reconcile payload: %+v", p)
	}
	a, ok, err := s.Approval("j-1", "q-1")
	if err != nil || !ok || !a.Decided() || a.Outcome.Outcome != wire.ApprovalCancelled || a.ResolvedAt.IsZero() {
		t.Fatalf("pending approval after reopen: ok=%v %+v %v", ok, a, err)
	}
	if a, _, _ = s.Approval("j-1", "q-0"); a.Outcome.Outcome != wire.ApprovalSelected {
		t.Fatalf("a decided approval was rewritten: %+v", a)
	}
	if list, err := s.Approvals(""); err != nil || len(list) != 0 {
		t.Fatalf("still pending after reopen: %+v %v", list, err)
	}
	// The cancellation is in the job's event log too, where a client that
	// was waiting for a decision reads it.
	if evs, err = s.Events("j-1", 0, 0); err != nil || len(evs) != 3 || evs[2].Kind != wire.EvApprovalResolved {
		t.Fatalf("events after reopen: %+v %v", evs, err)
	}
	var rp struct {
		RequestID string               `json:"requestId"`
		Outcome   wire.ApprovalOutcome `json:"outcome"`
		Kind      string               `json:"kind"`
	}
	if err := json.Unmarshal(evs[2].Payload, &rp); err != nil || rp.RequestID != "q-1" || rp.Outcome.Outcome != wire.ApprovalCancelled || rp.Kind != "command" {
		t.Fatalf("resolved event: %+v %v", rp, err)
	}
	j2, _, _ := s.Job("j-2")
	if j2.State != wire.JobCompleted || j2.LastSeq != 7 || !j2.UpdatedAt.IsZero() {
		t.Fatalf("a terminal job was touched: %+v", j2)
	}
	if err := s.Reconcile("daemon restarted"); err != nil {
		t.Fatal(err)
	}
	if j, _, _ = s.Job("j-1"); j.LastSeq != 3 {
		t.Fatalf("a second pass appended again: seq %d", j.LastSeq)
	}
}

// The daemon an upgrade started keeps the upgrade job it was started for
// (OpenHandoff): working in its restarting phase, with no event and no
// approval touched, while every other non-terminal job is failed as
// before; a later Open with no job to keep fails that one too, so a
// handoff that never completed does not stay open forever.
func TestOpenHandoffKeepsTheOneJobAndFailsTheRest(t *testing.T) {
	home := t.TempDir()
	s, err := Open(home)
	if err != nil {
		t.Fatal(err)
	}
	handoff := job("j-up", "p-up")
	handoff.State, handoff.Phase, handoff.Op = wire.JobWorking, "restarting", wire.OpUpgrade
	if err := s.PutJob(handoff); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AppendEvent("j-up", wire.EvJobPhase, PhasePayload{Phase: "restarting"}); err != nil {
		t.Fatal(err)
	}
	other := job("j-other", "p-1")
	if err := s.PutJob(other); err != nil {
		t.Fatal(err)
	}
	before, _, _ := s.Job("j-up")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenHandoff(home, ""); err == nil {
		t.Fatal("OpenHandoff without a job to keep opened the store")
	}
	s, err = OpenHandoff(home, "j-up")
	if err != nil {
		t.Fatal(err)
	}
	up, _, _ := s.Job("j-up")
	if up.State != wire.JobWorking || up.Phase != "restarting" || up.LastSeq != 1 || !up.UpdatedAt.Equal(before.UpdatedAt) {
		t.Fatalf("the handoff job was touched: %+v", up)
	}
	if o, _, _ := s.Job("j-other"); o.State != wire.JobFailed {
		t.Fatalf("another job survived the reopen: %+v", o)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(home)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if up, _, _ := s.Job("j-up"); up.State != wire.JobFailed || up.LastSeq != 2 {
		t.Fatalf("a plain reopen did not fail the unfinished handoff: %+v", up)
	}
}

// What is on disk survives a reopen.
func TestTheStoreSurvivesAReopen(t *testing.T) {
	home := t.TempDir()
	s, err := Open(home)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutPlan(plan("p-1", "go test")); err != nil {
		t.Fatal(err)
	}
	j := job("j-1", "p-1")
	j.State = wire.JobCompleted
	if err := s.PutJob(j); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AppendEvent("j-1", wire.EvJobPhase, nil); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s, err = Open(home)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if p, ok, _ := s.Plan("p-1"); !ok || p.Plan.Exec.Cmd != "go test" {
		t.Fatalf("plan after reopen: %+v", p)
	}
	if j, ok, _ := s.Job("j-1"); !ok || j.State != wire.JobCompleted || j.LastSeq != 1 {
		t.Fatalf("job after reopen: %+v", j)
	}
}
