package jobs

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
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
	if err := s.PutJob(job("j-1", "p-1")); err != nil {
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
	if j, ok, _ := s.Job("j-1"); !ok || j.LastSeq != 1 {
		t.Fatalf("job after reopen: %+v", j)
	}
}
