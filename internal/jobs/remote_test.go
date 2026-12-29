package jobs

import (
	"testing"
	"time"
)

var trackedAt = time.Date(2026, 12, 29, 9, 30, 0, 0, time.UTC)

// A remote job round-trips under its job id with the node, the target and
// the time it was tracked; an unknown job is not found; a record the
// caller left unstamped gets now, as a plan's createdAt does.
func TestARemoteJobRoundTripsAndAnUnknownOneIsNotFound(t *testing.T) {
	s := open(t)
	stamped := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return stamped }
	r := RemoteJob{JobID: "j-9f3a1c2d", NodeID: "ed19:0b77ccdd", Target: "mac-studio", TrackedAt: trackedAt}
	if err := s.PutRemoteJob(r); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.RemoteJob("j-9f3a1c2d")
	if err != nil || !ok {
		t.Fatalf("remote job: ok=%v err=%v", ok, err)
	}
	if got != r {
		t.Fatalf("came back %+v, want %+v", got, r)
	}
	if _, ok, _ = s.RemoteJob("j-nobody"); ok {
		t.Fatal("an untracked job was found")
	}
	// A second track of the same job replaces the record — the proxy
	// re-tracks a job it resubmitted on another node — and an unstamped
	// record gets the store's now.
	r2 := RemoteJob{JobID: "j-9f3a1c2d", NodeID: "ed19:0a0b0c0d", Target: "win11-pro"}
	if err := s.PutRemoteJob(r2); err != nil {
		t.Fatal(err)
	}
	r2.TrackedAt = stamped
	if got, _, _ = s.RemoteJob("j-9f3a1c2d"); got != r2 {
		t.Fatalf("the replacement came back %+v, want %+v", got, r2)
	}
	// The record is in its own bucket, apart from the jobs this daemon
	// runs: a tracked job is not a job here.
	if _, ok, _ = s.Job("j-9f3a1c2d"); ok {
		t.Fatal("a remote job turned up in the jobs bucket")
	}
}

// The record is the daemon's, not the proxy's: it survives Close and a
// fresh Open of the same home, which is the whole point of it.
func TestARemoteJobSurvivesCloseAndAFreshOpen(t *testing.T) {
	s := open(t)
	r := RemoteJob{JobID: "j-77a1b2c3", NodeID: "ed19:0b77ccdd", Target: "mac-studio", TrackedAt: trackedAt}
	if err := s.PutRemoteJob(r); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := Open(s.home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = again.Close() })
	got, ok, err := again.RemoteJob("j-77a1b2c3")
	if err != nil || !ok {
		t.Fatalf("after the reopen: ok=%v err=%v", ok, err)
	}
	if got != r {
		t.Fatalf("came back %+v, want %+v", got, r)
	}
	if _, ok, _ = again.RemoteJob("j-nobody"); ok {
		t.Fatal("an untracked job was found after the reopen")
	}
}
