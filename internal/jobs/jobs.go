// Package jobs is the daemon's state on disk (ARCHITECTURE section 6,
// state.db): prepared plans, jobs, their events and their approval
// requests, in one bbolt file under the data root. Everything a job
// produces is appended, never edited in place except the job record
// itself (state, phase, result, lastEventSeq), and each event write moves
// the job's cursor in the same transaction so a reader never sees an event
// the job does not know about.
//
// The store knows nothing about running anything: it is a durable record.
// Wake-ups between a decision and a waiting job live in the daemon.
package jobs

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/EdwardShen125/reeve/internal/wire"
)

var (
	// ErrNotFound: the job or plan is not in the store.
	ErrNotFound = errors.New("jobs: not found")
	// ErrAlreadyDecided: an approval request was decided once already.
	ErrAlreadyDecided = errors.New("jobs: approval already decided")
)

var (
	bucketPlans     = []byte("plans")
	bucketJobs      = []byte("jobs")
	bucketEvents    = []byte("events")
	bucketApprovals = []byte("approvals")
)

// StoredPlan is a prepared plan and who prepared it. The daemon runs a
// plan only for the principal that prepared it.
type StoredPlan struct {
	Plan      wire.Plan      `json:"plan"`
	Principal wire.Principal `json:"principal"`
	CreatedAt time.Time      `json:"createdAt"`
}

// Approval is a request and, once a human answers, the outcome.
type Approval struct {
	Request    wire.ApprovalRequest `json:"request"`
	Outcome    wire.ApprovalOutcome `json:"outcome"`
	ResolvedAt time.Time            `json:"resolvedAt,omitempty"`
}

// Decided reports whether a human answered.
func (a Approval) Decided() bool { return a.Outcome.Outcome != "" }

// Store is one bbolt file. Safe for concurrent use.
type Store struct {
	db   *bolt.DB
	home string
	now  func() time.Time
}

// Open opens (creating if needed) <home>/state.db with owner-only mode and
// fails every job the previous daemon left non-terminal (see Reconcile).
func Open(home string) (*Store, error) {
	return openStore(home, "", lockTimeout)
}

// OpenHandoff is Open for the daemon an upgrade job started (PROTOCOL
// section 8.9): the job keep is left exactly as the previous daemon wrote
// it, working in its restarting phase, since this process is the one that
// completes it or rolls it back; every other non-terminal job is failed
// as before. The file lock is waited for longer than Open's, since the
// previous daemon may still be shutting down when this one starts.
func OpenHandoff(home, keep string) (*Store, error) {
	if keep == "" {
		return nil, errors.New("jobs: OpenHandoff names no job to keep")
	}
	return openStore(home, keep, handoffLockTimeout)
}

// The lock waits: Open's for a daemon that found the file still held by a
// process on its way out; the handoff's for the previous daemon's whole
// shutdown, listeners first.
const (
	lockTimeout        = 2 * time.Second
	handoffLockTimeout = 30 * time.Second
)

func openStore(home, keep string, lockWait time.Duration) (*Store, error) {
	// #nosec G302 -- a directory needs the owner's exec bit; 0700 keeps others out.
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, fmt.Errorf("jobs: %w", err)
	}
	// #nosec G304 -- the path is the user's own reeve data root: state.db.
	db, err := bolt.Open(filepath.Join(home, "state.db"), 0o600, &bolt.Options{Timeout: lockWait})
	if err != nil {
		return nil, fmt.Errorf("jobs: %w", err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		// remote.go's bucket is made here too, for the reason it gives.
		for _, b := range [][]byte{bucketPlans, bucketJobs, bucketEvents, bucketApprovals, bucketRemoteJobs} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("jobs: %w", err)
	}
	s := &Store{db: db, home: home, now: time.Now}
	// Whatever the last daemon left running is not running any more, but
	// for the one job this daemon was started to finish.
	if err := s.ReconcileExcept(keep, "daemon restarted"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("jobs: %w", err)
	}
	return s, nil
}

// Close releases the file.
func (s *Store) Close() error { return s.db.Close() }

// PutPlan stores a plan under its id.
func (s *Store) PutPlan(p StoredPlan) error {
	if p.CreatedAt.IsZero() {
		p.CreatedAt = s.now().UTC()
	}
	return s.put(bucketPlans, []byte(p.Plan.PlanID), p)
}

// Plan reads a plan; ok is false when there is none.
func (s *Store) Plan(id string) (StoredPlan, bool, error) {
	var p StoredPlan
	ok, err := s.get(bucketPlans, []byte(id), &p)
	return p, ok, err
}

// PutJob inserts or replaces a job.
func (s *Store) PutJob(j wire.Job) error { return s.put(bucketJobs, []byte(j.JobID), j) }

// Plans lists every stored plan, sorted by id.
func (s *Store) Plans() ([]StoredPlan, error) {
	var out []StoredPlan
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketPlans).ForEach(func(k, _ []byte) error {
			var p StoredPlan
			if err := loadForUpdate(tx, bucketPlans, k, &p); err != nil {
				return err
			}
			out = append(out, p)
			return nil
		})
	})
	slices.SortFunc(out, func(a, b StoredPlan) int { return strings.Compare(a.Plan.PlanID, b.Plan.PlanID) })
	return out, err
}

// UpdateJob applies mutate to the stored job in one transaction and writes
// it back. Every change to an existing job goes through here: a caller that
// writes back a copy read earlier would move lastEventSeq backwards, and the
// next event would overwrite the last one.
func (s *Store) UpdateJob(jobID string, mutate func(*wire.Job)) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		var j wire.Job
		if err := loadForUpdate(tx, bucketJobs, []byte(jobID), &j); err != nil {
			return err
		}
		mutate(&j)
		return tx.Bucket(bucketJobs).Put([]byte(jobID), mustJSON(j))
	})
}

// Job reads a job; ok is false when there is none.
func (s *Store) Job(id string) (wire.Job, bool, error) {
	var j wire.Job
	ok, err := s.get(bucketJobs, []byte(id), &j)
	return j, ok, err
}

// Jobs lists jobs newest first; state filters ("" = every state).
func (s *Store) Jobs(state string) ([]wire.Job, error) {
	var out []wire.Job
	err := s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketJobs).Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var j wire.Job
			if err := json.Unmarshal(v, &j); err != nil {
				return err
			}
			if state == "" || j.State == state {
				out = append(out, j)
			}
		}
		return nil
	})
	sort.Slice(out, func(i, k int) bool {
		if !out[i].CreatedAt.Equal(out[k].CreatedAt) {
			return out[i].CreatedAt.After(out[k].CreatedAt)
		}
		return out[i].JobID > out[k].JobID
	})
	return out, err
}

// AppendEvent appends one event to a job: its seq is the job's cursor plus
// one, and the job's lastEventSeq and updatedAt move in the same write.
func (s *Store) AppendEvent(jobID, kind string, payload any) (wire.Event, error) {
	evs, err := s.AppendEvents(jobID, kind, payload)
	if err != nil {
		return wire.Event{}, err
	}
	return evs[0], nil
}

// AppendEvents appends a batch of events to a job in one write: the seqs
// are the job's cursor plus 1..N, in the order given, all stamped with one
// time, and the job's lastEventSeq and updatedAt move once, not once per
// event. A reader never sees part of a batch, and a flush of output lines
// costs one fsync. A call with no payloads is a no-op and returns no
// events. A payload that cannot be encoded fails the whole call before
// anything is written.
func (s *Store) AppendEvents(jobID, kind string, payloads ...any) ([]wire.Event, error) {
	if len(payloads) == 0 {
		return []wire.Event{}, nil
	}
	ts := s.now().UTC()
	evs := make([]wire.Event, len(payloads))
	for i, p := range payloads {
		var raw json.RawMessage
		if p != nil {
			b, err := json.Marshal(p)
			if err != nil {
				return nil, fmt.Errorf("jobs: event payload %d: %w", i, err)
			}
			raw = b
		}
		evs[i] = wire.Event{TS: ts, Kind: kind, Payload: raw}
	}
	err := s.db.Update(func(tx *bolt.Tx) error {
		var j wire.Job
		if err := loadForUpdate(tx, bucketJobs, []byte(jobID), &j); err != nil {
			return err
		}
		for i := range evs {
			if err := putEvent(tx, &j, &evs[i]); err != nil {
				return err
			}
		}
		return tx.Bucket(bucketJobs).Put([]byte(jobID), mustJSON(j))
	})
	if err != nil {
		return nil, err
	}
	return evs, nil
}

// putEvent writes e under the job's next seq and moves the job's cursor to
// it, inside the caller's write transaction. The job record itself is the
// caller's to write back.
func putEvent(tx *bolt.Tx, j *wire.Job, e *wire.Event) error {
	e.Seq = j.LastSeq + 1
	events, err := tx.Bucket(bucketEvents).CreateBucketIfNotExists([]byte(j.JobID))
	if err != nil {
		return err
	}
	if err := events.Put(seqKey(e.Seq), mustJSON(e)); err != nil {
		return err
	}
	j.LastSeq, j.UpdatedAt = e.Seq, e.TS
	return nil
}

// PhasePayload is the job.phase event payload: the phase the job entered
// and, at a terminal state, why. The daemon writes the same shape.
type PhasePayload struct {
	Phase  string `json:"phase"`
	Reason string `json:"reason,omitempty"`
}

// ResolvedPayload is the payload of approval.resolved: the same shape the
// daemon writes when a human decides.
type ResolvedPayload struct {
	RequestID string               `json:"requestId"`
	Outcome   wire.ApprovalOutcome `json:"outcome"`
	Kind      string               `json:"kind"`
}

// Reconcile settles what a daemon that died left behind: nothing is running
// the job any more, so a job still non-terminal (submitted, working,
// input-required, auth-required) becomes failed with reason, updatedAt now,
// one job.phase event naming the reason, and its undecided approvals are
// cancelled, the way the daemon cancels them. Terminal jobs are not
// touched, so a second pass changes nothing. Open runs it with the reason
// "daemon restarted". One transaction: it all lands or none of it does.
func (s *Store) Reconcile(reason string) error {
	return s.ReconcileExcept("", reason)
}

// ReconcileExcept is Reconcile leaving the job keep as it is: the daemon an
// upgrade started keeps the upgrade job it was started for (OpenHandoff),
// since it is the process that ends that job. Any other value, or "", keeps
// nothing.
func (s *Store) ReconcileExcept(keep, reason string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		now := s.now().UTC()
		jobs := tx.Bucket(bucketJobs)
		var ids []string
		if err := jobs.ForEach(func(k, _ []byte) error {
			ids = append(ids, string(k))
			return nil
		}); err != nil {
			return err
		}
		for _, id := range ids {
			if id == keep {
				continue
			}
			var j wire.Job
			if err := loadForUpdate(tx, bucketJobs, []byte(id), &j); err != nil {
				return err
			}
			if terminal(j.State) {
				continue
			}
			j.State = wire.JobFailed
			e := wire.Event{TS: now, Kind: wire.EvJobPhase, Payload: mustJSON(PhasePayload{Phase: wire.JobFailed, Reason: reason})}
			if err := putEvent(tx, &j, &e); err != nil {
				return err
			}
			if err := cancelPending(tx, &j, now); err != nil {
				return err
			}
			if err := jobs.Put([]byte(id), mustJSON(j)); err != nil {
				return err
			}
		}
		return nil
	})
}

// terminal reports whether a state is one a job never leaves.
func terminal(state string) bool {
	switch state {
	case wire.JobCompleted, wire.JobFailed, wire.JobCanceled, wire.JobRejected:
		return true
	}
	return false
}

// cancelPending decides every undecided request on a job as cancelled,
// through the same path a human's decision takes. ResolvedAt is now.
// cancelPending decides every undecided request of the job as cancelled and
// records a approval.resolved event for each, so a client polling the job's
// events sees the decision. The job's LastSeq moves with the events.
func cancelPending(tx *bolt.Tx, j *wire.Job, now time.Time) error {
	b := tx.Bucket(bucketApprovals).Bucket([]byte(j.JobID))
	if b == nil {
		return nil
	}
	var ids []string
	if err := b.ForEach(func(k, _ []byte) error {
		ids = append(ids, string(k))
		return nil
	}); err != nil {
		return err
	}
	for _, id := range ids {
		var a Approval
		if raw := b.Get([]byte(id)); raw == nil {
			return fmt.Errorf("%w: approval %s", ErrNotFound, id)
		} else if err := json.Unmarshal(raw, &a); err != nil {
			return err
		}
		o := wire.ApprovalOutcome{Outcome: wire.ApprovalCancelled}
		if err := decide(tx, j.JobID, id, o, now); err != nil {
			if errors.Is(err, ErrAlreadyDecided) {
				continue
			}
			return err
		}
		e := wire.Event{TS: now, Kind: wire.EvApprovalResolved, Payload: mustJSON(ResolvedPayload{RequestID: id, Outcome: o, Kind: a.Request.Kind})}
		if err := putEvent(tx, j, &e); err != nil {
			return err
		}
	}
	return nil
}

// Events reads a job's events after a cursor, oldest first, up to limit
// (0 = no limit).
func (s *Store) Events(jobID string, after uint64, limit int) ([]wire.Event, error) {
	out := []wire.Event{}
	err := s.db.View(func(tx *bolt.Tx) error {
		events := tx.Bucket(bucketEvents).Bucket([]byte(jobID))
		if events == nil {
			return nil
		}
		c := events.Cursor()
		for k, v := c.Seek(seqKey(after + 1)); k != nil; k, v = c.Next() {
			var e wire.Event
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
			out = append(out, e)
			if limit > 0 && len(out) >= limit {
				return nil
			}
		}
		return nil
	})
	return out, err
}

// PutApproval records a pending request on a job.
func (s *Store) PutApproval(jobID string, req wire.ApprovalRequest) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		var j wire.Job
		if err := loadForUpdate(tx, bucketJobs, []byte(jobID), &j); err != nil {
			return err
		}
		b, err := tx.Bucket(bucketApprovals).CreateBucketIfNotExists([]byte(jobID))
		if err != nil {
			return err
		}
		return b.Put([]byte(req.RequestID), mustJSON(Approval{Request: req}))
	})
}

// Approval reads a request on a job; ok is false when there is none.
func (s *Store) Approval(jobID, requestID string) (Approval, bool, error) {
	var a Approval
	ok := false
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketApprovals).Bucket([]byte(jobID))
		if b == nil {
			return nil
		}
		v := b.Get([]byte(requestID))
		if v == nil {
			return nil
		}
		ok = true
		return json.Unmarshal(v, &a)
	})
	return a, ok, err
}

// DecideApproval records the outcome once; a second decision is
// ErrAlreadyDecided.
func (s *Store) DecideApproval(jobID, requestID string, o wire.ApprovalOutcome) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return decide(tx, jobID, requestID, o, s.now().UTC())
	})
}

// DecideApprovalEvent is DecideApproval with the approval.resolved event
// in the same write. A decision and its event are then one fact: a job
// goroutine that wakes on the decision can no longer write a phase change
// ahead of the event that explains it, whatever the platform's timing.
// kind is the chosen option's kind, or canceled.
func (s *Store) DecideApprovalEvent(jobID, requestID string, o wire.ApprovalOutcome, kind string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		now := s.now().UTC()
		if err := decide(tx, jobID, requestID, o, now); err != nil {
			return err
		}
		var j wire.Job
		if err := loadForUpdate(tx, bucketJobs, []byte(jobID), &j); err != nil {
			return err
		}
		e := wire.Event{TS: now, Kind: wire.EvApprovalResolved, Payload: mustJSON(ResolvedPayload{RequestID: requestID, Outcome: o, Kind: kind})}
		if err := putEvent(tx, &j, &e); err != nil {
			return err
		}
		return tx.Bucket(bucketJobs).Put([]byte(jobID), mustJSON(j))
	})
}

// decide is DecideApproval inside a write transaction. A missing request is
// ErrNotFound, like a missing job.
func decide(tx *bolt.Tx, jobID, requestID string, o wire.ApprovalOutcome, now time.Time) error {
	b := tx.Bucket(bucketApprovals).Bucket([]byte(jobID))
	if b == nil {
		return ErrNotFound
	}
	raw := b.Get([]byte(requestID))
	if raw == nil {
		return fmt.Errorf("%w: approval %s", ErrNotFound, requestID)
	}
	var a Approval
	if err := json.Unmarshal(raw, &a); err != nil {
		return err
	}
	if a.Decided() {
		return ErrAlreadyDecided
	}
	a.Outcome, a.ResolvedAt = o, now
	return b.Put([]byte(requestID), mustJSON(a))
}

// ApprovalRef is a request with the job it belongs to.
type ApprovalRef struct {
	JobID    string   `json:"jobId"`
	Approval Approval `json:"approval"`
}

// Approvals lists requests on a job (every one), or, with an empty job id,
// every pending request across jobs.
func (s *Store) Approvals(jobID string) ([]ApprovalRef, error) {
	var out []ApprovalRef
	err := s.db.View(func(tx *bolt.Tx) error {
		root := tx.Bucket(bucketApprovals)
		list := func(id string, b *bolt.Bucket) error {
			return b.ForEach(func(_, v []byte) error {
				var a Approval
				if err := json.Unmarshal(v, &a); err != nil {
					return err
				}
				if jobID == "" && a.Decided() {
					return nil
				}
				out = append(out, ApprovalRef{JobID: id, Approval: a})
				return nil
			})
		}
		if jobID != "" {
			if b := root.Bucket([]byte(jobID)); b != nil {
				return list(jobID, b)
			}
			return nil
		}
		return root.ForEach(func(k, _ []byte) error {
			if b := root.Bucket(k); b != nil {
				return list(string(k), b)
			}
			return nil
		})
	})
	slices.SortStableFunc(out, func(a, b ApprovalRef) int {
		if c := a.Approval.ResolvedAt.Compare(b.Approval.ResolvedAt); c != 0 {
			return c
		}
		return compare(a.JobID, b.JobID, a.Approval.Request.RequestID, b.Approval.Request.RequestID)
	})
	return out, err
}

func compare(a1, b1, a2, b2 string) int {
	switch {
	case a1 < b1:
		return -1
	case a1 > b1:
		return 1
	case a2 < b2:
		return -1
	case a2 > b2:
		return 1
	}
	return 0
}

func (s *Store) put(bucket, key []byte, v any) error {
	return s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucket).Put(key, mustJSON(v)) })
}

func (s *Store) get(bucket, key []byte, v any) (bool, error) {
	ok := false
	err := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(bucket).Get(key)
		if raw == nil {
			return nil
		}
		ok = true
		return json.Unmarshal(raw, v)
	})
	return ok, err
}

// loadForUpdate reads a record inside a write transaction, mapping a
// missing record to ErrNotFound.
func loadForUpdate(tx *bolt.Tx, bucket, key []byte, v any) error {
	raw := tx.Bucket(bucket).Get(key)
	if raw == nil {
		return fmt.Errorf("%w: %s", ErrNotFound, string(key))
	}
	return json.Unmarshal(raw, v)
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic("jobs: value that cannot be encoded: " + err.Error())
	}
	return b
}

func seqKey(seq uint64) []byte {
	var k [8]byte
	binary.BigEndian.PutUint64(k[:], seq)
	return k[:]
}
