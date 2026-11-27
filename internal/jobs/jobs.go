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

// Open opens (creating if needed) <home>/state.db with owner-only mode.
func Open(home string) (*Store, error) {
	// #nosec G302 -- a directory needs the owner's exec bit; 0700 keeps others out.
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, fmt.Errorf("jobs: %w", err)
	}
	// #nosec G304 -- the path is the user's own reeve data root: state.db.
	db, err := bolt.Open(filepath.Join(home, "state.db"), 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("jobs: %w", err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bucketPlans, bucketJobs, bucketEvents, bucketApprovals} {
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
	return &Store{db: db, home: home, now: time.Now}, nil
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
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return wire.Event{}, fmt.Errorf("jobs: event payload: %w", err)
		}
		raw = b
	}
	e := wire.Event{TS: s.now().UTC(), Kind: kind, Payload: raw}
	err := s.db.Update(func(tx *bolt.Tx) error {
		var j wire.Job
		if err := loadForUpdate(tx, bucketJobs, []byte(jobID), &j); err != nil {
			return err
		}
		e.Seq = j.LastSeq + 1
		events, err := tx.Bucket(bucketEvents).CreateBucketIfNotExists([]byte(jobID))
		if err != nil {
			return err
		}
		if err := events.Put(seqKey(e.Seq), mustJSON(e)); err != nil {
			return err
		}
		j.LastSeq, j.UpdatedAt = e.Seq, e.TS
		return tx.Bucket(bucketJobs).Put([]byte(jobID), mustJSON(j))
	})
	return e, err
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
		b := tx.Bucket(bucketApprovals).Bucket([]byte(jobID))
		if b == nil {
			return ErrNotFound
		}
		var a Approval
		if err := json.Unmarshal(b.Get([]byte(requestID)), &a); err != nil {
			return err
		}
		if a.Decided() {
			return ErrAlreadyDecided
		}
		a.Outcome, a.ResolvedAt = o, s.now().UTC()
		return b.Put([]byte(requestID), mustJSON(a))
	})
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
