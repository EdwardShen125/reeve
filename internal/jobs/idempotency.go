package jobs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"
)

// bucketIdempotency holds the Idempotency-Key records (PROTOCOL section
// 4): one per key in flight or answered inside the retention window. The
// daemon scopes a key to the method and the principal (section 5) and
// hands the store the digest of that scope as the bucket key, and the hash
// of the canonical body as the record: the key as sent, the body and
// whatever it carries (a task, an env) never reach this file (section 16).
// The bucket is created on the first write, so a state.db from before
// idempotency opens unchanged.
var bucketIdempotency = []byte("idempotency")

// IdempotencyRetention is how long a key is kept (PROTOCOL section 15).
const IdempotencyRetention = 24 * time.Hour

// ErrIdemLost: the reservation the caller thought it held is gone (the
// record was never written, was released, was taken over or aged out), so
// nothing was completed. The caller's own answer is unaffected.
var ErrIdemLost = errors.New("jobs: idempotency reservation lost")

// The states of a record.
const (
	IdemNew  = "new"  // reserved: the holder's request is in flight
	IdemDone = "done" // answered: Result is what the caller got
)

// IdemStatus is what ReserveIdempotency made of a key.
type IdemStatus string

const (
	// IdemReserved: the caller holds the key and must run the request,
	// then CompleteIdempotency or ReleaseIdempotency.
	IdemReserved IdemStatus = "reserved"
	// IdemInflight: a record for this body exists without a result. The
	// daemon decides what that means: a holder in this process is waited
	// for, and none means the holder died with an earlier daemon.
	IdemInflight IdemStatus = "inflight"
	// IdemReplay: the key was answered for this body; Record.Result is the
	// answer to return unchanged.
	IdemReplay IdemStatus = "replay"
	// IdemConflict: the key is known for another body (PROTOCOL section 4:
	// -32602 idempotency_conflict). Nothing was written.
	IdemConflict IdemStatus = "conflict"
)

// IdemRecord is what the bucket holds for one key.
type IdemRecord struct {
	// BodyHash is sha256(JCS(params)) as the protocol spells a hash
	// (sha256:<hex>). The body itself is never stored.
	BodyHash string `json:"bodyHash"`
	// State is new or done.
	State string `json:"state"`
	// Result is the JSON-RPC result the first request answered, when done.
	Result json.RawMessage `json:"result,omitempty"`
	// At is when the key was reserved, in unix seconds on the store's
	// clock: the retention counts from the request, not from its answer.
	At int64 `json:"at"`
}

// ReserveIdempotency claims key for bodyHash. One transaction, so two
// requests with one key get one verdict each: the records past the
// retention are swept first (a key that outlived its 24 h is free again),
// then
//
//   - no record: one is written in state new and the caller holds it
//     (IdemReserved);
//   - a record for another body: IdemConflict, nothing written;
//   - a record for this body with a result: IdemReplay;
//   - a record for this body without one: IdemInflight.
//
// key is the daemon's scope digest; the store does not parse it.
func (s *Store) ReserveIdempotency(key []byte, bodyHash string) (IdemRecord, IdemStatus, error) {
	var rec IdemRecord
	status := IdemReserved
	err := s.db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(bucketIdempotency)
		if err != nil {
			return err
		}
		now := s.now()
		if err := sweepIdempotency(b, now.Add(-IdempotencyRetention)); err != nil {
			return err
		}
		if raw := b.Get(key); raw != nil {
			if err := json.Unmarshal(raw, &rec); err != nil {
				return fmt.Errorf("jobs: idempotency record: %w", err)
			}
			switch {
			case rec.BodyHash != bodyHash:
				status = IdemConflict
			case rec.State == IdemDone:
				status = IdemReplay
			default:
				status = IdemInflight
			}
			return nil
		}
		rec = IdemRecord{BodyHash: bodyHash, State: IdemNew, At: now.Unix()}
		return b.Put(bytes.Clone(key), mustJSON(rec))
	})
	if err != nil {
		return IdemRecord{}, "", err
	}
	return rec, status, nil
}

// CompleteIdempotency keeps result as the key's answer, so a retry with
// the same body gets it back instead of a second execution. It lands only
// on the record the caller holds (the key it reserved, for its body, still
// new); otherwise ErrIdemLost and nothing changes. At is not moved: the
// key expires 24 h after it was first sent.
func (s *Store) CompleteIdempotency(key []byte, bodyHash string, result any) error {
	raw, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("jobs: idempotency result: %w", err)
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketIdempotency)
		if b == nil {
			return ErrIdemLost
		}
		rec, ok, err := idempotencyRecord(b, key)
		if err != nil {
			return err
		}
		if !ok || rec.State != IdemNew || rec.BodyHash != bodyHash {
			return ErrIdemLost
		}
		rec.State, rec.Result = IdemDone, raw
		return b.Put(bytes.Clone(key), mustJSON(rec))
	})
}

// ReleaseIdempotency gives the key back after a request that failed: the
// record is deleted when it is the one the caller reserved, so the next
// attempt with the key runs again (an error is never cached: a policy
// denial today may be allowed tomorrow, and a transient failure must be
// retryable). A record that is not the caller's is left alone, and
// releasing a key nobody holds is not an error.
func (s *Store) ReleaseIdempotency(key []byte, bodyHash string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketIdempotency)
		if b == nil {
			return nil
		}
		rec, ok, err := idempotencyRecord(b, key)
		if err != nil {
			return err
		}
		if !ok || rec.State != IdemNew || rec.BodyHash != bodyHash {
			return nil
		}
		return b.Delete(key)
	})
}

// sweepIdempotency deletes every record reserved before cutoff. The keys
// are collected first: deleting under a ForEach cursor is not allowed. The
// bucket is small (one record per mutating call inside the retention), so
// the walk is the retention policy, not a background sweeper.
func sweepIdempotency(b *bolt.Bucket, cutoff time.Time) error {
	var expired [][]byte
	if err := b.ForEach(func(k, v []byte) error {
		var rec IdemRecord
		if err := json.Unmarshal(v, &rec); err != nil {
			return fmt.Errorf("jobs: idempotency record: %w", err)
		}
		if rec.At < cutoff.Unix() {
			expired = append(expired, bytes.Clone(k))
		}
		return nil
	}); err != nil {
		return err
	}
	for _, k := range expired {
		if err := b.Delete(k); err != nil {
			return err
		}
	}
	return nil
}

// idempotencyRecord reads one record inside a transaction.
func idempotencyRecord(b *bolt.Bucket, key []byte) (IdemRecord, bool, error) {
	raw := b.Get(key)
	if raw == nil {
		return IdemRecord{}, false, nil
	}
	var rec IdemRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return IdemRecord{}, false, fmt.Errorf("jobs: idempotency record: %w", err)
	}
	return rec, true, nil
}
