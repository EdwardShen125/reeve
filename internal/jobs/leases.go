package jobs

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// bucketLeases holds the node's leases (PROTOCOL section 10): the
// resource as the key, {holder, expiresAt} as the record. Advisory and
// per node. Expiry is judged on read: a lease is live while now is
// before its expiresAt, gone at it, and the read that notices deletes
// the record; there is no sweeper goroutine. The bucket is created on
// the first write, as pairings and idempotency are, so a state.db from
// before leases opens unchanged.
var bucketLeases = []byte("leases")

// ErrLeaseBusy: the resource is leased to another principal until the
// expiry the error names (a *BusyLease).
var ErrLeaseBusy = errors.New("jobs: lease busy")

// BusyLease is the error AcquireLease and ReleaseLease answer for a
// resource another principal holds live: the resource and until when.
// The holder is not in the text, and a caller answers the same way.
type BusyLease struct {
	Resource  string
	ExpiresAt time.Time
}

func (e *BusyLease) Error() string {
	return fmt.Sprintf("%v: %s is leased until %s", ErrLeaseBusy, e.Resource, e.ExpiresAt.Format(time.RFC3339))
}

// Unwrap makes errors.Is(err, ErrLeaseBusy) hold.
func (e *BusyLease) Unwrap() error { return ErrLeaseBusy }

// Lease is one resource held by a principal (the principal's subject)
// until ExpiresAt. The card carries the resource and the expiry alone
// (Card): a peer needs what and until when, not who.
type Lease struct {
	Resource  string    `json:"resource"`
	Holder    string    `json:"holder"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// Card is the lease as the card carries it.
func (l Lease) Card() wire.Lease {
	return wire.Lease{Resource: l.Resource, ExpiresAt: l.ExpiresAt}
}

// live reports whether the lease is held at now.
func (l Lease) live(now time.Time) bool { return now.Before(l.ExpiresAt) }

// leaseExpiry is now + ttl rounded up to the next second, RFC 3339 UTC:
// a lease never runs out before its ttl, and the expiry is a whole
// second on the wire and in the card's digest. A now that is already
// whole gains nothing.
func leaseExpiry(now time.Time, ttl time.Duration) time.Time {
	t := now.Add(ttl)
	if floor := t.Truncate(time.Second); !floor.Equal(t) {
		t = floor.Add(time.Second)
	}
	return t.UTC()
}

// AcquireLease gives resource to holder until leaseExpiry(now, ttl) and
// answers the lease. The holder acquiring again extends it from now;
// another principal's live lease is a *BusyLease (ErrLeaseBusy), and a
// record past its expiry is taken over as a free one. The check and the
// write are one transaction, so two callers racing for a free resource
// get exactly one lease. A record needs a resource, a holder and a
// positive ttl. now is the caller's clock (the daemon's Options.Now), so
// the expiry an answer names and the one the store judges by are the
// same instant.
func (s *Store) AcquireLease(resource, holder string, ttl time.Duration, now time.Time) (Lease, error) {
	if resource == "" || holder == "" {
		return Lease{}, errors.New("jobs: a lease needs a resource and a holder")
	}
	if ttl <= 0 {
		return Lease{}, errors.New("jobs: a lease needs a positive ttl")
	}
	l := Lease{Resource: resource, Holder: holder, ExpiresAt: leaseExpiry(now, ttl)}
	err := s.db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(bucketLeases)
		if err != nil {
			return err
		}
		key := []byte(resource)
		if raw := b.Get(key); raw != nil {
			var old Lease
			if err := json.Unmarshal(raw, &old); err != nil {
				return err
			}
			if old.live(now) && old.Holder != holder {
				return &BusyLease{Resource: old.Resource, ExpiresAt: old.ExpiresAt}
			}
		}
		return b.Put(key, mustJSON(l))
	})
	if err != nil {
		return Lease{}, err
	}
	return l, nil
}

// ReleaseLease ends the lease on resource when holder holds it, and
// answers the lease with held. A free resource, or one past its expiry,
// is not an error: held is false and nothing stays. Another principal's
// live lease is a *BusyLease and is left alone; the owner's path past
// that is DropLease.
func (s *Store) ReleaseLease(resource, holder string, now time.Time) (Lease, bool, error) {
	var out Lease
	held := false
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketLeases)
		if b == nil {
			return nil
		}
		key := []byte(resource)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var l Lease
		if err := json.Unmarshal(raw, &l); err != nil {
			return err
		}
		if l.live(now) && l.Holder != holder {
			return &BusyLease{Resource: l.Resource, ExpiresAt: l.ExpiresAt}
		}
		out, held = l, l.live(now)
		return b.Delete(key)
	})
	return out, held, err
}

// DropLease ends the lease on resource whoever holds it (the owner's
// release), answering the lease with held; a free resource, or one past
// its expiry, is held false.
func (s *Store) DropLease(resource string, now time.Time) (Lease, bool, error) {
	var out Lease
	held := false
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketLeases)
		if b == nil {
			return nil
		}
		key := []byte(resource)
		raw := b.Get(key)
		if raw == nil {
			return nil
		}
		var l Lease
		if err := json.Unmarshal(raw, &l); err != nil {
			return err
		}
		out, held = l, l.live(now)
		return b.Delete(key)
	})
	return out, held, err
}

// LiveLeases lists every lease held at now, by resource, deleting the
// records past their expiry: the read is the touch that notices. It is
// a read transaction unless an expired record was seen, and the delete
// re-reads each record, so one re-acquired meanwhile stays. The daemon
// puts the list on its card.
func (s *Store) LiveLeases(now time.Time) ([]Lease, error) {
	var live, expired []Lease
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketLeases)
		if b == nil {
			return nil
		}
		// bbolt iterates in key order, which is the resource: sorted
		// already.
		return b.ForEach(func(k, raw []byte) error {
			var l Lease
			if err := json.Unmarshal(raw, &l); err != nil {
				return err
			}
			if l.live(now) {
				live = append(live, l)
			} else {
				expired = append(expired, l)
			}
			return nil
		})
	})
	if err != nil || len(expired) == 0 {
		return live, err
	}
	err = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketLeases)
		for _, l := range expired {
			key := []byte(l.Resource)
			raw := b.Get(key)
			if raw == nil {
				continue
			}
			var cur Lease
			if err := json.Unmarshal(raw, &cur); err != nil {
				return err
			}
			if !cur.live(now) {
				if err := b.Delete(key); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return live, err
}
