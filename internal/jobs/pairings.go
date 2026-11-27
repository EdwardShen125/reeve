package jobs

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"
)

// bucketPairings is the approved pairings, keyed by node id (PROTOCOL
// section 8.8). Pending requests are not stored: they live in memory and
// expire after an hour. The bucket is created on the first write, so a
// state.db from before pairings opens unchanged.
var bucketPairings = []byte("pairings")

// Pairing is a node the owner approved: its ed25519 public key, the hash
// of the bearer token it holds (the token itself is never stored), the
// surfaces it may call and whether it is an owner. The token and the key
// stop working together when the record is deleted.
type Pairing struct {
	NodeID      string    `json:"nodeId"`
	SigningKey  []byte    `json:"signingKey"`
	TokenSHA256 []byte    `json:"tokenSha256"`
	Surfaces    []string  `json:"surfaces"`
	Owner       bool      `json:"owner"`
	CreatedAt   time.Time `json:"createdAt"`
	LastSeen    time.Time `json:"lastSeen"`
}

// PutPairing inserts or replaces a pairing. A record without CreatedAt
// gets now (a replacement keeps the first one), and LastSeen starts at
// CreatedAt. The slices are copied, so a later edit of the caller's does
// not change what is stored.
func (s *Store) PutPairing(p Pairing) error {
	if p.NodeID == "" {
		return fmt.Errorf("jobs: a pairing needs a node id")
	}
	p.SigningKey = bytes.Clone(p.SigningKey)
	p.TokenSHA256 = bytes.Clone(p.TokenSHA256)
	p.Surfaces = slices.Clone(p.Surfaces)
	return s.db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(bucketPairings)
		if err != nil {
			return err
		}
		var old Pairing
		raw := b.Get([]byte(p.NodeID))
		if raw != nil {
			if err := json.Unmarshal(raw, &old); err != nil {
				return err
			}
			p.CreatedAt = old.CreatedAt
		}
		if p.CreatedAt.IsZero() {
			p.CreatedAt = s.now().UTC()
		}
		p.LastSeen = p.CreatedAt
		return b.Put([]byte(p.NodeID), mustJSON(p))
	})
}

// Pairing reads a pairing; ok is false when the node is not paired.
func (s *Store) Pairing(nodeID string) (Pairing, bool, error) {
	var p Pairing
	ok := false
	err := s.pairingsView(func(b *bolt.Bucket) error {
		raw := b.Get([]byte(nodeID))
		if raw == nil {
			return nil
		}
		ok = true
		return json.Unmarshal(raw, &p)
	})
	return p, ok, err
}

// Pairings lists every pairing by node id.
func (s *Store) Pairings() ([]Pairing, error) {
	var out []Pairing
	err := s.pairingsView(func(b *bolt.Bucket) error {
		return b.ForEach(func(_, v []byte) error {
			var p Pairing
			if err := json.Unmarshal(v, &p); err != nil {
				return err
			}
			out = append(out, p)
			return nil
		})
	})
	// bbolt iterates in key order, which is the node id: sorted already.
	return out, err
}

// DeletePairing revokes a node: the token and the key stop working
// together. An unknown node is ErrNotFound.
func (s *Store) DeletePairing(nodeID string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketPairings)
		if b == nil || b.Get([]byte(nodeID)) == nil {
			return fmt.Errorf("%w: pairing %s", ErrNotFound, nodeID)
		}
		return b.Delete([]byte(nodeID))
	})
}

// TouchPairing records that the node was seen at now. An unknown node is
// ErrNotFound: a caller that was not paired does not become paired by
// being seen.
func (s *Store) TouchPairing(nodeID string, now time.Time) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if tx.Bucket(bucketPairings) == nil {
			return fmt.Errorf("%w: pairing %s", ErrNotFound, nodeID)
		}
		var p Pairing
		if err := loadForUpdate(tx, bucketPairings, []byte(nodeID), &p); err != nil {
			return err
		}
		p.LastSeen = now.UTC()
		return tx.Bucket(bucketPairings).Put([]byte(nodeID), mustJSON(p))
	})
}

// pairingsView runs fn on the pairings bucket in a read transaction. A
// store that has never written a pairing has no bucket: fn is skipped and
// nothing is found.
func (s *Store) pairingsView(fn func(*bolt.Bucket) error) error {
	return s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketPairings)
		if b == nil {
			return nil
		}
		return fn(b)
	})
}
