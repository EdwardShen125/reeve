package transfer

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// evictSnapshots drops the pull snapshots over the store's byte cap and
// returns their ids, the least recently read first: Touch notes a
// download's read, a snapshot nobody read since the daemon started counts
// from its creation, and a tie goes by the creation. Only a snapshot
// counts against the cap: a push in any state and an in-place pull hold
// no bytes of the store's, and a snapshot past its expiry went already.
func (s *Store) evictSnapshots(live []*Record) []string {
	var snaps []*Record
	var total int64
	for _, r := range live {
		if !r.Snapshot || r.State != StateCommitted {
			continue
		}
		snaps = append(snaps, r)
		total += r.Manifest.TotalBytes
	}
	var gone []string
	for total > s.cfg.StoreMaxBytes && len(snaps) > 0 {
		oldest := 0
		for i := 1; i < len(snaps); i++ {
			if s.readBefore(snaps[i], snaps[oldest]) {
				oldest = i
			}
		}
		r := snaps[oldest]
		snaps = slices.Delete(snaps, oldest, oldest+1)
		s.discard(r.TransferID)
		delete(s.access, r.TransferID)
		gone = append(gone, r.TransferID)
		total -= r.Manifest.TotalBytes
	}
	return gone
}

// lastRead is when a transfer was last read (Touch), or its creation
// when nobody read it: the order the byte cap drops snapshots in.
func (s *Store) lastRead(r *Record) time.Time {
	if at, ok := s.access[r.TransferID]; ok {
		return at
	}
	return r.CreatedAt
}

// readBefore reports whether a was read before b, ties by creation.
func (s *Store) readBefore(a, b *Record) bool {
	at, bt := s.lastRead(a), s.lastRead(b)
	if !at.Equal(bt) {
		return at.Before(bt)
	}
	return a.CreatedAt.Before(b.CreatedAt)
}

// sweepOrphans removes what holds no record, both past ReceivingTTL: a
// transfer directory without a parsable state.json (a copy or a write
// that never finished; a younger one may be a copy in progress), and
// under the chunk store an entry that is not a digest (the temporary
// PutChunk leaves on a crash). The orphans' ids are returned; a
// directory that is not an id is left alone.
func (s *Store) sweepOrphans() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var gone []string
	for _, ent := range entries {
		if !ent.IsDir() || !validID(ent.Name()) {
			continue
		}
		if _, we := s.Get(ent.Name()); we == nil {
			continue
		}
		stale, err := s.pastTTL(ent)
		if err != nil {
			return gone, err
		}
		if !stale {
			continue
		}
		if err := os.RemoveAll(s.transferDir(ent.Name())); err != nil {
			return gone, err
		}
		gone = append(gone, ent.Name())
	}
	chunks, err := os.ReadDir(s.chunkDir())
	if errors.Is(err, fs.ErrNotExist) {
		return gone, nil
	}
	if err != nil {
		return gone, err
	}
	for _, ent := range chunks {
		if isHex64(ent.Name()) {
			continue
		}
		stale, err := s.pastTTL(ent)
		if err != nil {
			return gone, err
		}
		if !stale {
			continue
		}
		if err := os.Remove(filepath.Join(s.chunkDir(), ent.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return gone, err
		}
	}
	return gone, nil
}

// pastTTL reports whether the entry was last modified before
// ReceivingTTL ago, by the store's clock.
func (s *Store) pastTTL(ent os.DirEntry) (bool, error) {
	info, err := ent.Info()
	if err != nil {
		return false, err
	}
	return s.Now().After(info.ModTime().Add(ReceivingTTL)), nil
}
