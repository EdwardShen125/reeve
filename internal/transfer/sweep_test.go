package transfer

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// snapshotOf is a pull by paths of one file under a store, the clock
// moved a second so the next one is created after it.
func snapshotOf(t *testing.T, s *Store, c *clock, root, p string) string {
	t.Helper()
	rec, e := s.BeginPullSnapshot("local", root, []string{p})
	if e != nil {
		t.Fatal(e)
	}
	c.Advance(time.Second)
	return rec.TransferID
}

// Over the store's byte cap the sweep drops the least recently read
// snapshot first: a snapshot nobody read counts from its creation, one
// read since (Touch) is the youngest whatever its age. Only a snapshot
// counts against the cap: a push and an in-place pull never go.
func TestSweepDropsTheLeastRecentlyReadSnapshotOverTheCap(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "a.bin", strings.Repeat("a", 100), 0o644)
	writeFile(t, root, "b.bin", strings.Repeat("b", 100), 0o644)
	writeFile(t, root, "c.bin", strings.Repeat("c", 150), 0o644)
	for _, tc := range []struct {
		cap  int64
		want []int
	}{
		{cap: 300, want: []int{0}},
		{cap: 150, want: []int{0, 2}},
	} {
		s, c, home := newStore(t, Config{StoreMaxBytes: tc.cap})
		ids := []string{
			snapshotOf(t, s, c, root, "a.bin"),
			snapshotOf(t, s, c, root, "b.bin"),
			snapshotOf(t, s, c, root, "c.bin"),
		}
		c.Advance(time.Second)
		s.Touch(ids[1])
		gone, err := s.Sweep()
		if err != nil {
			t.Fatal(err)
		}
		want := make([]string, len(tc.want))
		for i, n := range tc.want {
			want[i] = ids[n]
		}
		if !slices.Equal(gone, want) {
			t.Fatalf("cap %d: gone %v, want %v", tc.cap, gone, want)
		}
		for i, id := range ids {
			_, e := s.Get(id)
			_, statErr := os.Stat(filepath.Join(transfersDir(home), id))
			onDisk := statErr == nil
			if slices.Contains(tc.want, i) {
				if e == nil {
					t.Fatalf("cap %d: snapshot %d survived the sweep", tc.cap, i)
				}
				if onDisk {
					t.Fatalf("cap %d: snapshot %d is still on disk", tc.cap, i)
				}
				continue
			}
			if e != nil {
				t.Fatalf("cap %d: snapshot %d was removed: %v", tc.cap, i, e)
			}
		}
		// The sweep is idempotent: nothing else goes.
		if again, _ := s.Sweep(); len(again) != 0 {
			t.Fatalf("cap %d: a second sweep removed %v", tc.cap, again)
		}
	}

	// A push in receiving and an in-place pull are never in gone, even
	// with a cap of one byte: only the snapshot is dropped, and the only
	// snapshot stays even alone over the cap until a newer one comes.
	s, c, home := newStore(t, Config{StoreMaxBytes: 1})
	push, e := s.Begin(DirectionPush, "local", manifestFor(t, map[string]string{"a.bin": strings.Repeat("a", 100)}, "a.bin"))
	if e != nil {
		t.Fatal(e)
	}
	inPlace, e := s.BeginPull("local", root, []string{"b.bin"}, nil)
	if e != nil {
		t.Fatal(e)
	}
	snap := snapshotOf(t, s, c, root, "c.bin")
	gone, err := s.Sweep()
	if err != nil || len(gone) != 0 {
		t.Fatalf("gone %v %v, want nothing while the snapshot is the only one", gone, err)
	}
	if r, e := s.Get(push.TransferID); e != nil || r.State != StateReceiving {
		t.Fatalf("the push after the sweep: %+v %v", r, e)
	}
	if r, e := s.Get(inPlace.TransferID); e != nil || r.Snapshot || r.Source != root || r.State != StateCommitted {
		t.Fatalf("the in-place pull after the sweep: snapshot %v source %s state %s (%v)", r.Snapshot, r.Source, r.State, e)
	}
	writeFile(t, root, "d.bin", strings.Repeat("d", 60), 0o644)
	snap2 := snapshotOf(t, s, c, root, "d.bin")
	if gone, err = s.Sweep(); err != nil || !slices.Equal(gone, []string{snap}) {
		t.Fatalf("gone %v %v, want only the older snapshot %s", gone, err, snap)
	}
	if _, e := s.Get(snap); e == nil {
		t.Fatal("the older snapshot survived a cap of one byte")
	}
	if r, e := s.Get(snap2); e != nil || !r.Snapshot {
		t.Fatalf("the newer snapshot: %+v %v", r, e)
	}
	if entries, _ := os.ReadDir(transfersDir(home)); len(entries) != 3 {
		t.Fatalf("transfers/ holds %d entries, want the push, the pull and the newer snapshot", len(entries))
	}
}

// The sweep removes what holds no record: a transfer directory past
// ReceivingTTL without a parsable state.json (a copy that never
// finished), and under the chunk store the temporaries that are not a
// digest, past ReceivingTTL as well. A young one may be a copy in
// progress and stays; an unnamed chunk goes whatever its age, as before.
func TestSweepRemovesOrphansAndOldTemporaries(t *testing.T) {
	s, c, home := newStore(t, Config{})
	old := c.Now().Add(-2 * ReceivingTTL)
	orphan := filepath.Join(transfersDir(home), "t-0123456789ab")
	if err := os.MkdirAll(filepath.Join(orphan, "snap", "out"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, orphan, "snap/out/a.txt", "half a copy", 0o600)
	setMtime(t, orphan, old)
	young := filepath.Join(transfersDir(home), "t-0ba987654321")
	if err := os.MkdirAll(filepath.Join(young, "snap"), 0o755); err != nil {
		t.Fatal(err)
	}
	setMtime(t, young, c.Now())
	// A directory that is not an id is left alone.
	stray := filepath.Join(transfersDir(home), "notes")
	if err := os.MkdirAll(stray, 0o755); err != nil {
		t.Fatal(err)
	}
	setMtime(t, stray, old)
	chunks := filepath.Join(transfersDir(home), "chunks")
	if err := os.MkdirAll(chunks, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, chunks, ".chunk-old", "x", 0o600)
	setMtime(t, filepath.Join(chunks, ".chunk-old"), old)
	writeFile(t, chunks, ".chunk-fresh", "x", 0o600)
	setMtime(t, filepath.Join(chunks, ".chunk-fresh"), c.Now())
	loose := strings.TrimPrefix(hash("loose"), "sha256:")
	writeFile(t, chunks, loose, "loose", 0o644)

	gone, err := s.Sweep()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gone, []string{"t-0123456789ab"}) {
		t.Fatalf("gone %v", gone)
	}
	if _, err := os.Stat(orphan); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the old orphan stayed: %v", err)
	}
	if _, err := os.Stat(young); err != nil {
		t.Fatalf("the young directory was removed: %v", err)
	}
	if _, err := os.Stat(stray); err != nil {
		t.Fatalf("a directory that is not an id was removed: %v", err)
	}
	if names := entryNames(t, chunks); names != ".chunk-fresh" {
		t.Fatalf("chunks/ holds %q, want only the fresh temporary", names)
	}
	// A record's directory is never an orphan, whatever its age: the
	// expiry pass decides over those.
	rec, e := s.Begin(DirectionPush, "local", manifestFor(t, map[string]string{"a.txt": "alpha"}, "a.txt"))
	if e != nil {
		t.Fatal(e)
	}
	setMtime(t, filepath.Join(transfersDir(home), rec.TransferID), old)
	if gone, _ := s.Sweep(); len(gone) != 0 {
		t.Fatalf("a record's directory went as an orphan: %v", gone)
	}
	if r, e := s.Get(rec.TransferID); e != nil || r.State != StateReceiving {
		t.Fatalf("the push after the sweep: %+v %v", r, e)
	}
	// An unparsable state.json is no record: an orphan, once old.
	if err := os.WriteFile(filepath.Join(young, "state.json"), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	setMtime(t, young, c.Now())
	if gone, _ := s.Sweep(); len(gone) != 0 {
		t.Fatalf("a young directory with an unparsable state.json went: %v", gone)
	}
	setMtime(t, young, old)
	if gone, _ := s.Sweep(); !slices.Equal(gone, []string{"t-0ba987654321"}) {
		t.Fatalf("a directory with an unparsable state.json stayed: gone %v", gone)
	}
}

// The newest snapshot stays even alone over the cap: its signed URLs
// were answered a moment ago, and the next snapshot evicts it.
func TestSweepKeepsTheNewestSnapshotAloneOverTheCap(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "c.bin", strings.Repeat("c", 150), 0o644)
	s, c, _ := newStore(t, Config{StoreMaxBytes: 50})
	id := snapshotOf(t, s, c, root, "c.bin")
	c.Advance(time.Second)
	gone, err := s.Sweep()
	if err != nil {
		t.Fatal(err)
	}
	if len(gone) != 0 {
		t.Fatalf("the only snapshot went: %v", gone)
	}
	if r, e := s.Get(id); e != nil || r.State != StateCommitted {
		t.Fatalf("the only snapshot: %v", e)
	}
	writeFile(t, root, "d.bin", strings.Repeat("d", 60), 0o644)
	next := snapshotOf(t, s, c, root, "d.bin")
	gone, err = s.Sweep()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gone, []string{id}) || next == "" {
		t.Fatalf("with a newer snapshot the old one goes: %v", gone)
	}
}
