package transfer

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// wantDenial is a policy_denied refusal under one rule.
func wantDenial(rule string) func(*testing.T, *wire.Error) {
	return func(t *testing.T, e *wire.Error) {
		t.Helper()
		got := wantError(t, e, wire.CodePolicyDenied, "policy_denied")
		if got.Data.Rule != rule {
			t.Fatalf("rule %q, want %q: %s", got.Data.Rule, rule, got.Data.Detail)
		}
	}
}

// wantParam is an invalid_params refusal under one reason.
func wantParam(reason string) func(*testing.T, *wire.Error) {
	return func(t *testing.T, e *wire.Error) {
		t.Helper()
		wantError(t, e, wire.CodeInvalidParams, reason)
	}
}

// A pull by paths serves the copy it took while hashing: the record is a
// committed snapshot under the transfer's directory, kept PullTTL, the
// manifest describes the originals, and a source file changed afterwards
// does not reach a download.
func TestBeginPullSnapshotServesTheCopy(t *testing.T) {
	s, _, home := newStore(t, Config{})
	root := t.TempDir()
	writeFile(t, root, "out/a.txt", "alpha", 0o644)
	writeFile(t, root, "out/b.bin", strings.Repeat("b", 100<<10), 0o644)
	rec, e := s.BeginPullSnapshot("local", root, []string{"out/a.txt", "out/b.bin"})
	if e != nil {
		t.Fatal(e)
	}
	id := rec.TransferID
	snap := filepath.Join(transfersDir(home), id, "snap")
	if !rec.Snapshot || rec.State != StateCommitted || rec.Direction != DirectionPull || rec.Source != snap || rec.Principal != "local" {
		t.Fatalf("record %+v", rec)
	}
	if !rec.ExpiresAt.Equal(rec.CreatedAt.Add(DefaultPullTTL)) {
		t.Fatalf("expiresAt %s, createdAt %s", rec.ExpiresAt, rec.CreatedAt)
	}
	if len(rec.Manifest.Files) != 2 || rec.Manifest.ChunkSize != ChunkSize || rec.Manifest.ManifestHash == "" {
		t.Fatalf("manifest %+v", rec.Manifest)
	}
	var total int64
	for i, p := range []string{"out/a.txt", "out/b.bin"} {
		f := rec.Manifest.Files[i]
		original, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p)))
		if err != nil {
			t.Fatal(err)
		}
		total += int64(len(original))
		if f.Path != p || f.Size != int64(len(original)) || f.SHA256 != hash(string(original)) {
			t.Fatalf("manifest file %+v, the original is %d bytes", f, len(original))
		}
		// Windows keeps no mode bits: the manifest records 0 there by design.
		if runtime.GOOS != "windows" && f.Mode != 0o644 {
			t.Fatalf("%s: mode %o", p, f.Mode)
		}
		copied, err := os.ReadFile(filepath.Join(snap, filepath.FromSlash(p)))
		if err != nil {
			t.Fatalf("the snapshot holds no copy of %s: %v", p, err)
		}
		if !bytes.Equal(copied, original) {
			t.Fatalf("%s: the copy is %d bytes, the original %d", p, len(copied), len(original))
		}
	}
	if rec.Manifest.TotalBytes != total {
		t.Fatalf("totalBytes %d, want %d", rec.Manifest.TotalBytes, total)
	}
	if r, e := s.Get(id); e != nil || !r.Snapshot || r.Source != snap {
		t.Fatalf("the record on disk: %+v %v", r, e)
	}
	// The source changes under the pull: every read still answers the copy.
	writeFile(t, root, "out/a.txt", "changed", 0o644)
	f, r, e := s.OpenFile(id, "out/a.txt")
	if e != nil {
		t.Fatal(e)
	}
	got, _ := io.ReadAll(r)
	_ = r.Close()
	if f.Size != 5 || string(got) != "alpha" {
		t.Fatalf("OpenFile after the change: %+v %q", f, got)
	}
	r, n, e := s.ReadChunk(id, 0)
	if e != nil {
		t.Fatal(e)
	}
	got, _ = io.ReadAll(r)
	_ = r.Close()
	if n != total || len(got) != int(total) || !bytes.HasPrefix(got, []byte("alpha")) || !bytes.HasSuffix(got, []byte("bbbb")) {
		t.Fatalf("ReadChunk(0) after the change: size %d, read %d bytes, head %q", n, len(got), got[:5])
	}
	var archive bytes.Buffer
	if e := s.WriteTar(&archive, id); e != nil {
		t.Fatal(e)
	}
	names, bodies := readTar(t, &archive)
	if strings.Join(names, ",") != "out/a.txt,out/b.bin" || bodies["out/a.txt"] != "alpha" || len(bodies["out/b.bin"]) != 100<<10 {
		t.Fatalf("WriteTar after the change: %v, a.txt %q", names, bodies["out/a.txt"])
	}
	_, file, e := s.OpenSeekable(id, "out/a.txt")
	if e != nil {
		t.Fatal(e)
	}
	buf := make([]byte, 5)
	if _, err := file.ReadAt(buf, 0); err != nil || string(buf) != "alpha" {
		t.Fatalf("OpenSeekable after the change: %v %q", err, buf)
	}
	_ = file.Close()
}

// The snapshot's record on disk outlives nothing: a configured pullTTL
// is what it expires by, and Get answers expired past it.
func TestBeginPullSnapshotTakesTheConfiguredTTL(t *testing.T) {
	s, c, _ := newStore(t, Config{PullTTL: time.Hour})
	root := t.TempDir()
	writeFile(t, root, "a.txt", "alpha", 0o644)
	rec, e := s.BeginPullSnapshot("local", root, []string{"a.txt"})
	if e != nil {
		t.Fatal(e)
	}
	if !rec.ExpiresAt.Equal(rec.CreatedAt.Add(time.Hour)) {
		t.Fatalf("expiresAt %s, createdAt %s", rec.ExpiresAt, rec.CreatedAt)
	}
	if r, _ := s.Get(rec.TransferID); r.State != StateCommitted {
		t.Fatalf("state %s before the ttl", r.State)
	}
	c.Advance(time.Hour + time.Minute)
	if r, e := s.Get(rec.TransferID); e != nil || r.State != StateExpired {
		t.Fatalf("state %s past the ttl (%v)", r.State, e)
	}
	// An in-place pull keeps the committed ttl and is no snapshot.
	rec, e = s.BeginPull("local", root, []string{"a.txt"}, nil)
	if e != nil {
		t.Fatal(e)
	}
	if rec.Snapshot || !rec.ExpiresAt.Equal(rec.CreatedAt.Add(CommittedTTL)) || rec.Source != root {
		t.Fatalf("in-place pull %+v", rec)
	}
}

// Every refusal of a pull by paths leaves nothing under transfers/: the
// pre-checks (the file count, a directory, a sensitive name, a missing
// file, a file or a total over the limits) run before any directory
// exists, and a refusal during the copy removes the whole transfer
// directory, an earlier file's copy included.
func TestBeginPullSnapshotRefusalsLeaveNothing(t *testing.T) {
	many := make([]string, DefaultMaxFiles+1)
	for i := range many {
		many[i] = fmt.Sprintf("out/%04d.txt", i)
	}
	cases := []struct {
		name  string
		cfg   Config
		make  func(t *testing.T, root string)
		paths []string
		check func(*testing.T, *wire.Error)
	}{
		{
			name:  "maxFiles",
			paths: many,
			check: wantDenial("transfer.maxFiles"),
		},
		{
			name:  "maxFileBytes",
			cfg:   Config{MaxFileBytes: 16},
			make:  func(t *testing.T, root string) { writeFile(t, root, "out/big.bin", strings.Repeat("x", 17), 0o644) },
			paths: []string{"out/a.txt", "out/big.bin"},
			check: wantDenial("transfer.maxFileBytes"),
		},
		{
			name:  "maxBytes",
			cfg:   Config{MaxBytes: 12},
			make:  func(t *testing.T, root string) { writeFile(t, root, "out/b.txt", strings.Repeat("b", 10), 0o644) },
			paths: []string{"out/a.txt", "out/b.txt"},
			check: wantDenial("transfer.maxBytes"),
		},
		{
			name:  "directory",
			make:  func(t *testing.T, root string) { writeFile(t, root, "out/inner/c.txt", "c", 0o644) },
			paths: []string{"out/a.txt", "out/inner"},
			check: wantParam("path"),
		},
		{
			name:  "sensitive",
			make:  func(t *testing.T, root string) { writeFile(t, root, "out/secret.key", "k", 0o600) },
			paths: []string{"out/a.txt", "out/secret.key"},
			check: wantDenial("transfer.sensitive"),
		},
		{
			name:  "missing",
			paths: []string{"out/a.txt", "out/nope.txt"},
			check: wantParam("path"),
		},
		{
			name:  "unclean path",
			paths: []string{"out/a.txt", "../x"},
			check: wantParam("path"),
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, _, home := newStore(t, c.cfg)
			root := t.TempDir()
			writeFile(t, root, "out/a.txt", "alpha", 0o644)
			if c.make != nil {
				c.make(t, root)
			}
			rec, e := s.BeginPullSnapshot("local", root, c.paths)
			if e == nil {
				t.Fatalf("accepted: %+v", rec)
			}
			c.check(t, e)
			assertNothingStored(t, home)
			if l, _ := s.List(); len(l) != 0 {
				t.Fatalf("the refused pull left %d records", len(l))
			}
		})
	}
}

// A pull that names more than MaxFiles paths is refused by the rule,
// scanned in place or snapshotted; a push's manifest of as many files is
// not, since the request body bounds a push.
func TestScanRefusesOverMaxFiles(t *testing.T) {
	s, _, home := newStore(t, Config{MaxFiles: 2})
	root := t.TempDir()
	writeFile(t, root, "a.txt", "a", 0o644)
	writeFile(t, root, "b.txt", "b", 0o644)
	writeFile(t, root, "c.txt", "c", 0o644)
	paths := []string{"a.txt", "b.txt", "c.txt"}
	got := wantError(t, func() *wire.Error { _, e := s.Scan(root, paths); return e }(), wire.CodePolicyDenied, "policy_denied")
	if got.Data.Rule != "transfer.maxFiles" || !strings.Contains(got.Data.Detail, "3") || !strings.Contains(got.Data.Detail, "2") {
		t.Fatalf("scan: rule %q detail %q", got.Data.Rule, got.Data.Detail)
	}
	e := func() *wire.Error { _, e := s.BeginPull("local", root, paths, nil); return e }()
	wantError(t, e, wire.CodePolicyDenied, "policy_denied")
	assertNothingStored(t, home)
	// Two files are under the bound.
	if _, e := s.Scan(root, paths[:2]); e != nil {
		t.Fatalf("two files under MaxFiles 2 refused: %v", e)
	}
	// A push of MaxFiles+1 files is not the pull's bound.
	m := manifestFor(t, map[string]string{"a.txt": "a", "b.txt": "b", "c.txt": "c"}, paths...)
	push, e := s.Begin(DirectionPush, "local", m)
	if e != nil {
		t.Fatalf("a push of %d files refused under maxFiles 2: %v", len(m.Files), e)
	}
	if push.Snapshot {
		t.Fatal("a push is a snapshot")
	}
}

// setMtime sets an entry's modification time, which the sweep reads.
func setMtime(t *testing.T, name string, at time.Time) {
	t.Helper()
	if err := os.Chtimes(name, at, at); err != nil {
		t.Fatal(err)
	}
}

// entries under a directory, as a comma-joined list.
func entryNames(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	return strings.Join(names, ",")
}

// A copy in progress is no orphan: the record goes down before the first
// byte and is refreshed while the copy goes on, so a sweep past
// ReceivingTTL during the copy spares the snapshot and its manifest is
// whole.
func TestBeginPullSnapshotSurvivesASweepDuringTheCopy(t *testing.T) {
	s, c, home := newStore(t, Config{})
	root := t.TempDir()
	for _, f := range []string{"a.txt", "b.txt", "c.txt"} {
		writeFile(t, root, f, f, 0o644)
	}
	var swept []string
	copyHook = func() {
		// A week by the store's clock between two buffers, and the
		// directory's own mtime set two hours before that clock: past
		// ReceivingTTL by the date and by the mtime, whatever the wall
		// clock says.
		c.Advance(7 * 24 * time.Hour)
		old := c.Now().Add(-2 * time.Hour)
		if entries, _ := os.ReadDir(transfersDir(home)); len(entries) == 1 {
			if err := os.Chtimes(filepath.Join(transfersDir(home), entries[0].Name()), old, old); err != nil {
				t.Errorf("the directory's mtime: %v", err)
			}
		} else {
			t.Errorf("transfers/ holds %d entries during the copy, want the one", len(entries))
		}
		gone, err := s.Sweep()
		if err != nil {
			t.Errorf("sweep during the copy: %v", err)
		}
		swept = append(swept, gone...)
	}
	defer func() { copyHook = nil }()
	rec, e := s.BeginPullSnapshot("local", root, []string{"a.txt", "b.txt", "c.txt"})
	if e != nil {
		t.Fatalf("snapshot: %v", e)
	}
	for _, id := range swept {
		if id == rec.TransferID {
			t.Fatalf("the sweep removed the snapshot in progress (gone %v)", swept)
		}
	}
	if rec.State != StateCommitted || len(rec.Manifest.Files) != 3 {
		t.Fatalf("record %s with %d files", rec.State, len(rec.Manifest.Files))
	}
	for _, f := range rec.Manifest.Files {
		info, err := os.Stat(filepath.Join(transfersDir(home), rec.TransferID, "snap", f.Path))
		if err != nil || info.Size() != f.Size {
			t.Fatalf("%s after the copy: %v", f.Path, err)
		}
	}
}
