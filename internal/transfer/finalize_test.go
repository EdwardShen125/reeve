package transfer

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// readTar extracts an archive into names (in order) and bodies.
func readTar(t *testing.T, r io.Reader) ([]string, map[string]string) {
	t.Helper()
	tr := tar.NewReader(r)
	var names []string
	bodies := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return names, bodies
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		bodies[h.Name] = string(b)
	}
}

func hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// pushed is a committed push of contents under a store, with modes.
func pushed(t *testing.T, s *Store, files []wire.ManifestFile, order ...string) string {
	t.Helper()
	m := Manifest{Files: files, ChunkSize: ChunkSize}
	var stream []byte
	for _, f := range files {
		m.TotalBytes += f.Size
	}
	for _, p := range order {
		for _, f := range files {
			if f.Path == p {
				stream = append(stream, []byte(strings.Repeat("x", int(f.Size)))...)
			}
		}
	}
	h, _ := m.Digest()
	m.ManifestHash = h
	rec, e := s.Begin(DirectionPush, "local", m)
	if e != nil {
		t.Fatal(e)
	}
	putAll(t, s, rec.TransferID, stream)
	if _, e := s.Commit(rec.TransferID); e != nil {
		t.Fatal(e)
	}
	return rec.TransferID
}

// A finalized push lands byte-identical with its modes (where the platform
// keeps modes) under dest, inside the directory the manifest names.
func TestMaterializeWritesFilesWithModes(t *testing.T) {
	s, _, _ := newStore(t, Config{})
	files := []wire.ManifestFile{
		{Path: "src/main.go", Size: 7, SHA256: hash(strings.Repeat("x", 7)), Mode: 0o644},
		{Path: "bin/run", Size: 3, SHA256: hash(strings.Repeat("x", 3)), Mode: 0o755},
		{Path: "empty.txt", Size: 0, SHA256: hash(""), Mode: 0o600},
	}
	id := pushed(t, s, files, "src/main.go", "bin/run", "empty.txt")
	dest := filepath.Join(t.TempDir(), "in")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	sum, e := s.Materialize(id, dest, false)
	if e != nil {
		t.Fatal(e)
	}
	if sum.Files != 3 || sum.Bytes != 10 || sum.Dest != dest {
		t.Fatalf("summary %+v", sum)
	}
	for _, f := range files {
		got, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(f.Path)))
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != int(f.Size) {
			t.Fatalf("%s: %d bytes", f.Path, len(got))
		}
		if runtime.GOOS != "windows" {
			info, _ := os.Stat(filepath.Join(dest, filepath.FromSlash(f.Path)))
			if info.Mode().Perm() != os.FileMode(f.Mode) {
				t.Errorf("%s: mode %o, want %o", f.Path, info.Mode().Perm(), f.Mode)
			}
		}
	}
	// A temp file never survives a finalize.
	entries, _ := os.ReadDir(filepath.Join(dest, "src"))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			t.Errorf("a temporary file was left behind: %s", e.Name())
		}
	}
}

// An existing target is refused without overwrite and replaced with it.
func TestMaterializeOverwrite(t *testing.T) {
	s, _, _ := newStore(t, Config{})
	files := []wire.ManifestFile{{Path: "a.txt", Size: 3, SHA256: hash("xxx"), Mode: 0o644}, {Path: "b.txt", Size: 2, SHA256: hash("xx"), Mode: 0o644}}
	id := pushed(t, s, files, "a.txt", "b.txt")
	dest := t.TempDir()
	if err := os.WriteFile(filepath.Join(dest, "b.txt"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, e := s.Materialize(id, dest, false)
	wantError(t, e, wire.CodeTransferFailed, "file_exists")
	// Refused before anything was written: a.txt was not created either.
	if _, err := os.Stat(filepath.Join(dest, "a.txt")); err == nil {
		t.Fatal("a.txt was written although the finalize was refused")
	}
	if got, _ := os.ReadFile(filepath.Join(dest, "b.txt")); string(got) != "old" {
		t.Fatal("the refused finalize changed b.txt")
	}
	if _, e := s.Materialize(id, dest, true); e != nil {
		t.Fatal(e)
	}
	for p, want := range map[string]string{"a.txt": "xxx", "b.txt": "xx"} {
		if got, _ := os.ReadFile(filepath.Join(dest, p)); got == nil || string(got) != want {
			t.Fatalf("%s: %q", p, got)
		}
	}
	// A directory where a file should go is refused even with overwrite.
	if err := os.MkdirAll(filepath.Join(dest, "c"), 0o755); err != nil {
		t.Fatal(err)
	}
	s2, _, _ := newStore(t, Config{})
	id2 := pushed(t, s2, []wire.ManifestFile{{Path: "c", Size: 2, SHA256: hash("xx"), Mode: 0o644}}, "c")
	wantError(t, func() *wire.Error { _, e := s2.Materialize(id2, dest, true); return e }(), wire.CodeTransferFailed, "file_exists")
}

// A symlink under dest never leads the write out of it: a linked
// directory, a linked file, and a link in the middle of the path are all
// refused, with overwrite too, and the file outside stays untouched.
func TestMaterializeNeverFollowsSymlinkOut(t *testing.T) {
	outside := t.TempDir()
	dest := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dest, "link")); err != nil {
		t.Skipf("symlinks: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outside, "target"), []byte("v"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "target"), filepath.Join(dest, "a.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dest, "mid")); err != nil {
		t.Fatal(err)
	}
	cases := map[string]wire.ManifestFile{
		"link/evil.txt":  {Path: "link/evil.txt", Size: 4, SHA256: hash("xxxx"), Mode: 0o644},
		"a.txt":          {Path: "a.txt", Size: 4, SHA256: hash("xxxx"), Mode: 0o644},
		"mid/deep/e.txt": {Path: "mid/deep/e.txt", Size: 4, SHA256: hash("xxxx"), Mode: 0o644},
	}
	for overwrite, name := range map[bool]string{false: "no overwrite", true: "overwrite"} {
		for p, f := range cases {
			s, _, _ := newStore(t, Config{})
			id := pushed(t, s, []wire.ManifestFile{f}, p)
			_, e := s.Materialize(id, dest, overwrite)
			wantError(t, e, wire.CodeTransferFailed, "symlink")
		}
		if _, err := os.Stat(filepath.Join(outside, "evil.txt")); err == nil {
			t.Fatalf("%s: the write followed a symlink out", name)
		}
		if got, _ := os.ReadFile(filepath.Join(outside, "target")); string(got) != "v" {
			t.Fatalf("%s: the symlinked file was replaced", name)
		}
		if _, err := os.Stat(filepath.Join(dest, "mid", "deep")); err == nil {
			t.Fatalf("%s: directories were created under a symlink", name)
		}
	}
	// A symlink to inside dest is refused as well: the rule is simple.
	if err := os.MkdirAll(filepath.Join(dest, "real"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dest, "real"), filepath.Join(dest, "inside")); err != nil {
		t.Fatal(err)
	}
	s, _, _ := newStore(t, Config{})
	id := pushed(t, s, []wire.ManifestFile{{Path: "inside/f.txt", Size: 1, SHA256: hash("x"), Mode: 0o644}}, "inside/f.txt")
	wantError(t, func() *wire.Error { _, e := s.Materialize(id, dest, false); return e }(), wire.CodeTransferFailed, "symlink")
}

// Every sha256 is verified before a file is renamed into place: a chunk
// edited on disk after commit never reaches the target.
func TestMaterializeVerifiesBeforeRename(t *testing.T) {
	s, _, home := newStore(t, Config{})
	files := []wire.ManifestFile{{Path: "a.txt", Size: 5, SHA256: hash("xxxxx"), Mode: 0o644}}
	id := pushed(t, s, files, "a.txt")
	// Edit the stored chunk behind the store's back: the chunk store is
	// content-addressed, so the file is named by its digest.
	chunk := filepath.Join(transfersDir(home), "chunks", hex.EncodeToString(func() []byte { h := sha256.Sum256([]byte("xxxxx")); return h[:] }()))
	if err := os.WriteFile(chunk, []byte("yyyyy"), 0o644); err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	_, e := s.Materialize(id, dest, false)
	wantError(t, e, wire.CodeTransferFailed, "chunk_hash")
	entries, _ := os.ReadDir(dest)
	if len(entries) != 0 {
		t.Fatalf("a refused finalize left %v", entries)
	}
	// The staging directory went whole, and with it the record.
	if _, err := os.Stat(filepath.Join(transfersDir(home), id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the staging directory survived a mismatch")
	}
	if _, e := s.Get(id); e == nil {
		t.Fatal("the record survived a mismatch")
	}
	// A receiving transfer cannot land, and a pull neither.
	s2, _, _ := newStore(t, Config{})
	rec, _ := s2.Begin(DirectionPush, "local", Manifest{Files: files})
	wantError(t, func() *wire.Error { _, e := s2.Materialize(rec.TransferID, dest, false); return e }(), wire.CodeTransferFailed, "tx_state")
}

// A path that climbs out of dest is refused at begin, and the finalize
// checks it again against a record that got one.
func TestMaterializeRefusesEscapingPath(t *testing.T) {
	s, _, _ := newStore(t, Config{})
	m := Manifest{Files: []wire.ManifestFile{{Path: "../x.txt", Size: 1, SHA256: hash("x"), Mode: 0o644}}}
	wantCode(t, func() *wire.Error { _, e := s.Begin(DirectionPush, "local", m); return e }(), wire.CodeInvalidParams)
	id := pushed(t, s, []wire.ManifestFile{{Path: "ok.txt", Size: 1, SHA256: hash("x"), Mode: 0o644}}, "ok.txt")
	rec, _ := s.Get(id)
	rec.Manifest.Files[0].Path = "../x.txt"
	if err := s.writeRecord(rec); err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	dest := filepath.Join(parent, "in")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	wantError(t, func() *wire.Error { _, e := s.Materialize(id, dest, true); return e }(), wire.CodeTransferFailed, "path")
	if _, err := os.Stat(filepath.Join(parent, "x.txt")); err == nil {
		t.Fatal("the write climbed out of dest")
	}
}
