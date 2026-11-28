package transfer

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// part is one file of a stream: where its bytes are and how many.
type part struct {
	name string
	size int64
}

// parts is the stream of a transfer in order: a push's chunk files, or a
// pull's source files under its root.
func (s *Store) parts(rec *Record) ([]part, error) {
	m := &rec.Manifest
	if rec.Direction == DirectionPush {
		out := make([]part, ChunkCount(m.TotalBytes))
		for n := range out {
			d := ""
			if n < len(rec.ChunkDigests) {
				d = rec.ChunkDigests[n]
			}
			out[n] = part{s.chunkFile(d), chunkSize(m.TotalBytes, n)}
		}
		return out, nil
	}
	out := make([]part, len(m.Files))
	for i, f := range m.Files {
		out[i] = part{filepath.Join(rec.Source, filepath.FromSlash(f.Path)), f.Size}
	}
	return out, nil
}

// openAt is a reader over the parts in order, positioned at offset.
func openAt(parts []part, offset int64) (io.ReadCloser, error) {
	r := &partReader{parts: parts}
	if err := r.seek(offset); err != nil {
		return nil, err
	}
	return r, nil
}

// partReader reads a list of files one after another.
type partReader struct {
	parts []part
	cur   *os.File
	idx   int
}

func (r *partReader) seek(offset int64) error {
	for r.idx < len(r.parts) {
		p := r.parts[r.idx]
		if offset < p.size {
			f, err := openPart(p.name)
			if err != nil {
				return err
			}
			if _, err := f.Seek(offset, io.SeekStart); err != nil {
				_ = f.Close()
				return err
			}
			r.cur = f
			return nil
		}
		offset -= p.size
		r.idx++
	}
	return nil
}

func openPart(name string) (*os.File, error) {
	// #nosec G304 -- a chunk under the store, or a source file the policy allowed.
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", filepath.Base(name), err)
	}
	return f, nil
}

func (r *partReader) Read(p []byte) (int, error) {
	for r.cur == nil {
		if r.idx >= len(r.parts) {
			return 0, io.EOF
		}
		if err := r.seek(0); err != nil {
			return 0, err
		}
	}
	n, err := r.cur.Read(p)
	if errors.Is(err, io.EOF) {
		_ = r.cur.Close()
		r.cur, r.idx = nil, r.idx+1
		return n, nil
	}
	return n, err
}

func (r *partReader) Close() error {
	if r.cur == nil {
		return nil
	}
	err := r.cur.Close()
	r.cur = nil
	return err
}

// limited is a reader over at most n bytes of a transfer's stream from
// offset: what the file and chunk endpoints serve.
type limited struct {
	io.Reader
	io.Closer
}

func (s *Store) openStream(rec *Record, offset, n int64) (io.ReadCloser, error) {
	parts, err := s.parts(rec)
	if err != nil {
		return nil, err
	}
	r, err := openAt(parts, offset)
	if err != nil {
		return nil, err
	}
	return limited{Reader: io.LimitReader(r, n), Closer: r}, nil
}

// committed loads a transfer that is ready to be read: committed or
// finalized, and not expired.
func (s *Store) committed(id string) (*Record, *wire.Error) {
	rec, e := s.Get(id)
	if e != nil {
		return nil, e
	}
	if rec.State == StateExpired {
		return nil, expiredErr("transfer %s is expired", id)
	}
	if rec.State != StateCommitted && rec.State != StateFinalized {
		return nil, transferErr("tx_state", "transfer %s is %s; commit it first", id, rec.State)
	}
	return rec, nil
}

// ReadChunk is chunk n of a committed transfer's stream, with its size.
func (s *Store) ReadChunk(id string, n int) (io.ReadCloser, int64, *wire.Error) {
	rec, e := s.committed(id)
	if e != nil {
		return nil, 0, e
	}
	total := rec.Manifest.TotalBytes
	if n < 0 || n >= ChunkCount(total) {
		return nil, 0, transferErr("chunk_range", "chunk %d is outside 0..%d", n, ChunkCount(total)-1)
	}
	r, err := s.openStream(rec, int64(n)*ChunkSize, chunkSize(total, n))
	if err != nil {
		return nil, 0, transferErr("chunk_missing", "%v", err)
	}
	return r, chunkSize(total, n), nil
}

// OpenFile is one manifest file's bytes, read from the stream.
func (s *Store) OpenFile(id, p string) (wire.ManifestFile, io.ReadCloser, *wire.Error) {
	rec, e := s.committed(id)
	if e != nil {
		return wire.ManifestFile{}, nil, e
	}
	var offset int64
	for _, f := range rec.Manifest.Files {
		if f.Path == p {
			r, err := s.openStream(rec, offset, f.Size)
			if err != nil {
				return wire.ManifestFile{}, nil, transferErr("file_missing", "%v", err)
			}
			return f, r, nil
		}
		offset += f.Size
	}
	return wire.ManifestFile{}, nil, paramErr("path", "%q is not a path of the manifest", p)
}

// WriteTar streams the manifest as a tar archive: every file in order, with
// its mode where the platform keeps modes (windows ignores them, so the
// archive carries 0644 there).
func (s *Store) WriteTar(w io.Writer, id string) *wire.Error {
	rec, e := s.committed(id)
	if e != nil {
		return e
	}
	r, err := s.openStream(rec, 0, rec.Manifest.TotalBytes)
	if err != nil {
		return transferErr("chunk_missing", "%v", err)
	}
	defer r.Close() //nolint:errcheck // read-only
	tw := tar.NewWriter(w)
	now := time.Now().UTC()
	for _, f := range rec.Manifest.Files {
		mode := int64(f.Mode)
		if mode == 0 || runtime.GOOS == "windows" {
			mode = 0o644
		}
		if err := tw.WriteHeader(&tar.Header{Name: f.Path, Mode: mode, Size: f.Size, ModTime: now, Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return internal(err)
		}
		if n, err := io.CopyN(tw, r, f.Size); err != nil || n != f.Size {
			return transferErr("chunk_missing", "file %s could not be read whole", f.Path)
		}
	}
	if err := tw.Close(); err != nil {
		return internal(err)
	}
	return nil
}

// fs mode of a manifest file on disk, for Scan.
func fileMode(info fs.FileInfo) int {
	if runtime.GOOS == "windows" {
		return 0
	}
	return int(info.Mode().Perm())
}
