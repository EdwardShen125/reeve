package transfer

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// copyBuffer is the one buffer a snapshot's copy holds, whatever the
// size of its files.
const copyBuffer = 256 << 10

// BeginPullSnapshot opens a pull whose bytes are a copy of the files under
// root, taken while they are hashed into the manifest: the copy lives under
// the transfer's own directory (transfers/<id>/snap/, the manifest paths
// kept), is what every download reads, and outlives neither its PullTTL
// nor the store's byte cap. Every refusal comes before anything is
// written (checkPullPaths: the file count, a path, a sensitive name, a
// limit), and one met during the copy (an I/O error, a file that grew
// past MaxFileBytes, a total past MaxBytes) removes the transfer's
// directory whole. The copy runs without the store's lock, so a long copy
// never holds a chunk upload; only the begin takes it.
func (s *Store) BeginPullSnapshot(principal, root string, paths []string) (*Record, *wire.Error) {
	srcs, e := s.checkPullPaths(root, paths)
	if e != nil {
		return nil, e
	}
	id := NewID()
	dir := s.transferDir(id)
	snap := filepath.Join(dir, "snap")
	// #nosec G301 -- the snapshot holds the user's own files; the home is 0700 already.
	if err := os.MkdirAll(snap, 0o755); err != nil {
		_ = os.RemoveAll(dir)
		return nil, internal(err)
	}
	// The record goes down before the first byte, in the receiving state,
	// and the id is entered in the store's list of copies in progress:
	// a sweep reads a directory without a record as an orphan past
	// ReceivingTTL and expires a record by its date, and a copy off a slow
	// or network-mounted disk, or across a clock that jumped, outlives
	// both. After a crash nothing holds the id, and the record's own
	// expiry cleans the directory as any abandoned one.
	now := s.Now().UTC()
	rec := &Record{
		TransferID: id, Direction: DirectionPull, State: StateReceiving, Principal: principal,
		Source: snap, Snapshot: true, CreatedAt: now, ExpiresAt: now.Add(ReceivingTTL),
	}
	s.mu.Lock()
	if s.copying == nil {
		s.copying = map[string]bool{}
	}
	s.copying[id] = true
	err := s.writeRecord(rec)
	s.mu.Unlock()
	if err != nil {
		_ = os.RemoveAll(dir)
		s.mu.Lock()
		delete(s.copying, id)
		s.mu.Unlock()
		return nil, internal(err)
	}
	// A refusal from here on takes the record with the directory, and the
	// copy ends in every path: the id leaves the list with it.
	defer func() {
		s.mu.Lock()
		delete(s.copying, id)
		s.mu.Unlock()
	}()
	fail := func(err error) (*Record, *wire.Error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.discard(id)
		return nil, internal(err)
	}
	refused := func(e *wire.Error) (*Record, *wire.Error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.discard(id)
		return nil, e
	}
	files := make([]wire.ManifestFile, 0, len(srcs))
	var total int64
	for _, src := range srcs {
		f, err := s.copySnapshot(snap, src)
		if err != nil {
			return fail(err)
		}
		// The file may have changed since the pre-check: the copy's own
		// size decides, not what the stat said.
		if f.Size > s.cfg.MaxFileBytes {
			return refused(denied("transfer.maxFileBytes", "file %s is %d bytes; policy.transfer.maxFileBytes is %d", src.path, f.Size, s.cfg.MaxFileBytes))
		}
		total += f.Size
		if total > s.cfg.MaxBytes {
			return refused(denied("transfer.maxBytes", "the files are %d bytes; policy.transfer.maxBytes is %d", total, s.cfg.MaxBytes))
		}
		files = append(files, f)
	}
	m := Manifest{Files: files, TotalBytes: total, ChunkSize: ChunkSize}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, e = s.begin(id, DirectionPull, principal, m, snap, true)
	if e != nil {
		// The directory exists before begin runs, so its refusals clean
		// up as the copy's do.
		_ = os.RemoveAll(dir)
		return nil, e
	}
	return rec, nil
}

// copyHook, when set, runs before every buffer of a snapshot's copy: a
// test advances the clock and sweeps there, to show the sweep spares a
// copy in progress whatever the clock did.
var copyHook func()

// copySnapshot copies one file into the snapshot at its manifest path and
// answers its manifest entry: the digest is of the bytes as they were
// written, never of the source read again. The read is capped at
// MaxFileBytes+1, so a file that grows past the limit is caught without
// being read whole. Every handle is closed before the answer, so a
// refusal's RemoveAll of the directory works on every platform.
func (s *Store) copySnapshot(snap string, src pullSource) (wire.ManifestFile, error) {
	// #nosec G304 -- a source file the policy allowed.
	in, err := os.Open(src.abs)
	if err != nil {
		return wire.ManifestFile{}, err
	}
	defer in.Close() //nolint:errcheck // read-only
	dst := filepath.Join(snap, filepath.FromSlash(src.path))
	// #nosec G301 -- the directories of a manifest are the user's own, created as any mkdir would.
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return wire.ManifestFile{}, err
	}
	// #nosec G302 G304 -- a copy of the user's own file under the store's directory, at a checked manifest path.
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return wire.ManifestFile{}, err
	}
	h := sha256.New()
	src2 := io.TeeReader(io.LimitReader(in, s.cfg.MaxFileBytes+1), h)
	buf := make([]byte, copyBuffer)
	var n int64
	for {
		if copyHook != nil {
			copyHook()
		}
		rn, rerr := src2.Read(buf)
		if rn > 0 {
			if _, werr := out.Write(buf[:rn]); werr != nil {
				_ = out.Close()
				return wire.ManifestFile{}, werr
			}
			n += int64(rn)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = out.Close()
			return wire.ManifestFile{}, rerr
		}
	}
	if err := out.Close(); err != nil {
		return wire.ManifestFile{}, err
	}
	return wire.ManifestFile{Path: src.path, Size: n, SHA256: "sha256:" + hex.EncodeToString(h.Sum(nil)), Mode: src.mode}, nil
}
