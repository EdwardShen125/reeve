package transfer

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// Finalize is the whole landing of a push (PROTOCOL 8.3): the manifest
// hash must be the one the manifest call answered, the transfer is
// verified whole and committed, then materialized under dest. Any
// mismatch answers -32008 and discards the transfer's directory whole:
// record, manifest and staging, so nothing of it lands or is retried.
func (s *Store) Finalize(id, manifestHash, dest string, overwrite bool) (Summary, *wire.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, e := s.Get(id)
	if e != nil {
		return Summary{}, e
	}
	want, err := normalizeHash(manifestHash)
	if err != nil || want != rec.Manifest.ManifestHash {
		// A wrong hash is the caller's slip, not a failed verification:
		// nothing was written, the record stays for the right one.
		return Summary{}, transferErr("manifest_hash", "manifestHash %s is not the hash the manifest call answered (%s)", manifestHash, rec.Manifest.ManifestHash)
	}
	if rec.State != StateReceiving {
		if rec.State == StateExpired {
			return Summary{}, expiredErr("transfer %s is expired", id)
		}
		return Summary{}, transferErr("tx_state", "transfer %s is %s; a %s transfer is not finalized", id, rec.State, rec.State)
	}
	if _, e := s.commit(rec); e != nil {
		return Summary{}, e
	}
	return s.materialize(id, dest, overwrite)
}

// Materialize places a committed push's files under dest, a real
// directory the caller already resolved and the policy allowed. Every
// target is checked before any byte is written: a target that exists
// needs overwrite, and no component of a target path may be a symlink, so
// a link planted under dest cannot lead the write out of it. The files
// are then written into the staging directory, each verified against its
// sha256 as it is written, and the staging directory is moved into dest
// whole; a verification failure discards the staging directory with the
// transfer's record, a destination failure leaves the transfer committed
// for another try. On success the transfer is finalized.
func (s *Store) Materialize(id, dest string, overwrite bool) (Summary, *wire.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, e := s.committed(id)
	if e != nil {
		return Summary{}, e
	}
	if rec.State == StateFinalized {
		return Summary{}, transferErr("tx_state", "transfer %s is finalized under %s", id, rec.Staged)
	}
	return s.materialize(id, dest, overwrite)
}

// materialize is Materialize under the lock.
func (s *Store) materialize(id, dest string, overwrite bool) (Summary, *wire.Error) {
	rec, e := s.committed(id)
	if e != nil {
		return Summary{}, e
	}
	if rec.Direction != DirectionPush {
		return Summary{}, transferErr("tx_direction", "transfer %s is a pull; only a push lands", id)
	}
	targets, e := checkTargets(rec, dest, overwrite)
	if e != nil {
		return Summary{}, e
	}
	// The chunks were verified at commit; the store is checked again at
	// the landing, so a chunk edited on disk in between is caught here
	// with its own reason, and the transfer is discarded whole.
	if e := s.verifyChunks(rec); e != nil {
		s.discard(id)
		return Summary{}, e
	}
	stage := filepath.Join(s.transferDir(id), "stage")
	if err := os.RemoveAll(stage); err != nil {
		return Summary{}, internal(err)
	}
	sum := Summary{Dest: dest}
	if err := os.MkdirAll(stage, 0o755); err != nil { //nolint:gosec // #nosec G301 -- the staging directory holds the user's own files for a moment.
		return Summary{}, internal(err)
	}
	r, err := s.openStream(rec, 0, rec.Manifest.TotalBytes)
	if err != nil {
		return Summary{}, transferErr("chunk_missing", "%v", err)
	}
	defer r.Close() //nolint:errcheck // read-only
	for _, f := range rec.Manifest.Files {
		target := filepath.Join(stage, filepath.FromSlash(f.Path))
		// #nosec G301 -- the directories of a manifest are the user's own, created as any mkdir would.
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			_ = os.RemoveAll(stage)
			return sum, internal(err)
		}
		if err := writeVerified(target, r, f); err != nil {
			// A mismatch: the staging directory goes whole, with the record.
			s.discard(id)
			return sum, transferErr("file_hash", "%s: %v", f.Path, err)
		}
		sum.Files++
		sum.Bytes += f.Size
	}
	if err := land(stage, dest, targets); err != nil {
		_ = os.RemoveAll(stage)
		return sum, transferErr("file_write", "%s: %v", dest, err)
	}
	rec.State, rec.ExpiresAt, rec.Staged = StateFinalized, s.Now().UTC().Add(CommittedTTL), dest
	if err := s.writeRecord(rec); err != nil {
		return sum, internal(err)
	}
	return sum, nil
}

// land moves the staging directory into dest: whole by one rename when
// dest does not exist yet, file by file when it does (overwrite was
// decided before anything was staged). A rename that cannot cross
// filesystems copies, with the modes.
func land(stage, dest string, targets []string) error {
	if _, err := os.Lstat(dest); errors.Is(err, fs.ErrNotExist) {
		return moveDir(stage, dest)
	}
	for _, target := range targets {
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil { //nolint:gosec // #nosec G301 -- the directories of a manifest are the user's own.
			return err
		}
		rel, err := filepath.Rel(dest, target)
		if err != nil {
			return err
		}
		if err := moveFile(filepath.Join(stage, rel), target); err != nil {
			return err
		}
	}
	return os.RemoveAll(stage)
}

// moveDir moves src to dst, creating dst's parent; across filesystems it
// copies the tree and removes src.
func moveDir(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil { //nolint:gosec // #nosec G301 -- the directories of a manifest are the user's own.
		return err
	}
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	if err := os.MkdirAll(dst, 0o755); err != nil { //nolint:gosec // #nosec G301 -- as above.
		return err
	}
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(to, 0o755) //nolint:gosec // #nosec G301 -- as above.
		}
		return moveFile(p, to)
	})
	if err != nil {
		return err
	}
	return os.RemoveAll(src)
}

// moveFile moves one file to target, replacing it; across filesystems it
// copies the bytes and the mode.
func moveFile(src, target string) error {
	if err := os.Rename(src, target); err == nil {
		return nil
	}
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	// #nosec G304 -- a staged file of the transfer and its target under dest.
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close() //nolint:errcheck // read-only
	// #nosec G304 -- as above.
	out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, info.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(target, info.Mode().Perm()); err != nil {
			return err
		}
	}
	return nil
}

// checkTargets validates every target under dest before anything is
// written: the manifest path again (reserved names included), no symlink
// on the way, and no existing file without overwrite.
func checkTargets(rec *Record, dest string, overwrite bool) ([]string, *wire.Error) {
	targets := make([]string, len(rec.Manifest.Files))
	for i, f := range rec.Manifest.Files {
		if !validPath(f.Path) {
			return nil, transferErr("path", "manifest path %q is not a clean relative path", f.Path)
		}
		target := filepath.Join(dest, filepath.FromSlash(f.Path))
		if escapes(dest, target) {
			return nil, transferErr("path", "manifest path %q leaves the destination", f.Path)
		}
		if err := checkSymlinks(dest, target); err != nil {
			return nil, transferErr("symlink", "%s: %v", f.Path, err)
		}
		if info, err := os.Lstat(target); err == nil {
			if !overwrite {
				return nil, transferErr("file_exists", "%s exists under the destination; pass overwrite to replace it", f.Path)
			}
			if info.IsDir() {
				return nil, transferErr("file_exists", "%s is a directory under the destination", f.Path)
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, internal(err)
		}
		targets[i] = target
	}
	return targets, nil
}

// checkSymlinks walks from dest down the target path and refuses any
// existing component that is a symlink, or a file where a directory is
// needed. A component that does not exist yet will be created by us.
func checkSymlinks(dest, target string) error {
	rel, err := filepath.Rel(dest, target)
	if err != nil {
		return err
	}
	cur := dest
	parts := strings.Split(filepath.ToSlash(rel), "/")
	for i, p := range parts {
		cur = filepath.Join(cur, p)
		info, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			return fmt.Errorf("%s is a symlink", strings.Join(parts[:i+1], "/"))
		case i < len(parts)-1 && !info.IsDir():
			return fmt.Errorf("%s is not a directory", strings.Join(parts[:i+1], "/"))
		}
	}
	return nil
}

// writeVerified writes exactly f.Size bytes of r to a temporary file beside
// target, compares the digest, applies the mode and renames into place.
func writeVerified(target string, r io.Reader, f wire.ManifestFile) error {
	tmp, err := os.CreateTemp(filepath.Dir(target), "."+filepath.Base(target)+".reeve-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) //nolint:errcheck // gone once renamed
	h := sha256.New()
	n, err := io.CopyN(io.MultiWriter(tmp, h), r, f.Size)
	if err != nil && !errors.Is(err, io.EOF) {
		_ = tmp.Close()
		return fmt.Errorf("read %d of %d bytes: %w", n, f.Size, err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if n != f.Size {
		return fmt.Errorf("stream is %d bytes; the manifest says %d", n, f.Size)
	}
	if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != f.SHA256 {
		return fmt.Errorf("sha256 %s does not match the manifest's %s", got, f.SHA256)
	}
	if runtime.GOOS != "windows" {
		// #nosec G115 -- masked to the 9 permission bits before the conversion.
		mode := fs.FileMode(f.Mode & 0o777)
		if mode == 0 {
			mode = 0o644
		}
		if err := os.Chmod(tmpName, mode); err != nil {
			return err
		}
	}
	return os.Rename(tmpName, target)
}
