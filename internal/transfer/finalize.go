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

// Materialize places a committed push's files under dest, a real directory
// the caller already resolved and the policy allowed. Every target is
// checked before any byte is written: a target that exists needs
// overwrite, and no component of a target path may be a symlink, so a link
// planted under dest cannot lead the write out of it. Each file is then
// written to a temporary file beside its target, verified against its
// sha256, given its mode where the platform keeps modes, and renamed into
// place; a mismatch removes the temporary file and leaves the target alone.
// Files placed before a failure stay placed; the summary says how many.
func (s *Store) Materialize(id, dest string, overwrite bool) (Summary, *wire.Error) {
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
	sum := Summary{Dest: dest}
	r, err := s.openStream(rec, 0, rec.Manifest.TotalBytes)
	if err != nil {
		return Summary{}, transferErr("chunk_missing", "%v", err)
	}
	defer r.Close() //nolint:errcheck // read-only
	for i, f := range rec.Manifest.Files {
		target := targets[i]
		// #nosec G301 -- the directories of a manifest are the user's own, created as any mkdir would.
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return sum, internal(err)
		}
		// Checked before the directories existed; checked again now that
		// they do, against what is on disk at the moment of the write.
		if err := checkSymlinks(dest, target); err != nil {
			return sum, transferErr("symlink", "%s: %v", f.Path, err)
		}
		if err := writeVerified(target, r, f); err != nil {
			return sum, transferErr("file_write", "%s: %v", f.Path, err)
		}
		sum.Files++
		sum.Bytes += f.Size
	}
	return sum, nil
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
