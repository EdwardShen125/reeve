package transfer

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// Scan is the manifest side of a transfer for files under root: paths are
// slash-separated and relative to root, each file is hashed and its mode
// recorded (0 where the platform has none). The result is the sender's
// manifest for a push, or what a pull serves. Every limit is checked here
// too, so a push that is too large is refused on the originating side
// before a byte leaves; the target checks again. A pull's bound on the
// files it names (MaxFiles) applies here, before a byte is read.
func (s *Store) Scan(root string, paths []string) (Manifest, *wire.Error) {
	srcs, e := s.checkPullPaths(root, paths)
	if e != nil {
		return Manifest{}, e
	}
	var m Manifest
	m.ChunkSize = ChunkSize
	for _, src := range srcs {
		sum, err := fileDigest(src.abs)
		if err != nil {
			return Manifest{}, paramErr("path", "%s: %v", src.path, err)
		}
		m.Files = append(m.Files, wire.ManifestFile{Path: src.path, Size: src.size, SHA256: sum, Mode: src.mode})
		m.TotalBytes += src.size
	}
	h, err := m.Digest()
	if err != nil {
		return Manifest{}, paramErr("manifest", "manifest does not hash: %v", err)
	}
	m.ManifestHash = h
	return m, nil
}

// pullSource is one file of a pull, checked and statted: path is the
// slash-separated relative one the manifest names, abs where it is under
// the root, and size and mode what the filesystem says about it.
type pullSource struct {
	path string
	abs  string
	size int64
	mode int
}

// checkPullPaths is every refusal a pull's paths meet before a byte is
// read, in the order the scan meets them: the count against MaxFiles, a
// path that is not clean or leaves the root, a missing file or a
// directory, a sensitive name, a file over MaxFileBytes, and a running
// total over MaxBytes. A path listed twice is one file.
func (s *Store) checkPullPaths(root string, paths []string) ([]pullSource, *wire.Error) {
	if len(paths) > s.cfg.MaxFiles {
		return nil, denied("transfer.maxFiles", "the pull names %d files; policy.transfer.maxFiles is %d", len(paths), s.cfg.MaxFiles)
	}
	out := make([]pullSource, 0, len(paths))
	seen := map[string]bool{}
	var total int64
	for _, asked := range paths {
		p := strings.Trim(strings.ReplaceAll(asked, "\\", "/"), "/")
		if !validPath(p) {
			return nil, paramErr("path", "path %q is not a clean relative path", p)
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		abs := filepath.Join(root, filepath.FromSlash(p))
		if escapes(root, abs) {
			return nil, paramErr("path", "path %q leaves the root", p)
		}
		info, err := os.Stat(abs)
		if err != nil {
			return nil, paramErr("path", "%s: %v", p, err)
		}
		if info.IsDir() {
			return nil, paramErr("path", "%s is a directory; list its files", p)
		}
		if !info.Mode().IsRegular() {
			return nil, paramErr("path", "%s is not a regular file: a socket, a device or a pipe names no bytes to copy", p)
		}
		if rule := s.SensitivePath(p); rule != "" {
			return nil, denied("transfer.sensitive", "%s matches the sensitive deny list (%s); exclude it or allow it in policy.transfer.sensitiveExtra", p, rule)
		}
		if info.Size() > s.cfg.MaxFileBytes {
			return nil, denied("transfer.maxFileBytes", "file %s is %d bytes; policy.transfer.maxFileBytes is %d", p, info.Size(), s.cfg.MaxFileBytes)
		}
		total += info.Size()
		if total > s.cfg.MaxBytes {
			return nil, denied("transfer.maxBytes", "the files are %d bytes; policy.transfer.maxBytes is %d", total, s.cfg.MaxBytes)
		}
		out = append(out, pullSource{path: p, abs: abs, size: info.Size(), mode: fileMode(info)})
	}
	if len(out) == 0 {
		return nil, paramErr("paths", "no files to transfer")
	}
	return out, nil
}

// BeginPull opens a transfer that serves files under root (a real
// directory): the paths are scanned into the manifest, every limit and the
// deny list apply, and the chunks are read from the files on demand. The
// excluded entries go into the manifest, so the sender sees what the pull
// left out.
func (s *Store) BeginPull(principal, root string, paths []string, excluded []wire.Excluded) (*Record, *wire.Error) {
	s.mu.Lock()
	m, e := s.Scan(root, paths)
	if e != nil {
		s.mu.Unlock()
		return nil, e
	}
	m.Excluded = excluded
	rec, e := s.begin(NewID(), DirectionPull, principal, m, root, false)
	s.mu.Unlock()
	return rec, e
}

// MatchGlob reports whether a glob names a path under a job's directory:
// against the path, its base name, and every suffix at a part boundary,
// so "b.bin", "*.bin" and "**/out/*" all name out/b.bin. "**" names all.
func MatchGlob(glob, p string) bool {
	if glob == "**" {
		return true
	}
	return globDeep(glob, p)
}

// Walk lists the files under dir as slash-separated paths relative to it,
// in lexical order: what a push of a directory sends. skip, when set, names
// a path to leave out (the CLI's ignore rules and .gitignore live there).
func Walk(dir string, skip func(rel string) bool) ([]string, error) {
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == dir {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if skip != nil && skip(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		// A directory, a link, a socket or a device is no file to list: the
		// file a link points at is named by its own path.
		if !d.Type().IsRegular() {
			return nil
		}
		out = append(out, rel)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// OpenFiles is a reader over the files of a manifest under root, in order:
// the stream a push uploads from. It is the pull's read side, exported for
// the proxy's push so both sides cut the same stream.
func OpenFiles(root string, m Manifest) (io.ReadCloser, error) {
	parts := make([]part, len(m.Files))
	for i, f := range m.Files {
		if !validPath(f.Path) {
			return nil, fmt.Errorf("transfer: manifest path %q", f.Path)
		}
		parts[i] = part{filepath.Join(root, filepath.FromSlash(f.Path)), f.Size}
	}
	return openAt(parts, 0)
}

// escapes reports whether p is not under root.
func escapes(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	return err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// OpenSeekable is one manifest file's bytes as the one on-disk file a
// Range-serving handler can seek in: a pull's file, read from its snapshot
// or its source. The file is nil, without an error, for a transfer whose
// file spans parts (a push's chunks), which the caller streams instead.
func (s *Store) OpenSeekable(id, p string) (wire.ManifestFile, *os.File, *wire.Error) {
	rec, e := s.committed(id)
	if e != nil {
		return wire.ManifestFile{}, nil, e
	}
	for _, f := range rec.Manifest.Files {
		if f.Path != p {
			continue
		}
		if rec.Direction != DirectionPull {
			return f, nil, nil
		}
		// p is a manifest path, so a clean relative one; the file is the
		// snapshot's or the source's own.
		file, err := openPart(filepath.Join(rec.Source, filepath.FromSlash(p)))
		if err != nil {
			return wire.ManifestFile{}, nil, transferErr("file_missing", "%v", err)
		}
		return f, file, nil
	}
	return wire.ManifestFile{}, nil, paramErr("path", "%q is not a path of the manifest", p)
}

// Touch notes that a download read the transfer, for the order the store's
// byte cap drops snapshots in: the least recently read first. Kept in
// memory; a transfer nobody read since the daemon started counts from its
// creation.
func (s *Store) Touch(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.access == nil {
		s.access = map[string]time.Time{}
	}
	s.access[id] = s.Now()
}
