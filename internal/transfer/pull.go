package transfer

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// Scan is the manifest side of a transfer for files under root: paths are
// slash-separated and relative to root, each file is hashed and its mode
// recorded (0 where the platform has none). The result is the sender's
// manifest for a push, or what a pull serves. Every limit is checked here
// too, so a push that is too large is refused on the originating side
// before a byte leaves; the target checks again.
func (s *Store) Scan(root string, paths []string) (Manifest, *wire.Error) {
	var m Manifest
	m.ChunkSize = ChunkSize
	seen := map[string]bool{}
	for _, p := range paths {
		p = strings.Trim(strings.ReplaceAll(p, "\\", "/"), "/")
		if !validPath(p) {
			return Manifest{}, paramErr("path", "path %q is not a clean relative path", p)
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		abs := filepath.Join(root, filepath.FromSlash(p))
		if escapes(root, abs) {
			return Manifest{}, paramErr("path", "path %q leaves the root", p)
		}
		info, err := os.Stat(abs)
		if err != nil {
			return Manifest{}, paramErr("path", "%s: %v", p, err)
		}
		if info.IsDir() {
			return Manifest{}, paramErr("path", "%s is a directory; list its files", p)
		}
		if rule := s.SensitivePath(p); rule != "" {
			return Manifest{}, denied("transfer.sensitive", "%s matches the sensitive deny list (%s); exclude it or allow it in policy.transfer.sensitiveExtra", p, rule)
		}
		if info.Size() > s.cfg.MaxFileBytes {
			return Manifest{}, denied("transfer.maxFileBytes", "file %s is %d bytes; policy.transfer.maxFileBytes is %d", p, info.Size(), s.cfg.MaxFileBytes)
		}
		sum, err := fileDigest(abs)
		if err != nil {
			return Manifest{}, paramErr("path", "%s: %v", p, err)
		}
		m.Files = append(m.Files, wire.ManifestFile{Path: p, Size: info.Size(), SHA256: sum, Mode: fileMode(info)})
		m.TotalBytes += info.Size()
	}
	if len(m.Files) == 0 {
		return Manifest{}, paramErr("paths", "no files to transfer")
	}
	if m.TotalBytes > s.cfg.MaxBytes {
		return Manifest{}, denied("transfer.maxBytes", "the files are %d bytes; policy.transfer.maxBytes is %d", m.TotalBytes, s.cfg.MaxBytes)
	}
	h, err := m.Digest()
	if err != nil {
		return Manifest{}, paramErr("manifest", "manifest does not hash: %v", err)
	}
	m.ManifestHash = h
	return m, nil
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
	rec, e := s.begin(DirectionPull, principal, m, root)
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
		if d.IsDir() {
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
