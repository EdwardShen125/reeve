// Package transferclient is the proxy's side of a transfer (PROTOCOL
// section 8.3): push walks a local tree into a manifest, opens it on the
// target, uploads the chunks the target is missing and lands it; pull
// fetches a job's artifacts over the signed URLs the target answers and
// verifies each one before it is written. The manifest is computed here,
// on the originating side, never on the target.
package transferclient

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/EdwardShen125/reeve/internal/transfer"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// excludedReason is why the manifest left a file out: it matched the
// secret patterns (the target's own deny list).
const excludedReason = "secret-pattern"

// walk builds the manifest of a push over the real directory root,
// named src on the wire. Paths are slash-separated and relative to root
// in lexical order; .git is left out, so are what the call's ignore globs
// and a .reeveignore at the root name, and what the tree's .gitignore
// files exclude (git's rules; see gitignore.go); what matches the secret
// deny list is listed under excluded instead, which is what makes the
// target ask for a confirmation. A symlink anywhere inside is refused
// rather than followed: what is sent must be what was walked. Every file
// is read once, hashed for itself and cut into chunks as the target cuts
// the stream (the files concatenated in order, 4 MiB each).
func (c *Client) walk(root, src string, ignore []string) (transfer.Manifest, error) {
	rules, err := reeveignore(filepath.Join(root, ".reeveignore"))
	if err != nil {
		return transfer.Manifest{}, err
	}
	// levels[d] is the .gitignore of the directory d names below root,
	// read when the walk enters it; a path's own directory is the last
	// one, so the walk keeps the slice as long as the path is deep.
	levels := []*gitignore{nil}
	if levels[0], err = readGitignore(root); err != nil {
		return transfer.Manifest{}, srcErr("%s: %v", src, err)
	}
	m := transfer.Manifest{Root: src, ChunkSize: transfer.ChunkSize, Files: []wire.ManifestFile{}, Excluded: []wire.Excluded{}}
	stream := &chunker{h: sha256.New(), buf: make([]byte, 256<<10)}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return srcErr("%s: %v", src, err)
		}
		rel = filepath.ToSlash(rel)
		if d.Type()&fs.ModeSymlink != 0 {
			return wire.Errf(wire.CodeInvalidParams, "symlink", "%s is a symlink; push what it points to, or leave it out with ignore", rel)
		}
		parts := strings.Split(rel, "/")
		levels = levels[:len(parts)]
		if filepath.Base(p) == ".git" || matches(rules, ignore, rel) || gitignoreIgnored(levels, parts, d.IsDir()) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if c.sensitive(rel) != "" {
			m.Excluded = append(m.Excluded, wire.Excluded{Path: rel, Reason: excludedReason})
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			// Entered: its .gitignore, if any, rules what is below it.
			g, err := readGitignore(p)
			if err != nil {
				return srcErr("%s: %v", rel, err)
			}
			levels = append(levels, g)
			return nil
		}
		if !d.Type().IsRegular() {
			return srcErr("%s is not a regular file", rel)
		}
		info, err := d.Info()
		if err != nil {
			return srcErr("%s: %v", rel, err)
		}
		sum, err := stream.file(p, info.Size())
		if err != nil {
			return err
		}
		m.Files = append(m.Files, wire.ManifestFile{Path: rel, Size: info.Size(), SHA256: sum, Mode: fileMode(info)})
		m.TotalBytes += info.Size()
		return nil
	})
	if err != nil {
		var we *wire.Error
		if errors.As(err, &we) {
			return transfer.Manifest{}, we
		}
		return transfer.Manifest{}, srcErr("%s: %v", src, err)
	}
	if len(m.Files) == 0 {
		return transfer.Manifest{}, srcErr("%s names no file to send", src)
	}
	m.Chunks = stream.chunks()
	m.Sensitive = len(m.Excluded) > 0
	return m, nil
}

// matches reports whether an ignore rule names rel.
func matches(rules, ignore []string, rel string) bool {
	for _, g := range append(rules, ignore...) {
		if transfer.MatchGlob(g, rel) {
			return true
		}
	}
	return false
}

// reeveignore reads the globs of a .reeveignore file: one per line, #
// comments, blank lines ignored. No file is no rule.
func reeveignore(name string) ([]string, error) {
	raw, err := os.ReadFile(name) // #nosec G304 -- the push's own root
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, srcErr("%s: %v", name, err)
	}
	var rules []string
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rules = append(rules, line)
	}
	return rules, nil
}

// fileMode is the mode a manifest file carries: the permission bits
// where the platform keeps them, 0 elsewhere.
func fileMode(info fs.FileInfo) int {
	if runtime.GOOS == "windows" {
		return 0
	}
	return int(info.Mode().Perm())
}

// chunker cuts the stream of a push as the target does while the files
// are hashed: sha256 over each run of transfer.ChunkSize bytes of the
// files concatenated in order, the last one shorter. Every byte of a
// file passes through Write on its way to the file's own digest, so the
// stream is read once.
type chunker struct {
	h     hash.Hash
	buf   []byte
	count int
	n     int
	chunk []wire.Chunk
}

// file reads one file of the stream, hashing it for itself and feeding
// the chunk digests; a file that is not its size any more fails the
// walk, since the manifest would describe bytes it does not have.
func (c *chunker) file(name string, size int64) (string, error) {
	// #nosec G304 -- a regular file under the push's root, walked above.
	f, err := os.Open(name)
	if err != nil {
		return "", srcErr("%s: %v", filepath.Base(name), err)
	}
	defer func() { _ = f.Close() }()
	own := sha256.New()
	n, err := io.CopyBuffer(io.MultiWriter(own, c), f, c.buf)
	if err != nil {
		return "", changed(name, err)
	}
	if n != size {
		return "", changed(name, fmt.Errorf("%d bytes; the walk saw %d", n, size))
	}
	return "sha256:" + hex.EncodeToString(own.Sum(nil)), nil
}

// Write is the stream's next bytes: the current chunk takes up to its
// size, and a full chunk is closed and the next one opened.
func (c *chunker) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		take := min(len(p), transfer.ChunkSize-c.count)
		_, _ = c.h.Write(p[:take]) // sha256's Write never fails
		c.count += take
		p = p[take:]
		if c.count == transfer.ChunkSize {
			c.close()
		}
	}
	return total, nil
}

// close ends the current chunk with its digest.
func (c *chunker) close() {
	c.chunk = append(c.chunk, wire.Chunk{Index: c.n, Offset: int64(c.n) * transfer.ChunkSize, Size: int64(c.count), SHA256: "sha256:" + hex.EncodeToString(c.h.Sum(nil))})
	c.h.Reset()
	c.count, c.n = 0, c.n+1
}

// chunks is the chunk list of the stream read so far.
func (c *chunker) chunks() []wire.Chunk {
	if c.count > 0 {
		c.close()
	}
	if c.chunk == nil {
		c.chunk = []wire.Chunk{}
	}
	return c.chunk
}

// changed is a file that changed under the walk.
func changed(name string, err error) error {
	return wire.Errf(wire.CodeTransferFailed, "src_changed", "%s changed while it was read: %v", filepath.Base(name), err)
}

// srcErr is the caller's src refused.
func srcErr(format string, args ...any) error {
	return wire.Errf(wire.CodeInvalidParams, "src", format, args...)
}
