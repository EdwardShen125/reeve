package transferclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// A partial is named .<base>.<sha12>.part beside its target: base is
// the target's base name and sha12 the first 12 hex chars of the
// manifest's sha256, so a target holds one partial and one of another
// file is never resumed. A download ticks its progress once per MiB
// streamed, counting in a 256 KiB buffer.
const (
	sha12Len        = 12
	progressStep    = 1 << 20
	streamBufSize   = 256 << 10
	partialSuffix   = ".part"
	defaultFileMode = 0o644
)

// download fetches one artifact and verifies it before it lands. The
// bytes stream into a partial beside the target named for the file's
// sha256, and a partial an earlier attempt left is resumed from the
// bytes it holds: the target is asked for the rest with Range and
// If-Range, an answer of the whole file starts it over, and one as long
// as the file is hashed before anything is asked. Nothing lands without
// the whole file's sha256. A partial is kept for the next attempt unless
// this one proved its bytes wrong; one that holds nothing is removed, as
// there is nothing to resume.
func (c *Client) download(ctx context.Context, u pullURL, target string, f wire.ManifestFile) (err error) {
	want, err := normalizeHash(f.SHA256)
	if err != nil {
		return transferErr("pull_hash", "%s: %v", u.Path, err)
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil { //nolint:gosec // #nosec G301 -- the directories of the manifest under the caller's dest.
		return transferErr("dest", "%s: %v", target, err)
	}
	part := partialPath(target, want)
	// One partial per target: before anything else, one of another
	// sha12 beside it is removed.
	if err := removeOtherPartials(filepath.Dir(target), filepath.Base(target), filepath.Base(part)); err != nil {
		return transferErr("dest", "%s: %v", u.Path, err)
	}
	tmp, err := openPartial(part)
	if err != nil {
		return transferErr("dest", "%s: %v", u.Path, err)
	}
	// keep says the partial is worth the next attempt: a failure that
	// did not prove its bytes wrong leaves it with the bytes it holds.
	keep := false
	defer func() {
		_ = tmp.Close()
		if err != nil && !keep {
			_ = os.Remove(part)
		}
	}()
	n, err := tmp.Seek(0, io.SeekEnd)
	if err != nil {
		return transferErr("dest", "%s: %v", u.Path, err)
	}
	if n > f.Size {
		// A partial longer than the file is not the file's prefix.
		if err := rewind(tmp); err != nil {
			return transferErr("dest", "%s: %v", u.Path, err)
		}
		n = 0
	}
	if c.Progress != nil {
		c.Progress(PullProgress{Path: u.Path, Done: n, Total: f.Size})
	}
	if n == f.Size {
		// The partial is as long as the file: nothing is requested
		// until its bytes have hashed to the manifest's sha256.
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return transferErr("dest", "%s: %v", u.Path, err)
		}
		held := sha256.New()
		if _, err := io.Copy(held, tmp); err != nil {
			return transferErr("dest", "%s: %v", u.Path, err)
		}
		if sum(held) == want {
			if err := tmp.Close(); err != nil {
				return transferErr("dest", "%s: %v", u.Path, err)
			}
			// The bytes are the file's: whatever keeps them from
			// landing, they are worth the next attempt.
			keep = true
			return c.land(part, target, u.Path, f)
		}
		// Not the file's bytes: the partial is removed, and the
		// download starts from the first byte.
		if err := tmp.Close(); err != nil {
			return transferErr("dest", "%s: %v", u.Path, err)
		}
		// Closed before it is removed: Windows keeps a file that is
		// open.
		if err := os.Remove(part); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return transferErr("dest", "%s: %v", u.Path, err)
		}
		if tmp, err = openPartial(part); err != nil {
			return transferErr("dest", "%s: %v", u.Path, err)
		}
		n = 0
	}
	h := sha256.New()
	var headers map[string]string
	if n > 0 {
		headers = map[string]string{
			"Range":    "bytes=" + strconv.FormatInt(n, 10) + "-",
			"If-Range": `"` + strings.TrimPrefix(want, "sha256:") + `"`,
		}
	}
	// The bound covers the headers and the whole body; a deadline is the
	// timeout reason, never the target being unreachable.
	ctx, cancel := c.bodyDeadline(ctx, f.Size+1)
	defer cancel()
	resp, err := c.rpc.Do(ctx, http.MethodGet, u.URL, nil, "", headers)
	if err != nil {
		keep = n > 0
		if timedOut(err) {
			return transferErr("timeout", "%s: the target did not answer in time", u.Path)
		}
		return err
	}
	switch {
	case resp.StatusCode == http.StatusOK:
		defer func() { _ = resp.Body.Close() }()
		if n > 0 {
			// The target would not resume (an ETag that changed, or a
			// push's file, which streams): the partial starts over.
			if err := rewind(tmp); err != nil {
				return transferErr("dest", "%s: %v", u.Path, err)
			}
			n = 0
		}
	case resp.StatusCode == http.StatusPartialContent && n > 0:
		defer func() { _ = resp.Body.Close() }()
		// The target confirmed the partial's bytes are the file's
		// prefix (If-Range): they hash first, then the rest streams
		// after them. The rest must start where the partial ends: a
		// range from elsewhere is not the file's continuation, and
		// the bytes held are no proof against it.
		if start, total, err := contentRange(resp); err != nil || start != n || (total >= 0 && total != f.Size) {
			keep = true
			return transferErr("pull_read", "%s: the target answered bytes from %d for a range from %d of %d (%v)", u.Path, start, n, f.Size, err)
		}
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return transferErr("dest", "%s: %v", u.Path, err)
		}
		if _, err := io.CopyN(h, tmp, n); err != nil {
			return transferErr("dest", "%s: %v", u.Path, err)
		}
		if _, err := tmp.Seek(n, io.SeekStart); err != nil {
			return transferErr("dest", "%s: %v", u.Path, err)
		}
	default:
		// An answer that is neither the file nor its rest (a URL that
		// expired, a snapshot the store dropped, the target busy or
		// failing) proves nothing about the bytes held: they stay for
		// the next pull, which asks for a fresh URL. A 416 says the
		// file is shorter than the partial: that one is not the file's
		// prefix and goes.
		keep = n > 0 && resp.StatusCode != http.StatusRequestedRangeNotSatisfiable
		return errorAnswer(resp)
	}
	tick := func(int64) {}
	if c.Progress != nil {
		tick = func(done int64) { c.Progress(PullProgress{Path: u.Path, Done: n + done, Total: f.Size}) }
	}
	done, rerr, werr := streamBody(io.MultiWriter(tmp, h), resp.Body, f.Size+1-n, tick)
	if rerr != nil {
		// The link dropped, or the caller's context ended: the bytes
		// that arrived are worth resuming from.
		keep = n+done > 0
		if timedOut(rerr) {
			return transferErr("timeout", "%s: the target stopped sending in time", u.Path)
		}
		return transferErr("pull_read", "%s: %v", u.Path, rerr)
	}
	if werr != nil {
		return transferErr("dest", "%s: %v", u.Path, werr)
	}
	if err := tmp.Close(); err != nil {
		return transferErr("dest", "%s: %v", u.Path, err)
	}
	if n+done != f.Size {
		return transferErr("pull_size", "%s is %d bytes; the manifest says %d", u.Path, n+done, f.Size)
	}
	if got := sum(h); got != want {
		return transferErr("pull_hash", "%s does not match its sha256 (%s)", u.Path, want)
	}
	// The bytes are the file's: whatever keeps them from landing, they
	// are worth the next attempt.
	keep = true
	return c.land(part, target, u.Path, f)
}

// contentRange reads a 206's Content-Range: bytes start-end/total, the
// total -1 when the target wrote * (unknown): the size check decides then.
func contentRange(resp *http.Response) (start, total int64, err error) {
	v := resp.Header.Get("Content-Range")
	i := strings.IndexByte(v, '/')
	if !strings.HasPrefix(v, "bytes ") || i < 0 {
		return 0, 0, fmt.Errorf("no Content-Range on a 206")
	}
	span := v[len("bytes "):i]
	dash := strings.IndexByte(span, '-')
	if dash < 0 {
		return 0, 0, fmt.Errorf("Content-Range %q", v)
	}
	if start, err = strconv.ParseInt(span[:dash], 10, 64); err != nil {
		return 0, 0, err
	}
	if v[i+1:] == "*" {
		return start, -1, nil
	}
	total, err = strconv.ParseInt(v[i+1:], 10, 64)
	return start, total, err
}

// streamBody copies at most limit bytes of body into w, ticking after
// each progressStep bytes. done is what arrived; rerr is a failure to
// read the body (the link, or the caller's context) and werr one to
// write w, since only the second is the partial's disk.
func streamBody(w io.Writer, body io.Reader, limit int64, tick func(done int64)) (done int64, rerr, werr error) {
	buf := make([]byte, streamBufSize)
	var since int64
	for done < limit {
		m, err := body.Read(buf)
		if m > 0 {
			if _, werr = w.Write(buf[:m]); werr != nil {
				return done, nil, werr
			}
			done += int64(m)
			if done-since >= progressStep {
				tick(done)
				since = done
			}
		}
		if errors.Is(err, io.EOF) {
			return done, nil, nil
		}
		if err != nil {
			return done, err, nil
		}
	}
	return done, nil, nil
}

// land moves a verified partial onto its target with the manifest's
// mode, after the tick that says everything landed. A target that appeared
// under dest during the download is not replaced: dest_exists, as the
// pull's first check answers it, and the verified partial stays beside it.
func (c *Client) land(part, target, p string, f wire.ManifestFile) error {
	if c.Progress != nil {
		c.Progress(PullProgress{Path: p, Done: f.Size, Total: f.Size})
	}
	if _, err := os.Lstat(target); err == nil {
		return destExists(p, target)
	}
	if runtime.GOOS != "windows" {
		mode := fs.FileMode(f.Mode & 0o777)
		if mode == 0 {
			mode = defaultFileMode
		}
		if err := os.Chmod(part, mode); err != nil {
			return transferErr("dest", "%s: %v", p, err)
		}
	}
	// A hard link onto the target refuses one that appeared since the
	// look, atomically, where the filesystem has hard links; elsewhere
	// the rename replaces, as a pull's landing always did.
	if err := os.Link(part, target); err == nil {
		if err := os.Remove(part); err != nil {
			return transferErr("dest", "%s landed, its partial stayed: %v", p, err)
		}
		return nil
	} else if errors.Is(err, fs.ErrExist) {
		return destExists(p, target)
	} else if !noLinks(err) {
		return transferErr("dest", "%s: %v", p, err)
	}
	if err := os.Rename(part, target); err != nil {
		return transferErr("dest", "%s: %v", p, err)
	}
	return nil
}

// destExists is land's answer to a target that is there already: the
// pull's first check's reason; the verified partial stays beside it.
func destExists(p, target string) error {
	return transferErr("dest_exists", "%s appeared under %s during the download; pull into another directory", p, filepath.Dir(target))
}

// noLinks says the filesystem has no hard links for this landing (a FAT
// or exFAT volume, a network share): the rename is the way then.
func noLinks(err error) bool {
	return errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.EMLINK) || errors.Is(err, syscall.EXDEV)
}

// partialPath is the partial's name beside target.
func partialPath(target, want string) string {
	return filepath.Join(filepath.Dir(target), partialName(filepath.Base(target), strings.TrimPrefix(want, "sha256:")[:sha12Len]))
}

// partialName spells a partial of base for the file whose sha256 starts
// with sha12.
func partialName(base, sha12 string) string {
	return "." + base + "." + sha12 + partialSuffix
}

// removeOtherPartials removes every partial of base beside keep whose
// sha12 is another file's: one partial per target.
func removeOtherPartials(dir, base, keep string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	prefix := "." + base + "."
	for _, e := range entries {
		if name := e.Name(); name != keep && e.Type().IsRegular() && strings.HasPrefix(name, prefix) && strings.HasSuffix(name, partialSuffix) {
			if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// openPartial opens the partial at name for reading and writing,
// creating it when missing and never truncating what it holds. One that
// is not a regular file (a planted link) is removed first, so the bytes
// land in a file of the client's own.
func openPartial(name string) (*os.File, error) {
	if info, err := os.Lstat(name); err == nil && !info.Mode().IsRegular() {
		if err := os.Remove(name); err != nil {
			return nil, err
		}
	}
	return os.OpenFile(name, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // #nosec G304,G302 -- a partial beside the target under dest, its mode 0600.
}

// rewind empties the partial and positions it at its first byte.
func rewind(f *os.File) error {
	if err := f.Truncate(0); err != nil {
		return err
	}
	_, err := f.Seek(0, io.SeekStart)
	return err
}

// sum is the hasher's digest in the manifest's spelling.
func sum(h hash.Hash) string {
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}
