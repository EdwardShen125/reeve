package transferclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/transfer"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// Client is the transfer half of a proxy over one daemon's client.
type Client struct {
	rpc *rpcclient.Client
	// sensitive is the target's own secret deny list, applied here so
	// the manifest leaves out what the target would refuse whole.
	sensitive func(string) string
	// BodyTimeout bounds one chunk upload or artifact download by the
	// body's size; nil means BodyDeadline.
	BodyTimeout func(size int64) time.Duration
	// Progress, when set, is told a pull's bytes as they land
	// (PullProgress); nil means nobody listens.
	Progress func(PullProgress)
	// Manifest, when set, is called once the target has answered the pull
	// and the pre-flight passed, before the first byte is fetched: the
	// txId, whether the target snapshotted, the files and their urls. A
	// proxy answers a pull still downloading from it.
	Manifest func(txID string, snapshot bool, files []wire.ManifestFile, urls []FileURL)
}

// PullProgress is one tick of a pull: the bytes of path landed so far
// (a resumed partial's prefix counts) and the bytes it will have.
type PullProgress struct {
	Path  string
	Done  int64
	Total int64
}

// BodyDeadline is how long one chunk upload or artifact download may
// take: a floor for the round trip and the headers, then an allowance per
// byte for a slow link, under a ceiling so a peer that stops answering
// never holds the proxy for good. The RPC client's own round-trip
// timeout does not apply to bodies (rpcclient.Client.Do).
func BodyDeadline(size int64) time.Duration {
	const floor, ceiling = 2 * time.Minute, time.Hour
	const perSecond = 50 << 10 // a slow link still moves 50 KiB/s
	return min(max(floor, time.Duration(size/perSecond)*time.Second), ceiling)
}

// New is the transfer client over c, the client of the node that takes
// the push or serves the pull.
func New(c *rpcclient.Client) *Client {
	return &Client{rpc: c, sensitive: transfer.Open("", transfer.Config{}).SensitivePath, BodyTimeout: BodyDeadline}
}

// bodyDeadline is the client's bound for a body of size bytes, with the
// caller's own deadline as the ceiling.
func (c *Client) bodyDeadline(ctx context.Context, size int64) (context.Context, context.CancelFunc) {
	f := c.BodyTimeout
	if f == nil {
		f = BodyDeadline
	}
	return context.WithTimeout(ctx, f(size))
}

// timedOut reports whether err is a deadline: the body's own or the
// caller's. Either way the transfer ended on time, not on the target
// being unreachable.
func timedOut(err error) bool { return errors.Is(err, context.DeadlineExceeded) }

// txStatus is what reeve.transfer.manifest, its confirmation and
// reeve.transfer.status answer.
type txStatus struct {
	TxID         string            `json:"txId"`
	State        string            `json:"state"`
	Manifest     transfer.Manifest `json:"manifest"`
	ManifestHash string            `json:"manifestHash"`
	NeedsConfirm bool              `json:"needsConfirm"`
	UploadBase   string            `json:"uploadBase"`
	Excluded     []wire.Excluded   `json:"excluded"`
	Missing      []int             `json:"missing"`
}

// Push sends the tree at src to the node (PROTOCOL section 8.3). A
// first call walks the tree, opens the manifest and, when the target
// asks for a confirmation, answers the summary and uploads nothing; the
// call that carries the answered txId and confirmHash confirms, uploads
// the chunks the target is missing and lands the tree under the inbox.
// A txId without a hash resumes: the summary again while the target
// still waits, otherwise what is left of the upload and the landing.
func (c *Client) Push(ctx context.Context, src string, ignore []string, txID, confirmHash string) (mcpface.PushResult, error) {
	if !filepath.IsAbs(src) {
		return mcpface.PushResult{}, srcErr("%q is not an absolute path", src)
	}
	// The root itself may be spelled through a symlink (a temp dir on
	// macOS); what is walked is the real directory. Inside it, none is
	// followed.
	root, err := filepath.EvalSymlinks(src)
	if err != nil {
		return mcpface.PushResult{}, srcErr("%s: %v", src, err)
	}
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		return mcpface.PushResult{}, srcErr("%s is not a directory", src)
	}
	var st *txStatus
	switch {
	case confirmHash != "":
		if txID == "" {
			return mcpface.PushResult{}, wire.NewError(wire.CodeInvalidParams, "txId", "confirmHash needs the txId the first call answered")
		}
		st, err = c.call(ctx, "reeve.transfer.manifest", struct {
			TxID         string `json:"txId"`
			ManifestHash string `json:"manifestHash"`
		}{txID, confirmHash})
	case txID != "":
		st, err = c.call(ctx, "reeve.transfer.status", struct {
			TxID string `json:"txId"`
		}{txID})
	default:
		m, werr := c.walk(root, src, ignore)
		if werr != nil {
			return mcpface.PushResult{}, werr
		}
		st, err = c.call(ctx, "reeve.transfer.manifest", struct {
			Manifest transfer.Manifest `json:"manifest"`
		}{m})
	}
	if err != nil {
		return mcpface.PushResult{}, err
	}
	if st.NeedsConfirm {
		return summary(st, src), nil
	}
	if err := c.upload(ctx, root, st); err != nil {
		return mcpface.PushResult{}, err
	}
	var fin struct {
		TxID   string `json:"txId"`
		Staged string `json:"staged"`
		Files  int    `json:"files"`
		Bytes  int64  `json:"bytes"`
	}
	if err := c.rpc.Call(ctx, "reeve.transfer.finalize", struct {
		TxID         string `json:"txId"`
		ManifestHash string `json:"manifestHash"`
	}{st.TxID, st.ManifestHash}, &fin); err != nil {
		return mcpface.PushResult{}, err
	}
	res := summary(st, src)
	res.Staged, res.Bytes = fin.Staged, fin.Bytes
	return res, nil
}

// summary is the step-one shape of a status: what the orchestrator shows
// and confirms with.
func summary(st *txStatus, src string) mcpface.PushResult {
	res := mcpface.PushResult{
		TxID: st.TxID, NeedsConfirm: st.NeedsConfirm, ManifestHash: st.ManifestHash, Root: src,
		Files: st.Manifest.Files, TotalBytes: st.Manifest.TotalBytes, Excluded: st.Excluded,
	}
	if res.Files == nil {
		res.Files = []wire.ManifestFile{}
	}
	if res.Excluded == nil {
		res.Excluded = []wire.Excluded{}
	}
	return res
}

// call is one transfer RPC answered by a status.
func (c *Client) call(ctx context.Context, method string, params any) (*txStatus, error) {
	var st txStatus
	if err := c.rpc.Call(ctx, method, params, &st); err != nil {
		return nil, err
	}
	// The excluded files are the manifest's: the status spells the
	// list empty, since a path the target refuses refuses the manifest.
	if len(st.Manifest.Excluded) > 0 {
		st.Excluded = st.Manifest.Excluded
	}
	return &st, nil
}

// upload asks the target which chunks it is missing and puts each one:
// the bytes read from the files at the manifest's offset and size,
// declared by their digest as bare hex. A chunk the target refuses for
// its digest is read again once (a file that changed under the push),
// then the target's error stands.
func (c *Client) upload(ctx context.Context, root string, opened *txStatus) error {
	st, err := c.call(ctx, "reeve.transfer.status", struct {
		TxID string `json:"txId"`
	}{opened.TxID})
	if err != nil {
		return err
	}
	base := st.UploadBase
	if base == "" {
		base = opened.UploadBase
	}
	for _, n := range st.Missing {
		if err := c.putChunk(ctx, root, &st.Manifest, base, n); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) putChunk(ctx context.Context, root string, m *transfer.Manifest, base string, n int) error {
	for attempt := 0; ; attempt++ {
		retry, err := c.putChunkOnce(ctx, root, m, base, n)
		if err == nil {
			return nil
		}
		// A chunk the target says does not hash to what the manifest
		// names is read again once: a file that changed under the walk
		// is caught here, and the second read is the proof.
		if retry && attempt == 0 {
			continue
		}
		return err
	}
}

// putChunkOnce uploads chunk n once: retry is true when the target
// refused it for its hash, which a second read may fix. The body's time
// is bounded by its size; a deadline is the timeout reason, never the
// target being unreachable.
func (c *Client) putChunkOnce(ctx context.Context, root string, m *transfer.Manifest, base string, n int) (retry bool, err error) {
	body, digest, err := readChunk(root, m, n)
	if err != nil {
		return false, err
	}
	ctx, cancel := c.bodyDeadline(ctx, int64(len(body)))
	defer cancel()
	resp, err := c.rpc.Do(ctx, http.MethodPut, base+strconv.Itoa(n), body, "application/octet-stream", map[string]string{"X-Reeve-Chunk-Sha256": digest})
	if err != nil {
		if timedOut(err) {
			return false, transferErr("timeout", "chunk %d: the target did not take it in time", n)
		}
		return false, err
	}
	if resp.StatusCode == http.StatusOK {
		defer func() { _ = resp.Body.Close() }()
		var got struct {
			Received []int `json:"received"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
			if timedOut(err) {
				return false, transferErr("timeout", "chunk %d: the target's answer did not arrive in time", n)
			}
			return false, wire.Errf(wire.CodeTransferFailed, "chunk_upload", "chunk %d: the target's answer does not decode: %v", n, err)
		}
		return false, nil
	}
	werr := errorAnswer(resp)
	return resp.StatusCode == http.StatusConflict && reasonOf(werr) == "chunk_hash", werr
}

// errorAnswer decodes a refused binary endpoint's body: a JSON-RPC
// error under an HTTP status, which is the daemon's own error.
func errorAnswer(resp *http.Response) error {
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, wire.MaxBody))
	var rpc wire.Response
	if err == nil && json.Unmarshal(raw, &rpc) == nil && rpc.Error != nil {
		return rpc.Error
	}
	return wire.Errf(wire.CodeTransferFailed, "http_status", "the target answered status %d", resp.StatusCode)
}

func reasonOf(err error) string {
	var we *wire.Error
	if errors.As(err, &we) && we.Data != nil {
		return we.Data.Reason
	}
	return ""
}

// chunkBounds is where chunk n of the stream lies: as the manifest lists
// its chunks, else as the stream is cut (every transfer.ChunkSize
// bytes, the last one shorter).
func chunkBounds(m *transfer.Manifest, n int) (offset, size int64) {
	if n < len(m.Chunks) && len(m.Chunks) == transfer.ChunkCount(m.TotalBytes) {
		return m.Chunks[n].Offset, m.Chunks[n].Size
	}
	offset = int64(n) * transfer.ChunkSize
	return offset, min(int64(transfer.ChunkSize), m.TotalBytes-offset)
}

// readChunk is the bytes of chunk n, read from the files under root at
// the manifest's offset and size, with their digest as bare hex. Only
// the files the chunk touches are opened, none through a symlink.
func readChunk(root string, m *transfer.Manifest, n int) ([]byte, string, error) {
	offset, size := chunkBounds(m, n)
	if size <= 0 {
		return nil, "", wire.Errf(wire.CodeTransferFailed, "src_changed", "chunk %d is outside the manifest", n)
	}
	var base int64
	first := 0
	for first < len(m.Files) && base+m.Files[first].Size <= offset {
		base += m.Files[first].Size
		first++
	}
	if first == len(m.Files) {
		return nil, "", wire.Errf(wire.CodeTransferFailed, "src_changed", "no file holds chunk %d", n)
	}
	var readers []io.Reader
	var opened []*os.File
	defer func() {
		for _, f := range opened {
			_ = f.Close()
		}
	}()
	left := size
	skip := offset - base
	for i := first; i < len(m.Files) && left > 0; i++ {
		name := filepath.Join(root, filepath.FromSlash(m.Files[i].Path))
		if info, err := os.Lstat(name); err != nil || info.Mode()&fs.ModeSymlink != 0 {
			return nil, "", wire.Errf(wire.CodeInvalidParams, "symlink", "%s is a symlink", m.Files[i].Path)
		}
		// #nosec G304 -- a file of the manifest under the push's root, refused above when it is a symlink.
		f, err := os.Open(name)
		if err != nil {
			return nil, "", changed(name, err)
		}
		opened = append(opened, f)
		if skip > 0 {
			if _, err := f.Seek(skip, io.SeekStart); err != nil {
				return nil, "", changed(name, err)
			}
		}
		take := min(m.Files[i].Size-skip, left)
		readers = append(readers, io.LimitReader(f, take))
		left -= take
		skip = 0
	}
	body, err := io.ReadAll(io.MultiReader(readers...))
	if err != nil {
		return nil, "", changed(m.Files[first].Path, err)
	}
	if int64(len(body)) != size {
		return nil, "", changed(m.Files[first].Path, fmt.Errorf("chunk %d is %d bytes; the manifest says %d", n, len(body), size))
	}
	sum := sha256.Sum256(body)
	return body, hex.EncodeToString(sum[:]), nil
}

// pullURL is one artifact's signed URL as reeve.transfer.pull answers it.
type pullURL struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	URL    string `json:"url"`
}

type pullAnswer struct {
	TxID     string            `json:"txId"`
	Snapshot bool              `json:"snapshot"`
	Manifest transfer.Manifest `json:"manifest"`
	URLs     []pullURL         `json:"urls"`
}

// PullSource names what a pull fetches: a job's artifacts by glob, or
// the paths under cwd on the target (PROTOCOL section 8.3). JobID set
// sends {jobId, glob}; otherwise Paths are sent with Cwd, which may be
// empty for the target's home.
type PullSource struct {
	JobID string
	Glob  string
	Paths []string
	Cwd   string
}

// FileURL is one manifest path with the signed path the daemon answered
// for it.
type FileURL struct {
	Path string
	URL  string
}

// PullResult is what a pull answered and wrote: the transfer, whether
// the target snapshotted the files it serves, the files, and per file
// its signed url.
type PullResult struct {
	TxID     string
	Snapshot bool
	Files    []wire.ManifestFile
	// URLs carries, per manifest path, the signed path the daemon
	// answered, for a caller that hands it to curl.
	URLs []FileURL
}

// Pull fetches a job's artifacts by glob, or the paths under cwd, and
// writes them under dest, which it creates (PROTOCOL section 8.3). The
// source is one of a job or paths, checked before any RPC. Every
// manifest path is checked and every target must be free before the
// first byte is fetched; the Manifest hook, when set, hears the answer
// then. Each download streams into a partial beside its target, resuming
// one an earlier attempt left, and only one that is its size and its
// sha256 is renamed into place; the Progress hook, when set, hears each
// file's bytes as they land.
func (c *Client) Pull(ctx context.Context, src PullSource, dest string) (PullResult, error) {
	if !filepath.IsAbs(dest) {
		return PullResult{}, wire.Errf(wire.CodeInvalidParams, "dest", "%q is not an absolute path", dest)
	}
	var params any
	switch {
	case src.JobID == "" && len(src.Paths) == 0:
		return PullResult{}, wire.Errf(wire.CodeInvalidParams, "paths", "name a job or paths")
	case src.JobID != "" && len(src.Paths) > 0:
		return PullResult{}, wire.Errf(wire.CodeInvalidParams, "paths", "name a job or paths, not both")
	case src.JobID != "":
		params = struct {
			JobID string `json:"jobId"`
			Glob  string `json:"glob"`
		}{src.JobID, src.Glob}
	default:
		params = struct {
			Paths []string `json:"paths"`
			Cwd   string   `json:"cwd,omitempty"`
		}{src.Paths, src.Cwd}
	}
	var ans pullAnswer
	if err := c.rpc.Call(ctx, "reeve.transfer.pull", params, &ans); err != nil {
		return PullResult{}, err
	}
	if err := os.MkdirAll(dest, 0o755); err != nil { //nolint:gosec // #nosec G301 -- the caller's own directory, created as any mkdir would.
		return PullResult{}, wire.Errf(wire.CodeTransferFailed, "dest", "%s: %v", dest, err)
	}
	byPath := make(map[string]wire.ManifestFile, len(ans.Manifest.Files))
	for _, f := range ans.Manifest.Files {
		byPath[f.Path] = f
	}
	if len(ans.URLs) != len(ans.Manifest.Files) {
		return PullResult{}, transferErr("urls", "the target offers %d urls for %d files", len(ans.URLs), len(ans.Manifest.Files))
	}
	targets := make([]string, len(ans.URLs))
	for i, u := range ans.URLs {
		if !validPath(u.Path) {
			return PullResult{}, transferErr("path", "manifest path %q is not a clean relative path", u.Path)
		}
		if _, ok := byPath[u.Path]; !ok {
			return PullResult{}, transferErr("path", "%q has a url but is not a path of the manifest", u.Path)
		}
		target := filepath.Join(dest, filepath.FromSlash(u.Path))
		if err := checkSymlinks(dest, target); err != nil {
			return PullResult{}, transferErr("symlink", "%s: %v", u.Path, err)
		}
		if _, err := os.Lstat(target); err == nil {
			return PullResult{}, transferErr("dest_exists", "%s exists under %s; pull into another directory", u.Path, dest)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return PullResult{}, transferErr("dest", "%s: %v", u.Path, err)
		}
		targets[i] = target
	}
	res := PullResult{TxID: ans.TxID, Snapshot: ans.Snapshot, Files: ans.Manifest.Files, URLs: make([]FileURL, len(ans.URLs))}
	if res.Files == nil {
		res.Files = []wire.ManifestFile{}
	}
	for i, u := range ans.URLs {
		res.URLs[i] = FileURL{Path: u.Path, URL: u.URL}
	}
	if c.Manifest != nil {
		c.Manifest(res.TxID, res.Snapshot, res.Files, res.URLs)
	}
	for i, u := range ans.URLs {
		if err := c.download(ctx, u, targets[i], byPath[u.Path]); err != nil {
			return PullResult{}, err
		}
	}
	return res, nil
}

// validPath reports whether p is a clean slash-separated relative path:
// no empty, "." or ".." part, no backslash, no NUL, not absolute.
func validPath(p string) bool {
	if p == "" || p == "." || strings.ContainsAny(p, "\\\x00") || path.Clean(p) != p || strings.HasPrefix(p, "/") {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// checkSymlinks walks from dest down the target path and refuses any
// existing component that is a symlink, or a file where a directory is
// needed, so a planted link cannot lead the write out of dest.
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

// normalizeHash accepts sha256:<hex> or bare hex and answers the
// lower-case sha256:<hex>.
func normalizeHash(h string) (string, error) {
	h = strings.ToLower(strings.TrimPrefix(h, "sha256:"))
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != sha256.Size {
		return "", fmt.Errorf("%q is not a sha256", h)
	}
	return "sha256:" + h, nil
}

// transferErr is a transfer that failed.
func transferErr(reason, format string, args ...any) error {
	return wire.Errf(wire.CodeTransferFailed, reason, format, args...)
}
