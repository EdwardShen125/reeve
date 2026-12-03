package transferclient_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/transferclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// rangeServer answers like the daemon's /file (PROTOCOL section 8.3):
// an ETag of "<etag>" with the quotes part of the value, a Range inside
// the body as 206 with Content-Range, If-Range checked against the ETag
// (a mismatch answers 200 with the whole body) and a range past the end
// as 416.
func rangeServer(body, etag string) http.HandlerFunc {
	b := []byte(body)
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"`+etag+`"`)
		http.ServeContent(w, r, "file", time.Time{}, bytes.NewReader(b))
	}
}

// getLog notes the headers of every GET the fake answered.
type getLog struct {
	mu   sync.Mutex
	seen []http.Header
}

func (g *getLog) handle(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.seen = append(g.seen, r.Header.Clone())
		g.mu.Unlock()
		next(w, r)
	}
}

// headers is a copy of what was noted.
func (g *getLog) headers() []http.Header {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.seen)
}

// patterned is a body of size bytes whose bytes vary throughout, so a
// download that resumes at the wrong offset, or hashes the wrong
// prefix, cannot come out its sha256.
func patterned(size int) []byte {
	b := make([]byte, size)
	for i := range b {
		b[i] = byte(uint32(i) * 2654435761 >> 24)
	}
	return b
}

// hexOf is body's sha256 as bare hex: the ETag the daemon sends and
// the sha12 of the partial's name.
func hexOf(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// aFile is a fake target whose reeve.transfer.pull answers one file of
// body at path and whose GETs go through get.
func aFile(t *testing.T, path string, body []byte, get http.HandlerFunc) *fakeTarget {
	t.Helper()
	h := hexOf(body)
	files := []wire.ManifestFile{{Path: path, Size: int64(len(body)), SHA256: "sha256:" + h, Mode: 0o644}}
	urls := []map[string]any{{"path": path, "size": len(body), "sha256": "sha256:" + h, "url": "/v1/transfer/t-fake/file?path=" + url.QueryEscape(path)}}
	f := newFakeTarget(t)
	f.answer = func(string, map[string]any) (any, *wire.Error) { return pullAnswer(files, urls), nil }
	f.get = get
	return f
}

// partialName spells the partial beside target the way the client does.
func partialName(target, h string) string {
	return filepath.Join(filepath.Dir(target), "."+filepath.Base(target)+"."+h[:12]+".part")
}

// landed reads the file the pull wrote at target.
func landed(t *testing.T, target string, body []byte) {
	t.Helper()
	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("%s: %v, %d bytes of %d", filepath.Base(target), err, len(got), len(body))
	}
}

// nothingLeft reports whether dest holds nothing but names.
func nothingLeft(t *testing.T, dest string, names ...string) {
	t.Helper()
	var got []string
	if entries, err := os.ReadDir(dest); err == nil {
		for _, e := range entries {
			got = append(got, e.Name())
		}
	}
	slices.Sort(names)
	if !slices.Equal(got, names) {
		t.Errorf("%s holds %v, not %v", dest, got, names)
	}
}

// A pull by paths sends paths and cwd and names no job; an empty cwd
// is left out; the files land under dest.
func TestPullByPathsSendsPathsAndCwd(t *testing.T) {
	f := newFakeTarget(t)
	body := []byte("by path\n")
	files := []wire.ManifestFile{{Path: "a.txt", Size: int64(len(body)), SHA256: digest(body), Mode: 0o644}}
	urls := []map[string]any{{"path": "a.txt", "size": len(body), "sha256": digest(body), "url": "/v1/transfer/t-fake/file?path=a.txt"}}
	var params map[string]any
	f.answer = func(_ string, p map[string]any) (any, *wire.Error) {
		f.mu.Lock()
		params = p
		f.mu.Unlock()
		return pullAnswer(files, urls), nil
	}
	f.get = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }
	dest := filepath.Join(t.TempDir(), "dest")
	res, err := f.client(t).Pull(context.Background(), transferclient.PullSource{Paths: []string{"a.txt"}, Cwd: "home://jobs/j-9/out"}, dest)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	sent := params
	f.mu.Unlock()
	if _, ok := sent["jobId"]; ok {
		t.Errorf("jobId was sent: %v", sent)
	}
	if _, ok := sent["glob"]; ok {
		t.Errorf("glob was sent: %v", sent)
	}
	if !reflect.DeepEqual(sent["paths"], []any{"a.txt"}) || sent["cwd"] != "home://jobs/j-9/out" {
		t.Fatalf("the params sent: %v", sent)
	}
	landed(t, filepath.Join(dest, "a.txt"), body)
	if res.TxID != "t-fake" || len(res.Files) != 1 || len(res.URLs) != 1 {
		t.Fatalf("pull: %+v", res)
	}

	// An empty cwd is left out.
	dest = filepath.Join(t.TempDir(), "dest")
	if _, err := f.client(t).Pull(context.Background(), transferclient.PullSource{Paths: []string{"a.txt"}}, dest); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	sent = params
	f.mu.Unlock()
	if _, ok := sent["cwd"]; ok {
		t.Errorf("cwd was sent: %v", sent)
	}
}

// A PullSource that names neither a job nor paths, or both, is -32602
// paths, and no RPC is made for it.
func TestPullSourceIsOneOfJobOrPaths(t *testing.T) {
	f := newFakeTarget(t)
	dest := t.TempDir()
	for _, src := range []transferclient.PullSource{{}, {Glob: "**/*"}, {Cwd: "home://"}} {
		_, err := f.client(t).Pull(context.Background(), src, dest)
		if code, r := reason(err); code != wire.CodeInvalidParams || r != "paths" || err.Error() != "name a job or paths" {
			t.Errorf("%+v: %v", src, err)
		}
	}
	for _, src := range []transferclient.PullSource{{JobID: "j-1", Paths: []string{"a.txt"}}, {JobID: "j-1", Glob: "**/*", Paths: []string{"a.txt"}, Cwd: "home://"}} {
		_, err := f.client(t).Pull(context.Background(), src, dest)
		if code, r := reason(err); code != wire.CodeInvalidParams || r != "paths" || err.Error() != "name a job or paths, not both" {
			t.Errorf("%+v: %v", src, err)
		}
	}
	f.mu.Lock()
	rpcs := slices.Clone(f.rpc)
	f.mu.Unlock()
	if len(rpcs) != 0 {
		t.Fatalf("a refused source reached the target: %v", rpcs)
	}
}

// A partial of the file's first bytes is resumed: one GET with Range
// bytes=N- and an If-Range of the manifest's sha256, answered 206, and
// the landed file is whole.
func TestPullResumesFromAPartial(t *testing.T) {
	body := patterned(1 << 20)
	h := hexOf(body)
	var log getLog
	f := aFile(t, "data.bin", body, log.handle(rangeServer(string(body), h)))
	dest := filepath.Join(t.TempDir(), "dest")
	writeFile(t, partialName(filepath.Join(dest, "data.bin"), h), string(body[:4096]), 0o600)
	if _, err := f.client(t).Pull(context.Background(), transferclient.PullSource{JobID: "j-1", Glob: "**/*"}, dest); err != nil {
		t.Fatal(err)
	}
	landed(t, filepath.Join(dest, "data.bin"), body)
	gets := log.headers()
	if len(gets) != 1 {
		t.Fatalf("%d GETs: %v", len(gets), gets)
	}
	if gets[0].Get("Range") != "bytes=4096-" || gets[0].Get("If-Range") != `"`+h+`"` {
		t.Errorf("the GET carried Range %q and If-Range %q", gets[0].Get("Range"), gets[0].Get("If-Range"))
	}
	nothingLeft(t, dest, "data.bin")
}

// A partial the target does not resume is started over: a target that
// serves in place and ignores Range, and one whose ETag changed so
// If-Range fails, answer 200 with the whole file, the partial's first
// byte is written again, and the landed file is whole.
func TestPullRestartsWhenTheETagChanged(t *testing.T) {
	body := patterned(1 << 20)
	servers := map[string]http.HandlerFunc{
		"in place":     func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) },
		"etag changed": rangeServer(string(body), strings.Repeat("ab", 32)),
	}
	for name, serve := range servers {
		t.Run(name, func(t *testing.T) {
			var log getLog
			f := aFile(t, "data.bin", body, log.handle(serve))
			dest := filepath.Join(t.TempDir(), "dest")
			writeFile(t, partialName(filepath.Join(dest, "data.bin"), hexOf(body)), string(body[:4096]), 0o600)
			if _, err := f.client(t).Pull(context.Background(), transferclient.PullSource{JobID: "j-1", Glob: "**/*"}, dest); err != nil {
				t.Fatal(err)
			}
			landed(t, filepath.Join(dest, "data.bin"), body)
			gets := log.headers()
			if len(gets) != 1 || gets[0].Get("Range") != "bytes=4096-" {
				t.Fatalf("the GETs: %v", gets)
			}
			nothingLeft(t, dest, "data.bin")
		})
	}
}

// A download the link cuts keeps its partial: the pull ends as pull_read
// (or timeout) with the 100 KiB received still in the .part, and a
// second pull over a well-behaved target resumes it with one 206 GET
// and lands the file.
func TestPullKeepsAPartialOnTimeout(t *testing.T) {
	body := patterned(1 << 20)
	const held = 100 << 10
	var log getLog
	cut := func(w http.ResponseWriter, _ *http.Request) {
		// A body that declares the whole file and stops: the client's
		// read fails rather than seeing a short file.
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body[:held])
	}
	f := aFile(t, "data.bin", body, log.handle(cut))
	c := f.client(t)
	c.BodyTimeout = func(int64) time.Duration { return 10 * time.Second }
	dest := filepath.Join(t.TempDir(), "dest")
	target := filepath.Join(dest, "data.bin")
	part := partialName(target, hexOf(body))
	_, err := c.Pull(context.Background(), transferclient.PullSource{JobID: "j-1", Glob: "**/*"}, dest)
	if code, r := reason(err); code != wire.CodeTransferFailed || (r != "pull_read" && r != "timeout") {
		t.Fatalf("a cut download ended as %d %s: %v", code, r, err)
	}
	if info, err := os.Stat(part); err != nil || info.Size() != held {
		t.Fatalf("the partial after the cut: %v %v", err, info)
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a cut download landed: %v", err)
	}

	// The second pull resumes what the first held.
	h := hexOf(body)
	f.get = log.handle(rangeServer(string(body), h))
	if _, err := c.Pull(context.Background(), transferclient.PullSource{JobID: "j-1", Glob: "**/*"}, dest); err != nil {
		t.Fatal(err)
	}
	landed(t, target, body)
	gets := log.headers()
	if len(gets) != 2 || gets[1].Get("Range") != "bytes="+strconv.Itoa(held)+"-" || gets[1].Get("If-Range") != `"`+h+`"` {
		t.Fatalf("the GETs: %v", gets)
	}
	nothingLeft(t, dest, "data.bin")
}

// A partial as long as the file whose bytes are not its sha256 is
// removed without a byte being requested for it, and the file lands
// whole after one plain GET.
func TestPullRemovesAPartialThatCannotBeRight(t *testing.T) {
	body := patterned(64 << 10)
	f := aFile(t, "data.bin", body, nil)
	dest := filepath.Join(t.TempDir(), "dest")
	target := filepath.Join(dest, "data.bin")
	part := partialName(target, hexOf(body))
	writeFile(t, part, string(bytes.Repeat([]byte{0xa5}, len(body))), 0o600)
	var log getLog
	// The GET must find the stale partial's bytes gone: the one beside
	// the target then is a fresh empty file, if the name was taken again
	// already (a filesystem may hand the removed inode back at once, so
	// the bytes are what is checked, not the identity).
	f.get = log.handle(func(w http.ResponseWriter, _ *http.Request) {
		if now, err := os.Lstat(part); err == nil && now.Size() != 0 {
			t.Errorf("the partial that cannot be right was still there at the GET (%d bytes)", now.Size())
		}
		_, _ = w.Write(body)
	})
	if _, err := f.client(t).Pull(context.Background(), transferclient.PullSource{JobID: "j-1", Glob: "**/*"}, dest); err != nil {
		t.Fatal(err)
	}
	landed(t, target, body)
	gets := log.headers()
	if len(gets) != 1 || gets[0].Get("Range") != "" {
		t.Fatalf("the GETs: %v", gets)
	}
	nothingLeft(t, dest, "data.bin")
}

// A partial longer than the file, and one of another file's sha256
// beside it, are not trusted: both are gone before the GET, which asks
// for the whole file, and the file lands whole.
func TestPullDiscardsAPartialItCannotResume(t *testing.T) {
	body := patterned(64 << 10)
	var log getLog
	f := aFile(t, "data.bin", body, log.handle(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	dest := filepath.Join(t.TempDir(), "dest")
	target := filepath.Join(dest, "data.bin")
	writeFile(t, partialName(target, hexOf(body)), string(append(bytes.Clone(body), bytes.Repeat([]byte{0xa5}, 100)...)), 0o600)
	writeFile(t, partialName(target, strings.Repeat("0", 64)), "another file's bytes", 0o600)
	if _, err := f.client(t).Pull(context.Background(), transferclient.PullSource{JobID: "j-1", Glob: "**/*"}, dest); err != nil {
		t.Fatal(err)
	}
	landed(t, target, body)
	if gets := log.headers(); len(gets) != 1 || gets[0].Get("Range") != "" {
		t.Fatalf("the GETs: %v", gets)
	}
	nothingLeft(t, dest, "data.bin")
}

// Each file's download is ticked: at its start with the bytes the
// partial already holds, at least once per MiB streamed, and at its end
// with everything landed.
func TestPullReportsProgress(t *testing.T) {
	const size = 3 << 20
	body := patterned(size)
	var log getLog
	f := aFile(t, "data.bin", body, log.handle(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	c := f.client(t)
	var ticks []transferclient.PullProgress
	c.Progress = func(p transferclient.PullProgress) { ticks = append(ticks, p) }
	dest := filepath.Join(t.TempDir(), "dest")
	if _, err := c.Pull(context.Background(), transferclient.PullSource{JobID: "j-1", Glob: "**/*"}, dest); err != nil {
		t.Fatal(err)
	}
	if len(ticks) < 5 {
		t.Fatalf("%d ticks: %+v", len(ticks), ticks)
	}
	if first, last := ticks[0], ticks[len(ticks)-1]; first.Done != 0 || last.Done != size {
		t.Fatalf("first %+v, last %+v", first, last)
	}
	for i, p := range ticks {
		if p.Path != "data.bin" || p.Total != size || (i > 0 && p.Done < ticks[i-1].Done) {
			t.Errorf("tick %d: %+v", i, p)
		}
	}
	landed(t, filepath.Join(dest, "data.bin"), body)

	// A resumed file's first tick counts the bytes it holds.
	dest = filepath.Join(t.TempDir(), "dest")
	writeFile(t, partialName(filepath.Join(dest, "data.bin"), hexOf(body)), string(body[:4096]), 0o600)
	ticks = nil
	if _, err := c.Pull(context.Background(), transferclient.PullSource{JobID: "j-1", Glob: "**/*"}, dest); err != nil {
		t.Fatal(err)
	}
	if len(ticks) < 2 || ticks[0].Done != 4096 || ticks[len(ticks)-1].Done != size {
		t.Fatalf("the resumed ticks: %+v", ticks)
	}
}

// The manifest hook is called once the pre-flight passed and before any
// GET: it carries the txId, whether the target snapshotted, the files
// and their urls. A snapshot an old daemon leaves out reads false.
func TestPullAnnouncesTheManifest(t *testing.T) {
	body := []byte("announced\n")
	files := []wire.ManifestFile{{Path: "out/a.txt", Size: int64(len(body)), SHA256: digest(body), Mode: 0o644}}
	url := "/v1/transfer/t-announce/file?path=out%2Fa.txt"
	for _, snapshot := range []bool{true, false} {
		f := newFakeTarget(t)
		f.answer = func(string, map[string]any) (any, *wire.Error) {
			ans := pullAnswer(files, []map[string]any{{"path": "out/a.txt", "size": len(body), "sha256": digest(body), "url": url}})
			ans["txId"] = "t-announce"
			if snapshot {
				ans["snapshot"] = true
			}
			return ans, nil
		}
		f.get = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }
		c := f.client(t)
		var calls, getsBefore int
		var announced transferclient.PullResult
		c.Manifest = func(txID string, snap bool, fs []wire.ManifestFile, us []transferclient.FileURL) {
			calls++
			f.mu.Lock()
			getsBefore = len(f.gets)
			f.mu.Unlock()
			announced = transferclient.PullResult{TxID: txID, Snapshot: snap, Files: fs, URLs: us}
		}
		res, err := c.Pull(context.Background(), transferclient.PullSource{JobID: "j-1", Glob: "**/*"}, filepath.Join(t.TempDir(), "dest"))
		if err != nil {
			t.Fatal(err)
		}
		if calls != 1 || getsBefore != 0 {
			t.Fatalf("%d calls, %d GETs had happened", calls, getsBefore)
		}
		want := transferclient.PullResult{
			TxID: "t-announce", Snapshot: snapshot, Files: files,
			URLs: []transferclient.FileURL{{Path: "out/a.txt", URL: url}},
		}
		if !reflect.DeepEqual(announced, want) || !reflect.DeepEqual(res, want) {
			t.Fatalf("announced %+v, answered %+v, want %+v", announced, res, want)
		}
	}
}

// A pull by paths from a real daemon lands the files under dest, and
// is a snapshot: the daemon copies a paths pull while it hashes it.
func TestPullByPathsFromADaemon(t *testing.T) {
	x := newTarget(t)
	writeFile(t, filepath.Join(userHome(t), "jobs", "j-1", "out", "a.txt"), "alpha", 0o644)
	writeFile(t, filepath.Join(userHome(t), "jobs", "j-1", "out", "skip.log"), "skip", 0o644)
	if err := x.store.PutJob(wire.Job{JobID: "j-1", Op: "exec", State: wire.JobCompleted, Principal: "local"}); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "pulled")
	res, err := x.client().Pull(context.Background(), transferclient.PullSource{Paths: []string{"a.txt"}, Cwd: "home://jobs/j-1/out"}, dest)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(dest, "a.txt")); err != nil || string(got) != "alpha" {
		t.Fatalf("a.txt: %v %q", err, got)
	}
	if _, err := os.Stat(filepath.Join(dest, "skip.log")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a path not asked for landed: %v", err)
	}
	if res.TxID == "" || !res.Snapshot || len(res.Files) != 1 || len(res.URLs) != 1 || res.URLs[0].Path != "a.txt" || !strings.Contains(res.URLs[0].URL, "/file?path=a.txt") {
		t.Fatalf("pull: %+v", res)
	}
	if st := x.status(t, res.TxID); st.State != "committed" {
		t.Errorf("the transfer is %s", st.State)
	}
}

// An answer that proves nothing about the bytes held (a URL that expired,
// a snapshot the store dropped, the target busy or failing) leaves the
// partial for the next pull, which asks for a fresh URL; a 416 says the
// file is shorter than the partial, and that one goes.
func TestPullKeepsAPartialOnAnAnswerThatProvesNothing(t *testing.T) {
	body := patterned(1 << 20)
	const held = 100 << 10
	for _, tc := range []struct {
		status int
		kept   bool
	}{{http.StatusForbidden, true}, {http.StatusNotFound, true}, {http.StatusTooManyRequests, true}, {http.StatusBadGateway, true}, {http.StatusRequestedRangeNotSatisfiable, false}} {
		var log getLog
		f := aFile(t, "data.bin", body, log.handle(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
		}))
		dest := filepath.Join(t.TempDir(), "dest")
		target := filepath.Join(dest, "data.bin")
		part := partialName(target, hexOf(body))
		writeFile(t, part, string(body[:held]), 0o600)
		_, err := f.client(t).Pull(context.Background(), transferclient.PullSource{JobID: "j-1", Glob: "**/*"}, dest)
		if err == nil {
			t.Fatalf("%d: the pull landed", tc.status)
		}
		if _, statErr := os.Stat(target); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("%d: the target exists: %v", tc.status, statErr)
		}
		_, statErr := os.Stat(part)
		if tc.kept && (statErr != nil || info(t, part).Size() != held) {
			t.Fatalf("%d: the partial was not kept: %v", tc.status, statErr)
		}
		if !tc.kept && !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("%d: a partial the file is shorter than stayed: %v", tc.status, statErr)
		}
		if gets := log.headers(); len(gets) != 1 || gets[0].Get("Range") != "bytes="+strconv.Itoa(held)+"-" {
			t.Fatalf("%d: the GETs: %v", tc.status, gets)
		}
	}
}

// info is the file's stat, or the test ends.
func info(t *testing.T, path string) os.FileInfo {
	t.Helper()
	i, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

// A target that appeared under dest during the download is not replaced:
// dest_exists, the target as it is, and the verified partial beside it.
func TestPullRefusesATargetThatAppearedDuringTheDownload(t *testing.T) {
	body := patterned(64 << 10)
	dest := filepath.Join(t.TempDir(), "dest")
	target := filepath.Join(dest, "data.bin")
	f := aFile(t, "data.bin", body, func(w http.ResponseWriter, _ *http.Request) {
		if err := os.MkdirAll(dest, 0o755); err != nil {
			t.Error(err)
		}
		if err := os.WriteFile(target, []byte("someone else's file"), 0o644); err != nil {
			t.Error(err)
		}
		_, _ = w.Write(body)
	})
	_, err := f.client(t).Pull(context.Background(), transferclient.PullSource{JobID: "j-1", Glob: "**/*"}, dest)
	if code, r := reason(err); code != wire.CodeTransferFailed || r != "dest_exists" {
		t.Fatalf("a target that appeared: %d %s %v", code, r, err)
	}
	if got, _ := os.ReadFile(target); string(got) != "someone else's file" {
		t.Fatalf("the target was replaced: %q", got)
	}
	if i := info(t, partialName(target, hexOf(body))); i.Size() != int64(len(body)) {
		t.Fatalf("the verified partial was not kept beside it: %d bytes", i.Size())
	}
}

// A 206 whose Content-Range does not start where the client asked is not
// the rest of the bytes held: the pull fails, the partial stays, and
// nothing lands.
func TestPullRefusesARangeThatStartsElsewhere(t *testing.T) {
	body := patterned(1 << 20)
	const held = 100 << 10
	f := aFile(t, "data.bin", body, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", held/2, len(body)-1, len(body)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(body[held/2:])
	})
	dest := filepath.Join(t.TempDir(), "dest")
	target := filepath.Join(dest, "data.bin")
	part := partialName(target, hexOf(body))
	writeFile(t, part, string(body[:held]), 0o600)
	_, err := f.client(t).Pull(context.Background(), transferclient.PullSource{JobID: "j-1", Glob: "**/*"}, dest)
	if err == nil {
		t.Fatal("a range from elsewhere landed")
	}
	if _, statErr := os.Stat(target); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("the target exists: %v", statErr)
	}
	if i, statErr := os.Stat(part); statErr != nil || i.Size() != held {
		t.Fatalf("the partial: %v", statErr)
	}
}
