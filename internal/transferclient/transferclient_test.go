package transferclient_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/daemon"
	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/rpcclient"
	"github.com/EdwardShen125/reeve/internal/transfer"
	"github.com/EdwardShen125/reeve/internal/transferclient"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// target is a real in-process daemon with a data root (so it serves the
// transfer methods) over an httptest server, and a client for it. $HOME
// is a temp dir, so home://inbox/TX lands there.
type target struct {
	t     *testing.T
	home  string
	store *jobs.Store
	srv   *httptest.Server
	rpc   *rpcclient.Client
}

func newTarget(t *testing.T) *target {
	t.Helper()
	userHome := t.TempDir()
	t.Setenv("HOME", userHome)
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", userHome)
	}
	home := t.TempDir()
	aud, err := audit.Open(home, "ed19:9c1a7f04", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })
	cfg := config.Default()
	cfg.Node.Name = "target"
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store, err := jobs.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	rules := policy.Rules{Repos: []string{"home://jobs/*", dataRoot(t, home)}, CommandsAllow: []string{"go *"}, MaxSec: 3600, Egress: "ask", ExecApproval: "on-risk"}
	s := daemon.New(daemon.Options{
		Config:  cfg,
		Key:     key,
		Card:    card.Build(card.BuildInput{NodeID: identity.NodeID(key.Public()), Name: cfg.Node.Name, Now: time.Now()}),
		Version: "0.0.0-test",
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		Home:    home,
		Jobs:    store,
		Policy:  policy.New(rules),
		Runner: func(context.Context, wire.ExecPlan, exec.Options) (exec.Result, error) {
			return exec.Result{ExitCode: 0}, nil
		},
		Audit: aud,
	})
	srv := httptest.NewServer(s.ControlHandler())
	t.Cleanup(srv.Close)
	c, err := rpcclient.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return &target{t: t, home: home, store: store, srv: srv, rpc: c}
}

func (x *target) client() *transferclient.Client { return transferclient.New(x.rpc) }

// userHome is $HOME, where home:// paths land.
// dataRoot spells the data root the way the daemon spells a real path for
// the policy: home:// under the user's home once the symlinks are
// resolved, the absolute path otherwise; a root a job's artifacts may be
// read under.
func dataRoot(t *testing.T, home string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	userHome, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	realHome, err := filepath.EvalSymlinks(userHome)
	if err != nil {
		t.Fatal(err)
	}
	if rel, err := filepath.Rel(realHome, real); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "home://" + strings.TrimPrefix(filepath.ToSlash(rel), "./") + "/*"
	}
	return filepath.ToSlash(real) + "/*"
}

func userHome(t *testing.T) string {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	return home
}

// status is reeve.transfer.status as the daemon answers it.
func (x *target) status(t *testing.T, id string) struct {
	State         string `json:"state"`
	ReceivedBytes int64  `json:"receivedBytes"`
	Missing       []int  `json:"missing"`
} {
	t.Helper()
	var st struct {
		State         string `json:"state"`
		ReceivedBytes int64  `json:"receivedBytes"`
		Missing       []int  `json:"missing"`
	}
	if err := x.rpc.Call(context.Background(), "reeve.transfer.status", map[string]any{"txId": id}, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

// transfers is how many transfer records the daemon holds.
func (x *target) transfers(t *testing.T) int {
	t.Helper()
	var out struct {
		Transfers []json.RawMessage `json:"transfers"`
	}
	if err := x.rpc.Call(context.Background(), "reeve.transfer.list", nil, &out); err != nil {
		t.Fatal(err)
	}
	return len(out.Transfers)
}

func chunkFiles(t *testing.T, home string) int {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(transfer.Dir(home), "chunks"))
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

func writeFile(t *testing.T, p, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func reason(err error) (int, string) {
	var we *wire.Error
	if !errors.As(err, &we) {
		return 0, ""
	}
	if we.Data == nil {
		return we.Code, ""
	}
	return we.Code, we.Data.Reason
}

// A push lands a tree byte for byte with its modes, over chunks cut as
// the daemon cuts them; .git and a .reeveignore line are not sent.
func TestPushLandsATreeByteForByte(t *testing.T) {
	x := newTarget(t)
	src := t.TempDir()
	// The stream is the files concatenated in lexical order, cut every
	// 4 MiB: .reeveignore, then sub/b.bin (exactly one chunk), then
	// z.bin (4 MiB + 1 byte, spanning chunks 1 and 2): three chunks.
	ignore := "*.log\n"
	bBin := bytes.Repeat([]byte{0x5a}, transfer.ChunkSize)
	zBin := make([]byte, transfer.ChunkSize+1)
	if _, err := rand.Read(zBin); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(src, ".reeveignore"), ignore, 0o644)
	writeFile(t, filepath.Join(src, "sub", "b.bin"), string(bBin), 0o755)
	writeFile(t, filepath.Join(src, "z.bin"), string(zBin), 0o600)
	writeFile(t, filepath.Join(src, ".git", "config"), "[core]\n", 0o644)
	writeFile(t, filepath.Join(src, "skip.log"), "noise\n", 0o644)

	res, err := x.client().Push(context.Background(), src, nil, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if res.NeedsConfirm || res.TxID == "" || res.ManifestHash == "" || res.Root != src || res.Staged != "inbox/"+res.TxID || res.Bytes != int64(len(ignore)+len(bBin)+len(zBin)) || len(res.Files) != 3 {
		t.Fatalf("push: %+v", res)
	}
	var names []string
	for _, f := range res.Files {
		names = append(names, f.Path)
	}
	if strings.Join(names, ",") != ".reeveignore,sub/b.bin,z.bin" {
		t.Fatalf("files %v", names)
	}
	inbox := filepath.Join(userHome(t), "inbox", res.TxID)
	for p, want := range map[string][]byte{".reeveignore": []byte(ignore), "sub/b.bin": bBin, "z.bin": zBin} {
		got, err := os.ReadFile(filepath.Join(inbox, filepath.FromSlash(p)))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: %v %d bytes", p, err, len(got))
		}
	}
	if runtime.GOOS != "windows" {
		for p, mode := range map[string]os.FileMode{"sub/b.bin": 0o755, "z.bin": 0o600} {
			if info, err := os.Stat(filepath.Join(inbox, filepath.FromSlash(p))); err != nil || info.Mode().Perm() != mode {
				t.Errorf("%s: %v %v", p, err, info)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(inbox, ".git")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf(".git was sent: %v", err)
	}
	if _, err := os.Stat(filepath.Join(inbox, "skip.log")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a .reeveignore line was sent: %v", err)
	}
	if n := chunkFiles(t, x.home); n != 3 {
		t.Errorf("the chunk store holds %d chunks", n)
	}
	if st := x.status(t, res.TxID); st.State != "finalized" || len(st.Missing) != 0 {
		t.Errorf("status %+v", st)
	}
	// The same tree again: every chunk is already in the store, nothing
	// is uploaded, and it lands under a second id.
	again, err := x.client().Push(context.Background(), src, nil, "", "")
	if err != nil || again.TxID == res.TxID || again.Bytes != res.Bytes || again.ManifestHash != res.ManifestHash {
		t.Fatalf("second push: %+v %v", again, err)
	}
	if n := chunkFiles(t, x.home); n != 3 {
		t.Errorf("the second push stored %d chunks", n)
	}
	// The ignore globs of the call leave out too.
	writeFile(t, filepath.Join(src, "sub", "c.txt"), "c", 0o644)
	third, err := x.client().Push(context.Background(), src, []string{"*.txt", "z.bin"}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range third.Files {
		if f.Path == "sub/c.txt" || f.Path == "z.bin" {
			t.Errorf("an ignored file was sent: %s", f.Path)
		}
	}
}

// A tree holding a secret-looking file is a two-step push: step one
// answers needsConfirm with the file named and uploads nothing; a wrong
// hash is the daemon's -32602 and still uploads nothing; the answered
// hash lands the other files.
func TestPushNeedsConfirmThenLands(t *testing.T) {
	x := newTarget(t)
	src := t.TempDir()
	writeFile(t, filepath.Join(src, "keep.txt"), "keep", 0o644)
	writeFile(t, filepath.Join(src, ".env"), "TOKEN=secret\n", 0o600)
	writeFile(t, filepath.Join(src, "keys", "server.pem"), "pem", 0o600)
	c := x.client()

	first, err := c.Push(context.Background(), src, nil, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !first.NeedsConfirm || first.TxID == "" || first.ManifestHash == "" || first.Staged != "" || first.Bytes != 0 || first.Root != src {
		t.Fatalf("step one: %+v", first)
	}
	if len(first.Files) != 1 || first.Files[0].Path != "keep.txt" || first.TotalBytes != 4 {
		t.Fatalf("step one files %+v", first.Files)
	}
	var excluded []string
	for _, e := range first.Excluded {
		excluded = append(excluded, e.Path+":"+e.Reason)
	}
	if slices.Compare(excluded, []string{".env:secret-pattern", "keys/server.pem:secret-pattern"}) != 0 {
		t.Fatalf("excluded %v", first.Excluded)
	}
	if st := x.status(t, first.TxID); st.State != "confirming" || !reflect.DeepEqual(st.Missing, []int{0}) || st.ReceivedBytes != 0 {
		t.Fatalf("something was uploaded before the confirmation: %+v", st)
	}

	// A txId without the hash is the same step-one answer.
	again, err := c.Push(context.Background(), src, nil, first.TxID, "")
	if err != nil || !again.NeedsConfirm || again.TxID != first.TxID || again.ManifestHash != first.ManifestHash || len(again.Excluded) != 2 {
		t.Fatalf("step one again: %+v %v", again, err)
	}
	if n := x.transfers(t); n != 1 {
		t.Fatalf("a second transfer was opened: %d", n)
	}

	// A wrong hash is the daemon's refusal, passed through.
	_, err = c.Push(context.Background(), src, nil, first.TxID, "sha256:"+strings.Repeat("0", 64))
	if code, r := reason(err); code != wire.CodeInvalidParams || r != "manifest_hash" {
		t.Fatalf("a wrong hash: %v", err)
	}
	if st := x.status(t, first.TxID); st.State != "confirming" || st.ReceivedBytes != 0 {
		t.Fatalf("a wrong hash uploaded something: %+v", st)
	}
	// The hash without the txId is the caller's slip.
	_, err = c.Push(context.Background(), src, nil, "", first.ManifestHash)
	if code, r := reason(err); code != wire.CodeInvalidParams || r != "txId" {
		t.Fatalf("a hash without a txId: %v", err)
	}

	// The answered hash confirms, uploads and lands.
	landed, err := c.Push(context.Background(), src, nil, first.TxID, first.ManifestHash)
	if err != nil {
		t.Fatal(err)
	}
	if landed.NeedsConfirm || landed.TxID != first.TxID || landed.ManifestHash != first.ManifestHash || landed.Staged != "inbox/"+first.TxID || landed.Bytes != 4 || len(landed.Files) != 1 || len(landed.Excluded) != 2 {
		t.Fatalf("step two: %+v", landed)
	}
	inbox := filepath.Join(userHome(t), "inbox", first.TxID)
	if got, err := os.ReadFile(filepath.Join(inbox, "keep.txt")); err != nil || string(got) != "keep" {
		t.Fatalf("keep.txt: %v %q", err, got)
	}
	if _, err := os.Stat(filepath.Join(inbox, ".env")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(".env landed: %v", err)
	}
	if entries, _ := os.ReadDir(inbox); len(entries) != 1 {
		t.Fatalf("the inbox holds %v", entries)
	}
}

// A relative src, a file for src, a tree with nothing to send, and a
// symlink inside src are refused before anything reaches the daemon.
func TestPushRefusesWhatItCannotSend(t *testing.T) {
	x := newTarget(t)
	c := x.client()
	ctx := context.Background()
	_, err := c.Push(ctx, "relative/dir", nil, "", "")
	if code, r := reason(err); code != wire.CodeInvalidParams || r != "src" {
		t.Fatalf("a relative src: %v", err)
	}
	file := filepath.Join(t.TempDir(), "file.txt")
	writeFile(t, file, "x", 0o644)
	_, err = c.Push(ctx, file, nil, "", "")
	if code, r := reason(err); code != wire.CodeInvalidParams || r != "src" {
		t.Fatalf("a file for src: %v", err)
	}
	_, err = c.Push(ctx, filepath.Join(t.TempDir(), "missing"), nil, "", "")
	if code, r := reason(err); code != wire.CodeInvalidParams || r != "src" {
		t.Fatalf("a missing src: %v", err)
	}
	_, err = c.Push(ctx, t.TempDir(), nil, "", "")
	if code, r := reason(err); code != wire.CodeInvalidParams || r != "src" {
		t.Fatalf("an empty src: %v", err)
	}
	if n := x.transfers(t); n != 0 {
		t.Fatalf("a refused push opened %d transfers", n)
	}

	src := t.TempDir()
	writeFile(t, filepath.Join(src, "ok.txt"), "ok", 0o644)
	if err := os.Symlink(filepath.Join(src, "ok.txt"), filepath.Join(src, "link.txt")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks need a privilege on windows: %v", err)
		}
		t.Fatal(err)
	}
	_, err = c.Push(ctx, src, nil, "", "")
	if code, r := reason(err); code != wire.CodeInvalidParams || r != "symlink" || !strings.Contains(err.Error(), "link.txt") {
		t.Fatalf("a symlink inside src: %v", err)
	}
	if n := x.transfers(t); n != 0 {
		t.Fatalf("a symlinked tree opened %d transfers", n)
	}
	// A symlinked directory entry is refused the same way.
	if err := os.Remove(filepath.Join(src, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(src, "linkdir")); err != nil {
		t.Fatal(err)
	}
	_, err = c.Push(ctx, src, nil, "", "")
	if code, r := reason(err); code != wire.CodeInvalidParams || r != "symlink" {
		t.Fatalf("a symlinked directory inside src: %v", err)
	}
}

// A pull writes a job's artifacts under dest byte for byte with their
// modes, and lists them with the transfer's id and urls (an ended job's
// pull is read in place, not snapshotted); an existing target or a
// relative dest is refused before anything is written.
func TestPullWritesTheArtifacts(t *testing.T) {
	x := newTarget(t)
	// A job's artifacts live under the data root's artifacts/JOB, where
	// exec writes them; the client pulls them by job id.
	writeFile(t, filepath.Join(x.home, "artifacts", "j-1", "out", "a.txt"), "alpha", 0o644)
	writeFile(t, filepath.Join(x.home, "artifacts", "j-1", "out", "deep", "b.bin"), "beta", 0o755)
	writeFile(t, filepath.Join(x.home, "artifacts", "j-1", "out", "c.log"), "gamma", 0o644)
	// An ended job: its artifacts are read in place, not snapshotted.
	if err := x.store.PutJob(wire.Job{JobID: "j-1", Op: "exec", State: wire.JobCompleted, Principal: "local"}); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(t.TempDir(), "pulled")
	res, err := x.client().Pull(context.Background(), transferclient.PullSource{JobID: "j-1", Glob: "**/*"}, dest)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range res.Files {
		names = append(names, f.Path)
		if f.Size == 0 || !strings.HasPrefix(f.SHA256, "sha256:") {
			t.Errorf("file %+v", f)
		}
	}
	if strings.Join(names, ",") != "out/a.txt,out/c.log,out/deep/b.bin" {
		t.Fatalf("files %v", names)
	}
	if res.TxID == "" || res.Snapshot || len(res.URLs) != len(res.Files) {
		t.Fatalf("pull: %+v", res)
	}
	for i, u := range res.URLs {
		if u.Path != res.Files[i].Path || !strings.HasPrefix(u.URL, "/v1/transfer/"+res.TxID+"/file?path=") {
			t.Errorf("url %+v", u)
		}
	}
	for p, want := range map[string]string{"out/a.txt": "alpha", "out/c.log": "gamma", "out/deep/b.bin": "beta"} {
		got, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(p)))
		if err != nil || string(got) != want {
			t.Errorf("%s: %v %q", p, err, got)
		}
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(filepath.Join(dest, "out", "deep", "b.bin")); err != nil || info.Mode().Perm() != 0o755 {
			t.Errorf("b.bin mode: %v %v", err, info)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dest, "out", ".*")); len(left) != 0 {
		t.Errorf("partials left behind: %v", left)
	}

	// An existing target is refused before any download.
	writeFile(t, filepath.Join(dest, "out", "c.log"), "old", 0o644)
	other := filepath.Join(t.TempDir(), "other")
	writeFile(t, filepath.Join(other, "out", "a.txt"), "there", 0o644)
	_, err = x.client().Pull(context.Background(), transferclient.PullSource{JobID: "j-1", Glob: "**/*"}, other)
	if code, r := reason(err); code != wire.CodeTransferFailed || r != "dest_exists" || !strings.Contains(err.Error(), "out/a.txt") {
		t.Fatalf("an existing target: %v", err)
	}
	if _, err := os.Stat(filepath.Join(other, "out", "c.log")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a download happened before the refusal: %v", err)
	}
	_, err = x.client().Pull(context.Background(), transferclient.PullSource{JobID: "j-1", Glob: "**/*"}, "relative/dest")
	if code, r := reason(err); code != wire.CodeInvalidParams || r != "dest" {
		t.Fatalf("a relative dest: %v", err)
	}
	// The daemon's own refusal (no such job) passes through.
	_, err = x.client().Pull(context.Background(), transferclient.PullSource{JobID: "j-404", Glob: "**/*"}, other)
	if code, _ := reason(err); code != wire.CodeInvalidParams {
		t.Fatalf("an unknown job: %v", err)
	}
}

// fakeTarget answers JSON-RPC from a handler the test writes, serves
// plain GETs from another, and records what it was asked.
type fakeTarget struct {
	mu     sync.Mutex
	rpc    []string
	gets   []string
	answer func(method string, params map[string]any) (any, *wire.Error)
	get    func(w http.ResponseWriter, r *http.Request)
	srv    *httptest.Server
}

func newFakeTarget(t *testing.T) *fakeTarget {
	t.Helper()
	f := &fakeTarget{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Reeve-Protocol-Version", wire.ProtocolVersion)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/rpc" {
			f.mu.Lock()
			f.gets = append(f.gets, r.Method+" "+r.URL.RequestURI())
			f.mu.Unlock()
			if f.get != nil {
				f.get(w, r)
				return
			}
			http.NotFound(w, r)
			return
		}
		var req wire.Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var params map[string]any
		if len(req.Params) > 0 {
			_ = json.Unmarshal(req.Params, &params)
		}
		f.mu.Lock()
		f.rpc = append(f.rpc, req.Method)
		f.mu.Unlock()
		var result any
		var werr *wire.Error
		if f.answer != nil {
			result, werr = f.answer(req.Method, params)
		} else {
			werr = wire.Errf(wire.CodeMethodNotFound, "method_not_found", "method %q", req.Method)
		}
		_ = json.NewEncoder(w).Encode(wire.Response{JSONRPC: "2.0", ID: req.ID, Result: result, Error: werr})
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeTarget) client(t *testing.T) *transferclient.Client {
	t.Helper()
	c, err := rpcclient.New(f.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return transferclient.New(c)
}

// pullAnswer is a crafted reeve.transfer.pull answer.
func pullAnswer(files []wire.ManifestFile, urls []map[string]any) map[string]any {
	return map[string]any{
		"txId":         "t-fake",
		"state":        "committed",
		"expiresAt":    time.Now().Add(time.Hour).UTC(),
		"downloadBase": "/v1/transfer/t-fake/",
		"manifest":     transfer.Manifest{Files: files, TotalBytes: 0, ChunkSize: transfer.ChunkSize},
		"urls":         urls,
	}
}

// A manifest path that climbs or carries a backslash is refused before
// anything is written, and nothing is downloaded.
func TestPullRefusesABadPath(t *testing.T) {
	for _, p := range []string{"../escape.txt", "out/../../x", "/abs.txt", "out\\a.txt", "out/./a.txt"} {
		f := newFakeTarget(t)
		body := []byte("escape")
		files := []wire.ManifestFile{{Path: p, Size: int64(len(body)), SHA256: digest(body), Mode: 0o644}}
		urls := []map[string]any{{"path": p, "size": len(body), "sha256": digest(body), "url": "/v1/transfer/t-fake/file?path=" + p}}
		f.answer = func(method string, params map[string]any) (any, *wire.Error) {
			if method != "reeve.transfer.pull" || params["jobId"] != "j-1" || params["glob"] != "**/*" {
				return nil, wire.Errf(wire.CodeInvalidParams, "invalid_params", "%s %v", method, params)
			}
			return pullAnswer(files, urls), nil
		}
		dest := filepath.Join(t.TempDir(), "dest")
		_, err := f.client(t).Pull(context.Background(), transferclient.PullSource{JobID: "j-1", Glob: "**/*"}, dest)
		if code, r := reason(err); code != wire.CodeTransferFailed || r != "path" {
			t.Errorf("%q: %v", p, err)
		}
		f.mu.Lock()
		gets := slices.Clone(f.gets)
		f.mu.Unlock()
		if len(gets) != 0 {
			t.Errorf("%q: downloads %v", p, gets)
		}
		if entries, _ := os.ReadDir(dest); len(entries) != 0 {
			t.Errorf("%q: wrote %v", p, entries)
		}
	}
}

// A download whose bytes are not its sha256 is pull_hash: the partial
// file is removed, nothing is left, and the next file is not fetched.
func TestPullRefusesATamperedDownload(t *testing.T) {
	f := newFakeTarget(t)
	original := []byte("original bytes")
	tampered := []byte("tampered bytes")
	files := []wire.ManifestFile{{Path: "out/a.txt", Size: int64(len(original)), SHA256: digest(original), Mode: 0o644}, {Path: "out/b.txt", Size: 1, SHA256: digest([]byte("b")), Mode: 0o644}}
	urls := []map[string]any{
		{"path": "out/a.txt", "size": len(original), "sha256": digest(original), "url": "/v1/transfer/t-fake/file?path=out%2Fa.txt"},
		{"path": "out/b.txt", "size": 1, "sha256": digest([]byte("b")), "url": "/v1/transfer/t-fake/file?path=out%2Fb.txt"},
	}
	f.answer = func(string, map[string]any) (any, *wire.Error) { return pullAnswer(files, urls), nil }
	f.get = func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(tampered) }
	dest := filepath.Join(t.TempDir(), "dest")
	_, err := f.client(t).Pull(context.Background(), transferclient.PullSource{JobID: "j-1", Glob: "**/*"}, dest)
	if code, r := reason(err); code != wire.CodeTransferFailed || r != "pull_hash" || !strings.Contains(err.Error(), "out/a.txt") {
		t.Fatalf("a tampered download: %v", err)
	}
	f.mu.Lock()
	gets := slices.Clone(f.gets)
	f.mu.Unlock()
	if len(gets) != 1 {
		t.Fatalf("downloads after the mismatch: %v", gets)
	}
	if entries, _ := os.ReadDir(filepath.Join(dest, "out")); len(entries) != 0 {
		t.Fatalf("left behind: %v", entries)
	}
	// More bytes than the size: pull_size.
	long := []byte("far too many bytes here")
	f.get = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(long) }
	dest = filepath.Join(t.TempDir(), "dest")
	_, err = f.client(t).Pull(context.Background(), transferclient.PullSource{JobID: "j-1", Glob: "**/*"}, dest)
	if code, r := reason(err); code != wire.CodeTransferFailed || r != "pull_size" {
		t.Fatalf("an oversized download: %v", err)
	}
	if entries, _ := os.ReadDir(filepath.Join(dest, "out")); len(entries) != 0 {
		t.Fatalf("left behind: %v", entries)
	}
	// A download the server refuses is its error, passed through.
	f.get = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(wire.Response{Error: wire.NewError(wire.CodePolicyDenied, "url_expired", "the url expired")})
	}
	dest = filepath.Join(t.TempDir(), "dest")
	_, err = f.client(t).Pull(context.Background(), transferclient.PullSource{JobID: "j-1", Glob: "**/*"}, dest)
	if code, r := reason(err); code != wire.CodePolicyDenied || r != "url_expired" {
		t.Fatalf("a refused download: %v", err)
	}
}

// A push to a daemon that answers with an error passes it through; a
// daemon nothing answers is a DialError for the backend to name.
func TestPushPassesTheDaemonsRefusalThrough(t *testing.T) {
	f := newFakeTarget(t)
	want := wire.Errf(wire.CodePolicyDenied, "policy_denied", "policy.transfer.maxBytes")
	f.answer = func(string, map[string]any) (any, *wire.Error) { return nil, want }
	src := t.TempDir()
	writeFile(t, filepath.Join(src, "a.txt"), "a", 0o644)
	_, err := f.client(t).Push(context.Background(), src, nil, "", "")
	var we *wire.Error
	if !errors.As(err, &we) || we.Code != want.Code || we.Message != want.Message {
		t.Fatalf("the daemon's refusal did not come back: %v", err)
	}
	f.srv.Close()
	_, err = f.client(t).Push(context.Background(), src, nil, "", "")
	var de *rpcclient.DialError
	if !errors.As(err, &de) {
		t.Fatalf("a closed daemon is not a DialError: %v", err)
	}
}
