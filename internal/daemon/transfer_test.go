package daemon

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/audit"
	"github.com/EdwardShen125/reeve/internal/card"
	"github.com/EdwardShen125/reeve/internal/config"
	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/jobs"
	"github.com/EdwardShen125/reeve/internal/policy"
	"github.com/EdwardShen125/reeve/internal/transfer"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// surfaceResolver resolves every caller to one paired principal with the
// given surfaces; the empty subject with no surfaces is the owner.
type surfaceResolver struct {
	subject  string
	surfaces []string
}

func (r surfaceResolver) Resolve(*http.Request) (wire.Principal, bool, error) {
	if r.subject == "" {
		return identity.Owner, true, nil
	}
	return wire.Principal{Subject: r.subject, Kind: "paired", Source: "pairing", Surfaces: r.surfaces}, true, nil
}

type xferSrv struct {
	s    *Server
	h    http.Handler
	ctl  http.Handler
	home string
	key  ed25519.PrivateKey
	now  *fakeClock
	aud  *audit.Writer
}

var xferRules = policy.Rules{Repos: []string{"home://jobs/*", "artifacts/*"}, CommandsAllow: []string{"go *"}, MaxSec: 3600, Egress: "ask", ExecApproval: "on-risk"}

// xferRulesOver is xferRules plus the data root, under which a job's
// artifacts lie, spelled the way the daemon spells a real path for the
// policy (policyCwd): home:// under the user's home once the symlinks are
// resolved, the absolute path otherwise.
func xferRulesOver(t *testing.T, dataHome string) policy.Rules {
	t.Helper()
	real, err := filepath.EvalSymlinks(dataHome)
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
	root := filepath.ToSlash(real)
	if rel, err := filepath.Rel(realHome, real); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		root = "home://" + strings.TrimPrefix(filepath.ToSlash(rel), "./")
	}
	r := xferRules
	r.Repos = append([]string{root + "/*"}, r.Repos...)
	return r
}

// writeArtifact writes a file into a job's artifact directory under the
// daemon's data root, where exec and delegate leave a job's files.
func writeArtifact(t *testing.T, dataHome, rel, body string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(dataHome, "artifacts", filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

// newXferSrv is a daemon with a home (so transfers are served), a policy
// over home://jobs/* and its own artifacts directory, and an audit chain.
// $HOME is a temp dir so home:// paths resolve there; the reeve data root
// is another.
func newXferSrv(t *testing.T, r identity.Resolver, opt func(*config.Config)) xferSrv {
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
	if opt != nil {
		opt(cfg)
	}
	now := &fakeClock{t: time.Now()}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store, err := jobs.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	s := New(Options{
		Config:   cfg,
		Resolver: r,
		Key:      key,
		Card:     card.Build(card.BuildInput{NodeID: identity.NodeID(key.Public()), Name: cfg.Node.Name, Now: now.Now()}),
		Version:  "0.0.0-test",
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Home:     home,
		Jobs:     store,
		Policy:   policy.New(xferRulesOver(t, home)),
		Runner: func(context.Context, wire.ExecPlan, exec.Options) (exec.Result, error) {
			return exec.Result{ExitCode: 0}, nil
		},
		Audit: aud,
		Now:   now.Now,
	})
	return xferSrv{s: s, h: s.Handler(), ctl: s.ControlHandler(), home: home, key: key, now: now, aud: aud}
}

// ownerRPC is an RPC as the owner over the control face.
func ownerRPC(t *testing.T, x xferSrv, method string, params any) (map[string]any, *wire.Error) {
	t.Helper()
	rec, resp := rpc(t, x.ctl, "", method, params, nil)
	if resp.Error != nil {
		return nil, resp.Error
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: status %d", method, rec.Code)
	}
	var out map[string]any
	if err := resultInto(t, resp, &out); err != nil {
		t.Fatal(err)
	}
	return out, nil
}

// pairedRPC is an RPC as the resolver's principal over the network face.
func pairedRPC(t *testing.T, x xferSrv, method string, params any) (map[string]any, *wire.Error) {
	t.Helper()
	rec, resp := rpc(t, x.h, "", method, params, nil)
	if resp.Error != nil {
		return nil, resp.Error
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: status %d", method, rec.Code)
	}
	var out map[string]any
	if err := resultInto(t, resp, &out); err != nil {
		t.Fatal(err)
	}
	return out, nil
}

// writeHome writes a file under $HOME at the slash-separated rel.
func writeHome(t *testing.T, rel, body string, mode os.FileMode) {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(home, filepath.FromSlash(rel))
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

func homePath(t *testing.T, rel string) string {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(home, filepath.FromSlash(rel))
}

func sha(s []byte) string {
	sum := sha256.Sum256(s)
	return hex.EncodeToString(sum[:])
}

func digestOf(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// getSigned is a signed GET against the daemon's network face with the
// given expiry (unix seconds; the signature covers them).
func getSigned(x xferSrv, path, subject string, exp int64, _ time.Time) *httptest.ResponseRecorder {
	u := path + "?" + url.Values{"exp": {strconv.FormatInt(exp, 10)}, "sig": {transfer.Sign(transfer.URLKey(x.key), pathParts(path), subject, exp)}}.Encode()
	req := httptest.NewRequest(http.MethodGet, u, nil)
	rec := httptest.NewRecorder()
	x.h.ServeHTTP(rec, req)
	return rec
}

// pathParts is the transfer id in an endpoint path: /v1/transfer/{tx}/...
func pathParts(p string) string {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	if len(parts) < 4 {
		return ""
	}
	return parts[2]
}

// chunkPath is the chunk endpoint of a transfer (PROTOCOL section 2).
func chunkPath(id string, n int) string { return "/v1/transfer/" + id + "/chunk/" + itoa(n) }

// receivedOf reads the 200 body of a chunk upload: {received:[...]}.
func receivedOf(t *testing.T, rec *httptest.ResponseRecorder) []float64 {
	t.Helper()
	var body struct {
		Received []float64 `json:"received"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("not a received body: %v: %s", err, rec.Body.String())
	}
	return body.Received
}

// manifestFor is the answer shape of reeve.transfer.manifest.
func manifestFor(t *testing.T, x xferSrv, m any) (map[string]any, *wire.Error) {
	t.Helper()
	return ownerRPC(t, x, "reeve.transfer.manifest", map[string]any{"target": "target", "manifest": m})
}

// mustManifest is manifestFor for a manifest the target must accept.
func mustManifest(t *testing.T, x xferSrv, m any) map[string]any {
	t.Helper()
	out, e := manifestFor(t, x, m)
	if e != nil {
		t.Fatal(e)
	}
	return out
}

// finalize is reeve.transfer.finalize with the hash the server answered.
func finalize(t *testing.T, x xferSrv, id, hash string, extra map[string]any) (map[string]any, *wire.Error) {
	params := map[string]any{"txId": id, "manifestHash": hash}
	for k, v := range extra {
		params[k] = v
	}
	return ownerRPC(t, x, "reeve.transfer.finalize", params)
}

func statusOf(t *testing.T, x xferSrv, id string) map[string]any {
	t.Helper()
	st, e := ownerRPC(t, x, "reeve.transfer.status", map[string]any{"txId": id})
	if e != nil {
		t.Fatal(e)
	}
	return st
}

func missingOf(st map[string]any) []float64 {
	m, _ := st["missing"].([]any)
	out := make([]float64, 0, len(m))
	for _, v := range m {
		out = append(out, v.(float64))
	}
	return out
}

func floats(ns []int) []float64 {
	out := make([]float64, len(ns))
	for i, n := range ns {
		out[i] = float64(n)
	}
	return out
}

func equalFloats(a, b []float64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// chunkFiles is what the content-addressed chunk store holds.
func chunkFiles(t *testing.T, x xferSrv) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(transfer.Dir(x.home), "chunks"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// putChunk is a chunk upload as the owner.
func putChunk(x xferSrv, id string, n int, body []byte, declared string) *httptest.ResponseRecorder {
	return putChunkOn(x.ctl, id, n, body, declared)
}

// putChunkOn is a chunk upload over the given face.
func putChunkOn(h http.Handler, id string, n int, body []byte, declared string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, chunkPath(id, n), bytes.NewReader(body))
	req.Header.Set("X-Reeve-Chunk-Sha256", declared)
	req.Header.Set("Content-Type", "application/octet-stream")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func itoa(n int) string { return strconv.Itoa(n) }

func errorBody(t *testing.T, rec *httptest.ResponseRecorder) *wire.Error {
	t.Helper()
	var resp wire.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("not a json-rpc body: %v: %s", err, rec.Body.String())
	}
	if resp.Error == nil {
		t.Fatalf("no error in %s", rec.Body.String())
	}
	return resp.Error
}

// A full push between two in-memory daemons on PROTOCOL 8.3's shape: the
// source pulls by job and glob (one signed file URL per artifact, served
// to a plain http.Get), the target takes the manifest, the chunks go up
// (a second upload of a stored digest is skipped and still 200 received),
// status.missing tells what is left, finalize lands under home://inbox/TX
// byte for byte with modes, and nothing but the record goes afterwards.
func TestTransferPushEndToEnd(t *testing.T) {
	src := newXferSrv(t, surfaceResolver{}, nil)
	dst := newXferSrv(t, surfaceResolver{}, nil)
	aTxt := "hello from the source\n"
	bBin := make([]byte, 5<<20+13)
	if _, err := rand.Read(bBin); err != nil {
		t.Fatal(err)
	}
	writeArtifact(t, src.home, "j-8f3/out/a.txt", aTxt, 0o644)
	writeArtifact(t, src.home, "j-8f3/out/sub/b.bin", string(bBin), 0o755)
	writeArtifact(t, src.home, "j-8f3/out/.env", "TOKEN=secret\n", 0o600)
	if err := src.s.opt.Jobs.PutJob(wire.Job{JobID: "j-8f3", Op: "exec", State: wire.JobCompleted, Principal: "local"}); err != nil {
		t.Fatal(err)
	}

	// hello advertises the methods.
	out, _ := ownerRPC(t, dst, "reeve.hello", map[string]any{"protocolVersion": "1"})
	info := out["serverInfo"].(map[string]any)
	for _, m := range transferMethods {
		if !containsString(info["methods"], m) {
			t.Errorf("methods lack %s: %v", m, info["methods"])
		}
	}

	// Pull from the source by job and glob: its manifest is the push's.
	pull, e := ownerRPC(t, src, "reeve.transfer.pull", map[string]any{"jobId": "j-8f3", "glob": "**/*"})
	if e != nil {
		t.Fatal(e)
	}
	srcID := pull["txId"].(string)
	manifest := pull["manifest"].(map[string]any)
	if manifest["totalBytes"].(float64) != float64(len(aTxt)+len(bBin)) || manifest["sensitive"] != false {
		t.Fatalf("manifest %v", manifest)
	}
	files := manifest["files"].([]any)
	if len(files) != 2 || files[1].(map[string]any)["path"] != "out/sub/b.bin" || files[1].(map[string]any)["sha256"] != digestOf(t, filepath.Join(src.home, "artifacts", "j-8f3", "out", "sub", "b.bin")) {
		t.Fatalf("files %v", files)
	}
	if runtime.GOOS != "windows" && files[1].(map[string]any)["mode"].(float64) != 0o755 {
		t.Fatalf("mode %v", files[1])
	}
	// .env was left out of the glob's answer: the target's deny list.
	for _, f := range files {
		if strings.Contains(f.(map[string]any)["path"].(string), ".env") {
			t.Fatal(".env listed")
		}
	}
	if pull["downloadBase"] != "/v1/transfer/"+srcID+"/" || pull["expiresAt"] == "" {
		t.Fatalf("pull %v", pull)
	}
	urls := pull["urls"].([]any)
	if len(urls) != 2 {
		t.Fatalf("urls %v", urls)
	}
	// Every URL downloads by a plain HTTP client and verifies against sha256.
	srv := httptest.NewServer(src.h)
	t.Cleanup(srv.Close)
	stream := make([]byte, 0, len(aTxt)+len(bBin))
	for i, u := range urls {
		art := u.(map[string]any)
		f := files[i].(map[string]any)
		if art["path"] != f["path"] || art["sha256"] != f["sha256"] || art["size"].(float64) != f["size"].(float64) || !strings.HasPrefix(art["url"].(string), "/v1/transfer/"+srcID+"/file?path=") {
			t.Fatalf("artifact %v", art)
		}
		if strings.Contains(art["url"].(string), "sig=") != true {
			t.Fatalf("unsigned url %s", art["url"])
		}
		resp, err := http.Get(srv.URL + art["url"].(string)) //nolint:gosec // a test server
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || "sha256:"+sha(body) != art["sha256"] {
			t.Fatalf("download %s: %d %d bytes", art["path"], resp.StatusCode, len(body))
		}
		stream = append(stream, body...)
	}

	// Push to the target with that manifest.
	begin := mustManifest(t, dst, manifest)
	dstID := begin["txId"].(string)
	if begin["uploadBase"] != "/v1/transfer/"+dstID+"/chunk/" || begin["needsConfirm"] != false || begin["state"] != "receiving" || begin["manifestHash"] != manifest["manifestHash"] {
		t.Fatalf("manifest %v", begin)
	}
	if ex := begin["excluded"].([]any); len(ex) != 0 {
		t.Fatalf("excluded %v", ex)
	}
	if st := statusOf(t, dst, dstID); !equalFloats(missingOf(st), floats([]int{0, 1})) {
		t.Fatalf("missing %v", st["missing"])
	}

	// Upload chunk by chunk: 200 {received}, the same chunk again is skipped
	// and still 200 received, and the store holds it once.
	total := len(stream)
	var received []float64
	for n := range transfer.ChunkCount(int64(total)) {
		part := stream[n*transfer.ChunkSize : min((n+1)*transfer.ChunkSize, total)]
		received = append(received, float64(n))
		pr := putChunk(dst, dstID, n, part, sha(part))
		if pr.Code != http.StatusOK || !equalFloats(receivedOf(t, pr), received) {
			t.Fatalf("put chunk %d: %d %s", n, pr.Code, pr.Body.String())
		}
		pr = putChunk(dst, dstID, n, part, sha(part))
		if pr.Code != http.StatusOK || !equalFloats(receivedOf(t, pr), received) {
			t.Fatalf("second put chunk %d: %d %s", n, pr.Code, pr.Body.String())
		}
	}
	if got := chunkFiles(t, dst); len(got) != 2 {
		t.Fatalf("the chunk store holds %v", got)
	}
	if st := statusOf(t, dst, dstID); len(missingOf(st)) != 0 || st["receivedBytes"].(float64) != float64(total) || st["state"] != "receiving" {
		t.Fatalf("status %v", st)
	}
	// A wrong manifestHash at finalize is a mismatch: -32008.
	if _, e := finalize(t, dst, dstID, "sha256:"+strings.Repeat("0", 64), nil); e == nil || e.Code != wire.CodeTransferFailed || e.Data.Reason != "manifest_hash" {
		t.Fatalf("finalize with another hash: %v", e)
	}
	// Finalize lands under home://inbox/TX.
	fin, e := finalize(t, dst, dstID, begin["manifestHash"].(string), nil)
	if e != nil {
		t.Fatal(e)
	}
	if fin["staged"] != "inbox/"+dstID || fin["files"].(float64) != 2 || fin["bytes"].(float64) != float64(total) || fin["expiresAt"] == "" {
		t.Fatalf("finalize %v", fin)
	}
	if got, err := os.ReadFile(homePath(t, "inbox/"+dstID+"/out/a.txt")); err != nil || string(got) != aTxt {
		t.Fatalf("a.txt: %v %q", err, got)
	}
	if got, err := os.ReadFile(homePath(t, "inbox/"+dstID+"/out/sub/b.bin")); err != nil || !bytes.Equal(got, bBin) {
		t.Fatalf("b.bin: %v %d", err, len(got))
	}
	if runtime.GOOS != "windows" {
		for p, mode := range map[string]os.FileMode{"out/a.txt": 0o644, "out/sub/b.bin": 0o755} {
			if info, err := os.Stat(homePath(t, "inbox/"+dstID+"/"+p)); err != nil || info.Mode().Perm() != mode {
				t.Errorf("%s: %v %v", p, err, info)
			}
		}
	}
	if st := statusOf(t, dst, dstID); st["state"] != "finalized" {
		t.Fatalf("state after finalize %v", st["state"])
	}
	// The audit row: kind transfer, op finalize, outcome ok.
	row := lastAuditRow(t, dst)
	if row.Kind != "transfer" || row.Op != "finalize" || row.Outcome != "ok" || row.Principal != "local" || !strings.Contains(row.Detail, "inbox/"+dstID) || strings.Contains(row.Detail, "hello from the source") {
		t.Fatalf("audit row %+v", row)
	}
	// Finalize again: refused, the inbox is unchanged.
	if _, e := finalize(t, dst, dstID, begin["manifestHash"].(string), nil); e == nil || e.Code != wire.CodeTransferFailed {
		t.Fatalf("finalize twice: %v", e)
	}
	// No more chunks once finalized.
	if pr := putChunk(dst, dstID, 0, stream[:transfer.ChunkSize], sha(stream[:transfer.ChunkSize])); pr.Code != http.StatusGone {
		t.Fatalf("put after finalize: %d", pr.Code)
	}
	// List sees it.
	list, e := ownerRPC(t, dst, "reeve.transfer.list", nil)
	if e != nil {
		t.Fatal(e)
	}
	if l := list["transfers"].([]any); len(l) != 1 || l[0].(map[string]any)["transferId"].(string) != dstID {
		t.Fatalf("list %v", list)
	}
	// The second manifest is the same bytes as one stream.bin: no chunk to
	// upload, and it lands under a dest the policy allows.
	again := mustManifest(t, dst, withChunks(t, stream))
	if st := statusOf(t, dst, again["txId"].(string)); len(missingOf(st)) != 0 {
		t.Fatalf("a second push of the same tree is missing %v", st["missing"])
	}
	if _, e := finalize(t, dst, again["txId"].(string), again["manifestHash"].(string), map[string]any{"dest": "home://jobs/j-8f3/in"}); e != nil {
		t.Fatalf("finalize with dest: %v", e)
	}
	if got, err := os.ReadFile(homePath(t, "jobs/j-8f3/in/stream.bin")); err != nil || string(got) != string(stream) {
		t.Fatalf("dest stream.bin: %v %d bytes", err, len(got))
	}
	// Discard removes the record; the inbox keeps the files.
	if d, e := ownerRPC(t, dst, "reeve.transfer.discard", map[string]any{"txId": dstID}); e != nil || d["transferId"] != dstID {
		t.Fatalf("discard %v %v", d, e)
	}
	if _, e := ownerRPC(t, dst, "reeve.transfer.status", map[string]any{"txId": dstID}); e == nil || e.Data.Reason != "transfer_unknown" {
		t.Fatalf("status after discard: %v", e)
	}
	if _, err := os.Stat(homePath(t, "inbox/"+dstID+"/out/a.txt")); err != nil {
		t.Fatalf("discard removed the inbox files: %v", err)
	}
	if gone, _ := os.ReadDir(filepath.Join(transfer.Dir(dst.home), again["txId"].(string))); len(gone) == 0 {
		t.Fatal("the second transfer is gone")
	}
}

// withChunks is a manifest with its chunk list, as the proxy computes it.
func withChunks(t *testing.T, stream []byte) map[string]any {
	t.Helper()
	m := transfer.Manifest{Files: []wire.ManifestFile{{Path: "stream.bin", Size: int64(len(stream)), SHA256: digestOfBytes(stream), Mode: 0o644}}, ChunkSize: transfer.ChunkSize, TotalBytes: int64(len(stream))}
	for n := range transfer.ChunkCount(int64(len(stream))) {
		part := stream[n*transfer.ChunkSize : min((n+1)*transfer.ChunkSize, len(stream))]
		m.Chunks = append(m.Chunks, wire.Chunk{Index: n, Offset: int64(n) * transfer.ChunkSize, Size: int64(len(part)), SHA256: digestOfBytes(part)})
	}
	return map[string]any{"files": m.Files, "chunks": m.Chunks, "totalBytes": m.TotalBytes, "chunkSize": m.ChunkSize}
}

func digestOfBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func containsString(v any, s string) bool {
	list, _ := v.([]any)
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func lastAuditRow(t *testing.T, x xferSrv) audit.Row {
	t.Helper()
	res, err := audit.Verify(x.home)
	if err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(x.home, "audit", "*.jsonl"))
	var last audit.Row
	for _, f := range files {
		data, _ := os.ReadFile(f)
		for _, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			if err := json.Unmarshal([]byte(line), &last); err != nil {
				t.Fatal(err)
			}
		}
	}
	if res.Rows == 0 {
		t.Fatal("no audit rows")
	}
	return last
}

// A pull serves its files through signed URLs: a file, a chunk and the
// bundle answer with the bytes; a tampered or expired signature is 403
// with the reason, and so is a missing one for a stranger.
func TestTransferPullSignedURLs(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{subject: "stranger"}, nil)
	body := strings.Repeat("0123456789abcdef", 1<<18) // 4 MiB
	writeHome(t, "jobs/t-1/out/a.txt", body, 0o644)
	writeHome(t, "jobs/t-1/out/b.txt", "tail", 0o640)
	out, e := ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"paths": []string{"home://jobs/t-1/out/a.txt", "home://jobs/t-1/out/b.txt"}})
	if e != nil {
		t.Fatal(e)
	}
	id := out["txId"].(string)
	manifest := out["manifest"].(map[string]any)
	// Absolute paths resolve under the home and are spelled home:// in the
	// manifest when cwd is the home.
	if manifest["files"].([]any)[0].(map[string]any)["path"] != "jobs/t-1/out/a.txt" {
		t.Fatalf("manifest %v", manifest)
	}
	if out["state"].(string) != "committed" || out["expiresAt"] == "" || out["downloadBase"] != "/v1/transfer/"+id+"/" {
		t.Fatalf("pull %v", out)
	}
	if urls := out["urls"].([]any); len(urls) != 2 || !strings.HasPrefix(urls[0].(map[string]any)["url"].(string), "/v1/transfer/"+id+"/file?path=jobs%2Ft-1%2Fout%2Fa.txt") {
		t.Fatalf("urls %v", urls)
	}
	now := x.now.Now()
	key := transfer.URLKey(x.key)

	// File: signed, correct.
	filePath := "/v1/transfer/" + id + "/file"
	q := url.Values{"path": []string{"jobs/t-1/out/a.txt"}}
	u := transfer.SignedURL(key, filePath, id, transfer.SubjectFile("jobs/t-1/out/a.txt"), now, q)
	rec := serve(x, http.MethodGet, u)
	if rec.Code != http.StatusOK || rec.Body.String() != body || rec.Header().Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("file: %d %q", rec.Code, rec.Body.String()[:32])
	}
	// Tampered signature.
	bad := transfer.SignedURL(key, filePath, id, transfer.SubjectFile("jobs/t-1/out/a.txt"), now, q)
	rec = serve(x, http.MethodGet, strings.Replace(bad, "sig=", "sig=0", 1))
	if rec.Code != http.StatusForbidden || errorBody(t, rec).Data.Reason != "url_signature" {
		t.Fatalf("tampered: %d %s", rec.Code, rec.Body.String())
	}
	// A signature over another path does not open this one (the subject is signed).
	rec = serve(x, http.MethodGet, transfer.SignedURL(key, filePath, id, transfer.SubjectFile("jobs/t-1/out/b.txt"), now, url.Values{"path": []string{"jobs/t-1/out/b.txt"}}))
	if rec.Code != http.StatusOK || rec.Body.String() != "tail" {
		t.Fatalf("b.txt: %d %q", rec.Code, rec.Body.String())
	}
	rec = serve(x, http.MethodGet, transfer.SignedURL(key, filePath, id, transfer.SubjectFile("jobs/t-1/out/b.txt"), now, q))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a signature for b.txt opened a.txt: %d", rec.Code)
	}
	// Expired.
	past := now.Add(-transfer.URLTTL - time.Minute)
	exp := transfer.Expiry(past)
	rec = serve(x, http.MethodGet, filePath+"?"+url.Values{"path": {"jobs/t-1/out/a.txt"}, "exp": {strconv.FormatInt(exp, 10)}, "sig": {transfer.Sign(key, id, transfer.SubjectFile("jobs/t-1/out/a.txt"), exp)}}.Encode())
	if rec.Code != http.StatusForbidden || errorBody(t, rec).Data.Reason != "url_expired" {
		t.Fatalf("expired: %d %s", rec.Code, rec.Body.String())
	}
	// Missing signature, and the caller is a stranger: 403.
	rec = serve(x, http.MethodGet, filePath+"?path=jobs/t-1/out/a.txt")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unsigned: %d", rec.Code)
	}
	// A path not in the manifest: 404.
	rec = serve(x, http.MethodGet, transfer.SignedURL(key, filePath, id, transfer.SubjectFile("../etc/passwd"), now, url.Values{"path": {"../etc/passwd"}}))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown path: %d %s", rec.Code, rec.Body.String())
	}

	// Chunk 0 is the first 4 MiB, chunk 1 the rest.
	rec = getSigned(x, chunkPath(id, 0), transfer.SubjectChunk(0), transfer.Expiry(now), now)
	if rec.Code != http.StatusOK || rec.Body.Len() != transfer.ChunkSize || !bytes.Equal(rec.Body.Bytes(), []byte(body)) {
		t.Fatalf("chunk 0: %d %d", rec.Code, rec.Body.Len())
	}
	rec = getSigned(x, chunkPath(id, 1), transfer.SubjectChunk(1), transfer.Expiry(now), now)
	if rec.Code != http.StatusOK || rec.Body.String() != "tail" {
		t.Fatalf("chunk 1: %d %q", rec.Code, rec.Body.String())
	}
	rec = getSigned(x, chunkPath(id, 2), transfer.SubjectChunk(2), transfer.Expiry(now), now)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("chunk 2: %d", rec.Code)
	}
	// The bundle is a tar with modes.
	rec = getSigned(x, "/v1/transfer/"+id+"/bundle.tar", transfer.SubjectBundle, transfer.Expiry(now), now)
	if rec.Code != http.StatusOK {
		t.Fatalf("bundle: %d %s", rec.Code, rec.Body.String())
	}
	tr := tar.NewReader(rec.Body)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		b, _ := io.ReadAll(tr)
		if h.Name == "jobs/t-1/out/b.txt" && (string(b) != "tail" || (runtime.GOOS != "windows" && h.Mode != 0o640)) {
			t.Fatalf("bundle entry %+v %q", h, b)
		}
	}
	if strings.Join(names, ",") != "jobs/t-1/out/a.txt,jobs/t-1/out/b.txt" {
		t.Fatalf("bundle %v", names)
	}
	rec = getSigned(x, "/v1/transfer/"+id+"/bundle.tar", transfer.SubjectBundle, transfer.Expiry(now.Add(-transfer.URLTTL-time.Second)), now)
	if rec.Code != http.StatusForbidden || errorBody(t, rec).Data.Reason != "url_expired" {
		t.Fatalf("expired bundle: %d %s", rec.Code, rec.Body.String())
	}
	// The old plural route is gone: 404, no shim, for a download and an
	// upload alike.
	for _, old := range []string{"/v1/transfers/" + id + "/chunks/0", "/v1/transfers/" + id + "/file?path=jobs/t-1/out/a.txt", "/v1/transfers/" + id + "/bundle.tar"} {
		if rec = serve(x, http.MethodGet, old); rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d", old, rec.Code)
		}
	}
	if rec = serve(x, http.MethodPut, "/v1/transfers/"+id+"/chunks/0"); rec.Code != http.StatusNotFound || strings.HasPrefix(rec.Body.String(), "{") {
		t.Errorf("the old upload route answered: %d %s", rec.Code, rec.Body.String())
	}
}

func serve(x xferSrv, method, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	x.h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

// served is a GET of target with the headers set, through the network
// face: a Range request is one with Range among them.
func served(x xferSrv, target string, header map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	x.h.ServeHTTP(rec, req)
	return rec
}

// signedFileURL is the signed download of one file of a pull, as the
// pull answers it.
func signedFileURL(x xferSrv, id, manifestPath string) string {
	return transfer.SignedURL(transfer.URLKey(x.key), "/v1/transfer/"+id+"/file", id, transfer.SubjectFile(manifestPath), x.now.Now(), url.Values{"path": {manifestPath}})
}

// manifestPaths lists the paths of a pull's manifest, in its order.
func manifestPaths(out map[string]any) []string {
	var names []string
	for _, f := range out["manifest"].(map[string]any)["files"].([]any) {
		names = append(names, f.(map[string]any)["path"].(string))
	}
	return names
}

// pullPaths is a pull by paths under cwd.
func pullPaths(t *testing.T, x xferSrv, cwd string, paths ...string) (map[string]any, *wire.Error) {
	t.Helper()
	return ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"cwd": cwd, "paths": paths})
}

// A pull by paths serves a snapshot: the store copies the files while it
// hashes them, so a download answers the manifest's bytes whatever the
// sources do afterwards. The record on disk says snapshot, and the pull
// lives policy.transfer.pullTTL, a day by default.
func TestTransferPullByPathsServesTheSnapshot(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	writeHome(t, "jobs/t-1/out/a.txt", "alpha\n", 0o644)
	writeHome(t, "jobs/t-1/out/b.txt", "beta\n", 0o640)
	out, e := ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"paths": []string{"home://jobs/t-1/out/a.txt", "home://jobs/t-1/out/b.txt"}})
	if e != nil {
		t.Fatal(e)
	}
	if out["snapshot"] != true {
		t.Fatalf("the pull is no snapshot: %v", out["snapshot"])
	}
	id := out["txId"].(string)
	expiresAt, err := time.Parse(time.RFC3339, out["expiresAt"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if d := expiresAt.Sub(x.now.Now().Add(24 * time.Hour)); d > time.Minute || d < -time.Minute {
		t.Fatalf("expiresAt %v is not a day from now", expiresAt)
	}
	raw, err := os.ReadFile(filepath.Join(transfer.Dir(x.home), id, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec transfer.Record
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	if !rec.Snapshot || rec.Direction != transfer.DirectionPull {
		t.Fatalf("record %+v", rec)
	}
	// One source changes after the pull: its download still answers the
	// bytes the manifest describes, and so does the other's.
	writeHome(t, "jobs/t-1/out/a.txt", "changed after the pull\n", 0o644)
	for path, want := range map[string]string{"jobs/t-1/out/a.txt": "alpha\n", "jobs/t-1/out/b.txt": "beta\n"} {
		rec := served(x, signedFileURL(x, id, path), nil)
		if rec.Code != http.StatusOK || rec.Body.String() != want {
			t.Errorf("%s after its source changed: %d %q", path, rec.Code, rec.Body.String())
		}
	}
}

// A glob among paths is expanded under cwd: every file it names, in
// lexical order, a directory skipped however its name matches and a
// secret-looking name skipped as a pull by job leaves it. A glob is
// relative to cwd: an absolute one is refused. A glob naming more files
// than policy.transfer.maxFiles is refused by the rule, audited.
func TestTransferPullByPathsExpandsGlobs(t *testing.T) {
	write := func() {
		writeHome(t, "jobs/t-1/out/b.txt", "beta", 0o644)
		writeHome(t, "jobs/t-1/out/a.txt", "alpha", 0o644)
		writeHome(t, "jobs/t-1/out/c.log", "gamma", 0o644)
		writeHome(t, "jobs/t-1/out/dir.txt/inner", "nested", 0o644)
		writeHome(t, "jobs/t-1/out/.env", "TOKEN=secret\n", 0o600)
	}
	x := newXferSrv(t, surfaceResolver{}, nil)
	write()
	out, e := pullPaths(t, x, "home://jobs/t-1/out", "*.txt")
	if e != nil {
		t.Fatal(e)
	}
	if got := manifestPaths(out); strings.Join(got, ",") != "a.txt,b.txt" {
		t.Fatalf("*.txt: %v", got)
	}
	out, e = pullPaths(t, x, "home://jobs/t-1/out", "**")
	if e != nil {
		t.Fatal(e)
	}
	if got := manifestPaths(out); strings.Join(got, ",") != "a.txt,b.txt,c.log,dir.txt/inner" {
		t.Fatalf("** (a secret left out, a directory skipped): %v", got)
	}
	// A glob naming only secrets names nothing.
	if _, e := pullPaths(t, x, "home://jobs/t-1/out", ".*"); e == nil || e.Code != wire.CodeInvalidParams || e.Data.Reason != "paths" {
		t.Fatalf("a glob naming a secret only: %v", e)
	}
	// A glob is not absolute: it names files under cwd.
	for _, p := range []string{"home://jobs/*.txt", "~/*.txt", "/tmp/*.txt"} {
		if _, e := pullPaths(t, x, "home://jobs/t-1/out", p); e == nil || e.Code != wire.CodeInvalidParams || e.Data.Reason != "paths" || e.Message != fmt.Sprintf("a glob is relative to cwd: %q", p) {
			t.Errorf("%s: %v", p, e)
		}
	}
	// Over policy.transfer.maxFiles: refused by the rule before anything
	// is stored, and audited; a glob at the limit goes through.
	limited := newXferSrv(t, surfaceResolver{}, func(c *config.Config) { c.Policy.Transfer.MaxFiles = 1 })
	write()
	_, e = pullPaths(t, limited, "home://jobs/t-1/out", "*.txt")
	if e == nil || e.Code != wire.CodePolicyDenied || e.Data.Rule != "transfer.maxFiles" || !strings.Contains(e.Data.Detail, "narrow it or raise the limit") || !strings.Contains(e.Data.Detail, "*.txt") {
		t.Fatalf("a glob over the limit: %v", e)
	}
	if row := lastAuditRow(t, limited); row.Kind != "transfer" || row.Op != "pull" || row.Outcome != "refused" || row.Rule != "transfer.maxFiles" {
		t.Fatalf("audit %+v", row)
	}
	if out, e = pullPaths(t, limited, "home://jobs/t-1/out", "*.log"); e != nil || strings.Join(manifestPaths(out), ",") != "c.log" {
		t.Fatalf("a glob at the limit: %v %v", out, e)
	}
}

// A glob walks only the directory its literal prefix names (the walk of
// `**` is cwd's whole tree), names what MatchGlob names whoever else lies
// under cwd, cannot climb out of cwd, and a walk that outlives
// globWalkDeadline is refused by name, so a glob over a home directory
// cannot hold the call for as long as the disk takes.
func TestTransferPullGlobWalksItsPrefixAndIsBounded(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	writeHome(t, "jobs/t-1/out/a.txt", "alpha", 0o644)
	writeHome(t, "jobs/t-1/out/sub/x.txt", "x", 0o644)
	writeHome(t, "jobs/t-1/out/sub/deep/y.txt", "y", 0o644)
	writeHome(t, "jobs/t-1/out/other/z.txt", "z", 0o644)
	out, e := pullPaths(t, x, "home://jobs/t-1/out", "sub/*.txt")
	if e != nil {
		t.Fatal(e)
	}
	if got := manifestPaths(out); strings.Join(got, ",") != "sub/x.txt" {
		t.Fatalf("sub/*.txt: %v", got)
	}
	for _, p := range []string{"../*.txt", "sub/../../**", "./../*.txt"} {
		if _, e := pullPaths(t, x, "home://jobs/t-1/out", p); e == nil || e.Code != wire.CodeInvalidParams || e.Data.Reason != "paths" || !strings.Contains(e.Message, "relative to cwd") {
			t.Errorf("%s: %v, want a glob relative to cwd", p, e)
		}
	}
	defer func(d time.Duration) { globWalkDeadline = d }(globWalkDeadline)
	globWalkDeadline = -time.Second
	if _, e := pullPaths(t, x, "home://jobs/t-1/out", "*.txt"); e == nil || e.Code != wire.CodeInvalidParams || e.Data.Reason != "paths" || !strings.Contains(e.Message, "narrower cwd") {
		t.Fatalf("a walk past the deadline: %v", e)
	}
}

// A pull of an ended job's artifacts reads them in place (immutable by
// contract, PROTOCOL 8.5): no copy. A running job's are copied as they
// are hashed, so a download answers the bytes as they were at the pull
// whatever the job writes afterwards.
func TestTransferPullByAJobsArtifactsIsInPlaceOnceEnded(t *testing.T) {
	pull := func(t *testing.T, x xferSrv, state string) map[string]any {
		t.Helper()
		writeArtifact(t, x.home, "j-1/out/a.txt", "alpha", 0o644)
		if err := x.s.opt.Jobs.PutJob(wire.Job{JobID: "j-1", Op: "exec", State: state, Principal: "local"}); err != nil {
			t.Fatal(err)
		}
		out, e := ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"jobId": "j-1", "glob": "**"})
		if e != nil {
			t.Fatal(e)
		}
		return out
	}
	for _, state := range []string{wire.JobCompleted, wire.JobFailed, wire.JobCanceled, wire.JobRejected} {
		if out := pull(t, newXferSrv(t, surfaceResolver{}, nil), state); out["snapshot"] != false {
			t.Errorf("a %s job's artifacts are pulled as a snapshot: %v", state, out["snapshot"])
		}
	}
	x := newXferSrv(t, surfaceResolver{}, nil)
	out := pull(t, x, wire.JobWorking)
	if out["snapshot"] != true {
		t.Fatalf("a working job's artifacts are not a snapshot: %v", out["snapshot"])
	}
	writeArtifact(t, x.home, "j-1/out/a.txt", "replaced while the job runs", 0o644)
	if rec := served(x, signedFileURL(x, out["txId"].(string), "out/a.txt"), nil); rec.Code != http.StatusOK || rec.Body.String() != "alpha" {
		t.Fatalf("after the artifact changed: %d %q", rec.Code, rec.Body.String())
	}
}

// A snapshot lives policy.transfer.pullTTL: the pull's expiresAt is a TTL
// from now, and the status reads expired once it passed.
func TestTransferPullTakesItsTTLFromConfig(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, func(c *config.Config) { c.Policy.Transfer.PullTTL = config.Duration(time.Hour) })
	writeHome(t, "jobs/t-1/out/a.txt", "alpha", 0o644)
	out, e := ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"paths": []string{"home://jobs/t-1/out/a.txt"}})
	if e != nil {
		t.Fatal(e)
	}
	expiresAt, err := time.Parse(time.RFC3339, out["expiresAt"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if d := expiresAt.Sub(x.now.Now().Add(time.Hour)); d > time.Minute || d < -time.Minute {
		t.Fatalf("expiresAt %v is not an hour from now", expiresAt)
	}
	x.now.Advance(2 * time.Hour)
	if st := statusOf(t, x, out["txId"].(string)); st["state"] != "expired" {
		t.Fatalf("state two hours on: %v", st["state"])
	}
}

// A pull's signed file URL serves HTTP Range requests (RFC 9110) through
// http.ServeContent: Accept-Ranges, an ETag of the file's sha256, a 206
// with Content-Range for a range and a 416 for one past the end, If-Range
// checked against the ETag, and no Last-Modified (the bytes are the
// manifest's, whatever a file's modtime says). The in-place pull and the
// snapshot answer alike. A push's file spans chunks and is streamed as
// before: no ranges and no ETag, and a Range request gets the whole body.
func TestTransferFileServesRanges(t *testing.T) {
	body := "0123456789abcdefghijklmnopqrstuvwxyz"
	size := len(body)
	pulls := []struct {
		name string
		open func(t *testing.T) (xferSrv, map[string]any)
	}{
		{"in place", func(t *testing.T) (xferSrv, map[string]any) {
			x := newXferSrv(t, surfaceResolver{}, nil)
			writeArtifact(t, x.home, "j-1/out/a.txt", body, 0o644)
			if err := x.s.opt.Jobs.PutJob(wire.Job{JobID: "j-1", Op: "exec", State: wire.JobCompleted, Principal: "local"}); err != nil {
				t.Fatal(err)
			}
			out, e := ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"jobId": "j-1", "glob": "**"})
			if e != nil {
				t.Fatal(e)
			}
			return x, out
		}},
		{"snapshot", func(t *testing.T) (xferSrv, map[string]any) {
			x := newXferSrv(t, surfaceResolver{}, nil)
			writeHome(t, "jobs/t-1/out/a.txt", body, 0o644)
			out, e := ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"paths": []string{"home://jobs/t-1/out/a.txt"}})
			if e != nil {
				t.Fatal(e)
			}
			return x, out
		}},
	}
	for _, tc := range pulls {
		t.Run(tc.name, func(t *testing.T) {
			x, out := tc.open(t)
			id := out["txId"].(string)
			files := out["manifest"].(map[string]any)["files"].([]any)
			sum := files[0].(map[string]any)["sha256"].(string)
			etag := `"` + strings.TrimPrefix(sum, "sha256:") + `"`
			if sum != digestOfBytes([]byte(body)) {
				t.Fatalf("sha256 %s", sum)
			}
			u := signedFileURL(x, id, files[0].(map[string]any)["path"].(string))
			rec := served(x, u, nil)
			if rec.Code != http.StatusOK || rec.Body.String() != body || rec.Header().Get("Accept-Ranges") != "bytes" || rec.Header().Get("ETag") != etag || rec.Header().Get("Content-Type") != "application/octet-stream" || rec.Header().Get("Last-Modified") != "" {
				t.Fatalf("plain GET: %d %v %q", rec.Code, rec.Header(), rec.Body.String())
			}
			rec = served(x, u, map[string]string{"Range": "bytes=2-5"})
			if rec.Code != http.StatusPartialContent || rec.Header().Get("Content-Range") != fmt.Sprintf("bytes 2-5/%d", size) || rec.Body.String() != body[2:6] {
				t.Fatalf("bytes=2-5: %d %v %q", rec.Code, rec.Header(), rec.Body.String())
			}
			rec = served(x, u, map[string]string{"Range": "bytes=-3"})
			if rec.Code != http.StatusPartialContent || rec.Header().Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", size-3, size-1, size) || rec.Body.String() != body[size-3:] {
				t.Fatalf("bytes=-3: %d %v %q", rec.Code, rec.Header(), rec.Body.String())
			}
			rec = served(x, u, map[string]string{"Range": "bytes=999999-"})
			if rec.Code != http.StatusRequestedRangeNotSatisfiable || rec.Header().Get("Content-Range") != fmt.Sprintf("bytes */%d", size) {
				t.Fatalf("bytes=999999-: %d %v", rec.Code, rec.Header())
			}
			rec = served(x, u, map[string]string{"If-Range": etag, "Range": "bytes=2-5"})
			if rec.Code != http.StatusPartialContent || rec.Body.String() != body[2:6] {
				t.Fatalf("If-Range with the ETag: %d %q", rec.Code, rec.Body.String())
			}
			rec = served(x, u, map[string]string{"If-Range": `"0000000000000000000000000000000000000000000000000000000000000000"`, "Range": "bytes=2-5"})
			if rec.Code != http.StatusOK || rec.Body.String() != body {
				t.Fatalf("If-Range with another ETag: %d %q", rec.Code, rec.Body.String())
			}
		})
	}
	// A push's record: its file spans chunks, so it streams as before,
	// and a finalized push still answers.
	x := newXferSrv(t, surfaceResolver{}, nil)
	begin := mustManifest(t, x, withChunks(t, []byte(body)))
	id := begin["txId"].(string)
	if rec := putChunk(x, id, 0, []byte(body), sha([]byte(body))); rec.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
	if _, e := finalize(t, x, id, begin["manifestHash"].(string), nil); e != nil {
		t.Fatal(e)
	}
	u := signedFileURL(x, id, "stream.bin")
	rec := served(x, u, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != body || rec.Header().Get("Accept-Ranges") != "" || rec.Header().Get("ETag") != "" || rec.Header().Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("a push's file: %d %v %q", rec.Code, rec.Header(), rec.Body.String())
	}
	if rec = served(x, u, map[string]string{"Range": "bytes=2-5"}); rec.Code != http.StatusOK || rec.Body.String() != body {
		t.Fatalf("a push's file with a Range: %d %q", rec.Code, rec.Body.String())
	}
}

// A manifest that needs a confirmation is stored confirming and accepts
// nothing until the hash the server answered comes back; the confirmation
// is what moves it to receiving.
func TestTransferManifestNeedsConfirm(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	m := transfer.Manifest{
		Files: []wire.ManifestFile{{Path: "a.txt", Size: 1, SHA256: digestOfBytes([]byte("a")), Mode: 0o644}}, TotalBytes: 1, ChunkSize: transfer.ChunkSize,
		Excluded: []wire.Excluded{{Path: ".env.local", Reason: "secret-pattern"}},
	}
	out := mustManifest(t, x, m)
	id := out["txId"].(string)
	if out["needsConfirm"] != true || out["state"] != "confirming" {
		t.Fatalf("manifest %v", out)
	}
	if rec := putChunk(x, id, 0, []byte("a"), sha([]byte("a"))); rec.Code != http.StatusConflict || errorBody(t, rec).Data.Reason != "tx_state" {
		t.Fatalf("upload before the confirmation: %d %s", rec.Code, rec.Body.String())
	}
	if _, e := ownerRPC(t, x, "reeve.transfer.manifest", map[string]any{"txId": id, "manifestHash": "sha256:" + strings.Repeat("0", 64)}); e == nil || e.Code != wire.CodeInvalidParams {
		t.Fatalf("a wrong hash confirmed: %v", e)
	}
	confirmed, e := ownerRPC(t, x, "reeve.transfer.manifest", map[string]any{"txId": id, "manifestHash": out["manifestHash"]})
	if e != nil || confirmed["state"] != "receiving" || confirmed["needsConfirm"] != false {
		t.Fatalf("confirm %v %v", confirmed, e)
	}
	if rec := putChunk(x, id, 0, []byte("a"), sha([]byte("a"))); rec.Code != http.StatusOK {
		t.Fatalf("upload after the confirmation: %d %s", rec.Code, rec.Body.String())
	}
	// Over confirmBytes (50 MiB by default) asks too: two files of 26 MiB,
	// each under maxFileBytes.
	big := transfer.Manifest{Files: []wire.ManifestFile{
		{Path: "big-1.bin", Size: 26 << 20, SHA256: digestOfBytes([]byte("b")), Mode: 0o644},
		{Path: "big-2.bin", Size: 26 << 20, SHA256: digestOfBytes([]byte("c")), Mode: 0o644},
	}, TotalBytes: 52 << 20, ChunkSize: transfer.ChunkSize}
	if out := mustManifest(t, x, big); out["needsConfirm"] != true {
		t.Fatalf("52 MiB needs no confirmation: %v", out)
	}
	// An hour in confirming expires like receiving.
	x.now.Advance(transfer.ReceivingTTL + time.Minute)
	if st := statusOf(t, x, out["txId"].(string)); st["state"] != "expired" {
		t.Fatalf("state %v", st["state"])
	}
}

// A finalize that finds a mismatch answers -32008 and discards the staging
// directory whole: no record, no stage, and nothing under the inbox.
func TestTransferFinalizeMismatchDiscardsWhole(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	m := transfer.Manifest{Files: []wire.ManifestFile{{Path: "a.txt", Size: 4, SHA256: digestOfBytes([]byte("xxxx")), Mode: 0o644}}, TotalBytes: 4, ChunkSize: transfer.ChunkSize}
	out := mustManifest(t, x, m)
	id := out["txId"].(string)
	if rec := putChunk(x, id, 0, []byte("xxxx"), sha([]byte("xxxx"))); rec.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(transfer.Dir(x.home), id)); err != nil {
		t.Fatal(err)
	}
	// A missing chunk is a mismatch too: the transfer goes.
	m2 := transfer.Manifest{Files: []wire.ManifestFile{{Path: "a.txt", Size: 4, SHA256: digestOfBytes([]byte("xxxx")), Mode: 0o644}}, TotalBytes: 4, ChunkSize: transfer.ChunkSize}
	out2 := mustManifest(t, x, m2)
	if _, e := finalize(t, x, out2["txId"].(string), out2["manifestHash"].(string), nil); e == nil || e.Code != wire.CodeTransferFailed || e.Data.Reason != "chunk_missing" {
		t.Fatalf("finalize without the chunk: %v", e)
	}
	if _, err := os.Stat(filepath.Join(transfer.Dir(x.home), out2["txId"].(string))); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the record of a failed finalize survived")
	}
	// Tamper with the stored chunk: the finalize refuses, and the staging
	// directory with the record is gone, the inbox untouched.
	chunk := filepath.Join(transfer.Dir(x.home), "chunks", sha([]byte("xxxx")))
	if err := os.WriteFile(chunk, []byte("yyyy"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, e := finalize(t, x, id, out["manifestHash"].(string), nil); e == nil || e.Code != wire.CodeTransferFailed || e.Data.Reason != "chunk_hash" {
		t.Fatalf("finalize over a tampered chunk: %v", e)
	}
	if _, err := os.Stat(filepath.Join(transfer.Dir(x.home), id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the staging directory survived a mismatch")
	}
	if _, e := ownerRPC(t, x, "reeve.transfer.status", map[string]any{"txId": id}); e == nil || e.Data.Reason != "transfer_unknown" {
		t.Fatalf("status after a mismatch: %v", e)
	}
	if _, err := os.Stat(homePath(t, "inbox/"+id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("something landed under the inbox")
	}
	if row := lastAuditRow(t, x); row.Op != "finalize" || row.Outcome != "refused" || row.Rule != "chunk_hash" {
		t.Fatalf("audit %+v", row)
	}
	// The corrupt chunk left the shared store with the transfer.
	if got := chunkFiles(t, x); len(got) != 0 {
		t.Fatalf("the chunk store still holds %v", got)
	}
}

// A pull by job and glob: the artifacts of the job's working directory the
// glob names, sensitive ones left out, under home://jobs/JOB/.
func TestTransferPullByJobGlob(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	writeArtifact(t, x.home, "j-1/out/a.txt", "alpha", 0o644)
	writeArtifact(t, x.home, "j-1/out/deep/b.bin", "beta", 0o644)
	writeArtifact(t, x.home, "j-1/out/.env", "s", 0o600)
	writeArtifact(t, x.home, "j-1/out/c.log", "gamma", 0o644)
	// A job that ended: its artifacts are read in place.
	if err := x.s.opt.Jobs.PutJob(wire.Job{JobID: "j-1", Op: "exec", State: wire.JobCompleted, Principal: "local"}); err != nil {
		t.Fatal(err)
	}
	if _, e := ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"jobId": "j-404", "glob": "**/*"}); e == nil || e.Code != wire.CodeInvalidParams {
		t.Fatalf("an unknown job pulled: %v", e)
	}
	out, e := ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"jobId": "j-1", "glob": "**/*.txt"})
	if e != nil {
		t.Fatal(e)
	}
	manifest := out["manifest"].(map[string]any)
	files := manifest["files"].([]any)
	if len(files) != 1 || files[0].(map[string]any)["path"] != "out/a.txt" {
		t.Fatalf("glob *.txt: %v", files)
	}
	out, e = ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"jobId": "j-1", "glob": "**/*"})
	if e != nil {
		t.Fatal(e)
	}
	files = out["manifest"].(map[string]any)["files"].([]any)
	var names []string
	for _, f := range files {
		names = append(names, f.(map[string]any)["path"].(string))
	}
	if strings.Join(names, ",") != "out/a.txt,out/c.log,out/deep/b.bin" {
		t.Fatalf("glob *: %v", names)
	}
	// A job id that climbs is not a job.
	if _, e := ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"jobId": "../../x", "glob": "*"}); e == nil || e.Code != wire.CodeInvalidParams {
		t.Fatalf("a climbing job id: %v", e)
	}
	writeHome(t, "jobs/j-1/out/a.txt", "alpha", 0o644)
	// pull.begin is the same method with paths and cwd.
	if out, e := ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"paths": []string{"home://jobs/j-1/out/a.txt"}}); e != nil || out["txId"] == "" {
		t.Fatalf("pull.begin: %v %v", out, e)
	}
}

// A sensitive path refuses the begin naming it, on both sides, and
// nothing is stored.
func TestTransferRefusesSensitiveAndOutsideRoots(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	writeHome(t, "jobs/t-1/out/.env.local", "X=1", 0o600)
	writeHome(t, "jobs/t-1/out/keys/server.pem", "pem", 0o600)
	writeHome(t, "jobs/t-1/out/ok.txt", "ok", 0o600)
	writeHome(t, "private/secret.txt", "s", 0o600)
	writeHome(t, "jobs/t-1/out/linked.txt", "l", 0o600)
	if err := os.Symlink(homePath(t, "private/secret.txt"), homePath(t, "jobs/t-1/out/escape.txt")); err == nil {
		defer os.Remove(homePath(t, "jobs/t-1/out/escape.txt")) //nolint:errcheck // best effort
	}
	for _, p := range []string{"jobs/t-1/out/.env.local", "jobs/t-1/out/keys/server.pem"} {
		_, e := ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"paths": []string{p}})
		if e == nil || e.Data.Rule != "transfer.sensitive" {
			t.Errorf("%s: %v", p, e)
		} else if !strings.Contains(e.Data.Detail, p) {
			t.Errorf("%s: not named: %q", p, e.Data.Detail)
		}
	}
	// A path that cannot be spelled is invalid, not a policy matter.
	if _, e := ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"paths": []string{"jobs/t-1/out/ok.txt\x00"}}); e == nil || e.Code != wire.CodeInvalidParams {
		t.Errorf("NUL path: %v", e)
	}
	// Outside the allowed roots: by name, by traversal and through a symlink,
	// each refusal saying which path and how, never the rule's name twice.
	for _, p := range []string{"home://private/secret.txt", "home://jobs/t-1/out/../../private/secret.txt", "home://jobs/t-1/out/escape.txt", "home://jobs/t-1/out/../../../etc/passwd"} {
		_, e := ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"paths": []string{p}})
		if e == nil || e.Code != wire.CodePolicyDenied || e.Data.Rule != "repos.allow" {
			t.Errorf("%s: %v", p, e)
			continue
		}
		if e.Data.Detail == "" || e.Data.Detail == e.Message || !strings.Contains(e.Data.Detail, p) {
			t.Errorf("%s: the detail names neither the path nor how it left: %q", p, e.Data.Detail)
		}
	}
	if entries, _ := os.ReadDir(transfer.Dir(x.home)); len(entries) != 0 {
		t.Fatalf("a refused pull stored %v", entries)
	}
	row := lastAuditRow(t, x)
	if row.Kind != "transfer" || row.Op != "pull" || row.Outcome != "refused" {
		t.Fatalf("audit %+v", row)
	}
	// A push manifest with a sensitive path or one that escapes the root.
	m := transfer.Manifest{Files: []wire.ManifestFile{{Path: "config/.env", Size: 1, SHA256: "sha256:" + strings.Repeat("a", 64)}}, ChunkSize: transfer.ChunkSize}
	_, e := manifestFor(t, x, m)
	if e == nil || e.Data.Rule != "transfer.sensitive" || !strings.Contains(e.Data.Detail, "config/.env") {
		t.Fatalf("sensitive push: %v", e)
	}
	m = transfer.Manifest{Files: []wire.ManifestFile{{Path: "../x", Size: 1, SHA256: "sha256:" + strings.Repeat("a", 64)}}, ChunkSize: transfer.ChunkSize}
	_, e = manifestFor(t, x, m)
	if e == nil || e.Code != wire.CodeInvalidParams {
		t.Fatalf("escaping push: %v", e)
	}
	if entries, _ := os.ReadDir(transfer.Dir(x.home)); len(entries) != 0 {
		t.Fatalf("a refused push stored %v", entries)
	}
}

// The limits refuse the 51st MiB on both sides.
func TestTransferLimits(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	big := homePath(t, "jobs/t-1/out/big.bin")
	if err := os.MkdirAll(filepath.Dir(big), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(51 << 20); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if err := os.Chmod(big, 0o644); err != nil {
		t.Fatal(err)
	}
	_, e := ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"paths": []string{"home://jobs/t-1/out/big.bin"}})
	if e == nil || e.Data.Rule != "transfer.maxFileBytes" {
		t.Fatalf("51 MiB pull: %v", e)
	}
	m := transfer.Manifest{Files: []wire.ManifestFile{{Path: "big.bin", Size: 51 << 20, SHA256: "sha256:" + strings.Repeat("a", 64)}}, ChunkSize: transfer.ChunkSize}
	_, e = manifestFor(t, x, m)
	if e == nil || e.Data.Rule != "transfer.maxFileBytes" {
		t.Fatalf("51 MiB push: %v", e)
	}
	// The chunk endpoint caps the body at chunkSize plus slack.
	m = transfer.Manifest{Files: []wire.ManifestFile{{Path: "big.bin", Size: 50 << 20, SHA256: "sha256:" + strings.Repeat("a", 64)}}, ChunkSize: transfer.ChunkSize}
	out, e := manifestFor(t, x, m)
	if e != nil {
		t.Fatal(e)
	}
	id := out["txId"].(string)
	rec := putChunk(x, id, 0, make([]byte, transfer.ChunkSize+(1<<20)), strings.Repeat("a", 64))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized chunk: %d %s", rec.Code, rec.Body.String())
	}
	// A declared digest that is not the body's: 409 chunk_hash, nothing stored.
	rec = putChunk(x, id, 0, make([]byte, transfer.ChunkSize), strings.Repeat("a", 64))
	if rec.Code != http.StatusConflict || errorBody(t, rec).Data.Reason != "chunk_hash" {
		t.Fatalf("bad digest: %d %s", rec.Code, rec.Body.String())
	}
	st := statusOf(t, x, id)
	if st["receivedBytes"].(float64) != 0 {
		t.Fatalf("a refused chunk was counted: %v", st)
	}
	// The good one lands, then the same index with other bytes is refused
	// and the stored chunk is still the good one.
	good := make([]byte, transfer.ChunkSize)
	if rec := putChunk(x, id, 0, good, sha(good)); rec.Code != http.StatusOK || !equalFloats(receivedOf(t, rec), []float64{0}) {
		t.Fatalf("good chunk: %d %s", rec.Code, rec.Body.String())
	}
	other := bytes.Repeat([]byte{7}, transfer.ChunkSize)
	if rec := putChunk(x, id, 0, other, sha(other)); rec.Code != http.StatusConflict || errorBody(t, rec).Data.Reason != "chunk_hash" {
		t.Fatalf("re-upload: %d %s", rec.Code, rec.Body.String())
	}
	stored, _ := os.ReadFile(filepath.Join(transfer.Dir(x.home), "chunks", sha(good)))
	if !bytes.Equal(stored, good) {
		t.Fatal("the stored chunk changed")
	}
}

// The surface gate: a transfer-only pairing may push but not exec; an
// exec-only one may not push, upload or read; the owner may do both.
func TestTransferSurfaceGate(t *testing.T) {
	transferOnly := newXferSrv(t, surfaceResolver{subject: "pair:transfer", surfaces: []string{"transfer"}}, nil)
	execOnly := newXferSrv(t, surfaceResolver{subject: "pair:exec", surfaces: []string{"exec"}}, nil)
	m := transfer.Manifest{Files: []wire.ManifestFile{{Path: "a.txt", Size: 1, SHA256: "sha256:" + sha([]byte("a")), Mode: 0o644}}, TotalBytes: 1, ChunkSize: transfer.ChunkSize}
	begin := func(x xferSrv) map[string]any {
		out, e := pairedRPC(t, x, "reeve.transfer.manifest", map[string]any{"manifest": m})
		if e != nil {
			t.Fatalf("manifest: %v", e)
		}
		return out
	}
	// Transfer-only: push.begin passes, exec.prepare is refused.
	id := begin(transferOnly)["txId"].(string)
	_, e := pairedRPC(t, transferOnly, "reeve.exec.prepare", map[string]any{"cmd": "go version", "cwd": "home://jobs/t-1"})
	if e == nil || e.Code != wire.CodePolicyDenied || e.Data.Reason != "surface.exec" {
		t.Fatalf("transfer-only exec: %v", e)
	}
	// A paired principal finalizes only under its repos.allow: outside is refused by the policy.
	if _, e := pairedRPC(t, transferOnly, "reeve.transfer.finalize", map[string]any{"txId": id, "manifestHash": begin(transferOnly)["manifestHash"], "dest": "home://private"}); e == nil || e.Data.Rule != "repos.allow" {
		t.Fatalf("finalize outside roots: %v", e)
	}
	if row := lastAuditRow(t, transferOnly); row.Outcome != "refused" || row.Principal != "pair:transfer" {
		t.Fatalf("audit %+v", row)
	}
	// Transfer-only: it uploads and finalizes its own push into the inbox,
	// which is the daemon's own area: no destination rule applies.
	if rec := putChunkOn(transferOnly.h, id, 0, []byte("a"), sha([]byte("a"))); rec.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
	if out, e := pairedRPC(t, transferOnly, "reeve.transfer.finalize", map[string]any{"txId": id, "manifestHash": begin(transferOnly)["manifestHash"]}); e != nil || out["state"] != "finalized" || out["staged"] != "inbox/"+id {
		t.Fatalf("finalize: %v %v", out, e)
	}
	// Exec-only: every transfer method is refused with the surface rule.
	for _, method := range transferMethods {
		params := map[string]any{"txId": id, "transferId": id, "manifestHash": begin(transferOnly)["manifestHash"], "manifest": m, "paths": []string{"x"}, "dest": "home://jobs/t-1/in"}
		_, e := pairedRPC(t, execOnly, method, params)
		if e == nil || e.Code != wire.CodePolicyDenied || e.Data.Rule != "surface.transfer" {
			t.Errorf("%s by an exec-only principal: %v", method, e)
		}
	}
	if rec := putChunkOn(execOnly.h, id, 0, []byte("a"), sha([]byte("a"))); rec.Code != http.StatusForbidden {
		t.Errorf("chunk upload by an exec-only principal: %d %s", rec.Code, rec.Body.String())
	}
	// Another paired principal with the transfer surface cannot read the
	// first one's transfer: same store, another subject.
	other := newXferSrv(t, surfaceResolver{subject: "pair:other", surfaces: []string{"transfer"}}, nil)
	other.s.opt.Home = transferOnly.home
	if rec := serve(other, http.MethodGet, "/v1/transfer/"+id+"/file?path=a.txt"); rec.Code != http.StatusForbidden {
		t.Errorf("another principal read a.txt: %d %s", rec.Code, rec.Body.String())
	}
	if _, e := pairedRPC(t, other, "reeve.transfer.status", map[string]any{"txId": id}); e == nil || e.Data.Rule != "transfer.principal" {
		t.Errorf("another principal read the record: %v", e)
	}
	// But a signed URL hands the bytes to anyone who holds it.
	if rec := serve(other, http.MethodGet, transfer.SignedURL(transfer.URLKey(other.key), "/v1/transfer/"+id+"/file", id, transfer.SubjectFile("a.txt"), other.now.Now(), url.Values{"path": {"a.txt"}})); rec.Code != http.StatusOK || rec.Body.String() != "a" {
		t.Errorf("signed read by a stranger: %d %q", rec.Code, rec.Body.String())
	}
	// The owner: both.
	if _, e := ownerRPC(t, transferOnly, "reeve.exec.prepare", map[string]any{"cmd": "go version", "cwd": "home://jobs/t-1"}); e != nil {
		t.Fatal(e)
	}
}

// Retention: an expired receiving transfer is removed by the next sweep,
// and a begin sweeps first.
func TestTransferRetentionSweep(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	m := transfer.Manifest{Files: []wire.ManifestFile{{Path: "a.txt", Size: 1, SHA256: "sha256:" + sha([]byte("a")), Mode: 0o644}}, TotalBytes: 1, ChunkSize: transfer.ChunkSize}
	out, e := manifestFor(t, x, m)
	if e != nil {
		t.Fatal(e)
	}
	id := out["txId"].(string)
	if _, err := os.Stat(filepath.Join(transfer.Dir(x.home), id)); err != nil {
		t.Fatal(err)
	}
	x.now.Advance(transfer.ReceivingTTL + time.Minute)
	st, e := ownerRPC(t, x, "reeve.transfer.status", map[string]any{"txId": id})
	if e != nil || st["state"] != "expired" {
		t.Fatalf("status after an hour: %v %v", st, e)
	}
	if rec := putChunk(x, id, 0, []byte("a"), sha([]byte("a"))); rec.Code != http.StatusGone {
		t.Fatalf("upload to an expired transfer: %d", rec.Code)
	}
	// The next begin sweeps it away.
	out2, e := manifestFor(t, x, m)
	if e != nil {
		t.Fatal(e)
	}
	if _, err := os.Stat(filepath.Join(transfer.Dir(x.home), id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the expired transfer survived the sweep")
	}
	// The new one is still there and survives the sweep.
	if gone, err := x.s.SweepTransfers(); err != nil || len(gone) != 0 {
		t.Fatalf("sweep %v %v", gone, err)
	}
	if _, err := os.Stat(filepath.Join(transfer.Dir(x.home), out2["txId"].(string))); err != nil {
		t.Fatal(err)
	}
}

// A pull by absolute paths names no cwd: the directory of the paths is the
// root, so a file anywhere the policy allows is one call away. One pull
// reads under one root, and a relative path beside an absolute one needs
// the cwd said.
func TestTransferPullOfAbsolutePathsNeedsNoCwd(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	src := filepath.Join(x.home, "artifacts", "pullsrc")
	writeArtifact(t, x.home, "pullsrc/a.log", "alpha", 0o600)
	writeArtifact(t, x.home, "pullsrc/sub/b.log", "beta", 0o600)
	writeArtifact(t, x.home, "elsewhere/c.log", "gamma", 0o600)
	abs := func(rel string) string { return filepath.ToSlash(filepath.Join(src, rel)) }
	out, e := ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"paths": []string{abs("sub/b.log"), abs("a.log")}})
	if e != nil {
		t.Fatalf("absolute paths without a cwd: %v", e)
	}
	files := out["manifest"].(map[string]any)["files"].([]any)
	if len(files) != 2 || files[0].(map[string]any)["path"] != "a.log" || files[1].(map[string]any)["path"] != "sub/b.log" {
		t.Fatalf("the paths are relative to the first one's directory: %v", files)
	}
	if out["snapshot"] != true {
		t.Fatalf("a pull by paths is a snapshot: %v", out["snapshot"])
	}
	// A path outside that directory names the cwd it needs.
	other := filepath.ToSlash(filepath.Join(x.home, "artifacts", "elsewhere", "c.log"))
	_, e = ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"paths": []string{abs("a.log"), other}})
	if e == nil || e.Code != wire.CodeInvalidParams || e.Data.Reason != "cwd" || !strings.Contains(e.Message, other) {
		t.Fatalf("two directories without a cwd: %v", e)
	}
	// A relative path beside an absolute one needs the cwd said.
	_, e = ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"paths": []string{abs("a.log"), "sub/b.log"}})
	if e == nil || e.Code != wire.CodeInvalidParams || e.Data.Reason != "cwd" {
		t.Fatalf("relative beside absolute without a cwd: %v", e)
	}
	// The cwd said, the same two files read under it.
	out, e = ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"paths": []string{abs("a.log"), other}, "cwd": filepath.ToSlash(x.home)})
	if e != nil {
		t.Fatalf("with the cwd named: %v", e)
	}
	if files = out["manifest"].(map[string]any)["files"].([]any); len(files) != 2 || files[0].(map[string]any)["path"] != "artifacts/elsewhere/c.log" || files[1].(map[string]any)["path"] != "artifacts/pullsrc/a.log" {
		t.Fatalf("relative to the cwd: %v", files)
	}
}

// A glob skips what is no regular file: a link to a directory, a link to
// a file and a dangling link under cwd keep a pull of ** whole, and a
// link to a directory named directly is not a file either.
func TestTransferPullGlobSkipsLinksAndOtherNonFiles(t *testing.T) {
	x := newXferSrv(t, surfaceResolver{}, nil)
	writeHome(t, "jobs/t-1/out/a.txt", "alpha", 0o644)
	writeHome(t, "jobs/t-1/out/sub/b.txt", "beta", 0o644)
	writeHome(t, "private/keep.txt", "k", 0o644)
	for _, l := range [][2]string{{"jobs/t-1/out/linkdir", "private"}, {"jobs/t-1/out/link.txt", "private/keep.txt"}, {"jobs/t-1/out/dangling", "nowhere"}} {
		if err := os.Symlink(homePath(t, l[1]), homePath(t, l[0])); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(homePath(t, l[0])) //nolint:errcheck // best effort
	}
	out, e := pullPaths(t, x, "home://jobs/t-1/out", "**")
	if e != nil {
		t.Fatalf("** with links under cwd: %v", e)
	}
	if got := manifestPaths(out); strings.Join(got, ",") != "a.txt,sub/b.txt" {
		t.Fatalf("**: %v", got)
	}
	if _, e := pullPaths(t, x, "home://jobs/t-1/out", "linkdir"); e == nil || e.Code != wire.CodeInvalidParams || e.Data.Reason != "path" || !strings.Contains(e.Message, "is not a file") {
		t.Fatalf("a link to a directory named directly: %v", e)
	}
	// A job's artifacts by glob are listed the same way: a link among them
	// is no artifact, and the pull of ** stays whole.
	writeArtifact(t, x.home, "j-1/out/a.txt", "alpha", 0o644)
	writeArtifact(t, x.home, "j-1/out/sub/b.txt", "beta", 0o644)
	if err := os.Symlink("..", filepath.Join(x.home, "artifacts", "j-1", "out", "linkdir")); err != nil {
		t.Fatal(err)
	}
	if err := x.s.opt.Jobs.PutJob(wire.Job{JobID: "j-1", Op: "exec", State: wire.JobCompleted, Principal: "local"}); err != nil {
		t.Fatal(err)
	}
	jobOut, e := ownerRPC(t, x, "reeve.transfer.pull", map[string]any{"jobId": "j-1", "glob": "**"})
	if e != nil {
		t.Fatalf("** over artifacts with a link: %v", e)
	}
	if got := manifestPaths(jobOut); strings.Join(got, ",") != "out/a.txt,out/sub/b.txt" {
		t.Fatalf("** over the artifacts: %v", got)
	}
}

// The root of absolute paths is the directory of the fewest components,
// whatever the order: a drive root is shallower than its subdirectory.
func TestShallowestDirIsOrderIndependent(t *testing.T) {
	dir := func(p string) string { return filepath.ToSlash(filepath.Dir(p)) }
	for _, tc := range []struct {
		paths []string
		want  string
	}{
		{[]string{"C:/x/a.txt", "C:/b.txt"}, dir("C:/b.txt")},
		{[]string{"C:/b.txt", "C:/x/a.txt"}, dir("C:/b.txt")},
		{[]string{"/var/log/a.log", "/var/b.log"}, "/var"},
		{[]string{"/var/b.log", "/var/log/a.log"}, "/var"},
		{[]string{"/a"}, "/"},
		// A tie by slashes that only components settle, both ways round.
		{[]string{"/a.log", "/a/b.log"}, "/"},
		{[]string{"/a/b.log", "/a.log"}, "/"},
	} {
		if got := shallowestDir(tc.paths); got != tc.want {
			t.Errorf("%v: %q, want %q", tc.paths, got, tc.want)
		}
	}
	if runtime.GOOS == "windows" && shallowestDir([]string{"C:/x/a.txt", "C:/b.txt"}) != "C:/" {
		t.Errorf("a drive root on windows: %q", shallowestDir([]string{"C:/x/a.txt", "C:/b.txt"}))
	}
}
