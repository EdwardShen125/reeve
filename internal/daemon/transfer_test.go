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

var xferRules = policy.Rules{Repos: []string{"home://jobs/*"}, CommandsAllow: []string{"go *"}, MaxSec: 3600, Egress: "ask", ExecApproval: "on-risk"}

// newXferSrv is a daemon with a home (so transfers are served), a policy
// over home://jobs/* and an audit chain. $HOME is a temp dir so home://
// paths resolve there; the reeve data root is another.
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
		Policy:   policy.New(xferRules),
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

// pathParts is the transfer id in an endpoint path.
func pathParts(p string) string {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	if len(parts) < 3 {
		return ""
	}
	return parts[2]
}

// putChunk is a chunk upload as the owner.
func putChunk(x xferSrv, id string, n int, body []byte, declared string) *httptest.ResponseRecorder {
	return putChunkOn(x.ctl, id, n, body, declared)
}

// putChunkOn is a chunk upload over the given face.
func putChunkOn(h http.Handler, id string, n int, body []byte, declared string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, "/v1/transfers/"+id+"/chunks/"+itoa(n), bytes.NewReader(body))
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

// A full push between two in-memory daemons: the files leave the source
// as a pull's chunks and land, byte for byte with their modes, under
// home://jobs/t-1/in/ on the target after begin, chunks, commit and
// finalize.
func TestTransferPushEndToEnd(t *testing.T) {
	src := newXferSrv(t, surfaceResolver{}, nil)
	dst := newXferSrv(t, surfaceResolver{}, nil)
	aTxt := "hello from the source\n"
	bBin := make([]byte, 5<<20+13)
	if _, err := rand.Read(bBin); err != nil {
		t.Fatal(err)
	}
	writeHome(t, "jobs/t-1/out/a.txt", aTxt, 0o644)
	writeHome(t, "jobs/t-1/out/sub/b.bin", string(bBin), 0o755)
	writeHome(t, "jobs/t-1/out/.env", "TOKEN=secret\n", 0o600)

	// hello advertises the methods.
	out, _ := ownerRPC(t, dst, "reeve.hello", map[string]any{"protocolVersion": "1"})
	info := out["serverInfo"].(map[string]any)
	for _, m := range transferMethods {
		if !containsString(info["methods"], m) {
			t.Errorf("methods lack %s: %v", m, info["methods"])
		}
	}

	// Pull from the source: its manifest is the push's manifest.
	pull, e := ownerRPC(t, src, "reeve.transfer.pull.begin", map[string]any{"cwd": "home://jobs/t-1/out", "paths": []string{"a.txt", "sub/b.bin"}})
	if e != nil {
		t.Fatal(e)
	}
	srcID := pull["transferId"].(string)
	manifest := pull["manifest"].(map[string]any)
	if manifest["totalBytes"].(float64) != float64(len(aTxt)+len(bBin)) || manifest["sensitive"] != false {
		t.Fatalf("manifest %v", manifest)
	}
	files := manifest["files"].([]any)
	if len(files) != 2 || files[1].(map[string]any)["path"] != "sub/b.bin" || files[1].(map[string]any)["sha256"] != digestOf(t, homePath(t, "jobs/t-1/out/sub/b.bin")) {
		t.Fatalf("files %v", files)
	}
	if runtime.GOOS != "windows" && files[1].(map[string]any)["mode"].(float64) != 0o755 {
		t.Fatalf("mode %v", files[1])
	}
	// .env is not in the manifest: it was not listed.
	for _, f := range files {
		if strings.Contains(f.(map[string]any)["path"].(string), ".env") {
			t.Fatal(".env listed")
		}
	}

	// Push to the target with that manifest.
	pushBody := map[string]any{"manifest": manifest}
	begin, e := ownerRPC(t, dst, "reeve.transfer.push.begin", pushBody)
	if e != nil {
		t.Fatal(e)
	}
	dstID := begin["transferId"].(string)
	if begin["chunkSize"].(float64) != float64(transfer.ChunkSize) || begin["state"] != "receiving" || begin["expiresAt"] == "" {
		t.Fatalf("begin %v", begin)
	}
	// Read every chunk of the pull through its signed URL and upload it.
	total := len(aTxt) + len(bBin)
	var stream []byte
	for n := range transfer.ChunkCount(int64(total)) {
		rec := getSigned(src, "/v1/transfers/"+srcID+"/chunks/"+itoa(n), "chunk/"+itoa(n), transfer.Expiry(src.now.Now()), src.now.Now())
		if rec.Code != http.StatusOK {
			t.Fatalf("chunk %d: %d %s", n, rec.Code, rec.Body.String())
		}
		if !bytes.Equal(rec.Body.Bytes(), append(append([]byte{}, []byte(aTxt)...), bBin...)[n*transfer.ChunkSize:min((n+1)*transfer.ChunkSize, total)]) {
			t.Fatalf("chunk %d differs from the files", n)
		}
		stream = append(stream, rec.Body.Bytes()...)
		if pr := putChunk(dst, dstID, n, rec.Body.Bytes(), sha(rec.Body.Bytes())); pr.Code != http.StatusNoContent {
			t.Fatalf("put chunk %d: %d %s", n, pr.Code, pr.Body.String())
		}
	}
	st, e := ownerRPC(t, dst, "reeve.transfer.status", map[string]any{"transferId": dstID})
	if e != nil {
		t.Fatal(e)
	}
	if st["receivedBytes"].(float64) != float64(total) || st["state"] != "receiving" || st["manifest"].(map[string]any)["manifestHash"] != manifest["manifestHash"] {
		t.Fatalf("status %v", st)
	}
	// Finalize before commit: refused.
	if _, e := ownerRPC(t, dst, "reeve.transfer.push.finalize", map[string]any{"transferId": dstID, "dest": "home://jobs/t-1/in"}); e == nil || e.Code != wire.CodeTransferFailed {
		t.Fatalf("finalize before commit: %v", e)
	}
	committed, e := ownerRPC(t, dst, "reeve.transfer.push.commit", map[string]any{"transferId": dstID})
	if e != nil {
		t.Fatal(e)
	}
	if committed["state"] != "committed" || committed["transferId"] != dstID {
		t.Fatalf("commit %v", committed)
	}
	// No more chunks once committed.
	if pr := putChunk(dst, dstID, 0, stream[:transfer.ChunkSize], sha(stream[:transfer.ChunkSize])); pr.Code != http.StatusGone {
		t.Fatalf("put after commit: %d", pr.Code)
	}
	// List sees it.
	list, e := ownerRPC(t, dst, "reeve.transfer.list", nil)
	if e != nil {
		t.Fatal(e)
	}
	if l := list["transfers"].([]any); len(l) != 1 || l[0].(map[string]any)["transferId"].(string) != dstID {
		t.Fatalf("list %v", list)
	}

	// Finalize into home://jobs/t-1/in/ (the directory does not exist yet).
	fin, e := ownerRPC(t, dst, "reeve.transfer.push.finalize", map[string]any{"transferId": dstID, "dest": "home://jobs/t-1/in/"})
	if e != nil {
		t.Fatal(e)
	}
	if fin["files"].(float64) != 2 || fin["bytes"].(float64) != float64(total) || fin["dest"] != "home://jobs/t-1/in/" {
		t.Fatalf("finalize %v", fin)
	}
	if got, err := os.ReadFile(homePath(t, "jobs/t-1/in/a.txt")); err != nil || string(got) != aTxt {
		t.Fatalf("a.txt: %v %q", err, got)
	}
	got, err := os.ReadFile(homePath(t, "jobs/t-1/in/sub/b.bin"))
	if err != nil || !bytes.Equal(got, bBin) {
		t.Fatalf("b.bin: %v", err)
	}
	if runtime.GOOS != "windows" {
		for p, mode := range map[string]os.FileMode{"jobs/t-1/in/a.txt": 0o644, "jobs/t-1/in/sub/b.bin": 0o755} {
			if info, err := os.Stat(homePath(t, p)); err != nil || info.Mode().Perm() != mode {
				t.Errorf("%s: %v %v", p, err, info)
			}
		}
	}
	// The audit row: kind transfer, op push.finalize, outcome ok, the
	// manifest summary and no file content.
	row := lastAuditRow(t, dst)
	if row.Kind != "transfer" || row.Op != "push.finalize" || row.Outcome != "ok" || row.Principal != "local" {
		t.Fatalf("audit row %+v", row)
	}
	if !strings.Contains(row.Detail, "2 files") || !strings.Contains(row.Detail, "home://jobs/t-1/in") || strings.Contains(row.Detail, "hello from the source") {
		t.Fatalf("audit detail %q", row.Detail)
	}
	// Finalize again without overwrite: refused, audited, nothing changed.
	if _, e := ownerRPC(t, dst, "reeve.transfer.push.finalize", map[string]any{"transferId": dstID, "dest": "home://jobs/t-1/in/"}); e == nil || e.Data.Reason != "file_exists" {
		t.Fatalf("finalize over existing files: %v", e)
	}
	if row = lastAuditRow(t, dst); row.Outcome != "refused" || !strings.Contains(row.Detail, "a.txt") {
		t.Fatalf("audit row %+v", row)
	}
	// Discard.
	if d, e := ownerRPC(t, dst, "reeve.transfer.discard", map[string]any{"transferId": dstID}); e != nil || d["transferId"] != dstID {
		t.Fatalf("discard %v %v", d, e)
	}
	if _, e := ownerRPC(t, dst, "reeve.transfer.status", map[string]any{"transferId": dstID}); e == nil || e.Data.Reason != "transfer_unknown" {
		t.Fatalf("status after discard: %v", e)
	}
	if entries, _ := os.ReadDir(transfer.Dir(dst.home)); len(entries) != 0 {
		t.Fatalf("discard left %v", entries)
	}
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
	out, e := ownerRPC(t, x, "reeve.transfer.pull.begin", map[string]any{"paths": []string{"home://jobs/t-1/out/a.txt", "home://jobs/t-1/out/b.txt"}})
	if e != nil {
		t.Fatal(e)
	}
	id := out["transferId"].(string)
	manifest := out["manifest"].(map[string]any)
	// Absolute paths resolve under the home and are spelled home:// in the
	// manifest when cwd is the home.
	if manifest["files"].([]any)[0].(map[string]any)["path"] != "jobs/t-1/out/a.txt" {
		t.Fatalf("manifest %v", manifest)
	}
	if out["state"].(string) != "committed" || out["expiresAt"] == "" {
		t.Fatalf("pull.begin %v", out)
	}
	now := x.now.Now()
	key := transfer.URLKey(x.key)

	// File: signed, correct.
	filePath := "/v1/transfers/" + id + "/file"
	q := url.Values{"path": []string{"jobs/t-1/out/a.txt"}}
	u := transfer.SignedURL(key, filePath, id, "jobs/t-1/out/a.txt", now, q)
	rec := serve(x, http.MethodGet, u)
	if rec.Code != http.StatusOK || rec.Body.String() != body || rec.Header().Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("file: %d %q", rec.Code, rec.Body.String()[:32])
	}
	// Tampered signature.
	bad := transfer.SignedURL(key, filePath, id, "jobs/t-1/out/a.txt", now, q)
	rec = serve(x, http.MethodGet, strings.Replace(bad, "sig=", "sig=0", 1))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "bad signature") {
		t.Fatalf("tampered: %d %s", rec.Code, rec.Body.String())
	}
	// A signature over another path does not open this one (the subject is signed).
	rec = serve(x, http.MethodGet, transfer.SignedURL(key, filePath, id, "jobs/t-1/out/b.txt", now, url.Values{"path": []string{"jobs/t-1/out/b.txt"}}))
	if rec.Code != http.StatusOK || rec.Body.String() != "tail" {
		t.Fatalf("b.txt: %d %q", rec.Code, rec.Body.String())
	}
	rec = serve(x, http.MethodGet, transfer.SignedURL(key, filePath, id, "jobs/t-1/out/b.txt", now, q))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a signature for b.txt opened a.txt: %d", rec.Code)
	}
	// Expired.
	past := now.Add(-transfer.URLTTL - time.Minute)
	exp := transfer.Expiry(past)
	rec = serve(x, http.MethodGet, filePath+"?"+url.Values{"path": {"jobs/t-1/out/a.txt"}, "exp": {strconv.FormatInt(exp, 10)}, "sig": {transfer.Sign(key, id, "jobs/t-1/out/a.txt", exp)}}.Encode())
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "expired") {
		t.Fatalf("expired: %d %s", rec.Code, rec.Body.String())
	}
	// Missing signature, and the caller is a stranger: 403.
	rec = serve(x, http.MethodGet, filePath+"?path=jobs/t-1/out/a.txt")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unsigned: %d", rec.Code)
	}
	// A path not in the manifest: 404.
	rec = serve(x, http.MethodGet, transfer.SignedURL(key, filePath, id, "../etc/passwd", now, url.Values{"path": {"../etc/passwd"}}))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown path: %d %s", rec.Code, rec.Body.String())
	}

	// Chunk 0 is the first 4 MiB, chunk 1 the rest.
	rec = getSigned(x, "/v1/transfers/"+id+"/chunks/0", "chunk/0", transfer.Expiry(now), now)
	if rec.Code != http.StatusOK || rec.Body.Len() != transfer.ChunkSize || !bytes.Equal(rec.Body.Bytes(), []byte(body)) {
		t.Fatalf("chunk 0: %d %d", rec.Code, rec.Body.Len())
	}
	rec = getSigned(x, "/v1/transfers/"+id+"/chunks/1", "chunk/1", transfer.Expiry(now), now)
	if rec.Code != http.StatusOK || rec.Body.String() != "tail" {
		t.Fatalf("chunk 1: %d %q", rec.Code, rec.Body.String())
	}
	rec = getSigned(x, "/v1/transfers/"+id+"/chunks/2", "chunk/2", transfer.Expiry(now), now)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("chunk 2: %d", rec.Code)
	}
	// The bundle is a tar with modes.
	rec = getSigned(x, "/v1/transfers/"+id+"/bundle.tar", transfer.SubjectBundle, transfer.Expiry(now), now)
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
	rec = getSigned(x, "/v1/transfers/"+id+"/bundle.tar", transfer.SubjectBundle, transfer.Expiry(now.Add(-transfer.URLTTL-time.Second)), now)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expired bundle: %d", rec.Code)
	}
}

func serve(x xferSrv, method, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	x.h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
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
		_, e := ownerRPC(t, x, "reeve.transfer.pull.begin", map[string]any{"paths": []string{p}})
		if e == nil || e.Data.Rule != "transfer.sensitive" {
			t.Errorf("%s: %v", p, e)
		} else if !strings.Contains(e.Data.Detail, p) {
			t.Errorf("%s: not named: %q", p, e.Data.Detail)
		}
	}
	// A path that cannot be spelled is invalid, not a policy matter.
	if _, e := ownerRPC(t, x, "reeve.transfer.pull.begin", map[string]any{"paths": []string{"jobs/t-1/out/ok.txt\x00"}}); e == nil || e.Code != wire.CodeInvalidParams {
		t.Errorf("NUL path: %v", e)
	}
	// Outside the allowed roots: by name, by traversal and through a symlink.
	for _, p := range []string{"home://private/secret.txt", "home://jobs/t-1/out/../../private/secret.txt", "home://jobs/t-1/out/escape.txt", "home://jobs/t-1/out/../../../etc/passwd"} {
		_, e := ownerRPC(t, x, "reeve.transfer.pull.begin", map[string]any{"paths": []string{p}})
		if e == nil || e.Code != wire.CodePolicyDenied || e.Data.Rule != "repos.allow" {
			t.Errorf("%s: %v", p, e)
		}
	}
	if entries, _ := os.ReadDir(transfer.Dir(x.home)); len(entries) != 0 {
		t.Fatalf("a refused pull stored %v", entries)
	}
	row := lastAuditRow(t, x)
	if row.Kind != "transfer" || row.Op != "pull.begin" || row.Outcome != "refused" {
		t.Fatalf("audit %+v", row)
	}
	// A push manifest with a sensitive path or one that escapes the root.
	m := transfer.Manifest{Files: []wire.ManifestFile{{Path: "config/.env", Size: 1, SHA256: "sha256:" + strings.Repeat("a", 64)}}, ChunkSize: transfer.ChunkSize}
	_, e := ownerRPC(t, x, "reeve.transfer.push.begin", map[string]any{"manifest": m})
	if e == nil || e.Data.Rule != "transfer.sensitive" || !strings.Contains(e.Data.Detail, "config/.env") {
		t.Fatalf("sensitive push: %v", e)
	}
	m = transfer.Manifest{Files: []wire.ManifestFile{{Path: "../x", Size: 1, SHA256: "sha256:" + strings.Repeat("a", 64)}}, ChunkSize: transfer.ChunkSize}
	_, e = ownerRPC(t, x, "reeve.transfer.push.begin", map[string]any{"manifest": m})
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
	_, e := ownerRPC(t, x, "reeve.transfer.pull.begin", map[string]any{"paths": []string{"home://jobs/t-1/out/big.bin"}})
	if e == nil || e.Data.Rule != "transfer.maxFileBytes" {
		t.Fatalf("51 MiB pull: %v", e)
	}
	m := transfer.Manifest{Files: []wire.ManifestFile{{Path: "big.bin", Size: 51 << 20, SHA256: "sha256:" + strings.Repeat("a", 64)}}, ChunkSize: transfer.ChunkSize}
	_, e = ownerRPC(t, x, "reeve.transfer.push.begin", map[string]any{"manifest": m})
	if e == nil || e.Data.Rule != "transfer.maxFileBytes" {
		t.Fatalf("51 MiB push: %v", e)
	}
	// The chunk endpoint caps the body at chunkSize plus slack.
	m = transfer.Manifest{Files: []wire.ManifestFile{{Path: "big.bin", Size: 50 << 20, SHA256: "sha256:" + strings.Repeat("a", 64)}}, ChunkSize: transfer.ChunkSize}
	out, e := ownerRPC(t, x, "reeve.transfer.push.begin", map[string]any{"manifest": m})
	if e != nil {
		t.Fatal(e)
	}
	id := out["transferId"].(string)
	rec := putChunk(x, id, 0, make([]byte, transfer.ChunkSize+(1<<20)), strings.Repeat("a", 64))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized chunk: %d %s", rec.Code, rec.Body.String())
	}
	// A declared digest that is not the body's: 409 chunk_hash, nothing stored.
	rec = putChunk(x, id, 0, make([]byte, transfer.ChunkSize), strings.Repeat("a", 64))
	if rec.Code != http.StatusConflict || errorBody(t, rec).Data.Reason != "chunk_hash" {
		t.Fatalf("bad digest: %d %s", rec.Code, rec.Body.String())
	}
	st, _ := ownerRPC(t, x, "reeve.transfer.status", map[string]any{"transferId": id})
	if st["receivedBytes"].(float64) != 0 {
		t.Fatalf("a refused chunk was counted: %v", st)
	}
	// The good one lands, then the same index with other bytes is refused
	// and the stored chunk is still the good one.
	good := make([]byte, transfer.ChunkSize)
	if rec := putChunk(x, id, 0, good, sha(good)); rec.Code != http.StatusNoContent {
		t.Fatalf("good chunk: %d %s", rec.Code, rec.Body.String())
	}
	other := bytes.Repeat([]byte{7}, transfer.ChunkSize)
	if rec := putChunk(x, id, 0, other, sha(other)); rec.Code != http.StatusConflict || errorBody(t, rec).Data.Reason != "chunk_exists" {
		t.Fatalf("re-upload: %d %s", rec.Code, rec.Body.String())
	}
	stored, _ := os.ReadFile(filepath.Join(transfer.Dir(x.home), id, "chunks", "0"))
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
		out, e := pairedRPC(t, x, "reeve.transfer.push.begin", map[string]any{"manifest": m})
		if e != nil {
			t.Fatalf("push.begin: %v", e)
		}
		return out
	}
	// Transfer-only: push.begin passes, exec.prepare is refused.
	id := begin(transferOnly)["transferId"].(string)
	_, e := pairedRPC(t, transferOnly, "reeve.exec.prepare", map[string]any{"cmd": "go version", "cwd": "home://jobs/t-1"})
	if e == nil || e.Code != wire.CodePolicyDenied || e.Data.Reason != "surface.exec" {
		t.Fatalf("transfer-only exec: %v", e)
	}
	// A paired principal finalizes only under its repos.allow: outside is refused by the policy.
	if _, e := pairedRPC(t, transferOnly, "reeve.transfer.push.finalize", map[string]any{"transferId": id, "dest": "home://private"}); e == nil || e.Data.Rule != "repos.allow" {
		t.Fatalf("finalize outside roots: %v", e)
	}
	if row := lastAuditRow(t, transferOnly); row.Outcome != "refused" || row.Principal != "pair:transfer" {
		t.Fatalf("audit %+v", row)
	}
	// Transfer-only: it uploads and commits its own push.
	if rec := putChunkOn(transferOnly.h, id, 0, []byte("a"), sha([]byte("a"))); rec.Code != http.StatusNoContent {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
	if out, e := pairedRPC(t, transferOnly, "reeve.transfer.push.commit", map[string]any{"transferId": id}); e != nil || out["state"] != "committed" {
		t.Fatalf("commit: %v %v", out, e)
	}
	// Exec-only: every transfer method is refused with the surface rule.
	for _, method := range transferMethods {
		params := map[string]any{"transferId": id, "manifest": m, "paths": []string{"x"}, "dest": "home://jobs/t-1/in"}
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
	if rec := serve(other, http.MethodGet, "/v1/transfers/"+id+"/file?path=a.txt"); rec.Code != http.StatusForbidden {
		t.Errorf("another principal read a.txt: %d %s", rec.Code, rec.Body.String())
	}
	if _, e := pairedRPC(t, other, "reeve.transfer.status", map[string]any{"transferId": id}); e == nil || e.Data.Rule != "transfer.principal" {
		t.Errorf("another principal read the record: %v", e)
	}
	// But a signed URL hands the bytes to anyone who holds it.
	if rec := serve(other, http.MethodGet, transfer.SignedURL(transfer.URLKey(other.key), "/v1/transfers/"+id+"/file", id, "a.txt", other.now.Now(), url.Values{"path": {"a.txt"}})); rec.Code != http.StatusOK || rec.Body.String() != "a" {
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
	out, e := ownerRPC(t, x, "reeve.transfer.push.begin", map[string]any{"manifest": m})
	if e != nil {
		t.Fatal(e)
	}
	id := out["transferId"].(string)
	if _, err := os.Stat(filepath.Join(transfer.Dir(x.home), id)); err != nil {
		t.Fatal(err)
	}
	x.now.Advance(transfer.ReceivingTTL + time.Minute)
	st, e := ownerRPC(t, x, "reeve.transfer.status", map[string]any{"transferId": id})
	if e != nil || st["state"] != "expired" {
		t.Fatalf("status after an hour: %v %v", st, e)
	}
	if rec := putChunk(x, id, 0, []byte("a"), sha([]byte("a"))); rec.Code != http.StatusGone {
		t.Fatalf("upload to an expired transfer: %d", rec.Code)
	}
	// The next begin sweeps it away.
	out2, e := ownerRPC(t, x, "reeve.transfer.push.begin", map[string]any{"manifest": m})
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
	if _, err := os.Stat(filepath.Join(transfer.Dir(x.home), out2["transferId"].(string))); err != nil {
		t.Fatal(err)
	}
}
