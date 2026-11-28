package transfer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// clock is a settable Now for a store.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newStore(t *testing.T, cfg Config) (*Store, *clock, string) {
	t.Helper()
	home := t.TempDir()
	c := &clock{t: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	cfg.Now = c.Now
	return Open(home, cfg), c, home
}

// manifest builds a manifest for contents: path -> bytes, in path order.
func manifestFor(t *testing.T, contents map[string]string, order ...string) Manifest {
	t.Helper()
	m := Manifest{ChunkSize: ChunkSize}
	for _, p := range order {
		sum := sha256.Sum256([]byte(contents[p]))
		m.Files = append(m.Files, wire.ManifestFile{Path: p, Size: int64(len(contents[p])), SHA256: "sha256:" + hex.EncodeToString(sum[:]), Mode: 0o644})
		m.TotalBytes += int64(len(contents[p]))
	}
	h, err := m.Digest()
	if err != nil {
		t.Fatal(err)
	}
	m.ManifestHash = h
	return m
}

// streamOf is the stream of a manifest's contents in order.
func streamOf(contents map[string]string, order ...string) []byte {
	var b bytes.Buffer
	for _, p := range order {
		b.WriteString(contents[p])
	}
	return b.Bytes()
}

func putAll(t *testing.T, s *Store, id string, stream []byte) {
	t.Helper()
	for n := range ChunkCount(int64(len(stream))) {
		lo := int64(n) * ChunkSize
		hi := min(lo+ChunkSize, int64(len(stream)))
		part := stream[lo:hi]
		sum := sha256.Sum256(part)
		if _, e := s.PutChunk(id, n, bytes.NewReader(part), hex.EncodeToString(sum[:])); e != nil {
			t.Fatalf("put chunk %d: %v", n, e)
		}
	}
}

// wantError checks the code and, unless reason is "", the reason. A reason
// of "policy_denied" or "invalid_params" matches every rule under it.
func wantError(t *testing.T, e *wire.Error, code int, reason string) *wire.Error {
	t.Helper()
	if e == nil {
		t.Fatalf("want error %d %s, got none", code, reason)
	}
	if e.Code != code || (reason != "" && e.Data.Reason != reason) {
		t.Fatalf("want error %d %s, got %d %s: %s (%s)", code, reason, e.Code, e.Data.Reason, e.Message, e.Data.Detail)
	}
	return e
}

// wantCode checks the code only: the reasons under -32602 are the store's own.
func wantCode(t *testing.T, e *wire.Error, code int) *wire.Error {
	t.Helper()
	if e == nil || e.Code != code {
		t.Fatalf("want error %d, got %v", code, e)
	}
	return e
}

func transfersDir(home string) string { return filepath.Join(home, "transfers") }

// assertNothingStored: no transfer directory exists, and where the store's
// directory exists it is empty. A refused begin stores no byte.
func assertNothingStored(t *testing.T, home string) {
	t.Helper()
	entries, err := os.ReadDir(transfersDir(home))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		t.Fatalf("a refused begin left %v under %s", names, transfersDir(home))
	}
}

// A sensitive path refuses the whole begin, naming the path, and nothing
// is stored: no directory, no manifest.
func TestBeginRefusesSensitivePathNamingIt(t *testing.T) {
	s, _, home := newStore(t, Config{})
	cases := []string{
		"config/.env", "config/.env.production", "certs/server.pem", "certs/client.key",
		"ssh/id_rsa", "ssh/id_ed25519_pub", "secrets/db.p12", "secrets/db.pfx", "secrets/db.kdbx",
		".ssh/config", "deploy/.aws/credentials", "home/.gnupg/secring.gpg", "repo/.git-credentials",
		"repo/.npmrc", "repo/.netrc", "x/credentials", "UPPER/.ENV.LOCAL", "a/Id_RSA",
	}
	for _, p := range cases {
		_, e := s.Begin(DirectionPush, "local", manifestFor(t, map[string]string{"ok.txt": "fine", p: "x"}, "ok.txt", p))
		got := wantError(t, e, wire.CodePolicyDenied, "policy_denied")
		if got.Data.Rule != "transfer.sensitive" {
			t.Errorf("%s: rule %q", p, got.Data.Rule)
		}
		if !strings.Contains(got.Data.Detail, p) {
			t.Errorf("%s: the refusal does not name the path: %q", p, got.Data.Detail)
		}
	}
	assertNothingStored(t, home)

	// policy.transfer.sensitiveExtra adds globs to the list.
	s2, _, _ := newStore(t, Config{SensitiveExtra: []string{"**/*.secret", "deploy/*"}})
	for _, p := range []string{"app/token.secret", "deploy/prod.yaml"} {
		e := func() *wire.Error {
			_, e := s2.Begin(DirectionPush, "local", manifestFor(t, map[string]string{p: "x"}, p))
			return e
		}()
		wantError(t, e, wire.CodePolicyDenied, "policy_denied")
	}
	// A name that merely contains the pattern does not match.
	if _, e := s2.Begin(DirectionPush, "local", manifestFor(t, map[string]string{"app/token.secret.bak": "x"}, "app/token.secret.bak")); e != nil {
		t.Errorf("token.secret.bak refused: %v", e)
	}
}

// A path outside the destination root is refused at begin, before any
// byte is stored.
func TestBeginRefusesPathOutsideRootBeforeStoring(t *testing.T) {
	s, _, home := newStore(t, Config{})
	for _, p := range []string{"../escape", "/etc/passwd", "a/../../b", "a/./b", "a//b", "./a", "C:\\Users\\x", "a\\b", "..", ""} {
		_, e := s.Begin(DirectionPush, "local", manifestFor(t, map[string]string{p: "x"}, p))
		got := wantCode(t, e, wire.CodeInvalidParams)
		if !strings.Contains(got.Message, "relative path") {
			t.Errorf("%q: %s", p, got.Message)
		}
	}
	assertNothingStored(t, home)
	// A duplicate path is refused too.
	m := manifestFor(t, map[string]string{"a": "x"}, "a")
	m.Files = append(m.Files, m.Files[0])
	wantCode(t, func() *wire.Error { _, e := s.Begin(DirectionPush, "local", m); return e }(), wire.CodeInvalidParams)
	assertNothingStored(t, home)
}

// The limits refuse the 51st MiB: per file at begin, and the total.
func TestBeginRefusesOverLimit(t *testing.T) {
	s, _, home := newStore(t, Config{})
	// A 50 MiB file passes; a 51 MiB one is refused before anything is stored.
	fifty := manifestFor(t, map[string]string{"fifty.bin": ""}, "fifty.bin")
	fifty.Files[0].Size = 50 << 20
	fifty.ManifestHash = ""
	if _, e := s.Begin(DirectionPush, "local", fifty); e != nil {
		t.Fatalf("50 MiB refused: %v", e)
	}
	if e := s.Discard(s.lastID(t)); e != nil {
		t.Fatal(e)
	}
	fiftyOne := manifestFor(t, map[string]string{"too.bin": ""}, "too.bin")
	fiftyOne.Files[0].Size = 51 << 20
	fiftyOne.ManifestHash = ""
	e := wantError(t, func() *wire.Error { _, e := s.Begin(DirectionPush, "local", fiftyOne); return e }(), wire.CodePolicyDenied, "policy_denied")
	if e.Data.Rule != "transfer.maxFileBytes" || !strings.Contains(e.Data.Detail, "too.bin") {
		t.Fatalf("got rule %q detail %q", e.Data.Rule, e.Data.Detail)
	}
	assertNothingStored(t, home)

	// Total: two 6 GiB files are under the per-file... they are over it, so
	// use a store with a high per-file limit to reach the total rule.
	s3, _, home3 := newStore(t, Config{MaxFileBytes: 8 << 30})
	six := manifestFor(t, map[string]string{"a": "", "b": ""}, "a", "b")
	six.Files[0].Size, six.Files[1].Size = 6<<30, 6<<30
	six.ManifestHash = ""
	e = wantError(t, func() *wire.Error { _, e := s3.Begin(DirectionPush, "local", six); return e }(), wire.CodePolicyDenied, "policy_denied")
	if e.Data.Rule != "transfer.maxBytes" {
		t.Fatalf("rule %q", e.Data.Rule)
	}
	assertNothingStored(t, home3)
}

func (s *Store) lastID(t *testing.T) string {
	t.Helper()
	recs, e := s.List()
	if e != nil || len(recs) != 1 {
		t.Fatalf("list: %v %d", e, len(recs))
	}
	return recs[0].TransferID
}

// A chunk whose digest does not match is refused, and the store keeps the
// previous chunk: a wrong re-upload of chunk 0 leaves the good one in
// place, and a wrong first upload of chunk 1 stores nothing.
func TestPutChunkBadDigestKeepsPreviousChunk(t *testing.T) {
	s, _, home := newStore(t, Config{})
	first := strings.Repeat("a", ChunkSize)
	contents := map[string]string{"one.bin": first, "two.txt": "hello"}
	m := manifestFor(t, contents, "one.bin", "two.txt")
	rec, e := s.Begin(DirectionPush, "local", m)
	if e != nil {
		t.Fatal(e)
	}
	id := rec.TransferID
	putAll(t, s, id, streamOf(contents, "one.bin", "two.txt"))
	chunk0 := filepath.Join(transfersDir(home), "chunks", hex.EncodeToString(func() []byte { h := sha256.Sum256([]byte(first)); return h[:] }()))
	before, _ := os.ReadFile(chunk0)
	if !bytes.Equal(before, []byte(first)) {
		t.Fatalf("chunk 0 is %d bytes, want %d", len(before), len(first))
	}

	// The same index again with other bytes and the digest of those bytes:
	// refused, the previous chunk stays byte for byte.
	other := strings.Repeat("b", ChunkSize)
	sum := sha256.Sum256([]byte(other))
	_, e = s.PutChunk(id, 0, bytes.NewReader([]byte(other)), hex.EncodeToString(sum[:]))
	wantError(t, e, wire.CodeTransferFailed, "chunk_hash")
	after, _ := os.ReadFile(chunk0)
	if !bytes.Equal(after, before) {
		t.Fatal("a refused re-upload changed chunk 0")
	}
	// The same index with a digest that does not match its body either way.
	_, e = s.PutChunk(id, 0, bytes.NewReader([]byte(other)), strings.Repeat("0", 64))
	wantError(t, e, wire.CodeTransferFailed, "chunk_hash")

	// A fresh index with a wrong digest: refused, nothing stored.
	s2, _, home2 := newStore(t, Config{})
	rec2, _ := s2.Begin(DirectionPush, "local", m)
	bad := strings.Repeat("c", 5)
	good := sha256.Sum256([]byte(first[:ChunkSize]))
	if _, e := s2.PutChunk(rec2.TransferID, 0, bytes.NewReader([]byte(bad)), hex.EncodeToString(good[:])); e == nil {
		t.Fatal("a 5-byte chunk 0 with chunk 0's declared digest was accepted")
	} else if e.Data.Reason != "chunk_size" && e.Data.Reason != "chunk_hash" {
		t.Fatalf("reason %s", e.Data.Reason)
	}
	// The right digest over the wrong bytes: the hash check is what refuses.
	wrongSum := sha256.Sum256([]byte(other))
	if _, e := s2.PutChunk(rec2.TransferID, 0, bytes.NewReader([]byte(first)), hex.EncodeToString(wrongSum[:])); e == nil || e.Data.Reason != "chunk_hash" {
		t.Fatalf("want chunk_hash, got %v", e)
	}
	if entries, _ := os.ReadDir(filepath.Join(transfersDir(home2), "chunks")); len(entries) != 0 {
		t.Fatalf("a refused chunk left %v behind", entries)
	}
	if r, _ := s2.Get(rec2.TransferID); r.ReceivedBytes != 0 || len(r.ReceivedChunks) != 0 {
		t.Fatalf("a refused chunk was counted: %+v", r)
	}
	// A non-hex header is a bad digest.
	if _, e := s2.PutChunk(rec2.TransferID, 0, bytes.NewReader([]byte(first)), "nope"); e == nil || e.Data.Reason != "chunk_hash" {
		t.Fatalf("want chunk_hash for a non-hex header, got %v", e)
	}
	// A short body is refused as a size mismatch, nothing stored.
	if _, e := s2.PutChunk(rec2.TransferID, 0, bytes.NewReader([]byte(first[:10])), hex.EncodeToString(good[:])); e == nil || e.Data.Reason != "chunk_size" {
		t.Fatalf("want chunk_size, got %v", e)
	}
	if entries, _ := os.ReadDir(filepath.Join(transfersDir(home2), "chunks")); len(entries) != 0 {
		t.Fatalf("a short chunk left %v behind", entries)
	}
}

// Chunk sizes follow the manifest: the last one is the remainder, an index
// past the end or a body of the wrong length is refused, and the same bytes
// again are a no-op.
func TestPutChunkSizesAndStates(t *testing.T) {
	s, c, home := newStore(t, Config{})
	contents := map[string]string{"one.bin": strings.Repeat("x", ChunkSize), "two.txt": "hello"}
	stream := streamOf(contents, "one.bin", "two.txt")
	rec, e := s.Begin(DirectionPush, "local", manifestFor(t, contents, "one.bin", "two.txt"))
	if e != nil {
		t.Fatal(e)
	}
	id := rec.TransferID
	sum := sha256.Sum256(stream[:ChunkSize])
	if _, e := s.PutChunk(id, 0, bytes.NewReader(stream[:ChunkSize]), hex.EncodeToString(sum[:])); e != nil {
		t.Fatal(e)
	}
	// Again: a no-op that does not double count.
	if _, e := s.PutChunk(id, 0, bytes.NewReader(stream[:ChunkSize]), hex.EncodeToString(sum[:])); e != nil {
		t.Fatal(e)
	}
	if r, _ := s.Get(id); r.ReceivedBytes != ChunkSize {
		t.Fatalf("received %d, want %d", r.ReceivedBytes, ChunkSize)
	}
	// Chunk 1 is 5 bytes; a 4 MiB body for it is refused.
	if _, e := s.PutChunk(id, 1, bytes.NewReader(make([]byte, ChunkSize)), strings.Repeat("1", 64)); e == nil || e.Data.Reason != "chunk_size" {
		t.Fatalf("want chunk_size, got %v", e)
	}
	if _, e := s.PutChunk(id, 2, bytes.NewReader([]byte("x")), strings.Repeat("1", 64)); e == nil || e.Data.Reason != "chunk_range" {
		t.Fatalf("want chunk_range, got %v", e)
	}
	putAll(t, s, id, stream)
	if r, _ := s.Get(id); r.ReceivedBytes != int64(len(stream)) || len(r.ReceivedChunks) != 2 {
		t.Fatalf("record %+v", r)
	}
	if _, e := s.Commit(id); e != nil {
		t.Fatal(e)
	}
	// Committed: no more chunks.
	_, e = s.PutChunk(id, 1, bytes.NewReader([]byte("hello")), strings.Repeat("1", 64))
	wantError(t, e, wire.CodeTransferFailed, "tx_expired")
	// Expired: the sweep removes it.
	c.Advance(CommittedTTL + time.Minute)
	if r, _ := s.Get(id); r.State != StateExpired {
		t.Fatalf("state %s", r.State)
	}
	gone, err := s.Sweep()
	if err != nil || len(gone) != 1 || gone[0] != id {
		t.Fatalf("sweep: %v %v", gone, err)
	}
	if _, e := s.Get(id); e == nil {
		t.Fatal("the transfer survived its sweep")
	}
	if entries, _ := os.ReadDir(transfersDir(home)); len(entries) != 0 {
		t.Fatal("sweep left something under transfers/")
	}
}

// Commit verifies every file against its sha256 and refuses the whole
// transfer on the first mismatch, leaving it receiving.
func TestCommitVerifiesEveryFile(t *testing.T) {
	s, c, home := newStore(t, Config{})
	contents := map[string]string{"a.txt": "alpha", "b.txt": "beta"}
	m := manifestFor(t, contents, "a.txt", "b.txt")
	rec, _ := s.Begin(DirectionPush, "local", m)
	id := rec.TransferID
	// Missing chunk: a mismatch, so the transfer is discarded whole.
	wantError(t, func() *wire.Error { _, e := s.Commit(id); return e }(), wire.CodeTransferFailed, "chunk_missing")
	if _, e := s.Get(id); e == nil {
		t.Fatal("the transfer survived a failed verification")
	}
	rec, _ = s.Begin(DirectionPush, "local", m)
	id = rec.TransferID
	putAll(t, s, id, streamOf(contents, "a.txt", "b.txt"))
	committed, e := s.Commit(id)
	if e != nil {
		t.Fatal(e)
	}
	if committed.State != StateCommitted || !committed.ExpiresAt.Equal(c.Now().Add(CommittedTTL)) {
		t.Fatalf("committed record %+v", committed)
	}
	raw, _ := os.ReadFile(filepath.Join(transfersDir(home), id, "state.json"))
	if !strings.Contains(string(raw), `"state": "committed"`) {
		t.Fatalf("state.json: %s", raw)
	}
	mraw, _ := os.ReadFile(filepath.Join(transfersDir(home), id, "manifest.json"))
	if !strings.Contains(string(mraw), m.ManifestHash) {
		t.Fatalf("manifest.json lacks the hash: %s", mraw)
	}
	// A manifest whose sha256 does not describe the bytes: refused, named.
	s2, _, _ := newStore(t, Config{})
	bad := manifestFor(t, map[string]string{"a.txt": "alpha", "b.txt": "xxxx"}, "a.txt", "b.txt")
	rec2, _ := s2.Begin(DirectionPush, "local", bad)
	putAll(t, s2, rec2.TransferID, streamOf(contents, "a.txt", "b.txt"))
	e = func() *wire.Error { _, e := s2.Commit(rec2.TransferID); return e }()
	wantError(t, e, wire.CodeTransferFailed, "file_hash")
	if !strings.Contains(e.Message, "b.txt") {
		t.Fatalf("the refusal does not name the file: %s", e.Message)
	}
	// A mismatch discards the transfer whole: nothing is left to retry with.
	if _, e := s2.Get(rec2.TransferID); e == nil {
		t.Fatal("the transfer survived a failed verification")
	}
	// A supplied manifestHash must match the manifest.
	s3, _, home3 := newStore(t, Config{})
	lied := manifestFor(t, contents, "a.txt", "b.txt")
	lied.ManifestHash = "sha256:" + strings.Repeat("a", 64)
	wantCode(t, func() *wire.Error { _, e := s3.Begin(DirectionPush, "local", lied); return e }(), wire.CodeInvalidParams)
	assertNothingStored(t, home3)
}

// Retention: a receiving transfer expires after an hour and the next sweep
// removes it; a committed one lasts seven days.
func TestSweepRemovesExpiredReceiving(t *testing.T) {
	s, c, home := newStore(t, Config{})
	contents := map[string]string{"a.txt": "alpha"}
	rec, _ := s.Begin(DirectionPush, "local", manifestFor(t, contents, "a.txt"))
	if !rec.ExpiresAt.Equal(c.Now().Add(ReceivingTTL)) {
		t.Fatalf("expiresAt %s", rec.ExpiresAt)
	}
	putAll(t, s, rec.TransferID, streamOf(contents, "a.txt"))
	rec2, _ := s.Begin(DirectionPush, "local", manifestFor(t, map[string]string{"b.txt": "beta"}, "b.txt"))
	putAll(t, s, rec2.TransferID, []byte("beta"))
	if _, e := s.Commit(rec2.TransferID); e != nil {
		t.Fatal(e)
	}
	c.Advance(ReceivingTTL + time.Minute)
	if r, _ := s.Get(rec.TransferID); r.State != StateExpired {
		t.Fatalf("state %s", r.State)
	}
	if r, _ := s.Get(rec2.TransferID); r.State != StateCommitted {
		t.Fatalf("committed transfer expired early: %s", r.State)
	}
	gone, err := s.Sweep()
	if err != nil || len(gone) != 1 || gone[0] != rec.TransferID {
		t.Fatalf("sweep: %v %v", gone, err)
	}
	if _, err := os.Stat(filepath.Join(transfersDir(home), rec.TransferID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the expired transfer is still on disk")
	}
	if _, err := os.Stat(filepath.Join(transfersDir(home), rec2.TransferID)); err != nil {
		t.Fatalf("the committed transfer was removed: %v", err)
	}
	c.Advance(CommittedTTL + time.Minute)
	gone, _ = s.Sweep()
	if len(gone) != 1 || gone[0] != rec2.TransferID {
		t.Fatalf("sweep after 7d: %v", gone)
	}
}

func TestListDiscardAndStatus(t *testing.T) {
	s, _, _ := newStore(t, Config{})
	if l, e := s.List(); e != nil || len(l) != 0 || l == nil {
		t.Fatalf("empty list: %v %v", l, e)
	}
	rec, _ := s.Begin(DirectionPush, "local", manifestFor(t, map[string]string{"a.txt": "alpha"}, "a.txt"))
	if _, e := s.Get("../x"); e == nil || e.Data.Reason != "transferId" {
		t.Fatalf("an id with a path is accepted: %v", e)
	}
	if _, e := s.Get("t-000000000000"); e == nil || e.Data.Reason != "transfer_unknown" {
		t.Fatalf("unknown id: %v", e)
	}
	l, _ := s.List()
	if len(l) != 1 || l[0].TransferID != rec.TransferID || l[0].Manifest.Files[0].Path != "a.txt" || l[0].ReceivedBytes != 0 {
		t.Fatalf("list: %+v", l)
	}
	if e := s.Discard("t-000000000001"); e == nil {
		t.Fatal("discarding an unknown transfer succeeded")
	}
	if e := s.Discard(rec.TransferID); e != nil {
		t.Fatal(e)
	}
	if l, _ := s.List(); len(l) != 0 {
		t.Fatalf("list after discard: %+v", l)
	}
}

func TestReadChunkAndFile(t *testing.T) {
	s, _, _ := newStore(t, Config{})
	contents := map[string]string{"one.bin": strings.Repeat("x", ChunkSize), "two.txt": "hello", "three.txt": "world"}
	stream := streamOf(contents, "one.bin", "two.txt", "three.txt")
	rec, _ := s.Begin(DirectionPush, "local", manifestFor(t, contents, "one.bin", "two.txt", "three.txt"))
	id := rec.TransferID
	if _, _, e := s.ReadChunk(id, 0); e == nil || e.Data.Reason != "tx_state" {
		t.Fatalf("reading a receiving transfer: %v", e)
	}
	putAll(t, s, id, stream)
	if _, e := s.Commit(id); e != nil {
		t.Fatal(e)
	}
	r, n, e := s.ReadChunk(id, 1)
	if e != nil {
		t.Fatal(e)
	}
	got, _ := io.ReadAll(r)
	if n != 10 || !bytes.Equal(got, []byte("helloworld")) {
		t.Fatalf("chunk 1: %d %q", n, got)
	}
	_ = r.Close()
	if _, _, e := s.ReadChunk(id, 2); e == nil || e.Data.Reason != "chunk_range" {
		t.Fatalf("chunk past the end: %v", e)
	}
	f, r, e := s.OpenFile(id, "three.txt")
	if e != nil {
		t.Fatal(e)
	}
	got, _ = io.ReadAll(r)
	_ = r.Close()
	if f.Size != 5 || string(got) != "world" {
		t.Fatalf("file: %+v %q", f, got)
	}
	if _, _, e := s.OpenFile(id, "missing.txt"); e == nil || e.Data.Reason != "path" {
		t.Fatalf("unknown path: %v", e)
	}
	var tarBuf bytes.Buffer
	if e := s.WriteTar(&tarBuf, id); e != nil {
		t.Fatal(e)
	}
	names, bodies := readTar(t, &tarBuf)
	if strings.Join(names, ",") != "one.bin,two.txt,three.txt" || bodies["two.txt"] != "hello" || bodies["three.txt"] != "world" {
		t.Fatalf("tar: %v %q", names, bodies)
	}
}

// zero-byte files travel as zero chunks and commit empty.
func TestEmptyAndZeroByteFiles(t *testing.T) {
	s, _, _ := newStore(t, Config{})
	m := Manifest{Files: []wire.ManifestFile{{Path: "empty.txt", Size: 0, SHA256: "sha256:" + hex.EncodeToString(func() []byte { h := sha256.Sum256(nil); return h[:] }())}}}
	rec, e := s.Begin(DirectionPush, "local", m)
	if e != nil {
		t.Fatal(e)
	}
	if ChunkCount(0) != 0 {
		t.Fatal("zero bytes have chunks")
	}
	if _, e := s.Commit(rec.TransferID); e != nil {
		t.Fatal(e)
	}
}
