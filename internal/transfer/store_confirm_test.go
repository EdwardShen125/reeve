package transfer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// The chunk store is content-addressed and shared: a chunk whose digest is
// already stored is not stored twice, is reported received, and a manifest
// that lists its chunks starts with those already in the store received, so
// a second push of the same tree has nothing missing and finalizes at once.
func TestContentAddressedSkip(t *testing.T) {
	s, clock, home := newStore(t, Config{})
	contents := map[string]string{"one.bin": strings.Repeat("x", ChunkSize), "two.txt": "hello"}
	stream := streamOf(contents, "one.bin", "two.txt")
	m := manifestFor(t, contents, "one.bin", "two.txt")
	// The sender lists its chunks, as the proxy does.
	for n := range ChunkCount(int64(len(stream))) {
		sum := sha256.Sum256(stream[n*ChunkSize : min((n+1)*ChunkSize, len(stream))])
		m.Chunks = append(m.Chunks, wire.Chunk{Index: n, Offset: int64(n) * ChunkSize, Size: int64(len(stream[n*ChunkSize : min((n+1)*ChunkSize, len(stream))])), SHA256: "sha256:" + hex.EncodeToString(sum[:])})
	}
	m.ManifestHash = ""
	rec, e := s.Begin(DirectionPush, "local", m)
	if e != nil {
		t.Fatal(e)
	}
	id := rec.TransferID
	if missing := s.Missing(rec); len(missing) != 2 || missing[0] != 0 || missing[1] != 1 {
		t.Fatalf("missing %v", missing)
	}
	sum := sha256.Sum256(stream[:ChunkSize])
	if _, e := s.PutChunk(id, 0, bytes.NewReader(stream[:ChunkSize]), hex.EncodeToString(sum[:])); e != nil {
		t.Fatal(e)
	}
	chunkFile := filepath.Join(transfersDir(home), "chunks", hex.EncodeToString(sum[:]))
	stored, err := os.ReadFile(chunkFile)
	if err != nil || !bytes.Equal(stored, stream[:ChunkSize]) {
		t.Fatalf("the chunk is not stored under its digest: %v", err)
	}
	if missing := s.Missing(mustGet(t, s, id)); len(missing) != 1 || missing[0] != 1 {
		t.Fatalf("missing after chunk 0: %v", missing)
	}
	// The same chunk again, through another transfer: nothing is stored
	// twice, and both report it received.
	rec2, _ := s.Begin(DirectionPush, "local", m)
	if missing := s.Missing(rec2); len(missing) != 1 || missing[0] != 1 {
		t.Fatalf("a second push of the same tree still needs chunk 0: %v", missing)
	}
	if rec2.ReceivedBytes != ChunkSize {
		t.Fatalf("received %d", rec2.ReceivedBytes)
	}
	if _, e := s.PutChunk(id, 0, bytes.NewReader(stream[:ChunkSize]), hex.EncodeToString(sum[:])); e != nil {
		t.Fatal(e)
	}
	if r := mustGet(t, s, id); r.ReceivedBytes != ChunkSize || len(r.ReceivedChunks) != 1 {
		t.Fatalf("a re-upload was counted twice: %+v", r)
	}
	entries, _ := os.ReadDir(filepath.Join(transfersDir(home), "chunks"))
	if len(entries) != 1 {
		t.Fatalf("the chunk store holds %d files, want 1", len(entries))
	}
	// A received chunk is not read again: whatever the body, the store
	// keeps the bytes it holds under the digest.
	other := bytes.Repeat([]byte{7}, ChunkSize)
	if _, e := s.PutChunk(id, 0, bytes.NewReader(other), hex.EncodeToString(sum[:])); e != nil {
		t.Fatalf("a re-upload of a received chunk: %v", e)
	}
	if stored, _ := os.ReadFile(chunkFile); !bytes.Equal(stored, stream[:ChunkSize]) {
		t.Fatal("the stored chunk changed under its digest")
	}
	putAll(t, s, id, stream)
	dest := filepath.Join(t.TempDir(), "in")
	if _, e := s.Finalize(id, rec.Manifest.ManifestHash, dest, false); e != nil {
		t.Fatal(e)
	}
	if r := mustGet(t, s, id); r.State != StateFinalized {
		t.Fatalf("state %s", r.State)
	}
	if got, _ := os.ReadFile(filepath.Join(dest, "two.txt")); string(got) != "hello" {
		t.Fatalf("two.txt %q", got)
	}
	// The sweep leaves a referenced chunk alone; discarding the last
	// transfer that names it removes it.
	if _, err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(chunkFile); err != nil {
		t.Fatalf("a referenced chunk was swept: %v", err)
	}
	if e := s.Discard(rec2.TransferID); e != nil {
		t.Fatal(e)
	}
	clock.Advance(CommittedTTL + time.Minute)
	if gone, err := s.Sweep(); err != nil || len(gone) != 1 {
		t.Fatalf("sweep: %v %v", gone, err)
	}
	if _, err := os.Stat(chunkFile); !os.IsNotExist(err) {
		t.Fatalf("an unreferenced chunk stayed: %v", err)
	}
	// The landed files outlive the record.
	if _, err := os.Stat(filepath.Join(dest, "two.txt")); err != nil {
		t.Fatal(err)
	}
}

func mustGet(t *testing.T, s *Store, id string) *Record {
	t.Helper()
	r, e := s.Get(id)
	if e != nil {
		t.Fatal(e)
	}
	return r
}

// A manifest that names excluded files, or is over confirmBytes, opens
// confirming: nothing is accepted until the hash the server answered comes
// back, a wrong hash is refused, and an hour in confirming expires like
// an hour receiving.
func TestManifestConfirmGate(t *testing.T) {
	s, c, home := newStore(t, Config{ConfirmBytes: 1 << 20})
	contents := map[string]string{"a.txt": "alpha"}
	m := manifestFor(t, contents, "a.txt")
	m.Excluded = []wire.Excluded{{Path: ".env.local", Reason: "secret-pattern"}}
	m.ManifestHash = ""
	rec, e := s.Begin(DirectionPush, "local", m)
	if e != nil || rec.State != StateConfirming {
		t.Fatalf("begin %v %v", rec, e)
	}
	if _, e := s.PutChunk(rec.TransferID, 0, bytes.NewReader([]byte("alpha")), strings.Repeat("a", 64)); e == nil || e.Data.Reason != "tx_state" {
		t.Fatalf("a chunk was accepted before the confirmation: %v", e)
	}
	if _, e := s.Finalize(rec.TransferID, rec.Manifest.ManifestHash, filepath.Join(t.TempDir(), "in"), false); e == nil || e.Data.Reason != "tx_state" {
		t.Fatalf("a confirming transfer finalized: %v", e)
	}
	if _, e := s.Confirm(rec.TransferID, "sha256:"+strings.Repeat("0", 64)); e == nil || e.Code != wire.CodeInvalidParams {
		t.Fatalf("a wrong hash confirmed: %v", e)
	}
	got, e := s.Confirm(rec.TransferID, rec.Manifest.ManifestHash)
	if e != nil || got.State != StateReceiving || !got.ExpiresAt.Equal(c.Now().Add(ReceivingTTL)) {
		t.Fatalf("confirm %v %v", got, e)
	}
	putAll(t, s, rec.TransferID, []byte("alpha"))
	// Over confirmBytes: confirming too, by size.
	big := manifestFor(t, map[string]string{"big.bin": ""}, "big.bin")
	big.Files[0].Size = 2 << 20
	big.TotalBytes = 2 << 20
	big.ManifestHash = ""
	rec2, e := s.Begin(DirectionPush, "local", big)
	if e != nil || rec2.State != StateConfirming {
		t.Fatalf("2 MiB over a 1 MiB threshold: %v %v", rec2, e)
	}
	// An hour in confirming expires like receiving.
	c.Advance(ReceivingTTL + time.Minute)
	if r := mustGet(t, s, rec2.TransferID); r.State != StateExpired {
		t.Fatalf("state %s", r.State)
	}
	if _, e := s.Confirm(rec2.TransferID, rec2.Manifest.ManifestHash); e == nil || e.Data.Reason != "tx_expired" {
		t.Fatalf("confirming an expired transfer: %v", e)
	}
	if gone, err := s.Sweep(); err != nil || !slices.Contains(gone, rec2.TransferID) {
		t.Fatalf("sweep %v %v", gone, err)
	}
	_ = home
}
