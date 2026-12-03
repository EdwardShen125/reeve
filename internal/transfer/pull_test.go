package transfer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

func writeFile(t *testing.T, dir, rel, body string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

// Scan hashes and modes the files under a root, in the order asked.
func TestScanBuildsManifest(t *testing.T) {
	s, _, _ := newStore(t, Config{})
	root := t.TempDir()
	writeFile(t, root, "out/a.txt", "alpha", 0o600)
	writeFile(t, root, "out/b.txt", "beta", 0o644)
	writeFile(t, root, "secret.key", "k", 0o600)
	m, e := s.Scan(root, []string{"out/b.txt", "out/a.txt", "out/a.txt"})
	if e != nil {
		t.Fatal(e)
	}
	if len(m.Files) != 2 || m.Files[0].Path != "out/b.txt" || m.Files[1].SHA256 != hash("alpha") || m.TotalBytes != 9 || m.ChunkSize != ChunkSize {
		t.Fatalf("manifest %+v", m)
	}
	if m.ManifestHash == "" {
		t.Fatal("no manifest hash")
	}
	if m2, _ := m.Digest(); m2 != m.ManifestHash {
		t.Fatal("the stored hash is not the digest of the manifest")
	}
	// Directories, escaping paths, missing files and sensitive names refuse.
	for paths, reason := range map[string]string{
		"out":                    "path",
		"../x":                   "path",
		"nope.txt":               "path",
		"out/../../etc/passwd":   "path",
		"/etc/passwd":            "path",
		"":                       "path",
		"out/../../etc/passwd/x": "path",
	} {
		_, e := s.Scan(root, []string{paths})
		if e == nil || e.Code != wire.CodeInvalidParams || e.Data.Reason != reason {
			t.Errorf("%q: got %v", paths, e)
		}
	}
	_, e = s.Scan(root, []string{"secret.key"})
	wantError(t, e, wire.CodePolicyDenied, "policy_denied")
	// The limit on a real 51 MiB file: a sparse file, so the test is fast.
	big := filepath.Join(root, "big.bin")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(51 << 20); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	_, e = s.Scan(root, []string{"big.bin"})
	got := wantError(t, e, wire.CodePolicyDenied, "policy_denied")
	if got.Data.Rule != "transfer.maxFileBytes" {
		t.Fatalf("rule %q", got.Data.Rule)
	}
	// A path that climbs and comes back is still refused: the root is a
	// boundary, not a starting point.
	if err := os.Symlink(big, filepath.Join(root, "out", "link.bin")); err == nil {
		if _, e := s.Scan(root, []string{"out/../out/link.bin"}); e == nil {
			t.Fatal("a path with .. was accepted")
		}
	}
}

// A pull serves its chunks from the source files on read: chunk, file and
// tar all read the same bytes, and a change to a source shows up as a
// short read rather than a wrong file.
func TestPullReadsOnDemand(t *testing.T) {
	s, _, home := newStore(t, Config{})
	root := t.TempDir()
	writeFile(t, root, "out/one.bin", strings.Repeat("x", ChunkSize), 0o644)
	writeFile(t, root, "out/two.txt", "hello", 0o640)
	writeFile(t, root, "secret.key", "k", 0o600)
	rec, e := s.BeginPull("local", root, []string{"out/one.bin", "out/two.txt"}, nil)
	if e != nil {
		t.Fatal(e)
	}
	if rec.State != StateCommitted || rec.Direction != DirectionPull || rec.Source != root || len(rec.Manifest.Files) != 2 {
		t.Fatalf("record %+v", rec)
	}
	if _, e := s.BeginPull("local", root, []string{"secret.key"}, nil); e == nil || e.Data.Rule != "transfer.sensitive" {
		t.Fatalf("a pull of a key was not refused: %v", e)
	}
	// Nothing but the manifest is stored: no chunks.
	if entries, _ := os.ReadDir(filepath.Join(transfersDir(home), rec.TransferID, "chunks")); len(entries) != 0 {
		t.Fatalf("a pull stored chunks: %v", entries)
	}
	r, n, e := s.ReadChunk(rec.TransferID, 1)
	if e != nil {
		t.Fatal(e)
	}
	got, _ := io.ReadAll(r)
	_ = r.Close()
	if n != 5 || string(got) != "hello" {
		t.Fatalf("chunk 1: %d %q", n, got)
	}
	f, r, e := s.OpenFile(rec.TransferID, "out/one.bin")
	if e != nil {
		t.Fatal(e)
	}
	buf := make([]byte, 16)
	// Windows keeps no mode bits: the store records 0 there by design.
	if _, err := io.ReadFull(r, buf); err != nil || !strings.HasPrefix(string(buf), "xxxx") || (runtime.GOOS != "windows" && f.Mode != 0o644) {
		t.Fatalf("file: %v %q %o", err, buf, f.Mode)
	}
	_ = r.Close()
	var archive bytes.Buffer
	if e := s.WriteTar(&archive, rec.TransferID); e != nil {
		t.Fatal(e)
	}
	names, bodies := readTar(t, &archive)
	if strings.Join(names, ",") != "out/one.bin,out/two.txt" || bodies["out/two.txt"] != "hello" {
		t.Fatalf("tar: %v", names)
	}
	// OpenFiles is the same stream for the proxy's push side.
	stream, err := OpenFiles(root, rec.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	all, _ := io.ReadAll(stream)
	_ = stream.Close()
	if len(all) != ChunkSize+5 || !bytes.HasSuffix(all, []byte("hello")) {
		t.Fatalf("stream %d bytes", len(all))
	}
	// A source that shrank: the read is short, never padded with the next file.
	writeFile(t, root, "out/two.txt", "hi", 0o640)
	var short bytes.Buffer
	if e := s.WriteTar(&short, rec.TransferID); e == nil {
		t.Fatal("a shrunk source streamed whole")
	}
}

// OpenSeekable answers a pull's file as the one on-disk file behind it,
// seekable for a Range-serving handler, and a push's file as none: its
// bytes span chunks, so the caller streams them. A path outside the
// manifest is refused as OpenFile refuses it.
func TestOpenSeekableServesAPullsFile(t *testing.T) {
	s, _, _ := newStore(t, Config{})
	root := t.TempDir()
	writeFile(t, root, "out/a.txt", "alpha", 0o644)
	rec, e := s.BeginPull("local", root, []string{"out/a.txt"}, nil)
	if e != nil {
		t.Fatal(e)
	}
	f, file, e := s.OpenSeekable(rec.TransferID, "out/a.txt")
	if e != nil || file == nil || f.SHA256 != hash("alpha") || f.Size != 5 {
		t.Fatalf("seekable: %+v %v %v", f, file, e)
	}
	buf := make([]byte, 2)
	if _, err := file.ReadAt(buf, 3); err != nil || string(buf) != "ha" {
		t.Fatalf("read at 3: %v %q", err, buf)
	}
	_ = file.Close()
	push, e := s.Begin(DirectionPush, "local", manifestFor(t, map[string]string{"a.txt": "alpha"}, "a.txt"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e := s.PutChunk(push.TransferID, 0, strings.NewReader("alpha"), hash("alpha")); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Commit(push.TransferID); e != nil {
		t.Fatal(e)
	}
	if f, file, e := s.OpenSeekable(push.TransferID, "a.txt"); e != nil || file != nil || f.Path != "a.txt" {
		t.Fatalf("a push's file is streamed, not seekable: %+v %v %v", f, file, e)
	}
	if _, _, e := s.OpenSeekable(rec.TransferID, "nope.txt"); e == nil || e.Code != wire.CodeInvalidParams {
		t.Fatalf("unknown path: %v", e)
	}
}

func TestWalkListsFilesUnderRoot(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "a.txt", "a", 0o644)
	writeFile(t, root, "d/b.txt", "b", 0o644)
	writeFile(t, root, "d/.env", "s", 0o600)
	files, err := Walk(root, func(rel string) bool { return strings.HasPrefix(rel, "d/") })
	if err != nil || strings.Join(files, ",") != "a.txt" {
		t.Fatalf("%v %v", files, err)
	}
	files, _ = Walk(root, nil)
	if strings.Join(files, ",") != "a.txt,d/.env,d/b.txt" {
		t.Fatalf("%v", files)
	}
}

func TestSignedURLs(t *testing.T) {
	_, priv := mustKey(t)
	key := URLKey(priv)
	if len(key) != 32 || !bytes.Equal(key, URLKey(priv)) {
		t.Fatal("the url key is not a stable 32 bytes")
	}
	if bytes.Equal(key, URLKey(nil)) || !bytes.Equal(URLKey(nil), URLKey(nil)) {
		t.Fatal("the fallback key is not random and stable")
	}
	now := time.Unix(1_800_000_000, 0)
	subject := "out/two.txt"
	exp := Expiry(now)
	sig := Sign(key, "t-abc", subject, exp)
	if exp != now.Add(URLTTL).Unix() {
		t.Fatal("expiry")
	}
	if err := Verify(key, "t-abc", subject, exp, sig, now); err != nil {
		t.Fatal(err)
	}
	if err := Verify(key, "t-abc", subject, exp, sig, now.Add(URLTTL-time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := Verify(key, "t-abc", subject, exp, sig, now.Add(URLTTL+time.Second)); err == nil || err.Error() != "expired" {
		t.Fatalf("expired: %v", err)
	}
	// The altered signature differs from the real one whatever its first
	// byte: a real signature starts with 00 one time in 256.
	altered := "00" + sig[2:]
	if altered == sig {
		altered = "01" + sig[2:]
	}
	for _, bad := range []struct{ id, sub, sig string }{
		{"t-abd", subject, sig}, {"t-abc", "out/one.bin", sig}, {"t-abc", subject, altered}, {"t-abc", subject, "zz"}, {"t-abc", subject, ""},
	} {
		if err := Verify(key, bad.id, bad.sub, exp, bad.sig, now); err == nil || err.Error() != "bad signature" {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	if err := Verify(URLKey(nil), "t-abc", subject, exp, sig, now); err == nil {
		t.Fatal("a signature verified under another key")
	}
	// The URL carries the subject in its query and the signature covers it.
	u := SignedURL(key, "/v1/transfer/t-abc/file", "t-abc", SubjectFile(subject), now, url.Values{"path": []string{subject}})
	parsed, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	if q := parsed.Query(); q.Get("path") != subject || q.Get("exp") != "1800000600" || q.Get("sig") != Sign(key, "t-abc", SubjectFile(subject), exp) {
		t.Fatalf("%s", u)
	}
	// A chunk's signature follows the protocol's {tx}|{n}|{exp} shape with
	// the subject chunk/<n>.
	if SubjectChunk(3) != "3" || Sign(key, "t", SubjectChunk(3), 7) != Sign(key, "t", "3", 7) {
		t.Fatal("chunk subject")
	}
	if SubjectFile("out/two.txt") != "file:out/two.txt" || SubjectBundle != "bundle.tar" {
		t.Fatal("file or bundle subject")
	}
	if Verify(key, "t-abc", subject, exp, sig, now.Add(URLTTL+time.Second)) != ErrURLExpired {
		t.Fatal("a stale url does not answer url_expired")
	}
}

func mustKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}
