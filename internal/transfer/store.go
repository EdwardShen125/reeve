// Package transfer is the file transfer store (DESIGN FR8, PROTOCOL section
// 8.3): a manifest goes first, the bytes follow as 4 MiB chunks over the
// binary endpoints, and nothing lands under the destination before every
// sha256 verified. One store per data root, under <home>/transfers/<id>/:
//
//	transfers/<id>/manifest.json   the manifest as accepted
//	transfers/<id>/state.json      state, bytes received, created and expiry
//	transfers/<id>/chunks/<n>      chunk n of the stream, written atomically
//
// The stream is the manifest's files concatenated in order and cut into
// chunks, the same on both sides, so a pull's chunks are a push's chunks.
// A push stores what the sender uploads; a pull keeps only the manifest
// and reads its chunks from the source files on demand.
package transfer

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// ChunkSize is the one chunk size (PROTOCOL section 15: 4 MiB, fixed).
const ChunkSize = 4 << 20

// Transfer states.
const (
	StateReceiving = "receiving"
	StateCommitted = "committed"
	StateExpired   = "expired"
)

// Directions.
const (
	DirectionPush = "push"
	DirectionPull = "pull"
)

// Retention (PROTOCOL section 15): a receiving transfer that never completed
// is swept after an hour, a committed one after seven days.
const (
	ReceivingTTL = time.Hour
	CommittedTTL = 7 * 24 * time.Hour
)

// Default limits: 10 GiB per transfer, 50 MiB per file (policy.transfer).
const (
	DefaultMaxBytes     = 10 << 30
	DefaultMaxFileBytes = 50 << 20
)

// Dir is the store's directory under a data root.
func Dir(home string) string { return filepath.Join(home, "transfers") }

// Config is what a store enforces. Zero limits mean the defaults.
type Config struct {
	// MaxBytes caps a transfer's totalBytes.
	MaxBytes int64
	// MaxFileBytes caps any one file.
	MaxFileBytes int64
	// SensitiveExtra adds globs to the default sensitive deny list.
	SensitiveExtra []string
	// Now is the clock; time.Now when nil.
	Now func() time.Time
}

func (c Config) withDefaults() Config {
	if c.MaxBytes <= 0 {
		c.MaxBytes = DefaultMaxBytes
	}
	if c.MaxFileBytes <= 0 {
		c.MaxFileBytes = DefaultMaxFileBytes
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}

// Manifest is sent before any byte (PROTOCOL section 5). Sensitive is the
// sender's own declaration that the tree matched secret patterns; the
// target's deny list applies whatever it says.
type Manifest struct {
	ManifestHash string              `json:"manifestHash,omitempty"`
	Root         string              `json:"root,omitempty"`
	Files        []wire.ManifestFile `json:"files"`
	Chunks       []wire.Chunk        `json:"chunks,omitempty"`
	TotalBytes   int64               `json:"totalBytes"`
	ChunkSize    int                 `json:"chunkSize,omitempty"`
	Excluded     []wire.Excluded     `json:"excluded,omitempty"`
	Sensitive    bool                `json:"sensitive"`
}

// Digest is sha256(JCS(manifest without manifestHash)), the protocol's recipe.
func (m Manifest) Digest() (string, error) {
	m.ManifestHash = ""
	return wire.Hash(m)
}

// Record is one transfer's state on disk: what reeve.transfer.status
// returns and what state.json holds.
type Record struct {
	TransferID string `json:"transferId"`
	Direction  string `json:"direction"`
	State      string `json:"state"`
	// Principal is the subject that began the transfer.
	Principal string   `json:"principal"`
	Manifest  Manifest `json:"manifest"`
	// Source is the real directory a pull's paths are relative to.
	Source string `json:"source,omitempty"`
	// ReceivedBytes and ReceivedChunks count what a push has stored so far.
	ReceivedBytes  int64     `json:"receivedBytes"`
	ReceivedChunks []int     `json:"receivedChunks,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
	ExpiresAt      time.Time `json:"expiresAt"`
}

// Summary is what a finalize placed, for the audit row and the reply.
type Summary struct {
	Files int    `json:"files"`
	Bytes int64  `json:"bytes"`
	Dest  string `json:"dest"`
}

func (s Summary) String() string {
	return fmt.Sprintf("%d files, %d bytes -> %s", s.Files, s.Bytes, s.Dest)
}

// Store is the transfers under one data root. Safe for concurrent use:
// every mutation runs under one mutex, so the byte count and the state
// file never see two chunks land at once.
type Store struct {
	mu  sync.Mutex
	dir string
	cfg Config
}

// Open is a store over <home>/transfers with the given limits. The
// directory is created on the first begin, never before: a refused begin
// leaves nothing behind.
func Open(home string, cfg Config) *Store {
	return &Store{dir: Dir(home), cfg: cfg.withDefaults()}
}

// For is the process-wide store of a data root: the daemon has one, and
// every handler reaches it through here. The first call's limits hold.
func For(home string, cfg Config) *Store {
	if s, ok := stores.Load(home); ok {
		return s.(*Store)
	}
	s, _ := stores.LoadOrStore(home, Open(home, cfg))
	return s.(*Store)
}

var stores sync.Map

// Now is the store's clock.
func (s *Store) Now() time.Time { return s.cfg.Now() }

// NewID is a transfer id: t- plus 12 hex digits.
func NewID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return "t-" + hex.EncodeToString(b[:])
}

// ChunkCount is how many chunks a manifest's stream has.
func ChunkCount(total int64) int {
	return int((total + ChunkSize - 1) / ChunkSize)
}

// chunkSize is the stored size of chunk n.
func chunkSize(total int64, n int) int64 {
	last := total - int64(n)*ChunkSize
	return min(int64(ChunkSize), last)
}

// Begin validates a manifest and opens a receiving transfer for it. Every
// refusal (a malformed manifest, a sensitive path, a limit) comes before
// anything is written, so a refused begin stores no byte and no directory.
func (s *Store) Begin(direction, principal string, m Manifest) (*Record, *wire.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.begin(direction, principal, m, "")
}

// begin is Begin under the lock; source is a pull's root.
func (s *Store) begin(direction, principal string, m Manifest, source string) (*Record, *wire.Error) {
	m = normalize(m)
	if e := s.checkManifest(&m); e != nil {
		return nil, e
	}
	hash, err := m.Digest()
	if err != nil {
		return nil, paramErr("manifest", "manifest does not hash: %v", err)
	}
	if m.ManifestHash != "" && m.ManifestHash != hash {
		return nil, paramErr("manifest_hash", "manifestHash %s does not match the manifest (%s)", m.ManifestHash, hash)
	}
	m.ManifestHash = hash
	now := s.Now().UTC()
	rec := &Record{
		TransferID: NewID(), Direction: direction, State: StateReceiving, Principal: principal,
		Manifest: m, Source: source, CreatedAt: now, ExpiresAt: now.Add(ReceivingTTL),
	}
	if direction == DirectionPull {
		// Nothing arrives for a pull: its bytes are read from the source
		// on demand, so it is complete the moment it exists.
		rec.State, rec.ExpiresAt = StateCommitted, now.Add(CommittedTTL)
	}
	if err := s.writeRecord(rec); err != nil {
		_ = os.RemoveAll(s.transferDir(rec.TransferID))
		return nil, internal(err)
	}
	return rec, nil
}

// normalize fills what the sender left out and canonicalizes what it sent:
// hashes as sha256:<hex>, the chunk size, the byte totals, the modes.
func normalize(m Manifest) Manifest {
	if m.ChunkSize == 0 {
		m.ChunkSize = ChunkSize
	}
	if m.Files == nil {
		m.Files = []wire.ManifestFile{}
	}
	// Paths are validated as sent in checkManifest: a path that climbs or
	// is absolute is refused, never cleaned into a different one.
	for i := range m.Files {
		m.Files[i].SHA256 = strings.TrimPrefix(m.Files[i].SHA256, "sha256:")
		m.Files[i].Mode &= 0o777
	}
	return m
}

// checkManifest is every refusal a manifest can meet at begin.
func (s *Store) checkManifest(m *Manifest) *wire.Error {
	if len(m.Files) == 0 {
		return paramErr("manifest", "the manifest names no files")
	}
	if m.ChunkSize != ChunkSize {
		return paramErr("chunkSize", "chunkSize %d is not %d", m.ChunkSize, ChunkSize)
	}
	var total int64
	seen := map[string]bool{}
	for i := range m.Files {
		f := &m.Files[i]
		if !validPath(f.Path) {
			return paramErr("path", "manifest path %q is not a clean relative path", f.Path)
		}
		if runtime.GOOS == "windows" && windowsReserved(f.Path) {
			return paramErr("path", "manifest path %q has a name windows cannot write", f.Path)
		}
		if seen[f.Path] {
			return paramErr("path", "manifest path %q is listed twice", f.Path)
		}
		seen[f.Path] = true
		if f.Size < 0 {
			return paramErr("size", "file %q has a negative size", f.Path)
		}
		if rule := s.SensitivePath(f.Path); rule != "" {
			return denied("transfer.sensitive", "%s matches the sensitive deny list (%s); exclude it or allow it in policy.transfer.sensitiveExtra", f.Path, rule)
		}
		if f.Size > s.cfg.MaxFileBytes {
			return denied("transfer.maxFileBytes", "file %s is %d bytes; policy.transfer.maxFileBytes is %d", f.Path, f.Size, s.cfg.MaxFileBytes)
		}
		total += f.Size
	}
	if total > s.cfg.MaxBytes {
		return denied("transfer.maxBytes", "the manifest is %d bytes; policy.transfer.maxBytes is %d", total, s.cfg.MaxBytes)
	}
	if m.TotalBytes != 0 && m.TotalBytes != total {
		return paramErr("totalBytes", "totalBytes %d is not the sum of the files (%d)", m.TotalBytes, total)
	}
	m.TotalBytes = total
	if len(m.Chunks) > 0 {
		if e := checkChunks(m); e != nil {
			return e
		}
	}
	for i := range m.Files {
		h, err := normalizeHash(m.Files[i].SHA256)
		if err != nil {
			return paramErr("sha256", "file %s: %v", m.Files[i].Path, err)
		}
		m.Files[i].SHA256 = h
	}
	return nil
}

// checkChunks validates a sender-supplied chunk list against the files.
func checkChunks(m *Manifest) *wire.Error {
	if len(m.Chunks) != ChunkCount(m.TotalBytes) {
		return paramErr("chunks", "the manifest lists %d chunks; its %d bytes need %d", len(m.Chunks), m.TotalBytes, ChunkCount(m.TotalBytes))
	}
	for i, c := range m.Chunks {
		if c.Index != i || c.Offset != int64(i)*ChunkSize || c.Size != chunkSize(m.TotalBytes, i) {
			return paramErr("chunks", "chunk %d is not at offset %d with size %d", i, int64(i)*ChunkSize, chunkSize(m.TotalBytes, i))
		}
		if c.Compressed {
			return paramErr("chunks", "chunk %d is compressed; compression is not in this revision", i)
		}
		h, err := normalizeHash(c.SHA256)
		if err != nil {
			return paramErr("sha256", "chunk %d: %v", i, err)
		}
		m.Chunks[i].SHA256 = h
	}
	return nil
}

// normalizeHash accepts sha256:<hex> or bare hex and answers sha256:<hex>.
func normalizeHash(h string) (string, error) {
	h = strings.TrimPrefix(h, "sha256:")
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != sha256.Size {
		return "", errors.New("sha256 is not 64 hex digits")
	}
	return "sha256:" + strings.ToLower(h), nil
}

// validPath reports whether p is a clean slash-separated relative path
// under the destination root: no empty part, no "." or "..", no backslash
// (a separator is a slash on the wire), no NUL, no drive letter.
func validPath(p string) bool {
	if p == "" || p == "." || strings.ContainsAny(p, "\\\x00") {
		return false
	}
	if path.Clean(p) != p || strings.HasPrefix(p, "/") {
		return false
	}
	if len(p) >= 2 && p[1] == ':' {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// windowsReserved reports whether any part of p is a name windows cannot
// write: CON, NUL, AUX, PRN, COM1-9, LPT1-9, or a part ending in a dot or
// a space (ARCHITECTURE, transfer finalize).
func windowsReserved(p string) bool {
	for _, part := range strings.Split(p, "/") {
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return true
		}
		name := strings.ToUpper(strings.TrimSuffix(part, filepath.Ext(part)))
		switch name {
		case "CON", "NUL", "AUX", "PRN":
			return true
		}
		if len(name) == 4 && (strings.HasPrefix(name, "COM") || strings.HasPrefix(name, "LPT")) && name[3] >= '1' && name[3] <= '9' {
			return true
		}
	}
	return false
}

// The default sensitive deny list (DESIGN FR8): the target refuses these
// whatever the sender excluded, naming the path.
var (
	sensitiveDirs   = []string{".ssh", ".aws", ".gnupg"}
	sensitiveNames  = []string{".env", ".git-credentials", ".npmrc", ".netrc", "credentials"}
	sensitiveExts   = []string{".pem", ".key", ".p12", ".pfx", ".kdbx"}
	sensitivePrefix = []string{"id_rsa", "id_ed25519"}
)

// SensitivePath returns the rule that makes p sensitive, or "".
func (s *Store) SensitivePath(p string) string {
	p = strings.ToLower(p)
	parts := strings.Split(p, "/")
	for _, d := range sensitiveDirs {
		if slices.Contains(parts, d) {
			return d + "/"
		}
	}
	base := parts[len(parts)-1]
	for _, n := range sensitiveNames {
		if base == n || (n == ".env" && strings.HasPrefix(base, ".env.")) {
			return n
		}
	}
	for _, e := range sensitiveExts {
		if strings.HasSuffix(base, e) {
			return "*" + e
		}
	}
	for _, pre := range sensitivePrefix {
		if strings.HasPrefix(base, pre) {
			return pre + "*"
		}
	}
	for _, g := range s.cfg.SensitiveExtra {
		if globDeep(strings.ToLower(g), p) {
			return g
		}
	}
	return ""
}

// globDeep matches a pattern against p, against its base name, and against
// every suffix of p at a part boundary, so "id_*" and "**/id_*" both hit
// src/keys/id_rsa.
func globDeep(pattern, p string) bool {
	pattern = strings.TrimPrefix(pattern, "**/")
	for i := 0; ; i++ {
		if ok, _ := path.Match(pattern, p[i:]); ok {
			return true
		}
		j := strings.IndexByte(p[i:], '/')
		if j < 0 {
			return false
		}
		i += j
	}
}

// PutChunk stores chunk n of a push from r. The body is read into a
// temporary file while it is hashed; it is renamed into place only when its
// digest is the declared one and its size is what the manifest says, so a
// refused chunk leaves the previous one, or nothing, exactly as it was.
func (s *Store) PutChunk(id string, n int, r io.Reader, declared string) (*Record, *wire.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, e := s.receiving(id, DirectionPush)
	if e != nil {
		return nil, e
	}
	total := rec.Manifest.TotalBytes
	if n < 0 || n >= ChunkCount(total) {
		return nil, chunkErr("chunk_range", "chunk %d is outside 0..%d", n, ChunkCount(total)-1)
	}
	want, err := normalizeHash(declared)
	if err != nil {
		return nil, chunkErr("chunk_hash", "X-Reeve-Chunk-Sha256 is not a sha256")
	}
	if len(rec.Manifest.Chunks) == ChunkCount(total) && rec.Manifest.Chunks[n].SHA256 != want {
		return nil, chunkErr("chunk_hash", "chunk %d is not the chunk the manifest names", n)
	}
	size := chunkSize(total, n)
	name := s.chunkPath(id, n)
	if st, err := os.Stat(name); err == nil {
		got, err := fileDigest(name)
		if err != nil {
			return nil, internal(err)
		}
		if got != want {
			return nil, chunkErr("chunk_exists", "chunk %d already exists with another digest", n)
		}
		if st.Size() != size {
			return nil, chunkErr("chunk_exists", "chunk %d already exists with another size", n)
		}
		// The same bytes again: nothing to do (PROTOCOL section 8.3).
		return rec, nil
	}
	if rec.ReceivedBytes+size > total || rec.ReceivedBytes+size > s.cfg.MaxBytes {
		return nil, chunkErr("tx_limit", "chunk %d would push the transfer past its manifest or policy.transfer.maxBytes", n)
	}
	tmp, err := os.CreateTemp(filepath.Dir(name), ".chunk-*")
	if err != nil {
		return nil, internal(err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) //nolint:errcheck // gone once renamed; a failure leaves nothing
	h := sha256.New()
	got, cerr := io.CopyN(io.MultiWriter(tmp, h), r, size+1)
	if cerr != nil && !errors.Is(cerr, io.EOF) {
		_ = tmp.Close()
		return nil, chunkErr("chunk_size", "chunk %d could not be read: %v", n, cerr)
	}
	if err := tmp.Close(); err != nil {
		return nil, internal(err)
	}
	if got != size {
		return nil, chunkErr("chunk_size", "chunk %d is %d bytes; the manifest says %d", n, got, size)
	}
	if "sha256:"+hex.EncodeToString(h.Sum(nil)) != want {
		return nil, chunkErr("chunk_hash", "chunk %d does not match X-Reeve-Chunk-Sha256", n)
	}
	if err := os.Rename(tmpName, name); err != nil {
		return nil, internal(err)
	}
	rec.ReceivedBytes += size
	rec.ReceivedChunks = append(rec.ReceivedChunks, n)
	slices.Sort(rec.ReceivedChunks)
	if err := s.writeRecord(rec); err != nil {
		return nil, internal(err)
	}
	return rec, nil
}

// receiving loads a transfer and checks it is still receiving, in the
// direction the caller expects.
func (s *Store) receiving(id, direction string) (*Record, *wire.Error) {
	rec, e := s.Get(id)
	if e != nil {
		return nil, e
	}
	if rec.Direction != direction {
		return nil, chunkErr("tx_direction", "transfer %s is a %s", id, rec.Direction)
	}
	if rec.State != StateReceiving {
		return nil, expiredErr("transfer %s is %s", id, rec.State)
	}
	return rec, nil
}

// Commit verifies a push whole: every chunk present with its size, every
// file hashing to its sha256, and nothing past the manifest's bytes. Only
// then is the transfer committed; a mismatch leaves it receiving.
func (s *Store) Commit(id string) (*Record, *wire.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, e := s.receiving(id, DirectionPush)
	if e != nil {
		return nil, e
	}
	if e := s.verifyChunks(rec); e != nil {
		return nil, e
	}
	if err := s.verifyFiles(rec); err != nil {
		return nil, transferErr("file_hash", "%v", err)
	}
	rec.State, rec.ExpiresAt = StateCommitted, s.Now().UTC().Add(CommittedTTL)
	if err := s.writeRecord(rec); err != nil {
		return nil, internal(err)
	}
	return rec, nil
}

// verifyChunks checks that every chunk file exists with the size the
// manifest implies, and with the digest the manifest lists when it does.
func (s *Store) verifyChunks(rec *Record) *wire.Error {
	m := &rec.Manifest
	for n := range ChunkCount(m.TotalBytes) {
		name := s.chunkPath(rec.TransferID, n)
		st, err := os.Stat(name)
		if err != nil {
			return transferErr("chunk_missing", "chunk %d has not arrived", n)
		}
		if st.Size() != chunkSize(m.TotalBytes, n) {
			return transferErr("chunk_size", "chunk %d is %d bytes; the manifest says %d", n, st.Size(), chunkSize(m.TotalBytes, n))
		}
		if len(m.Chunks) == 0 {
			continue
		}
		got, err := fileDigest(name)
		if err != nil {
			return internal(err)
		}
		if got != m.Chunks[n].SHA256 {
			return transferErr("chunk_hash", "chunk %d does not match its manifest digest", n)
		}
	}
	return nil
}

// verifyFiles streams the chunks in order and hashes each file's bytes
// against its sha256.
func (s *Store) verifyFiles(rec *Record) error {
	parts, err := s.parts(rec)
	if err != nil {
		return err
	}
	r, err := openAt(parts, 0)
	if err != nil {
		return err
	}
	defer r.Close() //nolint:errcheck // read-only
	for _, f := range rec.Manifest.Files {
		h := sha256.New()
		n, err := io.CopyN(h, r, f.Size)
		if err != nil || n != f.Size {
			return fmt.Errorf("file %s is %d bytes; the manifest says %d", f.Path, n, f.Size)
		}
		if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != f.SHA256 {
			return fmt.Errorf("file %s does not match its sha256", f.Path)
		}
	}
	return nil
}

// Get is one transfer's record. A transfer past its expiry reads as
// expired until the sweep removes it.
func (s *Store) Get(id string) (*Record, *wire.Error) {
	if !validID(id) {
		return nil, paramErr("transferId", "transferId %q is not a transfer id", id)
	}
	raw, err := os.ReadFile(filepath.Join(s.transferDir(id), "state.json"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, notFound(id)
		}
		return nil, internal(err)
	}
	var rec Record
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, internal(err)
	}
	if rec.State != StateExpired && s.Now().After(rec.ExpiresAt) {
		rec.State = StateExpired
	}
	return &rec, nil
}

// List is every transfer, oldest first.
func (s *Store) List() ([]*Record, *wire.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.list()
}

// list is List under the lock.
func (s *Store) list() ([]*Record, *wire.Error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return []*Record{}, nil
		}
		return nil, internal(err)
	}
	var out []*Record
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		rec, we := s.Get(e.Name())
		if we != nil {
			continue
		}
		out = append(out, rec)
	}
	slices.SortStableFunc(out, func(a, b *Record) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return out, nil
}

// Discard removes a transfer whatever its state. An unknown id is an error.
func (s *Store) Discard(id string) *wire.Error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, e := s.Get(id); e != nil {
		return e
	}
	if err := os.RemoveAll(s.transferDir(id)); err != nil {
		return internal(err)
	}
	return nil
}

// Sweep removes every expired transfer and returns their ids.
func (s *Store) Sweep() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	recs, e := s.list()
	if e != nil {
		return nil, e
	}
	var gone []string
	for _, r := range recs {
		if r.State != StateExpired {
			continue
		}
		if err := os.RemoveAll(s.transferDir(r.TransferID)); err != nil {
			return gone, err
		}
		gone = append(gone, r.TransferID)
	}
	return gone, nil
}

// fileDigest is the sha256:<hex> of a file's bytes.
func fileDigest(name string) (string, error) {
	// #nosec G304 -- a chunk under the store's own directory.
	f, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close() //nolint:errcheck // read-only
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func validID(id string) bool {
	if len(id) < 3 || !strings.HasPrefix(id, "t-") {
		return false
	}
	return strings.IndexFunc(id[2:], func(c rune) bool { return !strings.ContainsRune("0123456789abcdef", c) }) < 0
}

func (s *Store) transferDir(id string) string { return filepath.Join(s.dir, id) }

func (s *Store) chunkPath(id string, n int) string {
	return filepath.Join(s.dir, id, "chunks", strconv.Itoa(n))
}

// writeRecord persists a record and its manifest, creating the transfer
// directory on the first write. Both files are written atomically.
func (s *Store) writeRecord(rec *Record) error {
	dir := s.transferDir(rec.TransferID)
	for _, d := range []string{dir, filepath.Join(dir, "chunks")} {
		// #nosec G301 -- the chunks are the user's own files in transit; the home is 0700 already.
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	state, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	manifest, err := json.MarshalIndent(rec.Manifest, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, "state.json"), state); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, "manifest.json"), manifest)
}

// writeAtomic writes data to name through a temporary file and a rename.
func writeAtomic(name string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(name), "."+filepath.Base(name)+"-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) //nolint:errcheck // gone once renamed
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// #nosec G302 -- a state file the owner reads back; 0644 matches the chunks beside it.
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return err
	}
	return os.Rename(tmpName, name)
}

func internal(err error) *wire.Error {
	return wire.NewError(wire.CodeInternalError, "internal_error", "the transfer store failed: "+err.Error())
}

func notFound(id string) *wire.Error {
	return paramErr("transfer_unknown", "unknown transfer %q", id)
}

func paramErr(reason, format string, args ...any) *wire.Error {
	return wire.Errf(wire.CodeInvalidParams, reason, format, args...)
}

func denied(rule, format string, args ...any) *wire.Error {
	e := wire.Errf(wire.CodePolicyDenied, "policy_denied", format, args...)
	e.Data.Rule, e.Data.Detail = rule, e.Message
	return e
}

func transferErr(reason, format string, args ...any) *wire.Error {
	return wire.Errf(wire.CodeTransferFailed, reason, format, args...)
}

func chunkErr(reason, format string, args ...any) *wire.Error {
	return transferErr(reason, format, args...)
}

func expiredErr(format string, args ...any) *wire.Error {
	return transferErr("tx_expired", format, args...)
}
