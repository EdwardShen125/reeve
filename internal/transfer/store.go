// Package transfer is the file transfer store (DESIGN FR8, PROTOCOL section
// 8.3): a manifest goes first, the bytes follow as 4 MiB chunks over the
// binary endpoints, and nothing lands under the destination before every
// sha256 verified. One store per data root, under <home>/transfers/:
//
//	transfers/chunks/<sha256 hex>   the chunk store, content-addressed and
//	                               shared by every transfer: a chunk whose
//	                               digest is already there is never stored
//	                               twice
//	transfers/<id>/manifest.json    the manifest as accepted
//	transfers/<id>/state.json       state, bytes received, created and expiry
//	transfers/<id>/stage/           the staging directory of a finalize,
//	                               moved into the destination whole, or
//	                               discarded whole on a mismatch
//	transfers/<id>/snap/            the snapshot of a pull by paths: the
//	                               files copied while they were hashed
//
// The stream is the manifest's files concatenated in order and cut into
// chunks, the same on both sides, so a pull's chunks are a push's chunks.
// A push stores what the sender uploads. A pull has two forms: a job's
// own artifacts, once the job ended, are read in place (only the manifest
// is kept, the chunks come from the source files on demand); a pull by
// paths reads a snapshot of its files, copied under the transfer's
// directory while they were hashed, kept pullTTL and bounded by the
// store's storeMaxBytes.
//
// A push's states: confirming (the manifest needs the orchestrator's
// confirmation, nothing is accepted), receiving, committed (verified
// whole), finalized (landed; the record goes after seven days, the landed
// files stay), expired.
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
	"strings"
	"sync"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// ChunkSize is the one chunk size (PROTOCOL section 15: 4 MiB, fixed).
const ChunkSize = 4 << 20

// Transfer states.
const (
	StateConfirming = "confirming"
	StateReceiving  = "receiving"
	StateCommitted  = "committed"
	StateFinalized  = "finalized"
	StateExpired    = "expired"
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

// Default limits: 10 GiB per transfer, 50 MiB per file, a confirmation
// asked over 50 MiB or over any excluded file (policy.transfer); a pull's
// snapshot kept a day for a resumed download, 20 GiB of snapshots in the
// store, 4096 files one pull may name.
const (
	DefaultMaxBytes      = 10 << 30
	DefaultMaxFileBytes  = 50 << 20
	DefaultConfirmBytes  = 50 << 20
	DefaultPullTTL       = 24 * time.Hour
	DefaultStoreMaxBytes = 20 << 30
	DefaultMaxFiles      = 4096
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
	// ConfirmBytes is the totalBytes over which a manifest opens
	// confirming (policy.transfer.confirmBytes).
	ConfirmBytes int64
	// PullTTL is how long a pull's snapshot is kept for a resumed
	// download (policy.transfer.pullTTL); DefaultPullTTL when zero.
	PullTTL time.Duration
	// StoreMaxBytes caps the bytes the store holds in pull snapshots
	// (policy.transfer.storeMaxBytes); over it the sweep drops the least
	// recently read snapshot first. DefaultStoreMaxBytes when zero.
	StoreMaxBytes int64
	// MaxFiles caps the files one pull names, a glob's matches included
	// (policy.transfer.maxFiles); DefaultMaxFiles when zero. A push's
	// manifest is bounded by the request body instead.
	MaxFiles int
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
	if c.ConfirmBytes <= 0 {
		c.ConfirmBytes = DefaultConfirmBytes
	}
	if c.PullTTL <= 0 {
		c.PullTTL = DefaultPullTTL
	}
	if c.StoreMaxBytes <= 0 {
		c.StoreMaxBytes = DefaultStoreMaxBytes
	}
	if c.MaxFiles <= 0 {
		c.MaxFiles = DefaultMaxFiles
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
	// Snapshot is set when a pull's bytes are a copy under the transfer's
	// own directory (Source then names it), made while they were hashed:
	// what a download reads is exactly what the manifest describes,
	// whatever the files under the original root do afterwards.
	Snapshot bool `json:"snapshot,omitempty"`
	// ReceivedBytes and ReceivedChunks count what a push has stored so
	// far, including the chunks that were already in the store when the
	// manifest arrived.
	ReceivedBytes  int64 `json:"receivedBytes"`
	ReceivedChunks []int `json:"receivedChunks,omitempty"`
	// ChunkDigests[n] is the digest chunk n must have: the manifest's own
	// when it lists its chunks, else the one the first upload declared.
	ChunkDigests []string `json:"chunkDigests,omitempty"`
	// Staged is where a finalized push landed, as the caller spelled it.
	Staged    string    `json:"staged,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// Status is what reeve.transfer.manifest, its confirmation and
// reeve.transfer.status answer: the record, where the chunks go, whether
// the manifest still needs its confirmation, the manifest paths the target
// refused, and the chunk numbers not yet in the store.
type Status struct {
	*Record
	UploadBase   string          `json:"uploadBase,omitempty"`
	NeedsConfirm bool            `json:"needsConfirm"`
	Excluded     []wire.Excluded `json:"excluded"`
	Missing      []int           `json:"missing"`
}

// StatusOf is the answer for a record. Excluded is empty: a path the target
// refuses refuses the manifest whole at the manifest call, since dropping
// a file would move every chunk boundary after it.
func (s *Store) StatusOf(rec *Record) *Status {
	st := &Status{Record: rec, NeedsConfirm: rec.State == StateConfirming, Excluded: []wire.Excluded{}, Missing: s.Missing(rec)}
	if rec.Direction == DirectionPush {
		st.UploadBase = "/v1/transfer/" + rec.TransferID + "/chunk/"
	}
	return st
}

// Missing is the chunk numbers not yet in the store for a push.
func (s *Store) Missing(rec *Record) []int {
	out := []int{}
	for n := range ChunkCount(rec.Manifest.TotalBytes) {
		if !slices.Contains(rec.ReceivedChunks, n) {
			out = append(out, n)
		}
	}
	return out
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
	// access is when a download last read a transfer (Touch), for the
	// order the byte cap drops snapshots in; in memory only.
	access map[string]time.Time
	// copying holds the ids of the snapshots being copied in this
	// process: a sweep spares them, whatever their record's date says.
	copying map[string]bool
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

// Begin validates a manifest and opens a transfer for it: a push opens
// confirming when the manifest names excluded files or exceeds
// ConfirmBytes, receiving otherwise, with every chunk already in the
// store counted as received; a pull opens committed. Every refusal (a
// malformed manifest, a sensitive path, a limit) comes before anything is
// written, so a refused begin stores no byte and no directory.
func (s *Store) Begin(direction, principal string, m Manifest) (*Record, *wire.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.begin(NewID(), direction, principal, m, "", false)
}

// begin is Begin under the lock. id names the transfer's directory, which
// a snapshot's already holds (its copy under snap/); source is a pull's
// root, the snapshot's when snapshot is set, and nothing for a push.
func (s *Store) begin(id, direction, principal string, m Manifest, source string, snapshot bool) (*Record, *wire.Error) {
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
		TransferID: id, Direction: direction, State: StateReceiving, Principal: principal,
		Manifest: m, Source: source, CreatedAt: now, ExpiresAt: now.Add(ReceivingTTL),
	}
	rec.ChunkDigests = make([]string, ChunkCount(m.TotalBytes))
	for i, c := range m.Chunks {
		rec.ChunkDigests[i] = c.SHA256
	}
	if direction == DirectionPull {
		// Nothing arrives for a pull: its bytes are read from the source
		// on demand, so it is complete the moment it exists. A snapshot
		// holds bytes of the store's own, so it goes after PullTTL, not
		// the seven days an in-place pull's manifest lasts.
		rec.State, rec.ExpiresAt = StateCommitted, now.Add(CommittedTTL)
		if snapshot {
			rec.Snapshot, rec.ExpiresAt = true, now.Add(s.cfg.PullTTL)
		}
	} else {
		if len(m.Excluded) > 0 || m.TotalBytes > s.cfg.ConfirmBytes {
			rec.State = StateConfirming
		}
		// A chunk the store already holds under its digest is received:
		// a second push of the same tree sends only what is missing.
		for n, d := range rec.ChunkDigests {
			if d != "" && s.stored(d, chunkSize(m.TotalBytes, n)) {
				s.received(rec, n, d)
			}
		}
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

// Confirm moves a confirming transfer to receiving once the caller sends
// back the manifest hash the manifest call answered. Anything else is
// refused and the transfer stays as it was.
func (s *Store) Confirm(id, manifestHash string) (*Record, *wire.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, e := s.Get(id)
	if e != nil {
		return nil, e
	}
	if rec.State == StateExpired {
		return nil, expiredErr("transfer %s is expired", id)
	}
	if rec.State != StateConfirming {
		return nil, transferErr("tx_state", "transfer %s is %s; only a confirming transfer is confirmed", id, rec.State)
	}
	want, err := normalizeHash(manifestHash)
	if err != nil || want != rec.Manifest.ManifestHash {
		return nil, paramErr("manifest_hash", "manifestHash is not the hash the manifest call answered (%s)", rec.Manifest.ManifestHash)
	}
	rec.State, rec.ExpiresAt = StateReceiving, s.Now().UTC().Add(ReceivingTTL)
	if err := s.writeRecord(rec); err != nil {
		return nil, internal(err)
	}
	return rec, nil
}

// PutChunk stores chunk n of a push from r. The body is read into a
// temporary file while it is hashed; it is renamed into the chunk store
// under its digest only when the digest is the declared one and its size
// is what the manifest says, so a refused chunk leaves the store exactly
// as it was. A chunk whose digest is already in the store is not read:
// it is reported received and nothing is stored twice.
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
	if rec.ChunkDigests[n] != "" && rec.ChunkDigests[n] != want {
		return nil, chunkErr("chunk_hash", "chunk %d is not the chunk the manifest names", n)
	}
	if slices.Contains(rec.ReceivedChunks, n) {
		return rec, nil
	}
	size := chunkSize(total, n)
	name := s.chunkFile(want)
	if s.stored(want, size) {
		// The store holds these bytes already (PROTOCOL section 8.3).
		s.received(rec, n, want)
		if err := s.writeRecord(rec); err != nil {
			return nil, internal(err)
		}
		return rec, nil
	}
	if rec.ReceivedBytes+size > total || rec.ReceivedBytes+size > s.cfg.MaxBytes {
		return nil, chunkErr("tx_limit", "chunk %d would push the transfer past its manifest or policy.transfer.maxBytes", n)
	}
	if err := os.MkdirAll(s.chunkDir(), 0o755); err != nil { //nolint:gosec // #nosec G301 -- the chunks are the user's own files in transit; the home is 0700 already.
		return nil, internal(err)
	}
	tmp, err := os.CreateTemp(s.chunkDir(), ".chunk-*")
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
	s.received(rec, n, want)
	if err := s.writeRecord(rec); err != nil {
		return nil, internal(err)
	}
	return rec, nil
}

// received notes chunk n under digest d: once, however many times it is
// reported.
func (s *Store) received(rec *Record, n int, d string) {
	if !slices.Contains(rec.ReceivedChunks, n) {
		rec.ReceivedChunks = append(rec.ReceivedChunks, n)
		slices.Sort(rec.ReceivedChunks)
		rec.ReceivedBytes += chunkSize(rec.Manifest.TotalBytes, n)
	}
	for len(rec.ChunkDigests) <= n {
		rec.ChunkDigests = append(rec.ChunkDigests, "")
	}
	rec.ChunkDigests[n] = d
}

// receiving loads a transfer and checks it is still receiving, in the
// direction the caller expects. A confirming one takes nothing until it
// is confirmed; any other state is gone for uploads.
func (s *Store) receiving(id, direction string) (*Record, *wire.Error) {
	rec, e := s.Get(id)
	if e != nil {
		return nil, e
	}
	if rec.Direction != direction {
		return nil, chunkErr("tx_direction", "transfer %s is a %s", id, rec.Direction)
	}
	if rec.State == StateConfirming {
		return nil, transferErr("tx_state", "transfer %s is confirming; confirm the manifest first", id)
	}
	if rec.State != StateReceiving {
		return nil, expiredErr("transfer %s is %s", id, rec.State)
	}
	return rec, nil
}

// Commit verifies a push whole: every chunk present under its digest with
// its size, every file hashing to its sha256. Only then is the transfer
// committed; any mismatch answers -32008 and discards the transfer's
// directory whole, so nothing of it is retried or landed.
func (s *Store) Commit(id string) (*Record, *wire.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, e := s.receiving(id, DirectionPush)
	if e != nil {
		return nil, e
	}
	return s.commit(rec)
}

// commit is Commit under the lock, for a transfer already known to be
// receiving.
func (s *Store) commit(rec *Record) (*Record, *wire.Error) {
	if e := s.verifyChunks(rec); e != nil {
		s.discard(rec.TransferID)
		return nil, e
	}
	if err := s.verifyFiles(rec); err != nil {
		s.discard(rec.TransferID)
		return nil, transferErr("file_hash", "%v", err)
	}
	rec.State, rec.ExpiresAt = StateCommitted, s.Now().UTC().Add(CommittedTTL)
	if err := s.writeRecord(rec); err != nil {
		return nil, internal(err)
	}
	return rec, nil
}

// verifyChunks checks that every chunk is in the store under the digest
// the transfer names for it, with the size the manifest implies, and
// hashing to that digest. A chunk that fails its digest is corrupt under
// its own name and leaves the shared store.
func (s *Store) verifyChunks(rec *Record) *wire.Error {
	total := rec.Manifest.TotalBytes
	for n := range ChunkCount(total) {
		d := ""
		if n < len(rec.ChunkDigests) {
			d = rec.ChunkDigests[n]
		}
		if d == "" {
			return transferErr("chunk_missing", "chunk %d has not arrived", n)
		}
		name := s.chunkFile(d)
		st, err := os.Stat(name)
		if errors.Is(err, fs.ErrNotExist) {
			return transferErr("chunk_missing", "chunk %d has not arrived", n)
		}
		if err != nil {
			return internal(err)
		}
		if st.Size() != chunkSize(total, n) {
			return transferErr("chunk_size", "chunk %d is %d bytes; the manifest says %d", n, st.Size(), chunkSize(total, n))
		}
		got, err := fileDigest(name)
		if err != nil {
			return internal(err)
		}
		if got != d {
			_ = os.Remove(name) //nolint:errcheck // corrupt under its own name; nothing may reuse it
			return transferErr("chunk_hash", "chunk %d in the store does not match its digest", n)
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

// Discard removes a transfer whatever its state: its record and its
// staging directory. An unknown id is an error.
func (s *Store) Discard(id string) *wire.Error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, e := s.Get(id); e != nil {
		return e
	}
	if err := os.RemoveAll(s.transferDir(id)); err != nil {
		return internal(err)
	}
	delete(s.access, id)
	return nil
}

// discard is Discard under the lock, for a transfer known to exist.
func (s *Store) discard(id string) {
	if err := os.RemoveAll(s.transferDir(id)); err != nil {
		_ = err // the next sweep finishes the job
	}
}

// Sweep removes every expired transfer, then the pull snapshots over the
// store's byte cap (the least recently read first), then the directories
// that hold no record and the chunk temporaries a crash left, both past
// ReceivingTTL; it returns the gone ids, expired, evicted and orphans,
// and then drops every stored chunk no transfer names any more. The
// files a finalized push landed stay: the inbox is not the store's.
func (s *Store) Sweep() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	recs, e := s.list()
	if e != nil {
		return nil, e
	}
	var gone []string
	var live []*Record
	for _, r := range recs {
		if s.copying[r.TransferID] {
			// A snapshot's copy holds it in this process; its date is
			// the copy's to settle.
			live = append(live, r)
			continue
		}
		// Expiry is a date, not a stored state (Get answers the same way).
		if r.State != StateExpired && !s.Now().After(r.ExpiresAt) {
			live = append(live, r)
			continue
		}
		s.discard(r.TransferID)
		delete(s.access, r.TransferID)
		gone = append(gone, r.TransferID)
	}
	gone = append(gone, s.evictSnapshots(live)...)
	orphans, err := s.sweepOrphans()
	gone = append(gone, orphans...)
	if err != nil {
		return gone, err
	}
	return gone, s.gcChunks()
}

// gcChunks removes the chunks under transfers/chunks that no transfer
// names. Files that are not a digest are left alone.
func (s *Store) gcChunks() error {
	recs, e := s.list()
	if e != nil {
		return e
	}
	keep := map[string]bool{}
	for _, r := range recs {
		for _, d := range r.ChunkDigests {
			if d != "" {
				keep[hexName(d)] = true
			}
		}
	}
	entries, err := os.ReadDir(s.chunkDir())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, ent := range entries {
		if !ent.IsDir() && isHex64(ent.Name()) && !keep[ent.Name()] {
			if err := os.Remove(filepath.Join(s.chunkDir(), ent.Name())); err != nil {
				return err
			}
		}
	}
	// An empty chunk store is no directory at all.
	_ = os.Remove(s.chunkDir()) //nolint:errcheck // fails when a chunk stays, which is fine
	return nil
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

// chunkDir is the content-addressed chunk store every transfer shares.
func (s *Store) chunkDir() string { return filepath.Join(s.dir, "chunks") }

// chunkFile is where a chunk with the digest d (sha256:<hex>) lives.
func (s *Store) chunkFile(d string) string { return filepath.Join(s.chunkDir(), hexName(d)) }

// stored reports whether a chunk with the digest d is in the store with
// the given size.
func (s *Store) stored(d string, size int64) bool {
	st, err := os.Stat(s.chunkFile(d))
	return err == nil && st.Size() == size
}

func hexName(d string) string { return strings.TrimPrefix(d, "sha256:") }

func isHex64(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// writeRecord persists a record and its manifest, creating the transfer
// directory on the first write. Both files are written atomically.
func (s *Store) writeRecord(rec *Record) error {
	dir := s.transferDir(rec.TransferID)
	// #nosec G301 -- the files are the user's own in transit; the home is 0700 already.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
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
