package secrets

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// openMixed is a store over dir with the fake keychain and the choice.
func openMixed(t *testing.T, dir string, kc keychain, choice Backend) *store {
	t.Helper()
	s, err := openWith(dir, testKey(), kc, choice, "ed19:0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	return s.(*store)
}

// held is the backend the index records for name.
func held(t *testing.T, s *store, name string) Backend {
	t.Helper()
	entries, err := s.index()
	if err != nil {
		t.Fatal(err)
	}
	return entries[name]
}

// A store with a keychain writes new values there, lists them from the
// index without asking the keychain, and reads them back after a reopen:
// nothing of the value is under the directory but the index.
func TestKeychainStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	kc := newFake()
	s := openMixed(t, dir, kc, BackendKeychain)
	if s.Backend() != BackendKeychain {
		t.Fatalf("Backend = %s", s.Backend())
	}
	if err := s.Set("LLAM_KEY", "sk-live-123"); err != nil {
		t.Fatal(err)
	}
	if held(t, s, "LLAM_KEY") != BackendKeychain || len(kc.items) != 1 {
		t.Fatalf("index says %s, keychain holds %d items", held(t, s, "LLAM_KEY"), len(kc.items))
	}
	if _, ok := kc.items[digest("ed19:0123456789abcdef", "LLAM_KEY")]; !ok {
		t.Fatal("the item is not under the digest of the node and the name")
	}
	if _, err := os.Stat(fileOf(dir, "LLAM_KEY")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a sealed file was written for a keychain value: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != indexFile {
		t.Fatalf("the directory holds more than the index: %v %v", entries, err)
	}
	kc.gets = 0
	names, err := s.Names()
	if err != nil || !slices.Equal(names, []string{"LLAM_KEY"}) {
		t.Fatalf("Names = %v, %v", names, err)
	}
	if kc.gets != 0 {
		t.Fatal("Names asked the keychain")
	}
	again := openMixed(t, dir, kc, BackendAuto)
	got, err := again.Get("LLAM_KEY")
	if err != nil || got != "sk-live-123" {
		t.Fatalf("Get after reopen = %q, %v", got, err)
	}
	if err := again.Set("LLAM_KEY", "sk-live-456"); err != nil {
		t.Fatal(err)
	}
	if kc.items[digest("ed19:0123456789abcdef", "LLAM_KEY")] != "sk-live-456" {
		t.Fatal("Set did not replace the keychain item")
	}
	if err := again.Delete("LLAM_KEY"); err != nil {
		t.Fatal(err)
	}
	if len(kc.items) != 0 || len(mustIndex(t, again)) != 0 {
		t.Fatalf("delete left %d items and %d entries", len(kc.items), len(mustIndex(t, again)))
	}
	if _, err := again.Get("LLAM_KEY"); !errors.Is(err, ErrNoSuchSecret) {
		t.Fatalf("Get after delete: %v", err)
	}
	if err := again.Delete("LLAM_KEY"); !errors.Is(err, ErrNoSuchSecret) {
		t.Fatalf("delete of a missing secret: %v", err)
	}
}

func mustIndex(t *testing.T, s *store) map[string]Backend {
	t.Helper()
	entries, err := s.index()
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

// The index says where each value is, so a mixed store reads each one from
// where it was written and a file of the same name is never read in place
// of a keychain value.
func TestMixedStoreReadsEachValueWhereItWasWritten(t *testing.T) {
	dir := t.TempDir()
	kc := newFake()
	kc.max = 10
	s := openMixed(t, dir, kc, BackendAuto)
	if err := s.Set("SMALL", "tiny"); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("BIG", "0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if held(t, s, "SMALL") != BackendKeychain || held(t, s, "BIG") != BackendFile {
		t.Fatalf("index: SMALL=%s BIG=%s", held(t, s, "SMALL"), held(t, s, "BIG"))
	}
	// A sealed file under SMALL's hash holds another value: the store must
	// not read it, because the index says the keychain holds SMALL.
	if err := s.writeFile("SMALL", []byte("from-the-file")); err != nil {
		t.Fatal(err)
	}
	again := openMixed(t, dir, kc, BackendAuto)
	if got, err := again.Get("SMALL"); err != nil || got != "tiny" {
		t.Fatalf("SMALL = %q, %v", got, err)
	}
	if got, err := again.Get("BIG"); err != nil || got != "0123456789abcdef" {
		t.Fatalf("BIG = %q, %v", got, err)
	}
	names, err := again.Names()
	if err != nil || !slices.Equal(names, []string{"BIG", "SMALL"}) {
		t.Fatalf("Names = %v, %v", names, err)
	}
	// A file-only store (daemon.OpenSecrets) reads the file and refuses
	// the keychain value by name: never the file under the same hash.
	files := open(t, dir, testKey()).(*store)
	if got, err := files.Get("BIG"); err != nil || got != "0123456789abcdef" {
		t.Fatalf("file-only Get of a file value = %q, %v", got, err)
	}
	_, err = files.Get("SMALL")
	var u *UnavailableError
	if !errors.As(err, &u) || !errors.Is(err, ErrKeychainUnavailable) || u.Name != "SMALL" {
		t.Fatalf("file-only Get of a keychain value: %v", err)
	}
	if err := files.Delete("SMALL"); !errors.Is(err, ErrKeychainUnavailable) {
		t.Fatalf("file-only Delete of a keychain value: %v", err)
	}
	if err := files.Set("SMALL", "x"); !errors.Is(err, ErrKeychainUnavailable) {
		t.Fatalf("file-only Set of a keychain name: %v", err)
	}
	if len(kc.items) != 1 {
		t.Fatal("a file-only store touched the keychain")
	}
}

// The index says keychain and the keychain cannot be reached: the answer
// is UnavailableError naming the digest, never the value under the same
// hash on disk, and never ErrNoSuchSecret (the value is set).
func TestKeychainGoneIsUnavailableNotMissing(t *testing.T) {
	dir := t.TempDir()
	kc := newFake()
	s := openMixed(t, dir, kc, BackendKeychain)
	if err := s.Set("K", "keychain-value"); err != nil {
		t.Fatal(err)
	}
	if err := s.writeFile("K", []byte("file-value")); err != nil {
		t.Fatal(err)
	}
	kc.unavailable = true
	got, err := s.Get("K")
	var u *UnavailableError
	if !errors.As(err, &u) || errors.Is(err, ErrNoSuchSecret) {
		t.Fatalf("Get with the keychain gone = %q, %v", got, err)
	}
	if u.Digest != digest("ed19:0123456789abcdef", "K") || u.Name != "K" {
		t.Fatalf("UnavailableError names %q / %q", u.Digest, u.Name)
	}
	text := err.Error()
	if !strings.Contains(text, u.Digest) || strings.Contains(text, "K: ") || strings.Contains(text, "file-value") || strings.Contains(text, "keychain-value") {
		t.Fatalf("error text names the digest and neither the name nor a value: %q", text)
	}
	if !strings.Contains(text, "no session") {
		t.Fatalf("error text loses the keychain's own reason: %q", text)
	}
	// Delete keeps the entry: the value may still be in the keychain.
	if err := s.Delete("K"); !errors.Is(err, ErrKeychainUnavailable) {
		t.Fatalf("Delete with the keychain gone: %v", err)
	}
	if held(t, s, "K") != BackendKeychain {
		t.Fatal("a failed delete dropped the index entry")
	}
	// Names comes from the index, so the secret is still listed.
	if names, _ := s.Names(); !slices.Equal(names, []string{"K"}) {
		t.Fatalf("Names with the keychain gone = %v", names)
	}
	// An item the keychain no longer holds reads as not set, so doctor
	// says so and `set` writes it again; the file under the same hash is
	// still not read.
	kc.unavailable = false
	delete(kc.items, u.Digest)
	if _, err := s.Get("K"); !errors.Is(err, ErrNoSuchSecret) || !strings.Contains(err.Error(), "K") {
		t.Fatalf("Get of a vanished keychain item: %v", err)
	}
	if err := s.Set("K", "again"); err != nil || kc.items[u.Digest] != "again" {
		t.Fatalf("Set of a vanished keychain item: %v", err)
	}
	// Delete of an entry whose item is gone clears the entry.
	delete(kc.items, u.Digest)
	if err := s.Delete("K"); !errors.Is(err, ErrNoSuchSecret) || len(mustIndex(t, s)) != 0 {
		t.Fatalf("Delete of a vanished item: %v, entries %v", err, mustIndex(t, s))
	}
}

// A name keeps the backend it was first written under: a re-set replaces
// the value in place and never moves it, and a value the keychain declines
// goes to the file under auto (the index says so) and is refused under
// keychain.
func TestANameKeepsItsBackend(t *testing.T) {
	dir := t.TempDir()
	kc := newFake()
	kc.max = 8
	files := open(t, dir, testKey())
	if err := files.Set("OLD", "file-value"); err != nil {
		t.Fatal(err)
	}
	s := openMixed(t, dir, kc, BackendAuto)
	if err := s.Set("OLD", "still-file"); err != nil {
		t.Fatal(err)
	}
	if held(t, s, "OLD") != BackendFile || kc.puts != 0 {
		t.Fatalf("a re-set moved OLD to the keychain (index %s, puts %d)", held(t, s, "OLD"), kc.puts)
	}
	if got, _ := s.Get("OLD"); got != "still-file" {
		t.Fatalf("OLD = %q", got)
	}
	// A new value the keychain declines goes to the file under auto.
	if err := s.Set("TOO_BIG", "0123456789"); err != nil {
		t.Fatal(err)
	}
	if held(t, s, "TOO_BIG") != BackendFile {
		t.Fatalf("a declined value went to %s under auto", held(t, s, "TOO_BIG"))
	}
	if got, _ := s.Get("TOO_BIG"); got != "0123456789" {
		t.Fatalf("TOO_BIG = %q", got)
	}
	// Under keychain the same value is refused, naming the limit.
	strict := openMixed(t, dir, kc, BackendKeychain)
	err := strict.Set("REFUSED", "0123456789")
	if !errors.Is(err, ErrBadValue) || !strings.Contains(err.Error(), "REFUSED") || strings.Contains(err.Error(), "0123456789") {
		t.Fatalf("a declined value under keychain: %v", err)
	}
	if _, ok := mustIndex(t, strict)["REFUSED"]; ok {
		t.Fatal("a refused value left an index entry")
	}
	// A keychain name re-set with a value the keychain declines is an
	// error, not a move to the file.
	if err := s.Set("K", "small"); err != nil {
		t.Fatal(err)
	}
	err = s.Set("K", "0123456789")
	if !errors.Is(err, ErrBadValue) || held(t, s, "K") != BackendKeychain || kc.items[digest("ed19:0123456789abcdef", "K")] != "small" {
		t.Fatalf("a declined re-set of a keychain name: %v (index %s)", err, held(t, s, "K"))
	}
}

// An index written before the keychain (M5.2: a JSON array of names) reads
// as every name under the file backend, and the next write is the new
// layout.
func TestLegacyIndexReadsAsFiles(t *testing.T) {
	dir := t.TempDir()
	s := openMixed(t, dir, nil, BackendFile)
	if err := s.Set("A", "value-of-a"); err != nil {
		t.Fatal(err)
	}
	// Rewrite the index in the M5.2 layout.
	raw, err := sealedIndex(t, s, `["A"]`)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(indexPath(dir), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err := s.index()
	if err != nil || entries["A"] != BackendFile || len(entries) != 1 {
		t.Fatalf("legacy index read as %v, %v", entries, err)
	}
	kc := newFake()
	mixed := openMixed(t, dir, kc, BackendAuto)
	if got, err := mixed.Get("A"); err != nil || got != "value-of-a" {
		t.Fatalf("Get of a legacy entry: %q, %v", got, err)
	}
	if err := mixed.Set("B", "value-of-b"); err != nil {
		t.Fatal(err)
	}
	entries = mustIndex(t, mixed)
	if entries["A"] != BackendFile || entries["B"] != BackendKeychain {
		t.Fatalf("after a write: %v", entries)
	}
	// The file on disk is the object layout now.
	raw, err = os.ReadFile(indexPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	plain, ok := mixed.open(raw, []byte(indexFile))
	if !ok || string(plain) != `{"A":"file","B":"keychain"}` {
		t.Fatalf("index layout on disk: %q", plain)
	}
	// An index naming a backend this build does not know is unreadable,
	// never guessed.
	if raw, err = sealedIndex(t, mixed, `{"A":"file","B":"tpm"}`); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(indexPath(dir), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = mixed.Names(); !errors.Is(err, ErrIndexUnreadable) {
		t.Fatalf("an unknown backend in the index: %v", err)
	}
}

// sealedIndex seals text the way the index is sealed.
func sealedIndex(t *testing.T, s *store, text string) ([]byte, error) {
	t.Helper()
	return s.seal([]byte(text), []byte(indexFile))
}

// indexPath is the index file under dir.
func indexPath(dir string) string { return filepath.Join(dir, indexFile) }

// Get still works by name when the index cannot be read: the store asks
// the keychain first and then the files, and a keychain that cannot be
// reached is still an UnavailableError.
func TestGetWithoutAReadableIndex(t *testing.T) {
	dir := t.TempDir()
	kc := newFake()
	s := openMixed(t, dir, kc, BackendKeychain)
	if err := s.Set("K", "in-keychain"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(indexPath(dir), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Get("K"); err != nil || got != "in-keychain" {
		t.Fatalf("Get with an unreadable index: %q, %v", got, err)
	}
	if _, err := s.Get("NOPE"); !errors.Is(err, ErrNoSuchSecret) {
		t.Fatalf("a missing secret with an unreadable index: %v", err)
	}
	kc.unavailable = true
	if _, err := s.Get("K"); !errors.Is(err, ErrKeychainUnavailable) {
		t.Fatalf("Get with the index and the keychain both gone: %v", err)
	}
	if _, err := s.Names(); !errors.Is(err, ErrIndexUnreadable) {
		t.Fatalf("Names with an unreadable index: %v", err)
	}
	if err := s.Set("K", "x"); !errors.Is(err, ErrIndexUnreadable) {
		t.Fatalf("Set with an unreadable index: %v", err)
	}
}

// Delete of a name the index does not list also clears a keychain item
// under its digest, so an orphan of a failed Set cannot linger.
func TestDeleteUnlistedClearsTheKeychain(t *testing.T) {
	kc := newFake()
	s := openMixed(t, t.TempDir(), kc, BackendKeychain)
	d := digest("ed19:0123456789abcdef", "ORPHAN")
	kc.items[d] = "orphan"
	if err := s.Delete("ORPHAN"); !errors.Is(err, ErrNoSuchSecret) {
		t.Fatalf("delete of an unlisted name: %v", err)
	}
	if _, ok := kc.items[d]; ok {
		t.Fatal("the orphan stayed in the keychain")
	}
}

// The file store's own rules still hold through the composite: the file
// leg of every test above is the sealed file, byte for byte.
func TestFileStoreIsUnchangedUnderAuto(t *testing.T) {
	dir := t.TempDir()
	s := openMixed(t, dir, nil, BackendAuto)
	if s.Backend() != BackendFile {
		t.Fatalf("Backend without a keychain = %s", s.Backend())
	}
	if err := s.Set("LLAM_KEY", "sk-live-123\nsecond line"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(fileOf(dir, "LLAM_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(raw), nonceLen+len("sk-live-123\nsecond line")+16; got != want {
		t.Fatalf("file layout changed: %d bytes, want %d", got, want)
	}
	files := open(t, dir, testKey())
	if got, err := files.Get("LLAM_KEY"); err != nil || got != "sk-live-123\nsecond line" {
		t.Fatalf("Get through Open = %q, %v", got, err)
	}
}
