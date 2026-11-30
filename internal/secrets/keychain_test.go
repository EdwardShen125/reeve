package secrets

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

// canaryValue is the value no error, argv or log may ever carry.
const canaryValue = "sk-live-the-value-that-must-not-be-echoed"

// call is one run the recorded runner saw.
type call struct {
	argv  []string
	stdin []byte
}

// answer is what the recorded runner answers for one subcommand.
type answer struct {
	stdout []byte
	exit   int
	stderr []byte
}

// recordedRun answers a platform tool's subcommands from a script keyed by
// "subcommand last-argument" and records every argv and stdin it was
// given, so a test can prove what the tool was asked.
type recordedRun struct {
	calls []call
	reply map[string]answer
}

func (r *recordedRun) run(argv []string, stdin []byte) ([]byte, int, []byte, error) {
	r.calls = append(r.calls, call{slices.Clone(argv), bytes.Clone(stdin)})
	key := argv[1]
	if len(argv) > 2 {
		key += " " + argv[len(argv)-1]
	}
	a, ok := r.reply[key]
	if !ok {
		return nil, 2, []byte("no scripted answer for " + key), nil
	}
	return a.stdout, a.exit, a.stderr, nil
}

func (r *recordedRun) argvs() [][]string {
	var out [][]string
	for _, c := range r.calls {
		out = append(out, c.argv)
	}
	return out
}

func hexOf(s string) string {
	const digits = "0123456789abcdef"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteByte(digits[s[i]>>4])
		b.WriteByte(digits[s[i]&15])
	}
	return b.String()
}

// assertKeychainGone: with the keychain unusable (kc nil when the platform
// has no tool at all) every operation is an UnavailableError naming the
// digest, and the store falls back to the files under auto while keychain
// is a startup error.
func assertKeychainGone(t *testing.T, kc keychain, cause error) {
	t.Helper()
	if !errors.Is(cause, ErrKeychainUnavailable) || strings.Contains(cause.Error(), canaryValue) {
		t.Fatalf("the platform's reason: %v", cause)
	}
	if kc != nil {
		if _, err := kc.Get("0123abcd"); !errors.Is(err, ErrKeychainUnavailable) || !strings.Contains(err.Error(), "0123abcd") {
			t.Fatalf("Get with the keychain gone: %v", err)
		}
		if err := kc.Put("0123abcd", canaryValue); !errors.Is(err, ErrKeychainUnavailable) || strings.Contains(err.Error(), canaryValue) {
			t.Fatalf("Put with the keychain gone: %v", err)
		}
		if err := kc.Remove("0123abcd"); !errors.Is(err, ErrKeychainUnavailable) || !strings.Contains(err.Error(), "0123abcd") {
			t.Fatalf("Remove with the keychain gone: %v", err)
		}
	}
	dir := t.TempDir()
	s, err := OpenWith(dir, testKey(), Options{Backend: BackendAuto, NodeID: "ed19:0123456789abcdef"})
	if err != nil {
		t.Fatalf("OpenWith auto without a keychain: %v", err)
	}
	if s.(*store).Backend() != BackendFile {
		t.Fatalf("auto without a keychain chose %s", s.(*store).Backend())
	}
	if err := s.Set("K", canaryValue); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(fileOf(dir, "K")); err != nil {
		t.Fatalf("the fallback wrote no file: %v", err)
	}
	_, err = OpenWith(t.TempDir(), testKey(), Options{Backend: BackendKeychain, NodeID: "ed19:0123456789abcdef"})
	if !errors.Is(err, ErrKeychainUnavailable) || !strings.Contains(err.Error(), "secrets.backend: keychain") || strings.Contains(err.Error(), canaryValue) {
		t.Fatalf("OpenWith keychain without a keychain: %v", err)
	}
}

// fakeKeychain is a keychain the mixed-store rules run against: a map of
// digest to value, a switch that makes every call answer as a store that
// cannot be reached, and a size limit Accepts enforces.
type fakeKeychain struct {
	items       map[string]string
	unavailable bool
	max         int
	declined    func(value string) error
	puts, gets  int
}

func newFake() *fakeKeychain {
	return &fakeKeychain{items: map[string]string{}, max: MaxValueLen}
}

func (f *fakeKeychain) Get(d string) (string, error) {
	f.gets++
	if f.unavailable {
		return "", &unavailableError{digest: d, err: errors.New("no session")}
	}
	v, ok := f.items[d]
	if !ok {
		return "", ErrNoSuchSecret
	}
	return v, nil
}

func (f *fakeKeychain) Put(d, v string) error {
	if f.unavailable {
		return &unavailableError{digest: d, err: errors.New("no session")}
	}
	f.puts++
	f.items[d] = v
	return nil
}

func (f *fakeKeychain) Remove(d string) error {
	if f.unavailable {
		return &unavailableError{digest: d, err: errors.New("no session")}
	}
	if _, ok := f.items[d]; !ok {
		return ErrNoSuchSecret
	}
	delete(f.items, d)
	return nil
}

func (f *fakeKeychain) Accepts(v string) error {
	if f.declined != nil {
		return f.declined(v)
	}
	if len(v) > f.max {
		return declined(len(v), f.max, "bytes")
	}
	return nil
}

// TestDigestBindsTheNodeAndTheName: the keychain item's account is a
// hex sha256 over the node id and the name, so neither is in the keychain
// in the clear, and another node's store never reads this one's items.
func TestDigestBindsTheNodeAndTheName(t *testing.T) {
	d := digest("ed19:0123456789abcdef", "LLAM_KEY")
	if len(d) != 64 || strings.ToLower(d) != d {
		t.Fatalf("digest is %d chars: %s", len(d), d)
	}
	for _, s := range d {
		if !strings.ContainsRune("0123456789abcdef", s) {
			t.Fatalf("digest is not hex: %s", d)
		}
	}
	if d != digest("ed19:0123456789abcdef", "LLAM_KEY") {
		t.Fatal("the digest is not deterministic")
	}
	if d == digest("ed19:fedcba9876543210", "LLAM_KEY") {
		t.Fatal("another node's item has the same digest")
	}
	if d == digest("ed19:0123456789abcdef", "OTHER_KEY") {
		t.Fatal("another name has the same digest")
	}
	if strings.Contains(d, "LLAM") || strings.Contains(d, "ed19") {
		t.Fatal("the digest carries the name or the node id")
	}
	// A node id and a name that concatenate alike do not collide.
	if digest("ab", "c/d") == digest("ab/c", "d") && digest("ab", "c/d") == digest("a", "bc/d") {
		t.Fatal("node id and name are concatenated without a separator")
	}
}

// TestResolveBackend: file never asks the platform; keychain is an error
// without one; auto falls back to the files without a word.
func TestResolveBackend(t *testing.T) {
	probeErr := &unavailableError{err: errors.New("locked")}
	called := 0
	probe := func() (keychain, error) { called++; return newFake(), nil }
	failing := func() (keychain, error) { return nil, probeErr }

	kc, err := resolveBackend(BackendFile, probe)
	if err != nil || kc != nil || called != 0 {
		t.Fatalf("file: %v %v (probe called %d times)", kc, err, called)
	}
	kc, err = resolveBackend(BackendKeychain, probe)
	if err != nil || kc == nil || called != 1 {
		t.Fatalf("keychain with a keychain: %v %v", kc, err)
	}
	kc, err = resolveBackend(BackendKeychain, failing)
	if kc != nil || !errors.Is(err, ErrKeychainUnavailable) || !strings.Contains(err.Error(), "secrets.backend: keychain") {
		t.Fatalf("keychain without one: %v %v", kc, err)
	}
	kc, err = resolveBackend(BackendAuto, failing)
	if err != nil || kc != nil {
		t.Fatalf("auto without a keychain: %v %v", kc, err)
	}
	kc, err = resolveBackend(BackendAuto, probe)
	if err != nil || kc == nil {
		t.Fatalf("auto with a keychain: %v %v", kc, err)
	}
	if _, err = resolveBackend(Backend("maybe"), probe); err == nil || !strings.Contains(err.Error(), "maybe") {
		t.Fatalf("an unknown choice: %v", err)
	}
}

// TestOpenWithKeychainNeedsANodeID: the digest binds the item to the node.
func TestOpenWithKeychainNeedsANodeID(t *testing.T) {
	dir := t.TempDir()
	if _, err := openWith(dir, testKey(), newFake(), BackendKeychain, ""); err == nil {
		t.Fatal("a keychain store opened without the node id")
	}
	if _, err := openWith(dir, testKey(), nil, BackendFile, ""); err != nil {
		t.Fatalf("a file store needs no node id: %v", err)
	}
}

// The store's errors never carry the value, whichever backend failed.
func TestKeychainErrorsNeverCarryTheValue(t *testing.T) {
	const value = "the-value-that-must-not-be-echoed"
	kc := newFake()
	s, err := openWith(t.TempDir(), testKey(), kc, BackendKeychain, "ed19:0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set("K", value); err != nil {
		t.Fatal(err)
	}
	kc.unavailable = true
	errs := map[string]error{}
	errs["set of a new name"] = s.Set("NEW", value)
	errs["set of a held name"] = s.Set("K", value+"-2")
	_, errs["get"] = s.Get("K")
	errs["delete"] = s.Delete("K")
	for op, err := range errs {
		if err == nil {
			t.Fatalf("%s on an unavailable keychain succeeded", op)
		}
		if strings.Contains(err.Error(), value) {
			t.Fatalf("%s: the error carries the value: %v", op, err)
		}
		if !errors.Is(err, ErrKeychainUnavailable) {
			t.Fatalf("%s: %v", op, err)
		}
	}
	// A held name still reads as held; the entry survived.
	if held(t, s.(*store), "K") != BackendKeychain {
		t.Fatal("the failed operations dropped the entry")
	}
	// A declined value's error names the limit, not the value.
	kc.unavailable = false
	kc.declined = func(string) error { return declined(200, 128, "bytes") }
	err = s.Set("BIG", strings.Repeat("v", 200))
	if !errors.Is(err, ErrBadValue) || strings.Contains(err.Error(), strings.Repeat("v", 200)) || !strings.Contains(err.Error(), "BIG") {
		t.Fatalf("declined value: %v", err)
	}
}
