package secrets

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// scripted is the security tool answering a write of canaryValue: the add
// succeeds, and the two reads hand back what was written.
func scripted(value string) *recordedRun {
	return &recordedRun{reply: map[string]answer{
		"add-generic-password -w":  {},
		"find-generic-password -g": {stdout: []byte("password: \"" + value + "\"\n")},
		"find-generic-password -w": {stdout: []byte(value + "\n")},
		"delete-generic-password":  {stdout: []byte("password has been deleted.\n")},
	}}
}

// Put: the value travels on stdin only (the -w prompt form reads it, and
// asks for it twice), the name never reaches the tool, and the digest is
// the account under the service reeve.
func TestSecurityPutKeepsTheValueOffTheCommandLine(t *testing.T) {
	r := scripted(canaryValue)
	kc := &securityKeychain{path: "/usr/bin/security", run: r.run}
	if err := kc.Put("0123abcd", canaryValue); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) == 0 {
		t.Fatal("the tool was not run")
	}
	add := r.calls[0]
	if want := []string{"/usr/bin/security", "add-generic-password", "-U", "-s", "reeve", "-a", "0123abcd", "-w"}; !slices.Equal(add.argv, want) {
		t.Fatalf("add argv = %v, want %v", add.argv, want)
	}
	if string(add.stdin) != canaryValue+"\n"+canaryValue+"\n" {
		t.Fatalf("add stdin = %q, want the value twice", add.stdin)
	}
	for i, argv := range r.argvs() {
		for _, arg := range argv {
			if strings.Contains(arg, canaryValue) {
				t.Fatalf("call %d carries the value in argv: %v", i, argv)
			}
		}
		if slices.Contains(argv, "LLAM_KEY") {
			t.Fatalf("call %d carries the name: %v", i, argv)
		}
	}
	for i, c := range r.calls[1:] {
		want := []string{"/usr/bin/security", "find-generic-password", "-s", "reeve", "-a", "0123abcd", "-g"}
		if i == 1 {
			// A printable value is read again verbatim with -w.
			want[len(want)-1] = "-w"
		}
		if !slices.Equal(c.argv, want) {
			t.Fatalf("read-back %d argv = %v, want %v", i, c.argv, want)
		}
		if len(c.stdin) != 0 {
			t.Fatal("the read-back was given the value")
		}
	}
	if len(r.calls) != 3 {
		t.Fatalf("the write took %d runs, want add, -g and -w", len(r.calls))
	}
}

// Get reads `-g`, which says the form: 0x-hex decodes to the bytes; a
// quoted printable value is read again with -w, verbatim.
func TestSecurityGetReadsBothForms(t *testing.T) {
	hexValue := "名前-key" // not printable ASCII: the tool prints it as hex
	r := &recordedRun{reply: map[string]answer{
		"find-generic-password -g": {stdout: []byte("keychain: \"/x\"\nattributes:\n    \"acct\"<blob>=\"0123abcd\"\npassword: 0x" + strings.ToUpper(hexOf(hexValue)) + "\n")},
		"find-generic-password -w": {stdout: []byte(hexValue + "\n")},
	}}
	kc := &securityKeychain{path: "/usr/bin/security", run: r.run}
	got, err := kc.Get("0123abcd")
	if err != nil || got != hexValue {
		t.Fatalf("Get of a hex-form value = %q, %v", got, err)
	}
	if len(r.calls) != 1 {
		t.Fatalf("a hex-form value took %d runs", len(r.calls))
	}
	r = scripted("abc")
	kc.run = r.run
	if got, err := kc.Get("0123abcd"); err != nil || got != "abc" {
		t.Fatalf("Get of a quoted value = %q, %v", got, err)
	}
	if len(r.calls) != 2 || r.calls[1].argv[len(r.calls[1].argv)-1] != "-w" {
		t.Fatalf("a quoted value is read verbatim with -w: %v", r.argvs())
	}
	// A value ending in a newline keeps it: -w adds exactly one.
	r = &recordedRun{reply: map[string]answer{
		"find-generic-password -g": {stdout: []byte("password: \"abc\"\n")},
		"find-generic-password -w": {stdout: []byte("abc\n\n")},
	}}
	kc.run = r.run
	if got, err := kc.Get("0123abcd"); err != nil || got != "abc\n" {
		t.Fatalf("Get of a value ending in a newline = %q, %v", got, err)
	}
	// The mixed form (hex, then a quoted rendering) decodes the hex.
	r = &recordedRun{reply: map[string]answer{
		"find-generic-password -g": {stdout: []byte("password: 0x610962  \"a\\011b\"\n")},
	}}
	kc.run = r.run
	if got, err := kc.Get("0123abcd"); err != nil || got != "a\tb" {
		t.Fatalf("Get of the mixed form = %q, %v", got, err)
	}
}

// Every failure names the digest and the tool's own reason, and neither
// the name nor the value: the tool was given neither.
func TestSecurityErrorsNameTheDigest(t *testing.T) {
	cases := map[string]struct {
		reply map[string]answer
		op    func(kc *securityKeychain) error
		want  error
	}{
		"get: item not found (exit 44)": {
			reply: map[string]answer{"find-generic-password -g": {exit: 44, stderr: []byte("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n")}},
			op:    func(kc *securityKeychain) error { _, err := kc.Get("0123abcd"); return err },
			want:  ErrNoSuchSecret,
		},
		"get: locked (exit 36)": {
			reply: map[string]answer{"find-generic-password -g": {exit: 36, stderr: []byte("security: SecKeychainSearchCopyNext: User interaction is not allowed.\n")}},
			op:    func(kc *securityKeychain) error { _, err := kc.Get("0123abcd"); return err },
			want:  ErrKeychainUnavailable,
		},
		"get: an empty password line (a write that did not take)": {
			reply: map[string]answer{"find-generic-password -g": {stdout: []byte("password: \n")}},
			op:    func(kc *securityKeychain) error { _, err := kc.Get("0123abcd"); return err },
			want:  ErrKeychainMismatch,
		},
		"put: refused (exit 36)": {
			reply: map[string]answer{"add-generic-password -w": {exit: 36, stderr: []byte("security: SecKeychainAddGenericPassword: User interaction is not allowed.\n")}},
			op:    func(kc *securityKeychain) error { return kc.Put("0123abcd", canaryValue) },
			want:  ErrKeychainUnavailable,
		},
		"delete: item not found (exit 44)": {
			reply: map[string]answer{"delete-generic-password 0123abcd": {exit: 44, stderr: []byte("security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n")}},
			op:    func(kc *securityKeychain) error { return kc.Remove("0123abcd") },
			want:  ErrNoSuchSecret,
		},
	}
	for name, tc := range cases {
		r := &recordedRun{reply: tc.reply}
		kc := &securityKeychain{path: "/usr/bin/security", run: r.run}
		err := tc.op(kc)
		if err == nil || !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
			continue
		}
		if tc.want == ErrNoSuchSecret {
			// The sentinel alone: the store names the secret around it.
			if err != ErrNoSuchSecret {
				t.Errorf("%s: not found wraps something else: %v", name, err)
			}
			continue
		}
		if !strings.Contains(err.Error(), "0123abcd") {
			t.Errorf("%s: the error does not name the digest: %v", name, err)
		}
		if strings.Contains(err.Error(), canaryValue) {
			t.Errorf("%s: the error carries the value: %v", name, err)
		}
		if tc.want == ErrKeychainUnavailable && !strings.Contains(err.Error(), "User interaction is not allowed") {
			t.Errorf("%s: the error loses the tool's reason: %v", name, err)
		}
	}
}

// Accepts is what the tool can take: the -w prompt reads one line of at
// most 128 bytes, so a longer value, or one with a line break, is declined
// with the limit named and the value not.
func TestSecurityAcceptsTheToolsLimits(t *testing.T) {
	kc := &securityKeychain{path: "/usr/bin/security"}
	if err := kc.Accepts(strings.Repeat("x", 128)); err != nil {
		t.Fatalf("128 bytes: %v", err)
	}
	for _, tc := range []struct {
		value string
		want  string
	}{
		{strings.Repeat("x", 129), "128"},
		{"名前-key-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789-0123456789", "128"},
		{"a\nb", "line break"},
		{"a\rb", "line break"},
	} {
		err := kc.Accepts(tc.value)
		if !errors.Is(err, ErrBadValue) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Accepts(%d bytes): %v", len(tc.value), err)
		}
		if strings.Contains(err.Error(), tc.value) {
			t.Errorf("Accepts echoes the value: %v", err)
		}
	}
}

// The tool may store less than it was given (a long line is cut at 128
// bytes, a mismatched prompt stores nothing, both with exit 0), so Put
// reads the item back: anything but the value it was given is removed and
// reported as a mismatch.
func TestSecurityPutVerifiesWhatTheToolStored(t *testing.T) {
	r := &recordedRun{reply: map[string]answer{
		"add-generic-password -w":  {},
		"find-generic-password -g": {stdout: []byte("password: \"cut-short\"\n")},
		"find-generic-password -w": {stdout: []byte("cut-short\n")},
		"delete-generic-password":  {},
	}}
	kc := &securityKeychain{path: "/usr/bin/security", run: r.run}
	err := kc.Put("0123abcd", canaryValue)
	if !errors.Is(err, ErrKeychainMismatch) {
		t.Fatalf("Put of a value the tool cut: %v", err)
	}
	last := r.calls[len(r.calls)-1].argv
	if !slices.Equal(last, []string{"/usr/bin/security", "delete-generic-password", "-s", "reeve", "-a", "0123abcd"}) {
		t.Fatalf("the cut item was not removed: %v", r.argvs())
	}
}

// probe: exit 44 (not found) means the keychain answered; anything else is
// a keychain that cannot be used.
func TestSecurityProbe(t *testing.T) {
	r := &recordedRun{reply: map[string]answer{"find-generic-password -g": {exit: 44}}}
	kc := &securityKeychain{path: "/usr/bin/security", run: r.run}
	if err := kc.probe(); err != nil {
		t.Fatalf("probe with exit 44: %v", err)
	}
	probe := r.calls[0].argv
	if !slices.Equal(probe, []string{"/usr/bin/security", "find-generic-password", "-s", "reeve", "-a", digest("", ""), "-g"}) {
		t.Fatalf("probe argv = %v", probe)
	}
	r = &recordedRun{reply: map[string]answer{"find-generic-password -g": {exit: 36, stderr: []byte("security: User interaction is not allowed.\n")}}}
	kc.run = r.run
	err := kc.probe()
	if !errors.Is(err, ErrKeychainUnavailable) || !strings.Contains(err.Error(), "User interaction is not allowed") {
		t.Fatalf("probe with exit 36: %v", err)
	}
}

// The real login keychain: write, read back, delete. When the keychain
// cannot be used (a locked or absent login keychain, no UI session) the
// test asserts that path instead: the probe is the expected condition.
func TestLoginKeychainRoundTrip(t *testing.T) {
	kc, err := newSecurityKeychain(execRun)
	if err != nil {
		t.Fatal(err)
	}
	if err := kc.probe(); err != nil {
		if !errors.Is(err, ErrKeychainUnavailable) {
			t.Fatalf("probe: %v", err)
		}
		t.Logf("no usable login keychain; asserting the error path: %v", err)
		assertKeychainGone(t, kc, err)
		return
	}
	d := digest(t.Name(), "LLAM_KEY")
	t.Cleanup(func() { _ = kc.Remove(d) })
	for _, v := range []string{"sk-live-123", "名前-key", strings.Repeat("x", 128), "a\"b\\c"} {
		if err := kc.Put(d, v); err != nil {
			t.Fatalf("Put: %v", err)
		}
		got, err := kc.Get(d)
		if err != nil || got != v {
			t.Fatalf("Get = %q (%d bytes), %v; want %d bytes", got, len(got), err, len(v))
		}
	}
	if err := kc.Remove(d); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := kc.Get(d); !errors.Is(err, ErrNoSuchSecret) {
		t.Fatalf("Get after Remove: %v", err)
	}
	if err := kc.Remove(d); !errors.Is(err, ErrNoSuchSecret) {
		t.Fatalf("Remove twice: %v", err)
	}
	// A value the tool cuts is refused by Accepts; Put without that check
	// is caught by the read-back and leaves no truncated item.
	if err := kc.Accepts(strings.Repeat("x", 129)); !errors.Is(err, ErrBadValue) {
		t.Fatalf("Accepts of 129 bytes: %v", err)
	}
	if err := kc.Put(d, strings.Repeat("x", 129)); !errors.Is(err, ErrKeychainMismatch) {
		t.Fatalf("Put of 129 bytes: %v", err)
	}
	if _, err := kc.Get(d); !errors.Is(err, ErrNoSuchSecret) {
		t.Fatalf("the cut item stayed: %v", err)
	}
	// A mismatched prompt stores nothing with exit 0: the read-back sees
	// an item with no value and removes it.
	if err := kc.Put(d, "a\rb"); !errors.Is(err, ErrKeychainMismatch) {
		t.Fatalf("Put of a value the prompt cannot carry: %v", err)
	}
	if _, err := kc.Get(d); !errors.Is(err, ErrNoSuchSecret) {
		t.Fatalf("the empty item stayed: %v", err)
	}
}

// The real keychain behind the real store: new values go to the login
// keychain under the digest, the index on disk says so, a reopen reads
// them, and delete leaves nothing behind.
func TestStoreOnTheLoginKeychain(t *testing.T) {
	kc, err := newSecurityKeychain(execRun)
	if err != nil {
		t.Fatal(err)
	}
	if err := kc.probe(); err != nil {
		t.Logf("no usable login keychain (%v); OpenWith(auto) must still open on the files", err)
		dir := t.TempDir()
		s, err := OpenWith(dir, testKey(), Options{Backend: BackendAuto, NodeID: "ed19:0123456789abcdef"})
		if err != nil {
			t.Fatal(err)
		}
		if s.(*store).Backend() != BackendFile {
			t.Fatalf("Backend = %s", s.(*store).Backend())
		}
		return
	}
	dir := t.TempDir()
	node := "ed19:" + hexOf(t.Name())[:16]
	t.Cleanup(func() {
		for _, n := range []string{"LLAM_KEY", "TOO_LONG"} {
			_ = kc.Remove(digest(node, n))
		}
	})
	s, err := OpenWith(dir, testKey(), Options{Backend: BackendAuto, NodeID: node})
	if err != nil {
		t.Fatal(err)
	}
	if s.(*store).Backend() != BackendKeychain {
		t.Fatalf("Backend = %s", s.(*store).Backend())
	}
	if err := s.Set("LLAM_KEY", canaryValue); err != nil {
		t.Fatal(err)
	}
	if held(t, s.(*store), "LLAM_KEY") != BackendKeychain {
		t.Fatal("the index does not say keychain")
	}
	if _, err := os.Stat(fileOf(dir, "LLAM_KEY")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a file was written for a keychain value: %v", err)
	}
	got, err := kc.Get(digest(node, "LLAM_KEY"))
	if err != nil || got != canaryValue {
		t.Fatalf("the keychain holds %q, %v", got, err)
	}
	// A value the tool cannot hold goes to the sealed file and the index
	// says so.
	long := strings.Repeat("x", 129)
	if err := s.Set("TOO_LONG", long); err != nil {
		t.Fatal(err)
	}
	if held(t, s.(*store), "TOO_LONG") != BackendFile {
		t.Fatal("a 129-byte value went to the keychain")
	}
	again, err := OpenWith(dir, testKey(), Options{Backend: BackendAuto, NodeID: node})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := again.Get("LLAM_KEY"); err != nil || got != canaryValue {
		t.Fatalf("Get after reopen = %q, %v", got, err)
	}
	if got, err := again.Get("TOO_LONG"); err != nil || got != long {
		t.Fatalf("Get of the file value = %d bytes, %v", len(got), err)
	}
	names, err := again.Names()
	if err != nil || !slices.Equal(names, []string{"LLAM_KEY", "TOO_LONG"}) {
		t.Fatalf("Names = %v, %v", names, err)
	}
	for _, n := range names {
		if err := again.Delete(n); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := kc.Get(digest(node, "LLAM_KEY")); !errors.Is(err, ErrNoSuchSecret) {
		t.Fatalf("the keychain item survived delete: %v", err)
	}
	if entries, _ := filepath.Glob(filepath.Join(dir, "*")); len(entries) != 1 {
		t.Fatalf("files left behind: %v", entries)
	}
}
