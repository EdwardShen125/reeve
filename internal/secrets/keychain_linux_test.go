package secrets

import (
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const linuxValue = "sk-live-the-value-that-must-not-be-echoed"

// Put, Get and Remove ask secret-tool by digest: the value is on stdin
// only, the label is reeve, and the name is nowhere.
func TestSecretToolArgv(t *testing.T) {
	r := &recordedRun{reply: map[string]answer{
		"store --account=0123abcd":  {},
		"lookup --account=0123abcd": {stdout: []byte(linuxValue)},
		"clear --account=0123abcd":  {},
	}}
	kc := &secretToolKeychain{path: "/usr/bin/secret-tool", run: r.run}
	if err := kc.Put("0123abcd", linuxValue); err != nil {
		t.Fatal(err)
	}
	if got, err := kc.Get("0123abcd"); err != nil || got != linuxValue {
		t.Fatalf("Get = %q, %v", got, err)
	}
	if err := kc.Remove("0123abcd"); err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"/usr/bin/secret-tool", "store", "--label=reeve", "--service=reeve", "--account=0123abcd"},
		{"/usr/bin/secret-tool", "lookup", "--service=reeve", "--account=0123abcd"},
		{"/usr/bin/secret-tool", "clear", "--service=reeve", "--account=0123abcd"},
	}
	if !slices.EqualFunc(r.argvs(), want, slices.Equal[[]string, string]) {
		t.Fatalf("argv = %v, want %v", r.argvs(), want)
	}
	if string(r.calls[0].stdin) != linuxValue {
		t.Fatalf("store stdin = %q", r.calls[0].stdin)
	}
	for i, c := range r.calls {
		for _, a := range c.argv {
			if strings.Contains(a, linuxValue) {
				t.Fatalf("call %d carries the value in argv: %v", i, c.argv)
			}
		}
		if i > 0 && len(c.stdin) != 0 {
			t.Fatalf("call %d was given the value on stdin", i)
		}
	}
	// A value with a newline is the whole of stdin; lookup prints it back
	// byte for byte.
	r = &recordedRun{reply: map[string]answer{
		"store --account=0123abcd":  {},
		"lookup --account=0123abcd": {stdout: []byte("first\nsecond\n")},
	}}
	kc.run = r.run
	if err := kc.Put("0123abcd", "first\nsecond\n"); err != nil {
		t.Fatal(err)
	}
	if got, err := kc.Get("0123abcd"); err != nil || got != "first\nsecond\n" {
		t.Fatalf("Get = %q, %v", got, err)
	}
}

// secret-tool answers 1 for a missing item and for a service it could not
// reach: stderr tells them apart, and both texts name the digest only.
func TestSecretToolErrors(t *testing.T) {
	cases := map[string]struct {
		reply map[string]answer
		op    func(kc *secretToolKeychain) error
		want  error
	}{
		"lookup: not found (exit 1, no stderr)": {
			reply: map[string]answer{"lookup --account=0123abcd": {exit: 1}},
			op:    func(kc *secretToolKeychain) error { _, err := kc.Get("0123abcd"); return err },
			want:  ErrNoSuchSecret,
		},
		"lookup: no service (exit 1 with stderr)": {
			reply: map[string]answer{"lookup --account=0123abcd": {exit: 1, stderr: []byte("secret-tool: The name org.freedesktop.secrets was not provided by any .service files\n")}},
			op:    func(kc *secretToolKeychain) error { _, err := kc.Get("0123abcd"); return err },
			want:  ErrKeychainUnavailable,
		},
		"store: refused": {
			reply: map[string]answer{"store --account=0123abcd": {exit: 1, stderr: []byte("secret-tool: Cannot create an item in a locked collection\n")}},
			op:    func(kc *secretToolKeychain) error { return kc.Put("0123abcd", linuxValue) },
			want:  ErrKeychainUnavailable,
		},
		"clear: refused": {
			reply: map[string]answer{"clear --account=0123abcd": {exit: 1, stderr: []byte("secret-tool: Cannot lock\n")}},
			op:    func(kc *secretToolKeychain) error { return kc.Remove("0123abcd") },
			want:  ErrKeychainUnavailable,
		},
		"clear: nothing to clear is success": {
			reply: map[string]answer{"clear --account=0123abcd": {}},
			op:    func(kc *secretToolKeychain) error { return kc.Remove("0123abcd") },
			want:  nil,
		},
	}
	for name, tc := range cases {
		kc := &secretToolKeychain{path: "/usr/bin/secret-tool", run: (&recordedRun{reply: tc.reply}).run}
		err := tc.op(kc)
		if !errors.Is(err, tc.want) || (err == nil) != (tc.want == nil) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
			continue
		}
		if err == nil || errors.Is(err, ErrNoSuchSecret) {
			// Success, or the sentinel alone: the store names the secret.
			continue
		}
		if !strings.Contains(err.Error(), "0123abcd") || strings.Contains(err.Error(), linuxValue) {
			t.Errorf("%s: the error names the digest and not a value: %v", name, err)
		}
		if tc.want == ErrKeychainUnavailable && !strings.Contains(err.Error(), "secret-tool:") {
			t.Errorf("%s: the error loses the tool's reason: %v", name, err)
		}
	}
	// The tool missing from PATH is the platform without a keychain.
	if _, lookErr := exec.LookPath("secret-tool"); lookErr != nil {
		kc, err := newSecretToolKeychain(execRun)
		if kc != nil || !errors.Is(err, ErrKeychainUnavailable) || !strings.Contains(err.Error(), "secret-tool") {
			t.Fatalf("secret-tool is missing and the keychain opened: %v", err)
		}
	}
}

// The platform: without secret-tool (the CI runner) auto falls back to the
// files and keychain is a startup error; with it, the real Secret Service
// round trip, or its error path when there is no session.
func TestSecretServiceOnThisMachine(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenWith(dir, testKey(), Options{Backend: BackendAuto, NodeID: "ed19:0123456789abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	// A nil *secretToolKeychain in an interface is not nil: keep it out.
	var held keychain
	kc, probeErr := newSecretToolKeychain(execRun)
	if probeErr == nil {
		held = kc
		probeErr = kc.probe()
	}
	if probeErr != nil {
		if !errors.Is(probeErr, ErrKeychainUnavailable) {
			t.Fatalf("probe: %v", probeErr)
		}
		t.Logf("no usable Secret Service (%v); auto fell back to the files", probeErr)
		if s.(*store).Backend() != BackendFile {
			t.Fatalf("Backend = %s", s.(*store).Backend())
		}
		assertKeychainGone(t, held, probeErr)
		return
	}
	if s.(*store).Backend() != BackendKeychain {
		t.Fatalf("Backend = %s", s.(*store).Backend())
	}
	d := digest(t.Name(), "LLAM_KEY")
	t.Cleanup(func() { _ = kc.Remove(d) })
	for _, v := range []string{"sk-live-123", "first\nsecond\n", "名前-key", strings.Repeat("x", 9000)} {
		if err := kc.Put(d, v); err != nil {
			t.Fatalf("Put: %v", err)
		}
		got, err := kc.Get(d)
		if err != nil || got != v {
			t.Fatalf("Get = %d bytes, %v; want %d bytes", len(got), err, len(v))
		}
	}
	if err := kc.Remove(d); err != nil {
		t.Fatal(err)
	}
	if _, err := kc.Get(d); !errors.Is(err, ErrNoSuchSecret) {
		t.Fatalf("Get after clear: %v", err)
	}
}
