package secrets

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// The item's name in the Credential Manager is reeve/<digest>: the name
// and the value are in no attribute.
func TestCredentialTargetName(t *testing.T) {
	if got := credTarget("0123abcd"); got != `reeve/0123abcd` {
		t.Fatalf("target = %q", got)
	}
}

// The real Credential Manager: write, read back, replace, delete, with
// the leftover deleted even when an assertion fails. A generic credential
// holds a 2560-byte blob: a larger value is declined before the call.
func TestCredentialManagerRoundTrip(t *testing.T) {
	kc := &credKeychain{}
	if err := kc.probe(); err != nil {
		if !errors.Is(err, ErrKeychainUnavailable) {
			t.Fatalf("probe: %v", err)
		}
		t.Logf("no usable Credential Manager in this session (%v); asserting the error path", err)
		assertKeychainGone(t, kc, err)
		return
	}
	d := digest(t.Name(), "LLAM_KEY")
	t.Cleanup(func() { _ = kc.Remove(d) })
	for _, v := range []string{"sk-live-123", "first\nsecond\n", "名前-key", strings.Repeat("x", 2560), "a\x00"} {
		if err := kc.Put(d, v); err != nil {
			t.Fatalf("Put of %d bytes: %v", len(v), err)
		}
		got, err := kc.Get(d)
		if err != nil || got != v {
			t.Fatalf("Get = %q (%d bytes), %v; want %d bytes", got, len(got), err, len(v))
		}
	}
	if err := kc.Accepts(strings.Repeat("x", 2560)); err != nil {
		t.Fatalf("2560 bytes declined: %v", err)
	}
	err := kc.Accepts(strings.Repeat("x", 2561))
	if !errors.Is(err, ErrBadValue) || !strings.Contains(err.Error(), "2560") || strings.Contains(err.Error(), strings.Repeat("x", 2561)) {
		t.Fatalf("2561 bytes: %v", err)
	}
	if _, err := kc.Get(digest(t.Name(), "NOPE")); !errors.Is(err, ErrNoSuchSecret) {
		t.Fatalf("Get of a missing credential: %v", err)
	}
	if err := kc.Remove(digest(t.Name(), "NOPE")); !errors.Is(err, ErrNoSuchSecret) {
		t.Fatalf("Remove of a missing credential: %v", err)
	}
	if err := kc.Remove(d); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := kc.Get(d); !errors.Is(err, ErrNoSuchSecret) {
		t.Fatalf("Get after Remove: %v", err)
	}
	// The store behind it: a new value lands in the Credential Manager,
	// the index on disk says so, and a reopen reads it back.
	dir := t.TempDir()
	node := "ed19:" + hexOf(t.Name())[:16]
	s, err := OpenWith(dir, testKey(), Options{Backend: BackendAuto, NodeID: node})
	if err != nil {
		t.Fatal(err)
	}
	if s.(*store).Backend() != BackendKeychain {
		t.Fatalf("Backend = %s", s.(*store).Backend())
	}
	t.Cleanup(func() { _ = kc.Remove(digest(node, "LLAM_KEY")) })
	if err := s.Set("LLAM_KEY", "sk-live-123"); err != nil {
		t.Fatal(err)
	}
	if held(t, s.(*store), "LLAM_KEY") != BackendKeychain {
		t.Fatal("the index does not say keychain")
	}
	if got, err := kc.Get(digest(node, "LLAM_KEY")); err != nil || got != "sk-live-123" {
		t.Fatalf("the Credential Manager holds %q, %v", got, err)
	}
	again, err := OpenWith(dir, testKey(), Options{Backend: BackendAuto, NodeID: node})
	if err != nil {
		t.Fatal(err)
	}
	if names, err := again.Names(); err != nil || !slices.Equal(names, []string{"LLAM_KEY"}) {
		t.Fatalf("Names = %v, %v", names, err)
	}
	if got, err := again.Get("LLAM_KEY"); err != nil || got != "sk-live-123" {
		t.Fatalf("Get after reopen = %q, %v", got, err)
	}
	if err := again.Delete("LLAM_KEY"); err != nil {
		t.Fatal(err)
	}
	if _, err := kc.Get(digest(node, "LLAM_KEY")); !errors.Is(err, ErrNoSuchSecret) {
		t.Fatalf("the credential survived delete: %v", err)
	}
}
