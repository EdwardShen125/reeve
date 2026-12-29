package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/EdwardShen125/reeve/internal/identity"
)

// The PAIRED column reads the data root: "self" for the node whose key is
// under identity — read only, so a home with no key has no self — and "yes"
// for a node identity/pairings.json holds a credential for. A file that
// cannot be read knows nothing, which is "-": list is not the verb to fail
// on it. No home is no knowledge at all.
func TestHomePairedColumn(t *testing.T) {
	root := t.TempDir()
	const stranger = "ed19:0000000000000001"
	if got := homePairedColumn(root)(stranger); got != "-" {
		t.Fatalf("a home with no key and no pairings: %q", got)
	}
	// The read is identity.ReadNodeKey's, which creates nothing: not
	// the key, not the directory.
	if _, err := os.Stat(filepath.Join(root, "identity")); !os.IsNotExist(err) {
		t.Fatalf("the column read left an identity directory under a home that had none: %v", err)
	}
	key, err := identity.EnsureNodeKey(root) // the test may create one; list never does
	if err != nil {
		t.Fatal(err)
	}
	self := identity.NodeID(key.Public())
	if got := homePairedColumn(root)(self); got != "self" {
		t.Fatalf("the home's own node: %q, want self", got)
	}
	const paired = "ed19:0a0b0c0d0e0f1011"
	if err := identity.WritePairings(root, identity.PairingsFile{paired: {URL: "https://10.0.0.5:4747", Token: "t"}}); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{self: "self", paired: "yes", stranger: "-"} {
		if got := homePairedColumn(root)(id); got != want {
			t.Errorf("paired with %s: %q, want %q", id, got, want)
		}
	}
	// A damaged pairings file is no knowledge, never an empty map that
	// silently drops pairings; the self column stays.
	if err := os.WriteFile(identity.PairingsPath(root), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{self: "self", paired: "-"} {
		if got := homePairedColumn(root)(id); got != want {
			t.Errorf("with a damaged pairings file, %s: %q, want %q", id, got, want)
		}
	}
	// A damaged key is no self either: EnsureNodeKey refuses it, and list
	// reads past it rather than failing.
	if err := os.WriteFile(filepath.Join(root, "identity", "node.key"), []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := homePairedColumn(root)(self); got != "-" {
		t.Fatalf("a damaged key: %q, want \"-\"", got)
	}
	if homePairedColumn("") != nil {
		t.Fatal("no data root is no column knowledge, not a column")
	}
}

// list reads the data root the daemon was found under, and with a target
// named — another machine's fleet — this machine's own, whose pairings are
// still what "paired" means; one that cannot be resolved is none.
func TestListHome(t *testing.T) {
	if got := listHome("/flags", "/resolved"); got != "/resolved" {
		t.Fatalf("the resolved root lost to the flag: %q", got)
	}
	home := t.TempDir()
	t.Setenv("REEVE_HOME", home)
	if got := listHome("", ""); got != home {
		t.Fatalf("no flag, no root: %q, want $REEVE_HOME %q", got, home)
	}
	if got := listHome("/flags", ""); got != "/flags" {
		t.Fatalf("the --home flag: %q", got)
	}
	t.Setenv("REEVE_HOME", "")
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "") // Windows resolves the home from here, not from HOME
	if got := listHome("", ""); got != "" {
		t.Fatalf("nothing to resolve: %q, want \"\"", got)
	}
}
