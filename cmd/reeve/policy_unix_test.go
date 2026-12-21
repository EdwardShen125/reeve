//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The policy file `policy init` writes is the owner's alone: 0600, and the
// directory it lands in 0700. A mode is a Unix fact; Windows reports
// every file as 0666, so the question is asked here and not in the test
// every platform runs.
func TestPolicyInitWritesTheFileForTheOwnerAlone(t *testing.T) {
	home := t.TempDir()
	if _, err := runRoot(t, "policy", "init", "--home", home); err != nil {
		t.Fatalf("init: %v", err)
	}
	fi, err := os.Stat(filepath.Join(home, "config", "reeve.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("the file is %v, not 0600", fi.Mode().Perm())
	}
	dir, err := os.Stat(filepath.Join(home, "config"))
	if err != nil {
		t.Fatal(err)
	}
	if dir.Mode().Perm() != 0o700 {
		t.Fatalf("the directory is %v, not 0700", dir.Mode().Perm())
	}
}
