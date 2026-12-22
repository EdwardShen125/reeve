package main

import (
	"path/filepath"
	"testing"

	"github.com/EdwardShen125/reeve/internal/identity"
)

// The fleet's paired-peer source is the pairings file, read at every
// refresh: a pairing stored after start is a peer without a restart.
func TestPairedPeersReadsThePairingsFile(t *testing.T) {
	root := t.TempDir()
	src := pairedPeers(root)
	if got := src(); len(got) != 0 {
		t.Fatalf("no file, no pairing: %v", got)
	}
	if err := identity.WritePairings(root, identity.PairingsFile{
		"ed19:0a0b0c0d0e0f1011": {URL: "https://10.0.0.5:4747", Name: "dev-win"},
		"ed19:0a0b0c0d0e0f1022": {URL: "https://10.0.0.6:4747", Name: "mac"},
	}); err != nil {
		t.Fatal(err)
	}
	got := src()
	if len(got) != 2 || got["https://10.0.0.5:4747"] != "ed19:0a0b0c0d0e0f1011" || got["https://10.0.0.6:4747"] != "ed19:0a0b0c0d0e0f1022" {
		t.Fatalf("pairedPeers = %v", got)
	}
	if p := identity.PairingsPath(root); filepath.Dir(p) != filepath.Join(root, "identity") {
		t.Fatalf("pairings path %s is not under the root", p)
	}
}
