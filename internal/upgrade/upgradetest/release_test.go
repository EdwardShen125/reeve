package upgradetest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/EdwardShen125/reeve/internal/upgrade"
)

// A release made here resolves under its key for the real platform, its
// archive downloads, hashes and extracts to the bytes put in it; a
// tampered archive fails the hash; and the real vectors still verify
// under their own key.
func TestReleaseServesAVerifiableDownloadableRelease(t *testing.T) {
	body := []byte("#!/bin/sh\necho new\n")
	r := NewRelease(t, "9.9.9", []Archive{BinaryArchive(t, runtime.GOOS, runtime.GOARCH, body)})
	a := r.Asset(t)
	if a.Name == "" || a.Size == 0 {
		t.Fatalf("asset = %+v", a)
	}
	dir := t.TempDir()
	// The manifest's urls are the server's own, so the asset downloads.
	path, err := upgrade.FetchAsset(context.Background(), a, dir, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Hits("/"+a.Name) != 1 {
		t.Fatalf("hits = %d", r.Hits("/"+a.Name))
	}
	bin, err := upgrade.ExtractBinary(path, runtime.GOOS, dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(bin)
	if err != nil || string(got) != string(body) {
		t.Fatalf("extracted %q, %v", got, err)
	}
	r.Tamper("/"+a.Name, []byte("something else"))
	if _, err := upgrade.FetchAsset(context.Background(), a, dir, 0, nil); !errors.Is(err, upgrade.ErrVerify) {
		t.Fatalf("a tampered archive: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, a.Name+".part")); !os.IsNotExist(err) {
		t.Fatalf("a refused archive left its .part: %v", err)
	}
	manifest, sig, pub := Vectors(t)
	if err := upgrade.VerifyManifest(manifest, sig, string(pub)); err != nil {
		t.Fatalf("the real vectors: %v", err)
	}
	if len(ThisBinary(t)) == 0 {
		t.Fatal("this binary has no bytes")
	}
}
