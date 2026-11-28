package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/upgrade"
)

// writeDist is a GoReleaser dist: one archive per os/arch named the way
// .goreleaser.yaml names them, each holding the one binary, beside the
// files GoReleaser writes that are not archives.
func writeDist(t *testing.T, dist, version string) {
	t.Helper()
	if err := os.MkdirAll(dist, 0o755); err != nil {
		t.Fatal(err)
	}
	writeArchive(t, filepath.Join(dist, "reeve_"+version+"_linux_amd64.tar.gz"), "reeve", false)
	writeArchive(t, filepath.Join(dist, "reeve_"+version+"_darwin_arm64.tar.gz"), "reeve", false)
	writeArchive(t, filepath.Join(dist, "reeve_"+version+"_windows_amd64.zip"), "reeve.exe", true)
	for _, noise := range []string{"checksums.txt", "artifacts.json", "metadata.json", "config.yaml"} {
		if err := os.WriteFile(filepath.Join(dist, noise), []byte("{}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dist, "reeve_linux_amd64_v1"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func writeArchive(t *testing.T, path, member string, isZip bool) {
	t.Helper()
	body := []byte("#!/bin/sh\necho " + versionOf(path) + "\n")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if isZip {
		zw := zip.NewWriter(f)
		w, err := zw.CreateHeader(&zip.FileHeader{Name: member, Method: zip.Deflate})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: member, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
}

// versionOf reads the version back out of an archive's name.
func versionOf(path string) string {
	name := filepath.Base(path)
	name = strings.TrimSuffix(strings.TrimSuffix(name, ".tar.gz"), ".zip")
	return strings.Split(strings.TrimPrefix(name, "reeve_"), "_")[0]
}

func TestReleaseManifestWritesTheManifestAndPrintsTheSignCommand(t *testing.T) {
	dist := filepath.Join(t.TempDir(), "dist")
	writeDist(t, dist, "1.2.3")
	before := time.Now()
	out, err := runRoot(t, "release-manifest", "--dir", dist)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// The exact line to run, over the manifest just written.
	want := "minisign -S -m " + filepath.Join(dist, "manifest.json") + " -x " + filepath.Join(dist, "manifest.json.minisig") + ` -t "reeve 1.2.3"`
	if !strings.Contains(out, want) {
		t.Errorf("output lacks %q:\n%s", want, out)
	}
	// What the targets will read: the library parses it, and every number
	// is the file's.
	b, err := os.ReadFile(filepath.Join(dist, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := upgrade.ParseManifest(b)
	if err != nil {
		t.Fatalf("the manifest the verb wrote is refused by the library: %v", err)
	}
	if m.Version != "1.2.3" || len(m.Assets) != 3 {
		t.Fatalf("version %s, %d assets", m.Version, len(m.Assets))
	}
	if m.PublishedAt.Before(before.Add(-time.Second)) || m.PublishedAt.After(time.Now().Add(time.Second)) {
		t.Errorf("publishedAt = %v", m.PublishedAt)
	}
	wantOrder := []string{"darwin/arm64", "linux/amd64", "windows/amd64"}
	for i, a := range m.Assets {
		if a.OS+"/"+a.Arch != wantOrder[i] {
			t.Errorf("asset %d is %s/%s, want %s", i, a.OS, a.Arch, wantOrder[i])
		}
		if !strings.HasSuffix(a.Name, "."+extFor(a.OS)) {
			t.Errorf("%s is not the %s archive name", a.Name, a.OS)
		}
		wantURL := "https://github.com/EdwardShen125/reeve/releases/download/v1.2.3/" + a.Name
		if a.URL != wantURL {
			t.Errorf("url = %s, want %s", a.URL, wantURL)
		}
		body, err := os.ReadFile(filepath.Join(dist, a.Name))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(body)
		if a.SHA256 != hex.EncodeToString(sum[:]) || a.Size != int64(len(body)) {
			t.Errorf("%s: sha256 %s size %d, want the file's", a.Name, a.SHA256, a.Size)
		}
		if !strings.Contains(out, a.SHA256) {
			t.Errorf("output lacks the hash of %s:\n%s", a.Name, out)
		}
	}
	// The file is JSON with the six fields per asset and nothing else.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 3 {
		t.Errorf("the manifest has %d keys, want version, publishedAt, assets", len(raw))
	}
	// Only the manifest was added to dist.
	entries, err := os.ReadDir(dist)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3+4+1+1 {
		t.Errorf("dist holds %d entries after the verb, want 9", len(entries))
	}
	if _, err := os.Stat(filepath.Join(dist, "manifest.json.minisig")); !os.IsNotExist(err) {
		t.Errorf("the verb signed the manifest itself: %v", err)
	}
}

func extFor(osName string) string {
	if osName == "windows" {
		return "zip"
	}
	return "tar.gz"
}

func TestReleaseManifestTakesTheVersionAndTheURLBase(t *testing.T) {
	dist := filepath.Join(t.TempDir(), "dist")
	writeDist(t, dist, "1.2.3")
	base := "https://example.com/reeve/v1.2.3/"
	out, err := runRoot(t, "release-manifest", "--dir", dist, "--version", "1.2.3", "--url-base", base)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	b, err := os.ReadFile(filepath.Join(dist, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := upgrade.ParseManifest(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range m.Assets {
		if want := strings.TrimSuffix(base, "/") + "/" + a.Name; a.URL != want {
			t.Errorf("url = %s, want %s", a.URL, want)
		}
	}
	if !strings.Contains(out, ` -t "reeve 1.2.3"`) {
		t.Errorf("output lacks the trusted comment:\n%s", out)
	}
	// A version that is not the archives' is refused before anything is
	// written, and so is a url base that is not https.
	if out, err := runRoot(t, "release-manifest", "--dir", dist, "--version", "1.2.4"); err == nil || !strings.Contains(err.Error(), "1.2.3") {
		t.Errorf("version mismatch: err = %v\n%s", err, out)
	}
	if out, err := runRoot(t, "release-manifest", "--dir", dist, "--url-base", "http://example.com/reeve/"); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Errorf("an http url base: err = %v\n%s", err, out)
	}
}

// Every dist the verb refuses, none leaving a manifest behind: what it
// writes must be a release every target accepts.
func TestReleaseManifestRefusesADistItCannotPublish(t *testing.T) {
	good := func(t *testing.T) string {
		dist := filepath.Join(t.TempDir(), "dist")
		writeDist(t, dist, "1.2.3")
		return dist
	}
	cases := []struct {
		name   string
		mutate func(t *testing.T, dist string)
		want   string
	}{
		{"no archive", func(t *testing.T, dist string) {
			entries, _ := os.ReadDir(dist)
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), "reeve_1.2.3_") && !e.IsDir() {
					if err := os.Remove(filepath.Join(dist, e.Name())); err != nil {
						t.Fatal(err)
					}
				}
			}
		}, "no archive"},
		{"a version that is not semver", func(t *testing.T, dist string) {
			for _, name := range []string{"linux_amd64.tar.gz", "darwin_arm64.tar.gz", "windows_amd64.zip"} {
				if err := os.Rename(filepath.Join(dist, "reeve_1.2.3_"+name), filepath.Join(dist, "reeve_dev_"+name)); err != nil {
					t.Fatal(err)
				}
			}
		}, "semver"},
		{"two versions", func(t *testing.T, dist string) {
			if err := os.Rename(filepath.Join(dist, "reeve_1.2.3_linux_amd64.tar.gz"), filepath.Join(dist, "reeve_1.2.4_linux_amd64.tar.gz")); err != nil {
				t.Fatal(err)
			}
		}, "1.2.4"},
		{"LICENSE beside the binary", func(t *testing.T, dist string) {
			path := filepath.Join(dist, "reeve_1.2.3_linux_amd64.tar.gz")
			f, _ := os.Create(path)
			gz := gzip.NewWriter(f)
			tw := tar.NewWriter(gz)
			for _, e := range []struct {
				name string
				body string
			}{{"LICENSE", "MIT"}, {"README.md", "reeve"}, {"reeve", "#!/bin/sh\necho 1.2.3\n"}} {
				_ = tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: tar.TypeReg})
				_, _ = tw.Write([]byte(e.body))
			}
			_ = tw.Close()
			_ = gz.Close()
			_ = f.Close()
		}, "goreleaser.yaml"},
		{"the same platform twice", func(t *testing.T, dist string) {
			writeArchive(t, filepath.Join(dist, "reeve_1.2.4_linux_amd64.tar.gz"), "reeve", false)
		}, "two archives"},
		{"a zip for linux", func(t *testing.T, dist string) {
			writeArchive(t, filepath.Join(dist, "reeve_1.2.3_linux_arm64.zip"), "reeve", true)
		}, "tar.gz"},
		{"an unknown platform", func(t *testing.T, dist string) {
			writeArchive(t, filepath.Join(dist, "reeve_1.2.3_plan9_mips.tar.gz"), "reeve", false)
		}, "plan9"},
		{"a truncated archive", func(t *testing.T, dist string) {
			path := filepath.Join(dist, "reeve_1.2.3_darwin_arm64.tar.gz")
			b, _ := os.ReadFile(path)
			_ = os.WriteFile(path, b[:len(b)/2], 0o644)
		}, "darwin_arm64"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dist := good(t)
			c.mutate(t, dist)
			out, err := runRoot(t, "release-manifest", "--dir", dist)
			if err == nil {
				t.Fatalf("the verb accepted the dist:\n%s", out)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want it to name %q", err, c.want)
			}
			if _, err := os.Stat(filepath.Join(dist, "manifest.json")); !os.IsNotExist(err) {
				t.Errorf("a manifest was written for a refused dist: %v", err)
			}
		})
	}
	if out, err := runRoot(t, "release-manifest", "--dir", filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Errorf("a missing dir was accepted:\n%s", out)
	}
	if out, err := runRoot(t, "release-manifest", "--dir", t.TempDir(), "extra"); err == nil {
		t.Errorf("an argument was accepted:\n%s", out)
	}
}
