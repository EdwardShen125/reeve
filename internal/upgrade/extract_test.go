package upgrade

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// entry is one archive member the tests build: a regular file, a
// directory, a symlink to link, or a hard link to link.
type entry struct {
	name string
	body string
	mode int64
	dir  bool
	link string
	hard bool
}

func writeTarGz(t *testing.T, path string, entries []entry) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: e.mode}
		switch {
		case e.dir:
			h.Typeflag = tar.TypeDir
		case e.hard:
			h.Typeflag, h.Linkname = tar.TypeLink, e.link
		case e.link != "":
			h.Typeflag, h.Linkname, h.Mode = tar.TypeSymlink, e.link, 0o777
		default:
			h.Typeflag, h.Size = tar.TypeReg, int64(len(e.body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
}

func writeZip(t *testing.T, path string, entries []entry) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		switch {
		case e.dir:
			h.Name += "/"
			h.SetMode(os.ModeDir | 0o755)
		case e.link != "":
			h.SetMode(os.ModeSymlink | 0o777)
		default:
			h.SetMode(os.FileMode(e.mode))
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if e.link != "" {
			_, _ = w.Write([]byte(e.link))
		} else {
			_, _ = w.Write([]byte(e.body))
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

const binaryBytes = "#!/bin/sh\necho 1.2.3\n"

func TestExtractBinaryTakesTheOneBinaryFromATarGz(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "reeve_1.2.3_linux_amd64.tar.gz")
	writeTarGz(t, archive, []entry{{name: "reeve", body: binaryBytes, mode: 0o755}})
	out := filepath.Join(dir, "out")
	if err := os.Mkdir(out, 0o755); err != nil {
		t.Fatal(err)
	}
	path, err := ExtractBinary(archive, "linux", out)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(out, "reeve"); path != want {
		t.Errorf("path = %s, want %s", path, want)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != binaryBytes {
		t.Errorf("the file holds %q", b)
	}
	assertMode(t, path, 0o755)
	if got := dirEntries(t, out); len(got) != 1 || got[0] != "reeve" {
		t.Errorf("out holds %v, want only reeve", got)
	}
	// The archive's own mode is not the binary's: 0644 in, 0755 out.
	writeTarGz(t, archive, []entry{{name: "reeve", body: binaryBytes, mode: 0o644}})
	if _, err := ExtractBinary(archive, "darwin", out); err != nil {
		t.Fatal(err)
	}
	assertMode(t, filepath.Join(out, "reeve"), 0o755)
}

func TestExtractBinaryTakesTheOneBinaryFromAZip(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "reeve_1.2.3_windows_amd64.zip")
	writeZip(t, archive, []entry{{name: "reeve.exe", body: binaryBytes, mode: 0o755}})
	out := filepath.Join(dir, "out")
	if err := os.Mkdir(out, 0o755); err != nil {
		t.Fatal(err)
	}
	path, err := ExtractBinary(archive, "windows", out)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(out, "reeve.exe"); path != want {
		t.Errorf("path = %s, want %s", path, want)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != binaryBytes {
		t.Errorf("the file holds %q", b)
	}
	assertMode(t, path, 0o755)
	if got := dirEntries(t, out); len(got) != 1 || got[0] != "reeve.exe" {
		t.Errorf("out holds %v, want only reeve.exe", got)
	}
	// A zip without mode information at all (a Windows-made one) still
	// extracts as a regular file.
	writeZip(t, archive, []entry{{name: "reeve.exe", body: binaryBytes, mode: 0o666}})
	if _, err := ExtractBinary(archive, "windows", out); err != nil {
		t.Fatal(err)
	}
}

// Every archive a target must refuse, each leaving the directory as it
// was: the archive holds exactly one regular file, named for the os, and
// nothing else. (GoReleaser's default archive adds LICENSE and README
// beside the binary; the release config must say `files: [none]`, and the
// release-manifest verb refuses such an archive before it is published.)
func TestExtractBinaryRefusesAnythingElse(t *testing.T) {
	theOne := entry{name: "reeve", body: binaryBytes, mode: 0o755}
	theExe := entry{name: "reeve.exe", body: binaryBytes, mode: 0o755}
	cases := []struct {
		name string
		os   string
		zip  bool
	}{
		{"two files", "linux", false},
		{"a directory beside the binary", "linux", false},
		{"a file not named reeve", "linux", false},
		{"a symlink named reeve", "linux", false},
		{"a hardlink named reeve", "linux", false},
		{"an entry that climbs", "linux", false},
		{"an entry under a directory", "linux", false},
		{"nothing", "linux", false},
		{"the windows name in a tar.gz", "linux", false},
		{"two files in a zip", "windows", true},
		{"a file not named reeve.exe in a zip", "windows", true},
		{"a symlink named reeve.exe in a zip", "windows", true},
		{"a directory beside the binary in a zip", "windows", true},
		{"the unix name in a zip", "windows", true},
		{"nothing in a zip", "windows", true},
	}
	build := map[string][]entry{
		"two files":                              {theOne, {name: "README.md", body: "x", mode: 0o644}},
		"a directory beside the binary":          {theOne, {name: "docs", dir: true}},
		"a file not named reeve":                 {{name: "other", body: binaryBytes, mode: 0o755}},
		"a symlink named reeve":                  {{name: "reeve", link: "/etc/passwd"}},
		"a hardlink named reeve":                 {{name: "reeve", link: "other", hard: true}},
		"an entry that climbs":                   {{name: "../reeve", body: binaryBytes, mode: 0o755}},
		"an entry under a directory":             {{name: "reeve_1.2.3/reeve", body: binaryBytes, mode: 0o755}},
		"nothing":                                nil,
		"the windows name in a tar.gz":           {theExe},
		"two files in a zip":                     {theExe, {name: "LICENSE", body: "x", mode: 0o644}},
		"a file not named reeve.exe in a zip":    {{name: "reeve", body: binaryBytes, mode: 0o755}},
		"a symlink named reeve.exe in a zip":     {{name: "reeve.exe", link: "C:/Windows/notepad.exe"}},
		"a directory beside the binary in a zip": {theExe, {name: "docs", dir: true}},
		"the unix name in a zip":                 {{name: "reeve", body: binaryBytes, mode: 0o755}},
		"nothing in a zip":                       nil,
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			out := filepath.Join(dir, "out")
			if err := os.Mkdir(out, 0o755); err != nil {
				t.Fatal(err)
			}
			archive := filepath.Join(dir, "archive")
			if c.zip {
				writeZip(t, archive, build[c.name])
			} else {
				writeTarGz(t, archive, build[c.name])
			}
			_, err := ExtractBinary(archive, c.os, out)
			if err == nil {
				t.Fatal("ExtractBinary accepted the archive")
			}
			if !strings.Contains(err.Error(), "archive") {
				t.Errorf("err = %v, want it to name the archive", err)
			}
			// Nothing written anywhere: not under out, not beside it.
			if got := dirEntries(t, out); len(got) != 0 {
				t.Errorf("out holds %v, want nothing", got)
			}
			if got := dirEntries(t, dir); len(got) != 2 {
				t.Errorf("dir holds %v, want only archive and out", got)
			}
		})
	}
}

func TestExtractBinaryRefusesTheOtherFormat(t *testing.T) {
	dir := t.TempDir()
	tarGz := filepath.Join(dir, "a.tar.gz")
	zipPath := filepath.Join(dir, "a.zip")
	writeTarGz(t, tarGz, []entry{{name: "reeve", body: binaryBytes, mode: 0o755}})
	writeZip(t, zipPath, []entry{{name: "reeve.exe", body: binaryBytes, mode: 0o755}})
	if _, err := ExtractBinary(zipPath, "linux", dir); err == nil {
		t.Error("a zip was accepted as a tar.gz")
	}
	if _, err := ExtractBinary(tarGz, "windows", dir); err == nil {
		t.Error("a tar.gz was accepted as a zip")
	}
	if _, err := ExtractBinary(filepath.Join(dir, "missing.tar.gz"), "linux", dir); err == nil {
		t.Error("a missing archive was accepted")
	}
	if _, err := ExtractBinary(dir, "linux", dir); err == nil {
		t.Error("a directory was accepted as an archive")
	}
	// A truncated tar.gz fails past the header, with nothing written.
	b, err := os.ReadFile(tarGz)
	if err != nil {
		t.Fatal(err)
	}
	truncated := filepath.Join(dir, "truncated.tar.gz")
	if err := os.WriteFile(truncated, b[:len(b)/2], 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ExtractBinary(truncated, "linux", dir); err == nil {
		t.Error("a truncated archive was accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "reeve")); !os.IsNotExist(err) {
		t.Errorf("a binary was written from a truncated archive: %v", err)
	}
	// A member that decompresses past the cap is refused before it fills
	// memory: the cap is a variable so this test can lower it.
	saved := maxBinary
	maxBinary = 1024
	t.Cleanup(func() { maxBinary = saved })
	writeTarGz(t, tarGz, []entry{{name: "reeve", body: strings.Repeat("x", 5000), mode: 0o755}})
	if _, err := ExtractBinary(tarGz, "linux", dir); err == nil || !strings.Contains(err.Error(), "cap") {
		t.Errorf("a member over the cap: err = %v, want the cap", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "reeve")); !os.IsNotExist(err) {
		t.Errorf("a binary was written from an oversized member: %v", err)
	}
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != want {
		t.Errorf("%s has mode %o, want %o", filepath.Base(path), got, want)
	}
}
