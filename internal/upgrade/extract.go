package upgrade

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// maxBinary bounds the member this package will hold in memory while it
// checks it: a binary far over the archive cap is not a binary. A variable
// so a test can lower it.
var maxBinary int64 = DefaultMaxAsset

// ExtractBinary takes the one binary an archive holds and writes it as
// dir/reeve (dir/reeve.exe for windows) with mode 0755. The archive is a
// tar.gz for any other os and a zip for windows, as the release builds
// them, and must hold exactly one entry: a regular file named reeve (or
// reeve.exe). A second entry, a directory, a symlink or hard link, another
// name or a path is refused, and so is a member over maxBinary. The
// binary is never written under its archive name, so nothing can land
// outside dir; the mode is this package's, never the archive's (a zip's
// is not portable). A refused archive writes nothing at all.
func ExtractBinary(archive, osName, dir string) (path string, err error) {
	name := "reeve"
	if osName == "windows" {
		name += ".exe"
	}
	var b []byte
	if osName == "windows" {
		b, err = readZip(archive, name)
	} else {
		b, err = readTarGz(archive, name)
	}
	if err != nil {
		return "", fmt.Errorf("archive %s: %w", archive, err)
	}
	path = filepath.Join(dir, name)
	if err := os.WriteFile(path, b, 0o755); err != nil { // #nosec G306 -- a binary must be executable
		return "", err
	}
	// The mode whatever the umask: a binary that is not executable is
	// not the thing that was signed for.
	if err := os.Chmod(path, 0o755); err != nil { // #nosec G302 -- a binary must be executable
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

// readTarGz is the tar.gz leg. It walks the entries' names first (so a
// refusal can say what the archive holds), reading the first entry's body
// on the way, bounded by maxBinary in memory and in decompressed bytes:
// an archive that decompresses past the bound ends as a truncated one,
// refused like any other.
func readTarGz(archive, name string) ([]byte, error) {
	f, err := os.Open(archive) // #nosec G304 -- the archive the caller downloaded, by the name it gave
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("not a gzip archive (windows archives are zip, others tar.gz): %w", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(io.LimitReader(gz, maxBinary+8192))
	var names []string
	var first *tar.Header
	var b []byte
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading it: %w", err)
		}
		if len(names) < 8 {
			names = append(names, h.Name)
		} else if len(names) == 8 {
			names = append(names, "...")
		}
		if first == nil {
			first = h
			if h.Typeflag == tar.TypeReg {
				b, err = io.ReadAll(io.LimitReader(tr, maxBinary+1))
				if err != nil {
					return nil, fmt.Errorf("reading %q: %w", h.Name, err)
				}
			}
		}
	}
	switch {
	case first == nil:
		return nil, errors.New("it holds no entry")
	case len(names) > 1:
		return nil, fmt.Errorf("it holds %s, want the one file %q", strings.Join(quoteAll(names), ", "), name)
	case first.Name != name:
		return nil, fmt.Errorf("its one entry is %q, want %q", first.Name, name)
	case first.Typeflag != tar.TypeReg:
		return nil, fmt.Errorf("%q is a %s, not a regular file", first.Name, memberKind(first.Typeflag))
	case first.Size > maxBinary || int64(len(b)) > maxBinary:
		return nil, fmt.Errorf("%q is over the %d-byte cap", name, maxBinary)
	}
	return b, nil
}

// readZip is the windows leg: the same rule over zip.OpenReader, whose
// listing reads the directory and never a member's bytes.
func readZip(archive, name string) ([]byte, error) {
	r, err := zip.OpenReader(archive)
	if err != nil {
		return nil, fmt.Errorf("not a zip archive (windows archives are zip, others tar.gz): %w", err)
	}
	defer func() { _ = r.Close() }()
	if len(r.File) != 1 {
		if len(r.File) == 0 {
			return nil, errors.New("it holds no entry")
		}
		names := make([]string, len(r.File))
		for i, f := range r.File {
			names[i] = f.Name
		}
		return nil, fmt.Errorf("it holds %s, want the one file %q", strings.Join(quoteAll(names), ", "), name)
	}
	f := r.File[0]
	if f.Name != name {
		return nil, fmt.Errorf("its one entry is %q, want %q", f.Name, name)
	}
	mode := f.Mode()
	if mode&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("%q is a symlink, not a regular file", f.Name)
	}
	if !mode.IsRegular() {
		return nil, fmt.Errorf("%q is a %s, not a regular file", f.Name, mode.Type())
	}
	if f.UncompressedSize64 > uint64(maxBinary) { // #nosec G115 -- maxBinary is a size cap, never negative
		return nil, fmt.Errorf("%q is over the %d-byte cap", name, maxBinary)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(io.LimitReader(rc, maxBinary+1))
	if err != nil {
		return nil, fmt.Errorf("reading %q: %w", f.Name, err)
	}
	if int64(len(b)) > maxBinary {
		return nil, fmt.Errorf("%q is over the %d-byte cap", name, maxBinary)
	}
	return b, nil
}

func quoteAll(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = fmt.Sprintf("%q", n)
	}
	return out
}

func memberKind(typeflag byte) string {
	switch typeflag {
	case tar.TypeDir:
		return "directory"
	case tar.TypeSymlink:
		return "symlink"
	case tar.TypeLink:
		return "hard link"
	case tar.TypeChar:
		return "character device"
	case tar.TypeBlock:
		return "block device"
	case tar.TypeFifo:
		return "fifo"
	}
	return "non-regular entry"
}
