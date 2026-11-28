package upgrade

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// versionTimeout bounds `<binary> version`: a new binary that does not
// answer in this time is not the thing to hand the daemon to.
const versionTimeout = 10 * time.Second

// CheckVersion runs `<binary> version` (with versionTimeout, or the
// context's own earlier deadline) and wants exactly want on stdout: the
// new binary must say it is the version the signed manifest named before
// it is swapped in. The answer is trimmed; stderr is noise, kept for the
// error only. Another version is ErrVersion; a binary that cannot run or
// exits non-zero is an error naming what it said.
func CheckVersion(ctx context.Context, binary, want string) error {
	ctx, cancel := context.WithTimeout(ctx, versionTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "version")
	var out, stderr limitedBuffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%s version: %w", binary, ctx.Err())
		}
		return fmt.Errorf("%s version: %w%s", binary, err, stderr.tail())
	}
	if got := strings.TrimSpace(out.String()); got != want {
		return fmt.Errorf("%w: %s reports %q, want %q", ErrVersion, binary, cut(got, 200), want)
	}
	return nil
}

// Swap puts bin.new in bin's place and keeps what ran as bin.prev: the
// new file is fsynced and made 0755 (it must exist and be a regular file,
// or nothing moves), the running binary is renamed to bin.prev (replacing
// an older prev), and bin.new is renamed to bin — a rename, never a write
// over a running binary, which Windows forbids and unix answers ETXTBSY.
// If the last rename fails the first is undone. prev is bin.prev's path.
func Swap(bin string) (prev string, err error) {
	if err := readyNew(bin + ".new"); err != nil {
		return "", err
	}
	if _, err := os.Stat(bin); err != nil {
		return "", fmt.Errorf("nothing to swap at %s: %w", bin, err)
	}
	prev = bin + ".prev"
	if err := os.Rename(bin, prev); err != nil {
		return "", err
	}
	if err := os.Rename(bin+".new", bin); err != nil {
		// Put the running binary back before reporting.
		if back := os.Rename(prev, bin); back != nil {
			return "", fmt.Errorf("%w (and the previous binary is at %s: %v)", err, prev, back)
		}
		return "", err
	}
	fsyncDir(filepath.Dir(bin))
	return prev, nil
}

// readyNew is the new binary as it must be before a swap: present, a
// regular file, its bytes on disk, executable whatever mode it was
// written with.
func readyNew(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("the new binary %s: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("the new binary %s is a %s, not a regular file", path, fi.Mode().Type())
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0) // #nosec G304 -- the new binary beside the running one, the daemon's own path
	if err != nil {
		return fmt.Errorf("the new binary %s: %w", path, err)
	}
	syncErr := syncFile(f)
	closeErr := f.Close()
	if syncErr != nil {
		return fmt.Errorf("the new binary %s: %w", path, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("the new binary %s: %w", path, closeErr)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o755); err != nil { // #nosec G302 -- a binary must be executable
			return fmt.Errorf("the new binary %s: %w", path, err)
		}
	}
	return nil
}

// syncFile is the fsync of the new binary before it is swapped in: the
// bytes on disk before the rename that makes them the running binary. A
// variable so a test can prove Swap calls it (a mutation dropping the
// fsync must fail a test).
var syncFile = func(f *os.File) error { return f.Sync() }

// Rollback undoes a Swap: bin.prev goes back to bin and the binary that
// was in its place is kept as bin.failed (replacing an older failed). A
// bin that is missing (the new one never landed) is no obstacle; a missing
// bin.prev is, and then nothing moves.
func Rollback(bin string) error {
	prev := bin + ".prev"
	if _, err := os.Stat(prev); err != nil {
		return fmt.Errorf("nothing to roll back to at %s: %w", prev, err)
	}
	if _, err := os.Stat(bin); err == nil {
		if err := os.Rename(bin, bin+".failed"); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(prev, bin); err != nil {
		return err
	}
	fsyncDir(filepath.Dir(bin))
	return nil
}

// fsyncDir makes the renames under dir durable; Windows cannot open a
// directory for that, and nothing is lost there but the fsync.
func fsyncDir(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	if d, err := os.Open(dir); err == nil { // #nosec G304 -- the directory of the binary being swapped
		_ = d.Sync()
		_ = d.Close()
	}
}

// limitedBuffer keeps the first KiB of what a process wrote: enough for
// an error message, never a flood.
type limitedBuffer struct {
	buf   bytes.Buffer
	drops int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	room := 1024 - b.buf.Len()
	if room > 0 {
		if len(p) > room {
			p = p[:room]
			b.drops += n - room
		}
		_, err := b.buf.Write(p)
		return n, err
	}
	b.drops += n
	return n, nil
}

func (b *limitedBuffer) String() string { return b.buf.String() }

// tail is the buffer as an error's suffix, with what was dropped named.
func (b *limitedBuffer) tail() string {
	s := strings.TrimSpace(b.buf.String())
	if s == "" && b.drops == 0 {
		return ""
	}
	if b.drops > 0 {
		s += fmt.Sprintf(" (%d bytes dropped)", b.drops)
	}
	if s == "" {
		return ""
	}
	return ": " + cut(s, 200)
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
