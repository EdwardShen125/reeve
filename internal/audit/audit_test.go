package audit

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// clock is a settable time source.
type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func day(d int) time.Time { return time.Date(2026, 11, d, 12, 0, 0, 0, time.UTC) }

func open(t *testing.T, home string, now *clock) *Writer {
	t.Helper()
	w, err := Open(home, "ed19:9c1a7f04", now.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	return w
}

func rows(t *testing.T, home string) []Row {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(home, "audit", "*.jsonl"))
	if err != nil || len(files) == 0 {
		t.Fatalf("audit files: %v %v", files, err)
	}
	var out []Row
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			r, err := parseLine([]byte(line))
			if err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			out = append(out, r)
		}
	}
	return out
}

// Rows chain inside a day's file and across the day boundary; the first row
// of the chain hangs off a fixed genesis so a removed first line shows.
func TestRowsChainAcrossDays(t *testing.T) {
	home := t.TempDir()
	c := &clock{now: day(27)}
	w := open(t, home, c)
	for _, op := range []string{"exec", "delegate"} {
		if _, err := w.Append(Row{Kind: "decision", Op: op, Outcome: "allowed", Rule: "commands.allow", Principal: "local"}); err != nil {
			t.Fatal(err)
		}
	}
	c.now = day(28)
	if _, err := w.Append(Row{Kind: "policy_mutation", Op: "agent.configure", Outcome: "allowed", Principal: "local"}); err != nil {
		t.Fatal(err)
	}
	got := rows(t, home)
	if len(got) != 3 {
		t.Fatalf("rows %d", len(got))
	}
	if got[0].Prev != Genesis {
		t.Errorf("first prev %q, want genesis %q", got[0].Prev, Genesis)
	}
	for i := 1; i < len(got); i++ {
		if got[i].Prev != got[i-1].Hash {
			t.Errorf("row %d prev %q, want row %d hash %q", i+1, got[i].Prev, i, got[i-1].Hash)
		}
	}
	for i, r := range got {
		if r.Seq != uint64(i+1) {
			t.Errorf("row %d seq %d", i+1, r.Seq)
		}
		if !strings.HasPrefix(r.Hash, "sha256:") || len(r.Hash) != len("sha256:")+64 {
			t.Errorf("row %d hash %q", i+1, r.Hash)
		}
		if r.NodeID != "ed19:9c1a7f04" || r.Time.IsZero() {
			t.Errorf("row %d stamped wrong: %+v", i+1, r)
		}
	}
	if _, err := os.Stat(filepath.Join(home, "audit", "2026-11-28.jsonl")); err != nil {
		t.Errorf("second day file: %v", err)
	}
	res, err := Verify(home)
	if err != nil || res.Rows != 3 || res.Files != 2 {
		t.Fatalf("verify: %+v %v", res, err)
	}
}

// A new writer on the same data root continues the chain: seq and prev pick
// up where the last row left off, whatever day it was written.
func TestWriterResumesFromTheLastRow(t *testing.T) {
	home := t.TempDir()
	c := &clock{now: day(27)}
	w := open(t, home, c)
	first, err := w.Append(Row{Kind: "decision", Outcome: "allowed", Principal: "local"})
	if err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	c.now = day(30)
	w = open(t, home, c)
	second, err := w.Append(Row{Kind: "decision", Outcome: "denied", Principal: "local", Rule: "repos.allow"})
	if err != nil {
		t.Fatal(err)
	}
	if second.Seq != first.Seq+1 || second.Prev != first.Hash {
		t.Fatalf("resume: seq %d prev %q, want %d %q", second.Seq, second.Prev, first.Seq+1, first.Hash)
	}
	if _, err := Verify(home); err != nil {
		t.Fatal(err)
	}
}

// A writer never extends a chain whose last row does not verify: the chain
// is refused, not silently restarted, and the line is named.
func TestWriterRefusesACorruptTail(t *testing.T) {
	home := t.TempDir()
	c := &clock{now: day(27)}
	w := open(t, home, c)
	if _, err := w.Append(Row{Kind: "decision", Outcome: "allowed", Principal: "local"}); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	file := filepath.Join(home, "audit", "2026-11-27.jsonl")
	data, _ := os.ReadFile(file)
	if err := os.WriteFile(file, []byte(strings.Replace(string(data), "allowed", "allowdd", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Open(home, "ed19:9c1a7f04", c.Now)
	var br *Broken
	if !errors.As(err, &br) || br.Line != 1 || br.Why != "hash does not match the row" {
		t.Fatalf("a corrupt tail was extended: %v", err)
	}
}

// rehash rewrites a line's detail and recomputes its hash, so the row is
// self-consistent: only the row after it, which still carries the old hash
// as prev, can tell.
func rehash(t *testing.T, line, detail string) string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Fatal(err)
	}
	d, err := json.Marshal(detail)
	if err != nil {
		t.Fatal(err)
	}
	m["detail"] = d
	delete(m, "hash")
	body, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	h, err := hashOf(body)
	if err != nil {
		t.Fatal(err)
	}
	m["hash"], _ = json.Marshal(h)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// Open verifies the whole chain, not only the tail's own hash. In every case
// below the last row still hashes to its content, so a check of the tail
// alone would resume from it; the break is in the link behind it.
func TestOpenRefusesABrokenChainBehindAnIntactTail(t *testing.T) {
	cases := []struct {
		name string
		// tamper rewrites the lines of a three-row chain.
		tamper func(t *testing.T, lines []string) []string
		line   int
	}{
		{"re-hashed row before the tail", func(t *testing.T, lines []string) []string {
			lines[1] = rehash(t, lines[1], "edited")
			return lines
		}, 3},
		{"removed second-to-last row", func(t *testing.T, lines []string) []string {
			return append(append([]string{}, lines[0]), lines[2])
		}, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			c := &clock{now: day(27)}
			w := open(t, home, c)
			for _, d := range []string{"one", "two", "three"} {
				if _, err := w.Append(Row{Kind: "decision", Outcome: "allowed", Principal: "local", Detail: d}); err != nil {
					t.Fatal(err)
				}
			}
			_ = w.Close()
			file := filepath.Join(home, "audit", "2026-11-27.jsonl")
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			lines := tc.tamper(t, strings.Split(strings.TrimSpace(string(data)), "\n"))
			if err := os.WriteFile(file, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			tail := lines[len(lines)-1]
			r, err := parseLine([]byte(tail))
			if err != nil {
				t.Fatal(err)
			}
			if h, err := hashOf([]byte(tail)); err != nil || h != r.Hash {
				t.Fatalf("test setup: the tail's own hash does not match (%v)", err)
			}

			_, err = Open(home, "ed19:9c1a7f04", c.Now)
			var br *Broken
			if !errors.As(err, &br) {
				t.Fatalf("Open resumed a broken chain: %v", err)
			}
			if br.File != "audit/2026-11-27.jsonl" || br.Line != tc.line || !strings.Contains(br.Why, "prev") {
				t.Fatalf("broken: %+v", *br)
			}
		})
	}
}

// An empty log, or none at all, is not a broken one.
func TestOpenAcceptsAnEmptyLog(t *testing.T) {
	home := t.TempDir()
	c := &clock{now: day(27)}
	if err := os.MkdirAll(filepath.Join(home, "audit"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "audit", "2026-11-27.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	w := open(t, home, c)
	r, err := w.Append(Row{Kind: "decision", Outcome: "allowed", Principal: "local"})
	if err != nil || r.Seq != 1 || r.Prev != Genesis {
		t.Fatalf("first row after an empty log: %+v %v", r, err)
	}
	if _, err := Verify(home); err != nil {
		t.Fatal(err)
	}
}

func editLine(t *testing.T, file string, line int, from, to string) {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	lines[line-1] = strings.Replace(lines[line-1], from, to, 1)
	if err := os.WriteFile(file, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
}

// AC19: editing one line makes verify fail and name the line.
func TestVerifyNamesAnEditedLine(t *testing.T) {
	home := t.TempDir()
	c := &clock{now: day(27)}
	w := open(t, home, c)
	for range 3 {
		if _, err := w.Append(Row{Kind: "decision", Outcome: "allowed", Principal: "local", Detail: "go test"}); err != nil {
			t.Fatal(err)
		}
	}
	_ = w.Close()
	editLine(t, filepath.Join(home, "audit", "2026-11-27.jsonl"), 2, "go test", "go tset")
	var br *Broken
	err := verifyErr(home)
	if !errors.As(err, &br) {
		t.Fatalf("got %v (%T)", err, err)
	}
	if br.File != "audit/2026-11-27.jsonl" || br.Line != 2 || br.Why != "hash does not match the row" {
		t.Fatalf("broken: %+v", *br)
	}
	if !strings.Contains(err.Error(), "audit/2026-11-27.jsonl:2") {
		t.Fatalf("error text: %v", err)
	}
}

// A removed line breaks the prev link of the line after the gap, which is
// named; a removed first line shows as a genesis mismatch.
func TestVerifyNamesARemovedLine(t *testing.T) {
	home := t.TempDir()
	c := &clock{now: day(27)}
	w := open(t, home, c)
	for range 4 {
		if _, err := w.Append(Row{Kind: "decision", Outcome: "allowed", Principal: "local"}); err != nil {
			t.Fatal(err)
		}
	}
	_ = w.Close()
	file := filepath.Join(home, "audit", "2026-11-27.jsonl")
	data, _ := os.ReadFile(file)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")

	remove := func(keep []string) {
		if err := os.WriteFile(file, []byte(strings.Join(keep, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	remove(append(append([]string{}, lines[0:1]...), lines[2:]...)) // line 2 gone
	br := broken(t, home)
	if br.Line != 2 || !strings.Contains(br.Why, "prev") {
		t.Fatalf("middle removal: %+v", *br)
	}
	remove(lines[1:]) // first line gone
	br = broken(t, home)
	if br.Line != 1 || !strings.Contains(br.Why, "genesis") {
		t.Fatalf("first removal: %+v", *br)
	}
}

// Reordered rows do not chain either way: the hash of a row depends on its
// prev, so a swap is caught at the first out-of-place line.
func TestVerifyNamesAReorderedLine(t *testing.T) {
	home := t.TempDir()
	c := &clock{now: day(27)}
	w := open(t, home, c)
	for range 3 {
		if _, err := w.Append(Row{Kind: "decision", Outcome: "allowed", Principal: "local"}); err != nil {
			t.Fatal(err)
		}
	}
	_ = w.Close()
	file := filepath.Join(home, "audit", "2026-11-27.jsonl")
	data, _ := os.ReadFile(file)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	lines[0], lines[1] = lines[1], lines[0]
	if err := os.WriteFile(file, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if br := broken(t, home); br.Line != 1 {
		t.Fatalf("reorder: %+v", *br)
	}
}

// A file that is not JSON at all is named by line too.
func TestVerifyNamesAnUnparsableLine(t *testing.T) {
	home := t.TempDir()
	c := &clock{now: day(27)}
	w := open(t, home, c)
	if _, err := w.Append(Row{Kind: "decision", Outcome: "allowed", Principal: "local"}); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	if err := os.WriteFile(filepath.Join(home, "audit", "2026-11-27.jsonl"), []byte("not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	br := broken(t, home)
	if br.Line != 1 || !strings.Contains(br.Why, "parse") {
		t.Fatalf("unparsable: %+v", *br)
	}
}

// Audit files are the owner's business only, and nothing else goes in the
// directory: the file is created 0600 under a 0700 directory.
func TestAuditFilesArePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows protects the directory with the profile ACL")
	}
	home := t.TempDir()
	open(t, home, &clock{now: day(27)}).Append(Row{Kind: "decision", Outcome: "allowed", Principal: "local"})
	dir, err := os.Stat(filepath.Join(home, "audit"))
	if err != nil || dir.Mode().Perm() != 0o700 {
		t.Fatalf("audit dir: %v %v", err, dir)
	}
	f, err := os.Stat(filepath.Join(home, "audit", "2026-11-27.jsonl"))
	if err != nil || f.Mode().Perm() != 0o600 {
		t.Fatalf("audit file: %v %v", err, f)
	}
}

func verifyErr(home string) error {
	_, err := Verify(home)
	return err
}

func broken(t *testing.T, home string) *Broken {
	t.Helper()
	var br *Broken
	if err := verifyErr(home); !errors.As(err, &br) {
		t.Fatalf("verify accepted a broken chain: %v", err)
	}
	return br
}

// Close is final: a row appended after it is refused, and the day's file
// is not opened again behind the caller's back.
func TestWriterAppendAfterCloseIsRefused(t *testing.T) {
	home := t.TempDir()
	w, err := Open(home, "ed19:9c1a7f04", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(Row{Kind: "policy_mutation", Op: "secret.set"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("a second close: %v", err)
	}
	if _, err := w.Append(Row{Kind: "policy_mutation", Op: "secret.set"}); !errors.Is(err, ErrClosed) {
		t.Fatalf("append after close: %v", err)
	}
	entries, err := os.ReadDir(Dir(home))
	if err != nil || len(entries) != 1 {
		t.Fatalf("audit dir after close: %v %v", err, entries)
	}
}
