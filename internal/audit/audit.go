// Package audit is the append-only, hash-chained audit log (DESIGN FR5,
// PROTOCOL section 16): one JSON row per decision or mutation, under
// <home>/audit/YYYY-MM-DD.jsonl, each row's hash covering the previous row's
// hash, so an edited, removed or reordered line breaks the chain where it
// sits and `reeve audit verify` names that line. The chain does not detect a
// truncated tail on its own; anchoring the head elsewhere is an open question
// (PROTOCOL section 18).
//
// Rows carry structured fields only. Detail is for a human sentence and is
// the one free-text field; a secret value never belongs in it (PROTOCOL
// section 16).
package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// Genesis is the prev of a chain's first row: a fixed value, so a removed
// first line shows as a row that does not hang off it.
const Genesis = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// Row is one audit line.
type Row struct {
	Seq        uint64        `json:"seq"`
	Time       time.Time     `json:"time"`
	NodeID     string        `json:"nodeId"`
	Principal  string        `json:"principal"`
	OnBehalfOf *wire.Subject `json:"onBehalfOf,omitempty"`
	// Kind is what happened: decision, policy_mutation, approval, pairing,
	// lease (an acquire or release, PROTOCOL section 10).
	Kind string `json:"kind"`
	Op   string `json:"op,omitempty"`
	// Target names the node a decision was about, when it is not this one.
	Target  string `json:"target,omitempty"`
	JobID   string `json:"jobId,omitempty"`
	TraceID string `json:"traceId,omitempty"`
	// Outcome depends on Kind. Outside approvals it is allowed | denied |
	// approved | rejected | revoked | failed; a pairing row is approved |
	// denied | revoked, a lease row acquired | released | denied. An
	// approval row is written when the request is made (requested) and
	// when it is resolved: then it is the option kind the human picked
	// (allow_once | allow_always | reject_once | reject_always) or
	// cancelled | timeout when no option was chosen.
	Outcome string `json:"outcome"`
	// Rule is the policy rule that decided a decision, when one did. On an
	// approval row it is not a rule but the approval kind: command or egress.
	Rule   string `json:"rule,omitempty"`
	Detail string `json:"detail,omitempty"`
	Prev   string `json:"prev"`
	// Hash is sha256(JCS(row with prev)) and is omitted until computed.
	Hash string `json:"hash,omitempty"`
}

// Writer appends rows to the chain of one data root. One writer per data
// root: the daemon's. It resumes the chain from the last row on disk and
// refuses to extend a chain that does not verify. Safe for concurrent use:
// the daemon appends from job goroutines and from HTTP handlers at once.
type Writer struct {
	// mu is held across the whole Append (rollover, hash, write, fsync and
	// the seq/prev update): two rows stamped from one prev would fork the
	// chain. rotate runs under it; Close takes it.
	mu     sync.Mutex
	home   string
	nodeID string
	now    func() time.Time
	file   *os.File
	day    string
	seq    uint64
	prev   string
	closed bool
}

// ErrClosed is what Append answers once Close was called: a closed writer
// must not open the day's file again behind the caller's back (a job
// goroutine outliving the daemon's shutdown would otherwise keep a handle
// on the audit file, which on Windows keeps the data root from being
// removed).
var ErrClosed = errors.New("audit: writer is closed")

// Open prepares the audit directory and resumes the chain. The chain on
// disk is verified whole first: a break anywhere refuses the open with the
// error Verify returns, naming the line. A check of the last row's own hash
// alone would miss a row removed or re-hashed behind an intact tail, which
// is exactly the state a writer must never extend. An empty log is fine.
func Open(home, nodeID string, now func() time.Time) (*Writer, error) {
	if now == nil {
		now = time.Now
	}
	dir := Dir(home)
	// #nosec G302 -- a directory needs the owner's exec bit to be enterable; 0700 keeps others out.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	if _, err := Verify(home); err != nil {
		return nil, err
	}
	w := &Writer{home: home, nodeID: nodeID, now: now, prev: Genesis}
	last, err := lastRow(dir)
	if err != nil {
		return nil, err
	}
	if last != nil {
		w.seq, w.prev = last.Seq, last.Hash
	}
	return w, nil
}

// Dir is the audit directory under a data root.
func Dir(home string) string { return filepath.Join(home, "audit") }

// Append stamps r (seq, time, node, prev, hash), writes it to today's file
// and returns the row as written. Safe for concurrent callers: rows land
// one after another, each on the previous one's hash.
func (w *Writer) Append(r Row) (Row, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return Row{}, ErrClosed
	}
	now := w.now().UTC()
	day := now.Format("2006-01-02")
	if w.file == nil || day != w.day {
		if err := w.rotate(day); err != nil {
			return Row{}, err
		}
	}
	r.Seq = w.seq + 1
	r.Time = now.Truncate(time.Second)
	r.NodeID = w.nodeID
	r.Prev = w.prev
	r.Hash = ""
	body, err := json.Marshal(r)
	if err != nil {
		return Row{}, fmt.Errorf("audit: row: %w", err)
	}
	// The hash is over the row as it will be read back, not over the struct:
	// a verifier parses the line and canonicalizes that.
	r.Hash, err = hashOf(body)
	if err != nil {
		return Row{}, err
	}
	line, err := json.Marshal(r)
	if err != nil {
		return Row{}, fmt.Errorf("audit: row: %w", err)
	}
	if _, err := w.file.Write(append(line, '\n')); err != nil {
		return Row{}, fmt.Errorf("audit: %s: %w", w.file.Name(), err)
	}
	if err := w.file.Sync(); err != nil {
		return Row{}, fmt.Errorf("audit: %s: %w", w.file.Name(), err)
	}
	w.seq, w.prev = r.Seq, r.Hash
	return r, nil
}

// Close releases today's file. The chain resumes on the next Open. Safe
// beside Append: the two share the open file.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

// rotate closes yesterday's file and opens today's for appending. It runs
// under w.mu, from Append.
func (w *Writer) rotate(day string) error {
	if w.file != nil {
		if err := w.file.Close(); err != nil {
			return fmt.Errorf("audit: %w", err)
		}
		w.file = nil
	}
	// #nosec G304 -- the path is the user's own reeve data root: audit/<date>.jsonl.
	f, err := os.OpenFile(filepath.Join(Dir(w.home), day+".jsonl"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	w.file, w.day = f, day
	return nil
}

// Result is what Verify found.
type Result struct {
	Files int
	Rows  int
}

// Broken is the first line of the chain that does not hold.
type Broken struct {
	File string
	Line int
	Why  string
}

func (b *Broken) Error() string { return fmt.Sprintf("audit: %s:%d: %s", b.File, b.Line, b.Why) }

// Verify walks every audit file under home in date order and checks each
// row: it must parse, its prev must be the previous row's hash (the genesis
// for the very first), its hash must match its content, and seq must count.
// The first line that fails is the error.
func Verify(home string) (Result, error) {
	files, err := files(Dir(home))
	if err != nil {
		return Result{}, err
	}
	var res Result
	var lastHash string
	var lastSeq uint64
	for _, f := range files {
		res.Files++
		// #nosec G304 -- audit files under the user's own data root.
		data, err := os.ReadFile(f)
		if err != nil {
			return res, fmt.Errorf("audit: %w", err)
		}
		name := filepath.ToSlash(strings.TrimPrefix(f, home+string(filepath.Separator)))
		for i, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			n := i + 1
			r, err := parseLine([]byte(line))
			if err != nil {
				return res, &Broken{File: name, Line: n, Why: "does not parse: " + err.Error()}
			}
			want := lastHash
			if lastHash == "" {
				want = Genesis
			}
			if r.Prev != want {
				why := "prev does not chain with the previous row's hash (a row was removed or reordered)"
				if want == Genesis {
					why = "first row of the chain does not hang off the genesis (the first row was removed)"
				}
				return res, &Broken{File: name, Line: n, Why: why}
			}
			hash, err := hashOf([]byte(line))
			if err != nil {
				return res, &Broken{File: name, Line: n, Why: "does not hash: " + err.Error()}
			}
			if hash != r.Hash {
				return res, &Broken{File: name, Line: n, Why: "hash does not match the row"}
			}
			if r.Seq != lastSeq+1 {
				return res, &Broken{File: name, Line: n, Why: fmt.Sprintf("seq %d, want %d", r.Seq, lastSeq+1)}
			}
			lastHash, lastSeq = r.Hash, r.Seq
			res.Rows++
		}
	}
	return res, nil
}

// files lists the audit files in date order (the names are dates).
func files(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("audit: %w", err)
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".jsonl") {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out, nil
}

// lastRow is the last row on disk, which Open resumes from. Open has run
// Verify by then, so the row is only read, not checked again: the newest
// file that has a row is the one to read, whichever day it is for. nil
// when there is none.
func lastRow(dir string) (*Row, error) {
	files, err := files(dir)
	if err != nil {
		return nil, err
	}
	for i := len(files) - 1; i >= 0; i-- {
		// #nosec G304 -- audit files under the user's own data root.
		data, err := os.ReadFile(files[i])
		if err != nil {
			return nil, fmt.Errorf("audit: %w", err)
		}
		lines := strings.Split(string(data), "\n")
		for k := len(lines) - 1; k >= 0; k-- {
			if strings.TrimSpace(lines[k]) == "" {
				continue
			}
			r, err := parseLine([]byte(lines[k]))
			if err != nil {
				return nil, fmt.Errorf("audit: last row of %s does not parse: %w", filepath.Base(files[i]), err)
			}
			return &r, nil
		}
	}
	return nil, nil
}

func parseLine(line []byte) (Row, error) {
	var r Row
	if err := json.Unmarshal(line, &r); err != nil {
		return Row{}, err
	}
	return r, nil
}

// hashOf is sha256(JCS(line without its hash member)): the row exactly as a
// verifier will read it, so writer and verifier never disagree on encoding.
func hashOf(line []byte) (string, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(line, &members); err != nil {
		return "", fmt.Errorf("audit: hash: %w", err)
	}
	delete(members, "hash")
	body, err := json.Marshal(members)
	if err != nil {
		return "", fmt.Errorf("audit: hash: %w", err)
	}
	canonical, err := wire.CanonicalJSON(body)
	if err != nil {
		return "", fmt.Errorf("audit: hash: %w", err)
	}
	return wire.HashBytes(canonical), nil
}
