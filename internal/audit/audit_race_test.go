package audit

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Two callers append at once (a job goroutine records a request while an
// HTTP handler records a decision): every row must land, once, in order,
// and the chain must verify.
func TestConcurrentAppendsKeepTheChainIntact(t *testing.T) {
	home := t.TempDir()
	w, err := Open(home, "ed19:9c1a7f04", nil)
	if err != nil {
		t.Fatal(err)
	}
	const writers, each = 4, 50
	var wg sync.WaitGroup
	for i := range writers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := range each {
				row := Row{Kind: "decision", Op: "exec.prepare", Outcome: "allowed", Principal: "local", Detail: "w"}
				if _, err := w.Append(row); err != nil {
					t.Error(err)
					return
				}
				_ = i
				_ = j
			}
		}(i)
	}
	wg.Wait()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	res, err := Verify(home)
	if err != nil {
		t.Fatalf("chain broken after concurrent appends: %v", err)
	}
	if res.Rows != writers*each {
		t.Fatalf("rows %d, want %d: some appends were lost or overwritten", res.Rows, writers*each)
	}
}

// Close shares the open file with Append: a close from another goroutine
// while rows land is not a race, every row that returned is on disk, and a
// row that did not return was refused as ErrClosed, never lost silently
// (and the file is not opened again after the close).
func TestConcurrentCloseWhileAppendingIsSafe(t *testing.T) {
	home := t.TempDir()
	w, err := Open(home, "ed19:9c1a7f04", nil)
	if err != nil {
		t.Fatal(err)
	}
	var appended sync.WaitGroup
	var closed sync.WaitGroup
	var landed atomic.Int64
	for range 2 {
		appended.Add(1)
		go func() {
			defer appended.Done()
			for range 50 {
				if _, err := w.Append(Row{Kind: "decision", Outcome: "allowed", Principal: "local"}); err != nil {
					if !errors.Is(err, ErrClosed) {
						t.Error(err)
					}
					return
				}
				landed.Add(1)
			}
		}()
	}
	closed.Add(1)
	go func() {
		defer closed.Done()
		time.Sleep(time.Millisecond)
		if err := w.Close(); err != nil {
			t.Error(err)
		}
	}()
	appended.Wait()
	closed.Wait()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	res, err := Verify(home)
	if err != nil {
		t.Fatalf("chain broken after a concurrent close: %v", err)
	}
	if landed.Load() == 0 {
		t.Fatal("every append was refused: the close came before any row")
	}
	if int64(res.Rows) != landed.Load() {
		t.Fatalf("rows %d, want the %d that returned", res.Rows, landed.Load())
	}
}
