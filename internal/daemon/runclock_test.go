package daemon

import (
	"context"
	"testing"
	"time"
)

// The clock runs only while nothing waits: a pause keeps what is left,
// a resume spends it, and the deadline on the wire moves with the waits.
func TestRunClockStopsWhilePaused(t *testing.T) {
	ctx, cancel, c := startRunClock(context.Background(), 400*time.Millisecond, nil)
	defer cancel()
	first := c.deadline()
	if time.Until(first) > 400*time.Millisecond || time.Until(first) < 300*time.Millisecond {
		t.Fatalf("deadline in %v, want about 400ms", time.Until(first))
	}
	// The agent works for a while, then asks: a pause keeps the deadline
	// where the run's time put it — the time spent is spent.
	time.Sleep(200 * time.Millisecond)
	c.pause()
	if d := c.deadline().Sub(first); d < -30*time.Millisecond || d > 30*time.Millisecond {
		t.Fatalf("the pause moved the deadline by %v: the time spent was not taken off", d)
	}
	// Paused for longer than the rest: nothing ends.
	select {
	case <-ctx.Done():
		t.Fatal("the run ended while the clock was paused")
	case <-time.After(600 * time.Millisecond):
	}
	c.pause() // twice is once
	moved := c.deadline()
	if d := moved.Sub(first); d < 550*time.Millisecond || d > 750*time.Millisecond {
		t.Fatalf("the deadline moved by %v, want the 600ms wait", d)
	}
	c.resume()
	// A second request answered at once: still running on what is left.
	c.pause()
	c.resume()
	resumed := time.Now()
	select {
	case <-ctx.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("the clock never ended the run")
	}
	if !c.expired() {
		t.Fatal("ended without the clock saying so")
	}
	// What was left was the 200ms not spent before the pause.
	if d := time.Since(resumed); d < 150*time.Millisecond || d > 300*time.Millisecond {
		t.Fatalf("the run ended %v after the resume, want the 200ms left", d)
	}
	// Resume after the end cancels at once and stays expired.
	c.resume()
	if ctx.Err() == nil || !c.expired() {
		t.Fatalf("after the end: ctx %v, expired %v", ctx.Err(), c.expired())
	}
}

// A clock given nothing ends the run at once.
func TestRunClockWithNothingLeft(t *testing.T) {
	ctx, cancel, c := startRunClock(context.Background(), 0, nil)
	defer cancel()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("a zero ceiling never ended the run")
	}
	if !c.expired() {
		t.Fatal("expired is false after a zero ceiling")
	}
}
