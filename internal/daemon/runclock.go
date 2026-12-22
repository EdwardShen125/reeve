package daemon

import (
	"context"
	"sync"
	"time"
)

// runClock is a delegate run's ceiling (PROTOCOL section 8.2): it runs
// down only while the agent works, stops while a permission request waits
// for the orchestrator — the human's time is not the run's — and ends the
// run's context when it is used up. A Go context's deadline cannot move,
// so the run's context carries no deadline and this clock cancels it;
// the job's deadline on the wire is deadline() and moves with the waits.
type runClock struct {
	cancel context.CancelFunc
	now    func() time.Time

	mu    sync.Mutex
	timer *time.Timer
	// left is the ceiling not yet used; mark is when the running
	// stretch began.
	left  time.Duration
	mark  time.Time
	fired bool
}

// startRunClock starts the clock for a run of ceiling, ending rc when it
// is used up. It is running from the start.
func startRunClock(rc context.Context, ceiling time.Duration, now func() time.Time) (context.Context, context.CancelFunc, *runClock) {
	if now == nil {
		now = time.Now
	}
	ctx, cancel := context.WithCancel(rc)
	c := &runClock{cancel: cancel, now: now, left: ceiling}
	c.resume()
	return ctx, cancel, c
}

// pause stops the clock while a permission request waits; a clock that is
// paused, or that already fired, is left as it is.
func (c *runClock) pause() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.timer == nil {
		return
	}
	c.timer.Stop()
	c.left -= c.now().Sub(c.mark)
	c.timer = nil
}

// resume restarts the clock with what is left, ending the run at once
// when nothing is; a running clock is left as it is.
func (c *runClock) resume() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.timer != nil {
		return
	}
	c.mark = c.now()
	if c.left <= 0 {
		c.fired = true
		c.cancel()
		return
	}
	c.timer = time.AfterFunc(c.left, func() {
		c.mu.Lock()
		c.fired = true
		c.mu.Unlock()
		c.cancel()
	})
}

// deadline is when the run ends if nothing pauses it again.
func (c *runClock) deadline() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.timer == nil {
		return c.now().Add(c.left)
	}
	return c.mark.Add(c.left)
}

// expired says whether the clock, not a cancel, ended the run.
func (c *runClock) expired() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fired
}
