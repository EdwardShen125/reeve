package daemon

import (
	"fmt"
	"testing"
	"time"
)

func TestMemoryHoldsUntilTheDecisionExpires(t *testing.T) {
	now := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	m := newMemory(func() time.Time { return now })
	k := rememberKey{"local", "h-1", "command"}
	if m.holds(k) {
		t.Fatal("a memory nothing wrote to holds")
	}
	m.allow(k, now.Add(rememberTTL))
	if !m.holds(k) {
		t.Fatal("the decision does not hold")
	}
	if m.holds(rememberKey{"local", "h-2", "command"}) || m.holds(rememberKey{"pair:ed19:aaaa", "h-1", "command"}) || m.holds(rememberKey{"local", "h-1", "egress"}) {
		t.Fatal("the decision covers another plan, principal or kind")
	}
	now = now.Add(rememberTTL)
	if m.holds(k) {
		t.Fatal("the decision outlived its window")
	}
	if _, ok := m.entries[k]; ok || len(m.order) != 0 {
		t.Fatalf("an expired decision is still stored: %+v %v", m.entries, m.order)
	}
}

func TestMemoryKeepsTheNewestDecisionsWithinItsCap(t *testing.T) {
	now := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	m := newMemory(func() time.Time { return now })
	for i := 0; i < rememberCap+1; i++ {
		m.allow(rememberKey{"local", fmt.Sprintf("h-%04d", i), "command"}, now.Add(rememberTTL))
	}
	if len(m.entries) != rememberCap || len(m.order) != rememberCap {
		t.Fatalf("stored %d, ordered %d", len(m.entries), len(m.order))
	}
	if m.holds(rememberKey{"local", "h-0000", "command"}) {
		t.Fatal("the oldest decision survived the cap")
	}
	if !m.holds(rememberKey{"local", fmt.Sprintf("h-%04d", rememberCap), "command"}) {
		t.Fatal("the newest decision is gone")
	}
	// Allowing a key again extends its window and moves nothing else: it
	// keeps its place in the eviction order, the cap still holds, and the
	// next decision past the cap still evicts the oldest by first allowed.
	m.allow(rememberKey{"local", "h-0001", "command"}, now.Add(2*rememberTTL))
	if len(m.entries) != rememberCap || len(m.order) != rememberCap || !m.holds(rememberKey{"local", "h-0001", "command"}) || !m.holds(rememberKey{"local", "h-0002", "command"}) {
		t.Fatalf("stored %d, ordered %d", len(m.entries), len(m.order))
	}
	m.allow(rememberKey{"local", "h-new", "command"}, now.Add(rememberTTL))
	if m.holds(rememberKey{"local", "h-0001", "command"}) || !m.holds(rememberKey{"local", "h-0002", "command"}) || !m.holds(rememberKey{"local", "h-new", "command"}) {
		t.Fatalf("stored %d, ordered %d", len(m.entries), len(m.order))
	}
}
