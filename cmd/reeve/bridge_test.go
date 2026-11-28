package main

import (
	"bytes"
	"strings"
	"testing"
)

// `reeve bridge serve` without a token refuses (the token comes from the
// adapter through the environment, never by hand); with one, a stdin that
// closes ends it cleanly, since it has nothing to answer.
func TestBridgeServe(t *testing.T) {
	t.Setenv("REEVE_BRIDGE_TOKEN", "")
	c := newBridgeCmd()
	c.SetArgs([]string{"serve", "--socket", "/nonexistent/reeve-bridge.sock"})
	c.SetOut(&bytes.Buffer{})
	c.SetErr(&bytes.Buffer{})
	if err := c.Execute(); err == nil || !strings.Contains(err.Error(), "REEVE_BRIDGE_TOKEN") {
		t.Fatalf("a bridge without a token: %v", err)
	}
	t.Setenv("REEVE_BRIDGE_TOKEN", strings.Repeat("a", 64))
	c = newBridgeCmd()
	c.SetArgs([]string{"serve", "--socket", "/nonexistent/reeve-bridge.sock"})
	c.SetIn(strings.NewReader(""))
	c.SetOut(&bytes.Buffer{})
	c.SetErr(&bytes.Buffer{})
	if err := c.Execute(); err != nil {
		t.Fatalf("a bridge over a closed stdin: %v", err)
	}
}
