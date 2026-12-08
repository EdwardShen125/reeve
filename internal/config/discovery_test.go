package config

import (
	"strings"
	"testing"
)

// A static entry is judged at startup, not found broken on the first
// refresh: an https entry names the node id it is pinned to after `#`, a pin
// is a node id, and a plaintext entry carries none.
func TestStaticPeerEntriesAreValidated(t *testing.T) {
	c, err := Load(write(t, "discovery:\n  static: [mac-studio:4747, \"https://win-box:4747#ed19:0123456789abcdef\", https://db:4747#ed19:fedcba9876543210]\n"))
	if err != nil {
		t.Fatalf("valid entries: %v", err)
	}
	want := []string{"mac-studio:4747", "https://win-box:4747#ed19:0123456789abcdef", "https://db:4747#ed19:fedcba9876543210"}
	if len(c.Discovery.Static) != len(want) {
		t.Fatalf("static = %v", c.Discovery.Static)
	}
	for i := range want {
		if c.Discovery.Static[i] != want[i] {
			t.Fatalf("static[%d] = %q, want %q", i, c.Discovery.Static[i], want[i])
		}
	}
	for name, bad := range map[string]string{
		"an https entry with no pin":    `discovery: { static: ["https://win-box:4747"] }`,
		"a pin on a plaintext entry":    `discovery: { static: ["http://win-box:4747#ed19:0123456789abcdef"] }`,
		"a pin that is not a node id":   `discovery: { static: ["https://win-box:4747#nope"] }`,
		"two pins":                      `discovery: { static: ["https://win-box:4747#ed19:0123456789abcdef#ed19:fedcba9876543210"] }`,
		"one bad entry among good ones": `discovery: { static: [mac-studio:4747, "https://win-box:4747#nope"] }`,
	} {
		_, err := Load(write(t, bad))
		if err == nil || !strings.Contains(err.Error(), "discovery.static") {
			t.Errorf("%s: err = %v, want one naming discovery.static", name, err)
		}
	}
}
