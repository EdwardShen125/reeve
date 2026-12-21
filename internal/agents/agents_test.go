package agents

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

type fakeAdapter struct{ name string }

func (f fakeAdapter) Name() string { return f.name }
func (f fakeAdapter) Detect(context.Context, Env) (Status, error) {
	return Status{Installed: true}, nil
}

func (f fakeAdapter) Start(context.Context, Session, Sink) (Run, error) {
	return nil, nil
}

var _ Adapter = fakeAdapter{}

func TestRegistryListsSortedAndReplacesByName(t *testing.T) {
	var r Registry
	if got := r.Get("codex"); got != nil {
		t.Fatalf("an empty registry answered %v", got)
	}
	if got := r.Names(); len(got) != 0 {
		t.Fatalf("an empty registry names %v", got)
	}
	r.Register(fakeAdapter{"claude"})
	r.Register(fakeAdapter{"codex"})
	r.Register(fakeAdapter{"acp:gemini"})
	if got := r.Names(); !slices.Equal(got, []string{"acp:gemini", "claude", "codex"}) {
		t.Fatalf("names %v, want sorted", got)
	}
	second := fakeAdapter{"codex"}
	r.Register(second)
	if r.Get("codex") != Adapter(second) {
		t.Fatal("registering a name again did not replace the adapter")
	}
	// A Session with a profile compiles to nothing by itself: the type is
	// a record, and the daemon fills it.
	s := Session{Worktree: "/w", Task: "t", Timeout: time.Second, OnBehalfOf: &wire.Subject{Subject: "u", Kind: "local"}}
	if s.Resume != "" || s.Env != nil {
		t.Fatal("a zero Session carries a resume id or an environment")
	}
}
