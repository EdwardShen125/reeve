// Package agents is the boundary between reeve and a coding agent installed
// on the target (PROTOCOL section 14). An adapter speaks the vendor's own
// protocol and turns it into two things: events for the job's stream and
// approval requests for the orchestrator. Nothing here knows what an agent
// is beyond that; the profiles a user writes are compiled elsewhere
// (internal/agents/profile) into the Args and Env a Session carries.
package agents

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/EdwardShen125/reeve/internal/wire"
)

// Status is what Detect answers about an installed agent; the daemon copies
// it onto the card as an AgentInfo.
type Status struct {
	Installed bool
	Version   string
	// Auth is "ready" when the agent is logged in, "login-required" when it
	// is installed and not logged in, and "unknown" when Detect cannot tell.
	Auth string
	// Detail says why, when Auth is not ready.
	Detail string
	// Note is a caveat on an installed agent the owner should see but
	// that stops nothing: an adapter's verified version older than the
	// installed one, read strictly. Empty when there is none.
	Note string
}

// The Auth values.
const (
	AuthReady         = "ready"
	AuthLoginRequired = "login-required"
	AuthUnknown       = "unknown"
)

// Session is one run of an agent on the target: where it works, what it is
// asked, and what the profile compiler made of the user's profile.
type Session struct {
	// Worktree is the directory the agent works in; it exists.
	Worktree string
	Task     string
	// Resume is the vendor's session id to continue, or "" for a new one.
	Resume string
	// Profile is the profile's name, for the record.
	Profile string
	// Args and Env are what the profile compiler made; the daemon already
	// merged the environment with the values it read from the keychain.
	Args []string
	Env  map[string]string
	// Timeout is the wall-clock ceiling the daemon enforces on top of
	// whatever the agent does about its own prompts.
	Timeout time.Duration
	// OnBehalfOf is the principal the task is for.
	OnBehalfOf *wire.Subject
}

// Sink is the adapter's way back to reeve.
type Sink interface {
	// Event records one of the agent's events (PROTOCOL section 9:
	// agent.message, tool.call, tool.result, file.edit); the daemon gives it
	// a sequence number and a time, so the adapter names the kind and the
	// payload only.
	Event(ctx context.Context, kind string, payload any)
	// RequestApproval asks the orchestrator and blocks until it decides or
	// ctx ends. The returned outcome's Outcome is one of wire's outcomes;
	// an error means no answer came, and the adapter must refuse the
	// request it made.
	RequestApproval(ctx context.Context, r wire.ApprovalRequest) (wire.ApprovalOutcome, error)
}

// Result is how a run ended, when the agent finished its turn.
type Result struct {
	// SessionID is the vendor's, for Session.Resume.
	SessionID string
	// Message is the agent's final message, at most 64 KiB.
	Message string
	Usage   wire.Usage
}

// MessageMax bounds Result.Message and any text payload an adapter emits.
const MessageMax = 64 << 10

// Run is a started agent.
type Run interface {
	// Wait blocks until the agent finishes its turn, the ceiling ends it
	// or Cancel is called. A finished turn is a Result and a nil error,
	// whatever the agent made of the task; a turn the agent could not
	// finish is a *TurnError with what it produced so far in the Result;
	// a process that could not be read, a protocol the adapter does not
	// understand and a cancel are errors (ctx.Err() for the last).
	Wait() (Result, error)
	Cancel()
}

// Adapter is one vendor's agent.
type Adapter interface {
	// Name is the agent's name as a delegate plan spells it: "codex",
	// "claude", "acp:<binary>".
	Name() string
	// Detect runs the vendor's own version and login commands, bounded by
	// ctx, and never starts a turn.
	Detect(ctx context.Context) (Status, error)
	Start(ctx context.Context, s Session, sink Sink) (Run, error)
}

// TurnError is a turn that ended without completing: the vendor's own
// status (failed, interrupted) and message. A job that meets one ends
// failed; the Result Wait answers beside it keeps what the agent produced.
type TurnError struct {
	Agent   string
	Status  string
	Message string
}

func (e *TurnError) Error() string {
	if e.Message == "" {
		return e.Agent + ": turn " + e.Status
	}
	return e.Agent + ": turn " + e.Status + ": " + e.Message
}

// Registry holds the adapters a daemon may delegate to, by name. The zero
// value is an empty registry.
type Registry struct {
	mu sync.RWMutex
	m  map[string]Adapter
}

// Register adds an adapter under its name, replacing one of the same name.
func (r *Registry) Register(a Adapter) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m == nil {
		r.m = map[string]Adapter{}
	}
	r.m[a.Name()] = a
}

// Get answers the adapter of that name, or nil.
func (r *Registry) Get(name string) Adapter {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.m[name]
}

// Names lists the registered adapters, sorted.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.m))
	for n := range r.m {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
