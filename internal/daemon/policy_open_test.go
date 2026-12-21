package daemon

import (
	"slices"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/identity"
)

// The card's policy.delegate is what a delegate may name, filled in by the
// daemon so no reader has to know that an empty list means every agent:
// with the shipped policy every agent on the card, growing as a re-probe
// adds one; with a list, the list whatever the card holds. The gate and
// the card agree because both read the config.
func TestTheCardsDelegateListIsEveryAgentOrTheList(t *testing.T) {
	ts := newAssistServer(t, identity.Chain{}, setupRules("allow", "on-risk"), (&fakeRunner{}).run, time.Minute)
	ready := agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthReady}
	register(ts, &probeAdapter{name: agentCodex, st: ready})
	ts.s.reprobe(agentCodex)
	if got := ts.s.Card().Policy.Delegate; !slices.Equal(got, []string{agentCodex}) {
		t.Fatalf("open policy, one agent: delegate %v", got)
	}
	register(ts, &probeAdapter{name: agentClaude, st: ready})
	ts.s.reprobe(agentClaude)
	if got := ts.s.Card().Policy.Delegate; !slices.Equal(got, []string{agentClaude, agentCodex}) {
		t.Fatalf("open policy, two agents: delegate %v", got)
	}

	// A list is the fence: the card says what the policy says, even for
	// an agent the card holds and the list leaves out.
	ts.s.opt.Config.Policy.Delegate.Allow = []string{agentClaude}
	ts.s.reprobe(agentClaude)
	if got := ts.s.Card().Policy.Delegate; !slices.Equal(got, []string{agentClaude}) {
		t.Fatalf("a list: delegate %v", got)
	}
	ts.s.opt.Config.Policy.Delegate.Allow = []string{"acp:gemini"}
	ts.s.reprobe(agentClaude)
	if got := ts.s.Card().Policy.Delegate; !slices.Equal(got, []string{"acp:gemini"}) {
		t.Fatalf("a list naming an agent the card lacks: delegate %v", got)
	}
}
