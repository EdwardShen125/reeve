package wire

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// PROTOCOL section 6: job states are the A2A TaskState names, not a private
// vocabulary. Terminal states are completed, failed, canceled and rejected.
func TestJobStatesAreA2ATaskStates(t *testing.T) {
	got := []string{JobSubmitted, JobWorking, JobInputRequired, JobAuthRequired, JobCompleted, JobFailed, JobCanceled, JobRejected}
	want := []string{"submitted", "working", "input-required", "auth-required", "completed", "failed", "canceled", "rejected"}
	if !slices.Equal(got, want) {
		t.Fatalf("states %v want %v", got, want)
	}
	if strings.Contains(strings.Join(got, " "), "cancelled") {
		t.Fatal("a state is spelled with two l's; A2A spells it canceled")
	}
}

// PROTOCOL section 5: the only approval outcomes are selected and cancelled;
// allow_once, allow_always, reject_once and reject_always are option kinds.
func TestApprovalVocabulary(t *testing.T) {
	if ApprovalSelected != "selected" || ApprovalCancelled != "cancelled" {
		t.Fatalf("outcomes %q %q", ApprovalSelected, ApprovalCancelled)
	}
	kinds := []string{ApprovalKindAllowOnce, ApprovalKindAllowAlways, ApprovalKindRejectOnce, ApprovalKindRejectAlways}
	if want := []string{"allow_once", "allow_always", "reject_once", "reject_always"}; !slices.Equal(kinds, want) {
		t.Fatalf("option kinds %v want %v", kinds, want)
	}
	b, err := json.Marshal(ApprovalOption{OptionID: "allow-once", Name: "Allow once", Kind: ApprovalKindAllowOnce})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"optionId":"allow-once","name":"Allow once","kind":"allow_once"}`; string(b) != want {
		t.Fatalf("got %s want %s", b, want)
	}
}

// PROTOCOL section 5: manifest file mode is an integer (420 = 0644), and an
// absent mode is omitted rather than sent as 0.
func TestManifestFileModeIsAnInteger(t *testing.T) {
	b, err := json.Marshal(ManifestFile{Path: "Program.cs", Size: 1820, SHA256: "sha256:x", Mode: 0o644})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"path":"Program.cs","size":1820,"sha256":"sha256:x","mode":420}`; string(b) != want {
		t.Fatalf("got %s want %s", b, want)
	}
	b, _ = json.Marshal(ManifestFile{Path: "Program.cs"})
	if strings.Contains(string(b), "mode") {
		t.Fatalf("a zero mode was sent: %s", b)
	}
	var f ManifestFile
	if err := json.Unmarshal([]byte(`{"path":"a","mode":493}`), &f); err != nil || f.Mode != 0o755 {
		t.Fatalf("mode 493 did not round-trip to 0755: %+v %v", f, err)
	}
}

// memUsed is a measurement the daemon does not take yet; nil means unknown
// and must not be sent as 0, which would read as an empty machine.
func TestLoadOmitsUnknownMemUsed(t *testing.T) {
	b, err := json.Marshal(Load{CPU1m: 0.12})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"cpu1m":0.12}`; string(b) != want {
		t.Fatalf("got %s want %s", b, want)
	}
	used := 0.31
	b, _ = json.Marshal(Load{CPU1m: 0.12, MemUsed: &used})
	if want := `{"cpu1m":0.12,"memUsed":0.31}`; string(b) != want {
		t.Fatalf("got %s want %s", b, want)
	}
}

// serverInfo.methods lists the RPC methods this daemon answers; hello's
// capabilities stay the fixed PROTOCOL section 3 vocabulary.
func TestServerInfoMethodsIsOmittedWhenEmpty(t *testing.T) {
	b, err := json.Marshal(ServerInfo{Name: "reeve", Version: "0.0.0", NodeID: "ed19:aa"})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"name":"reeve","version":"0.0.0","nodeId":"ed19:aa"}`; string(b) != want {
		t.Fatalf("got %s want %s", b, want)
	}
	b, _ = json.Marshal(ServerInfo{Name: "reeve", Version: "0.0.0", NodeID: "ed19:aa", Methods: []string{"reeve.hello", "reeve.describe"}})
	if want := `{"name":"reeve","version":"0.0.0","nodeId":"ed19:aa","methods":["reeve.hello","reeve.describe"]}`; string(b) != want {
		t.Fatalf("got %s want %s", b, want)
	}
}

// PROTOCOL section 5: a trimmed card carries schema, nodeId, name, os, the
// collapsed presence.state and trimmed:true, nothing else, so no zero-valued
// card field can leak through it.
func TestTrimmedCardKeySet(t *testing.T) {
	b, err := json.Marshal(TrimmedCard{Schema: CardSchema, NodeID: "ed19:aa", Name: "m", OS: "darwin", Presence: Presence{State: "busy"}, Trimmed: true})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"schema":"reeve.card/v1","nodeId":"ed19:aa","name":"m","os":"darwin","presence":{"state":"busy"},"trimmed":true}`
	if string(b) != want {
		t.Fatalf("got %s want %s", b, want)
	}
}

// profile, model and endpoint follow the tier rule (PROTOCOL section 5): an
// empty fact is absent unless the record is the owner's shape (WithFacts),
// where it is null; a value is always present. What was decoded marshals
// back unchanged, so a card's digest is the same on either tier after a
// round trip through the wire.
func TestAgentFactsShapePerTier(t *testing.T) {
	a := AgentInfo{Name: "codex", Auth: "ok"}
	if b, err := json.Marshal(a); err != nil || string(b) != `{"name":"codex","auth":"ok"}` {
		t.Fatalf("principal tier: %s (%v)", b, err)
	}
	if b, err := json.Marshal(a.WithFacts()); err != nil || string(b) != `{"name":"codex","auth":"ok","profile":null,"model":null,"endpoint":null}` {
		t.Fatalf("owner tier, no default: %s (%v)", b, err)
	}
	set := AgentInfo{Name: "codex", Auth: "ok", Profile: "gateway", Model: "m"}.WithFacts()
	if b, err := json.Marshal(set); err != nil || string(b) != `{"name":"codex","auth":"ok","profile":"gateway","model":"m","endpoint":null}` {
		t.Fatalf("owner tier, values: %s (%v)", b, err)
	}
	if b, err := json.Marshal(set.WithoutFacts()); err != nil || string(b) != `{"name":"codex","auth":"ok","profile":"gateway","model":"m"}` {
		t.Fatalf("principal tier, values dropped: %s (%v)", b, err)
	}
	k := Capability{ID: "dev.reeve/cap/agent.codex", Status: "ok", Endpoint: "llm.internal"}.WithFacts()
	if b, err := json.Marshal(k); err != nil || string(b) != `{"id":"dev.reeve/cap/agent.codex","status":"ok","profile":null,"model":null,"endpoint":"llm.internal"}` {
		t.Fatalf("capability, owner tier: %s (%v)", b, err)
	}
	// A decoded record remembers whether the wire carried the keys.
	for _, raw := range []string{
		`{"name":"codex","auth":"ok","profile":null,"model":null,"endpoint":null}`,
		`{"name":"codex","auth":"ok","profile":null,"model":null,"endpoint":"e"}`,
		`{"name":"codex","auth":"ok"}`,
	} {
		var got AgentInfo
		if err := json.Unmarshal([]byte(raw), &got); err != nil {
			t.Fatal(err)
		}
		if b, err := json.Marshal(got); err != nil || string(b) != raw {
			t.Fatalf("round trip %s: %s (%v)", raw, b, err)
		}
	}
}
