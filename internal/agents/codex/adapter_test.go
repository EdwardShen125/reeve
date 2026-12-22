package codex

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// stubbed puts this test binary on an otherwise empty PATH as `codex`,
// with the stub's switches set, and answers the record's path.
func stubbed(t *testing.T, fixture string) string {
	t.Helper()
	dir, err := os.MkdirTemp(stubRoot, "path-")
	if err != nil {
		t.Fatal(err)
	}
	name := "codex"
	if runtime.GOOS == "windows" {
		name = ".\\codex.exe"
	}
	link := filepath.Join(dir, name)
	if err := linkBinary(os.Args[0], link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("REEVE_CODEX_STUB", "1")
	rec := filepath.Join(t.TempDir(), "record.json")
	t.Setenv("REEVE_CODEX_STUB_RECORD", rec)
	t.Setenv("REEVE_CODEX_STUB_FIXTURE", "")
	if fixture != "" {
		t.Setenv("REEVE_CODEX_STUB_FIXTURE", filepath.Join("testdata", fixture))
		if abs, err := filepath.Abs(filepath.Join("testdata", fixture)); err == nil {
			// The stub runs in the worktree, not the package directory.
			t.Setenv("REEVE_CODEX_STUB_FIXTURE", abs)
		}
	}
	t.Setenv("REEVE_CODEX_STUB_VERSION", "codex-cli 0.144.6")
	t.Setenv("REEVE_CODEX_STUB_LOGIN", "0")
	_ = os.Unsetenv("REEVE_CODEX_ECHO") // a stale value from another test must not leak
	_ = os.Unsetenv("REEVE_CODEX_STUB_CONFIG_ERROR")
	return rec
}

// linkBinary makes path run the test binary: a hard link, else a symlink,
// else a copy.
func linkBinary(src, dst string) error {
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	if err := os.Symlink(src, dst); err == nil {
		return nil
	}
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o700)
}

// recordedSink keeps every event and answers approvals with decide.
type recordedSink struct {
	mu     sync.Mutex
	events []recordedEvent
	decide func(wire.ApprovalRequest) (wire.ApprovalOutcome, error)
}

type recordedEvent struct {
	kind    string
	payload any
}

func (s *recordedSink) Event(_ context.Context, kind string, payload any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, recordedEvent{kind: kind, payload: payload})
}

func (s *recordedSink) RequestApproval(_ context.Context, r wire.ApprovalRequest) (wire.ApprovalOutcome, error) {
	if s.decide == nil {
		return wire.ApprovalOutcome{Outcome: wire.ApprovalCancelled}, nil
	}
	return s.decide(r)
}

// kinds lists the event kinds in order.
func (s *recordedSink) kinds() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ks []string
	for _, e := range s.events {
		ks = append(ks, e.kind)
	}
	return ks
}

// payloadOf decodes the i-th event of a kind through JSON, as the daemon
// would, into the typed payload.
func payloadOf[T any](t *testing.T, s *recordedSink, kind string, i int) T {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, e := range s.events {
		if e.kind != kind {
			continue
		}
		if n == i {
			b, err := json.Marshal(e.payload)
			if err != nil {
				t.Fatal(err)
			}
			var p T
			if err := json.Unmarshal(b, &p); err != nil {
				t.Fatalf("%s payload %s: %v", kind, b, err)
			}
			return p
		}
		n++
	}
	t.Fatalf("no %d-th %s event in %v", i, kind, s.kinds())
	var zero T
	return zero
}

func count(s *recordedSink, kind string) int { return countKind(s.kinds(), kind) }

func countKind(ks []string, kind string) int {
	n := 0
	for _, k := range ks {
		if k == kind {
			n++
		}
	}
	return n
}

func readRecord(t *testing.T, path string) stubRecord {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the stub wrote no record: %v", err)
	}
	var rec stubRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

func session(t *testing.T) agents.Session {
	t.Helper()
	return agents.Session{Worktree: t.TempDir(), Task: "add hello.txt and run the tests", Timeout: time.Minute}
}

func start(t *testing.T, s agents.Session, sink agents.Sink) agents.Run {
	t.Helper()
	run, err := (Adapter{}).Start(context.Background(), s, sink)
	if err != nil {
		if rs, ok := sink.(*recordedSink); ok {
			t.Fatalf("Start: %v (events %+v)", err, rs.events)
		}
		t.Fatalf("Start: %v", err)
	}
	return run
}

// Detect reads the version and the login state. The floor is the only
// refusal: a version older than it is not installed, with the floor in
// the detail. A version newer than the verified one is installed, with a
// note — never a ceiling, since the approval requests are read strictly
// and a shape the adapter does not know ends the turn.
func TestDetectReadsVersionAndLogin(t *testing.T) {
	rec := stubbed(t, "")
	_ = rec
	st, err := (Adapter{}).Detect(context.Background(), probeEnv(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	want := agents.Status{Installed: true, Version: "0.144.6", Auth: agents.AuthReady, Provider: "openai", ViaLogin: true}
	if st != want {
		t.Fatalf("Detect = %+v, want %+v", st, want)
	}

	t.Setenv("REEVE_CODEX_STUB_LOGIN", "1")
	st, err = (Adapter{}).Detect(context.Background(), probeEnv(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if !st.Installed || st.Auth != agents.AuthLoginRequired || !strings.Contains(st.Detail, "Not logged in") {
		t.Fatalf("not logged in: %+v", st)
	}

	// A newer patch of the verified minor speaks the same protocol, and
	// so does a newer patch of the minor the schema was first read from.
	t.Setenv("REEVE_CODEX_STUB_VERSION", "codex-cli 0.144.9")
	if st, err = (Adapter{}).Detect(context.Background(), probeEnv(t, nil)); err != nil || !st.Installed || st.Note != "" {
		t.Fatalf("0.144.9: %+v %v", st, err)
	}
	// The verified version itself, and its patches: installed, no note.
	t.Setenv("REEVE_CODEX_STUB_VERSION", "codex-cli "+VerifiedVersion)
	if st, err = (Adapter{}).Detect(context.Background(), probeEnv(t, nil)); err != nil || !st.Installed || st.Version != VerifiedVersion || st.Note != "" {
		t.Fatalf("%s: %+v %v", VerifiedVersion, st, err)
	}
	// A newer minor: installed, with the note naming the verified version
	// — the adapter reads strictly, it does not refuse.
	t.Setenv("REEVE_CODEX_STUB_VERSION", "codex-cli 0.180.0")
	st, err = (Adapter{}).Detect(context.Background(), probeEnv(t, nil))
	if err != nil || !st.Installed || st.Version != "0.180.0" || !strings.Contains(st.Note, "newer than the adapter's verified "+VerifiedVersion) {
		t.Fatalf("0.180.0: %+v %v", st, err)
	}
	t.Setenv("REEVE_CODEX_STUB_VERSION", "codex-cli 1.0.0")
	if st, _ = (Adapter{}).Detect(context.Background(), probeEnv(t, nil)); !st.Installed || st.Note == "" {
		t.Fatalf("1.0.0 is installed with a note: %+v", st)
	}
	// Below the floor: not installed, and the detail names the floor.
	t.Setenv("REEVE_CODEX_STUB_VERSION", "codex-cli 0.140.1")
	st, err = (Adapter{}).Detect(context.Background(), probeEnv(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if st.Installed || st.Version != "0.140.1" || !strings.Contains(st.Detail, MinVersion) {
		t.Fatalf("0.140.1: %+v", st)
	}

	// The binary is not there at all.
	t.Setenv("PATH", t.TempDir())
	st, err = (Adapter{}).Detect(context.Background(), probeEnv(t, nil))
	if err != nil || st.Installed || st.Auth != agents.AuthUnknown || !strings.Contains(st.Detail, "codex") {
		t.Fatalf("a missing binary: %+v %v", st, err)
	}

	// Bounded by ctx: a canceled Detect answers the ctx error.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (Adapter{}).Detect(ctx, probeEnv(t, nil)); !errors.Is(err, context.Canceled) {
		t.Fatalf("a canceled Detect: %v", err)
	}
}

func TestParseVersion(t *testing.T) {
	for _, c := range []struct {
		in   string
		want string
		ok   bool
	}{
		{"codex-cli 0.144.6\n", "0.144.6", true},
		{"codex-cli 0.144.6", "0.144.6", true},
		{"codex-cli v0.145.0-beta.1\n", "0.145.0", true},
		{"some loader 1.2\n", "", false},
		{"", "", false},
	} {
		got, ok := parseVersion(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("parseVersion(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
	// The floor alone: everything from MinVersion on is spoken to.
	for v, want := range map[string]bool{"0.144.0": true, "0.144.99": true, "0.143.9": false, "0.145.0": true, "0.179.0": true, "1.0.0": true} {
		if got := supported(v); got != want {
			t.Errorf("supported(%s) = %v, want %v", v, got, want)
		}
	}
	// A note for a newer minor only: a patch of the verified minor speaks
	// the same protocol, whatever the patch.
	for v, want := range map[string]bool{"0.179.0": false, "0.179.9": false, "0.178.9": false, "0.180.0": true, "1.0.0": true} {
		if got := newerMinor(v, VerifiedVersion); got != want {
			t.Errorf("newerMinor(%s, %s) = %v, want %v", v, VerifiedVersion, got, want)
		}
	}
}

// A turn with a message, a command execution and a file change: the sink
// sees the mapped events and Wait answers the thread id, the final
// message and the usage.
func TestTurnMapsItemsAndCompletes(t *testing.T) {
	recPath := stubbed(t, "turn.jsonl")
	sink := &recordedSink{}
	s := session(t)
	s.Args = []string{"-c", `model="o3"`, "--profile", "x"}
	s.Env = map[string]string{"REEVE_CODEX_ECHO": "env-value-42"}
	run := start(t, s, sink)
	res, err := run.Wait()
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if res.SessionID != "th-1" {
		t.Fatalf("SessionID %q, want th-1", res.SessionID)
	}
	// The final_answer message wins over the commentary that follows it.
	if res.Message != "Done: tests pass, hello.txt added." {
		t.Fatalf("Message %q", res.Message)
	}
	if res.Usage != (wire.Usage{InputTokens: 1200, OutputTokens: 80}) || res.Usage.CostUSD != nil {
		t.Fatalf("Usage %+v", res.Usage)
	}

	want := []string{
		wire.EvLogLine, wire.EvAgentMessage,
		wire.EvToolCall, wire.EvToolResult, wire.EvFileEdit, wire.EvFileEdit, wire.EvFileEdit, wire.EvAgentMessage, wire.EvAgentMessage,
	}
	if got := sink.kinds(); !slices.Equal(got, want) {
		t.Fatalf("events %v, want %v", got, want)
	}
	msg := payloadOf[MessagePayload](t, sink, wire.EvAgentMessage, 0)
	if msg.Text != "Running the tests first." {
		t.Fatalf("agent.message %+v", msg)
	}
	call := payloadOf[ToolCallPayload](t, sink, wire.EvToolCall, 0)
	if call.CallID != "item-cmd-1" || call.Tool != "shell" || call.Input != "go test ./..." {
		t.Fatalf("tool.call %+v", call)
	}
	result := payloadOf[ToolResultPayload](t, sink, wire.EvToolResult, 0)
	if result.CallID != "item-cmd-1" || result.Tool != "shell" || result.IsError || !strings.HasPrefix(result.Output, "ok  \tgithub.com/x\t0.1s\n") || !strings.Contains(result.Output, "exit code: 0") {
		t.Fatalf("tool.result %+v", result)
	}
	var edits []FileEditPayload
	for i := range 3 {
		edits = append(edits, payloadOf[FileEditPayload](t, sink, wire.EvFileEdit, i))
	}
	wantEdits := []FileEditPayload{{Path: "hello.txt", Kind: "write"}, {Path: "README.md", Kind: "edit"}, {Path: "old.txt", Kind: "delete"}}
	if !reflect.DeepEqual(edits, wantEdits) {
		t.Fatalf("file.edit %+v, want %+v", edits, wantEdits)
	}
	log := payloadOf[LogLinePayload](t, sink, wire.EvLogLine, 0)
	if log.Text != "warning: config.toml has an unknown key" {
		t.Fatalf("stderr line %+v", log)
	}

	rec := readRecord(t, recPath)
	// Args go after the subcommand, exactly as spelled.
	if !slices.Equal(rec.Argv, []string{"app-server", "-c", `model="o3"`, "--profile", "x"}) {
		t.Fatalf("argv %q", rec.Argv)
	}
	// Env reaches the child.
	if rec.Echo != "env-value-42" {
		t.Fatalf("the child saw REEVE_CODEX_ECHO=%q", rec.Echo)
	}
	// The child ran in the worktree (symlinks resolved on both sides).
	wd, _ := filepath.EvalSymlinks(s.Worktree)
	if rec.Cwd != s.Worktree && rec.Cwd != wd {
		t.Fatalf("cwd %q, want %q", rec.Cwd, s.Worktree)
	}
	// The opening sequence, in the schema's order, without the jsonrpc field.
	if !slices.Equal(rec.Methods, []string{"initialize", "initialized", "thread/start", "turn/start"}) {
		t.Fatalf("methods %v", rec.Methods)
	}
	if len(rec.Violations) != 0 {
		t.Fatalf("wire violations %v", rec.Violations)
	}
	// Wait is idempotent.
	if again, err := run.Wait(); err != nil || again != res {
		t.Fatalf("Wait again: %+v %v", again, err)
	}
}

// A command approval: RequestApproval gets the ACP shape with the vendor's
// ids, the stub receives the chosen one, and the turn completes.
func TestCommandApprovalSelectedReturnsTheOptionId(t *testing.T) {
	for _, c := range []struct {
		name    string
		outcome wire.ApprovalOutcome
		// wantDecision is what the stub must receive.
		wantDecision string
		wantError    bool
	}{
		{"vendor id", wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "accept"}, "accept", false},
		{"session-wide", wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "acceptForSession"}, "acceptForSession", false},
		{"exec spelling", wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow-once"}, "accept", false},
		{"deny outcome", wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "decline"}, "decline", true},
		{"cancelled request", wire.ApprovalOutcome{Outcome: wire.ApprovalCancelled}, "cancel", true},
		{"unoffered id is not approval", wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow-always-forever"}, "decline", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			fixture := "approval_accept.jsonl"
			if c.wantDecision != "accept" && c.wantDecision != "acceptForSession" {
				fixture = "approval_decline.jsonl"
			}
			recPath := stubbed(t, fixture)
			sink := &recordedSink{decide: func(wire.ApprovalRequest) (wire.ApprovalOutcome, error) { return c.outcome, nil }}
			run := start(t, session(t), sink)
			res, err := run.Wait()
			if err != nil || res.SessionID != "th-1" {
				t.Fatalf("Wait: %+v %v", res, err)
			}
			rec := readRecord(t, recPath)
			dec, _ := rec.Decisions["srv-1"].(map[string]any)
			if dec["decision"] != c.wantDecision {
				t.Fatalf("the server received %v, want decision %q", rec.Decisions, c.wantDecision)
			}
			result := payloadOf[ToolResultPayload](t, sink, wire.EvToolResult, 0)
			if result.CallID != "item-cmd-1" || result.IsError != c.wantError {
				t.Fatalf("tool.result %+v (isError want %v)", result, c.wantError)
			}
			if count(sink, wire.EvToolCall) != 1 {
				t.Fatalf("events %v", sink.kinds())
			}
		})
	}
}

// The request the orchestrator sees is ACP-shaped and carries the vendor's
// own ids and the raw subject.
func TestCommandApprovalRequestShape(t *testing.T) {
	recPath := stubbed(t, "approval_accept.jsonl")
	var got wire.ApprovalRequest
	sink := &recordedSink{decide: func(r wire.ApprovalRequest) (wire.ApprovalOutcome, error) {
		got = r
		return wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "accept"}, nil
	}}
	if _, err := start(t, session(t), sink).Wait(); err != nil {
		t.Fatal(err)
	}
	if got.RequestID != "srv-1" || got.Kind != "command" {
		t.Fatalf("request %+v", got)
	}
	if got.Title != "go test ./..." || !strings.HasPrefix(got.Description, "Run in ") || !strings.Contains(got.Description, "outside the sandbox") {
		t.Fatalf("title %q description %q", got.Title, got.Description)
	}
	opts := slices.Clone(got.Options)
	want := []wire.ApprovalOption{
		{OptionID: "accept", Name: "Allow once", Kind: wire.ApprovalKindAllowOnce},
		{OptionID: "acceptForSession", Name: "Allow for this session", Kind: wire.ApprovalKindAllowAlways},
		{OptionID: "decline", Name: "Reject", Kind: wire.ApprovalKindRejectOnce},
		{OptionID: "cancel", Name: "Reject and stop the turn", Kind: wire.ApprovalKindRejectOnce},
	}
	if !reflect.DeepEqual(opts, want) {
		t.Fatalf("options %+v", opts)
	}
	// The subject passes through unchanged.
	var subject map[string]any
	if err := json.Unmarshal(got.Subject, &subject); err != nil || subject["command"] != "go test ./..." || subject["itemId"] != "item-cmd-1" {
		t.Fatalf("subject %s (%v)", got.Subject, err)
	}
	_ = recPath
}

// A file change approval is titled with the item's paths; a permissions
// request asking for the network is egress and answers with the asked-for
// permissions; a server request reeve does not support is refused, not
// left hanging; a cancelled outcome cancels the turn.
func TestFilePermissionsAndUnsupportedRequests(t *testing.T) {
	recPath := stubbed(t, "file_and_permissions_approval.jsonl")
	var reqs []wire.ApprovalRequest
	s := session(t)
	sink := &recordedSink{decide: func(r wire.ApprovalRequest) (wire.ApprovalOutcome, error) {
		reqs = append(reqs, r)
		if r.RequestID == "srv-f" {
			return wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "acceptForSession"}, nil
		}
		return wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "accept"}, nil
	}}
	res, err := start(t, s, sink).Wait()
	if err != nil || res.Message != "Done: tests pass, hello.txt added." {
		t.Fatalf("Wait: %+v %v", res, err)
	}
	if len(reqs) != 2 {
		t.Fatalf("approvals %+v", reqs)
	}
	rec := readRecord(t, recPath)
	// The stub names files under its own working directory, as the OS
	// spelled it (/var vs /private/var on macOS; the short name of the
	// temp directory on Windows).
	worktree := filepath.ToSlash(rec.Cwd)
	if worktree == "" {
		resolved, _ := filepath.EvalSymlinks(s.Worktree)
		worktree = filepath.ToSlash(resolved)
	}
	if reqs[0].RequestID != "srv-f" || reqs[0].Kind != "file-write" || reqs[0].Title != worktree+"/hello.txt, "+worktree+"/README.md, "+worktree+"/old.txt" || reqs[0].Description != "writes outside the workspace" {
		t.Fatalf("file approval %+v", reqs[0])
	}
	if reqs[1].RequestID != "srv-p" || reqs[1].Kind != "egress" || reqs[1].Description != "needs the network to fetch modules In "+worktree {
		t.Fatalf("permissions approval %+v", reqs[1])
	}
	if d, _ := rec.Decisions["srv-f"].(map[string]any); d["decision"] != "acceptForSession" {
		t.Fatalf("srv-f decision %v", rec.Decisions)
	}
	if p, _ := rec.Decisions["srv-p"].(map[string]any); p["scope"] != "turn" || !reflect.DeepEqual(p["permissions"], map[string]any{"network": map[string]any{"enabled": true}, "fileSystem": nil}) {
		t.Fatalf("srv-p answer %v", rec.Decisions)
	}
	if e, _ := rec.Decisions["srv-u"].(map[string]any); e["code"] != float64(-32601) {
		t.Fatalf("an unsupported request was not refused: %v", rec.Decisions)
	}
}

// A permissions request that is allowed for the session answers with the
// session scope; one that is declined answers with an empty profile.
func TestPermissionsDecisionMapping(t *testing.T) {
	for _, c := range []struct {
		outcome wire.ApprovalOutcome
		scope   string
		empty   bool
	}{
		{wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "acceptForSession"}, "session", false},
		{wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "decline"}, "turn", true},
	} {
		recPath := stubbed(t, "file_and_permissions_approval.jsonl")
		sink := &recordedSink{decide: func(r wire.ApprovalRequest) (wire.ApprovalOutcome, error) {
			if r.RequestID == "srv-p" {
				return c.outcome, nil
			}
			return wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "accept"}, nil
		}}
		if _, err := start(t, session(t), sink).Wait(); err != nil {
			t.Fatal(err)
		}
		p, _ := readRecord(t, recPath).Decisions["srv-p"].(map[string]any)
		if p["scope"] != c.scope || reflect.DeepEqual(p["permissions"], map[string]any{}) != c.empty {
			t.Fatalf("%+v answered %v", c.outcome, p)
		}
	}
}

// When the orchestrator cannot answer, the request is refused with the
// vendor's cancel and the run ends as canceled.
func TestApprovalErrorRefusesAndCancels(t *testing.T) {
	recPath := stubbed(t, "approval_decline.jsonl")
	sink := &recordedSink{decide: func(wire.ApprovalRequest) (wire.ApprovalOutcome, error) {
		return wire.ApprovalOutcome{}, errors.New("orchestrator gone")
	}}
	run := start(t, session(t), sink)
	res, err := run.Wait()
	if !errors.Is(err, context.Canceled) || res != (agents.Result{}) {
		t.Fatalf("Wait = %+v, %v; want the ctx error", res, err)
	}
	// The refusal reaches the server before the grace period ends.
	var decision map[string]any
	for range 250 {
		if d, ok := readRecord(t, recPath).Decisions["srv-1"].(map[string]any); ok {
			decision = d
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if decision["decision"] != "cancel" {
		t.Fatalf("the server received %v, want cancel", decision)
	}
	if !gone(readRecord(t, recPath).PID) {
		t.Fatal("the stub outlived the run")
	}
}

// Session.Resume sends thread/resume instead of thread/start.
func TestResumeSendsThreadResume(t *testing.T) {
	recPath := stubbed(t, "resume.jsonl")
	s := session(t)
	s.Resume = "th-1"
	s.Timeout = 5 * time.Second // a wrong method would hang the handshake
	res, err := start(t, s, &recordedSink{}).Wait()
	if err != nil || res.SessionID != "th-1" {
		t.Fatalf("Wait: %+v %v", res, err)
	}
	rec := readRecord(t, recPath)
	if !slices.Equal(rec.Methods, []string{"initialize", "initialized", "thread/resume", "turn/start"}) {
		t.Fatalf("methods %v", rec.Methods)
	}
}

// threadParamsOf is what a thread/start or thread/resume carried.
type threadParamsOf struct {
	CWD            string `json:"cwd"`
	Sandbox        string `json:"sandbox"`
	ApprovalPolicy string `json:"approvalPolicy"`
}

// A delegate thread may edit its worktree: the adapter asks codex for
// workspace-write and on-request (codex's own defaults are read-only and
// untrusted, which would ask the orchestrator about every edit the task is
// made of). A profile's -c sandbox_mode=… / approval_policy=… is the
// thread's value instead; config.validate already refused the two values
// that switch the vendor's gates off.
func TestThreadAsksForAWritableWorktree(t *testing.T) {
	for _, c := range []struct {
		name            string
		args            []string
		sandbox, policy string
	}{
		{"no profile", nil, "workspace-write", "on-request"},
		{"other extras", []string{"-c", "model_reasoning_effort=high"}, "workspace-write", "on-request"},
		{"profile names both", []string{"-c", "sandbox_mode=read-only", "-c", "approval_policy=untrusted"}, "read-only", "untrusted"},
		{"profile names the sandbox", []string{"-c", "sandbox_mode=read-only"}, "read-only", "on-request"},
		{"profile names the policy", []string{"-c", "approval_policy=on-failure"}, "workspace-write", "on-failure"},
	} {
		recPath := stubbed(t, "turn.jsonl")
		s := session(t)
		s.Args = c.args
		if _, err := start(t, s, &recordedSink{}).Wait(); err != nil {
			t.Fatalf("%s: Wait: %v", c.name, err)
		}
		rec := readRecord(t, recPath)
		var p threadParamsOf
		if err := json.Unmarshal(rec.Start, &p); err != nil {
			t.Fatalf("%s: thread/start params %s: %v", c.name, rec.Start, err)
		}
		if p.Sandbox != c.sandbox || p.ApprovalPolicy != c.policy {
			t.Errorf("%s: thread/start sandbox %q approvalPolicy %q, want %q %q", c.name, p.Sandbox, p.ApprovalPolicy, c.sandbox, c.policy)
		}
		wd, _ := filepath.EvalSymlinks(s.Worktree)
		if p.CWD != s.Worktree && p.CWD != wd {
			t.Errorf("%s: thread/start cwd %q, want %q", c.name, p.CWD, s.Worktree)
		}
	}

	// thread/resume asks for the same.
	recPath := stubbed(t, "resume.jsonl")
	s := session(t)
	s.Resume = "th-1"
	s.Timeout = 5 * time.Second
	if _, err := start(t, s, &recordedSink{}).Wait(); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	rec := readRecord(t, recPath)
	var p threadParamsOf
	if err := json.Unmarshal(rec.Resume, &p); err != nil {
		t.Fatalf("thread/resume params %s: %v", rec.Resume, err)
	}
	if p.Sandbox != "workspace-write" || p.ApprovalPolicy != "on-request" {
		t.Fatalf("thread/resume sandbox %q approvalPolicy %q, want workspace-write on-request", p.Sandbox, p.ApprovalPolicy)
	}
}

// Cancel ends the run with the ctx error and the process tree with it;
// Wait after Cancel answers the same.
func TestCancelKillsTheStub(t *testing.T) {
	recPath := stubbed(t, "hang.jsonl")
	run := start(t, session(t), &recordedSink{})
	pid := 0
	for range 100 {
		if _, err := os.Stat(recPath); err == nil {
			pid = readRecord(t, recPath).PID
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if pid == 0 {
		t.Fatal("the stub never started")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := session(t)
	run2, err := (Adapter{}).Start(ctx, s, &recordedSink{})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := run2.Wait(); !errors.Is(err, context.Canceled) {
		t.Fatalf("a canceled ctx: %v", err)
	}
	run.Cancel()
	begin := time.Now()
	if _, err := run.Wait(); !errors.Is(err, context.Canceled) {
		t.Fatalf("after Cancel: %v", err)
	}
	if took := time.Since(begin); took > 5*time.Second {
		t.Fatalf("Wait took %v after Cancel", took)
	}
	if !gone(pid) {
		t.Fatal("the stub outlived Cancel")
	}
	// The stream has ended by now (EOF after the kill); Wait still answers
	// the ctx error, not the stream's.
	if _, err := run.Wait(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait after the process is gone: %v, want the ctx error", err)
	}
}

// The ceiling ends a run that never completes. The ceiling leaves room
// for the stub's start under a loaded machine: what is tested is the
// hang, not the spawn.
func TestTimeoutEndsTheRun(t *testing.T) {
	stubbed(t, "hang.jsonl")
	s := session(t)
	s.Timeout = 3 * time.Second
	if _, err := start(t, s, &recordedSink{}).Wait(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Wait: %v, want the deadline", err)
	}
}

// A server that closes stdout before the turn completes is ErrClosed; a
// line that is not JSON-RPC is ErrProtocol; a refused handshake is the
// server's error, from Start.
func TestStreamFailures(t *testing.T) {
	// Short: a failure that is merely waited out must not take a minute.
	short := func() agents.Session {
		s := session(t)
		s.Timeout = 5 * time.Second
		return s
	}
	t.Run("closed", func(t *testing.T) {
		stubbed(t, "close_early.jsonl")
		if _, err := start(t, short(), &recordedSink{}).Wait(); !errors.Is(err, ErrClosed) {
			t.Fatalf("Wait: %v, want ErrClosed", err)
		}
	})
	t.Run("garbage", func(t *testing.T) {
		stubbed(t, "garbage.jsonl")
		if _, err := start(t, short(), &recordedSink{}).Wait(); !errors.Is(err, ErrProtocol) {
			t.Fatalf("Wait: %v, want ErrProtocol", err)
		}
	})
	t.Run("turn failed", func(t *testing.T) {
		// The agent did not finish: Wait answers the turn's error, with
		// what it produced so far, so a job ends failed keeping that.
		stubbed(t, "turn_failed.jsonl")
		res, err := start(t, short(), &recordedSink{}).Wait()
		var te *agents.TurnError
		if !errors.As(err, &te) || te.Status != "failed" || te.Message != "the model refused the request" {
			t.Fatalf("Wait: %v, want a failed TurnError", err)
		}
		if res.SessionID != "th-1" || res.Message == "" {
			t.Fatalf("Result beside the error: %+v", res)
		}
	})
	t.Run("rpc error", func(t *testing.T) {
		stubbed(t, "rpc_error.jsonl")
		_, err := (Adapter{}).Start(context.Background(), short(), &recordedSink{})
		var ce *callError
		if !errors.As(err, &ce) || ce.Method != "thread/start" || ce.Err.Code != -32602 || ce.Err.Message != "invalid cwd" {
			t.Fatalf("Start: %v, want the thread/start error", err)
		}
	})
	t.Run("no binary", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		if _, err := (Adapter{}).Start(context.Background(), session(t), &recordedSink{}); err == nil {
			t.Fatal("Start without codex on PATH succeeded")
		}
	})
}

// Text payloads are cut at agents.MessageMax.
func TestTruncate(t *testing.T) {
	if got := truncate(strings.Repeat("x", agents.MessageMax+10)); len(got) != agents.MessageMax {
		t.Fatalf("len %d", len(got))
	}
	// On a rune boundary: the cut drops whole runes.
	s := strings.Repeat("é", agents.MessageMax) // 2 bytes each
	got := truncate(s)
	if len(got) > agents.MessageMax || len(got)%2 != 0 || !strings.HasPrefix(s, got) {
		t.Fatalf("a cut inside a rune: %d bytes", len(got))
	}
	if truncate("short") != "short" {
		t.Fatal("a short text was changed")
	}
}
