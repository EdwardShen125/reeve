package claude

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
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

// stubbed puts this test binary on an otherwise empty PATH as `claude`,
// with the stub's switches set, and answers the record's path. HOME and
// USERPROFILE both point at an empty directory, so nothing reads the
// developer's real ~/.claude.
func stubbed(t *testing.T, fixture string) string {
	t.Helper()
	dir, err := os.MkdirTemp(stubRoot, "path-")
	if err != nil {
		t.Fatal(err)
	}
	name := "claude"
	if runtime.GOOS == "windows" {
		name = ".\\claude.exe"
	}
	if err := linkBinary(os.Args[0], filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("REEVE_CLAUDE_STUB", "1")
	rec := filepath.Join(t.TempDir(), "record.json")
	t.Setenv("REEVE_CLAUDE_STUB_RECORD", rec)
	t.Setenv("REEVE_CLAUDE_STUB_FIXTURE", "")
	if fixture != "" {
		abs, err := filepath.Abs(filepath.Join("testdata", fixture))
		if err != nil {
			t.Fatal(err)
		}
		// The stub runs in the worktree, not the package directory.
		t.Setenv("REEVE_CLAUDE_STUB_FIXTURE", abs)
	}
	t.Setenv("REEVE_CLAUDE_STUB_VERSION", "2.1.296 (Claude Code)")
	t.Setenv("REEVE_CLAUDE_STUB_AUTH", `{"loggedIn":true,"authMethod":"claude.ai","apiProvider":"firstParty"}`)
	t.Setenv("REEVE_CLAUDE_STUB_AUTH_FAIL", "0")
	_ = os.Unsetenv("REEVE_CLAUDE_ECHO") // a stale value from another test must not leak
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
	asked  []wire.ApprovalRequest
	decide func(wire.ApprovalRequest) (wire.ApprovalOutcome, error)
}

func (s *recordedSink) asks() []wire.ApprovalRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.asked)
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
	s.mu.Lock()
	s.asked = append(s.asked, r)
	s.mu.Unlock()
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

// without answers the kinds minus one (the stderr reader's line lands
// wherever its own pipe delivers it).
func without(ks []string, kind string) []string {
	var out []string
	for _, k := range ks {
		if k != kind {
			out = append(out, k)
		}
	}
	return out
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
	return agents.Session{Worktree: t.TempDir(), Task: "add hello.txt and run the tests", Profile: "default", Timeout: time.Minute}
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

// bridgeConfig reads the socket and the token the adapter wrote for the
// stub's run out of the record's mcp config.
func bridgeConfig(t *testing.T, rec stubRecord) (socket, token string) {
	t.Helper()
	servers, _ := rec.MCPConfig["mcpServers"].(map[string]any)
	srv, _ := servers["reeve"].(map[string]any)
	args, _ := srv["args"].([]any)
	var argv []string
	for _, a := range args {
		argv = append(argv, fmt.Sprint(a))
	}
	// The token rides in the bridge's environment, not its argv.
	if len(argv) != 4 || argv[0] != "bridge" || argv[1] != "serve" || argv[2] != "--socket" {
		t.Fatalf("bridge args %v", argv)
	}
	env, _ := srv["env"].(map[string]any)
	token, _ = env[TokenEnv].(string)
	if len(token) != 64 {
		t.Fatalf("token %q in the bridge's environment: want 64 hex", token)
	}
	return argv[3], token
}

// Detect reads the version and the login state; a version outside the
// pinned range or a missing binary is not installed.
func TestDetectReadsVersionAndLogin(t *testing.T) {
	rec := stubbed(t, "")
	_ = rec
	st, err := (Adapter{}).Detect(context.Background(), probeEnv(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	want := agents.Status{Installed: true, Version: "2.1.296", Auth: agents.AuthReady, Provider: "firstParty", ViaLogin: true, Detail: "logged in via claude.ai"}
	if st != want {
		t.Fatalf("Detect = %+v, want %+v", st, want)
	}

	// `auth status` exits 0 either way; loggedIn says.
	t.Setenv("REEVE_CLAUDE_STUB_AUTH", `{"loggedIn":false,"authMethod":"none","apiProvider":"firstParty"}`)
	st, err = (Adapter{}).Detect(context.Background(), probeEnv(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if !st.Installed || st.Version != "2.1.296" || st.Auth != agents.AuthLoginRequired || !strings.Contains(st.Detail, "claude auth login") {
		t.Fatalf("not logged in: %+v", st)
	}

	// Claude Code 2.1 exits 1 on a logged-out status; the JSON is what
	// says, or every logged-out machine would read "unknown".
	t.Setenv("REEVE_CLAUDE_STUB_AUTH_EXIT", "1")
	st, err = (Adapter{}).Detect(context.Background(), probeEnv(t, nil))
	if err != nil || !st.Installed || st.Auth != agents.AuthLoginRequired {
		t.Fatalf("logged out with exit 1: %+v %v", st, err)
	}
	t.Setenv("REEVE_CLAUDE_STUB_AUTH_EXIT", "0")

	// A newer patch of the verified minor speaks the same protocol, and
	// so does a newer patch: installed, no note.
	t.Setenv("REEVE_CLAUDE_STUB_VERSION", "2.1.330 (Claude Code)")
	if st, err = (Adapter{}).Detect(context.Background(), probeEnv(t, nil)); err != nil || !st.Installed || st.Note != "" {
		t.Fatalf("2.1.330: %+v %v", st, err)
	}
	// A newer minor: installed, with the note naming the verified version
	// — the adapter denies what it cannot read, it does not refuse.
	t.Setenv("REEVE_CLAUDE_STUB_VERSION", "2.2.1 (Claude Code)")
	st, err = (Adapter{}).Detect(context.Background(), probeEnv(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if !st.Installed || st.Version != "2.2.1" || !strings.Contains(st.Note, "newer than the adapter's verified "+VerifiedVersion) {
		t.Fatalf("2.2.1: %+v", st)
	}
	// Below the floor: not installed, and the detail names the floor.
	t.Setenv("REEVE_CLAUDE_STUB_VERSION", "2.0.9 (Claude Code)")
	st, _ = (Adapter{}).Detect(context.Background(), probeEnv(t, nil))
	if st.Installed || !strings.Contains(st.Detail, MinVersion) {
		t.Fatalf("2.0.9: %+v", st)
	}
	// Not a version at all.
	t.Setenv("REEVE_CLAUDE_STUB_VERSION", "claude: command not found")
	st, err = (Adapter{}).Detect(context.Background(), probeEnv(t, nil))
	if err != nil || st.Installed || !strings.Contains(st.Detail, "not X.Y.Z") {
		t.Fatalf("a non-version: %+v %v", st, err)
	}
	// An older CLI without `auth status`: installed, auth unknown.
	t.Setenv("REEVE_CLAUDE_STUB_VERSION", "2.1.296 (Claude Code)")
	t.Setenv("REEVE_CLAUDE_STUB_AUTH_FAIL", "1")
	st, err = (Adapter{}).Detect(context.Background(), probeEnv(t, nil))
	if err != nil || !st.Installed || st.Auth != agents.AuthUnknown || !strings.Contains(st.Detail, "auth status") {
		t.Fatalf("no auth status: %+v %v", st, err)
	}

	// The binary is not there at all.
	t.Setenv("PATH", t.TempDir())
	st, err = (Adapter{}).Detect(context.Background(), probeEnv(t, nil))
	if err != nil || st.Installed || st.Auth != agents.AuthUnknown || !strings.Contains(st.Detail, "claude") {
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
		{"2.1.296 (Claude Code)\n", "2.1.296", true},
		{"2.1.296 (Claude Code)", "2.1.296", true},
		{"v2.2.0-beta.1 (Claude Code)\n", "2.2.0", true},
		{"some loader 1.2\n", "", false},
		{"", "", false},
	} {
		got, ok := parseVersion(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("parseVersion(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
	for v, want := range map[string]bool{"2.1.0": true, "2.1.99": true, "2.0.9": false, "2.2.0": true, "3.0.0": true} {
		if got := supported(v); got != want {
			t.Errorf("supported(%s) = %v, want %v", v, got, want)
		}
	}
	for v, want := range map[string]bool{"2.1.296": false, "2.1.330": false, "2.2.0": true, "3.0.0": true} {
		if got := newerMinor(v, VerifiedVersion); got != want {
			t.Errorf("newerMinor(%s, %s) = %v, want %v", v, VerifiedVersion, got, want)
		}
	}
}

// A turn with a text, a Bash call, a Write, an Edit and a refused Bash:
// the sink sees the mapped events, Wait answers the session id, the result
// line's message and usage, and the stub was run the way the contract
// spells: the task after -p, stream-json with --verbose, the bridge in
// --mcp-config, the prompt tool named, no forbidden flag.
func TestTurnMapsStreamAndCompletes(t *testing.T) {
	recPath := stubbed(t, "turn.jsonl")
	sink := &recordedSink{}
	s := session(t)
	s.Args = []string{"--model", "opus", "--add-dir", "/tmp/x"}
	s.Env = map[string]string{"REEVE_CLAUDE_ECHO": "env-value-42"}
	run := start(t, s, sink)
	res, err := run.Wait()
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if res.SessionID != "sess-1" {
		t.Fatalf("SessionID %q, want sess-1", res.SessionID)
	}
	if res.Message != "Done: tests pass, hello.txt added." {
		t.Fatalf("Message %q", res.Message)
	}
	if res.Usage.InputTokens != 1200 || res.Usage.OutputTokens != 80 || res.Usage.CostUSD == nil || *res.Usage.CostUSD != 0.0123 {
		t.Fatalf("Usage %+v", res.Usage)
	}

	want := []string{
		wire.EvAgentMessage,
		wire.EvToolCall, wire.EvToolResult, wire.EvToolCall, wire.EvToolResult, wire.EvFileEdit,
		wire.EvToolCall, wire.EvToolResult, wire.EvFileEdit,
		wire.EvToolCall, wire.EvToolResult, wire.EvAgentMessage,
	}
	got := sink.kinds()
	if !slices.Equal(without(got, wire.EvLogLine), want) || countKind(got, wire.EvLogLine) != 1 {
		t.Fatalf("events %v, want %v plus one log line", got, want)
	}
	msg := payloadOf[MessagePayload](t, sink, wire.EvAgentMessage, 0)
	if msg.Text != "Running the tests first." {
		t.Fatalf("agent.message %+v", msg)
	}
	call := payloadOf[ToolCallPayload](t, sink, wire.EvToolCall, 0)
	if call.CallID != "toolu_bash_1" || call.Tool != "Bash" || call.Input != `{"command":"go test ./...","description":"run the tests"}` {
		t.Fatalf("tool.call %+v", call)
	}
	result := payloadOf[ToolResultPayload](t, sink, wire.EvToolResult, 0)
	if result.CallID != "toolu_bash_1" || result.Tool != "Bash" || result.IsError || result.Output != "ok  \tgithub.com/x\t0.1s\n" {
		t.Fatalf("tool.result %+v", result)
	}
	// An Edit's result whose content is blocks: the text of them.
	editResult := payloadOf[ToolResultPayload](t, sink, wire.EvToolResult, 2)
	if editResult.Tool != "Edit" || !strings.HasSuffix(editResult.Output, "/README.md") {
		t.Fatalf("edit's tool.result %+v", editResult)
	}
	denied := payloadOf[ToolResultPayload](t, sink, wire.EvToolResult, 3)
	if denied.CallID != "toolu_bash_2" || !denied.IsError {
		t.Fatalf("the refused command's result %+v", denied)
	}
	// The Write's path, relative to the worktree; the Edit's too.
	writeEdit := payloadOf[FileEditPayload](t, sink, wire.EvFileEdit, 0)
	editEdit := payloadOf[FileEditPayload](t, sink, wire.EvFileEdit, 1)
	if writeEdit != (FileEditPayload{Path: "hello.txt", Kind: "write"}) || editEdit != (FileEditPayload{Path: "README.md", Kind: "edit"}) {
		t.Fatalf("file.edit %+v %+v", writeEdit, editEdit)
	}
	log := payloadOf[LogLinePayload](t, sink, wire.EvLogLine, 0)
	if log.Text != "warning: the user's settings.json has an unknown key" {
		t.Fatalf("stderr line %+v", log)
	}

	rec := readRecord(t, recPath)
	// The command line, exactly as the contract spells it, then the profile's args.
	mcpFlag := slices.Index(rec.Argv, "--mcp-config")
	if mcpFlag < 0 || slices.Index(rec.Argv, "--permission-prompt-tool") < 0 {
		t.Fatalf("argv %q", rec.Argv)
	}
	wantArgv := []string{"-p", s.Task, "--output-format", "stream-json", "--verbose", "--mcp-config", rec.Argv[mcpFlag+1], "--permission-prompt-tool", PromptTool, "--model", "opus", "--add-dir", "/tmp/x"}
	if !slices.Equal(rec.Argv, wantArgv) {
		t.Fatalf("argv %q, want %q", rec.Argv, wantArgv)
	}
	if slices.Contains(rec.Argv, "--resume") {
		t.Fatalf("a new session was resumed: %q", rec.Argv)
	}
	for _, bad := range []string{"--dangerously-skip-permissions", "--bare", "--strict-mcp-config", "--allowedTools"} {
		if slices.Contains(rec.Argv, bad) {
			t.Fatalf("argv has %s: %q", bad, rec.Argv)
		}
	}
	// Env reaches the child, which ran in the worktree.
	if rec.Echo != "env-value-42" {
		t.Fatalf("the child saw REEVE_CLAUDE_ECHO=%q", rec.Echo)
	}
	wd, _ := filepath.EvalSymlinks(s.Worktree)
	if rec.Cwd != s.Worktree && rec.Cwd != wd {
		t.Fatalf("cwd %q, want %q", rec.Cwd, s.Worktree)
	}
	// The bridge is this binary, launched with the socket and the token.
	exe, _ := os.Executable()
	if rec.BridgeArgv[0] != exe || rec.BridgeArgv[1] != "bridge" || rec.BridgeArgv[2] != "serve" {
		t.Fatalf("bridge command %q", rec.BridgeArgv)
	}
	bridgeConfig(t, rec)
	if !slices.Equal(rec.Methods, []string{"initialize", "tools/list"}) || !slices.Equal(rec.Tools, []string{"approve"}) {
		t.Fatalf("bridge methods %v tools %v", rec.Methods, rec.Tools)
	}
	if rec.BridgeExit != "exited" {
		t.Fatalf("the bridge %s", rec.BridgeExit)
	}
	if len(rec.Violations) != 0 {
		t.Fatalf("wire violations %v", rec.Violations)
	}
	// The run's directory, with the config and the socket, is gone.
	if _, err := os.Stat(filepath.Dir(rec.MCPConfigPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the run's directory outlived it: %v", err)
	}
	// Wait is idempotent.
	if again, err := run.Wait(); err != nil || again != res {
		t.Fatalf("Wait again: %+v %v", again, err)
	}
}

// A permission prompt: the stub calls the bridge's approve tool, the
// orchestrator sees the request with the vendor's ids and the raw input,
// and the bridge's answer is Claude Code's permission result.
func TestApprovalRoundTrip(t *testing.T) {
	for _, c := range []struct {
		name          string
		outcome       wire.ApprovalOutcome
		err           error
		fixture, tool string
		wantBehavior  string
		wantMessage   string
		wantAllow     bool
	}{
		{"allow once", wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow"}, nil, "approval_allow.jsonl", "Bash", "allow", "", true},
		{"allow a write", wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow"}, nil, "approval_write_allow.jsonl", "Write", "allow", "", true},
		{"allow for this job", wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow-always"}, nil, "approval_allow.jsonl", "Bash", "allow", "", true},
		{"kind spelling", wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow_once"}, nil, "approval_allow.jsonl", "Bash", "allow", "", true},
		{"deny", wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "deny"}, nil, "approval_deny.jsonl", "Write", "deny", "reeve: the orchestrator rejected this request", false},
		{"cancelled", wire.ApprovalOutcome{Outcome: wire.ApprovalCancelled}, nil, "approval_deny.jsonl", "Write", "deny", "reeve: the approval request was cancelled", false},
		{"unoffered id is not approval", wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow-everything"}, nil, "approval_deny.jsonl", "Write", "deny", "reeve: the orchestrator rejected this request", false},
		{"no answer came", wire.ApprovalOutcome{}, errors.New("orchestrator gone"), "approval_deny.jsonl", "Write", "deny", "orchestrator gone", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			fixture := c.fixture
			recPath := stubbed(t, fixture)
			var got wire.ApprovalRequest
			sink := &recordedSink{decide: func(r wire.ApprovalRequest) (wire.ApprovalOutcome, error) {
				got = r
				return c.outcome, c.err
			}}
			run := start(t, session(t), sink)
			res, err := run.Wait()
			if c.err != nil {
				// No answer came: the refusal is written first, then the
				// run ends as canceled.
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("Wait: %+v %v, want canceled", res, err)
				}
			} else if err != nil || res.SessionID != "sess-1" {
				t.Fatalf("Wait: %+v %v", res, err)
			}
			if c.err != nil {
				// The refusal was written, then the run canceled. The CLI
				// is killed right after, and whether it recorded the
				// refusal first is a race (unix delivers a signal at once,
				// Windows terminates the job a moment later), so what
				// must hold is that the refused Write never happened and
				// no tool result claims anything ran.
				if count(sink, wire.EvFileEdit) != 0 {
					t.Fatalf("the refused write happened: %v", sink.kinds())
				}
				for i := range count(sink, wire.EvToolResult) {
					if r := payloadOf[ToolResultPayload](t, sink, wire.EvToolResult, i); !r.IsError {
						t.Fatalf("the refused call ran: %+v", r)
					}
				}
				return
			}
			rec := readRecord(t, recPath)
			if len(rec.Approvals) != 1 || !slices.Equal(rec.Methods, []string{"initialize", "tools/list", "tools/call"}) {
				t.Fatalf("approvals %+v methods %v", rec.Approvals, rec.Methods)
			}
			call := rec.Approvals[0]
			// What the CLI passes the tool.
			args, _ := call.Request["arguments"].(map[string]any)
			if call.Request["name"] != "approve" || args["tool_name"] == nil || args["input"] == nil || args["tool_use_id"] == nil {
				t.Fatalf("approve params %v", call.Request)
			}
			if got.Kind == "" || got.RequestID != args["tool_use_id"] {
				t.Fatalf("request %+v", got)
			}
			// What the bridge answered: a text block holding the permission result.
			answer := permissionResultOf(t, call.Response)
			if answer.Behavior != c.wantBehavior {
				t.Fatalf("the CLI received %s, want %s", call.Response, c.wantBehavior)
			}
			if c.wantAllow {
				var updated map[string]any
				if json.Unmarshal(answer.UpdatedInput, &updated) != nil || !reflect.DeepEqual(updated, args["input"]) {
					t.Fatalf("updatedInput %s is not the call's input %v", answer.UpdatedInput, args["input"])
				}
			} else if !strings.Contains(answer.Message, c.wantMessage) || len(answer.UpdatedInput) != 0 {
				t.Fatalf("deny message %q, want it to contain %q", answer.Message, c.wantMessage)
			}
			result := payloadOf[ToolResultPayload](t, sink, wire.EvToolResult, 0)
			if result.CallID != args["tool_use_id"] || result.Tool != c.tool || result.IsError == c.wantAllow {
				t.Fatalf("tool.result %+v (allowed %v)", result, c.wantAllow)
			}
			// An allowed write is an edit; a refused one is not; a command
			// is never one.
			wantEdits := 0
			if c.tool == "Write" && c.wantAllow {
				wantEdits = 1
			}
			if edits := count(sink, wire.EvFileEdit); edits != wantEdits {
				t.Fatalf("file.edit events %d, want %d", edits, wantEdits)
			}
		})
	}
}

// permissionResultOf reads the bridge's answer the way the CLI does: the
// first content block must be text, and its text the permission result.
func permissionResultOf(t *testing.T, response map[string]any) permissionResult {
	t.Helper()
	if e, ok := response["error"]; ok {
		t.Fatalf("the bridge answered a protocol error: %v", e)
	}
	result, _ := response["result"].(map[string]any)
	content, _ := result["content"].([]any)
	if isError, _ := result["isError"].(bool); isError || len(content) != 1 {
		t.Fatalf("tool result %v", response)
	}
	block, _ := content[0].(map[string]any)
	text, _ := block["text"].(string)
	if block["type"] != "text" || text == "" {
		t.Fatalf("the result's first block is not text: %v", content)
	}
	var pr permissionResult
	if err := json.Unmarshal([]byte(text), &pr); err != nil {
		t.Fatalf("the text is not a permission result: %q (%v)", text, err)
	}
	return pr
}

// The request the orchestrator sees: the kind from the tool name, the
// title the tool plus its summary, the raw input as the subject, and the
// options with ACP kinds.
func TestApprovalRequestShape(t *testing.T) {
	for _, c := range []struct {
		tool, fixture, kind, title string
	}{
		{"Bash", "approval_allow.jsonl", "command", "Bash: go test ./..."},
		{"Write", "approval_deny.jsonl", "file-write", "Write: /worktree/hello.txt"},
	} {
		t.Run(c.tool, func(t *testing.T) {
			stubbed(t, c.fixture)
			var got wire.ApprovalRequest
			sink := &recordedSink{decide: func(r wire.ApprovalRequest) (wire.ApprovalOutcome, error) {
				got = r
				return wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "deny"}, nil
			}}
			if _, err := start(t, session(t), sink).Wait(); err != nil {
				t.Fatal(err)
			}
			if got.Kind != c.kind || got.RequestID != "toolu_"+strings.ToLower(c.tool)+"_1" {
				t.Fatalf("request %+v", got)
			}
			if c.tool == "Bash" && got.Title != c.title {
				t.Fatalf("title %q, want %q", got.Title, c.title)
			}
			if c.tool == "Write" && !strings.HasSuffix(got.Title, "/hello.txt") {
				t.Fatalf("title %q", got.Title)
			}
			want := []wire.ApprovalOption{
				{OptionID: "allow", Name: "Allow once", Kind: wire.ApprovalKindAllowOnce},
				{OptionID: "allow-always", Name: "Allow for this job", Kind: wire.ApprovalKindAllowAlways},
				{OptionID: "deny", Name: "Reject", Kind: wire.ApprovalKindRejectOnce},
			}
			if !reflect.DeepEqual(got.Options, want) {
				t.Fatalf("options %+v", got.Options)
			}
			var subject map[string]any
			if err := json.Unmarshal(got.Subject, &subject); err != nil || subject["file_path"] == nil && subject["command"] == nil {
				t.Fatalf("subject %s (%v)", got.Subject, err)
			}
		})
	}
}

func TestApprovalKindMapping(t *testing.T) {
	for tool, want := range map[string]string{"Bash": "command", "Write": "file-write", "Edit": "file-write", "NotebookEdit": "file-write", "WebFetch": "egress", "WebSearch": "egress", "mcp__x__y": "command"} {
		if got := approvalKind(tool); got != want {
			t.Errorf("approvalKind(%s) = %s, want %s", tool, got, want)
		}
	}
	if got := toolSummary(json.RawMessage(`{"file_path":"/a/b.txt","content":"..."}`)); got != "/a/b.txt" {
		t.Errorf("toolSummary = %q", got)
	}
	if got := toolSummary(json.RawMessage(`not json`)); got != "{}" {
		t.Errorf("toolSummary = %q", got)
	}
}

// The socket is the adapter's: a request with the wrong token gets no
// answer and nothing reaches the sink; the right token is answered with
// the orchestrator's decision.
func TestBridgeSocketRequiresTheToken(t *testing.T) {
	recPath := stubbed(t, "hang.jsonl")
	sink := &recordedSink{decide: func(wire.ApprovalRequest) (wire.ApprovalOutcome, error) {
		return wire.ApprovalOutcome{Outcome: wire.ApprovalSelected, OptionID: "allow"}, nil
	}}
	run := start(t, session(t), sink)
	rec := waitForRecord(t, recPath)
	socket, token := bridgeConfig(t, rec)
	defer run.Cancel()

	ask := func(tok string) (string, error) {
		c, err := dialSocket(context.Background(), socket)
		if err != nil {
			return "", err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		b, _ := json.Marshal(bridgeRequest{Token: tok, ToolName: "Bash", ToolUseID: "toolu_x", Input: json.RawMessage(`{"command":"ls"}`)})
		if _, err := c.Write(append(b, '\n')); err != nil {
			return "", err
		}
		line, err := io.ReadAll(c)
		return string(bytes.TrimSpace(line)), err
	}
	answer, err := ask(strings.Repeat("0", len(token)))
	if err != nil || answer != "" {
		t.Fatalf("a wrong token got %q (%v)", answer, err)
	}
	if _, err := ask("short"); err != nil {
		t.Fatalf("a short token: %v", err)
	}
	if n := len(sink.asks()); n != 0 || count(sink, wire.EvLogLine) != 2 {
		t.Fatalf("a wrong token asked the sink %d times and logged %d: %v", n, count(sink, wire.EvLogLine), sink.kinds())
	}
	for i := range 2 {
		log := payloadOf[LogLinePayload](t, sink, wire.EvLogLine, i)
		if !strings.Contains(log.Text, "wrong token") || strings.Contains(log.Text, token) {
			t.Fatalf("log line %q must name the refusal, not the token", log.Text)
		}
	}
	answer, err = ask(token)
	if err != nil || answer != `{"behavior":"allow","updatedInput":{"command":"ls"}}` {
		t.Fatalf("the right token got %q (%v)", answer, err)
	}
	if n := len(sink.asks()); n != 1 || sink.asks()[0].Kind != "command" || sink.asks()[0].RequestID != "toolu_x" {
		t.Fatalf("the sink was asked %+v", sink.asks())
	}
	if count(sink, wire.EvLogLine) != 2 {
		t.Fatalf("the right token was logged: %v", sink.kinds())
	}
	// A malformed request line is not answered either.
	c, err := dialSocket(context.Background(), socket)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("garbage\n"))
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	got, _ := io.ReadAll(c)
	_ = c.Close()
	if len(bytes.TrimSpace(got)) != 0 {
		t.Fatalf("a malformed request got %q", got)
	}
}

// waitForRecord polls until the stub wrote its record with the config.
func waitForRecord(t *testing.T, path string) stubRecord {
	t.Helper()
	for range 500 {
		if b, err := os.ReadFile(path); err == nil {
			var rec stubRecord
			if json.Unmarshal(b, &rec) == nil && rec.MCPConfig != nil && rec.PID != 0 {
				return rec
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the stub never wrote its record")
	return stubRecord{}
}

// When the orchestrator cannot answer, the socket gets a deny with the
// reason and the run ends as canceled.
func TestBridgeSocketRefusesWhenTheOrchestratorCannotAnswer(t *testing.T) {
	recPath := stubbed(t, "hang.jsonl")
	sink := &recordedSink{decide: func(wire.ApprovalRequest) (wire.ApprovalOutcome, error) {
		return wire.ApprovalOutcome{}, errors.New("orchestrator gone")
	}}
	run := start(t, session(t), sink)
	rec := waitForRecord(t, recPath)
	socket, token := bridgeConfig(t, rec)
	c, err := dialSocket(context.Background(), socket)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	b, _ := json.Marshal(bridgeRequest{Token: token, ToolName: "Write", ToolUseID: "toolu_w", Input: json.RawMessage(`{"file_path":"a.txt"}`)})
	if _, err := c.Write(append(b, '\n')); err != nil {
		t.Fatal(err)
	}
	answer, _ := io.ReadAll(c)
	var pr permissionResult
	if json.Unmarshal(bytes.TrimSpace(answer), &pr) != nil || pr.Behavior != behaviorDeny || !strings.Contains(pr.Message, "orchestrator gone") || len(pr.UpdatedInput) != 0 {
		t.Fatalf("the socket got %s", answer)
	}
	if res, err := run.Wait(); !errors.Is(err, context.Canceled) || res != (agents.Result{}) {
		t.Fatalf("Wait = %+v, %v; want the ctx error", res, err)
	}
}

// ServeBridge over an in-memory pipe: initialize, tools/list, tools/call
// approve; the adapter's socket gets the request with the token and the
// outcome comes back as the MCP result. A wrong token or an unreachable
// socket is an error result, never an allow.
func TestServeBridgeOverPipes(t *testing.T) {
	// The adapter's own listener: a unix socket, or the named pipe on Windows.
	ln, socket, err := listenSocket(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	token := strings.Repeat("ab", 32)
	var mu sync.Mutex
	var seen []bridgeRequest
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var req bridgeRequest
				if json.Unmarshal(readWireLine(c), &req) != nil || !tokenOK(req.Token, token) {
					return
				}
				mu.Lock()
				seen = append(seen, req)
				mu.Unlock()
				res := permissionResult{Behavior: behaviorAllow, UpdatedInput: req.Input}
				b, _ := json.Marshal(res)
				_, _ = c.Write(append(b, '\n'))
			}(c)
		}
	}()
	serve := func(ctx context.Context, socket, tok string) (io.WriteCloser, *bufio.Reader) {
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		go func() { _ = ServeBridge(ctx, socket, tok, inR, outW) }()
		return inW, bufio.NewReader(outR)
	}
	talk := func(w io.WriteCloser, r *bufio.Reader, m map[string]any) map[string]any {
		t.Helper()
		b, _ := json.Marshal(m)
		if _, err := w.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
		line, err := readLine(r, lineMax)
		if err != nil {
			t.Fatalf("the bridge wrote nothing: %v", err)
		}
		var resp map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(line), &resp); err != nil {
			t.Fatalf("bridge line %q: %v", line, err)
		}
		return resp
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w, r := serve(ctx, socket, token)
	init := talk(w, r, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "t", "version": "0"}}})
	if si, _ := init["result"].(map[string]any)["serverInfo"].(map[string]any); si["name"] != BridgeName || init["jsonrpc"] != "2.0" {
		t.Fatalf("initialize answered %v", init)
	}
	notify(w, "notifications/initialized")
	list := talk(w, r, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	tools, _ := list["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 1 || tools[0].(map[string]any)["name"] != "approve" {
		t.Fatalf("tools %v", list)
	}
	call := talk(w, r, map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{"name": "approve", "arguments": map[string]any{"tool_name": "Bash", "input": map[string]any{"command": "ls"}, "tool_use_id": "toolu_1"}}})
	pr := permissionResultOf(t, call)
	if pr.Behavior != "allow" || string(pr.UpdatedInput) != `{"command":"ls"}` {
		t.Fatalf("approve answered %+v", pr)
	}
	mu.Lock()
	if len(seen) != 1 || seen[0].ToolName != "Bash" || seen[0].ToolUseID != "toolu_1" || string(seen[0].Input) != `{"command":"ls"}` {
		t.Fatalf("the socket got %+v", seen)
	}
	mu.Unlock()

	// A wrong token: the adapter closes, and the bridge answers a deny.
	w, r = serve(ctx, socket, strings.Repeat("cd", 32))
	talk(w, r, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "t", "version": "0"}}})
	notify(w, "notifications/initialized")
	call = talk(w, r, map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{"name": "approve", "arguments": map[string]any{"tool_name": "Bash", "input": map[string]any{"command": "rm -rf /"}, "tool_use_id": "toolu_2"}}})
	if isError := callDenies(t, call); !isError {
		t.Fatalf("a wrong token was answered %v", call)
	}
	mu.Lock()
	n := len(seen)
	mu.Unlock()
	if n != 1 {
		t.Fatalf("a wrong token reached the adapter %d times", n-1)
	}

	// No adapter at all, and a malformed call: denies too.
	w, r = serve(ctx, filepath.Join(t.TempDir(), "none.sock"), token)
	talk(w, r, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "t", "version": "0"}}})
	notify(w, "notifications/initialized")
	call = talk(w, r, map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{"name": "approve", "arguments": map[string]any{"tool_name": "Bash", "input": map[string]any{"command": "ls"}}}})
	if !callDenies(t, call) {
		t.Fatalf("an unreachable socket was answered %v", call)
	}
	// The bridge ends when the client closes stdin.
	cancel()
	if err := ServeBridge(ctx, socket, token, strings.NewReader(""), io.Discard); err != nil {
		t.Fatalf("ServeBridge on EOF: %v", err)
	}
	if err := ServeBridge(ctx, "", token, strings.NewReader(""), io.Discard); err == nil {
		t.Fatal("ServeBridge without a socket succeeded")
	}
}

// notify writes a notification, which has no answer.
func notify(w io.Writer, method string) {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method})
	_, _ = w.Write(append(b, '\n'))
}

// callDenies reads a tools/call answer that the bridge had to refuse: a
// well-formed deny naming reeve, never an error result and never an allow.
func callDenies(t *testing.T, response map[string]any) bool {
	t.Helper()
	result, _ := response["result"].(map[string]any)
	if isError, _ := result["isError"].(bool); isError {
		t.Fatalf("the refusal is an error result: %v", response)
	}
	content, _ := result["content"].([]any)
	text, _ := content[0].(map[string]any)["text"].(string)
	var pr permissionResult
	if json.Unmarshal([]byte(text), &pr) != nil || pr.Behavior != behaviorDeny || !strings.Contains(pr.Message, "reeve") {
		t.Fatalf("the refusal says %q", text)
	}
	return true
}

// Session.Resume passes --resume <id> after the adapter's own flags.
func TestResumeIsPassedWhenSet(t *testing.T) {
	recPath := stubbed(t, "resume.jsonl")
	s := session(t)
	s.Resume = "sess-1"
	s.Timeout = 5 * time.Second
	res, err := start(t, s, &recordedSink{}).Wait()
	if err != nil || res.SessionID != "sess-1" {
		t.Fatalf("Wait: %+v %v", res, err)
	}
	rec := readRecord(t, recPath)
	if rec.Resume != "sess-1" {
		t.Fatalf("the CLI was not told to resume: %q", rec.Argv)
	}
	i := slices.Index(rec.Argv, "--resume")
	if i != slices.Index(rec.Argv, PromptTool)+1 || rec.Argv[i+1] != "sess-1" {
		t.Fatalf("argv %q", rec.Argv)
	}
}

// A profile arg that would skip permissions, go bare, restrict the MCP
// config or undo the adapter's own flags is refused at Start.
func TestForbiddenProfileArgsAreRefused(t *testing.T) {
	stubbed(t, "turn.jsonl")
	for _, arg := range []string{"--dangerously-skip-permissions", "--allow-dangerously-skip-permissions", "--bare", "--strict-mcp-config", "--permission-prompt-tool=stdio", "--permission-mode", "--output-format", "-p", "--resume"} {
		s := session(t)
		s.Args = []string{"--model", "opus", arg}
		if _, err := (Adapter{}).Start(context.Background(), s, &recordedSink{}); err == nil || !strings.Contains(err.Error(), "not allowed") {
			t.Errorf("%s: Start = %v, want a refusal", arg, err)
		}
	}
	// An empty task is refused too.
	s := session(t)
	s.Task = ""
	if _, err := (Adapter{}).Start(context.Background(), s, &recordedSink{}); err == nil {
		t.Error("Start without a task succeeded")
	}
}

// Cancel ends the run with the ctx error and the process tree with it;
// Wait after Cancel answers the same.
func TestCancelKillsTheStub(t *testing.T) {
	recPath := stubbed(t, "hang.jsonl")
	run := start(t, session(t), &recordedSink{})
	pid := waitForRecord(t, recPath).PID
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

// The ceiling ends a run that never completes.
func TestTimeoutEndsTheRun(t *testing.T) {
	stubbed(t, "hang.jsonl")
	s := session(t)
	s.Timeout = 300 * time.Millisecond
	if _, err := start(t, s, &recordedSink{}).Wait(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Wait: %v, want the deadline", err)
	}
}

// A CLI that closes stdout before the result line is ErrClosed; a line
// that is not JSON is ErrProtocol; a result line with an error subtype is
// a TurnError keeping what the turn produced; no binary is a Start error.
func TestStreamFailures(t *testing.T) {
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
	t.Run("max turns", func(t *testing.T) {
		// The agent did not finish: Wait answers the vendor's subtype,
		// with what it produced so far, so a job ends failed keeping that.
		stubbed(t, "max_turns.jsonl")
		sink := &recordedSink{}
		res, err := start(t, short(), sink).Wait()
		var te *agents.TurnError
		if !errors.As(err, &te) || te.Status != "error_max_turns" || te.Message != "Reached maximum number of turns (5)" || te.Agent != "claude" {
			t.Fatalf("Wait: %v, want an error_max_turns TurnError", err)
		}
		if res.SessionID != "sess-1" || res.Message != "Still working on it." || res.Usage.InputTokens != 5000 || res.Usage.CostUSD == nil || *res.Usage.CostUSD != 0.05 {
			t.Fatalf("Result beside the error: %+v", res)
		}
		if count(sink, wire.EvAgentMessage) != 1 {
			t.Fatalf("events %v", sink.kinds())
		}
	})
	t.Run("no binary", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		if _, err := (Adapter{}).Start(context.Background(), session(t), &recordedSink{}); err == nil {
			t.Fatal("Start without claude on PATH succeeded")
		}
	})
	t.Run("no sink", func(t *testing.T) {
		stubbed(t, "turn.jsonl")
		if _, err := (Adapter{}).Start(context.Background(), session(t), nil); err == nil {
			t.Fatal("Start without a sink succeeded")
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
	if got := compact(json.RawMessage(`{"a": 1,  "b": [true]}`)); got != `{"a":1,"b":[true]}` {
		t.Fatalf("compact = %s", got)
	}
	if got := compact(json.RawMessage(`{bad`)); got != "{bad" {
		t.Fatalf("compact of unreadable JSON = %s", got)
	}
}
