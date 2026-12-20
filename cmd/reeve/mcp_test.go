package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/EdwardShen125/reeve/internal/exec"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// TestMCPServeHelper is the child of the proxy tests: the test binary as
// the reeve binary, running `mcp serve --home $REEVE_MCP_HOME` until its
// stdin closes. It prints nothing: stdout is the MCP stream.
func TestMCPServeHelper(t *testing.T) {
	if os.Getenv("REEVE_MCP_HELPER") != "1" {
		return
	}
	root := newRootCmd(io.Discard)
	root.SetArgs([]string{"mcp", "serve", "--home", os.Getenv("REEVE_MCP_HOME")})
	if err := root.ExecuteContext(context.Background()); err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

func proxyCommand(home string) *osexec.Cmd {
	cmd := osexec.Command(os.Args[0], "-test.run=^TestMCPServeHelper$")
	cmd.Env = append(os.Environ(), "REEVE_MCP_HELPER=1", "REEVE_MCP_HOME="+home)
	return cmd
}

// mcpProxy starts the proxy for home through the helper and connects the
// SDK's client to it over a command transport, the way Claude Code would.
// mcpProxy is mcpProxyOpts for a client with no options.
func mcpProxy(t *testing.T, home string) *mcp.ClientSession {
	t.Helper()
	return mcpProxyOpts(t, home, nil)
}

// mcpProxyOpts runs `reeve mcp serve` over the test binary's own exec
// helper and connects a client with the given options.
func mcpProxyOpts(t *testing.T, home string, clientOpts *mcp.ClientOptions) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0.0.0"}, clientOpts)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	cs, err := client.Connect(ctx, &mcp.CommandTransport{Command: proxyCommand(home)}, nil)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close(); cancel() })
	return cs
}

// mcpCall calls one tool and returns its structuredContent, its text and
// whether it is an error.
func mcpCall(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (json.RawMessage, string, bool) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	text := ""
	if len(res.Content) > 0 {
		if tc, ok := res.Content[0].(*mcp.TextContent); ok {
			text = tc.Text
		}
	}
	raw, ok := res.StructuredContent.(json.RawMessage)
	if !ok && res.StructuredContent != nil {
		raw, _ = json.Marshal(res.StructuredContent)
	}
	return raw, text, res.IsError
}

// helperCommand is the exec helper as one command string for the exec tool.
func helperCommand() string {
	return exec.JoinArgs([]string{os.Args[0], "-test.run=TestHelperProcessCLI"})
}

// The proxy lists the face's tools and runs a pre-approved command through
// the daemon: exec answers the job, job_events carries it to completion
// with the job attached. stdout carried MCP and nothing else, or the client
// would not have decoded a line of this.
func TestMCPServeListsToolsAndRunsAPreApprovedCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the helper is the test binary, whose path on Windows carries spaces and backslashes the glob does not expect")
	}
	home := startExecDaemon(t, allowPolicy("on-risk"))
	cs := mcpProxy(t, home)

	tools, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
	}
	// The proxy's backend has every half, so its face lists the delegate
	// tool too; the tools listed only over a daemon that serves their RPC
	// (doctor, setup, agent_login, ...) are listed as this daemon's hello
	// says (mcpx.Face).
	want := append(slices.Clone(mcpface.SortedToolNames), mcpface.ToolDelegate)
	hc, _, err := clientFor("", home)
	if err != nil {
		t.Fatal(err)
	}
	var hello wire.HelloResult
	if err := hc.Call(context.Background(), "reeve.hello", wire.HelloParams{ProtocolVersion: wire.ProtocolVersion}, &hello); err != nil {
		t.Fatal(err)
	}
	for tool, rpc := range mcpface.OptionalToolNames {
		if slices.Contains(hello.ServerInfo.Methods, rpc) {
			want = append(want, tool)
		}
	}
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Fatalf("tools %v, want %v", names, want)
	}

	raw, _, isErr := mcpCall(t, cs, mcpface.ToolDescribe, map[string]any{})
	var c wire.Card
	if isErr || json.Unmarshal(raw, &c) != nil || c.Name != "testbox" || c.NodeID != "ed19:9c1a7f04" {
		t.Fatalf("describe: %s", raw)
	}
	raw, _, isErr = mcpCall(t, cs, mcpface.ToolPlace, map[string]any{"filter": wire.Filter{All: []wire.Condition{}}})
	var placed mcpface.PlaceResult
	if isErr || json.Unmarshal(raw, &placed) != nil || len(placed.Targets) != 1 || placed.Targets[0].Card.Name != "testbox" || placed.Targets[0].Reason == "" {
		t.Fatalf("place: %s", raw)
	}

	raw, text, isErr := mcpCall(t, cs, mcpface.ToolExec, map[string]any{
		"target": "", "cmd": helperCommand(), "cwd": "home://", "env": map[string]any{"REEVE_CLI_HELPER": "1"}, "timeoutSec": 30,
	})
	var j wire.Job
	if isErr || json.Unmarshal(raw, &j) != nil || !strings.HasPrefix(j.JobID, "j-") || j.Op != "exec" {
		t.Fatalf("exec: %s %s", text, raw)
	}
	// The call waited: the Job came back completed with its result.
	if j.State != wire.JobCompleted || j.Result == nil || j.Result.ExitCode == nil || *j.Result.ExitCode != 0 {
		t.Fatalf("exec did not wait for the job: %s %s", text, raw)
	}
	// job_events without waitMs answers every event since the cursor with
	// the terminal job, in one call.
	raw, text, isErr = mcpCall(t, cs, mcpface.ToolJobEvents, map[string]any{"jobId": j.JobID})
	var page mcpface.EventsPage
	if isErr || json.Unmarshal(raw, &page) != nil {
		t.Fatalf("job_events: %s %s", text, raw)
	}
	if page.State != wire.JobCompleted || page.Job == nil || page.Job.JobID != j.JobID || page.NextCursor == "" {
		t.Fatalf("the job did not complete: %+v", page)
	}
	var sawHelper bool
	for _, e := range page.Events {
		if e.Kind == wire.EvLogLine && strings.Contains(string(e.Payload), "helper-line") {
			sawHelper = true
		}
	}
	if !sawHelper {
		t.Fatalf("the helper's line is not in the events: %+v", page.Events)
	}

	// The log went to the file under the home, and names the proxy.
	log, err := os.ReadFile(filepath.Join(home, "logs", "mcp.log"))
	if err != nil || !strings.Contains(string(log), "mcp proxy") {
		t.Fatalf("logs/mcp.log: %v\n%s", err, log)
	}
}

// An exec that needs approval answers approval_required with the request;
// approve answers it with an offered option and the job completes; an
// option that was not offered is refused by name.
func TestMCPServeExecNeedingApprovalThenApprove(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("see TestMCPServeListsToolsAndRunsAPreApprovedCommand")
	}
	home := startExecDaemon(t, allowPolicy("always"))
	cs := mcpProxy(t, home)

	raw, text, isErr := mcpCall(t, cs, mcpface.ToolExec, map[string]any{
		"target": "", "cmd": helperCommand(), "cwd": "home://", "env": map[string]any{"REEVE_CLI_HELPER": "1"}, "timeoutSec": 30,
	})
	var paused mcpface.ApprovalRequired
	if isErr || json.Unmarshal(raw, &paused) != nil || paused.Status != mcpface.StatusApprovalRequired || paused.JobID == "" || paused.Request.RequestID == "" {
		t.Fatalf("exec: %s %s", text, raw)
	}
	if len(paused.Request.Options) == 0 || paused.Request.Options[0].OptionID != "allow-once" {
		t.Fatalf("the request offers %v", paused.Request.Options)
	}
	raw, text, isErr = mcpCall(t, cs, mcpface.ToolApprove, map[string]any{
		"jobId": paused.JobID, "requestId": paused.Request.RequestID, "optionId": "not-offered",
	})
	var env struct {
		Error *wire.Error `json:"error"`
	}
	if !isErr || json.Unmarshal(raw, &env) != nil || env.Error.Code != wire.CodeApprovalOutcomeInvalid || !strings.Contains(text, "not offered") {
		t.Fatalf("an unoffered option: %s %s", text, raw)
	}
	raw, text, isErr = mcpCall(t, cs, mcpface.ToolApprove, map[string]any{
		"jobId": paused.JobID, "requestId": paused.Request.RequestID, "optionId": "allow-once",
	})
	var j wire.Job
	if isErr || json.Unmarshal(raw, &j) != nil || j.JobID != paused.JobID {
		t.Fatalf("approve: %s %s", text, raw)
	}
	var page mcpface.EventsPage
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline) && page.Job == nil; {
		raw, text, isErr = mcpCall(t, cs, mcpface.ToolJobEvents, map[string]any{"jobId": j.JobID, "waitMs": 500})
		if isErr || json.Unmarshal(raw, &page) != nil {
			t.Fatalf("job_events: %s %s", text, raw)
		}
		if page.Job != nil {
			break
		}
	}
	if page.State != wire.JobCompleted || page.Job == nil {
		t.Fatalf("the approved job did not complete: %+v", page)
	}
	var resolved bool
	for _, e := range page.Events {
		if e.Kind == wire.EvApprovalResolved {
			resolved = true
		}
	}
	if !resolved {
		t.Fatalf("no approval.resolved event: %+v", page.Events)
	}
}

// The real stdio proxy puts an approval to the user in the client's own
// dialog: a client that answers the elicitation with an offered option
// gets the finished job from the one exec call, and the dialog it was
// asked names the command. This is the wiring the unit tests cannot see:
// the proxy builds its face Interactive, or the ask is refused by the
// protocol version.
func TestMCPServeAsksTheUserInTheClientsDialog(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("see TestMCPServeListsToolsAndRunsAPreApprovedCommand")
	}
	home := startExecDaemon(t, allowPolicy("always"))
	var asked []*mcp.ElicitParams
	cs := mcpProxyOpts(t, home, &mcp.ClientOptions{ElicitationHandler: func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		asked = append(asked, req.Params)
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"decision": "allow-once"}}, nil
	}})
	if got := cs.InitializeResult().ProtocolVersion; got > "2025-11-25" {
		t.Fatalf("the proxy spoke %s", got)
	}

	raw, text, isErr := mcpCall(t, cs, mcpface.ToolExec, map[string]any{
		"target": "", "cmd": helperCommand(), "cwd": "home://", "env": map[string]any{"REEVE_CLI_HELPER": "1"}, "timeoutSec": 30,
	})
	var j wire.Job
	if isErr || json.Unmarshal(raw, &j) != nil || j.JobID == "" {
		t.Fatalf("exec: %s %s", text, raw)
	}
	if strings.Contains(text, `"approval_required"`) || j.State != wire.JobCompleted {
		t.Fatalf("the call paused instead of asking (asked %d times): %s", len(asked), text)
	}
	if len(asked) != 1 || !strings.Contains(asked[0].Message, helperCommand()) || !strings.Contains(asked[0].Message, "home://") {
		t.Fatalf("asked %d times, %+v", len(asked), asked)
	}
}

// A shell line end to end through the real proxy and the real runner:
// exec with shell: true asks in the client's dialog, the user allows
// once, and the one call returns the finished job with the shell's
// output. cmd.exe's side is the runner's own test.
func TestMCPServeRunsAShellLineAfterAsking(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("see TestMCPServeListsToolsAndRunsAPreApprovedCommand; cmd.exe's side is TestRunGivesAShellLineToCmd")
	}
	home := startExecDaemon(t, allowPolicy("always"))
	line, want := "printf one && printf two", []string{"one", "two"}
	cs := mcpProxyOpts(t, home, &mcp.ClientOptions{ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
		return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"decision": "allow-once"}}, nil
	}})

	raw, text, isErr := mcpCall(t, cs, mcpface.ToolExec, map[string]any{"target": "", "cmd": line, "cwd": "home://", "shell": true, "timeoutSec": 30})
	var j wire.Job
	if isErr || json.Unmarshal(raw, &j) != nil || j.State != wire.JobCompleted {
		t.Fatalf("exec: %s %s", text, raw)
	}
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Fatalf("the shell's output lacks %q: %s", w, text)
		}
	}
	if j.Result == nil || j.Result.ExitCode == nil || *j.Result.ExitCode != 0 {
		t.Fatalf("result %+v", j.Result)
	}
}

// A target that is another node goes through the fleet the local daemon
// caches: one it does not list is unknown, and the error still names the
// target and the way out.
func TestMCPServeRefusesAnUnknownTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("see TestMCPServeListsToolsAndRunsAPreApprovedCommand")
	}
	home := startExecDaemon(t, allowPolicy("on-risk"))
	cs := mcpProxy(t, home)
	raw, text, isErr := mcpCall(t, cs, mcpface.ToolExec, map[string]any{"target": "mac-studio", "cmd": helperCommand(), "cwd": "home://"})
	var env struct {
		Error *wire.Error `json:"error"`
	}
	if !isErr || json.Unmarshal(raw, &env) != nil || env.Error.Code != wire.CodeTargetUnavailable || env.Error.Data == nil {
		t.Fatalf("remote target: %s %s", text, raw)
	}
	for _, want := range []string{"mac-studio", "unknown target"} {
		if !strings.Contains(text, want) {
			t.Fatalf("%q missing from %q", want, text)
		}
	}
}

// The proxy exits when its stdin closes, with nothing on stdout.
func TestMCPServeExitsWhenStdinCloses(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("see TestMCPServeListsToolsAndRunsAPreApprovedCommand")
	}
	cmd := proxyCommand(startExecDaemon(t, allowPolicy("on-risk")))
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	if err := stdin.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the proxy did not exit cleanly: %v", err)
		}
	case <-time.After(15 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("the proxy is still running after its stdin closed")
	}
	if out.Len() != 0 {
		t.Fatalf("stdout carried %q", out.String())
	}
}

// With no daemon on the control endpoint the proxy still serves the list,
// and every call names the home and the way out rather than failing
// inside.
func TestMCPServeWithoutADaemonNamesIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("see TestMCPServeListsToolsAndRunsAPreApprovedCommand")
	}
	home := t.TempDir()
	cs := mcpProxy(t, home)
	if _, err := cs.ListTools(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	raw, text, isErr := mcpCall(t, cs, mcpface.ToolDescribe, map[string]any{})
	var env struct {
		Error *wire.Error `json:"error"`
	}
	if !isErr || json.Unmarshal(raw, &env) != nil || env.Error.Code != wire.CodeTargetUnavailable || !strings.Contains(text, "reeve serve") {
		t.Fatalf("describe without a daemon: %s %s", text, raw)
	}
}
