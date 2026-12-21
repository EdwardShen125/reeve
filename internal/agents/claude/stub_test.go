package claude

// The stub: this test binary re-executed as `claude` from a PATH that holds
// nothing else (the internal/exec TestHelperProcess technique, without
// test flags so the binary can sit on PATH). It replays a fixture: each
// line is a step that writes stream-json lines, calls the bridge's approve
// tool over MCP (as the real CLI does for a permission prompt), writes
// stderr, emits garbage, closes stdout or hangs. It launches the bridge
// from the --mcp-config file the adapter wrote, so the bridge under test is
// the real ServeBridge in this binary. Controlled by environment only:
//
//	REEVE_CLAUDE_STUB=1                 makes the binary the stub
//	REEVE_CLAUDE_STUB_FIXTURE=<path>    the stream to replay (empty: wait to be killed)
//	REEVE_CLAUDE_STUB_RECORD=<path>     where the record is written
//	REEVE_CLAUDE_STUB_VERSION=<text>    what --version prints
//	REEVE_CLAUDE_STUB_AUTH=<text>       what `auth status --json` prints
//	REEVE_CLAUDE_STUB_AUTH_ENV=1         `auth status` answers from its own environment, as the real CLI does
//	REEVE_CLAUDE_STUB_AUTH_FAIL=<code>  what `auth status` exits with instead
//	REEVE_CLAUDE_ECHO=<text>            echoed into the record, to prove Session.Env arrived

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// stubRoot holds the stub binaries the tests put on PATH. It is made once
// and removed after the run: Windows refuses to unlink an executable whose
// process has only just ended, so a t.TempDir() cleanup would fail the
// test that used it.
var stubRoot string

func TestMain(m *testing.M) {
	if os.Getenv("REEVE_CLAUDE_STUB") == "1" {
		os.Exit(stubMain())
	}
	root, err := os.MkdirTemp("", "reeve-claude-stub-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "stub root:", err)
		os.Exit(1)
	}
	stubRoot = root
	code := m.Run()
	// The last stub's image may still be mapped for a moment: retry a
	// little, and leave the directory rather than fail the run over it.
	for range 40 {
		if os.RemoveAll(stubRoot) == nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	os.Exit(code)
}

// stubRecord is what the stub saw; the test reads it back.
type stubRecord struct {
	Argv       []string `json:"argv"`
	Task       string   `json:"task"`
	Cwd        string   `json:"cwd"`
	PID        int      `json:"pid"`
	Echo       string   `json:"echo,omitempty"`
	PromptTool string   `json:"promptTool,omitempty"`
	Resume     string   `json:"resume,omitempty"`
	// MCPConfigPath is the --mcp-config file; MCPConfig its content.
	MCPConfigPath string         `json:"mcpConfigPath,omitempty"`
	MCPConfig     map[string]any `json:"mcpConfig,omitempty"`
	// BridgeArgv is the bridge command the stub launched, as mcp.json spelled it.
	BridgeArgv []string `json:"bridgeArgv,omitempty"`
	// Methods are the MCP methods the stub sent the bridge; Tools what
	// tools/list answered; Approvals each approve call with the bridge's answer.
	Methods    []string       `json:"methods"`
	Tools      []string       `json:"tools,omitempty"`
	Approvals  []stubApproval `json:"approvals,omitempty"`
	BridgeExit string         `json:"bridgeExit,omitempty"`
	// Violations are wire rules the adapter broke.
	Violations []string `json:"violations,omitempty"`
}

// stubApproval is one approve call: the tools/call params and the result.
type stubApproval struct {
	Request  map[string]any `json:"request"`
	Response map[string]any `json:"response"`
}

// stubStep is one fixture line.
type stubStep struct {
	Send    []json.RawMessage `json:"send,omitempty"`
	Approve *stubApprove      `json:"approve,omitempty"`
	Stderr  string            `json:"stderr,omitempty"`
	Garbage string            `json:"garbage,omitempty"`
	Close   bool              `json:"close,omitempty"`
	Hang    bool              `json:"hang,omitempty"`
}

// stubApprove is the prompt the stub passes the bridge's approve tool.
type stubApprove struct {
	ToolName  string          `json:"tool_name"`
	Input     json.RawMessage `json:"input"`
	ToolUseID string          `json:"tool_use_id"`
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func stubMain() int {
	args := os.Args[1:]
	rec := &stubRecord{Argv: args, PID: os.Getpid(), Echo: os.Getenv("REEVE_CLAUDE_ECHO"), Methods: []string{}}
	rec.Cwd, _ = os.Getwd()
	path := os.Getenv("REEVE_CLAUDE_STUB_RECORD")
	save := func() {
		if path == "" {
			return
		}
		// Written whole, so a test reading it mid-run never sees half.
		b, _ := json.Marshal(rec)
		tmp := path + ".tmp"
		if os.WriteFile(tmp, b, 0o600) == nil {
			_ = os.Rename(tmp, path)
		}
	}
	save()
	switch {
	case len(args) == 1 && args[0] == "--version":
		fmt.Fprintln(os.Stdout, envOr("REEVE_CLAUDE_STUB_VERSION", "2.1.296 (Claude Code)"))
		return 0
	case len(args) == 3 && args[0] == "auth" && args[1] == "status" && args[2] == "--json":
		if envOr("REEVE_CLAUDE_STUB_AUTH_FAIL", "0") != "0" {
			fmt.Fprintln(os.Stderr, "Error: unknown command \"status\"")
			return 1
		}
		if os.Getenv("REEVE_CLAUDE_STUB_AUTH_ENV") == "1" {
			// The real CLI's own reading of its environment: an API key or
			// an auth token in it is a login, so is a cloud provider, and
			// nothing is a logged-out answer with exit 1.
			switch {
			case os.Getenv("CLAUDE_CODE_USE_BEDROCK") == "1":
				fmt.Fprintln(os.Stdout, `{"loggedIn":true,"authMethod":"third_party","apiProvider":"bedrock"}`)
				return 0
			case os.Getenv("ANTHROPIC_API_KEY") != "" || os.Getenv("ANTHROPIC_AUTH_TOKEN") != "":
				fmt.Fprintln(os.Stdout, `{"loggedIn":true,"authMethod":"api_key","apiProvider":"firstParty"}`)
				return 0
			}
			fmt.Fprintln(os.Stdout, `{"loggedIn":false,"authMethod":"none","apiProvider":"firstParty"}`)
			return 1
		}
		fmt.Fprintln(os.Stdout, envOr("REEVE_CLAUDE_STUB_AUTH", `{"loggedIn":true,"authMethod":"claude.ai","apiProvider":"firstParty","analyticsDisabled":false}`))
		// The real CLI exits 1 when logged out; the JSON still says so.
		code, _ := strconv.Atoi(envOr("REEVE_CLAUDE_STUB_AUTH_EXIT", "0"))
		return code
	case len(args) >= 2 && args[0] == BridgeSubcommand && args[1] == BridgeServe:
		return bridgeMain(args[2:])
	case len(args) >= 2 && args[0] == "-p":
		return stubPrint(args[1:], rec, save)
	}
	fmt.Fprintln(os.Stderr, "stub claude: unexpected argv", args)
	return 2
}

// bridgeMain is `reeve bridge serve --socket <path> [--token <token>]`: the
// bridge under test, in this binary, with the token from the argument or
// the environment as the real verb reads it.
func bridgeMain(args []string) int {
	var socket, token string
	for i := 0; i+1 < len(args); i += 2 {
		switch args[i] {
		case "--socket":
			socket = args[i+1]
		case "--token":
			token = args[i+1]
		}
	}
	if token == "" {
		token = os.Getenv(TokenEnv)
	}
	if err := ServeBridge(context.Background(), socket, token, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "stub bridge:", err)
		return 1
	}
	return 0
}

// stubPrint replays `claude -p <task> ...`: the flags the adapter passes
// are checked against what the real CLI requires, the bridge is launched
// from the --mcp-config file, the MCP handshake is made, and the fixture's
// steps are played in order.
func stubPrint(args []string, rec *stubRecord, save func()) int {
	rec.Task = args[0]
	mcpPath := ""
	verbose, format := false, ""
	for i := 1; i < len(args); i++ {
		arg := args[i]
		next := func() string {
			i++
			if i < len(args) {
				return args[i]
			}
			return ""
		}
		switch arg {
		case "--output-format":
			format = next()
		case "--verbose":
			verbose = true
		case "--mcp-config":
			mcpPath = next()
		case "--permission-prompt-tool":
			rec.PromptTool = next()
		case "--resume":
			rec.Resume = next()
		}
	}
	if format != "stream-json" || !verbose {
		// The real CLI: "When using --print, --output-format=stream-json requires --verbose".
		rec.Violations = append(rec.Violations, fmt.Sprintf("output format %q, verbose %v", format, verbose))
		save()
		fmt.Fprintln(os.Stderr, "Error: When using --print, --output-format=stream-json requires --verbose")
		return 1
	}
	if rec.PromptTool != PromptTool {
		rec.Violations = append(rec.Violations, "permission prompt tool is "+rec.PromptTool)
		save()
		fmt.Fprintf(os.Stderr, "Error: MCP tool %s (passed via --permission-prompt-tool) not found. Available MCP tools: none\n", rec.PromptTool)
		return 1
	}
	var steps []stubStep
	if f := os.Getenv("REEVE_CLAUDE_STUB_FIXTURE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintln(os.Stderr, "stub claude: fixture:", err)
			return 2
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			var s stubStep
			if err := json.Unmarshal([]byte(line), &s); err != nil {
				fmt.Fprintln(os.Stderr, "stub claude: fixture line:", err)
				return 2
			}
			steps = append(steps, s)
		}
	}
	// The bridge, as the CLI launches it from --mcp-config.
	client, done := startBridge(mcpPath, rec, save)
	out := bufio.NewWriter(os.Stdout)
	cwd, _ := os.Getwd()
	cwdJSON, _ := json.Marshal(filepath.ToSlash(cwd))
	cwdJSON = cwdJSON[1 : len(cwdJSON)-1]
	for _, st := range steps {
		for _, raw := range st.Send {
			// "/worktree" in a fixture is the stub's cwd, the adapter's Session.Worktree.
			line := bytes.ReplaceAll(raw, []byte(`/worktree`), cwdJSON)
			if !json.Valid(line) {
				rec.Violations = append(rec.Violations, "fixture line is not JSON: "+string(line))
			}
			if _, err := out.Write(line); err != nil {
				return 2
			}
			if _, err := out.WriteString("\n"); err != nil {
				return 2
			}
		}
		_ = out.Flush()
		if st.Approve != nil && client != nil {
			client.approve(*st.Approve)
		}
		if st.Stderr != "" {
			_, _ = os.Stderr.WriteString(st.Stderr)
		}
		if st.Garbage != "" {
			_, _ = os.Stdout.WriteString(st.Garbage + "\n")
		}
		switch {
		case st.Close:
			_ = out.Flush()
			done()
			return 0
		case st.Hang:
			for {
				time.Sleep(time.Hour)
			}
		}
	}
	done()
	return 0
}

// startBridge launches the bridge from the --mcp-config file and performs
// the MCP handshake (initialize, initialized, tools/list) the CLI makes
// before the first prompt; done closes it and records how it ended.
func startBridge(mcpPath string, rec *stubRecord, save func()) (*mcpClient, func()) {
	done := func() {}
	if mcpPath == "" {
		rec.Violations = append(rec.Violations, "no --mcp-config")
		save()
		return nil, done
	}
	rec.MCPConfigPath = mcpPath
	b, err := os.ReadFile(mcpPath)
	var cfg map[string]any
	if err == nil {
		err = json.Unmarshal(b, &cfg)
	}
	if err != nil {
		rec.Violations = append(rec.Violations, "mcp config unreadable: "+err.Error())
		save()
		return nil, done
	}
	rec.MCPConfig = cfg
	servers, _ := cfg["mcpServers"].(map[string]any)
	srv, _ := servers[BridgeName].(map[string]any)
	command, _ := srv["command"].(string)
	var argv []string
	if as, ok := srv["args"].([]any); ok {
		for _, a := range as {
			argv = append(argv, fmt.Sprint(a))
		}
	}
	rec.BridgeArgv = append([]string{command}, argv...)
	save()
	// #nosec G204 -- the stub launches what the adapter wrote: this test binary, as `bridge serve`.
	cmd := exec.Command(command, argv...)
	// As the CLI does, the server's env from the config joins the child's
	// environment: that is where the run's token travels.
	cmd.Env = os.Environ()
	if env, ok := srv["env"].(map[string]any); ok {
		for k, v := range env {
			cmd.Env = append(cmd.Env, k+"="+fmt.Sprint(v))
		}
	}
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		rec.Violations = append(rec.Violations, "bridge start: "+err.Error())
		save()
		return nil, done
	}
	c := &mcpClient{w: stdin, r: bufio.NewReaderSize(stdout, 64<<10), rec: rec, save: save}
	c.call("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "stub-claude", "version": "2.1.296"}})
	c.notify("notifications/initialized", nil)
	if res := c.call("tools/list", map[string]any{}); res != nil {
		if r, ok := res["result"].(map[string]any); ok {
			if ts, ok := r["tools"].([]any); ok {
				for _, t := range ts {
					if tm, ok := t.(map[string]any); ok {
						rec.Tools = append(rec.Tools, fmt.Sprint(tm["name"]))
					}
				}
			}
		}
	}
	save()
	done = func() {
		_ = stdin.Close()
		exited := make(chan error, 1)
		go func() { exited <- cmd.Wait() }()
		select {
		case err := <-exited:
			rec.BridgeExit = "exited"
			if err != nil {
				rec.BridgeExit = "error: " + err.Error()
			}
		case <-time.After(10 * time.Second):
			rec.BridgeExit = "outlived its client"
			_ = cmd.Process.Kill()
			<-exited
		}
		save()
	}
	return c, done
}

// mcpClient is the stub's side of the bridge: JSON-RPC 2.0, one object
// per line, request then response.
type mcpClient struct {
	w    io.Writer
	r    *bufio.Reader
	next int
	rec  *stubRecord
	save func()
}

func (c *mcpClient) send(m map[string]any) {
	b, _ := json.Marshal(m)
	_, _ = c.w.Write(append(b, '\n'))
}

// call sends a request and waits for its response, skipping anything else
// the bridge says meanwhile; nil when the bridge closed its stdout.
func (c *mcpClient) call(method string, params any) map[string]any {
	c.next++
	id := c.next
	c.send(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	c.rec.Methods = append(c.rec.Methods, method)
	c.save()
	for {
		line, err := readLine(c.r, lineMax)
		if err != nil && len(bytes.TrimSpace(line)) == 0 {
			return nil
		}
		var m map[string]any
		if json.Unmarshal(bytes.TrimSpace(line), &m) != nil {
			c.rec.Violations = append(c.rec.Violations, "bridge line is not JSON: "+string(line))
			c.save()
			return nil
		}
		if n, ok := m["id"].(float64); ok && int(n) == id {
			return m
		}
	}
}

func (c *mcpClient) notify(method string, params any) {
	c.send(map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
}

// approve makes the permission prompt the CLI makes: tools/call approve
// with {tool_name, input, tool_use_id}; the answer is recorded.
func (c *mcpClient) approve(a stubApprove) {
	var input any
	_ = json.Unmarshal(a.Input, &input)
	params := map[string]any{"name": ToolApprove, "arguments": map[string]any{"tool_name": a.ToolName, "input": input, "tool_use_id": a.ToolUseID}}
	res := c.call("tools/call", params)
	if res == nil {
		res = map[string]any{"error": map[string]any{"message": "the bridge closed the connection"}}
	}
	c.rec.Approvals = append(c.rec.Approvals, stubApproval{Request: params, Response: res})
	c.save()
}
