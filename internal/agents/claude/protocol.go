// Package claude drives the Claude Code CLI (`claude -p`) as a reeve agent
// adapter (ARCHITECTURE section 5). The CLI runs headless in the worktree
// with `--output-format stream-json --verbose`, so every line of its stdout
// is one JSON object; the shapes the adapter reads are pinned by README.md
// (what was verified offline in Claude Code 2.1.296's own binary) and by the
// fixtures in testdata/. Permission prompts never reach a terminal: the CLI
// is told to call the MCP tool `approve` of the server `reeve`, which the
// adapter adds with `--mcp-config`; that server is this package's bridge
// (bridge.go), a second process that forwards each call to the adapter over
// a token-protected local socket, where it becomes Sink.RequestApproval.
package claude

import (
	"encoding/json"
	"errors"
	"fmt"
)

// Names on the command line and on the MCP wire.
const (
	// AdapterName is the adapter's name in a delegate plan.
	AdapterName = "claude"
	// BridgeName is the MCP server --mcp-config adds; the CLI spells its
	// tools mcp__<server>__<tool>.
	BridgeName = "reeve"
	// ToolApprove is the bridge's one tool.
	ToolApprove = "approve"
	// PromptTool is what --permission-prompt-tool names.
	PromptTool = "mcp__" + BridgeName + "__" + ToolApprove
	// BridgeSubcommand and BridgeServe are how the daemon's binary is told
	// to run the bridge: <exe> bridge serve --socket <path> --token <token>.
	BridgeSubcommand = "bridge"
	BridgeServe      = "serve"
	// TokenEnv carries the run's token to the bridge: in the server's
	// environment in the --mcp-config file, not on its command line, where
	// the same user's ps would read it.
	TokenEnv = "REEVE_BRIDGE_TOKEN"
	// mcpConfigName is the --mcp-config file under the run's temp dir.
	mcpConfigName = "mcp.json"
)

// Stream message types (the `type` field) and content block types.
const (
	tSystem     = "system"
	tAssistant  = "assistant"
	tUser       = "user"
	tResult     = "result"
	initSubtype = "init"

	bText       = "text"
	bToolUse    = "tool_use"
	bToolResult = "tool_result"
)

// The vendor's tools the adapter maps by name.
const (
	toolWrite        = "Write"
	toolEdit         = "Edit"
	toolMultiEdit    = "MultiEdit"
	toolNotebookEdit = "NotebookEdit"
	toolWebFetch     = "WebFetch"
	toolWebSearch    = "WebSearch"
)

// Permission behaviors, Claude Code's PermissionResult spelling.
const (
	behaviorAllow = "allow"
	behaviorDeny  = "deny"
)

// Approval option ids, as the adapter offers them (ACP kinds); the
// orchestrator's answer names one of them.
const (
	optionAllow       = "allow"
	optionAllowAlways = "allow-always"
	optionDeny        = "deny"
)

// Approval kinds, as PROTOCOL section 14 spells them.
const (
	kindCommand   = "command"
	kindFileWrite = "file-write"
	kindEgress    = "egress"
)

// lineMax caps one stdout line of the CLI, and one bridge line on the
// socket: a Write tool's input carries the whole file.
const lineMax = 16 << 20

// Errors a run can end with, besides ctx.Err().
var (
	// ErrProtocol is a line the adapter could not read.
	ErrProtocol = errors.New("claude: protocol error")
	// ErrClosed is the CLI ending its stdout before the result line.
	ErrClosed = errors.New("claude: closed the stream before the result")
)

// protocolError wraps err into an ErrProtocol.
func protocolError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrProtocol, fmt.Sprintf(format, args...))
}

// streamMessage is one line of `--output-format stream-json --verbose`,
// with the fields of every type the adapter reads: system/init, assistant,
// user and result.
type streamMessage struct {
	Type    string `json:"type"`
	Subtype string `json:"subtype,omitempty"`
	// system/init
	SessionID string `json:"session_id,omitempty"`
	// assistant, user: the API message. A user message's content may be
	// the prompt's text instead of blocks, so it is raw until dispatched.
	Message struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	} `json:"message"`
	// result
	IsError      bool     `json:"is_error"`
	Result       string   `json:"result"`
	Errors       []string `json:"errors"`
	Usage        usage    `json:"usage"`
	TotalCostUSD *float64 `json:"total_cost_usd"`
}

// usage is the result line's `usage` object; JSON numbers are float64.
type usage struct {
	InputTokens  float64 `json:"input_tokens"`
	OutputTokens float64 `json:"output_tokens"`
}

// block is one content block: text, tool_use or tool_result.
type block struct {
	Type string `json:"type"`
	// text
	Text string `json:"text"`
	// tool_use
	ID    string          `json:"id"`
	Name  string          `json:"name"`
	Input json.RawMessage `json:"input"`
	// tool_result
	ToolUseID string          `json:"tool_use_id"`
	Content   json.RawMessage `json:"content"`
	IsError   bool            `json:"is_error"`
}

// toolInput is what the approval title reads off a tool's input.
type toolInput struct {
	Command  string `json:"command"`
	FilePath string `json:"file_path"`
	Notebook string `json:"notebook_path"`
	URL      string `json:"url"`
	Query    string `json:"query"`
}

// mcpConfig is the --mcp-config file: the bridge, as a stdio server.
type mcpConfig struct {
	Servers map[string]mcpServer `json:"mcpServers"`
}

type mcpServer struct {
	Type    string            `json:"type"`
	Command string            `json:"command"`
	Args    []string          `json:"args,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
}

// bridgeRequest is what the bridge sends the adapter over the socket: one
// JSON line, with the token the adapter made for this run.
type bridgeRequest struct {
	Token     string          `json:"token"`
	ToolName  string          `json:"tool_name"`
	ToolUseID string          `json:"tool_use_id"`
	Input     json.RawMessage `json:"input"`
}

// permissionResult is Claude Code's PermissionResult, the text of the
// approve tool's answer: allow with the input to run, or deny with a reason.
// The adapter writes it on the socket and the bridge returns it verbatim.
type permissionResult struct {
	Behavior     string          `json:"behavior"`
	UpdatedInput json.RawMessage `json:"updatedInput,omitempty"`
	Message      string          `json:"message,omitempty"`
}

// Event payloads, exactly as PROTOCOL section 9 spells them.
type MessagePayload struct {
	Text string `json:"text"`
}

type ToolCallPayload struct {
	CallID string `json:"callId"`
	Tool   string `json:"tool"`
	Input  string `json:"input"`
}

type ToolResultPayload struct {
	CallID  string `json:"callId"`
	Tool    string `json:"tool"`
	Output  string `json:"output"`
	IsError bool   `json:"isError"`
}

type FileEditPayload struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
}

type LogLinePayload struct {
	Text string `json:"text"`
}
