package claude

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// bridgeVersion is what the bridge's initialize says.
const bridgeVersion = "0.0.0"

// approveTool is the bridge's one tool, as the CLI sees it on tools/list.
var approveTool = &mcp.Tool{
	Name:        ToolApprove,
	Description: "Ask the orchestrator whether Claude Code may run one tool call. Input is the call's tool_name, input and tool_use_id; the answer is Claude Code's permission result: {behavior:\"allow\", updatedInput} or {behavior:\"deny\", message}.",
	Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: boolPtr(false), IdempotentHint: false, OpenWorldHint: boolPtr(false)},
	InputSchema: map[string]any{
		"type": "object",
		"properties": map[string]any{
			"tool_name":   map[string]any{"type": "string", "description": "the tool Claude Code wants to run"},
			"input":       map[string]any{"type": "object", "description": "the call's input, as the tool takes it"},
			"tool_use_id": map[string]any{"type": "string", "description": "the call's id"},
		},
		"required":             []string{"tool_name", "input"},
		"additionalProperties": false,
	},
}

func boolPtr(b bool) *bool { return &b }

// ServeBridge is the `reeve bridge serve` loop: an MCP server over stdio
// (JSON-RPC 2.0, one JSON object per line) with the one tool `approve`,
// which the CLI calls through --permission-prompt-tool. Every call is
// forwarded over the adapter's socket (a unix socket, or a named pipe on
// Windows) with the run's token, and the adapter's permission result comes
// back as the tool's text. The bridge decides nothing: when the socket is
// unreachable, the token is refused or the answer is unreadable, the call
// answers an error result, which the CLI reads as a refusal. It returns
// nil when the client closes stdin or ctx ends.
//
// cmd/reeve wires it as `reeve bridge serve --socket <path> --token <token>`:
//
//	claude.ServeBridge(cmd.Context(), socket, token, os.Stdin, os.Stdout)
func ServeBridge(ctx context.Context, socket, token string, in io.Reader, out io.Writer) error {
	if socket == "" || token == "" {
		return errors.New("claude bridge: a socket and a token are required")
	}
	srv := mcp.NewServer(&mcp.Implementation{Name: BridgeName, Version: bridgeVersion}, nil)
	srv.AddTool(approveTool, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return approve(ctx, socket, token, req.Params.Arguments)
	})
	err := srv.Run(ctx, &mcp.IOTransport{Reader: io.NopCloser(in), Writer: nopWriteCloser{out}})
	if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return nil
	}
	return err
}

// nopWriteCloser is an io.WriteCloser whose Close is a no-op: the client
// owns the stream.
type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

// approveArgs is what the CLI passes the approve tool, verified in its
// binary: {tool_name, input, tool_use_id}.
type approveArgs struct {
	ToolName  string          `json:"tool_name"`
	Input     json.RawMessage `json:"input"`
	ToolUseID string          `json:"tool_use_id"`
}

// approve forwards one call to the adapter and returns its permission
// result as the tool's text content, the one shape the CLI accepts (a
// single text block whose text is the JSON). Any failure on the way is an
// deny result, which is never an allow.
func approve(ctx context.Context, socket, token string, args json.RawMessage) (*mcp.CallToolResult, error) {
	var in approveArgs
	if err := json.Unmarshal(args, &in); err != nil || in.ToolName == "" || len(in.Input) == 0 {
		return denyResult("reeve: the permission request is malformed"), nil
	}
	res, err := forward(ctx, socket, token, in)
	if err != nil {
		return denyResult("reeve: " + err.Error()), nil
	}
	b, err := json.Marshal(res)
	if err != nil {
		return denyResult("reeve: " + err.Error()), nil
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(b)}}}, nil
}

// denyResult is a well-formed deny, not an error result: the CLI's
// handling of {behavior:"deny"} is the verified one, and a failure the
// bridge cannot put to the orchestrator is a refusal by any spelling.
func denyResult(msg string) *mcp.CallToolResult {
	b, _ := json.Marshal(permissionResult{Behavior: behaviorDeny, Message: msg})
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(b)}}}
}

// forward dials the adapter, writes the request as one line with the
// token, and reads the one-line permission result back. The read has no
// deadline of its own: the orchestrator may take the approval window, and
// ctx (the CLI's lifetime) and the adapter's closing the connection end it.
func forward(ctx context.Context, socket, token string, in approveArgs) (permissionResult, error) {
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	c, err := dialSocket(dctx, socket)
	cancel()
	if err != nil {
		return permissionResult{}, err
	}
	defer func() { _ = c.Close() }()
	go func() {
		<-ctx.Done()
		_ = c.SetDeadline(time.Now())
	}()
	b, err := json.Marshal(bridgeRequest{Token: token, ToolName: in.ToolName, ToolUseID: in.ToolUseID, Input: in.Input})
	if err != nil {
		return permissionResult{}, err
	}
	if _, err := c.Write(append(b, '\n')); err != nil {
		return permissionResult{}, fmt.Errorf("claude bridge: the adapter is gone: %w", err)
	}
	line, err := readLine(bufio.NewReaderSize(c, 64<<10), lineMax)
	if err != nil && !errors.Is(err, io.EOF) {
		return permissionResult{}, fmt.Errorf("claude bridge: the adapter's answer: %w", err)
	}
	var res permissionResult
	if err := json.Unmarshal(bytes.TrimSpace(line), &res); err != nil {
		return permissionResult{}, errors.New("claude bridge: the adapter closed the connection without an answer")
	}
	switch res.Behavior {
	case behaviorAllow:
		if len(res.UpdatedInput) == 0 {
			return permissionResult{}, errors.New("claude bridge: an allow without the input to run")
		}
	case behaviorDeny:
		res.UpdatedInput = nil
	default:
		return permissionResult{}, errors.New("claude bridge: the adapter's answer names no behavior")
	}
	return res, nil
}

// tokenOK is a constant-time comparison of the token the bridge presents.
// It is used by the adapter's side through answer; kept here so both ends
// agree on how the token is compared.
func tokenOK(got, want string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}
