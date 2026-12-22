// Package codex drives the Codex app server (`codex app-server`) over stdio
// as a reeve agent adapter (ARCHITECTURE section 5). The protocol is
// newline-delimited JSON-RPC 2.0 without the `jsonrpc` field; its shape is
// the JSON Schema under schema/, generated offline with
//
//	codex app-server generate-json-schema --out <dir>
//
// from codex-cli 0.179.0 (MinVersion the floor, VerifiedVersion the
// version of that bundle, in detect.go), and the recorded dialogues in
// testdata/.
package codex

import (
	"encoding/json"
	"errors"
	"fmt"
)

// Method names, as the schema spells them.
const (
	mInitialize   = "initialize"
	nInitialized  = "initialized"
	mThreadStart  = "thread/start"
	mThreadResume = "thread/resume"
	mTurnStart    = "turn/start"
)

// Server notifications the adapter reads; everything else is ignored.
const (
	nThreadStarted = "thread/started"
	nTokenUsage    = "thread/tokenUsage/updated"
	nTurnCompleted = "turn/completed"
	nItemStarted   = "item/started"
	nItemCompleted = "item/completed"
	nError         = "error"
)

// Server-to-client requests; the approval ones become RequestApproval.
const (
	reqCommandApproval    = "item/commandExecution/requestApproval"
	reqFileChangeApproval = "item/fileChange/requestApproval"
	reqPermissionsRequest = "item/permissions/requestApproval"
)

// Item types (ThreadItem.type) and statuses.
const (
	itemAgentMessage     = "agentMessage"
	itemCommandExecution = "commandExecution"
	itemFileChange       = "fileChange"
	statusCompleted      = "completed"
	phaseFinalAnswer     = "final_answer"
)

// Approval decisions, the vendor's own vocabulary: CommandExecutionApprovalDecision
// and FileChangeApprovalDecision enumerate these strings (plus two amendment
// objects reeve never picks). They double as the ApprovalOption ids.
const (
	decisionAccept           = "accept"
	decisionAcceptForSession = "acceptForSession"
	decisionDecline          = "decline"
	decisionCancel           = "cancel"
)

// JSON-RPC error codes the adapter answers with or reports.
const (
	codeMethodNotFound = -32601
)

// Approval kinds, as PROTOCOL section 14 spells them.
const (
	kindCommand   = "command"
	kindFileWrite = "file-write"
	kindEgress    = "egress"
)

// lineMax caps one stdout line; a longer one is a protocol error.
const lineMax = 16 << 20

// Errors a run can end with, besides ctx.Err().
var (
	// ErrProtocol is a line the adapter could not read or a message it
	// could not make sense of.
	ErrProtocol = errors.New("codex: protocol error")
	// ErrClosed is the app server ending its stdout before the turn did.
	ErrClosed = errors.New("codex: app server closed the connection")
)

// rpcMessage is one line off the wire, in every direction. The schema's
// JSONRPCRequest, JSONRPCResponse, JSONRPCError and JSONRPCNotification
// are one object: a response has id and result or error, a request has id
// and method, a notification has method only.
type rpcMessage struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *rpcError       `json:"error,omitempty"`
}

// request is a client request: no jsonrpc field, as the schema has none.
type request struct {
	ID     int64  `json:"id"`
	Method string `json:"method"`
	Params any    `json:"params,omitempty"`
}

// notification is a client notification.
type notification struct {
	Method string `json:"method"`
	Params any    `json:"params,omitempty"`
}

// response is what the adapter answers a server request with.
type response struct {
	ID     any     `json:"id"`
	Result any     `json:"result,omitempty"`
	Error  *rpcErr `json:"error,omitempty"`
}

type rpcErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// rpcError is a JSONRPCErrorError.
type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *rpcError) Error() string {
	if len(e.Data) > 0 {
		return fmt.Sprintf("%d %s (%s)", e.Code, e.Message, string(e.Data))
	}
	return fmt.Sprintf("%d %s", e.Code, e.Message)
}

// callError is a method the server answered with an error.
type callError struct {
	Method string
	Err    *rpcError
}

func (c *callError) Error() string { return "codex: " + c.Method + ": " + c.Err.Error() }
func (c *callError) Unwrap() error { return c.Err }

// protocolError wraps err into an ErrProtocol.
func protocolError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrProtocol, fmt.Sprintf(format, args...))
}

// Client request params.

type clientInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type initializeParams struct {
	ClientInfo clientInfo `json:"clientInfo"`
}

type threadStartParams struct {
	CWD string `json:"cwd"`
	// Sandbox and ApprovalPolicy are the vendor's own gates for the
	// thread; threadGates names their values.
	Sandbox        string `json:"sandbox"`
	ApprovalPolicy string `json:"approvalPolicy"`
}

type threadResumeParams struct {
	ThreadID string `json:"threadId"`
	CWD      string `json:"cwd"`

	Sandbox        string `json:"sandbox"`
	ApprovalPolicy string `json:"approvalPolicy"`
}

// userInput is TextUserInput, the one UserInput shape a task needs.
type userInput struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type turnStartParams struct {
	ThreadID string      `json:"threadId"`
	Input    []userInput `json:"input"`
}

type threadResponse struct {
	Thread struct {
		ID string `json:"id"`
	} `json:"thread"`
}

// Server notification params.

type threadStartedParams struct {
	Thread struct {
		ID string `json:"id"`
	} `json:"thread"`
}

// item is the ThreadItem variants the adapter maps; the rest are ignored.
type item struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	// agentMessage
	Text  string `json:"text"`
	Phase string `json:"phase"`
	// commandExecution
	Command          string `json:"command"`
	Cwd              string `json:"cwd"`
	AggregatedOutput string `json:"aggregatedOutput"`
	ExitCode         *int64 `json:"exitCode"`
	Status           string `json:"status"`
	// fileChange
	Changes []fileUpdateChange `json:"changes"`
}

// fileUpdateChange is one FileUpdateChange; Kind is PatchChangeKind as
// {type: add|delete|update, move_path}.
type fileUpdateChange struct {
	Path string `json:"path"`
	Diff string `json:"diff"`
	Kind struct {
		Type     string  `json:"type"`
		MovePath *string `json:"move_path"`
	} `json:"kind"`
}

type itemParams struct {
	ThreadID string `json:"threadId"`
	TurnID   string `json:"turnId"`
	Item     item   `json:"item"`
}

type turnError struct {
	Message           string  `json:"message"`
	AdditionalDetails *string `json:"additionalDetails"`
}

type turnParams struct {
	ThreadID string `json:"threadId"`
	Turn     struct {
		ID     string     `json:"id"`
		Status string     `json:"status"`
		Error  *turnError `json:"error"`
		Items  []item     `json:"items"`
	} `json:"turn"`
}

// tokenBreakdown is TokenUsageBreakdown.
type tokenBreakdown struct {
	InputTokens           int64 `json:"inputTokens"`
	OutputTokens          int64 `json:"outputTokens"`
	CachedInputTokens     int64 `json:"cachedInputTokens"`
	ReasoningOutputTokens int64 `json:"reasoningOutputTokens"`
	TotalTokens           int64 `json:"totalTokens"`
}

type tokenUsageParams struct {
	ThreadID   string `json:"threadId"`
	TurnID     string `json:"turnId"`
	TokenUsage struct {
		Last  tokenBreakdown `json:"last"`
		Total tokenBreakdown `json:"total"`
	} `json:"tokenUsage"`
}

type errorParams struct {
	ThreadID string `json:"threadId"`
	TurnID   string `json:"turnId"`
	Error    struct {
		Message string `json:"message"`
	} `json:"error"`
	WillRetry bool `json:"willRetry"`
}

// Approval request params.

type commandApprovalParams struct {
	ItemID                 string  `json:"itemId"`
	TurnID                 string  `json:"turnId"`
	Command                *string `json:"command"`
	Cwd                    *string `json:"cwd"`
	Reason                 *string `json:"reason"`
	NetworkApprovalContext *struct {
		Host     string `json:"host"`
		Protocol string `json:"protocol"`
	} `json:"networkApprovalContext"`
}

type fileChangeApprovalParams struct {
	ItemID    string  `json:"itemId"`
	GrantRoot *string `json:"grantRoot"`
	Reason    *string `json:"reason"`
}

type permissionApprovalParams struct {
	ItemID      string  `json:"itemId"`
	Cwd         string  `json:"cwd"`
	Reason      *string `json:"reason"`
	Permissions struct {
		Network *struct {
			Enabled *bool `json:"enabled"`
		} `json:"network"`
	} `json:"permissions"`
}

// decisionResponse is CommandExecutionRequestApprovalResponse and
// FileChangeRequestApprovalResponse.
type decisionResponse struct {
	Decision string `json:"decision"`
}

// permissionResponse is PermissionsRequestApprovalResponse: an empty
// GrantedPermissionProfile grants nothing.
type permissionResponse struct {
	Permissions json.RawMessage `json:"permissions"`
	Scope       string          `json:"scope"`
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
