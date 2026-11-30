package wire

import "fmt"

// Reeve error codes. 0 to -32000 are JSON-RPC reserved.
const (
	CodeUnsupportedVersion     = -32000
	CodePrincipalUnknown       = -32001
	CodePolicyDenied           = -32002
	CodeTargetUnavailable      = -32003
	CodeStaleCard              = -32004
	CodeApprovalTimeout        = -32005
	CodeApprovalMismatch       = -32006
	CodeAdapterError           = -32007
	CodeTransferFailed         = -32008
	CodePresenceBusy           = -32009
	CodeApprovalOutcomeInvalid = -32010
	CodeUpgradeFailed          = -32011
	// CodeIdempotencyInflight: the same Idempotency-Key's request is still
	// running (PROTOCOL section 4); the caller retries with the same key.
	CodeIdempotencyInflight = -32012
	// CodeLeaseBusy: the resource is leased to another principal until
	// the expiry the message names (PROTOCOL section 10); the holder
	// re-acquires to extend, anyone else waits.
	CodeLeaseBusy = -32013

	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
)

// ErrorData is the data object every reeve error carries.
type ErrorData struct {
	Reason    string `json:"reason"`
	Rule      string `json:"rule,omitempty"`
	Detail    string `json:"detail,omitempty"`
	Pending   bool   `json:"pending,omitempty"`
	PairingID string `json:"pairingId,omitempty"`
	Denied    bool   `json:"denied,omitempty"`
	PlanID    string `json:"planId,omitempty"`
}

// Error is a JSON-RPC 2.0 error object with reeve's data attached.
type Error struct {
	Code    int        `json:"code"`
	Message string     `json:"message"`
	Data    *ErrorData `json:"data"`
}

// Error implements error.
func (e *Error) Error() string { return e.Message }

// NewError builds an error whose data carries the machine-readable reason.
func NewError(code int, reason, message string) *Error {
	return &Error{Code: code, Message: message, Data: &ErrorData{Reason: reason}}
}

// Errf is NewError with a formatted message.
func Errf(code int, reason, format string, args ...any) *Error {
	return NewError(code, reason, fmt.Sprintf(format, args...))
}
