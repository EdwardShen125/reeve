package wire

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// MaxBody caps a request body (PROTOCOL §15).
const MaxBody = 1 << 20

// Request is a JSON-RPC 2.0 request. Notifications are not used: id is required.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Response is a JSON-RPC 2.0 response: exactly one of Result, Error.
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

// DecodeRequest parses and validates the envelope. A nil error means the
// envelope is well-formed; the returned error carries a reason.
func DecodeRequest(body []byte) (*Request, *Error) {
	if !json.Valid(body) {
		return nil, NewError(CodeParseError, "parse_error", "request body is not valid JSON")
	}
	var req Request
	if err := unmarshal(body, &req); err != nil {
		return nil, NewError(CodeInvalidRequest, "invalid_request", "request must be a JSON object")
	}
	if req.JSONRPC != "2.0" {
		return nil, NewError(CodeInvalidRequest, "invalid_request", "jsonrpc must be exactly \"2.0\"")
	}
	if len(req.Method) == 0 {
		return nil, NewError(CodeInvalidRequest, "invalid_request", "method is required")
	}
	if len(req.ID) == 0 || bytes.Equal(req.ID, []byte("null")) {
		return nil, NewError(CodeInvalidRequest, "invalid_request", "id is required; notifications are not supported")
	}
	return &req, nil
}

// DecodeParams fills v from req.Params. Absent params leave v untouched.
func DecodeParams(req *Request, v any) *Error {
	if len(req.Params) == 0 {
		return nil
	}
	if err := unmarshal(req.Params, v); err != nil {
		return NewError(CodeInvalidParams, "invalid_params", "params do not match the method")
	}
	return nil
}

// DecodeMeta reads the _meta object without touching the rest of params.
func DecodeMeta(req *Request) (Meta, *Error) {
	var p struct {
		Meta Meta `json:"_meta"`
	}
	if err := DecodeParams(req, &p); err != nil {
		return Meta{}, err
	}
	return p.Meta, nil
}

// EncodeResponse serializes a response, filling in the envelope version.
func EncodeResponse(resp *Response) ([]byte, error) {
	resp.JSONRPC = "2.0"
	if len(resp.ID) == 0 {
		resp.ID = json.RawMessage("null")
	}
	b, err := json.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("wire: encode response: %w", err)
	}
	return b, nil
}

// NullID is the id for responses to requests whose id could not be read.
var NullID = json.RawMessage("null")
