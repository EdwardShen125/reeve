package wire

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// MaxBody caps a request body (PROTOCOL section 15).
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
	if key, dup := duplicateKey(body); dup {
		return nil, Errf(CodeInvalidParams, "invalid_params", "duplicate object key %q", key)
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
	// JSON-RPC 2.2: the id is a string, a number or null; null is refused
	// above. Anything else must not be echoed back as a correlation id. The
	// id stays opaque otherwise: 1.5 is answered with 1.5.
	if id := bytes.TrimLeft(req.ID, " 	\r\n"); len(id) > 0 && id[0] != '"' && id[0] != '-' && (id[0] < '0' || id[0] > '9') {
		return nil, NewError(CodeInvalidRequest, "invalid_request", "id must be a string or a number")
	}
	return &req, nil
}

// duplicateKey walks the raw tokens of body and returns the first key that
// appears twice in one object, at any depth (PROTOCOL section 5: the input
// has no duplicate keys). A decoded tree cannot answer this: encoding/json
// has already kept only the last value. The same key in two different
// objects is not a duplicate.
//
// body must be valid JSON, which DecodeRequest guarantees before calling.
// On a token error the walk stops: the decoder does not move past a bad
// byte, so More would keep offering it forever.
func duplicateKey(body []byte) (string, bool) {
	return (&keyWalker{dec: json.NewDecoder(bytes.NewReader(body))}).value()
}

// keyWalker is the state of one duplicateKey walk.
type keyWalker struct {
	dec    *json.Decoder
	broken bool // a token error; every loop must stop
}

// value consumes one value and reports a duplicate key inside it.
func (w *keyWalker) value() (string, bool) {
	tok, err := w.dec.Token()
	if err != nil {
		w.broken = true
		return "", false
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' && delim != '[' {
		return "", false // a scalar value
	}
	if delim == '{' {
		seen := map[string]struct{}{}
		for w.more() {
			keyTok, err := w.dec.Token()
			if err != nil {
				w.broken = true
				return "", false
			}
			key := keyTok.(string) // inside an object every other token is a key
			if _, dup := seen[key]; dup {
				return key, true
			}
			seen[key] = struct{}{}
			if k, dup := w.value(); dup {
				return k, true
			}
		}
	} else {
		for w.more() {
			if k, dup := w.value(); dup {
				return k, true
			}
		}
	}
	if !w.broken {
		_, _ = w.dec.Token() // the closing brace or bracket
	}
	return "", false
}

// more reports whether the container being walked has another element.
func (w *keyWalker) more() bool { return !w.broken && w.dec.More() }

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
