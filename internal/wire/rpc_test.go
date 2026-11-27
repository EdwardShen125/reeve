package wire

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDecodeRequestPreservesIDType(t *testing.T) {
	req, err := DecodeRequest([]byte(`{"jsonrpc":"2.0","id":"abc","method":"reeve.hello","params":{"protocolVersion":"1"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if string(req.ID) != `"abc"` || req.Method != "reeve.hello" {
		t.Fatalf("got id=%s method=%s", req.ID, req.Method)
	}
	req, err = DecodeRequest([]byte(`{"jsonrpc":"2.0","id":7,"method":"m"}`))
	if err != nil {
		t.Fatal(err)
	}
	if string(req.ID) != "7" {
		t.Fatalf("numeric id became %s", req.ID)
	}
}

func TestDecodeRequestRejects(t *testing.T) {
	cases := []struct {
		name, body string
		code       int
		reason     string
	}{
		{"parse error", `{`, CodeParseError, "parse_error"},
		{"wrong version", `{"jsonrpc":"1.0","id":1,"method":"m"}`, CodeInvalidRequest, "invalid_request"},
		{"missing id", `{"jsonrpc":"2.0","method":"m"}`, CodeInvalidRequest, "invalid_request"},
		{"null id", `{"jsonrpc":"2.0","id":null,"method":"m"}`, CodeInvalidRequest, "invalid_request"},
		{"missing method", `{"jsonrpc":"2.0","id":1}`, CodeInvalidRequest, "invalid_request"},
		{"array body", `[1]`, CodeInvalidRequest, "invalid_request"},
	}
	for _, c := range cases {
		req, rpcErr := DecodeRequest([]byte(c.body))
		if req != nil || rpcErr == nil {
			t.Fatalf("%s: expected an rpc error", c.name)
		}
		if rpcErr.Code != c.code || rpcErr.Data == nil || rpcErr.Data.Reason != c.reason {
			t.Errorf("%s: got code=%d data=%+v", c.name, rpcErr.Code, rpcErr.Data)
		}
	}
}

// PROTOCOL section 5: the input has no duplicate keys, and a request body with
// duplicate keys is -32602. encoding/json keeps only the last one, so two
// signers could read two different requests from the same bytes.
func TestDecodeRequestRejectsDuplicateKeys(t *testing.T) {
	cases := []struct{ name, body, key string }{
		{"top level", `{"jsonrpc":"2.0","jsonrpc":"2.0","id":1,"method":"reeve.hello"}`, "jsonrpc"},
		{"in params", `{"jsonrpc":"2.0","id":1,"method":"reeve.exec.run","params":{"planId":"p-1","planId":"p-2"}}`, "planId"},
		{"nested in params", `{"jsonrpc":"2.0","id":1,"method":"reeve.exec.run","params":{"env":{"DOTNET_CLI_TELEMETRY_OPTOUT":"1","DOTNET_CLI_TELEMETRY_OPTOUT":"0"}}}`, "DOTNET_CLI_TELEMETRY_OPTOUT"},
		{"inside an array element", `{"jsonrpc":"2.0","id":1,"method":"reeve.fleet","params":{"filter":{"all":[{"field":"os","field":"arch"}]}}}`, "field"},
		{"in meta", `{"jsonrpc":"2.0","id":1,"method":"m","params":{"_meta":{"onBehalfOf":{"subject":"user:alice","subject":"user:mallory"}}}}`, "subject"},
		{"duplicate id", `{"jsonrpc":"2.0","id":1,"id":2,"method":"reeve.hello"}`, "id"},
	}
	for _, c := range cases {
		req, rpcErr := DecodeRequest([]byte(c.body))
		if req != nil || rpcErr == nil {
			t.Fatalf("%s: expected an rpc error", c.name)
		}
		if rpcErr.Code != CodeInvalidParams || rpcErr.Data == nil || rpcErr.Data.Reason != "invalid_params" {
			t.Errorf("%s: got code=%d data=%+v", c.name, rpcErr.Code, rpcErr.Data)
		}
		if !strings.Contains(rpcErr.Message, c.key) {
			t.Errorf("%s: message %q does not name the key %q", c.name, rpcErr.Message, c.key)
		}
	}
	// The same key in two different objects is not a duplicate.
	for _, ok := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"reeve.fleet","params":{"filter":{"all":[{"field":"os","op":"eq"},{"field":"arch","op":"eq"}]}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"m","params":{"a":{"b":1},"c":{"b":2},"d":[{"e":{"b":3}}]}}`,
	} {
		if _, rpcErr := DecodeRequest([]byte(ok)); rpcErr != nil {
			t.Errorf("%s rejected: %+v", ok, rpcErr)
		}
	}
}

// A token error must stop the duplicate-key walk: the decoder does not move
// past a bad byte, so a loop that only asks More spins forever. DecodeRequest
// never hands the walk invalid JSON, and this test would hang if it did.
func TestDecodeRequestMalformedInputIsAParseError(t *testing.T) {
	for _, body := range []string{"[[[[[[\x84\x84\x84[]]]]]]]", `{"a":"0","a"0`, `{"jsonrpc":"","jsonrpc"`, `{"id":1,"id":`, `{"id":1,}`} {
		req, rpcErr := DecodeRequest([]byte(body))
		if req != nil || rpcErr == nil || rpcErr.Code != CodeParseError || rpcErr.Data.Reason != "parse_error" {
			t.Errorf("%q: got %+v", body, rpcErr)
		}
	}
}

// JSON-RPC 2.2: id is a string, a number or null. An object, an array or a
// boolean would be echoed back as if it were a valid correlation id.
func TestDecodeRequestRejectsNonScalarID(t *testing.T) {
	for _, id := range []string{`{"a":1}`, `[1]`, `[]`, `{}`, `true`, `false`} {
		req, rpcErr := DecodeRequest([]byte(`{"jsonrpc":"2.0","id":` + id + `,"method":"reeve.hello"}`))
		if req != nil || rpcErr == nil {
			t.Fatalf("id %s: expected an rpc error", id)
		}
		if rpcErr.Code != CodeInvalidRequest || rpcErr.Data == nil || rpcErr.Data.Reason != "invalid_request" {
			t.Errorf("id %s: got code=%d data=%+v", id, rpcErr.Code, rpcErr.Data)
		}
	}
	// Numbers of any spelling are echoed as written; the id is opaque.
	for _, id := range []string{`"abc"`, `""`, `7`, `0`, `-3`, `1.5`, `1e5`, `-0.0`} {
		req, rpcErr := DecodeRequest([]byte(`{"jsonrpc":"2.0","id":` + id + `,"method":"reeve.hello"}`))
		if rpcErr != nil {
			t.Errorf("id %s rejected: %+v", id, rpcErr)
			continue
		}
		if string(req.ID) != id {
			t.Errorf("id %s echoed as %s", id, req.ID)
		}
	}
	// Whitespace around the id is not part of it.
	req, rpcErr := DecodeRequest([]byte("{\"jsonrpc\":\"2.0\",\"id\":\n 7 ,\"method\":\"reeve.hello\"}"))
	if rpcErr != nil || string(req.ID) != "7" {
		t.Errorf("id with surrounding whitespace: id=%s err=%+v", req.ID, rpcErr)
	}
}

func TestDecodeParams(t *testing.T) {
	var p struct {
		Target string `json:"target"`
	}
	req, _ := DecodeRequest([]byte(`{"jsonrpc":"2.0","id":1,"method":"reeve.describe","params":{"target":"win11-pro"}}`))
	if err := DecodeParams(req, &p); err != nil || p.Target != "win11-pro" {
		t.Fatalf("err=%v target=%q", err, p.Target)
	}
	req, _ = DecodeRequest([]byte(`{"jsonrpc":"2.0","id":1,"method":"reeve.describe","params":"oops"}`))
	err := DecodeParams(req, &p)
	if err == nil || err.Code != CodeInvalidParams || err.Data.Reason != "invalid_params" {
		t.Fatalf("string params accepted: %+v", err)
	}
	req, _ = DecodeRequest([]byte(`{"jsonrpc":"2.0","id":1,"method":"reeve.describe"}`))
	if err := DecodeParams(req, &p); err != nil {
		t.Fatalf("absent params should be fine: %v", err)
	}
}

func TestDecodeMeta(t *testing.T) {
	req, _ := DecodeRequest([]byte(`{"jsonrpc":"2.0","id":1,"method":"reeve.exec.run","params":{"planId":"p-1","_meta":{"timeoutSec":5,"onBehalfOf":{"subject":"user:alice","kind":"human"}}}}`))
	meta, err := DecodeMeta(req)
	if err != nil {
		t.Fatal(err)
	}
	if meta.TimeoutSec != 5 || meta.OnBehalfOf == nil || meta.OnBehalfOf.Subject != "user:alice" {
		t.Fatalf("got %+v", meta)
	}
	req, _ = DecodeRequest([]byte(`{"jsonrpc":"2.0","id":1,"method":"reeve.hello"}`))
	if meta, err := DecodeMeta(req); err != nil || meta.TimeoutSec != 0 || meta.OnBehalfOf != nil {
		t.Fatalf("absent meta: %+v %v", meta, err)
	}
}

func TestEncodeErrorCarriesReasonAndRule(t *testing.T) {
	e := NewError(CodePolicyDenied, "policy_denied", "policy denied")
	e.Data.Rule, e.Data.Detail = "repos.allow", "home://private is not an allowed root"
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{`"code":-32002`, `"reason":"policy_denied"`, `"rule":"repos.allow"`, `"detail":"home://private`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in %s", want, s)
		}
	}
	if strings.Contains(s, "pending") || strings.Contains(s, "pairingId") {
		t.Errorf("absent fields leaked: %s", s)
	}
}

func TestEncodeResponseShape(t *testing.T) {
	b, err := EncodeResponse(&Response{ID: json.RawMessage("1"), Error: NewError(CodeMethodNotFound, "method_not_found", "method not found")})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"error"`) || strings.Contains(string(b), `"result"`) {
		t.Fatalf("error response shape: %s", b)
	}
	b, _ = EncodeResponse(&Response{ID: json.RawMessage("1"), Result: map[string]any{"ok": true}})
	if strings.Contains(string(b), `"error"`) || !strings.Contains(string(b), `"result":{"ok":true}`) {
		t.Fatalf("result response shape: %s", b)
	}
	if !strings.Contains(string(b), `"jsonrpc":"2.0"`) {
		t.Fatalf("jsonrpc field missing: %s", b)
	}
}

func TestErrorImplementsError(t *testing.T) {
	var err error = NewError(CodePrincipalUnknown, "principal_unknown", "no principal")
	if err.Error() != "no principal" {
		t.Fatalf("message %q", err.Error())
	}
}
