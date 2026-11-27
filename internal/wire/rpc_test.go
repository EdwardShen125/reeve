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
