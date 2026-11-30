package wire

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// SecretHeader is the one place a secret's value travels on the wire
// (PROTOCOL section 8.6): the request header of reeve.secret.set, on every
// surface, the control endpoint included. The value is never in a body, so
// it never reaches the idempotency store, and no log line, audit row or
// error text carries it. The header is not among the signed components
// (section 3 fixes them): over the network, TLS is its integrity. A request
// carries it exactly once or is -32602.
const SecretHeader = "X-Reeve-Secret"

// SecretEncoding prefixes the header's value. An HTTP field value carries
// neither a line break (a multi-line value; Go's client refuses the request)
// nor its own leading and trailing spaces (the server trims them), so the
// value always travels as this prefix followed by its base64url (RFC 4648
// section 5, no padding). Always: a verbatim value that happens to be valid
// base64url would otherwise decode into something else silently, and with
// the prefix it fails loudly as not the encoding.
const SecretEncoding = "b64:"

// EncodeSecret is the header's value for value.
func EncodeSecret(value string) string {
	return SecretEncoding + base64.RawURLEncoding.EncodeToString([]byte(value))
}

// DecodeSecret reads the value out of the header. The error names the
// header and never what it held.
func DecodeSecret(h string) (string, error) {
	if !strings.HasPrefix(h, SecretEncoding) {
		return "", fmt.Errorf("the %s header is not the encoding: it must be %s followed by the base64url of the value", SecretHeader, SecretEncoding)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(h, SecretEncoding))
	if err != nil {
		return "", fmt.Errorf("the %s header is not %s and base64url", SecretHeader, SecretEncoding)
	}
	return string(raw), nil
}
