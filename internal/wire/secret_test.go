package wire

import (
	"strings"
	"testing"
)

// The header's value round-trips what an HTTP field value cannot carry
// verbatim: a line break (Go's client refuses it), leading and trailing
// spaces (the server trims them), and the empty value; the encoding is
// always b64: and base64url, so a value sent verbatim fails loudly as a
// decode error rather than turning into something else.
func TestSecretHeaderEncodingRoundTrips(t *testing.T) {
	for _, v := range []string{"", "plain", "first\nsecond", "  padded  ", "tab\there", "utf8-\u00e9", "b64:Zm9v", strings.Repeat("x", 64<<10)} {
		enc := EncodeSecret(v)
		if !strings.HasPrefix(enc, SecretEncoding) || strings.ContainsAny(enc, "\r\n =+/") {
			t.Fatalf("%q encoded as %q", v, enc)
		}
		if strings.Contains(enc, "first\nsecond") {
			t.Fatalf("the value is in the header verbatim: %q", enc)
		}
		got, err := DecodeSecret(enc)
		if err != nil || got != v {
			t.Fatalf("%q came back %q (%d bytes), %v", v, got, len(got), err)
		}
	}
}

// A header that is not the encoding is refused by name, never by content:
// verbatim, padded base64, not base64 at all, a bare base64url of a value
// that itself looks encoded. The empty value decodes (to nothing): the
// store refuses it by its own rule.
func TestSecretHeaderDecodingRefusesByName(t *testing.T) {
	for _, h := range []string{"verbatim-value", "b64:cDJhZGRlZA==", "b64:not base64!", "cDY0OmFiYw"} {
		_, err := DecodeSecret(h)
		if err == nil || !strings.Contains(err.Error(), SecretHeader) || strings.Contains(err.Error(), h) {
			t.Fatalf("%q: %v", h, err)
		}
	}
	if v, err := DecodeSecret("b64:"); err != nil || v != "" {
		t.Fatalf("the empty encoding: %q %v", v, err)
	}
}
