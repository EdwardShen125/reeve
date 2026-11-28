package rpcclient

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"

	"github.com/EdwardShen125/reeve/internal/pairing"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// Do sends one request to a binary endpoint (a chunk upload, a signed
// download) and answers the raw response for the caller to read and
// close: these endpoints are not JSON-RPC, so Call and Get cannot serve
// them. It keeps do's contract on purpose: the protocol version header
// goes out and an answer without it is refused (whatever answered is not
// a reeve daemon), a credentialed client signs the body with the node
// key and carries the bearer, and a transport failure is a *DialError.
// The caller's content type replaces the JSON one; empty sends none. One
// thing it does not keep of do's: the client's overall Timeout, which
// would cut a body on a slow link; the caller bounds it with ctx.
func (c *Client) Do(ctx context.Context, method, path string, body []byte, contentType string, headers map[string]string) (*http.Response, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Reeve-Protocol-Version", wire.ProtocolVersion)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if c.has && c.creds.Key != nil {
		if c.creds.Token != "" {
			req.Header.Set("Authorization", "Bearer "+c.creds.Token)
		}
		if err := pairing.Sign(req, body, c.creds.Key, c.now()); err != nil {
			return nil, fmt.Errorf("rpcclient: %s: sign: %w", c.target, err)
		}
	}
	// A body's time is the caller's, not Call's: the client's Timeout
	// covers a whole request, and a chunk or an artifact on a slow link
	// takes longer than an RPC round trip. The copy shares the transport
	// and every setting but that one; the caller bounds its body with ctx.
	hc := *c.http
	hc.Timeout = 0
	resp, err := hc.Do(req)
	if err != nil {
		return nil, &DialError{Target: c.target, Err: err}
	}
	if resp.Header.Get("Reeve-Protocol-Version") == "" {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%s: the answer carries no Reeve-Protocol-Version header", c.target)
	}
	return resp, nil
}
