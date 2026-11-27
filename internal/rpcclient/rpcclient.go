// Package rpcclient is the internal RPC client the one-shot verbs and the
// proxy use: JSON-RPC 2.0 and GET over the same HTTP face a daemon serves on
// the control endpoint (unix socket, named pipe) or on the network (http,
// https). It never speaks MCP and never carries a credential: that is M2's
// pairing.
package rpcclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// DefaultTimeout bounds one call: a daemon answers hello, describe and fleet
// in milliseconds; a job verb will set its own.
const DefaultTimeout = 10 * time.Second

// DialError is a transport failure: nothing answered. It is distinct from a
// daemon's error answer (a *wire.Error), so a verb can tell "no daemon" from
// "the daemon refused".
type DialError struct {
	Target string
	Err    error
}

func (e *DialError) Error() string { return e.Target + ": " + e.Err.Error() }

func (e *DialError) Unwrap() error { return e.Err }

// Client talks to one daemon.
type Client struct {
	target string
	base   string
	http   *http.Client
}

// New parses a target: unix:///abs/path (a control socket), pipe:<name> (a
// Windows named pipe) or http(s)://host:port. Anything else is refused here,
// before a request is built around it.
func New(target string) (*Client, error) {
	switch {
	case strings.HasPrefix(target, "unix://"):
		path := strings.TrimPrefix(target, "unix://")
		if !strings.HasPrefix(path, "/") {
			return nil, fmt.Errorf("rpcclient: %q: a unix socket path is absolute", target)
		}
		return &Client{target: target, base: "http://reeve", http: over(func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		})}, nil
	case strings.HasPrefix(target, "pipe:"):
		name := strings.TrimPrefix(target, "pipe:")
		if name == "" {
			return nil, fmt.Errorf("rpcclient: %q: the pipe has no name", target)
		}
		return &Client{target: target, base: "http://reeve", http: over(func(ctx context.Context) (net.Conn, error) {
			return dialPipe(ctx, name)
		})}, nil
	case strings.HasPrefix(target, "http://"), strings.HasPrefix(target, "https://"):
		return &Client{target: strings.TrimRight(target, "/"), base: strings.TrimRight(target, "/"), http: &http.Client{Timeout: DefaultTimeout}}, nil
	}
	return nil, fmt.Errorf("rpcclient: %q: want unix:///path, pipe:<name> or http(s)://host:port", target)
}

// Control is the client for the daemon serving the data root home: the
// control endpoint, where the local user is the owner.
func Control(home string) (*Client, error) {
	return New(controlScheme + control.Path(home))
}

// Target is what the client was built from.
func (c *Client) Target() string { return c.target }

func over(dial func(context.Context) (net.Conn, error)) *http.Client {
	return &http.Client{
		Timeout: DefaultTimeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) },
		},
	}
}

// Call performs one JSON-RPC call and decodes its result into out. A daemon's
// error answer comes back as the *wire.Error itself, so a verb can act on
// data.reason.
func (c *Client) Call(ctx context.Context, method string, params, out any) error {
	body, err := json.Marshal(struct {
		JSONRPC string `json:"jsonrpc"`
		ID      string `json:"id"`
		Method  string `json:"method"`
		Params  any    `json:"params"`
	}{"2.0", method, method, params})
	if err != nil {
		return err
	}
	resp, err := c.do(ctx, http.MethodPost, "/v1/rpc", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := readAnswer(resp.Body)
	if err != nil {
		return fmt.Errorf("%s: not a JSON-RPC answer (status %d): %w", c.target, resp.StatusCode, err)
	}
	var rpc wire.Response
	if err := json.Unmarshal(raw, &rpc); err != nil {
		return fmt.Errorf("%s: not a JSON-RPC answer (status %d): %w", c.target, resp.StatusCode, err)
	}
	if rpc.Error != nil {
		return rpc.Error
	}
	if out == nil {
		return nil
	}
	raw, err = json.Marshal(rpc.Result)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s: %s: result does not decode: %w", c.target, method, err)
	}
	return nil
}

// Get fetches one of the GET endpoints (/v1/card, /.well-known/reeve.json).
func (c *Client) Get(ctx context.Context, path string, out any) error {
	resp, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: GET %s: status %d", c.target, path, resp.StatusCode)
	}
	raw, err := readAnswer(resp.Body)
	if err != nil {
		return fmt.Errorf("%s: GET %s: %w", c.target, path, err)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s: GET %s: %w", c.target, path, err)
	}
	return nil
}

// readAnswer reads a whole answer, up to wire.MaxBody. An answer past that
// is named: the daemon bounds its pages (events come 500 at a time, the
// tails in a terminal event are 4 KiB), so a larger one is not a reeve
// daemon, and a truncated read would only look like broken JSON.
func readAnswer(r io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, wire.MaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > wire.MaxBody {
		return nil, fmt.Errorf("the answer exceeds MaxBody (%d bytes)", int64(wire.MaxBody))
	}
	return raw, nil
}

// do sends one request and refuses an answer that does not carry the
// protocol version header: whatever answered is not a reeve daemon.
func (c *Client) do(ctx context.Context, method, path string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Reeve-Protocol-Version", wire.ProtocolVersion)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, &DialError{Target: c.target, Err: err}
	}
	if resp.Header.Get("Reeve-Protocol-Version") == "" {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%s: the answer carries no Reeve-Protocol-Version header", c.target)
	}
	return resp, nil
}
