// Package rpcclient is the internal RPC client the one-shot verbs and the
// proxy use: JSON-RPC 2.0 and GET over the same HTTP face a daemon serves on
// the control endpoint (unix socket, named pipe) or on the network (http,
// https). It never speaks MCP. A client built for the control endpoint
// carries no credential and never signs; a client built with Credentials
// signs every request with the node key and carries the pairing token
// (PROTOCOL sections 3 and 8.8).
//
// Over https (M2.6) the server is a self-signed leaf whose key is its node
// key, so there is no CA to trust: a client that knows the server's node
// id (Credentials.NodeID, from identity/pairings.json) verifies the leaf
// with identity.VerifyPeer, and one meeting a server for the first time
// (Credentials.InsecureFirstContact: a pair request or poll) checks only
// that the leaf is self-signed (identity.VerifySelfSigned). The URL keeps
// its https scheme, so the signature covers an https @target-uri.
//
// It imports mcpface for the object shapes the RPC and the face share
// (mcpface.Finding), as internal/transferclient does for its pages; it
// never speaks MCP.
package rpcclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/identity"
	"github.com/EdwardShen125/reeve/internal/mcpface"
	"github.com/EdwardShen125/reeve/internal/pairing"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// DefaultTimeout bounds one call: a daemon answers hello, describe and fleet
// in milliseconds; a job verb will set its own.
const DefaultTimeout = 10 * time.Second

// Credentials are what a paired client presents on every call: the bearer
// token the server sealed to this node's enc key, and the node's ed25519
// key, which signs the request (PROTOCOL section 3). A key without a token
// signs but carries no Authorization header: that is a pairing request or
// poll, which are signed and tokenless.
type Credentials struct {
	Token string
	Key   ed25519.PrivateKey
	// NodeID is the paired server's node id. Over https the server is
	// then verified by its self-signed leaf deriving this id (no CA, no
	// trust-on-first-use after the first pairing). It needs an https
	// target.
	NodeID string
	// InsecureFirstContact is the first contact with a server whose node
	// id this machine does not know yet (a pair request or poll): over
	// https only the leaf being self-signed and valid is checked, and the
	// node id it presents is what the owner compares with `reeve hello` on
	// that machine before approving. It is never combined with NodeID.
	InsecureFirstContact bool
}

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
	creds  Credentials
	has    bool
	now    func() time.Time
}

// New parses a target: unix:///abs/path (a control socket), pipe:<name> (a
// Windows named pipe) or http(s)://host:port. Anything else is refused here,
// before a request is built around it. At most one Credentials may be
// given: with one, every request is signed and carries the token.
func New(target string, creds ...Credentials) (*Client, error) {
	if len(creds) > 1 {
		return nil, fmt.Errorf("rpcclient: %q: at most one credential", target)
	}
	c := &Client{target: target, now: time.Now}
	if len(creds) == 1 {
		if len(creds[0].Key) != 0 && len(creds[0].Key) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("rpcclient: %q: the signing key is %d bytes, want %d", target, len(creds[0].Key), ed25519.PrivateKeySize)
		}
		if creds[0].NodeID != "" && creds[0].InsecureFirstContact {
			return nil, fmt.Errorf("rpcclient: %q: pin the server to one node id or meet it for the first time, not both", target)
		}
		c.creds, c.has = creds[0], true
	}
	switch {
	case strings.HasPrefix(target, "unix://"):
		path := strings.TrimPrefix(target, "unix://")
		if !strings.HasPrefix(path, "/") {
			return nil, fmt.Errorf("rpcclient: %q: a unix socket path is absolute", target)
		}
		c.base = "http://reeve"
		c.http = over(func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		})
		return c, nil
	case strings.HasPrefix(target, "pipe:"):
		name := strings.TrimPrefix(target, "pipe:")
		if name == "" {
			return nil, fmt.Errorf("rpcclient: %q: the pipe has no name", target)
		}
		c.base = "http://reeve"
		c.http = over(func(ctx context.Context) (net.Conn, error) {
			return dialPipe(ctx, name)
		})
		return c, nil
	case strings.HasPrefix(target, "https://"):
		c.target = strings.TrimRight(target, "/")
		c.base = c.target
		c.http = &http.Client{Timeout: DefaultTimeout, Transport: &http.Transport{TLSClientConfig: c.tlsConfig()}}
		return c, nil
	case strings.HasPrefix(target, "http://"):
		if c.has && (c.creds.NodeID != "" || c.creds.InsecureFirstContact) {
			return nil, fmt.Errorf("rpcclient: %q: a pinned node id and the first-contact check need an https target", target)
		}
		c.target = strings.TrimRight(target, "/")
		c.base = c.target
		c.http = &http.Client{Timeout: DefaultTimeout}
		return c, nil
	}
	return nil, fmt.Errorf("rpcclient: %q: want unix:///path, pipe:<name> or http(s)://host:port", target)
}

// tlsConfig is how an https server is verified. The leaf is self-signed,
// so the system roots say nothing: InsecureSkipVerify turns the standard
// verification off and VerifyConnection is the whole check, which is one
// of identity.VerifyPeer (pinned to a node id) or identity.VerifySelfSigned
// (first contact). Without either, the standard verification stands.
func (c *Client) tlsConfig() *tls.Config {
	if !c.has || (c.creds.NodeID == "" && !c.creds.InsecureFirstContact) {
		return &tls.Config{MinVersion: tls.VersionTLS12}
	}
	conf := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true} // #nosec G402 -- VerifyConnection below is the verification
	if c.creds.NodeID != "" {
		conf.VerifyConnection = identity.VerifyPeer(c.creds.NodeID)
	} else {
		conf.VerifyConnection = identity.VerifySelfSigned
	}
	return conf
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

// IdempotentMethods are the RPC methods an Idempotency-Key is REQUIRED on
// (PROTOCOL section 4): the ones that start or settle work, where a
// retry must not run the request twice. Call mints a key for each of them
// and CallWithKey sends the caller's; on any other method no key is sent.
// The daemon holds the same list (daemon.idempotentMethods); a test keeps
// the two equal.
var IdempotentMethods = []string{
	"reeve.exec.run", "reeve.delegate", "reeve.approvals.decide", "reeve.transfer.finalize",
}

// NewIdempotencyKey mints a key: 16 bytes of crypto/rand as 32 hex
// characters, inside the 8 to 128 visible ASCII a daemon takes.
func NewIdempotencyKey() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("rpcclient: idempotency key: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// Call performs one JSON-RPC call and decodes its result into out. A daemon's
// error answer comes back as the *wire.Error itself, so a verb can act on
// data.reason. On the methods that need one (IdempotentMethods) the call
// carries a fresh Idempotency-Key; a caller that retries and wants the
// daemon to answer the first result rather than run again keeps the key
// and uses CallWithKey.
func (c *Client) Call(ctx context.Context, method string, params, out any) error {
	return c.CallWithKey(ctx, "", method, params, out)
}

// CallWithKey is Call with the caller's Idempotency-Key on the methods that
// need one (PROTOCOL section 4): a retry passes the key of its first
// attempt, so the daemon answers the first result, or waits for the first
// request still in flight, instead of running the request again. An empty
// key mints one, as Call does. On any other method the key is not sent.
// The key is not signed (section 3 fixes the covered components) and the
// daemon validates it: a malformed one is its -32602 to answer.
func (c *Client) CallWithKey(ctx context.Context, key, method string, params, out any) error {
	body, err := envelope(method, params)
	if err != nil {
		return err
	}
	if !slices.Contains(IdempotentMethods, method) {
		key = "" // the header is for the mutating methods only (section 4)
	} else if key == "" {
		if key, err = NewIdempotencyKey(); err != nil {
			return err
		}
	}
	return c.call(ctx, nil, key, method, body, out)
}

// envelope is the JSON-RPC 2.0 request for method, its id the method's own
// name, as every call here sends it.
func envelope(method string, params any) ([]byte, error) {
	return json.Marshal(struct {
		JSONRPC string `json:"jsonrpc"`
		ID      string `json:"id"`
		Method  string `json:"method"`
		Params  any    `json:"params"`
	}{"2.0", method, method, params})
}

// call sends one built envelope, with extra headers set before the request
// is signed (the signed components stay section 3's four, whatever else
// travels), and reads the answer the way Call does: a daemon's error
// answer as the *wire.Error itself, the result decoded into out.
func (c *Client) call(ctx context.Context, extra http.Header, key, method string, body []byte, out any) error {
	resp, err := c.do(ctx, http.MethodPost, "/v1/rpc", body, key, extra)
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
	resp, err := c.do(ctx, http.MethodGet, path, nil, "", nil)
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

// SecretSetResult is reeve.secret.set's answer (PROTOCOL section 8.6): the
// name, and when the daemon set it (RFC 3339, UTC, to the second).
type SecretSetResult struct {
	Name  string    `json:"name"`
	SetAt time.Time `json:"setAt"`
}

// SecretSet is reeve.secret.set: the name in the params, and the value in
// the X-Reeve-Secret header and nowhere else (wire.EncodeSecret: an HTTP
// field value carries neither a line break nor its own padding). Never in
// a body, so nothing a daemon keeps by body (the idempotency records)
// holds it: the method is not one of section 4's and no Idempotency-Key is
// sent. The header is not among the signed components (section 3 fixes
// them): over https, TLS is its integrity. The daemon answers the owner
// only, -32601 to anyone else: this user over the control endpoint, or a
// node the daemon approved as an owner (--owner, owner.nodes).
func (c *Client) SecretSet(ctx context.Context, name, value string) (SecretSetResult, error) {
	var r SecretSetResult
	err := c.plainCall(ctx, http.Header{wire.SecretHeader: []string{wire.EncodeSecret(value)}}, "reeve.secret.set", struct {
		Name string `json:"name"`
	}{name}, &r)
	if err != nil {
		return SecretSetResult{}, err
	}
	return r, nil
}

// SecretDelete is reeve.secret.delete: the answer names the secret
// removed; a name the store does not hold is the daemon's -32602.
func (c *Client) SecretDelete(ctx context.Context, name string) (string, error) {
	var r struct {
		Name string `json:"name"`
	}
	if err := c.plainCall(ctx, nil, "reeve.secret.delete", struct {
		Name string `json:"name"`
	}{name}, &r); err != nil {
		return "", err
	}
	return r.Name, nil
}

// SecretList is reeve.secret.list: the names as the daemon lists them,
// sorted; an empty store is an empty slice.
func (c *Client) SecretList(ctx context.Context) ([]string, error) {
	var r struct {
		Names []string `json:"names"`
	}
	if err := c.plainCall(ctx, nil, "reeve.secret.list", struct{}{}, &r); err != nil {
		return nil, err
	}
	if r.Names == nil {
		r.Names = []string{}
	}
	return r.Names, nil
}

// Stop asks the daemon to shut down (reeve.stop): the owner's, over the
// control endpoint. The daemon answers before it stops, and the answer
// says whether it will; `reeve service` waits for the endpoint to go
// after it.
func (c *Client) Stop(ctx context.Context) (bool, error) {
	var r struct {
		Stopping bool `json:"stopping"`
	}
	if err := c.plainCall(ctx, nil, "reeve.stop", struct{}{}, &r); err != nil {
		return false, err
	}
	return r.Stopping, nil
}

// plainCall is one call of an owner's method that is not one of section
// 4's (a secret method, reeve.stop): its envelope, the extra headers the
// method adds (none but set's), no Idempotency-Key, and the answer
// decoded into out. Nothing here logs anything.
func (c *Client) plainCall(ctx context.Context, extra http.Header, method string, params, out any) error {
	body, err := envelope(method, params)
	if err != nil {
		return err
	}
	return c.call(ctx, extra, "", method, body, out)
}

// ProfileEntry is one profile of reeve.profile.list (PROTOCOL section
// 8.6): its name, whether reeve.yaml (file) or reeve.profile.set (set)
// last defined it, whether it is the node's default, and its sections
// as the daemon keeps them. A section names secrets (env_key, a *_FROM
// key of env); it never carries a value, so the entry is safe to print.
type ProfileEntry struct {
	Name    string          `json:"name"`
	Origin  string          `json:"origin"`
	Default bool            `json:"default"`
	Codex   *ProfileSection `json:"codex,omitempty"`
	Claude  *ProfileSection `json:"claude,omitempty"`
}

// ProfileSection is one agent's overrides: the model, and for Codex the
// provider (a custom endpoint and the name of the secret holding its
// credential) and the extra --config pairs; for Claude Code the
// environment (ANTHROPIC_MODEL, ANTHROPIC_BASE_URL, a *_FROM name).
type ProfileSection struct {
	Model    string            `json:"model,omitempty"`
	Provider *ProfileProvider  `json:"provider,omitempty"`
	Env      map[string]string `json:"env,omitempty"`
	Extra    map[string]string `json:"extra,omitempty"`
}

// ProfileProvider is a Codex profile's model provider.
type ProfileProvider struct {
	ID      string `json:"id"`
	BaseURL string `json:"base_url,omitempty"`
	EnvKey  string `json:"env_key,omitempty"`
	WireAPI string `json:"wire_api,omitempty"`
}

// ProfileList is reeve.profile.list for the node target names (a node
// name or node id; empty is the daemon's own node). The profiles come
// back as the daemon lists them; an error answer is its *wire.Error.
func (c *Client) ProfileList(ctx context.Context, target string) ([]ProfileEntry, error) {
	var r struct {
		Profiles []ProfileEntry `json:"profiles"`
	}
	if err := c.Call(ctx, "reeve.profile.list", struct {
		Target string `json:"target,omitempty"`
	}{target}, &r); err != nil {
		return nil, err
	}
	return r.Profiles, nil
}

// ProfileSet is reeve.profile.set: the profile name upserted from spec (a
// JSON object with the sections, codex and/or claude) on the node target
// names; the answer is the node's card as it is afterwards. The caller
// makes sure spec carries no secret value: it is sent as it is.
func (c *Client) ProfileSet(ctx context.Context, target, name string, spec json.RawMessage) (*wire.Card, error) {
	var card wire.Card
	if err := c.Call(ctx, "reeve.profile.set", struct {
		Target string          `json:"target,omitempty"`
		Name   string          `json:"name"`
		Spec   json.RawMessage `json:"spec"`
	}{target, name, spec}, &card); err != nil {
		return nil, err
	}
	return &card, nil
}

// AgentConfigure is reeve.agent.configure: the node's default profile
// switched to profile, with one minimal model call under it first when
// verify is set (the protocol's default; a false is sent as a false).
// The answer is the Job as run returned it; its end state is read with
// reeve.jobs.events.
func (c *Client) AgentConfigure(ctx context.Context, target, profile string, verify bool) (*wire.Job, error) {
	var job wire.Job
	if err := c.Call(ctx, "reeve.agent.configure", struct {
		Target  string `json:"target,omitempty"`
		Profile string `json:"profile"`
		Verify  bool   `json:"verify"`
	}{target, profile, verify}, &job); err != nil {
		return nil, err
	}
	return &job, nil
}

// Doctor is reeve.doctor for the node target names (a node name or node
// id; empty is the daemon's own node): the card turned into findings
// (mcpface.Finding, the shape the doctor tool answers too), each with
// its fix, as the daemon lists them; an error answer is its *wire.Error.
func (c *Client) Doctor(ctx context.Context, target string) ([]mcpface.Finding, error) {
	var r struct {
		Findings []mcpface.Finding `json:"findings"`
	}
	if err := c.Call(ctx, "reeve.doctor", struct {
		Target string `json:"target,omitempty"`
	}{target}, &r); err != nil {
		return nil, err
	}
	return r.Findings, nil
}

// SetupPrepare is reeve.setup.prepare: the plan that installs agent (codex
// or claude) on the node target names, its command the vendor's official
// installer, approval always required (approvalKinds ["install"]). The
// plan is run with reeve.exec.run like any exec plan.
func (c *Client) SetupPrepare(ctx context.Context, target, agent string) (*wire.Plan, error) {
	var plan wire.Plan
	if err := c.Call(ctx, "reeve.setup.prepare", struct {
		Target string `json:"target,omitempty"`
		Agent  string `json:"agent"`
	}{target, agent}, &plan); err != nil {
		return nil, err
	}
	return &plan, nil
}

// ExecRun is reeve.exec.run of the plan prepared already, by its id, on
// the daemon that prepared it: the Job as run returned it, submitted or
// working, or auth-required once it paused for a human.
func (c *Client) ExecRun(ctx context.Context, planID string) (*wire.Job, error) {
	var job wire.Job
	if err := c.Call(ctx, "reeve.exec.run", struct {
		PlanID string `json:"planId"`
	}{planID}, &job); err != nil {
		return nil, err
	}
	return &job, nil
}

// AgentLogin is reeve.agent.login: the vendor's login for agent on the
// node target names, as a detached Job. Its events carry auth.required
// with the URL and the code a human completes the login with (Codex), or
// the job ends failed (Claude Code, whose login needs a terminal).
func (c *Client) AgentLogin(ctx context.Context, target, agent string) (*wire.Job, error) {
	var job wire.Job
	if err := c.Call(ctx, "reeve.agent.login", struct {
		Target string `json:"target,omitempty"`
		Agent  string `json:"agent"`
	}{target, agent}, &job); err != nil {
		return nil, err
	}
	return &job, nil
}

// MaxAnswer is the most one answer may be. It is above wire.MaxBody, which
// bounds what a caller may send the daemon: a page of an artifact is 1 MiB
// and base64 on the wire (PROTOCOL 8.4), and an answer past 4 MiB is not a
// page the daemon bounds.
const MaxAnswer = 4 << 20

// readAnswer reads a whole answer, up to MaxAnswer. An answer past that is
// named: the daemon bounds its pages (events come 500 at a time, an
// artifact's page is 1 MiB, the tails in a terminal event are 4 KiB), so a
// larger one is not a reeve daemon, and a truncated read would only look
// like broken JSON.
func readAnswer(r io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxAnswer+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxAnswer {
		return nil, fmt.Errorf("the answer exceeds MaxAnswer (%d bytes)", int64(MaxAnswer))
	}
	return raw, nil
}

// do sends one request and refuses an answer that does not carry the
// protocol version header: whatever answered is not a reeve daemon. A
// client with credentials signs the request with the node key (RFC 9421
// over the body, a fresh nonce per call) and, when it holds a token,
// carries it as the bearer. idemKey, when not empty, is the Idempotency-Key
// of a mutating call (PROTOCOL section 4); it is not among the signed
// components, which section 3 fixes. extra carries the headers one method
// adds beside those (the X-Reeve-Secret of reeve.secret.set), set as given,
// so the value count is the caller's; they are not signed either. Nothing
// here logs a header.
func (c *Client) do(ctx context.Context, method, path string, body []byte, idemKey string, extra http.Header) (*http.Response, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Reeve-Protocol-Version", wire.ProtocolVersion)
	for k, vs := range extra {
		req.Header[k] = vs
	}
	if idemKey != "" {
		req.Header.Set("Idempotency-Key", idemKey)
	}
	if c.has && c.creds.Key != nil {
		if c.creds.Token != "" {
			req.Header.Set("Authorization", "Bearer "+c.creds.Token)
		}
		if err := pairing.Sign(req, body, c.creds.Key, c.now()); err != nil {
			return nil, fmt.Errorf("rpcclient: %s: sign: %w", c.target, err)
		}
	}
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
