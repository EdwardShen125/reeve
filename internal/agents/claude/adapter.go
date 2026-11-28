package claude

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/control"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// Adapter is the Claude Code agent: it drives `claude -p`.
type Adapter struct {
	// Binary is the executable to run; "claude" when empty.
	Binary string
	// Exe is the binary the bridge runs as (this daemon's own executable);
	// os.Executable() when empty.
	Exe string
}

var _ agents.Adapter = Adapter{}

func (a Adapter) Name() string { return AdapterName }

func (a Adapter) binary() string {
	if a.Binary != "" {
		return a.Binary
	}
	return AdapterName
}

// forbiddenArgs are the switches no profile may hand the adapter
// (THREAT_MODEL: never a bare or skip-permissions mode, never
// --strict-mcp-config) and the ones that would undo the adapter's own
// (the prompt tool, the permission mode, the output format).
var forbiddenArgs = []string{
	"--dangerously-skip-permissions",
	"--allow-dangerously-skip-permissions",
	"--bare",
	"--strict-mcp-config",
	"--permission-prompt-tool",
	"--permission-prompts",
	"--permission-mode",
	"--output-format",
	"--resume",
	"-r",
	"--print",
	"-p",
}

// Start spawns the CLI in the worktree with the task as its argument, the
// bridge in --mcp-config and the bridge's tool as the permission prompt
// tool, listens for the bridge on a socket under a temp dir the run owns,
// and answers a Run whose Wait ends with the result line. Session.Args are
// appended after the adapter's own flags, exactly as the profile compiler
// spelled them, unless one of them is on the forbidden list; Session.Env
// goes to the child's environment only. A run is bounded by Session.Timeout
// on top of ctx, whichever ends first.
func (a Adapter) Start(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Run, error) {
	if s.Worktree == "" {
		return nil, errors.New("claude: no worktree")
	}
	if sink == nil {
		return nil, errors.New("claude: no sink")
	}
	if s.Task == "" {
		return nil, errors.New("claude: no task")
	}
	for _, arg := range s.Args {
		if slices.Contains(forbiddenArgs, arg) || strings.HasPrefix(arg, "--permission-prompt-tool=") ||
			strings.HasPrefix(arg, "--permission-mode=") || strings.HasPrefix(arg, "--output-format=") {
			return nil, fmt.Errorf("claude: profile arg %q is not allowed", arg)
		}
	}
	ctx, cancel := bounded(ctx, s.Timeout)
	fail := func(err error) (agents.Run, error) {
		cancel()
		return nil, err
	}
	env, err := environ(s.Env)
	if err != nil {
		return fail(err)
	}
	// The run's own directory: the bridge's config, and the socket on unix.
	// MkdirTemp makes it 0700.
	dir, err := os.MkdirTemp("", "reeve-claude-")
	if err != nil {
		return fail(fmt.Errorf("claude: temp dir: %w", err))
	}
	ln, socket, err := listenSocket(dir)
	if err != nil {
		_ = os.RemoveAll(dir)
		return fail(err)
	}
	token, err := newToken()
	if err != nil {
		_ = ln.Close()
		_ = os.RemoveAll(dir)
		return fail(err)
	}
	if err := writeMCPConfig(filepath.Join(dir, mcpConfigName), socket, token, a.exe()); err != nil {
		_ = ln.Close()
		_ = os.RemoveAll(dir)
		return fail(err)
	}
	argv := []string{"-p", s.Task, "--output-format", "stream-json", "--verbose", "--mcp-config", filepath.Join(dir, mcpConfigName), "--permission-prompt-tool", PromptTool}
	if s.Resume != "" {
		argv = append(argv, "--resume", s.Resume)
	}
	argv = append(argv, s.Args...)
	// #nosec G204 -- the binary is the vendor's own, the task is the plan's and the args are what the profile compiler made of a policy-approved profile (and filtered above); there is no shell.
	cmd := exec.Command(a.binary(), argv...)
	cmd.Dir, cmd.Env = s.Worktree, env
	k, err := prepare(cmd)
	if err != nil {
		_ = ln.Close()
		_ = os.RemoveAll(dir)
		return fail(err)
	}
	// os.Pipe, not StdoutPipe: Wait would close a StdoutPipe's read end
	// once the process exits, before the reader has drained what the CLI
	// wrote last. Here the parent keeps the read ends, and the write ends
	// go to the child alone. Stdin is never connected: the task is the
	// argument, and the CLI reads EOF.
	stdout, outW, err := os.Pipe()
	if err != nil {
		_ = ln.Close()
		_ = os.RemoveAll(dir)
		return fail(err)
	}
	stderr, errW, err := os.Pipe()
	if err != nil {
		_, _ = ln.Close(), stdout.Close()
		_ = os.RemoveAll(dir)
		return fail(err)
	}
	cmd.Stdout, cmd.Stderr = outW, errW
	if err := cmd.Start(); err != nil {
		_, _ = ln.Close(), stdout.Close()
		_ = stderr.Close()
		_ = os.RemoveAll(dir)
		return fail(fmt.Errorf("claude: start %s: %w", a.binary(), err))
	}
	_, _ = outW.Close(), errW.Close()
	if err := k.started(); err != nil {
		_ = k.kill()
		_ = ln.Close()
		_, _ = stdout.Close(), stderr.Close()
		_ = os.RemoveAll(dir)
		return fail(err)
	}
	r := &run{
		ctx:     ctx,
		cancel:  cancel,
		kill:    k.kill,
		stop:    k.shutdown,
		sink:    sink,
		session: s,
		tools:   map[string]string{},
		inputs:  map[string]json.RawMessage{},
		done:    make(chan struct{}),
		waited:  make(chan struct{}),
	}
	r.realWorktree, _ = filepath.EvalSymlinks(s.Worktree)
	go func() {
		_ = cmd.Wait()
		// The tree is gone with its leader; then the socket, the listener
		// and the directory go, so nothing of the run outlives it.
		k.close()
		_ = ln.Close()
		_ = os.RemoveAll(dir)
		close(r.waited)
	}()
	go func() {
		select {
		case <-ctx.Done():
			// Asked first, then killed: a run that ends by the ceiling or
			// a cancel still leaves the CLI a moment to flush its session.
			r.shutdown()
		case <-r.waited:
		}
	}()
	go r.serve(ln, token)
	go r.readLines(stdout, r.dispatchLine)
	go r.drain(stderr)
	return r, nil
}

// exe is the binary the bridge runs as: the daemon's own.
func (a Adapter) exe() string {
	if a.Exe != "" {
		return a.Exe
	}
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return "reeve"
	}
	return exe
}

// newToken is the one-time secret the bridge must present: 32 random bytes
// as hex.
func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("claude: token: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// writeMCPConfig writes the --mcp-config file, 0600: the bridge as a stdio
// server, launched by this daemon's executable with the socket as its
// argument and the token in its environment.
func writeMCPConfig(path, socket, token, exe string) error {
	cfg := mcpConfig{Servers: map[string]mcpServer{
		BridgeName: {
			Type:    "stdio",
			Command: exe,
			Args:    []string{BridgeSubcommand, BridgeServe, "--socket", socket},
			Env:     map[string]string{TokenEnv: token},
		},
	}}
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return fmt.Errorf("claude: mcp config: %w", err)
	}
	return nil
}

// environ is the child's environment: the daemon's own plus the session's.
func environ(overrides map[string]string) ([]string, error) {
	env := os.Environ()
	for _, k := range slices.Sorted(maps.Keys(overrides)) {
		v := overrides[k]
		if k == "" || strings.ContainsAny(k, "=\x00") {
			return nil, fmt.Errorf("claude: environment key %q", k)
		}
		if strings.ContainsRune(v, 0) {
			return nil, fmt.Errorf("claude: environment value for %q has a NUL", k)
		}
		env = append(env, k+"="+v)
	}
	return env, nil
}

// bounded derives the run's context: canceled by Cancel, ended by ctx or
// by the ceiling, whichever comes first.
func bounded(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout > 0 {
		return context.WithTimeout(ctx, timeout)
	}
	return context.WithCancel(ctx)
}

// run is one started turn.
type run struct {
	ctx     context.Context
	cancel  context.CancelFunc
	kill    func() error
	stop    func() error
	sink    agents.Sink
	session agents.Session
	// worktree is the session's; realWorktree the same with symlinks resolved.
	realWorktree string
	// tools remembers a tool call's name and input by its id, for the
	// result event and the file.edit path.
	tools  map[string]string
	inputs map[string]json.RawMessage

	mu sync.Mutex
	// sessionID is the vendor's, from system/init and the result line.
	sessionID string
	// lastText is the last assistant text, for a result line without one.
	lastText string
	usage    wire.Usage
	result   agents.Result
	// ended is set when the stream or the result line ended the run, with
	// err; canceled when the run ended by Cancel or a refused approval.
	ended, canceled bool
	err             error

	done   chan struct{}
	once   sync.Once
	waited chan struct{}
	// endedByCtx: the stream ended only after the run's ctx was over.
	endedByCtx bool
}

// shutdownGrace is how long the CLI gets to exit on its own after it is
// asked to before it is killed with its tree.
const shutdownGrace = time.Second

// shutdown asks the process to end, then kills what is left.
func (r *run) shutdown() {
	_ = r.stop()
	select {
	case <-r.waited:
	case <-time.After(shutdownGrace):
		_ = r.kill()
	}
}

// serve accepts the bridge's connections until the run is over; each is
// answered in its own goroutine, so two prompts at once both reach the
// orchestrator.
func (r *run) serve(ln net.Listener, token string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go r.answer(c, token)
	}
}

// requestDeadline bounds the read of one bridge request; the answer is
// waited for as long as the approval window lasts.
const requestDeadline = 10 * time.Second

// answer reads one bridge request off the socket, checks the token and the
// peer, asks the sink, and writes the permission result back. A wrong token
// or a peer that is not the owner gets no answer at all: the bridge then
// refuses, and nothing reaches the sink.
func (r *run) answer(c net.Conn, token string) {
	defer func() { _ = c.Close() }()
	if !control.Owner(c) {
		return
	}
	_ = c.SetDeadline(time.Now().Add(requestDeadline))
	var req bridgeRequest
	if err := json.Unmarshal(readWireLine(c), &req); err != nil {
		return
	}
	if !tokenOK(req.Token, token) {
		r.sink.Event(r.ctx, wire.EvLogLine, LogLinePayload{Text: "claude: the bridge presented a wrong token; request refused"})
		return
	}
	_ = c.SetDeadline(time.Time{})
	outcome, err := r.sink.RequestApproval(r.ctx, buildApproval(req))
	res := decisionFor(outcome, req.Input)
	if err != nil {
		// No answer came: refuse, and end the turn as canceled (the
		// refusal is written first).
		res = permissionResult{Behavior: behaviorDeny, Message: "reeve: the orchestrator could not answer: " + err.Error()}
	}
	b, merr := json.Marshal(res)
	if merr != nil {
		return
	}
	_, _ = c.Write(append(b, '\n'))
	if err != nil {
		r.mu.Lock()
		r.canceled = true
		r.mu.Unlock()
		r.cancel()
	}
}

// readWireLine reads one line of the bridge wire, up to lineMax; anything
// else is an error.
func readWireLine(rd io.Reader) []byte {
	br := bufio.NewReaderSize(rd, 64<<10)
	line, err := readLine(br, lineMax)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil
	}
	return bytes.TrimSpace(line)
}

// approvalOptions is what every approval offers: the vendor's decisions as
// the option ids, with ACP kinds. The *_always kind is remembered by the
// daemon for the job; the CLI itself is told allow either way.
func approvalOptions() []wire.ApprovalOption {
	return []wire.ApprovalOption{
		{OptionID: optionAllow, Name: "Allow once", Kind: wire.ApprovalKindAllowOnce},
		{OptionID: optionAllowAlways, Name: "Allow for this job", Kind: wire.ApprovalKindAllowAlways},
		{OptionID: optionDeny, Name: "Reject", Kind: wire.ApprovalKindRejectOnce},
	}
}

// buildApproval maps the CLI's prompt (the approve call's tool_name, input
// and tool_use_id) onto the ACP shape: the kind from the tool name, the
// title the tool plus a short summary of its input, the subject the raw
// input. The plan id is the daemon's to fill, as for every adapter.
func buildApproval(req bridgeRequest) wire.ApprovalRequest {
	id := req.ToolUseID
	if id == "" {
		id = "prompt-" + req.ToolName
	}
	subject := req.Input
	if len(bytes.TrimSpace(subject)) == 0 {
		subject = json.RawMessage("{}")
	}
	return wire.ApprovalRequest{
		RequestID: id,
		Kind:      approvalKind(req.ToolName),
		Title:     truncate(req.ToolName + ": " + toolSummary(req.Input)),
		Subject:   subject,
		Options:   approvalOptions(),
	}
}

// approvalKind maps a tool name to PROTOCOL section 14's kinds.
func approvalKind(tool string) string {
	switch tool {
	case toolWrite, toolEdit, toolMultiEdit, toolNotebookEdit:
		return kindFileWrite
	case toolWebFetch, toolWebSearch:
		return kindEgress
	default:
		return kindCommand
	}
}

// toolSummary is the one line of a tool's input a title shows: the
// command, the file, the url, or {} when none of these.
func toolSummary(input json.RawMessage) string {
	var in toolInput
	if err := json.Unmarshal(input, &in); err != nil {
		return "{}"
	}
	for _, s := range []string{in.Command, in.FilePath, in.Notebook, in.URL, in.Query} {
		if s != "" {
			return strings.TrimSpace(s)
		}
	}
	return "{}"
}

// decisionFor maps the orchestrator's outcome onto the CLI's permission
// result. Only a selected allow option is approval (PROTOCOL section 5):
// an unoffered id, a rejection and a cancelled request all deny. The
// vendor's own id wins; the ACP kind's spelling of the same decision is
// accepted too.
func decisionFor(o wire.ApprovalOutcome, input json.RawMessage) permissionResult {
	switch o.OptionID {
	case optionAllow, optionAllowAlways, "allow_once", "allow_always":
		if o.Outcome == wire.ApprovalSelected {
			return permissionResult{Behavior: behaviorAllow, UpdatedInput: input}
		}
	}
	msg := "reeve: the orchestrator rejected this request"
	if o.Outcome == wire.ApprovalCancelled {
		msg = "reeve: the approval request was cancelled"
	}
	return permissionResult{Behavior: behaviorDeny, Message: msg}
}

// readLines reads lines up to lineMax and hands each to handle; a longer
// line, a read error other than EOF, or EOF itself ends the run (EOF as
// ErrClosed unless the result line already ended it). The read end is
// closed on the way out, so nothing the child left holding the write end
// blocks.
func (r *run) readLines(rd io.Reader, handle func([]byte) bool) {
	if c, ok := rd.(io.Closer); ok {
		defer func() { _ = c.Close() }()
	}
	defer func() { r.end(ErrClosed) }()
	br := bufio.NewReaderSize(rd, 64<<10)
	for {
		line, err := readLine(br, lineMax)
		switch {
		case err == nil:
		case errors.Is(err, io.EOF):
			return
		case errors.Is(err, errLineTooLong):
			r.end(protocolError("a line exceeded %d bytes", lineMax))
			return
		default:
			r.end(fmt.Errorf("claude: read output: %w", err))
			return
		}
		if !handle(line) {
			return
		}
	}
}

// drain surfaces stderr as log lines; a line past the cap is noted and
// skipped, and the stream's end is not an error.
func (r *run) drain(rd io.Reader) {
	if c, ok := rd.(io.Closer); ok {
		defer func() { _ = c.Close() }()
	}
	br := bufio.NewReaderSize(rd, 64<<10)
	for {
		line, err := readLine(br, lineMax)
		if errors.Is(err, errLineTooLong) {
			r.sink.Event(r.ctx, wire.EvLogLine, LogLinePayload{Text: "[stderr line past 16 MiB dropped]"})
			continue
		}
		if text := string(bytes.TrimSpace(line)); text != "" {
			r.sink.Event(r.ctx, wire.EvLogLine, LogLinePayload{Text: truncate(text)})
		}
		if err != nil {
			return
		}
	}
}

var errLineTooLong = errors.New("line too long")

// readLine reads through the next newline (kept); a final line without one
// is returned with io.EOF.
func readLine(br *bufio.Reader, max int) ([]byte, error) {
	var buf []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(buf)+len(frag) > max {
			return nil, errLineTooLong
		}
		buf = append(buf, frag...)
		switch {
		case err == nil:
			return buf, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			if len(buf) == 0 {
				return nil, io.EOF
			}
			return buf, io.EOF
		default:
			return nil, err
		}
	}
}

// dispatchLine parses one line and routes it; it answers false once the run
// has ended. A line that is not JSON fails the run.
func (r *run) dispatchLine(line []byte) bool {
	if len(bytes.TrimSpace(line)) == 0 {
		return r.running()
	}
	var m streamMessage
	if err := json.Unmarshal(line, &m); err != nil {
		r.end(protocolError("a line is not a stream-json message: %v", err))
		return false
	}
	switch m.Type {
	case tSystem:
		if m.Subtype == initSubtype && m.SessionID != "" {
			r.mu.Lock()
			r.sessionID = m.SessionID
			r.mu.Unlock()
		}
	case tAssistant:
		for _, b := range r.blocks(&m, true) {
			switch b.Type {
			case bText:
				if b.Text != "" {
					r.mu.Lock()
					r.lastText = b.Text
					r.mu.Unlock()
					r.sink.Event(r.ctx, wire.EvAgentMessage, MessagePayload{Text: truncate(b.Text)})
				}
			case bToolUse:
				if b.ID != "" {
					r.mu.Lock()
					r.tools[b.ID] = b.Name
					r.inputs[b.ID] = b.Input
					r.mu.Unlock()
					r.sink.Event(r.ctx, wire.EvToolCall, ToolCallPayload{CallID: b.ID, Tool: b.Name, Input: truncate(compact(b.Input))})
				}
			}
		}
	case tUser:
		for _, b := range r.blocks(&m, false) {
			if b.Type == bToolResult {
				r.toolResult(b)
			}
		}
	case tResult:
		r.resultLine(&m)
	}
	return r.running()
}

// blocks decodes a message's content as blocks; strict fails the run when
// an assistant message's content is not a block array (a user message's may
// be the prompt's text, which the adapter ignores).
func (r *run) blocks(m *streamMessage, strict bool) []block {
	var bs []block
	if err := json.Unmarshal(m.Message.Content, &bs); err != nil {
		if strict {
			r.end(protocolError("%s message content: %v", m.Type, err))
		}
		return nil
	}
	return bs
}

// toolResult maps a tool_result block: the tool.result event for its call,
// and the file.edit event of a write that went through (a refused write is
// not an edit).
func (r *run) toolResult(b block) {
	r.mu.Lock()
	tool := r.tools[b.ToolUseID]
	r.mu.Unlock()
	r.sink.Event(r.ctx, wire.EvToolResult, ToolResultPayload{
		CallID:  b.ToolUseID,
		Tool:    tool,
		Output:  truncate(resultText(b.Content)),
		IsError: b.IsError,
	})
	if b.IsError || !slices.Contains([]string{toolWrite, toolEdit, toolMultiEdit, toolNotebookEdit}, tool) {
		return
	}
	var in toolInput
	if json.Unmarshal(r.inputs[b.ToolUseID], &in) != nil {
		return
	}
	kind := "edit"
	if tool == toolWrite {
		kind = "write"
	}
	r.sink.Event(r.ctx, wire.EvFileEdit, FileEditPayload{Path: r.relative(in.FilePath), Kind: kind})
}

// resultText flattens a tool result's content: a string, or the text of
// its blocks joined by newlines.
func resultText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var bs []block
	if json.Unmarshal(raw, &bs) != nil {
		return ""
	}
	parts := make([]string, 0, len(bs))
	for _, b := range bs {
		if b.Type == bText {
			parts = append(parts, b.Text)
		}
	}
	return strings.Join(parts, "\n")
}

// compact is a tool input as the event carries it: the JSON as it came,
// with whitespace squeezed; unreadable JSON is left as it came.
func compact(raw json.RawMessage) string {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 {
		return "{}"
	}
	var v any
	if json.Unmarshal(t, &v) != nil {
		return string(t)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return string(t)
	}
	return string(b)
}

// relative makes a vendor path relative to the worktree, with slashes.
// A path outside the worktree, or one the worktree cannot be related to,
// is left as it came.
func (r *run) relative(p string) string {
	for _, root := range []string{r.session.Worktree, r.realWorktree} {
		if root == "" {
			continue
		}
		rel, err := filepath.Rel(root, p)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(p)
}

// resultLine ends the run with the result line: success is the Result with
// the session id, the message and the usage; anything else is a TurnError
// with the vendor's subtype as its status, keeping what the turn produced.
func (r *run) resultLine(m *streamMessage) {
	r.mu.Lock()
	if m.SessionID != "" {
		r.sessionID = m.SessionID
	}
	message := m.Result
	if message == "" {
		message = r.lastText
	}
	cost := m.TotalCostUSD
	r.usage = wire.Usage{InputTokens: int(m.Usage.InputTokens), OutputTokens: int(m.Usage.OutputTokens), CostUSD: cost}
	r.result = agents.Result{SessionID: r.sessionID, Message: truncate(message), Usage: r.usage}
	r.mu.Unlock()
	if m.Subtype != "" && m.Subtype != "success" || m.IsError {
		status := m.Subtype
		if status == "" {
			status = "error"
		}
		msg := m.Result
		if msg == "" {
			msg = strings.Join(m.Errors, "; ")
		}
		r.end(&agents.TurnError{Agent: AdapterName, Status: status, Message: truncate(msg)})
		return
	}
	r.end(nil)
}

// running reports whether the run is still going.
func (r *run) running() bool {
	select {
	case <-r.done:
		return false
	default:
		return true
	}
}

// end finishes the run once and for all.
func (r *run) end(err error) {
	r.once.Do(func() {
		r.mu.Lock()
		r.err, r.ended = err, true
		// A stream that ends after the run's ctx was already over ended
		// because of it (Cancel, the ceiling, the parent): the run's end
		// is the context's, whatever the stream then said.
		r.endedByCtx = r.ctx.Err() != nil
		r.mu.Unlock()
		close(r.done)
	})
}

// Wait blocks until the result line, the ceiling ends the run or Cancel is
// called; it is safe to call again and after Cancel.
func (r *run) Wait() (agents.Result, error) {
	select {
	case <-r.done:
	case <-r.ctx.Done():
	}
	// The process is reaped before the run is answered: a process holds
	// its working directory open on Windows, and the daemon removes a
	// worktree as soon as a run is over.
	select {
	case <-r.waited:
	case <-time.After(10 * time.Second):
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.canceled || r.endedByCtx {
		// Cancel, a refused approval, the ceiling or the parent's ctx:
		// the run's end is the context's, whatever the stream then said.
		if err := r.ctx.Err(); err != nil {
			return agents.Result{}, err
		}
		return agents.Result{}, context.Canceled
	}
	if !r.ended {
		// The ceiling or the parent's ctx ended it before the stream
		// did: the error is the context's.
		return agents.Result{}, r.ctx.Err()
	}
	return r.result, r.err
}

// Cancel kills the process tree; Wait answers ctx.Err(). A run that
// already ended keeps its result.
func (r *run) Cancel() {
	r.mu.Lock()
	if !r.ended {
		r.canceled = true
	}
	r.mu.Unlock()
	r.cancel()
}

// truncate cuts text at agents.MessageMax bytes on a rune boundary.
func truncate(s string) string {
	if len(s) <= agents.MessageMax {
		return s
	}
	cut := agents.MessageMax
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
