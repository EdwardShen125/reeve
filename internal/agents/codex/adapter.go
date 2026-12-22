package codex

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/EdwardShen125/reeve/internal/agents"
	"github.com/EdwardShen125/reeve/internal/wire"
)

// clientName is what initialize's clientInfo says.
const (
	clientName    = "reeve"
	clientVersion = "0.0.0"
)

// Adapter is the Codex agent: it drives `codex app-server`.
type Adapter struct {
	// Binary is the executable to run; "codex" when empty.
	Binary string
}

var _ agents.Adapter = Adapter{}

func (a Adapter) Name() string { return "codex" }

func (a Adapter) binary() string {
	if a.Binary != "" {
		return a.Binary
	}
	return "codex"
}

// Start spawns the app server in the worktree, performs the handshake
// (initialize, initialized, thread/start or thread/resume, turn/start) and
// answers a Run whose Wait ends with the turn. Session.Args are appended
// after the app-server subcommand, exactly as the profile compiler spelled
// them; Session.Env goes to the child's environment only. A run is bounded
// by Session.Timeout on top of ctx, whichever ends first.
func (a Adapter) Start(ctx context.Context, s agents.Session, sink agents.Sink) (agents.Run, error) {
	if s.Worktree == "" {
		return nil, errors.New("codex: no worktree")
	}
	if sink == nil {
		return nil, errors.New("codex: no sink")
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
	argv := append([]string{"app-server"}, s.Args...)
	// #nosec G204 -- the binary is the vendor's own and the args are what the profile compiler made of a policy-approved profile; there is no shell.
	cmd := exec.Command(a.binary(), argv...)
	cmd.Dir, cmd.Env = s.Worktree, env
	k, err := prepare(cmd)
	if err != nil {
		return fail(err)
	}
	// os.Pipe, not StdoutPipe: Wait would close a StdoutPipe's read end
	// once the process exits, before the reader has drained what the
	// server wrote last. Here the parent keeps the read ends, and the
	// write ends go to the child alone.
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fail(err)
	}
	stdout, outW, err := os.Pipe()
	if err != nil {
		return fail(err)
	}
	stderr, errW, err := os.Pipe()
	if err != nil {
		_ = stdout.Close()
		return fail(err)
	}
	cmd.Stdout, cmd.Stderr = outW, errW
	if err := cmd.Start(); err != nil {
		_, _ = stdout.Close(), stderr.Close()
		return fail(fmt.Errorf("codex: start %s: %w", a.binary(), err))
	}
	_, _ = outW.Close(), errW.Close()
	if err := k.started(); err != nil {
		_ = k.kill()
		return fail(err)
	}
	r := &run{
		ctx:       ctx,
		cancel:    cancel,
		kill:      k.kill,
		sink:      sink,
		worktree:  s.Worktree,
		stdin:     &lineWriter{w: stdin},
		pending:   map[int64]chan *rpcMessage{},
		announced: map[string]bool{},
		changes:   map[string][]string{},
		done:      make(chan struct{}),
		waited:    make(chan struct{}),
	}
	// The server may resolve the worktree's symlinks (/var on macOS);
	// file paths are related to either spelling.
	if real, err := filepath.EvalSymlinks(s.Worktree); err == nil {
		r.realWorktree = real
	}
	r.enc = json.NewEncoder(r.stdin)
	r.enc.SetEscapeHTML(false)

	go func() {
		_ = cmd.Wait()
		k.close()
		close(r.waited)
	}()
	go func() {
		select {
		case <-ctx.Done():
			// The server is told first (EOF on stdin), then killed: a
			// prompt that never comes is not waited for twice.
			r.shutdown()
		case <-r.waited:
		}
	}()
	go r.readLines(stdout, r.dispatchLine)
	go r.drain(stderr)

	if err := r.handshake(s); err != nil {
		cancel()
		return nil, err
	}
	return r, nil
}

// environ is the child's environment: the daemon's own plus the session's.
func environ(overrides map[string]string) ([]string, error) {
	env := os.Environ()
	for _, k := range slices.Sorted(maps.Keys(overrides)) {
		v := overrides[k]
		if k == "" || strings.ContainsAny(k, "=\x00") {
			return nil, fmt.Errorf("codex: environment key %q", k)
		}
		if strings.ContainsRune(v, 0) {
			return nil, fmt.Errorf("codex: environment value for %q has a NUL", k)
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

// lineWriter serializes whole lines onto the child's stdin, and closes
// it under the same lock, so a line being written is never cut off.
type lineWriter struct {
	mu sync.Mutex
	w  io.WriteCloser
}

func (l *lineWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func (l *lineWriter) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Close()
}

// run is one started turn.
type run struct {
	ctx      context.Context
	cancel   context.CancelFunc
	kill     func() error
	sink     agents.Sink
	worktree string
	// realWorktree is the worktree with its symlinks resolved, or "".
	realWorktree string
	// stdin is the child's, closed under the writer's lock; closing it
	// is how the server is told to go.
	stdin *lineWriter

	enc    *json.Encoder
	nextID atomic.Int64

	mu      sync.Mutex
	pending map[int64]chan *rpcMessage
	// threadID is the vendor's session id.
	threadID string
	// final is the last agent message; finalAnswer the one marked final_answer.
	final, finalAnswer string
	announced          map[string]bool
	// changes remembers the paths of a fileChange item by item id, for
	// the approval request that names the item.
	changes map[string][]string
	usage   wire.Usage
	result  agents.Result
	// ended is set when the stream or the turn ended the run, with err;
	// canceled when the run ended by Cancel or a refused approval.
	ended, canceled bool
	err             error

	done   chan struct{}
	once   sync.Once
	waited chan struct{}
	// endedByCtx: the stream ended only after the run's ctx was over.
	endedByCtx bool
}

// handshake runs the client's opening sequence, per the schema's order.
func (r *run) handshake(s agents.Session) error {
	if _, err := r.call(mInitialize, initializeParams{ClientInfo: clientInfo{Name: clientName, Version: clientVersion}}); err != nil {
		return err
	}
	if err := r.sendNotification(nInitialized, nil); err != nil {
		return err
	}
	method := mThreadStart
	if s.Resume != "" {
		method = mThreadResume
	}
	res, err := r.call(method, threadParams(s))
	if err != nil {
		return err
	}
	var tr threadResponse
	if err := json.Unmarshal(res, &tr); err != nil && !isNull(res) {
		return protocolError("%s result: %v", method, err)
	}
	r.mu.Lock()
	if tr.Thread.ID != "" {
		r.threadID = tr.Thread.ID
	} else if r.threadID == "" {
		r.threadID = s.Resume
	}
	id := r.threadID
	r.mu.Unlock()
	if id == "" {
		return protocolError("%s answered no thread id", method)
	}
	if _, err := r.call(mTurnStart, turnStartParams{ThreadID: id, Input: []userInput{{Type: "text", Text: s.Task}}}); err != nil {
		return err
	}
	return nil
}

// threadParams is thread/start or thread/resume's params.
func threadParams(s agents.Session) any {
	sandbox, approval := threadGates(s.Args)
	if s.Resume != "" {
		return threadResumeParams{ThreadID: s.Resume, CWD: s.Worktree, Sandbox: sandbox, ApprovalPolicy: approval}
	}
	return threadStartParams{CWD: s.Worktree, Sandbox: sandbox, ApprovalPolicy: approval}
}

// threadGates is what a delegate thread asks the vendor for: a worktree it
// may edit, and approvals only when the agent itself asks to leave the
// sandbox. Codex's own defaults are read-only and untrusted, which would
// put every edit the task is made of to the orchestrator as a permission
// request. A profile's `-c sandbox_mode=…` / `-c approval_policy=…` is the
// thread's value instead — the vendor takes the thread's value over the
// command line's, so the profile's is passed on rather than overridden;
// config.validate has already refused the two values that would switch the
// vendor's gates off (approval_policy=never, sandbox_mode=
// danger-full-access), so the orchestrator's approval stays the only one.
func threadGates(args []string) (sandbox, approval string) {
	sandbox, approval = "workspace-write", "on-request"
	for i := 0; i+1 < len(args); i++ {
		if args[i] != "-c" {
			continue
		}
		key, value, _ := strings.Cut(args[i+1], "=")
		switch key {
		case "sandbox_mode":
			sandbox = value
		case "approval_policy":
			approval = value
		}
		i++
	}
	return sandbox, approval
}

// call sends a request and waits for its response, ctx, or the end of the
// stream.
func (r *run) call(method string, params any) (json.RawMessage, error) {
	id := r.nextID.Add(1)
	ch := make(chan *rpcMessage, 1)
	r.mu.Lock()
	r.pending[id] = ch
	r.mu.Unlock()
	untrack := func() {
		r.mu.Lock()
		delete(r.pending, id)
		r.mu.Unlock()
	}
	if err := r.send(id, method, params); err != nil {
		untrack()
		return nil, err
	}
	select {
	case m := <-ch:
		untrack()
		if m.Error != nil {
			return nil, &callError{Method: method, Err: m.Error}
		}
		return m.Result, nil
	case <-r.ctx.Done():
		untrack()
		return nil, r.ctx.Err()
	case <-r.done:
		untrack()
		return nil, r.endErr()
	}
}

// send writes one request.
func (r *run) send(id int64, method string, params any) error {
	return r.enc.Encode(request{ID: id, Method: method, Params: params})
}

// sendNotification writes one notification.
func (r *run) sendNotification(method string, params any) error {
	return r.enc.Encode(notification{Method: method, Params: params})
}

// sendResponse answers a server request, echoing its id as it came.
func (r *run) sendResponse(id json.RawMessage, result any, rpcErr *rpcErr) error {
	var rawID any = id
	if len(id) > 0 && id[0] == '"' {
		var s string
		if json.Unmarshal(id, &s) == nil {
			rawID = s
		}
	}
	return r.enc.Encode(response{ID: rawID, Result: result, Error: rpcErr})
}

// readLines reads lines up to lineMax and hands each to handle; a longer
// line, a read error other than EOF, or EOF itself ends the run (EOF as
// ErrClosed unless the turn already ended). The read end is closed on the
// way out, so nothing the child left holding the write end blocks.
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
			r.end(fmt.Errorf("codex: read app server output: %w", err))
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

// dispatchLine parses one line and routes it; it answers false once the
// run has ended. A line that is not JSON fails the run.
func (r *run) dispatchLine(line []byte) bool {
	if len(bytes.TrimSpace(line)) == 0 {
		return r.running()
	}
	var m rpcMessage
	if err := json.Unmarshal(line, &m); err != nil {
		r.end(protocolError("a line is not a JSON-RPC message: %v", err))
		return false
	}
	switch {
	case len(m.ID) > 0 && m.Method == "":
		r.resolve(&m)
	case m.Method != "" && len(m.ID) > 0:
		r.serverRequest(&m)
	case m.Method != "":
		r.notify(&m)
	}
	return r.running()
}

// resolve hands a response to the call waiting for it.
func (r *run) resolve(m *rpcMessage) {
	var id int64
	if err := json.Unmarshal(m.ID, &id); err != nil {
		return
	}
	r.mu.Lock()
	ch := r.pending[id]
	delete(r.pending, id)
	r.mu.Unlock()
	if ch != nil {
		ch <- m
	}
}

// serverRequest routes a server-to-client request: the approval ones
// wait on the orchestrator in their own goroutine, so the stream keeps
// being read meanwhile; any other is refused at once with
// method-not-found, so the server is not left waiting and the refusal
// precedes whatever the server does next.
func (r *run) serverRequest(m *rpcMessage) {
	switch m.Method {
	case reqCommandApproval, reqFileChangeApproval, reqPermissionsRequest:
		go r.approval(m)
	default:
		_ = r.sendResponse(m.ID, nil, &rpcErr{Code: codeMethodNotFound, Message: "reeve does not support " + m.Method})
	}
}

// notify maps the notifications the adapter reads; unknown ones are ignored.
func (r *run) notify(m *rpcMessage) {
	params := m.Params
	switch m.Method {
	case nThreadStarted:
		var p threadStartedParams
		if json.Unmarshal(params, &p) == nil && p.Thread.ID != "" {
			r.mu.Lock()
			r.threadID = p.Thread.ID
			r.mu.Unlock()
		}
	case nItemStarted:
		var p itemParams
		if json.Unmarshal(params, &p) != nil {
			return
		}
		switch p.Item.Type {
		case itemCommandExecution:
			r.toolCall(p.Item)
		case itemFileChange:
			r.mu.Lock()
			r.changes[p.Item.ID] = changePaths(p.Item.Changes)
			r.mu.Unlock()
		}
	case nItemCompleted:
		var p itemParams
		if json.Unmarshal(params, &p) != nil {
			return
		}
		r.itemCompleted(p.Item)
	case nTokenUsage:
		var p tokenUsageParams
		if json.Unmarshal(params, &p) != nil {
			return
		}
		b := p.TokenUsage.Last
		if b == (tokenBreakdown{}) {
			b = p.TokenUsage.Total
		}
		r.mu.Lock()
		r.usage = wire.Usage{InputTokens: int(b.InputTokens), OutputTokens: int(b.OutputTokens)}
		r.mu.Unlock()
	case nError:
		var p errorParams
		if json.Unmarshal(params, &p) != nil {
			return
		}
		if p.Error.Message != "" {
			r.sink.Event(r.ctx, wire.EvLogLine, LogLinePayload{Text: truncate("error: " + p.Error.Message)})
		}
	case nTurnCompleted:
		var p turnParams
		if err := json.Unmarshal(params, &p); err != nil {
			r.end(protocolError("turn/completed params: %v", err))
			return
		}
		r.turnCompleted(p)
	}
}

// toolCall announces a command execution as a tool call, once per item.
func (r *run) toolCall(it item) {
	r.mu.Lock()
	fresh := !r.announced[it.ID]
	r.announced[it.ID] = true
	r.mu.Unlock()
	if fresh {
		r.sink.Event(r.ctx, wire.EvToolCall, ToolCallPayload{CallID: it.ID, Tool: toolShell, Input: truncate(it.Command)})
	}
}

// toolShell is the name the events give a command execution.
const toolShell = "shell"

// itemCompleted maps a finished item by its type.
func (r *run) itemCompleted(it item) {
	switch it.Type {
	case itemAgentMessage:
		r.mu.Lock()
		r.final = it.Text
		if it.Phase == phaseFinalAnswer {
			r.finalAnswer = it.Text
		}
		r.mu.Unlock()
		r.sink.Event(r.ctx, wire.EvAgentMessage, MessagePayload{Text: truncate(it.Text)})
	case itemCommandExecution:
		r.toolCall(it)
		out := strings.TrimRight(it.AggregatedOutput, "\n")
		if out != "" {
			out += "\n"
		}
		if it.ExitCode != nil {
			out += fmt.Sprintf("exit code: %d\n", *it.ExitCode)
		} else {
			out += "exit code: unknown\n"
		}
		isError := it.Status != statusCompleted || (it.ExitCode != nil && *it.ExitCode != 0)
		r.sink.Event(r.ctx, wire.EvToolResult, ToolResultPayload{CallID: it.ID, Tool: toolShell, Output: truncate(out), IsError: isError})
	case itemFileChange:
		if it.Status != statusCompleted {
			return // nothing was written
		}
		for _, c := range it.Changes {
			r.sink.Event(r.ctx, wire.EvFileEdit, FileEditPayload{Path: r.relative(c.Path), Kind: editKind(c.Kind.Type)})
		}
	}
}

// editKind maps PatchChangeKind.type to the file.edit kinds.
func editKind(t string) string {
	switch t {
	case "add":
		return "write"
	case "delete":
		return "delete"
	default:
		return "edit"
	}
}

// changePaths lists the paths of a file change item, for a title.
func changePaths(changes []fileUpdateChange) []string {
	var paths []string
	for _, c := range changes {
		paths = append(paths, c.Path)
	}
	return paths
}

// relative makes a vendor path relative to the worktree, with slashes.
// A path outside the worktree, or one the worktree cannot be related to,
// is left as it came.
func (r *run) relative(p string) string {
	for _, root := range []string{r.worktree, r.realWorktree} {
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

// turnCompleted ends the run with the turn's result, whatever the agent
// made of the task; a turn error is a log line, not a run error. The
// server has nothing more to do, so the process tree goes.
func (r *run) turnCompleted(p turnParams) {
	if p.Turn.Error != nil && p.Turn.Error.Message != "" {
		r.sink.Event(r.ctx, wire.EvLogLine, LogLinePayload{Text: truncate(fmt.Sprintf("turn %s: %s", p.Turn.Status, p.Turn.Error.Message))})
	}
	r.mu.Lock()
	if r.threadID == "" {
		r.threadID = p.ThreadID
	}
	message := r.finalAnswer
	if message == "" {
		message = r.final
	}
	if message == "" {
		// Items that never came as notifications.
		for _, it := range p.Turn.Items {
			if it.Type == itemAgentMessage {
				message = it.Text
			}
		}
	}
	r.result = agents.Result{SessionID: r.threadID, Message: truncate(message), Usage: r.usage}
	r.mu.Unlock()
	// The server is gone before the run is: nothing it still writes
	// (the answer to a request, the thread on disk) is lost to a kill.
	r.shutdown()
	if p.Turn.Status != "" && p.Turn.Status != statusCompleted {
		// The agent did not finish: the job fails, keeping what it made.
		r.end(&agents.TurnError{Agent: Adapter{}.Name(), Status: p.Turn.Status, Message: truncate(p.Turn.Error.Message)})
		return
	}
	r.end(nil)
}

// shutdownGrace is how long the server gets to exit on its own after EOF
// on stdin before it is killed with its tree.
const shutdownGrace = time.Second

// shutdown ends the process the way the server expects, by EOF on stdin,
// so it can flush the thread to disk and read the line it was sent;
// whatever is left after the grace period is killed with its tree.
func (r *run) shutdown() {
	_ = r.stdin.Close()
	select {
	case <-r.waited:
	case <-time.After(shutdownGrace):
		_ = r.kill()
	}
}

// approval turns a server request into RequestApproval and answers with
// the decision the orchestrator picked.
func (r *run) approval(m *rpcMessage) {
	req, respond, err := r.buildApproval(m)
	if err != nil {
		_ = r.sendResponse(m.ID, nil, &rpcErr{Code: codeMethodNotFound, Message: err.Error()})
		r.end(err)
		return
	}
	outcome, err := r.sink.RequestApproval(r.ctx, *req)
	if err != nil {
		// No answer came: refuse, and end the turn as canceled. The
		// refusal is the server's last line; the ctx watcher's shutdown
		// gives it the grace period to read it.
		_ = r.sendResponse(m.ID, respond(decisionCancel), nil)
		r.mu.Lock()
		r.canceled = true
		r.mu.Unlock()
		r.cancel()
		return
	}
	_ = r.sendResponse(m.ID, respond(decisionFor(outcome)), nil)
}

// buildApproval maps the vendor's request onto the ACP shape: the options
// carry the vendor's own decision ids and the subject is the raw params,
// so the orchestrator's answer returns as the same optionId. respond is
// the response for a decision.
func (r *run) buildApproval(m *rpcMessage) (*wire.ApprovalRequest, func(string) any, error) {
	req := &wire.ApprovalRequest{
		RequestID: requestID(m.ID),
		Subject:   m.Params,
		Options:   approvalOptions(),
	}
	decision := func(d string) any { return decisionResponse{Decision: d} }
	switch m.Method {
	case reqCommandApproval:
		var p commandApprovalParams
		if err := json.Unmarshal(m.Params, &p); err != nil {
			return nil, nil, protocolError("%s params: %v", m.Method, err)
		}
		req.Kind = kindCommand
		if p.Command != nil {
			req.Title = *p.Command
		}
		var desc []string
		if p.Cwd != nil {
			desc = append(desc, "Run in "+*p.Cwd)
		}
		if p.NetworkApprovalContext != nil {
			desc = append(desc, "network access to "+p.NetworkApprovalContext.Host)
		}
		if p.Reason != nil {
			desc = append(desc, *p.Reason)
		}
		req.Description = truncate(strings.Join(desc, "; "))
		return req, decision, nil
	case reqFileChangeApproval:
		var p fileChangeApprovalParams
		if err := json.Unmarshal(m.Params, &p); err != nil {
			return nil, nil, protocolError("%s params: %v", m.Method, err)
		}
		req.Kind = kindFileWrite
		r.mu.Lock()
		paths := slices.Clone(r.changes[p.ItemID])
		r.mu.Unlock()
		if p.GrantRoot != nil {
			paths = append(paths, "writes under "+*p.GrantRoot)
		}
		if len(paths) == 0 {
			paths = []string{"file changes"}
		}
		req.Title = truncate(strings.Join(paths, ", "))
		if p.Reason != nil {
			req.Description = *p.Reason
		}
		return req, decision, nil
	case reqPermissionsRequest:
		var p permissionApprovalParams
		if err := json.Unmarshal(m.Params, &p); err != nil {
			return nil, nil, protocolError("%s params: %v", m.Method, err)
		}
		req.Kind = kindFileWrite
		req.Title = "Additional permissions"
		if p.Permissions.Network != nil && p.Permissions.Network.Enabled != nil && *p.Permissions.Network.Enabled {
			req.Kind = kindEgress
			req.Title = "Network access"
		}
		req.Description = "In " + p.Cwd
		if p.Reason != nil && *p.Reason != "" {
			req.Description = strings.TrimSpace(*p.Reason + " " + req.Description)
		}
		// Granting answers with the permissions asked for; refusing with
		// an empty profile, which grants nothing.
		permissions := json.RawMessage("{}")
		var raw struct {
			Permissions json.RawMessage `json:"permissions"`
		}
		if json.Unmarshal(m.Params, &raw) == nil && len(raw.Permissions) > 0 {
			permissions = raw.Permissions
		}
		asked := permissions
		return req, func(d string) any {
			resp := permissionResponse{Permissions: asked, Scope: "turn"}
			switch d {
			case decisionAccept:
			case decisionAcceptForSession:
				resp.Scope = "session"
			default:
				resp.Permissions = json.RawMessage("{}")
			}
			return resp
		}, nil
	}
	return nil, nil, protocolError("%s is not an approval request", m.Method)
}

// approvalOptions is what every approval offers: the vendor's decisions
// as the option ids, with ACP kinds.
func approvalOptions() []wire.ApprovalOption {
	return []wire.ApprovalOption{
		{OptionID: decisionAccept, Name: "Allow once", Kind: wire.ApprovalKindAllowOnce},
		{OptionID: decisionAcceptForSession, Name: "Allow for this session", Kind: wire.ApprovalKindAllowAlways},
		{OptionID: decisionDecline, Name: "Reject", Kind: wire.ApprovalKindRejectOnce},
		{OptionID: decisionCancel, Name: "Reject and stop the turn", Kind: wire.ApprovalKindRejectOnce},
	}
}

// decisionFor maps the orchestrator's outcome back onto the vendor's
// decision. The vendor's own id wins; exec's spelling of the same kinds is
// accepted too. An outcome naming no offered option is never approval
// (PROTOCOL section 5): it declines, or cancels the turn when the request
// itself was cancelled.
func decisionFor(o wire.ApprovalOutcome) string {
	if o.Outcome != wire.ApprovalSelected {
		return decisionCancel
	}
	switch o.OptionID {
	case decisionAccept, "allow-once", "allow_once":
		return decisionAccept
	case decisionAcceptForSession, "allow-always", "allow_always":
		return decisionAcceptForSession
	case decisionCancel:
		return decisionCancel
	default:
		return decisionDecline
	}
}

// requestID is the request id as reeve spells it: the string itself, or
// the number's text.
func requestID(id json.RawMessage) string {
	var s string
	if json.Unmarshal(id, &s) == nil {
		return s
	}
	return string(id)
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

// endErr is the error the stream ended with, as a pending call sees it.
func (r *run) endErr() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	return ErrClosed
}

// Wait blocks until the turn ends, the ceiling ends it or Cancel is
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

func isNull(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || bytes.Equal(t, []byte("null"))
}
