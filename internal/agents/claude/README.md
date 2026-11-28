# The Claude Code adapter, and what was verified where

This package drives `claude -p` (Claude Code 2.1.296) headless, as
ARCHITECTURE section 5 spells it, and maps its stream onto the agents.Sink.
Two sources pin the vendor facts: the CLI's own `--help` text (testdata/help.txt,
captured read-only; no prompt was ever sent, no quota spent) and the string
table and bundle text of the installed binary
(`~/.local/share/claude/versions/2.1.296`, read with `strings`). Everything
below says which. What could not be verified offline is listed last; the
fixtures in testdata/ encode the shapes the stub replays, not a recording.

## The command line (verified: `--help`, the binary)

- `claude -p <task> --output-format stream-json --verbose --mcp-config <file> --permission-prompt-tool mcp__reeve__approve`, `--resume <session id>` for a follow-up.
- `-p, --print` "Print response and exit"; `--output-format` choices `text | json | stream-json` ("only works with --print").
- `stream-json` **requires** `--verbose`: the CLI prints `Error: When using --print, --output-format=stream-json requires --verbose` and exits 1 otherwise (string in the binary, checked in the stub too).
- `--mcp-config <configs...>` "Load MCP servers from JSON files or strings". The file is `{mcpServers:{<name>:{type:"stdio"?,command,args?,env?}}}` (the zod schema of a stdio server in the binary: `type: "stdio" (optional), command: string, args?: string[], env?: Record<string,string>`).
- `--permission-prompt-tool <tool>` is **hidden from `--help`** (`.hideHelp()` on the option) but exists: its help string is "MCP tool to use for permission prompts (only works with --print)", and `--permission-prompts <target>` (default `host`) documents it: `"host" (the SDK host or --permission-prompt-tool)`. A tool the CLI cannot find fails the run with `Error: MCP tool <x> (passed via --permission-prompt-tool) not found. Available MCP tools: ...`.
- `-r, --resume [value]` "Resume a conversation by session ID".
- Never used, by THREAT_MODEL and ARCHITECTURE: `--dangerously-skip-permissions`, `--allow-dangerously-skip-permissions`, `--bare` ("Minimal mode: skip hooks ... Anthropic auth is strictly ANTHROPIC_API_KEY"), `--strict-mcp-config`, and `--permission-mode bypassPermissions`. `Adapter.Start` refuses any `Session.Args` carrying them (or `--permission-prompt-tool`, `--permission-prompts`, `--permission-mode`, `--output-format`, `-p`, `--resume`), so a profile cannot undo the contract either.

## stream-json, one JSON object per line (verified: zod schemas and the producers in the binary)

- `{type:"system", subtype:"init", cwd, session_id, tools[], mcp_servers:[{name,status,source?}], model, permissionMode, slash_commands[], apiKeySource, betas?, claude_code_version, output_style, plugins?, ..., uuid}`. The adapter reads `session_id` from it.
- `{type:"assistant", message:{role:"assistant", model, content:[blocks], stop_reason, usage}, parent_tool_use_id, session_id, uuid, ...}`. Blocks the adapter maps: `{type:"text", text}` → `agent.message`; `{type:"tool_use", id, name, input}` → `tool.call` (input compacted to one line). `thinking` blocks are ignored.
- `{type:"user", message:{role:"user", content:[blocks] | string}, parent_tool_use_id, session_id, uuid, tool_use_result?}`. A `{type:"tool_result", tool_use_id, content: string | [blocks], is_error?}` block → `tool.result` (content flattened to text; `is_error` kept). A `user` line whose content is a string is the prompt's echo and is ignored.
- `{type:"result", subtype, duration_ms, duration_api_ms, is_error, num_turns, result, stop_reason, total_cost_usd, usage, modelUsage, permission_denials, errors?, ..., uuid, session_id}` is the last line. `subtype` is `success | error_during_execution | error_max_turns | error_max_budget_usd | error_max_structured_output_retries`; the error variants carry `errors: string[]` and `is_error: true`. `usage` is `{input_tokens, output_tokens, cache_creation_input_tokens, cache_read_input_tokens, ...}`.
- Mapping: `success` → `Result{SessionID, Message: result (or the last assistant text), Usage{InputTokens, OutputTokens, CostUSD: total_cost_usd}}`; any other subtype or `is_error` → `TurnError{Status: subtype, Message: result or errors joined}` with the same Result beside it. EOF before a `result` line is `ErrClosed`; a line that is not JSON is `ErrProtocol`.
- `file.edit` is emitted from the `tool_result` of a `Write`/`Edit`/`MultiEdit`/`NotebookEdit` call whose `is_error` is false, with the `file_path` of the recorded `tool_use` made relative to the worktree (`write` for Write, `edit` for the others): a refused write is not an edit.

## The permission prompt wire (verified: the code at the string "the configured --permission-prompt-tool (a tool_name+input wire)")

The CLI calls the tool as `arguments: {tool_name, input, tool_use_id}` (input is the call's input, or an updated one). The tool's result must have `content[0]` be `{type:"text", text:"<json>"}`, else: `Permission prompt tool returned an invalid result. Expected a single text block param with type="text" and a string text value.` The text is `PermissionResult`:

- allow: `{behavior:"allow", updatedInput?: object, updatedPermissions?, toolUseID?, decisionClassification?}`
- deny: `{behavior:"deny", message: string, interrupt?: bool, toolUseID?, decisionClassification?}`

and the CLI's own error text for a bad one: `Expected {behavior: 'allow', updatedInput?: object} or {behavior: 'deny', message: string}.` Anything schema-invalid is a deny (`The permission prompt tool returned an invalid permission result.`), so the bridge answers every failure as an error result (`isError: true`), which never allows.

The adapter offers `allow` (allow_once), `allow-always` (allow_always, remembered by the daemon for the job), `deny` (reject_once); only a selected allow option (by id or the ACP kind's spelling) is an allow. A `RequestApproval` that returns an error is denied with the reason and the run ends canceled, as the Codex adapter does.

## Auth status (verified on this machine, read-only)

`claude auth status --json` prints `{loggedIn, authMethod, apiProvider, analyticsDisabled, projectsDirectory, configDirectory}` and **exits 0 whether or not it is logged in**; `Detect` reads `loggedIn`. An older CLI without `auth status` leaves Auth unknown with the error as the detail. `claude --version` prints `2.1.296 (Claude Code)`; the pinned range is `>= 2.1.0, < 2.2.0`.

## The bridge and the socket

`mcp.json` names this daemon's executable (`os.Executable()`) with `bridge serve --socket <path> --token <token>`; `ServeBridge` is that loop (an MCP stdio server built on the official Go SDK, as ARCHITECTURE's table asks). The adapter listens under a temp dir it owns (0700; the unix socket 0600, checked with `control.Owner`) or, on Windows, a named pipe `\\.\pipe\reeve-bridge-<sid>-<tag>` with the control endpoint's ACL. Each approve call is one connection carrying `{token, tool_name, tool_use_id, input}` as one JSON line; a wrong token, a peer that is not the owner or a malformed line gets no answer (logged without the token), and the bridge refuses. The token is 32 random bytes as hex, passed on the bridge's command line as the contract spells it, so it is visible to the same user's `ps` for the life of the run; the directory and pipe ACLs are the first barrier, the token the second. Everything under the temp dir is removed when the run is reaped.

## Not verifiable offline (assumed, encoded in the stub fixtures)

- That a live CLI emits the lines exactly in these shapes, in this order, for a real turn: no recording exists (none was made on purpose).
- What the CLI does after a deny: that it continues the turn and ends with a `success` result line whose `permission_denials` names the tool (the fixtures play it that way), and that the text of the refusal it hands the model is the string in the fixtures.
- The semantics of `interrupt` on a deny result (present in the schema, not read in the plain-text code), so the adapter never sets it; a cancelled request denies like a rejection and the daemon decides what the job does.
- Whether `claude -p <task>` with stdin at EOF reads nothing else; the stub never reads stdin.
- Windows: the named-pipe path compiles and vets for GOOS=windows but was not executed (no Windows runner here); the job-object kill path is the Codex adapter's, which CI exercises in its exec step.
- `agents.Session` carries no plan id, so `ApprovalRequest.PlanID` is left for the daemon to fill, as the Codex adapter leaves it.
