# Reeve design

This document is the single source of truth while the project is pre-code. Every deviation either fixes a mistake in this document or gets reverted. When the code exists, its load-bearing parts fold into the README and this file goes away.

## 1. Problem

A tailnet (Tailscale, WireGuard, any overlay) makes a set of heterogeneous machines reachable. An orchestrating agent (Claude Code on a Mac, say) still cannot use them well:

- It does not know what each machine has (OS, toolchains, which coding agents are installed and logged in, GPU, load, whether a human is at the keyboard).
- It does not know what each machine's owner allows.
- The only universal primitive it has is a shell over SSH, which bypasses the layer that does know: the agent installed on that machine, with its own login, settings, rules files and approval policy.

The minimal unit of remote use is not a shell. It is an agent plus its environment knowledge plus its approval flow.

## 2. Goals and non-goals

Goals:

- Structured, live facts about every device, selectable by constraint.
- Two ways to run work on a device: a plain command, or a goal delegated to the device's own agent.
- Owner-defined policy enforced on the device, with approvals routed back to the human behind the orchestrator.
- Works with any orchestrator that speaks MCP; cross-vendor delegation (Claude to Codex, Codex to Claude).

Non-goals:

- An orchestration framework. Orchestrators already have subagents; reeve is the remote body.
- Cloud sandboxes. The machines are the user's own.
- A new wire protocol. MCP for tools, A2A task semantics for delegation, ACP where an agent already speaks it.
- A transport. The tailnet is the transport and the identity provider.

## 3. Core idea: knowledge lives where it executes

| Knowledge | Lives in | Form |
|---|---|---|
| Facts (what the machine has) | the device | card, produced by `probe`, versioned and signed |
| Procedures (how to work here) | the device's own agent | its rules files (AGENTS.md, CLAUDE.md), settings, MCP config |
| Constraints (what is not allowed) | the device's reeve daemon | policy, enforced, not advised |

The orchestrator routes on facts only. Once work is delegated, the remote agent carries its own procedures. Constraints are enforced by the daemon regardless of what any prompt says.

## 4. Concepts

- **Reeve**: the daemon on each device. Serves the card, enforces policy, runs exec, drives the local agent, moves files.
- **Card**: the machine record. Facts only, no free-text skill descriptions.
- **Orchestrator**: the agent that calls reeve (Claude Code, Codex, a script).
- **Mode A (exec)**: run a command on the target. The caller knows the environment.
- **Mode B (delegate)**: hand a goal to the agent on the target. The target's agent knows the environment.
- **Placement**: choosing a target from structured constraints over cards.
- **Job**: one exec or delegate run; has an id, an event stream, artifacts, a terminal state.
- **Approval**: a paused job waiting for a human decision; bound to the exact plan that was shown.

## 5. Scenarios

| # | Scenario | Mode |
|---|---|---|
| S1 | Claude Code on a Mac runs `dotnet test` on a Windows box | A |
| S2 | Claude Code on a Mac has Codex on the Windows box make the tests pass | B |
| S3 | The remote agent hits a permission; the human behind the orchestrator approves from the terminal or a phone | B |
| S4 | A human is heavily using the target; the job is refused or throttled | A/B |
| S5 | Pick the target by agent quota or load (which Codex subscription is idle) | placement |

## 6. Requirements

Priorities: P0 for the first runnable slice, P1 for the differentiating slice, P2 after.

### FR1 Card (P0)

- `probe` produces: os/arch/shell; CPU, memory, GPU; toolchains with versions (dotnet, node, go, docker, ...); installed agent runtimes with version and auth/quota state; load; human presence (HID idle, locked, foreground heavy job).
- The owner reviews and signs; the card is versioned. Probes refresh on a TTL. A card is never a static document.
- Served over tailnet HTTPS (Tailscale Serve); enumerable and mergeable into a fleet view.
- Fields are machine-readable and filterable. The card embeds in an A2A Agent Card extension or an OASF record.

### FR2 Placement (P1)

- `--where "os=windows && dotnet>=9 && !human_active"`. Several candidates resolve by load, quota, leases; an explicit target wins.
- The chosen target comes with a reason, and the reason is logged.

### FR3 Mode A: exec (P0)

- Runs a command on the target; returns exit code, stdout, stderr, duration; passes the policy gate first; supports timeout and cancel.
- Long commands run detached and return a job id that can be polled or streamed.
- File pull and push for inputs and artifacts (see FR8).

### FR4 Mode B: delegate (P1)

- Starts the named agent on the target in headless mode (Codex via app server; Claude via Agent SDK or ACP). The agent uses its own login, settings, MCP servers and rules files.
- Normalizes the agent's events: tool calls, file edits, approval requests, results. Resumes by session id.
- Returns artifacts, a diff, and usage (tokens, cost, context size).

### FR5 Policy and approval (P0 base, P1 routing)

- Per-node allowlist: repo roots, commands, working directories, durations, egress, resource ceilings.
- A headless approval request pauses the job and routes to the human behind the orchestrator; approved, it resumes. A blanket skip-permissions flag is never the fallback.
- An approval binds to the execution plan; approved parameters cannot change. Four gates: device pairing, command surface, node policy, exec approval.
- Human presence policy: refuse or throttle (CPU ceiling, no GPU or display contention).
- Audit log: identity, time, device, task, outcome.

### FR6 Identity (P0)

- The tailnet identity (mTLS via Tailscale Serve) is the principal; no hand-distributed tokens. The identity decides which callers may use which nodes and commands.

### FR7 Surfaces (P0 CLI, P1 MCP, P2 A2A)

- CLI: `probe`, `list`, `exec`, `run`, `cp`, `jobs`, `pending`.
- MCP server: `describe`, `place`, `exec`, `delegate`, `job.wait`, `approve`, `push`, `pull`.
- Mode B wire is A2A-compatible: delegate maps to a task; approval and clarification map to `input-required` and `auth-required`; outputs map to artifacts.

### FR8 Transfer (P1)

Three paths, chosen by payload:

| Payload | Path | Why |
|---|---|---|
| Git repo, including uncommitted changes | local HEAD plus dirty tree as a WIP commit, `git bundle`, materialized as a worktree on the target | Deltas not bytes; history and identity preserved; `.gitattributes` owns line endings |
| Non-git directory | tar + zstd, content-addressed chunks, into a staging directory | No rsync dependency on Windows; a second push sends only changed chunks |
| Very large files | the target fetches from the origin itself (`fetch` hint) | Pushing gigabytes through a relayed tailnet path is the wrong direction; `place` exposes direct vs relayed as a cost |

- Push lands only in `~/reeve/inbox/<job-id>/` or a worktree root, never at an arbitrary path. Cleanup by TTL.
- `push` returns a manifest first: files, bytes, secret-pattern hits (`.env`, `id_*`, `.npmrc` excluded by default). Transfer starts only after the manifest hash is confirmed.
- Directions: push (local to remote), pull (remote to local), remote to remote (P2), fetch (target pulls).
- Progress follows the job model: early return with a job id, progress notifications, resumable chunk list.
- tar preserves modes; on Windows targets the executable bit is ignored and paths map under `%USERPROFILE%\reeve\inbox\<job>`.
- Policy fields: `transfer.maxBytes`, `transfer.denyGlobs`, `transfer.secretScan` (default on), `transfer.writableRoots` (staging only by default).

### Non-functional

- One binary; macOS, Linux, Windows; zero cloud dependency; traffic inside the tailnet only.
- Least privilege by default: unknown platform or undeclared command is refused.
- Card lookup under 100 ms; exec start under 1 s on a direct tailnet path; every handoff carries a trace id.

## 7. Interaction

Four surfaces:

| Who | Form | Does |
|---|---|---|
| Orchestrator | MCP tools | calls with intent, receives structured results and events |
| Device owner (once per machine) | CLI: `probe`, `policy edit`, `serve`, `pending` | make the card, set policy, run the daemon, approve first-time callers |
| Approver (maybe on a phone) | the orchestrator's native permission prompt, or a tailnet-only page | allow or deny |
| Scripts and humans | CLI: `exec`, `run`, `jobs` | use it without an agent |

Walkthrough, mode B:

```
you:            make the api repo's tests pass on the Windows box
orchestrator:   place({where:"os=windows && dotnet>=9", repo:"api"})
                -> win11-pro, dotnet 9.0.3, codex logged in, human idle 20m
                delegate({target:"win11-pro", agent:"codex", repo:".", sync:"wip",
                          task:"run dotnet test and make it pass"})
                -> job j-8f2 (returns early; events by notification)
[event]         codex: dotnet test -> 3 failed
[event]         codex: edit src/Api/RateLimiter.cs
[event]         codex: approval requested: `dotnet tool restore` (egress)
orchestrator:   Codex on win11 wants network access to restore tools. Allow?
                [y] once  [a] this session  [n] deny        <- the host's own prompt
you:            y
                approve({job:"j-8f2", request:"q-3", decision:"allow-once"})
[event]         codex: 212/212 passed
                result: diff(+37/-12), TestResults/trx, 41k tokens, 6m12s
orchestrator:   done on win11. Pull the diff locally and open a PR, or push the branch from there?
```

Design rules:

1. `mode=auto`: a command goes to exec, a goal goes to delegate. The orchestrator can override.
2. Approvals render in the host agent's own permission UI. Reeve returns a structured `approval_required`; it never draws its own prompt inside the orchestrator.
3. Long jobs return early with a job id; progress arrives as notifications; `job.wait` blocks.
4. Clarifications take the same route as approvals.
5. Cards are trimmed per caller: an identity outside the owner's sees `busy` or `unavailable`, not toolchain details.
6. Pairing: the owner approves a new caller once, at command-surface granularity. No response within N minutes means deny.
7. P2: inject into a live interactive session on the target when a human is sitting there, so they answer in place.

## 8. Policy and approval model

Four gates, modeled on the OpenClaw node design:

1. Device pairing: can this caller reach this node at all.
2. Command surface: which commands (exec, delegate with which agents, transfer) the caller may use.
3. Node policy: allowlists over repos, commands, directories, durations, egress, resource ceilings; presence rules.
4. Exec approval: for a specific command or plan, is a human needed.

A plan is prepared before approval. Once approved, the stored plan is what runs; any caller edit to the command, cwd or session is rejected as an approval mismatch, not trusted. Unknown platforms get a conservative default that excludes exec entirely.

Approval routing: the adapter reports a permission request from the target agent; reeve pauses the job, returns `approval_required` with the request and the plan; the orchestrator's host UI shows it; `approve` resumes with the stored plan. Timeout denies.

Headless agents that cannot pause for permission (`claude -p` without flags waits forever on a prompt nothing can answer) must go through an adapter that surfaces the request (Agent SDK, ACP, app server). Reeve never "fixes" this with skip-permissions.

## 9. Architecture and seams

Components:

- `card` — probe, sign, version, serve; fleet merge.
- `place` — constraint evaluation over cards; leases on resources (gpu, display).
- `policy` — the four gates, plan binding, audit.
- `exec` — process runner, detached jobs, job store.
- `agents` — adapters that drive a local coding agent and normalize its event stream.
- `transfer` — bundle, chunked tar, fetch hints, manifest and secret scan.
- `mcp` — the MCP server surface; A2A-compatible task wire for delegate.

Seams (each pluggable interface and what a second driver changes):

| Seam | First driver | Second driver changes |
|---|---|---|
| AgentAdapter | Codex via app server (JSON-RPC over WebSocket), events normalized | a Claude adapter (Agent SDK or ACP) adds resume and approval semantics; a third agent adds only the adapter |
| Identity | Tailscale Serve (tailnet mTLS, caller identity from the peer) | a plain mTLS or SSH-certificate identity changes the principal extractor, nothing else |
| CardStore | local signed file plus an in-memory fleet cache with TTL | a shared store (git, a directory service) changes refresh and invalidation only |
| Policy | a declarative file, evaluated in-process | an external policy service changes the decision call; audit and plan binding stay |
| Executor | local process | a container or sandbox changes cwd and resource limits, not the job model |
| Transfer | bundle, chunked tar, fetch | a CAS or object store changes where chunks come from |

Wire compatibility:

| Reeve | A2A v1.0 | MCP |
|---|---|---|
| `describe` | Agent Card (card facts in an extension) | tool |
| `delegate` | `SendMessage` starting a Task | tool returning a job id |
| progress | `TaskStatusUpdateEvent` | progress notification |
| approval / clarification | `auth-required` / `input-required` | tool result `approval_required` |
| result | Artifact parts (text, file, data) | tool result |
| `exec` | not modeled | tool |

## 10. Failure model

- Stale card: labeled with its age; placement treats stale quotas and presence as unknown and says so.
- Target offline mid-job: job fails with the last event; a resumed session is possible when the adapter supports it.
- Approval timeout: deny; the job ends `rejected`, and the audit names the unanswered request.
- Adapter crash: job fails with the adapter's stderr tail; no partial success.
- Transfer interrupted: chunk list resumes; the manifest hash is verified before the job starts.
- Headless prompt hang: adapters run with a hard wall-clock ceiling in addition to their own permission handling.
- Card exposure: fields are trimmed by caller identity before serving.

## 11. Acceptance criteria

- AC1: three heterogeneous machines (macOS, Linux, Windows) produce three cards within a minute, including dotnet version and human presence.
- AC2: from Claude Code on the Mac, "run dotnet test on the Windows box" picks the right machine, returns an exit code, and never enters mode B.
- AC3: "make the tests pass on the Windows box" delegates to Codex there; an approval appears in the Mac terminal; approving continues; a diff and usage come back.
- AC4: a heavily used Windows target refuses or throttles the job and names the reason.
- AC5: a repo outside the allowlist is refused and audited.
- AC6: no cloud relay, no hand-distributed token.
- AC7: uncommitted local changes reach the target as a consistent worktree via `delegate(sync:"wip")` and come back as an applicable patch.
- AC8: a push containing `.env` excludes it and flags it in the manifest; including it requires explicit owner policy.
- AC9: a second push of the same directory moves fewer than 1.5x the changed bytes.

## 12. Landscape and reuse

| Layer | Project | Covers | Missing |
|---|---|---|---|
| Vendor | Codex app server, Remote SSH, handoff; `claude mcp serve`, Claude Agent SDK | the vendor's own agent on the user's own machine | only the vendor's client can drive it; `codex mcp-server` is removed, do not build on it |
| Device executor | OpenClaw nodes | pairing, command-surface approval, gateway policy, exec allowlist, approval-bound plans | open only to OpenClaw's gateway |
| Device executor | AI Commander | host agent, outbound relay, remote shell, detached jobs, file transfer | SaaS relay locked to the vendor host; no card, no policy |
| Device host | ahpd (AHP) | Claude, Codex, Copilot, pi under users, permissions, usage tracking, sandboxes, MCP client | single host; no placement |
| Device host | claude-bridge, claude-opp | tailnet daemon running `claude -p` with the worker's login, MCP tools | Claude to Claude only; no approval routing |
| Adapters | codex-mcp, claude-mcp-bridge, dsh-codex-delegate-mcp | headless CLI to MCP tool; policy pinning and verification from the agent's own record | stdio, same machine |
| Protocols | A2A 1.0, ACP, AHP, MCP, LangChain Agent Protocol | tasks, agent control, sessions, tools | none describes a machine; OASF dropped its `runtime` module in 0.7 |
| Governance | AGNTCY ADS, SLIM, agentgateway | catalog, transport, gateway policy and audit | built for cross-organization traffic; heavy for one tailnet |

Reuse: ahpd as the mode B host skeleton; OpenClaw's four gates as the approval design; Codex app server and ACP; the Claude Agent SDK; A2A task semantics; Tailscale Serve for identity and transport.

## 13. Risks

- Vendor absorption. Codex Remote SSH plus handoff and Microsoft AHP behind GitHub Copilot are the vendor-locked versions. If either opens a neutral surface, the middle layer shrinks to the card and cross-vendor routing. Those two are the bet.
- Approval routing depends on each agent's ability to pause. The Codex app server supports approvals natively; headless `claude -p` hangs without skip-permissions, so the Claude adapter must sit at the SDK or ACP level.
- Windows agent identity. An agent run from a service or a different session does not see the interactive user's login; the Codex desktop app deliberately uses the remote user's login shell. The daemon must run in the owner's session or impersonate it.
- Card privacy. Machine facts are visible to the tailnet; trimming by caller identity is mandatory, not optional.

## 14. Deferred

- A card schema of our own versus an A2A Agent Card extension URI: decide when the first adapter lands.
- Remote-to-remote transfer.
- Injection into a live interactive session on the target.
- Quota-aware placement beyond "logged in or not".
- Whether the card format is worth proposing upstream (OASF, A2A) once it has survived three machines.
