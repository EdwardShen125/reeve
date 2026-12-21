# Reeve design

This document is the single source of truth while the project is pre-code. Every deviation either fixes a mistake in this document or gets reverted. When the code exists, its load-bearing parts fold into the README and this file goes away.

## 1. Problem

A private network, whether a LAN, an overlay such as WireGuard, Tailscale, ZeroTier or Nebula, or a VPC subnet, makes a set of heterogeneous machines reachable. An orchestrating agent (Claude Code on a Mac, say) still cannot use them well:

- It does not know what each machine has (OS, toolchains, which coding agents are installed and logged in, GPU, load, whether a human is at the keyboard).
- It does not know what each machine's owner allows.
- The only universal primitive it has is a shell over SSH, which bypasses the layer that does know: the agent installed on that machine, with its own login, settings, rules files and approval policy.

The minimal unit of remote use is not a shell. It is an agent plus its environment knowledge plus its approval flow.

Vendors have solved the human-to-remote-agent direction (Codex Remote SSH, Claude's remote control, phone clients). The agent-to-device direction is open.

## 2. Goals and non-goals

Goals:

- Structured, live facts about every device, selectable by constraint.
- Two ways to run work on a device: a plain command, or a goal delegated to the device's own agent.
- Owner-defined policy enforced on the device, with approvals routed back to the human behind the orchestrator.
- Works with any orchestrator that speaks MCP; cross-vendor delegation (Claude to Codex, Codex to Claude).
- Works on any IP network that reaches the machine. Where the network carries identity, use it; where it does not, pair callers.
- Activation: an agent completes its first remote exec within five minutes of install, on any supported network.
- Model and endpoint changes on a machine, made from the orchestrator, verified by a live call, without editing the vendor's configuration files.
- Enough setup help that nobody visits a target to install or log into an agent: doctor findings with exact fixes, approved installs, device-code login routed back.

Non-goals:

- An orchestration framework. Orchestrators already have subagents; reeve is the remote body.
- Cloud sandboxes. The machines are the user's own.
- A new public wire protocol. MCP is the public interface; A2A task semantics for delegation; ACP's permission shape for approvals. The `reeve.*` RPC underneath is internal.
- A transport, an identity provider, or a network. The user's network is the transport. Tailscale is one network among several, not the network.
- Multi-target fan-out and streaming stdin. One job targets one machine; a pipeline across machines is the orchestrator's job.
- Editing vendor configuration files. Model and endpoint changes are runtime overrides applied when the agent starts (FR10).
- Model or cost routing. Which model is cheap enough for a task is the orchestrator's or a gateway's call; reeve answers which machine, which agent, which profile, allowed or not.
- Silent agent upgrades. An upgrade changes behavior under a running job; it goes through an approval.
- Holding vendor login tokens. OAuth logins stay with the vendor's own flow on the device; provider API keys the owner hands to reeve are a different thing and live in the target's keychain (FR10).
- An approval page or notification channel of reeve's own. Approvals reach the human through the orchestrator's existing UI, its phone app included; when the human may be away, the approval window is the lever.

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
- **Principal**: the caller's identity. Either the network supplies it, or reeve issued it at pairing.
- **Profile**: a named set of runtime overrides (model, endpoint, environment) that the daemon applies when it starts an agent. Stored by reeve, applied at spawn, never written into the vendor's files.

## 5. Scenarios

| # | Scenario | Mode |
|---|---|---|
| S1 | Claude Code on a Mac runs `dotnet test` on a Windows box | A |
| S2 | Claude Code on a Mac has Codex on the Windows box make the tests pass | B |
| S3 | The remote agent hits a permission; the human behind the orchestrator approves in the orchestrator's own prompt, from the terminal or its phone app | B |
| S4 | A human is heavily using the target; the job is refused or throttled | A/B |
| S5 | Pick the target by agent quota or load (which Codex subscription is idle) | placement |
| S6 | Two machines on a plain LAN, no overlay: pair once, then S1 | A |
| S7 | Codex is missing or logged out on the Windows box; the orchestrator installs it or starts its login with approval, without anyone visiting the machine | setup |
| S8 | Switch the Windows box's Codex to the company gateway profile from the Mac; a verify call confirms, the card updates, a failure rolls back | profile |

## 6. Requirements

Priorities: P0 for the first runnable slice, P1 for the differentiating slice, P2 after.

### FR1 Card (P0)

- `probe` produces: os/arch/shell; CPU, memory, GPU; toolchains with versions (dotnet, node, go, docker, ...); installed agent runtimes with version and auth/quota state; load; human presence (HID idle, locked, foreground heavy job); network link hint (direct, relayed or slow, unknown).
- The owner reviews and signs; the card is versioned. Probes refresh on a TTL. A card is never a static document.
- Served over HTTP on the network. TLS is optional when the overlay already encrypts; on a network marked untrusted, the daemon serves only TLS with built-in self-signed certificates.
- Discovery: a static list or mDNS (`_reeve._tcp`; no overlay's API is a dependency). Cards merge into a fleet view.
- Fields are machine-readable and filterable. A namespaced `capabilities[]` (`dev.reeve/cap/...`) is the general fact list; `toolchains` and `agents` are projections of it for the common coding case. The card embeds in an A2A Agent Card extension or an OASF record (field mapping in PROTOCOL.md section 13).

### FR2 Placement (P1)

- `--where "os=windows && dotnet>=9 && !human_active"` is CLI sugar; it compiles to a structured filter (`{all:[{field, op, value}], any:[...]}`) and only the structured form appears on the wire. Several candidates resolve by load, quota, link hint, leases; an explicit target wins.
- The chosen target comes with a reason, and the reason is logged.

### FR3 Mode A: exec (P0)

- Runs a command on the target; returns exit code, stdout, stderr, duration; passes the policy gate first; supports timeout and cancel.
- Long commands run detached and return a job id that can be polled or streamed.
- File pull and push for inputs and artifacts (see FR8).

### FR4 Mode B: delegate (P1)

- Starts the named agent on the target in headless mode: Codex via its app server over stdio; Claude via the `-p --output-format stream-json` CLI with `--permission-prompt-tool` routed to a reeve bridge, or ACP. The agent uses its own login, settings, MCP servers and rules files.
- Normalizes the agent's events: tool calls, file edits, approval requests, results. Resumes by session id.
- Returns three kinds of result by three channels: the summary on the job (state, diffstat, usage, the agent's final message, `sessionId` for follow-ups, `baseCommit` and `headCommit`); the process as events; bytes as artifacts with size and sha256, pulled and verified. The diff is against the WIP commit the orchestrator sent, untracked files included; the daemon commits the agent's changes on top so the branch is pushable from the target.

### FR5 Policy and approval (P0 base, P1 routing)

- Per-node allowlist: repo roots, commands, working directories, durations, egress, resource ceilings.
- A headless approval request pauses the job and routes to the human behind the orchestrator as a structured request with a subject and a list of options (ACP's `allow_once | allow_always | reject_once | reject_always`); the decision names one of the offered options, anything else is not an approval. A blanket skip-permissions flag is never the fallback.
- An approval binds to the execution plan; approved parameters cannot change. Four gates: pairing, command surface, node policy, exec approval.
- Human presence policy: refuse or throttle (CPU ceiling, no GPU or display contention).
- Audit log: principal, onBehalfOf (who the orchestrator acts for), time, device, task, outcome, as a hash-chained JSONL (`hash = sha256(JCS(row with prev))`); `reeve audit verify` fails on any edit, removal or reorder.

### FR6 Identity and pairing (P0)

The principal is resolved in this order; the first that answers wins:

1. **Network identity.** Tailscale: the daemon resolves the peer address with `tailscale whois` (or trusts Serve's identity headers). User-supplied mTLS: the client certificate.
2. **Reeve pairing.** No network identity: the caller introduces itself with a signed `pair.request` carrying its own keys and becomes a pending request; the owner approves it on the device (`reeve pending`) at command-surface granularity; the token is returned sealed to the caller's encryption key. Reeve issues no keys. Every later request is a bearer token plus an RFC 9421 signature, so a stolen token is useless without the node key. Nothing is copied by hand (PROTOCOL.md section 8.8).

Rules:

- No shared long-lived secret in a config file. Tokens live in the OS keychain; a leaked credential is revoked per caller.
- Plaintext HTTP only when the overlay encrypts or the owner has marked the network trusted; otherwise refused.
- The identity decides which cards, commands and nodes a caller may use. Cards follow the principal: trimmed without a pairing or a recognized network identity, full when paired, with `profile` and `endpoint` only for the owner. The owner principals are the local control socket, `owner.nodes`, `owner.logins`, and the login the daemon resolves for itself where the network carries identity.
- The daemon prints, at first start, the one registration line for the orchestrator. Registration goes through the local `reeve mcp` proxy (`claude mcp add reeve -- reeve mcp serve`): an MCP stdio server on one side, a reeve client on the other, which holds pairing credentials, computes manifests and moves bytes. A direct remote-HTTP MCP connection to a daemon works for everything except local push and pull. Onboarding is one printed command.

### FR7 Surfaces (P0 CLI, P1 MCP, P2 A2A)

- CLI: `probe`, `list`, `exec`, `run`, `cp`, `jobs`, `pending`, `revoke`; `doctor`, `setup`; `agent status | use | login`; `secret set` (reads stdin; the only path for secret values); `upgrade [--rollback]`; `audit verify`.
- MCP face, the public interface: `describe`, `place`, `exec`, `delegate`, `job_events`, `approve`, `push`, `pull`, `fetch`, `doctor`, `setup`, `profile_set`, `agent_configure`, `upgrade`, each with a declared JSON Schema and annotations; artifacts are exposed as MCP resources so a client without a local disk can read them. The `reeve.*` RPC underneath is internal (PROTOCOL.md section 1).
- Mode B wire is A2A-compatible: delegate maps to a task; approval and clarification map to `input-required` and `auth-required`; outputs map to artifacts.

### FR8 Transfer (P1)

Three paths, chosen by payload:

| Payload | Path | Why |
|---|---|---|
| Git repo, including uncommitted changes | local HEAD plus dirty tree as a WIP commit, `git bundle`, materialized as a worktree on the target | Deltas not bytes; history and identity preserved; `.gitattributes` owns line endings |
| Non-git directory | tar + zstd, content-addressed chunks, into a staging directory | No rsync dependency on Windows; a second push sends only changed chunks |
| Very large files | the target fetches from the origin itself (`fetch` hint) | Pushing gigabytes over a relayed or slow link is the wrong direction; the card's link hint feeds the choice |

- Push lands only in `~/reeve/inbox/<job-id>/` or a worktree root, never at an arbitrary path. Cleanup by TTL.
- Manifests are computed on the originating side by the local proxy, never on the target: a remote daemon cannot read the orchestrator's disk.
- `push` returns a manifest first: files, bytes, secret-pattern hits (`.env`, `id_*`, `.npmrc` excluded by default). Transfer starts only after the manifest hash is confirmed.
- Directions: push (local to remote), pull (remote to local), remote to remote (P2), fetch (target pulls).
- Progress follows the job model: early return with a job id, progress notifications, resumable chunk list.
- tar preserves modes; on Windows targets the executable bit is ignored and paths map under `%USERPROFILE%\reeve\inbox\<job>`.
- Policy fields: `transfer.maxBytes`, `transfer.denyGlobs`, `transfer.secretScan` (default on), `transfer.writableRoots` (staging only by default).

### FR9 Setup, doctor and login (P1 doctor and registration, P2 remote)

- `doctor` reads cards and reports findings with the exact fix: an agent missing, `auth: expired`, a profile whose endpoint fails, a network without TLS.
- `setup` on the orchestrator registers reeve into the Claude Code and Codex it finds, through their own CLIs. `setup --print` prints the commands to install reeve itself on another machine; there is no remote bootstrap before a daemon exists.
- `setup <target> --agent <name>` builds a plan of the vendor's official installer commands, verbatim, approval always required, run through the exec gates; the daemon re-probes and the card shows the result. Reeve hosts no binaries.
- `agent login <target> <agent>` runs the vendor's login as a detached job and routes the URL and code back as events; the human completes it from any device. The token lands in the vendor's own storage; reeve never reads it.

### FR10 Profiles: model and endpoint from the orchestrator (P2)

- A profile is a named set of runtime overrides kept by reeve on the target and applied at spawn: Codex `--config` arguments and `--profile`, Claude Code environment variables. The vendor's configuration files are never written.
- Three scopes: one job (`delegate({profile})`), one machine's default (`agent use`, a policy mutation with approval and audit), fleet (the orchestrator loops).
- Profiles name secrets, never contain them. Values live in the target's OS keychain through `reeve secret set`; never in cards, events, logs or tool arguments.
- A default switch is verified by one minimal model call; failure rolls back and reports the vendor's error text.
- `delegate.default` picks the agent when none is named; placement falls back to another profile when an agent's auth is expired.

### FR11 Self-update (P2)

- `reeve upgrade [--target] [--version]` resolves a release, shows a plan (version, asset, sha256, manifest signature) and, with approval always required, verifies, keeps `reeve.prev`, swaps, restarts and confirms with `hello`. Failure leaves the previous binary running; `--rollback` swaps back.
- The release manifest is signed with a key pinned in the binary; assets are hash-verified; HTTPS only. An orchestrator loops over targets to upgrade the fleet without visiting a machine.
- Reeve installs itself under its data root, `~/reeve/bin/reeve`, user-writable, so neither install nor update needs an administrator.

### Non-functional

- One binary; macOS, Linux, Windows; zero cloud dependency; traffic stays on the user's network.
- Time to first remote exec from an agent: under five minutes, including install, on any supported network.
- Least privilege by default: unknown platform, undeclared command, or unknown caller without an approved pairing is refused.
- Card lookup under 100 ms; exec start under 1 s on a direct link; every handoff carries a trace id.

## 7. Interaction

Four surfaces:

| Who | Form | Does |
|---|---|---|
| Orchestrator | MCP tools | calls with intent, receives structured results and events |
| Device owner (once per machine) | CLI: `probe`, `policy edit`, `serve`, `pending`, `doctor`, `setup`, `agent use` | make the card, set policy, run the daemon, approve first-time callers, keep agents installed, logged in and on the right profile |
| Approver | the orchestrator's own permission prompt; its phone app when the human is away | allow or deny |
| Scripts and humans | CLI: `exec`, `run`, `jobs` | use it without an agent |

Walkthrough, mode B:

```
you:            make the api repo's tests pass on the Windows box
orchestrator:   place({filter:{all:[{field:"os",op:"eq",value:"windows"},
                                   {field:"capabilities.dev.reeve/cap/toolchain.dotnet.version",op:"ge",value:"9"}]}})
                (--where "os=windows && dotnet>=9" is CLI sugar for this; the DSL never goes on the wire)
                -> win11-pro, dotnet 9.0.3, codex logged in, human idle 20m
                delegate({target:"win11-pro", agent:"codex", repo:".", sync:"wip",
                          task:"run dotnet test and make it pass"})
                -> job j-8f2 (returns early; events by notification)
[event]         codex: dotnet test -> 3 failed
[event]         codex: edit src/Api/RateLimiter.cs
[event]         codex: approval requested: `dotnet tool restore` (egress)
orchestrator:   Codex on win11 wants network access to restore tools. Allow?
                [y] once  [a] this job      [n] deny        <- the host's own prompt
you:            y
                approve({jobId:"j-8f2", requestId:"q-3", outcome:{outcome:"selected", optionId:"allow-once"}})
[event]         codex: 212/212 passed
                result: diff(+37/-12), TestResults/trx, 41k tokens, 6m12s
orchestrator:   done on win11. Pull the diff locally and open a PR, or push the branch from there?
```

Design rules:

1. `mode=auto`: a command goes to exec, a goal goes to delegate. The orchestrator can override.
2. Approvals render in the host agent's own permission UI. Reeve returns a structured `approval_required`; it never draws its own prompt inside the orchestrator.
3. Long jobs return early with a job id; progress arrives as notifications; `job_events` with `waitMs` blocks.
4. Clarifications take the same route as approvals.
5. Cards follow the principal: no pairing and no recognized network identity sees `busy` or `unavailable`, not toolchain details; a paired caller sees the full card; profiles and endpoints only for the owner.
6. Pairing: the owner approves a new caller once, at command-surface granularity. No response within N minutes means deny.
7. Onboarding is one printed command. `reeve serve` prints the registration line for the orchestrator; nothing else is typed by hand.
8. P2: inject into a live interactive session on the target when a human is sitting there, so they answer in place.

## 8. Policy and approval model

Four gates, modeled on the OpenClaw node design:

1. Pairing: is this principal known (network identity recognized, or reeve-issued credential approved) and allowed to reach this node.
2. Command surface: which commands (exec, delegate with which agents, transfer) the caller may use.
3. Node policy: allowlists over repos, commands, directories, durations, egress, resource ceilings; presence rules.
4. Exec approval: for a specific command or plan, is a human needed.

A plan is prepared before approval. Once approved, the stored plan is what runs; any caller edit to the command, cwd or session is rejected as an approval mismatch, not trusted. Unknown platforms get a conservative default that excludes exec entirely.

Approval routing: the adapter reports a permission request from the target agent; reeve pauses the job, returns `approval_required` with the request (ACP-shaped: a subject and `options[]`) and the plan; the orchestrator's host UI shows it; `approve` names one of the offered options and resumes with the stored plan. An option that was not offered is rejected as `approval_outcome_invalid`, never read as approval. Timeout denies. The approval window (`approvalWindowSec`, 10 minutes by default) is the lever when the human may be away: raise it rather than build another channel.

Headless agents that cannot pause for permission (`claude -p` without a prompt tool denies what it cannot ask about, and older versions waited forever) must go through an adapter that surfaces the request (Claude's `--permission-prompt-tool` on a reeve bridge, ACP, the Codex app server). Reeve never "fixes" this with skip-permissions.

## 9. Architecture and seams

Components:

- `card` — probe, sign, version, serve; fleet merge.
- `place` — constraint evaluation over cards; leases on resources (gpu, display).
- `policy` — the four gates, plan binding, audit.
- `identity` — principal resolution and pairing.
- `exec` — process runner, detached jobs, job store.
- `agents` — adapters that drive a local coding agent and normalize its event stream.
- `transfer` — bundle, chunked tar, fetch hints, manifest and secret scan.
- `mcp` — the MCP server surface; A2A-compatible task wire for delegate.

Seams (each pluggable interface and what a second driver changes):

| Seam | First driver | Second driver changes |
|---|---|---|
| Network identity | Tailscale: `tailscale whois` on the peer address | mTLS: the principal extractor reads the client certificate; nothing above it moves |
| Pairing | reeve-issued ed25519 keys approved on the device | an external identity (SSH certificates, an IdP) replaces issuance; the approval flow stays |
| Discovery | static list in config | mDNS changes how hosts are found; cards and placement do not move |
| Transport | JSON-RPC 2.0 over HTTP (plain or TLS), SSE for the event stream, binary chunk endpoints; [PROTOCOL.md](PROTOCOL.md) is normative | WebSocket or QUIC changes framing only |
| MCP face | standard MCP on the same endpoint; tasks extension and MRTR for approvals, `approve` tool as the fallback | a client without MRTR or tasks uses the fallback paths only |
| AgentAdapter | Codex via app server over stdio JSONL, events normalized | a Claude adapter (CLI `stream-json` plus `--permission-prompt-tool`, or ACP) adds resume and approval semantics; a third agent adds only the adapter |
| CardStore | local signed file plus an in-memory fleet cache with TTL | a shared store (git, a directory service) changes refresh and invalidation only |
| Policy | a declarative file, evaluated in-process | an external policy service changes the decision call; audit and plan binding stay |
| Executor | local process | a container or sandbox changes cwd and resource limits, not the job model |
| Transfer | bundle, chunked tar, fetch | a CAS or object store changes where chunks come from |

Process model, package layout, dependencies, state on disk and build order: [ARCHITECTURE.md](ARCHITECTURE.md).

Wire compatibility (summary; [PROTOCOL.md](PROTOCOL.md) is normative for the wire):

| Reeve | A2A v1.0 | MCP |
|---|---|---|
| `describe` | Agent Card (card facts in an extension) | tool |
| `delegate` | `SendMessage` starting a Task | tool returning a job id |
| progress | `TaskStatusUpdateEvent` | progress notification |
| approval / clarification | `auth-required` / `input-required` | tool result `approval_required` |
| result | Artifact parts (text, file, data) | tool result; `resources/read` for a client with no local disk |
| `exec` | not modeled | tool |

## 10. Failure model

- Stale card: labeled with its age; placement treats stale quotas, presence and link hints as unknown and says so.
- Target offline mid-job: job fails with the last event; a resumed session is possible when the adapter supports it.
- Identity resolution unavailable (the `tailscale` binary missing on a node that claimed Tailscale): the caller falls through to pairing; never to allow.
- Plaintext on an untrusted network: refused at startup with the reason.
- Approval timeout: deny; the job ends `rejected`, and the audit names the unanswered request.
- Approval decision naming an option that was not offered: `-32010 approval_outcome_invalid`; the job does not move.
- Adapter crash: job fails with the adapter's stderr tail; no partial success.
- Transfer interrupted: chunk list resumes; the manifest hash is verified before the job starts.
- Headless prompt hang: adapters run with a hard wall-clock ceiling in addition to their own permission handling.
- Card exposure: fields are trimmed by principal before serving.
- Profile verify fails after a switch: rolled back to the previous profile; the vendor's error text is on the job and the card keeps the old profile.
- Finalizing fails after the agent finished: the job is `failed`, but the agent's message, usage and the artifacts already written stay on the job.
- Upgrade fails: the previous binary keeps running, the job is `upgrade_failed` with the verification error, the audit names the version.
- Audit verification: `reeve audit verify` reports the first line whose hash does not chain.

## 11. Acceptance criteria

- AC1: three heterogeneous machines (macOS, Linux, Windows) produce three cards within a minute, including dotnet version and human presence.
- AC2: from Claude Code on the Mac, "run dotnet test on the Windows box" picks the right machine, returns an exit code, and never enters mode B.
- AC3: "make the tests pass on the Windows box" delegates to Codex there; an approval appears in the Mac terminal; approving continues; a diff and usage come back.
- AC4: a heavily used Windows target refuses or throttles the job and names the reason.
- AC5: a repo outside the allowlist is refused and audited.
- AC6: no cloud relay; identity comes from the network or a one-time pairing; no shared long-lived secret copied by hand.
- AC7: uncommitted local changes reach the target as a consistent worktree via `delegate(sync:"wip")` and come back as an applicable patch.
- AC8: a push containing `.env` excludes it and flags it in the manifest; including it requires explicit owner policy.
- AC9: a second push of the same directory moves fewer than 1.5x the changed bytes.
- AC10: two machines on a plain LAN with no overlay pair once and complete an exec, the whole path under five minutes from install.
- AC11: the same two machines behind Tailscale need no pairing step at all; the tailnet identity is the principal.
- AC12: an approval decision naming an option that was not offered is rejected with `approval_outcome_invalid`, and the job does not proceed.
- AC13: a client with no local disk reads a job artifact through MCP `resources/read`: inline up to 1 MiB, a signed chunk link beyond.
- AC14: the `--where` string never appears on the wire; a captured `place` request carries a structured filter.
- AC15: `doctor` on a machine without Codex names the exact install command; `setup` with approval installs it, re-probes, and the card shows `agent.codex` `ok`.
- AC16: `agent_configure` to a gateway profile with a wrong `base_url` fails the verify call, rolls back, and leaves the card on the previous profile; with a correct one the card shows the new profile and `delegate` uses it.
- AC17: a secret set with `reeve secret set` appears in no card, event, log line, audit row or tool argument, and is present in the spawned agent's environment.
- AC18: a client that only calls `job_events` receives, at the terminal state, the job with `usage`, `artifacts` and `result`.
- AC19: editing one line of the audit log makes `reeve audit verify` fail and name the line.
- AC20: two nodes upgrade from the orchestrator with one approval each; a manifest with a bad signature is refused on both and both keep running; `--rollback` restores the previous version.
- AC21: a caller without network identity pairs by signed request, receives a sealed token, and is refused with `principal_unknown` when it replays a nonce or presents the token without its key.
- AC22: between two machines that match a filter, `place` picks the lower-load one and says so in the reason.

## 12. Landscape and reuse

| Layer | Project | Covers | Missing |
|---|---|---|---|
| Vendor | Codex app server, Remote SSH, handoff; `claude mcp serve`, Claude Agent SDK | the vendor's own agent on the user's own machine, for the vendor's clients | only the vendor's client can drive it; `codex mcp-server` is removed, do not build on it |
| Network | Tailscale (SSH, Serve, Aperture, Border0), WireGuard, ZeroTier, Nebula | reachability, some with identity | nothing above the network: no card, no policy for agents |
| Device executor | OpenClaw nodes | pairing, command-surface approval, gateway policy, exec allowlist, approval-bound plans | open only to OpenClaw's gateway |
| Device executor | AI Commander | host agent, outbound relay, remote shell, detached jobs, file transfer | SaaS relay locked to the vendor host; no card, no policy |
| Device host | ahpd (AHP) | Claude, Codex, Copilot, pi under users, permissions, usage tracking, sandboxes, MCP client | single host; no placement |
| Device host | claude-bridge, claude-opp | tailnet daemon running `claude -p` with the worker's login, MCP tools | Claude to Claude only; no approval routing; Tailscale-bound |
| Adapters | codex-mcp, claude-mcp-bridge, dsh-codex-delegate-mcp | headless CLI to MCP tool; policy pinning and verification from the agent's own record | stdio, same machine |
| Protocols | A2A 1.0, ACP, AHP, MCP, LangChain Agent Protocol | tasks, agent control, sessions, tools | none describes a machine; OASF dropped its `runtime` module in 0.7 |
| Governance | AGNTCY ADS, SLIM, agentgateway | catalog, transport, gateway policy and audit | built for cross-organization traffic; heavy for one network |

Reuse: ahpd as the mode B host skeleton; OpenClaw's four gates as the approval design; Codex app server and ACP; Claude Code's `--permission-prompt-tool` bridge (the CLI route to the Agent SDK's `canUseTool` semantics); A2A task semantics; the `tailscale` local API for identity on Tailscale, mDNS for LAN discovery.

## 13. Risks

- Vendor absorption. Codex Remote SSH plus handoff and Microsoft AHP behind GitHub Copilot are the vendor-locked versions of human-to-remote. If either opens an agent-to-device surface, the middle layer shrinks to the card and cross-vendor routing. Those two are the bet.
- Adapter churn. `codex mcp-server` existed and was removed within months; app server protocols change. Adapters are isolated behind one interface for this reason.
- Config surface churn. Override flags and environment names change weekly (Codex `--config` and `--profile`, Claude Code `ANTHROPIC_*`); profiles are opaque per-vendor maps pinned by fixtures per validated version, and every switch is verified by a live call with rollback.
- Update channel. A self-updating remote-exec daemon is a supply-chain crown jewel: release manifests signed with a key pinned in the binary, assets hash-verified, rollback kept, approval always.
- Weaker identity without an overlay. On a plain LAN, traffic is sniffable and there is no peer identity; reeve must refuse plaintext unless the owner marks the network trusted, and pairing credentials must be device-bound and revocable.
- Security incident. A remote-exec daemon is a botnet primitive. The pairing is the gate and the owner's policy is the fence (the shipped policy asks for nothing on a node whose owner paired it; `execApproval`, `egress` and the lists are what an owner writes), manifest-first transfer, a published threat model.
- Approval routing depends on each agent's ability to pause. The Codex app server supports approvals natively; headless `claude -p` hangs without skip-permissions, so the Claude adapter must sit at the SDK or ACP level.
- Windows agent identity. An agent run from a service or a different session does not see the interactive user's login; the Codex desktop app deliberately uses the remote user's login shell. The daemon must run in the owner's session or impersonate it.
- Card privacy. Machine facts are visible to the network; trimming by principal is mandatory, not optional.
- Thin moat. No structural defensibility; the assets are being first on agent-to-device, the card format, and the community.

## 14. Product priorities

- Lead with exec on another machine: it happens every pull request. Delegate is the differentiator; cross-vendor is the consequence, not the pitch.
- The first deliverable is a demo: an agent running a job on another machine within five minutes of install.
- Cross-vendor share of delegated jobs is a thesis test, not a headline. Under 10 percent after a public demo means the cross-vendor thesis is wrong and delegate drops behind team features.
- Team features (shared machines where the owner is not the orchestrator, audit, quotas) are where payment lives; they come after solo activation works.

## 15. Deferred

- The card extension URI and domain. `https://reeve.dev/ext/card/v1` is a placeholder; it must be fixed before an external consumer reads it.
- Signed per-principal card projections (today: unsigned trimmed cards).
- SSH certificate identities; Headscale and Nebula specifics; mDNS across subnets.
- Remote-to-remote transfer.
- Injection into a live interactive session on the target.
- Quota-aware placement beyond "logged in or not".
- Whether the card format is worth proposing upstream (OASF, A2A) once it has survived three machines.
- Fleet-wide fan-out of `agent_configure`; Codex app-server per-thread configuration overrides (fallback: start it with `--config`); a blocking `waitSec` on `delegate`.
- Anchoring the audit head off the machine.
