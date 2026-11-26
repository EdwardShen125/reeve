# Reeve protocol

Status: normative for the wire. [DESIGN.md](DESIGN.md) owns the requirements; this document owns the bytes. Where the two disagree, DESIGN.md wins and this file gets fixed.

Protocol version: `1`.

## 0. Principles

1. **One endpoint, three faces.** JSON-RPC 2.0 over HTTP. Native `reeve.*` methods serve the CLI, peer daemons and SDKs; the MCP face serves orchestrators that only speak MCP (Claude Code, Codex); the A2A face is deferred (section 11). No new transport.
2. **Stateless core.** Every request carries its own handle (`jobId`, `planId`, `txId`). There are no sessions. This matches the MCP 2026-07-28 direction (no `Mcp-Session-Id`; state is a server-minted handle).
3. **A2A vocabulary, MCP plumbing.** Task, TaskState, Message, Part and Artifact reuse the A2A v1.0 data model; method names and streaming follow MCP.
4. **Approvals bind to a plan.** `prepare` produces a plan hash; `run` consumes it. What gets approved is the hash, not the intent.
5. **Bytes leave the RPC.** The RPC carries manifests and URLs; chunks move over dedicated binary endpoints.

## 1. Layers and endpoints

```
+------------------------------------------------------------------+
| faces   MCP tools ---+            A2A SendMessage ---+ (P2)     |
|         native reeve.* +-- CLI / peer daemon / SDK  +-> same    |
|                                                        methods   |
+------------------------------------------------------------------+
| objects Card . Plan . Job . Event . Approval . Manifest          |
|         (A2A Task / Message / Part / Artifact compatible)        |
+------------------------------------------------------------------+
| envelope JSON-RPC 2.0 + _meta{trace, deadline} + Idempotency-Key |
+------------------------------------------------------------------+
| transport HTTP (TLS, or plaintext on a trusted overlay)         |
|   POST /v1/rpc           GET /v1/events?job=...  (SSE, resumable)|
|   GET  /v1/card          PUT/GET /v1/transfer/{tx}/chunk/{n}     |
+------------------------------------------------------------------+
```

| Endpoint | Purpose | Auth |
|---|---|---|
| `POST /v1/rpc` | all JSON-RPC methods (native and MCP) | principal |
| `GET /v1/card` | this node's card, no RPC wrapper | none for a trimmed card; principal for the full signed card |
| `GET /v1/events?job=` | SSE event stream for one job | principal with access to the job |
| `PUT /v1/transfer/{tx}/chunk/{n}` | upload one chunk | principal with the transfer open |
| `GET /v1/transfer/{tx}/chunk/{n}?exp=&sig=` | download one chunk | HMAC in the query string |
| `GET /.well-known/reeve.json` | node id, protocol version, server version, endpoints | none |

## 2. Transport and security

- HTTP/1.1 or HTTP/2. TLS when the network does not already encrypt. Plaintext is refused at startup unless the overlay encrypts or the owner marked the network trusted (DESIGN FR6).
- **Principal.** Resolved in order: network identity (Tailscale `tailscale whois` on the peer address; user mTLS client certificate), then a reeve pairing credential. The credential is presented as `Authorization: Bearer <secret>`; it is device-bound and revocable. A connection with neither is `principal_unknown`. Resolution never falls through to allow.
- Every request carries `traceparent` (W3C Trace Context). The daemon stamps the trace id on every event and audit row.
- `Reeve-Protocol-Version: 1` on every request. A server MUST reject an unsupported major version with reason `unsupported_version`. Minor revisions only add optional fields; clients MUST ignore unknown fields and servers MUST accept them.
- Request signing (HTTP Message Signatures, RFC 9421) is deferred; see section 16.

## 3. Envelope

```
POST /v1/rpc
Reeve-Protocol-Version: 1
Authorization: Bearer <pairing secret>        (absent when the network supplies identity)
Idempotency-Key: 7f3c...                       (mutating methods only)
traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01
Content-Type: application/json

{"jsonrpc":"2.0","id":1,"method":"reeve.delegate",
 "params":{"target":"win11-pro","agent":"codex","repo":".","sync":"wip",
           "task":"run dotnet test and make it pass",
           "_meta":{"deadline":"2026-11-27T10:00:00Z"}}}

{"jsonrpc":"2.0","id":1,"result":{"jobId":"j-8f2","state":"working","phase":"syncing",
  "eventsCursor":"0","stream":"/v1/events?job=j-8f2"}}
```

- `_meta.deadline` is the client's wall-clock bound. The server enforces the tighter of the deadline and the policy ceiling.
- `Idempotency-Key` is REQUIRED on `exec.run`, `delegate`, `approvals.decide` and `transfer.finalize`. Same key and same canonical body returns the original result; same key and a different body is `-32602` with reason `idempotency_conflict`. Keys are kept 24 hours.
- Batch requests are not supported.

### Errors

```
{"jsonrpc":"2.0","id":2,"error":{"code":-32002,"message":"policy denied",
 "data":{"reason":"policy_denied","rule":"repos.allow",
         "detail":"~/src/private is not an allowed root","planId":"p-1a2"}}}
```

`data.reason` is REQUIRED and machine-readable. A policy denial MUST name the `rule`. Standard JSON-RPC codes (`-32700`, `-32600`, `-32601`, `-32602`, `-32603`) keep their meaning.

| code | reason | when |
|---|---|---|
| -32000 | `unsupported_version` | major version not supported |
| -32001 | `principal_unknown` | no network identity and no approved pairing |
| -32002 | `policy_denied` | any of the four gates refused |
| -32003 | `target_unavailable` | offline, overloaded, or the target is a different node than this one |
| -32004 | `stale_card` | placement relied on an expired card and policy forbids that |
| -32005 | `approval_timeout` | no decision within the window; job ends `rejected` |
| -32006 | `approval_mismatch` | plan hash at run time differs from the approved hash |
| -32007 | `adapter_error` | local agent failed to start or crashed |
| -32008 | `transfer_failed` | chunk or manifest verification failed |
| -32009 | `presence_busy` | a human is using the target and policy says refuse |

## 4. Objects

### Card

```json
{"schema":"reeve.card/v1","nodeId":"ed19:9c1a7f04","name":"win11-pro",
 "os":"windows","arch":"amd64","shell":"powershell",
 "cpu":{"model":"Ryzen 9 7950X","cores":16},"memGiB":64,
 "gpus":[{"name":"RTX 4090","vramGiB":24,"inUse":false}],
 "toolchains":{"dotnet":"9.0.3","node":"22.11.0","git":"2.47.0"},
 "agents":[{"name":"codex","version":"0.62.0","auth":"ok"},
           {"name":"claude","version":"2.1.4","auth":"expired"}],
 "presence":{"state":"idle","idleSec":1200},
 "load":{"cpu1m":0.12,"memUsed":0.31},
 "link":{"kind":"direct","rttMs":4},
 "policy":{"exec":true,"delegate":["codex"],"transferMaxBytes":10737418240},
 "probedAt":"2026-11-26T09:00:00Z","expiresAt":"2026-11-26T09:01:00Z",
 "stale":false,"trimmed":false,
 "sig":{"alg":"Ed25519","keyId":"ed19:9c1a7f04","value":"base64"}}
```

- `sig` = Ed25519 over `sha256(JCS(card without sig))`, where JCS is RFC 8785. `nodeId` is the first 8 bytes of the public key, hex, prefixed `ed19:`. The signing key is the node identity.
- `presence.state` in `active | idle | locked | unknown`. `link.kind` in `lan | direct | relayed | unknown`. `agents[].auth` in `ok | expired | unknown`.
- A card older than `expiresAt` is served with `stale:true`; placement treats `agents[].auth`, `presence` and `link` on a stale card as unknown and says so in `reason`.
- A trimmed card (`trimmed:true`, no signature) is a projection for a principal outside the owner's: `name`, `os`, `presence.state` collapsed to `busy | unavailable`, nothing else.

### Plan

```json
{"planId":"p-1a2b","hash":"sha256:9f2c...",
 "op":"exec","target":"win11-pro",
 "exec":{"cmd":"dotnet tool restore","cwd":"~/src/api","env":{"DOTNET_CLI_TELEMETRY_OPTOUT":"1"},
         "timeoutSec":600,"egress":true,"stdin":null},
 "needsApproval":true,"approvalKinds":["egress"],
 "transfers":[{"manifestHash":"sha256:…","direction":"push"}]}
```

- `hash` = `sha256(JCS(plan without planId and hash))`. The server stores the plan under `planId`; `run` recomputes and compares.
- For `op:"delegate"` the `exec` object is replaced by `delegate:{agent, task, repo, sync, sessionId}`.

### Job (A2A Task)

```json
{"jobId":"j-8f2","contextId":"c-77","target":"win11-pro","op":"delegate","planId":"p-1a2b",
 "state":"auth-required","phase":"running",
 "createdAt":"…","updatedAt":"…","deadline":"…",
 "history":[...messages...],"artifacts":[...],"usage":{"inputTokens":41200,"outputTokens":3810,"costUsd":null},
 "lastEventSeq":17}
```

### Event

```json
{"seq":17,"ts":"2026-11-26T09:12:40Z","kind":"approval.requested",
 "payload":{"requestId":"q-3","kind":"egress","planId":"p-1a2b",
            "summary":"dotnet tool restore",
            "plan":{"cmd":"dotnet tool restore","cwd":"~/src/api","egress":true}}}
```

`kind` in `job.phase | sync.progress | agent.message | tool.call | tool.result | file.edit | approval.requested | approval.resolved | artifact.created | usage.report | log.line`.

### Approval decision

`decision` in `allow-once | allow-session | deny`. `allow-session` applies to later requests with the same plan hash inside the same job.

### Manifest

```json
{"manifestHash":"sha256:41aa…","root":"./tools/bench",
 "files":[{"path":"Program.cs","size":1820,"sha256":"…","mode":420}],
 "chunks":[{"index":0,"offset":0,"size":4194304,"sha256":"…"}],
 "totalBytes":3250585,"chunkSize":4194304,
 "excluded":[{"path":".env.local","reason":"secret-pattern"}]}
```

## 5. Job state machine

```
submitted --> working <--> input-required --> working
                |    ^------- auth-required
                v
     completed | failed | canceled | rejected
phase: syncing -> running -> finalizing
```

- States are the A2A TaskState names. `input-required` means the remote agent needs a clarification; `auth-required` means it needs a permission. Both are paused waiting for the orchestrator.
- Terminal states are immutable (A2A task immutability). A follow-up is a new job with `contextId` set to the previous job's.
- Events are an append-only log per job; `seq` is monotonic from 1. Terminal jobs and their events are kept 7 days.
- Captured stdout beyond the last 1 MiB is cut into an artifact; a single event is capped at 64 KiB and larger payloads become artifacts.

## 6. Methods

| Method | Params | Result | MCP face |
|---|---|---|---|
| `reeve.hello` | `protocolVersion`, `clientInfo` | `serverInfo`, `principal`, `capabilities` | via `initialize` |
| `reeve.describe` | `target?`, `includeStale?` | Card | `describe` |
| `reeve.fleet` | `where?`, `depth?` | Card[] (depth 1 max) | `place` |
| `reeve.place` | `where` | `{card, reason, lease?}` | `place` |
| `reeve.exec.prepare` | `target, cmd, cwd, env?, timeoutSec?, stdin?, egress?` | Plan | internal to `exec` |
| `reeve.exec.run` | `planId` | Job | `exec` (= prepare + run) |
| `reeve.delegate` | `target, agent, task, repo?, sync?, sessionId?` | Job | `delegate` |
| `reeve.jobs.get` | `jobId` | Job | tasks extension `tasks/get` |
| `reeve.jobs.list` | `state?`, `limit?` | Job summary[] | none |
| `reeve.jobs.cancel` | `jobId` | Job | `tasks/cancel` |
| `reeve.jobs.events` | `jobId, cursor, limit?` | `{events, nextCursor, state}` | `job_events` |
| `reeve.approvals.list` | `jobId?` | Approval request[] | none |
| `reeve.approvals.decide` | `jobId, requestId, decision` | Job | `approve`, or `tasks/update`, or MRTR |
| `reeve.transfer.manifest` | `target, manifest` | `{txId, uploadBase, needsConfirm}` | `push` step 1 |
| `reeve.transfer.status` | `txId` | `{received: [...], missing: [...]}` | `push` step 3 |
| `reeve.transfer.finalize` | `txId, manifestHash` | `{staged, files, bytes}` | `push` step 4 |
| `reeve.transfer.pull` | `target, jobId, glob` | `{artifacts:[{name, size, sha256, url, expiresAt}]}` | `pull` |
| `reeve.transfer.fetch` | `target, url, dest, sha256` | Job | `fetch` |
| `reeve.pending.list / approve / deny` | `requestId, surface?` | Pairing request | owner only |
| `reeve.revoke` | `principal` | `void` | owner only |
| `reeve.lease.acquire / release` | `resource, ttl` | lease | peers |

Rules:

- A peer daemon (a principal that is not the owner) MAY call `describe`, `fleet`, `transfer.*`, `lease.*`. `exec.*`, `delegate`, `approvals.*`, `pending.*`, `revoke` from a peer are `-32002` with rule `surface.exec`.
- `place` with an explicit `target` skips constraint evaluation but still passes the policy gates.
- `where` is a small expression grammar: field paths (`os`, `toolchains.dotnet`, `agents.codex.auth`, `presence.state`, `link.kind`, `gpus.*.vramGiB`), operators `== != >= > <= <`, `&& || !`, string and number literals. No free text.

## 7. Flows

### 7.1 exec with an approval

```
client                      daemon
  | exec.prepare {...}         |
  |--------------------------->| policy gates 2-4 evaluated on the plan
  |<-- Plan{planId, hash, needsApproval:true, approvalKinds:["egress"]}
  | exec.run {planId}          |
  |--------------------------->| recompute hash == stored; mismatch -> -32006
  |<-- Job{state:"auth-required"}
  |                            | event approval.requested{requestId:"q-3", planId, plan}
  | approvals.decide {jobId, requestId:"q-3", decision:"allow-once"}
  |--------------------------->| event approval.resolved; run the STORED plan
  |<-- Job{state:"working"}    | later edits to cmd/cwd by anyone are ignored
```

Without approval needs, `exec` is `prepare` + `run` in one call. A decision that never arrives within the window ends the job `rejected` with `approval_timeout`.

### 7.2 delegate

```
delegate{target, agent, task, repo:".", sync:"wip"}
  -> Job{state:"working", phase:"syncing"}
     phase syncing: bundle HEAD + WIP commit -> transfer to a worktree (7.3)
     phase running:  adapter starts the agent; events flow (section 8)
     phase finalizing: diff + artifacts + usage; state completed | failed
```

Approval routing inside the MCP face has two shapes (section 10): MRTR when the client declares it, otherwise an `approval_required` tool result plus `approve`.

### 7.3 transfer

Precondition: the manifest is computed on the originating side by the local `reeve mcp` proxy, never on the target. A remote daemon cannot read the orchestrator's disk; a direct remote-HTTP MCP connection therefore supports everything except local push and pull.

```
1. proxy: walk the tree -> Manifest (respecting .gitignore, .reeveignore, policy deny globs,
         secret patterns); chunk = 4 MiB, content-addressed by sha256
2. transfer.manifest{target, manifest} -> {txId, uploadBase:"/v1/transfer/{tx}/chunk/", needsConfirm}
   needsConfirm=true when excluded[] is non-empty or totalBytes > transfer.confirmBytes
3. needsConfirm -> proxy returns the manifest summary to the orchestrator; the next call must carry
   {txId, manifestHash} as confirmation
4. PUT {uploadBase}{n}  Content-Type: application/octet-stream  X-Reeve-Chunk-Sha256: ...
   -> 200 {received:[...]} | 409 {-32008, reason:"chunk_hash"} | 410 {-32008, reason:"tx_expired"}
   the server skips chunks whose sha256 already exists in its store (second push sends only changes)
5. interruption: transfer.status{tx} -> {missing:[...]} -> PUT only those
6. transfer.finalize{tx, manifestHash} -> full verification -> {staged:"inbox/j-8f3", files, bytes}
   any mismatch -> -32008, the staging directory is discarded whole
```

Pull: `transfer.pull{target, jobId, glob}` returns one URL per artifact: `/v1/transfer/{tx}/chunk/{n}?exp=<unix>&sig=<hex>` where `sig = HMAC-SHA256(nodeKey, "{tx}|{n}|{exp}")`, valid 10 minutes. The proxy downloads and verifies against `sha256` before writing locally. `fetch` asks the target to download itself; the target verifies the hash before the job starts.

A git repository travels as a bundle: HEAD plus the dirty tree as a WIP commit on the originating side, materialized as a worktree under `~/reeve/worktrees/<repo>-<jobId>/` on the target.

## 8. Event stream

```
GET /v1/events?job=j-8f2
Last-Event-ID: 17
-> 200 text/event-stream
: ping                                  (every 15 s)
id: 18
event: approval.requested
data: {"seq":18,...}
```

- `id:` is the event `seq`. A client reconnecting with `Last-Event-ID` gets everything after it; without it, from the cursor in the job's `lastEventSeq` minus what the caller asks for. This is reeve's own stream: MCP's Streamable HTTP dropped SSE resumability in 2026-07-28, so nothing durable depends on MCP's stream.
- The stream closes after the job reaches a terminal state and the last event is sent.
- Polling is always available through `jobs.events{cursor}`; the two return the same events.

## 9. Peer rules

- Peers find each other through a static list, mDNS `_reeve._tcp`, or overlay peer enumeration. Each daemon pulls cards (`fleet` with `depth:1`) and caches them until `expiresAt`.
- Fleet merging never recurses more than one hop; loops are impossible because `depth` is capped.
- Leases (`lease.acquire{resource:"gpu:0", ttl}`) are advisory and per node; placement honors them as a constraint.

## 10. MCP face

Same endpoint, MCP 2026-07-28 Streamable HTTP: one `POST /v1/rpc` per request, required `Mcp-Method` and `Mcp-Name` headers, `MCP-Protocol-Version` in the header and `_meta`, no session header. The response to a `tools/call` is either one JSON object or an SSE stream carrying request-scoped notifications and then the final result.

| MCP mechanism | reeve use |
|---|---|
| tools | `describe`, `place`, `exec`, `delegate`, `job_events`, `approve`, `push`, `pull` |
| `io.modelcontextprotocol/tasks` extension | `exec` and `delegate` return a task handle when the client declares the extension; `tasks/get` maps to `jobs.get`, `tasks/cancel` to `jobs.cancel`, `tasks/update` carries an approval decision |
| MRTR (`InputRequiredResult` + retry) | when the client declares it, a paused delegate returns `inputRequests:[{kind:"approval", requestId, plan}]`; the client retries with `inputResponses` |
| fallback | `delegate` returns `{status:"approval_required", requestId, plan}` as the tool result; the orchestrator calls `approve` and polls `job_events` |
| `notifications/progress` | best-effort hint on the request stream; never the source of truth |
| `subscriptions/listen` | P2: fleet change notifications |

Registration goes through the local proxy: `claude mcp add reeve -- reeve mcp serve` and `codex mcp add reeve -- reeve mcp serve`. The proxy is an MCP stdio server on one side and a reeve client on the other; it holds the pairing credentials, computes manifests, moves bytes and presents the fleet as one MCP server. Whether Claude Code and Codex implement MRTR and the tasks extension is unverified at the time of writing; the fallback path is the one the demo relies on.

## 11. A2A face (deferred)

`GET /.well-known/agent-card.json` advertises the node as an A2A agent with one skill per delegate-able local agent, card facts in an extension. `SendMessage` starts a delegate job; `GetTask` is `jobs.get`; stream events map `job.phase` to `TaskStatusUpdateEvent` and `artifact.created` to `TaskArtifactUpdateEvent`; `input-required` and `auth-required` map one to one. Extension URI: `https://reeve.dev/ext/card/v1` (placeholder until the project has a domain).

## 12. Adapter boundary

The daemon-to-local-agent hop speaks the vendor's protocol and is normalized into events:

| Source | permission request | event source |
|---|---|---|
| Codex app server (JSON-RPC over WebSocket) | native approval callback | turn and item events |
| Claude Agent SDK (`stream-json`) | `canUseTool` callback | assistant and tool content blocks |
| ACP | `session/request_permission` | `session/update` notifications |

All three map to `approval.requested{kind: command | file-write | egress, plan}`. Every adapter run is bounded by a wall-clock ceiling in addition to the agent's own permission handling, because a headless agent waiting on a prompt nothing can answer looks like progress.

## 13. Defaults and limits

| Setting | Value | Policy-overridable |
|---|---|---|
| card TTL / probe period | 60 s | no |
| SSE heartbeat | 15 s | no |
| approval window | 10 min | yes |
| single event | 64 KiB | no |
| stdout tail kept inline | 1 MiB | yes |
| chunk size | 4 MiB | no |
| transfer confirmation threshold | 50 MiB | yes |
| pull URL validity | 10 min | no |
| job and event retention | 7 days | yes |
| idempotency key retention | 24 h | no |
| fleet depth | 1 | no |

## 14. Conformance

A server MUST:

- refuse a request with no principal (`-32001`) and never resolve to allow;
- recompute the plan hash on `run` and fail with `-32006` on mismatch;
- run the stored plan after approval and ignore later parameter edits;
- include `reason` in every error and `rule` in every policy denial;
- serve trimmed cards to principals outside the owner's;
- verify every chunk and the whole manifest before `finalize` reports success;
- honor `Last-Event-ID` on `/v1/events`;
- refuse plaintext on a network not marked trusted and not encrypted by an overlay.

A client MUST:

- send `Reeve-Protocol-Version`, `traceparent`, and `Idempotency-Key` on mutating methods;
- ignore unknown fields;
- treat `stale` card fields as unknown;
- never present a blanket skip-permissions as a substitute for routing an approval.

## 15. Examples

Minimal `exec` round trip with a policy denial:

```
-> {"jsonrpc":"2.0","id":1,"method":"reeve.exec.run","params":{"planId":"p-1a2b"}}
<- {"jsonrpc":"2.0","id":1,"error":{"code":-32002,"message":"policy denied",
     "data":{"reason":"policy_denied","rule":"commands.allow",
             "detail":"dotnet tool restore is not in commands.allow","planId":"p-1a2b"}}}
```

Approval over the fallback MCP path:

```
tools/call delegate {...}  -> {"jobId":"j-8f2","status":"approval_required",
                               "requestId":"q-3","plan":{"cmd":"dotnet tool restore","egress":true}}
tools/call approve {"jobId":"j-8f2","requestId":"q-3","decision":"allow-once"}
                          -> {"jobId":"j-8f2","state":"working"}
tools/call job_events {"jobId":"j-8f2","cursor":"18"} -> {"events":[...],"nextCursor":"31"}
```

## 16. Open questions

- Request signing (RFC 9421) versus bearer secrets on trusted LANs where there is no TLS. Bearer is enough behind an overlay; signing adds replay protection on a plaintext LAN at the cost of a client library.
- Whether Claude Code and Codex implement MRTR and the tasks extension today; the fallback is the demo path until measured.
- Card extension URI and whether to propose the card as an A2A or OASF extension after three machines run it.
- Whether `allow-session` should be keyed by plan hash or by `(kind, target)` for delegate jobs, where the plan is the agent's and not the caller's.
- Remote-to-remote transfer: whether the originating proxy stays in the loop for confirmation or delegates it to the target owner's policy.
