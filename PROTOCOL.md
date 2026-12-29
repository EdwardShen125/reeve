# Reeve protocol

Status: normative for the wire. [DESIGN.md](DESIGN.md) owns the requirements; this document owns the bytes. Where the two disagree, DESIGN.md wins and this file gets fixed.

Protocol version: `1`, revision 14.

Revision 16 changes: the proxy records where a remote job runs — `reeve.jobs.track` writes the job's node to the local daemon's store after a remote submit, owner only and never advertised — and `reeve.jobs.where` reads it back by `jobId` (section 7). A proxy that restarted follows a remote job by its id alone, and so does the CLI: `reeve job <id>` and `reeve approve <id> <reqId>` ask `reeve.jobs.where` when the local daemon answers unknown job, and read the job, its events and the decision on the node it names. A paired node's card in the fleet is its full one, fetched with the pairing credential (section 10), so `reeve list` and `place` see its arch, agents and presence.

Revision 14 changes: a delegate job's ceiling is the agent's time, not the human's — it stops while a permission request waits and goes on from where it stopped once the request is answered, and the job's `deadline` moves by the wait; the wait itself stays bounded by the approval window (sections 5, 8.2, 14).

Revision 15 changes: a node this machine holds a pairing for is a peer, read at every refresh (section 10), and `reeve.fleet.refresh` reads it now (section 7); `reeve.pending.approve` takes `surfaces` and `owner` as optional — what was asked for, and the first pairing a fresh machine gets is its owner's — `reeve.pair.request` carries the caller's `owner` wish, and `reeve serve` prints the pair line `reeve pair join` takes (section 8.8).

Revision 13 changes: a delegate's Codex thread asks the vendor for `sandbox: workspace-write` and `approvalPolicy: on-request` — a profile's `-c sandbox_mode` or `-c approval_policy` is the thread's value instead — so an edit inside the worktree runs inside the vendor's sandbox unasked, and what would leave it (the network, a write outside the worktree) is still a permission request to the orchestrator (section 8.2).

Revision 12 changes: the shipped `policy.execApproval` is `allow` — every plan runs and nothing asks, the pairing being the gate — and the shipped `policy.egress` is `allow`; `on-risk`, `always` and `never` are what an owner writes to be asked or to lock a node to its lists, and `commands.deny`, `repos.allow` and `delegate.allow` refuse under every mode (sections 8.1, 15).

Revision 11 changes: `policy.delegate.allow` empty — the shipped policy — is every agent, not none: the pairing, the `delegate` surface and the agent's own installed check have already been asked, and the list is how an owner narrows that to some agents; the card's `policy.delegate` spells that out as the agents on it when the file names none. Doctor's `policy.repos.allow` findings add `narrow` (the list leaves `home://` out) and `policy.delegate.allow` `empty` names a list no agent of the node matches. `reeve policy init` writes the shipped policy out as a file, once (sections 3, 7, 8.7, 14).

Revision 2 changes: the public interface is the MCP face and nothing else (section 1); filters are structured objects and the DSL is CLI sugar (section 5); approval requests and outcomes follow the ACP option shape (section 5); cards carry a namespaced `capabilities[]` (section 5); event kinds are namespaced (section 5); `_meta.onBehalfOf` records who the orchestrator acts for (section 3); artifacts are readable without a local proxy (section 8.4); `deadline` became `timeoutSec`; `~` is banned from the wire; the canonicalization rules behind every hash are written out (section 5); profiles, doctor, setup and login assistance are specified (sections 5, 7, 8); the terminal `job.phase` event carries the job summary so a polling client gets the whole result (section 5).

Revision 3 changes: `approve` takes the chosen `optionId` (section 12); `exec` waits for the terminal Job with its result by default (`waitMs`) and `job_events` waits for the terminal state by default (section 12); an exec job's summary — the exit code and output tails, or the reason with the rule and detail of a denial — is on the Job's `result` as on its terminal `job.phase` (sections 5, 8.1); `push`'s landing answers the `cwd` to exec in and `pull` takes `paths` under a `cwd` with a `waitSec` (sections 7, 12); files are readable by path over the file templates (sections 8.4, 12); `reeve.fleet.resolve` and `reeve.stop` are methods (section 7); a static discovery entry carries a node id pin (section 10); on Windows the daemon runs as a Scheduled Task from the Task Scheduler's XML, scoped to the user, and both service verbs stop a daemon already serving the root first (section 8.9); the shipped policy allows every directory and the read-only probes, and an installer plan is asked no root (sections 8.1, 15).

Revision 4 changes: doctor's agent findings take the states `unsupported` (the binary is there, older than the adapter speaks) and `unverified` (newer than the adapter's verified version; a delegate runs) (section 8.7); an adapter's version support is a floor and a verified version, never a ceiling — the adapters read approval requests strictly (section 5).

Revision 5 changes: on the stdio face, which speaks the handshake-era MCP protocol (2025-11-25 at the newest), a paused `exec` puts the request to the user in the client's own dialog — an elicitation inside the call — and only a user who was not asked, declined or dismissed leaves `approval_required` for the two-call path; the daemon's stateless HTTP face never asks (sections 8.1, 12).

Revision 6 changes: a command request offers a third option, `allow-for-session` (`allow_always`), which the daemon remembers for the same principal, the same plan hash and the same kind across jobs — in memory, until it restarts or eight hours pass, at most a thousand decisions — and what it answers goes on the audit record as `remembered`; an install or an egress request asks every time (sections 5, 8.1, 12).

Revision 7 changes: an exec plan may set `shell: true` and hand its line to the platform shell whole (`cmd.exe /d /s /c` on Windows, `/bin/sh -c` elsewhere); the policy reads such a line as a shell line — pre-approved only by a `commands.allow` entry naming it whole, asking otherwise — and the `exec` tool and the CLI take `shell` (sections 5, 12, 15).

Revision 8 changes: the Windows task's action starts the daemon through the machine's console host, `conhost.exe --headless`, so no console window opens at logon or at a restart; a definition may name the console host, and an install by 0.11.0 or earlier keeps its windowed task until `reeve service install` runs once more (section 8.9).

Revision 9 changes: an agent's credential is what a delegate run would use — the vendor's own login, a provider's key or an API key in the environment — and Detect runs in the environment a delegate run gets, so doctor, the card and a delegate agree; doctor's `agent.<name>` findings add `secret-missing` (a provider's key the environment lacks; the fix is `reeve secret set <env_key>` or the daemon's environment), and a third-party provider is no longer read as `auth-expired`; `reeve.agent.login` is refused (`-32602`) where the login is not the way in, and a device login the endpoint refuses by region ends `failed` with reason `region_blocked`; `agents[]` carries `provider`; a held secret named as the agent reads its credential is passed to a delegate run without a profile naming it (sections 5, 7, 8.6, 8.7, 14).

Revision 10 changes: a codex profile's `provider.wire_api` is `responses` or nothing — codex removed `chat` in 0.95.0, below the adapter's floor, and refuses the whole config.toml over one such line, so a profile naming it is refused at load and over RPC; doctor's `agent.<name>` findings add `config-refused` (the vendor refuses the node's own configuration, so a delegate would run on the vendor's defaults and not the owner's; the fix is the vendor's text, which names the file and the line), a delegate job on such a node ends `failed` with reason `agent`, and `reeve.agent.login` is refused there (sections 7, 8.6, 8.7, 14).

## 0. Principles

1. **One endpoint, one public face.** JSON-RPC 2.0 over HTTP. Orchestrators (Claude Code, Codex, anything that speaks MCP) see MCP tools and nothing else. The `reeve.*` methods are the internal RPC between the local proxy and daemons, and between daemons. The A2A face is deferred (section 13). No new transport.
2. **Stateless core.** Every request carries its own handle (`jobId`, `planId`, `txId`). There are no sessions. This matches the MCP 2026-07-28 direction (no `Mcp-Session-Id`; state is a server-minted handle).
3. **A2A vocabulary, MCP plumbing, ACP permission shape.** Task, TaskState, Message, Part and Artifact reuse the A2A v1.0 data model; method names and streaming follow MCP; permission requests and outcomes reuse the Agent Client Protocol's options model.
4. **Approvals bind to a plan.** `prepare` produces a plan hash; `run` consumes it. What gets approved is the hash, not the intent.
5. **Bytes leave the RPC.** The RPC carries manifests and URLs; chunks move over dedicated binary endpoints.
6. **Namespace everything extensible.** Event kinds, capabilities and extension URIs carry a reverse-domain prefix (`dev.reeve/...`). Receivers ignore what they do not know.

## 1. Interface status

| Surface | Used by | Status |
|---|---|---|
| MCP face through the local `reeve mcp` proxy | orchestrators on a machine with a local disk | **public, normative** (section 12) |
| MCP face, direct HTTP to a daemon | orchestrators without local files (web, phone) | **public, normative**, subset: no local `push` / `pull`; artifacts via `resources/read` (section 8.4). Requires network identity: an MCP client cannot sign requests and a paired principal must (section 3) |
| `reeve.*` RPC on `/v1/rpc` | proxy to daemon; daemon to daemon | **internal**. May change in any minor revision. Third parties build on the MCP face |
| Chunk endpoints `/v1/transfer/...` | proxy; signed download URLs | internal, frozen while `push` / `pull` keep their behavior |
| A2A face | A2A clients | deferred (section 13) |
| `/.well-known/reeve.json` | anyone on the network | public, informational |

## 2. Layers and endpoints

```
+------------------------------------------------------------------+
| public  MCP tools (proxy or direct) --- A2A face (deferred)      |
| internal reeve.* RPC <--- proxy / peer daemon / SDK              |
+------------------------------------------------------------------+
| objects Card . Plan . Job . Event . Approval . Manifest . Filter |
|         (A2A Task / Message / Part / Artifact compatible)        |
+------------------------------------------------------------------+
| envelope JSON-RPC 2.0 + _meta{trace, timeoutSec, onBehalfOf}     |
|          + Idempotency-Key                                       |
+------------------------------------------------------------------+
| transport HTTP (TLS, or plaintext on a trusted overlay)         |
|   POST /v1/rpc           GET /v1/events?job=...  (SSE, resumable)|
|   GET  /v1/card          PUT/GET /v1/transfer/{tx}/chunk/{n}     |
+------------------------------------------------------------------+
```

| Endpoint | Purpose | Auth |
|---|---|---|
| `POST /v1/rpc` | all JSON-RPC methods (internal and MCP) | principal |
| `GET /v1/card` | this node's card, no RPC wrapper | none for a trimmed card; principal for the full signed card |
| `GET /v1/events?job=` | SSE event stream for one job | principal with access to the job |
| `PUT /v1/transfer/{tx}/chunk/{n}` | upload one chunk | principal with the transfer open |
| `GET /v1/transfer/{tx}/chunk/{n}?exp=&sig=` | download one chunk | HMAC in the query string |
| `GET /v1/transfer/{tx}/file?path=&exp=&sig=` | download one artifact of a pull | HMAC in the query string, over the path |
| `GET /v1/transfer/{tx}/bundle.tar?exp=&sig=` | download a whole pull as one tar | HMAC in the query string |
| `GET /.well-known/reeve.json` | node id, protocol version, server version, endpoints | none |

## 3. Transport and security

- HTTP/1.1 or HTTP/2. TLS when the network does not already encrypt. Plaintext is refused at startup unless the overlay encrypts or the owner marked the network trusted (DESIGN FR6).
- **Principal.** Resolved in order: network identity (Tailscale `tailscale whois` on the peer address; user mTLS client certificate), then a reeve pairing (section 8.8). The control endpoint is outside this order: whoever reached the daemon over it is the owner (DESIGN FR6), and no network listener resolves a caller to the owner by address. A paired principal presents `Authorization: Bearer *** *and* an RFC 9421 HTTP Message Signature over `@method`, `@target-uri`, `Content-Digest` (RFC 9530) and `Reeve-Protocol-Version`, with `keyid` equal to its node id, `created`, `expires` and a fresh `nonce`. The token authenticates the pairing and the signature proves the node key, so a stolen token alone is useless; under network identity the signature is optional. The principal a paired caller resolves to is `{subject: nodeId, kind: "paired", source: "pairing", surfaces: the ones the owner granted, owner: true when approved with `--owner` or when `owner.nodes` lists the node}`; a Tailscale login resolves to `{subject: login, kind: "tailscale", source: "tailscale", surfaces: network.identity.surfaces, owner: login in owner.logins or the daemon's own}`. Either way `owner` is the owner tier of section 5 and `surfaces` is what the surface gate of section 7 reads. If the bearer is a JWT, the server validates `iss` against its configured issuers, requires `aud` to contain the node id or `reeve`, and takes `sub` as the principal; the RFC 8693 `act` claim, when present, is the `onBehalfOf` subject (not implemented: a token today is 32 random bytes in base64url, and only the pairing form is read). A connection with no principal is `principal_unknown`, with `data.pending:true` when a pairing request is pending. Resolution never falls through to allow.
- **Request signing.** RFC 9421, `alg="ed25519"`. Covered components: `@method`, `@target-uri`, `content-digest`, `reeve-protocol-version`, plus the `created`, `expires` and `nonce` parameters. The server rejects a reused nonce, a `created` or `expires` more than 5 minutes from its clock, and a `Content-Digest` that does not match the body. Chunk endpoints are signed the same way; signed download URLs (section 8.3) carry their own HMAC. An MCP client cannot sign, so on a network without identity it goes through the local proxy, which signs.
- **`onBehalfOf`.** `_meta.onBehalfOf = {"subject": "user:alice", "kind": "human" | "agent", "name": "Alice"}` names who the orchestrator acts for. The audit row records principal and `onBehalfOf`; an approval decision records the deciding principal the same way. Policy MAY require `onBehalfOf` for `delegate`.
- Every request carries `traceparent` (W3C Trace Context). The daemon stamps the trace id on every event and audit row. Span names are the method names; attributes are `reeve.node.id`, `reeve.job.id`, `reeve.target`, `reeve.event.kind`, `reeve.decision`. OpenTelemetry GenAI semantic conventions do not cover device execution yet; these stay `reeve.*` until a convention exists.
- `Reeve-Protocol-Version: 1` on every request. A server MUST reject an unsupported major version with reason `unsupported_version`. Minor revisions only add optional fields; clients MUST ignore unknown fields and servers MUST accept them. `hello` returns the server's `capabilities` list (`mcp.tasks`, `mcp.mrtr`, `transfer.chunks`, `resources.artifacts`, `a2a.face`); a client MUST tolerate their absence. `capabilities` is never a method list: `serverInfo.methods` names the internal RPC methods this server answers (section 7). A method or field is marked deprecated in this document for one minor revision before removal in the next major; clients MUST treat `-32601` on an optional method as "unsupported", not as an error to surface.
- Request signing (HTTP Message Signatures, RFC 9421) is implemented (M2.5, `internal/pairing`): label `sig1`, `alg="ed25519"` only, the four covered components above, `keyid` equal to the signer's node id (the verifier is handed the pairing's own key, so a signature under any other key fails), `created` and `expires` within 5 minutes of the daemon's clock, `Content-Digest` (`sha-256` or `sha-512`, RFC 9530) checked against the body before any signature math, every failure reported as `-32001 principal_unknown`, and the nonce (`keyid`, nonce) recorded only once everything else passed, by the one verifier a daemon owns, so of two concurrent copies of one request exactly one succeeds. The client side (`pairing.Sign`, used by `rpcclient`) signs with `sha-512`, `expires = created + 5 min`, a 16-byte random nonce in base64url. A pair request or poll carries the signature and no bearer.

## 4. Envelope

```
POST /v1/rpc
Reeve-Protocol-Version: 1
Authorization: Bearer <pairing secret>        (absent when the network supplies identity)
Signature-Input: sig1=("@method" "@target-uri" "content-digest" "reeve-protocol-version");created=1764141600;expires=1764161600;nonce="9f2c";keyid="ed19:0b77…";alg="ed25519"
Signature: sig1=:base64:
Content-Digest: sha-512=:base64:
Idempotency-Key: 7f3c...                       (mutating methods only)
traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01
Content-Type: application/json

{"jsonrpc":"2.0","id":1,"method":"reeve.delegate",
 "params":{"target":"win11-pro","agent":"codex","repo":"home://src/api","sync":"wip",
           "task":"run dotnet test and make it pass",
           "_meta":{"timeoutSec":900,
                    "onBehalfOf":{"subject":"user:alice","kind":"human","name":"Alice"}}}}

{"jsonrpc":"2.0","id":1,"result":{"jobId":"j-8f2","state":"working","phase":"syncing",
  "eventsCursor":"0","stream":"/v1/events?job=j-8f2"}}
```

- `_meta.timeoutSec` is a duration from the server's receipt of the request. The server enforces the tighter of this and the policy ceiling. Wall-clock deadlines are not used: clocks drift between machines.
- `Idempotency-Key` is REQUIRED on `exec.run`, `delegate`, `approvals.decide` and `transfer.finalize`. Same key and same canonical body (`JCS(params)`, section 5) returns the original result; same key and a different body is `-32602` with reason `idempotency_conflict`. The key is 8 to 128 visible ASCII characters; absent or blank is `-32602` `idempotency_key_required`, anything else `-32602` `idempotency_key_invalid`. The scope is the method, the principal's subject and the key; the body is `JCS(params)` with `_meta` included (absent params read as `{}`). A request that arrives with the same key and body while the first is still running waits for it, bounded by `_meta.timeoutSec` and its context, and answers `-32012` `idempotency_inflight` (retry with the same key) when it runs out. A request that fails frees its key: an error is never cached, so the same key re-executes after the policy changes. Keys are kept 24 hours, swept at the next reserve. Only the body's hash is stored, never the body.
- Batch requests are not supported.
- **Paths on the wire.** No `~`. Absolute paths (`/home/alice/src`, `C:\Users\alice\src`) or `home://src/api`, which the daemon resolves against the owner's home and checks against the policy's allowed roots.

### Errors

```
{"jsonrpc":"2.0","id":2,"error":{"code":-32002,"message":"policy denied",
 "data":{"reason":"policy_denied","rule":"repos.allow",
         "detail":"home://private is not an allowed root","planId":"p-1a2"}}}
```

`data.reason` is REQUIRED and machine-readable. A policy denial MUST name the `rule`. Standard JSON-RPC codes (`-32700`, `-32600`, `-32601`, `-32602`, `-32603`) keep their meaning.

| code | reason | when |
|---|---|---|
| -32000 | `unsupported_version` | major version not supported |
| -32001 | `principal_unknown` | no network identity and no approved pairing |
| -32002 | `policy_denied` | any of the four gates refused; a lease release by a principal that is neither the holder nor the owner (rule `lease.holder`) |
| -32003 | `target_unavailable` | offline, overloaded, or the target is a different node than this one |
| -32004 | `stale_card` | placement relied on an expired card and policy forbids that |
| -32005 | `approval_timeout` | no decision within the window; job ends `rejected` |
| -32006 | `approval_mismatch` | plan hash at run time differs from the approved hash |
| -32007 | `adapter_error` | local agent failed to start or crashed |
| -32008 | `transfer_failed` | chunk or manifest verification failed |
| -32009 | `presence_busy` | a human is using the target and policy says refuse |
| -32010 | `approval_outcome_invalid` | an option id that was not offered, or an unknown outcome |
| -32011 | `upgrade_failed` | the release manifest or asset failed verification, or the swap failed; the previous binary keeps running |
| -32602 | `profile_unknown`, `worktree_gone` | a profile that does not exist on the target; a follow-up on a job whose worktree has been cleaned up (sync again) |
| -32700 | `parse_error` | the body is not JSON |
| -32600 | `invalid_request` | not a JSON object, `jsonrpc` is not `"2.0"`, `method` or `id` missing (notifications are not accepted), `id` is not a string or a number |
| -32601 | `method_not_found` | unknown method; on an optional method it means unsupported |
| -32012 | `idempotency_inflight` | the same `Idempotency-Key`'s request is still running; retry with the same key |
| -32013 | `lease_busy` | `lease.acquire` on a resource another principal holds live; the message names the resource and the expiry, never the holder |
| -32602 | `invalid_params` | params do not decode, a `reeve.place` filter that does not decode or a negative `limit`, a key is duplicated anywhere in the body (section 5), `reeve.fleet` with `depth` above 1, `reeve.lease.acquire` with `resource` or `ttl` outside section 15's bounds, `idempotency_key_required`, `idempotency_key_invalid`, `idempotency_conflict` (section 4), `reeve.secret.set` with a `value` in params or an `X-Reeve-Secret` header that is absent, duplicated or not `b64:` base64url |
| -32602 | `name`, `value` | `reeve.secret.set` with a name that is not 1..120 chars of `[A-Za-z0-9_.-]`, or a value the store refuses (empty, NUL, over 64 KiB) |
| -32603 | `internal_error` | an unexpected server fault |

Every refusal names the way out: a `policy_denied` reads `policy denied: <rule>: <detail>; <advice>`, the advice from the engine's rule table (`policy.Advice`) naming the command or the condition that lets the call through, and every other refusal's `message` names the next verb (`reeve …` in backticks) or the next condition. The repository's sweep (`internal/daemon/refusal_sweep_test.go`) fails the build on a refusal site whose text carries neither.

## 5. Objects

### Canonical form and hashes

Every hash in this protocol is `sha256` over the RFC 8785 (JCS) serialization of a parsed JSON value, written `JCS(value)`, and is carried as `sha256:<lowercase hex>`. JCS exists because one JSON value has many byte-level encodings: key order, whitespace, `1.0` versus `1`, `\u0041` versus `A`. A hash over any encoding but one differs between the signer and a verifier on another machine.

Rules the implementation inherits from RFC 8785:

- Object members are sorted by the UTF-16 code units of the key strings, not by locale and not by UTF-8 bytes.
- Numbers use the shortest representation that round-trips through an IEEE 754 double: `1.0` becomes `1`, `-0` becomes `0`, `1e21` becomes `1e+21`. Integers above 2^53 are not representable; hashed objects MUST NOT carry them.
- Strings are UTF-8 with only `"`, `\` and the control characters below 0x20 escaped.
- No whitespace; arrays keep their order; the input has no duplicate keys (a request body with duplicate keys is `-32602`).
- Parsing for hashing keeps numbers as written (`json.Number` in Go, never a float detour): a float changes large integers and the hash with them. RFC 8785 defines a number as an IEEE 754 double, so an integer beyond 2^53 has no canonical form; an implementation MUST reject it rather than hash a rounded value.

An implementation MUST NOT substitute a language's default serializer for JCS: Go's `encoding/json` sorts map keys by UTF-8 bytes and escapes `<`, `>`, `&`; other stacks differ in other ways. Transmission may use any valid JSON encoding; verification re-parses and canonicalizes, so the two never need to agree byte for byte. An implementation MUST pass the test vectors in Appendix B of RFC 8785.

Recipes:

| Hash of | over | used for |
|---|---|---|
| a card | `JCS(card without sig and stale)` | `sig` = Ed25519 over the 32 digest bytes; verified by any principal that has pinned the node's key |
| a plan | `JCS(plan without planId and hash)` | approval binding; `run` recomputes and compares |
| a manifest | `JCS(manifest without manifestHash)` | `manifestHash`: transfer confirmation and `finalize` |
| a request body | `JCS(params)` | idempotency keys (section 4), scoped to the method and the principal |
| an audit row | `JCS(row with prev, without hash)`, parsed from the line as written | the chain: `hash` of one row is `prev` of the next; the first row's `prev` is a fixed genesis, so a removed first line shows |

Non-integer numbers appear only in a card's `load` and a job's `usage`; they are there to be signed, never compared for equality.

### Card

```json
{"schema":"reeve.card/v1","nodeId":"ed19:9c1a7f04","name":"win11-pro",
 "os":"windows","arch":"amd64","shell":"powershell",
 "cpu":{"model":"Ryzen 9 7950X","cores":16},"memGiB":64,
 "gpus":[{"name":"RTX 4090","vramGiB":24,"inUse":false}],
 "capabilities":[
   {"id":"dev.reeve/cap/shell","status":"ok"},
   {"id":"dev.reeve/cap/toolchain.dotnet","version":"9.0.3","status":"ok"},
   {"id":"dev.reeve/cap/toolchain.node","version":"22.11.0","status":"ok"},
   {"id":"dev.reeve/cap/agent.codex","version":"0.62.0","status":"ok","auth":"ok","profile":"gateway","model":"gpt-6.1-sol","endpoint":"llm.internal"},
   {"id":"dev.reeve/cap/agent.claude","version":"2.1.4","status":"degraded","auth":"expired"},
   {"id":"dev.reeve/cap/gpu.nvidia","status":"ok","detail":"RTX 4090 24GiB"},
   {"id":"dev.reeve/cap/camera","status":"denied"}],
 "toolchains":{"dotnet":"9.0.3","node":"22.11.0"},
 "agents":[{"name":"codex","version":"0.62.0","auth":"ok","profile":"gateway","model":"gpt-6.1-sol","endpoint":"llm.internal"},
           {"name":"claude","version":"2.1.4","auth":"expired"}],
 "presence":{"state":"idle","idleSec":1200},
 "load":{"cpu1m":0.12,"memUsed":0.31},
 "link":{"kind":"direct","rttMs":4},
 "policy":{"exec":true,"delegate":["codex"],"transferMaxBytes":10737418240},
 "probedAt":"2026-11-26T09:00:00Z","expiresAt":"2026-11-26T09:01:00Z",
 "stale":false,"trimmed":false,
 "sig":{"alg":"Ed25519","keyId":"ed19:9c1a7f04","value":"base64"}}
```

- `sig` = Ed25519 over the 32 raw bytes of `sha256(JCS(card without sig and stale))` (recipe above). `stale` is a serving hint set after signing, so a card served stale still verifies. `nodeId` is the first 8 bytes of the public key, hex, prefixed `ed19:`. The signing key is the node identity.
- `capabilities[]` is the general fact list: `id` is namespaced, `status` in `ok | degraded | unavailable | denied`, optional `version`, `auth` (for `agent.*`) in `ok | expired | unknown`, and free `detail`. Third parties add their own ids. `toolchains` and `agents` are projections of `capabilities[]` for the common coding case and MUST be consistent with it; consumers SHOULD read `capabilities[]`.
- Agent entries (`agent.*` capabilities and their `agents[]` projection) carry `profile` (the active reeve profile, `null` for the vendor's own default), `model` (the model the profile declares) and `endpoint` (the host of a custom base URL, `null` for the vendor's). A `null` value means the vendor's own default and appears only on an owner's card; on every other tier the three keys are absent. They describe what the daemon applies at spawn, not what the vendor's files say; the vendor's files are never edited (section 8.6). `agents[].provider` is who the agent talks to as its own configuration names it — codex's `model_provider` (`openai` when it names none), Claude Code's `apiProvider` (`firstParty`, `bedrock`, `vertex`) — absent when Detect could not tell, on every tier the entry is. `auth: expired` means the agent has no credential a delegate can use: a login where the login is the way, or a provider's key the environment lacks (section 8.7).
- `presence.state` in `active | idle | locked | unknown`. `link.kind` in `lan | direct | relayed | unknown`.
- `load.memUsed` is omitted while the daemon has not measured it; it is never written as `0`. `policy.exec` is `false` until the daemon can run an exec. `policy.delegate` is the agents a delegate may name, spelled out: `policy.delegate.allow` when the file has one, else every agent on the card (`[]` when there is none) — a reader of the card never has to know that an empty list means every agent.
- `leases[]` is optional and absent while the node holds none, so a card signed before leases hashes the same: `[{resource, expiresAt}]`, what the node holds and until when, never who. It is on the owner's card and on a paired principal's, never on the trimmed stranger card. The daemon puts its live leases on the card before every signature, re-signs at once on an acquire or a release, and an expired lease leaves on the probe that follows it (at most a refresh interval, visible by its own `expiresAt`).
- A card older than `expiresAt` is served with `stale:true`; placement treats `auth`, `presence` and `link` on a stale card as unknown and says so in `reason`.
- A trimmed card (`trimmed:true`, no signature) is the projection for a principal with neither a pairing nor a recognized network identity: `schema`, `nodeId`, `name`, `os`, `presence.state` collapsed to `busy | unavailable` (`active` is busy, everything else unavailable), nothing else. A paired principal that is not the owner gets the full card re-signed without `profile`, `model` and `endpoint`, so the tiers cannot be relabelled. A paired principal or a recognized network identity gets the full signed card; `profile`, `model` and `endpoint` are present only for an owner principal (section 8.8). Serving an unsigned projection is not standard practice; it rests on transport trust. Signed per-principal projections are an open question (section 18). A trimmed card never carries `profile`, `model` or `endpoint`: an endpoint host can be an internal address.

### Filter

```json
{"all":[{"field":"os","op":"eq","value":"windows"},
        {"field":"capabilities.dev.reeve/cap/toolchain.dotnet.version","op":"ge","value":"9.0"},
        {"field":"presence.state","op":"ne","value":"active"}],
 "any":[{"field":"link.kind","op":"in","value":["lan","direct"]}]}
```

- `field` is a card path. Capability fields are addressed as `capabilities.<id>.version` and `capabilities.<id>.status`; `{"field":"capabilities","op":"contains","value":"dev.reeve/cap/agent.codex"}` tests presence.
- `op` in `eq ne gt ge lt le in contains exists`. `ge` and `lt` compare as semver when both sides parse as semver, otherwise by type.
- An empty filter matches nothing; `{"all":[]}` with no `any` matches every card.
- `leases` is the resource names the card holds: `contains` (and `eq`) matches a card that holds that one, `ne` a card free of it, `exists` a card holding any lease; the order ops and `in` do not match.
- The CLI accepts `os=windows && dotnet>=9 && !human_active` as sugar and compiles it to this object. The DSL never appears on the wire.

### Plan

```json
{"planId":"p-1a2b","hash":"sha256:9f2c...",
 "op":"exec","target":"win11-pro",
 "exec":{"cmd":"dotnet tool restore","cwd":"home://src/api","env":{"DOTNET_CLI_TELEMETRY_OPTOUT":"1"},
         "timeoutSec":600,"egress":true,"stdin":null},
 "needsApproval":true,"approvalKinds":["egress"],
 "transfers":[{"manifestHash":"sha256:…","direction":"push"}]}
```

`exec.shell` (omitted when false, so every plan before it hashes as it did) hands the line to the platform shell whole — `cmd.exe /d /s /c` on Windows, `/bin/sh -c` elsewhere — instead of splitting it into words with no shell: the shell's builtins (`ver`, `dir`, `echo` on Windows), pipes and `&&` are then the shell's to parse. The line is part of the hash and of what the human approves, exactly as any other; the policy reads it as a shell line (section 15): only a `commands.allow` entry naming the whole line, with no wildcard, pre-approves it, and anything else asks.

- `hash` = `sha256(JCS(plan without planId and hash))` (recipe above). The server stores the plan under `planId`; `run` recomputes and compares.
- For `op:"delegate"` the `exec` object is replaced by `delegate:{agent, task, repo, sync, sessionId}`; a repository that travels as a bundle (8.3) is not a `repo` on the target but the push's manifest in `transfers`.

### Job (A2A Task)

```json
{"jobId":"j-8f2","contextId":"c-77","target":"win11-pro","op":"delegate","planId":"p-1a2b",
 "state":"auth-required","phase":"running",
 "principal":"ed19:0b77…","onBehalfOf":{"subject":"user:alice","kind":"human","name":"Alice"},
 "createdAt":"…","updatedAt":"…","deadline":"…",
 "sessionId":"…","result":{"baseCommit":"…","headCommit":"…","diffstat":"+37/-12","finalMessage":"…"},
 "history":[...messages...],"artifacts":[...],"usage":{"inputTokens":41200,"outputTokens":3810,"costUsd":null},
 "lastEventSeq":17}
```

### Event

```json
{"seq":17,"ts":"2026-11-26T09:12:40Z","kind":"dev.reeve/evt/approval.requested",
 "payload":{"requestId":"q-3","kind":"egress","planId":"p-1a2b",
            "title":"dotnet tool restore",
            "description":"Network access to restore .NET tools",
            "subject":{"kind":"command","command":"dotnet tool restore","cwd":"home://src/api",
                       "locations":["home://src/api"]},
            "options":[{"optionId":"allow-once","name":"Allow once","kind":"allow_once"},
                       {"optionId":"allow-always","name":"Allow for this job","kind":"allow_always"},
                       {"optionId":"reject-once","name":"Reject","kind":"reject_once"}]}}
```

Kinds, all under the `dev.reeve/evt/` prefix: `job.phase`, `sync.progress`, `agent.message`, `tool.call`, `tool.result`, `file.edit`, `approval.requested`, `approval.resolved`, `artifact.created`, `usage.report`, `log.line`. Third-party kinds use their own reverse-domain prefix. A receiver MUST ignore a kind it does not know (it MAY persist the raw event) and MUST NOT treat it as an error.

`job.phase` at a terminal state carries `payload.summary`: the job's `usage`, `artifacts`, `result` and the last agent message. A client that only polls `job_events` therefore holds the whole result without a `jobs.get` call. The Job's `result` is the summary of an exec job too: `exitCode`, `durationMs`, the last 64 KiB of each stream as `stdoutTail` and `stderrTail` when a process ran, and when it did not `reason` with the `rule` and `detail` of the denial — the terminal `job.phase` payload in full, on the record, so a waiting `exec` or a `jobs.get` answers the outcome without paging events (section 8.1). `auth.required` carries a vendor login URL and code (section 8.7).

### Approval request and outcome (ACP shape)

The request carries `options[]`, each `{optionId, name, kind}` with `kind` in `allow_once | allow_always | reject_once | reject_always` (the ACP `PermissionOptionKind` values). The decision is:

```json
{"jobId":"j-8f2","requestId":"q-3","outcome":{"outcome":"selected","optionId":"allow-once"}}
{"jobId":"j-8f2","requestId":"q-3","outcome":{"outcome":"cancelled"}}
```

Rules, following ACP's `session/request_permission`:

- The server MUST match `optionId` against the options it offered. An unoffered id, an unknown kind, or an unknown outcome MUST NOT be treated as approval (`-32010`).
- `allow_always` and `reject_always` are remembered by the daemon for the same plan hash inside the same job. One `allow_always` crosses jobs, and only this one: a command request's `allow-for-session` is remembered for the same principal, the same plan hash and the same kind across jobs, in the daemon's memory, until it restarts or eight hours pass, at most a thousand decisions (the oldest go first). It never widens to another spelling of the command, another cwd, env or stdin, another principal, another daemon or another kind; what it answers goes on the audit record as `remembered`. An install or an egress request offers no such option and asks every time. The option `name` states the scope.
- The daemon performs only the operation the approved request described and requests again if the command or resolved target changes (plan binding, section 8.1).
- `cancelled` ends the job `canceled` when no other work is pending, otherwise `rejected`.

### Manifest

```json
{"manifestHash":"sha256:41aa…","root":"home://tools/bench",
 "files":[{"path":"Program.cs","size":1820,"sha256":"…","mode":420}],
 "chunks":[{"index":0,"offset":0,"size":4194304,"sha256":"…"}],
 "totalBytes":3250585,"chunkSize":4194304,
 "excluded":[{"path":".env.local","reason":"secret-pattern"}]}
```

## 6. Job state machine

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

## 7. Internal RPC

Internal: proxy to daemon, daemon to daemon. Orchestrators never see this table; section 12 is their interface.

| Method | Params | Result |
|---|---|---|
| `reeve.hello` | `protocolVersion`, `clientInfo` | `serverInfo` (name, version, `methods[]`), `principal`, `capabilities` |
| `reeve.describe` | `target?`, `includeStale?` | Card |
| `reeve.fleet` | `filter?`, `depth?` (default 1; above 1 is `-32602`) | Card[] (depth 1 max) |
| `reeve.fleet.resolve` | `target` (a name or node id) | `{addr, nodeId, name, stale}`: the address the daemon cached the target under, for `pair --to` by name. Owner only (the control endpoint, or a paired node approved as one): anyone else gets `-32601`; a target nobody cached is `-32602 not_found`; a name two cached nodes carry is `-32602 ambiguous` with both addresses, never resolved by address order |
| `reeve.fleet.refresh` | — | `{}`: the fleet re-reads the pairings file and the network now, so a node just paired (section 8.8) is a peer at once rather than on the next tick. Owner only (the control endpoint, or a paired owner's principal); never advertised. |
| `reeve.place` | `filter`, `limit?` | `{targets:[{card, reason}]}` | gated as `fleet`: any resolved principal (unresolved -> `principal_unknown`); the Filter of section 5 over the cards `reeve.fleet` answers the same principal, lower load first, through the daemon's one evaluator; `filter` is required and read as strictly as the `place` tool's schema (-32602 for an absent filter, an unknown key, a condition without `field` or `op`, an operator outside section 5); `limit` absent or 0 is no cap, negative is -32602; no match is `{targets:[]}`, never null |
| `reeve.exec.prepare` | `target, cmd, cwd, env?, timeoutSec?, stdin?, egress?` | Plan; a `target` that is another node is `-32003 target_unavailable` |
| `reeve.exec.run` | `planId` | Job |
| `reeve.delegate` | `target, task, agent?, profile?, repo?, sync?, sessionId?, timeoutSec?, bundleTx?, baseCommit?` | Job; `agent` defaults to `policy.delegate.default`; `bundleTx` and `baseCommit` are the proxy's, with `sync` wip or head (8.3) |
| `reeve.jobs.get` | `jobId` | Job |
| `reeve.jobs.list` | `state?`, `limit?` | Job[] (a summary projection arrives with delegate) |
| `reeve.jobs.cancel` | `jobId` | Job |
| `reeve.jobs.events` | `jobId, cursor, limit?, waitMs?` | `{events, nextCursor, state}` |
| `reeve.jobs.track` | `jobId, nodeId, target?` | `{}`: the owner's record that the job runs on `nodeId` (that node's id), written by the proxy after it started the job there through `exec.run` or `delegate`; `target` is the address the proxy reached that node at, kept as it was. Owner only (the control endpoint, or a paired owner's principal): anyone else gets `-32601`, as for a method that does not exist; never advertised; no `Idempotency-Key` (a repeat writes the same record). `-32602` for an empty `jobId` or `nodeId`, and for a job the daemon itself runs — a local job is never recorded as remote. |
| `reeve.jobs.where` | `jobId` | `{local, nodeId, target}`: `local: true` with `nodeId` and `target` empty for a job this daemon runs; `local: false` with the node id and the target as `reeve.jobs.track` recorded them for a job started elsewhere; `local: false` with both empty for a job nobody recorded, which the proxy reads as local, as before the record existed. The proxy asks it once its own memory of the job is gone, and so do the CLI's `reeve job <id>` and `reeve approve <id> <reqId>` without `--target`, when the local daemon answers `unknown job`: a node named is followed, by its id through the pairings file, and the job, its events and the decision are read and made there; nobody named, or `-32601` from an older daemon, leaves the daemon's own unknown-job answer as the verb's. With `--target` the CLI never asks it. Owner only, as `reeve.jobs.track`; never advertised. `-32602` for an empty `jobId`. |
| `reeve.approvals.list` | `jobId?` | `{jobId, request, decided, outcome?}[]` |
| `reeve.approvals.decide` | `jobId, requestId, outcome` | Job |
| `reeve.transfer.manifest` | `target, manifest` | `{txId, uploadBase, needsConfirm}` |
| `reeve.transfer.status` | `txId` | `{state, manifestHash, received: [...], missing: [...], receivedBytes, expiresAt}` |
| `reeve.transfer.finalize` | `txId, manifestHash, dest?, overwrite?` | `{txId, state, staged, files, bytes, expiresAt}` |
| `reeve.transfer.pull` | `target, jobId, glob` or `paths[], cwd?` (an entry of `paths` with `*`, `?` or `[` is a glob under `cwd`; `cwd` defaults to the home, or to the shallowest directory of the paths when every one is absolute: one pull reads under one root, a path outside it is `-32602` `cwd`) | `{txId, manifest, urls:[{path, size, sha256, url}], downloadBase, expiresAt, snapshot}`; `snapshot` is true for a pull by paths and for a running job's, false for an ended job's own artifacts (section 8.3) |
| `reeve.transfer.fetch` | `url, dest, sha256` (`target` is accepted and ignored: the daemon that answers is the target) | `Job`, `submitted` as `exec.run` answers one; `auth-required` with an `egress` request when `policy.egress` is `ask` |
| `reeve.resources.list` | `jobId?` (absent: the caller's jobs with artifacts, the most recent 50; a paired principal sees only its own) | `{jobs:[{jobId, state, artifacts:[{name, size, mimeType}]}]}`; gated as `reeve.transfer.pull` (section 8.4) |
| `reeve.resources.read` | `jobId, name, offset?, url?` (`url: false` asks no signed download: none is signed, and a running job's large artifact is not snapshotted for it; section 8.4) | one page of the artifact: `{size, offset, nextOffset?, sha256, mimeType?, text \| blob (base64), url?}`; gated as `reeve.transfer.pull`; `-32602` for a name that is not a clean relative path or an offset past the end (section 8.4) |
| `reeve.resources.file` | `path, offset?, url?` (`target` accepted and ignored on a daemon; `url: false` asks no signed download, so nothing is copied for the page) | one page of a file on the node by its path, as the file is: `{size, offset, nextOffset?, pageSha256, mimeType?, text \| blob (base64), url?}`; gated as `reeve.transfer.pull`; `-32602` `path` for a directory or a non-regular file, `-32602` `offset` past the end (section 8.4) |
| `reeve.pair.request` | `nodeId, signingKey, encryptionKey, surfaces[], clientInfo`, `owner?` (the caller's wish; the owner decides at approve) (the keys base64, 32 bytes each); signed with the key in `signingKey`, `keyid = nodeId`; no bearer and no principal needed (section 8.8) | `-32001` with `data:{pending:true, pairingId}` once recorded; `-32001` without `pending` when the signature does not verify; `-32602` for a key of the wrong size, a `nodeId` that is not derived from `signingKey`, or a surface that is not `exec`, `delegate` or `transfer` |
| `reeve.pair.poll` | `pairingId`; signed with the request's own signing key | `{token (sealed, base64url), surfaces}` once approved, delivered once; `-32001` with `data:{pending:true, pairingId}` while pending, with `data:{denied:true, pairingId}` once denied, with no data for anyone else or after delivery |
| `reeve.pending.list` | none | `[{pairingId, nodeId, surfaces, clientInfo?, firstSeen, state: pending \| approved, owner?, approvedAt?}]`, oldest first; the owner's |
| `reeve.pending.approve` | `pairingId, surfaces?[], owner?` | `{pairingId, nodeId, surfaces, owner, state:"approved", firstSeen, decidedAt}`; `-32602` for an unknown or already approved id or an empty or unknown surface; the owner's |
| `reeve.pending.deny` | `pairingId` | the same record with `state:"denied"`; the owner's |
| `reeve.pairings` | none | `[{nodeId, surfaces, owner, createdAt, lastSeen}]`: every approved pairing (an implementation extension for `reeve pairings`; the token hash and the key stay in the store); the owner's |
| `reeve.revoke` | `nodeId` | `{}`; `-32602` for a node that is not paired; the owner's |
| `reeve.upgrade.prepare` | `target, version?` | Plan with `upgrade{version, asset{os, arch, name, url, sha256, size}, manifestHash, binary}`, `needsApproval:true`, `approvalKinds:["upgrade"]` (plus what the policy adds); `-32602` for `version` not the manifest's, `-32011` for a manifest that does not verify, no asset for this platform, or no release key pinned |
| `reeve.upgrade.run` | `planId` | Job: `downloading`, `verifying`, `swapping`, `restarting`, then `completed` once the new binary answers `hello` with the version; any failure `failed` with `upgrade_failed` and the previous binary keeps running |
| `reeve.upgrade.rollback` | `target` | `{binary, previous, restarting}`; the owner on the control endpoint only, `-32601` for anyone else; `-32011` when there is no `reeve.prev` |
| `reeve.lease.acquire` | `resource, ttlSec` | `{resource, expiresAt}`: the caller holds the resource until `expiresAt` (RFC 3339 UTC to the second, now + `ttlSec` rounded up); the holder re-acquires to extend from now; another principal's live lease is `-32013` naming the resource and the expiry, never the holder |
| `reeve.lease.release` | `resource` | `{resource}`; the holder's release, and the owner's of anyone's; anyone else on a live lease is `-32002` with rule `lease.holder`; a free resource is idempotent |
| `reeve.doctor` | `target?` | `{findings:[{subject, state, fix?}]}`: `agent.<name>` `missing`, `unsupported` (the binary is there and older than the adapter speaks; the fix is the adapter's reason, then the vendor's installer), `unverified` (newer than the adapter's verified version; a delegate runs, the fix says why that is safe), `auth-expired` (the vendor's login is the way in and there is none), `secret-missing` (the agent's provider reads its key from an environment variable the environment lacks; the fix is `reeve secret set <env_key>`, or the variable in the daemon's environment) or `config-refused` (the vendor refuses the node's own configuration — a line it no longer takes, a provider it cannot find — so a delegate would run on the vendor's defaults; the fix is the vendor's text, which names the file and the line), `profile.<name>` `endpoint-unreachable` or `secret-missing`, `network.tls` `plaintext`, `policy.repos.allow` `empty` (no root allowed, so every exec plan is refused) or `narrow` (the list leaves `home://` out, so an exec that names no cwd and a pull from the home are refused; the fix says so and names the two ways out), `policy.delegate.allow` `empty` (the list names no agent this node has, so every delegate plan is refused as `delegate.allow`), sorted by subject; dials only, no model call |
| `reeve.setup.prepare` | `target, agent` | Plan (op `exec`) whose command is the vendor's installer for the platform, verbatim: `home://` (the daemon's choice, which `repos.allow` is not asked for), 900 s, `egress:true`, `needsApproval:true` and `approvalKinds:["install"]` whatever the policy says; run through `reeve.exec.run`; the card is re-probed when the job ends |
| `reeve.profile.list` | `target?` | `{profiles:[{name, origin: file\|set, default, codex?, claude?}]}`, sorted by name; the sections as declared (names and URLs, never a value) |
| `reeve.profile.set` | `target, name, spec` | Card (re-signed); `-32602` `spec` for a profile the file's rules refuse |
| `reeve.agent.configure` | `target, profile, verify?` (verify defaults to true) | Job of kind `configure`: `finalizing` runs the verify call; `completed`, or `failed` with reason `verify` and the vendor's error text, the previous default untouched; under `policy.configure: approval` it waits `auth-required` on a `configure` request first |
| `reeve.agent.login` | `target, agent` | Job (op `agent.login`): codex runs `codex login --device-auth` and carries its URL and code in one `auth.required` event, then `completed`, or `failed` with reason `login`, `region_blocked` (the vendor's endpoint refused the device code by region or network; the text names the ways that need no login) or `timeout`; `-32602` when the agent's credential is not the login — a third-party provider, an API key in the environment, a cloud provider — or its provider's key is missing, with the key named; claude ends `failed` with reason `interactive` and the setup-token finding (8.7) |
| `reeve.secret.set` | `name`; the value only in the request header `X-Reeve-Secret`, exactly once, as `b64:` + base64url (RFC 4648 section 5, unpadded) of the value, on every surface (the control endpoint and over TLS); no `target` (the CLI dials the paired node itself, and no daemon forwards a secret); the owner only (the control socket, a node approved with `--owner`, `owner.nodes`), -32601 to anyone else; not an idempotent method | `{name, setAt}`, setAt RFC 3339 UTC to the second; -32602 `invalid_params` naming the header when params carry `value`, or the header is absent, duplicated or not the encoding; -32602 `value` when over 64 KiB or refused by the store |
| `reeve.secret.delete` | `name` | `{name}`; the owner only, as above |
| `reeve.secret.list` | `{}` | `{names[]}`; the owner only, as above; no `target` |
| `reeve.stop` | `{}` | `{stopping}`: the daemon shuts down as on SIGTERM (jobs cancelled, the store flushed, exit within 10 s) once the answer is out, so a manager's restart never races it; the owner only, on every surface (the control endpoint, a node approved as an owner), never in `hello`'s `methods`, `-32601` for anyone else; no `target`; not an idempotent method. `reeve service install|uninstall` is the caller |

Rules:

- `profile.list`, `profile.set` and `agent.configure` pass for the owner, or for a paired principal with the `delegate` surface; then `policy.configure` decides (8.6). A `target` naming another node is `-32602`: route it through the proxy.
- `reeve.pair.request` and `reeve.pair.poll` stand on their own signature (section 8.8): the daemon dispatches them before any principal is resolved, verifies the signature against the key the request itself carries or was recorded with, and tells a caller that proved nothing only `-32001`. Every other method needs a resolved principal.
- `pending.list`, `pending.approve`, `pending.deny`, `pairings` and `revoke` are the owner's (the control socket, `owner.nodes`, an approval with `--owner`, `owner.logins`); from anyone else they are `-32002` with rule `surface.exec`, whatever the pairing granted. `approvals.*` are the owner's surface the same way.
- `exec.*` passes for the owner, or for a paired principal whose `surfaces` include `exec` (otherwise `-32002` with rule `surface.exec`), and the policy's gate 2 decides the same again per plan. `jobs.get`, `jobs.list`, `jobs.cancel` and `jobs.events` are readable by every paired principal, and `jobs.cancel` on another principal's job is `-32002` with rule `job.principal`; `jobs.track` and `jobs.where` are the owner's (the control endpoint, or a paired owner's principal), anyone else getting `-32601`.
- `lease.acquire` and `lease.release` pass for any resolved principal, the owner or a paired peer (section 10), the holder being the caller's subject; the owner may release any lease. Both are answered only by a daemon with a job store (`-32601` otherwise), neither is an idempotent method (section 4 stays the four), each changes the card at once (section 5), and an acquire, a release and a refused release are audited with kind `lease`; a busy acquire changes nothing and is not. No CLI verb and no MCP tool reach them.
- A peer daemon (a principal that is not the owner) MAY call `describe`, `fleet`, `place`, `transfer.*`, `lease.*`. `delegate` from a peer without the `delegate` surface, and `exec.*` from one without `exec`, are `-32002` with rule `surface.exec`.
- `place` passes for every resolved principal, as `fleet` does, and is the proxy's `place` tool's one RPC (section 12): the proxy does not evaluate client-side. The tool's `field` description names `leases` with its ops (section 5).
- `jobs.events` answers at once when the job is terminal, whether or not `waitMs` has elapsed: nothing more will arrive. While the job runs, it waits for an event or `waitMs`.
- `approvals.decide` validates the outcome before anything else: an option that was not offered is `-32010` even on a request that was decided already, and a decided request cannot be decided twice (`-32602`).
- `exec.run` re-evaluates the policy against the symlink-resolved `cwd` before the process starts, under the rules in force now: a rule that changed since `prepare`, or a directory whose `..` or symlinks leave the allowed root, ends the job `rejected` with `policy_denied` and the rule.
- A job that waits for an approval is `auth-required`; cancelling it then ends the job `canceled`, and every pending request is recorded as `cancelled` with an `approval.resolved` event. A daemon that dies fails its non-terminal jobs at the next start (`daemon restarted`), with the same events.
- The approval request's `subject` echoes the whole exec plan (command, cwd, env, stdin, timeout, egress): the human approves exactly what the plan hash binds.
- `jobs.events` `cursor` and `nextCursor` are JSON numbers (the event `seq`); `waitMs` is capped at 30 000, and one answer carries at most 500 events and about half of `MaxBody`: a client reads a long log with the cursor.
- An output line longer than 64 KiB arrives as several `log.line` events, and lines are written in batches, so a terminal `job.phase` is never followed by late lines. For an exec job the terminal `job.phase` payload is `{phase, reason?, rule?, detail?, exitCode?, durationMs?, stdoutTail?, stderrTail?}`, the tails being the last 4 KiB of each stream (the 1 MiB tails and the full streams are in the job's artifact files); `rule` and `detail` name the policy rule that ended it when one did, as prepare's refusal does, and no `exitCode` or `durationMs` is claimed for a job that started no process; the job record's `result` carries the same fields with the last 64 KiB of each stream; `payload.summary` arrives with the job summary (M6).
- `jobs.events` with `waitMs` long-polls up to that many milliseconds for new events; it is how `job_events` implements waiting without a stream.
- `upgrade.prepare` and `upgrade.run` pass for the owner, or for a paired principal with the `exec` surface; the plan always needs an approval of kind `upgrade`, which no policy removes (8.9). `upgrade.rollback` is the owner's on the control endpoint, and `reeve.stop` is the owner's on every surface, never advertised.

## 8. Flows

### 8.1 exec with an approval

```
client                              daemon
  | exec.prepare {...}                 |
  |----------------------------------->| policy gates 2-4 evaluated on the plan
  |<-- Plan{planId, hash, needsApproval:true, approvalKinds:["egress"]}
  | exec.run {planId}                  |
  |----------------------------------->| recompute hash == stored; mismatch -> -32006
  |<-- Job{state:"auth-required"}
  |                                    | event approval.requested{requestId:"q-3", options:[...]}
  | approvals.decide {jobId, requestId:"q-3",
  |                   outcome:{outcome:"selected", optionId:"allow-once"}}
  |----------------------------------->| optionId offered? no -> -32010; yes -> approval.resolved,
  |                                    | run the STORED plan
  |<-- Job{state:"working"}            | later edits to cmd/cwd by anyone are ignored
```

Without approval needs, `exec` is `prepare` + `run` in one call. No decision within the window ends the job `rejected` with `approval_timeout`.

Over the stdio face the pause usually costs no second call: the face puts the request to the user in the client's own dialog — an elicitation whose message is the request's title and description and whose one field is the offered `optionId`s — and the option the user picks goes to `approvals.decide` as `selected`, then the call carries on to the terminal Job. The answer never passes through the agent. A client that declares no elicitation, one that answers `decline` or `cancel` (a controller with no dialog answers `decline` without showing anything), or one that names an option the request did not offer has answered nothing: the request stays pending on the daemon and the call returns `approval_required` exactly as before. The daemon's stateless HTTP face has no way for a server-to-client request to come back and never asks. A command request's third option, `allow-for-session`, is for the command an agent reaches for every turn: the daemon remembers it for the exact plan (section 5), so the next exec of the same command in the same cwd runs with no request, on the record.

### 8.2 delegate

```
delegate{target, agent, task, repo:"home://src/api", sync:"wip"}
  -> Job{state:"working", phase:"syncing"}
     phase syncing: the pushed bundle is cloned into a worktree (8.3),
                    or a repository on the target gets a detached worktree
     phase running:  adapter starts the agent; events flow (section 9)
     phase finalizing: diff + artifacts + usage; state completed | failed
```

Approval routing inside the MCP face has three shapes (section 12): MRTR when the client declares it, an elicitation inside the call when the client declares elicitation (the stdio face; section 8.1), otherwise an `approval_required` tool result plus `approve`. All carry the ACP-shaped request.

`reeve.delegate` creates the job with no approval up front: the policy reads the plan (the `delegate` surface for a paired principal, `policy.delegate.allow` for the agent — every agent when the file names none, which is the shipped policy, since the pairing, the surface and the agent's own installed check have already been asked; exactly the named agents when it does — `repos.allow` for a repository; no repository is a scratch worktree under the data root, which needs no rule). The agent must be installed on the target and logged in: one that is not installed is `invalid_params agent`, one that needs a login or its provider's key ends the job `failed` with reason `auth_required` (the vendor's login command, or the key's name, in a `log.line`), and one whose own configuration its vendor refuses — so a delegate would run on the vendor's defaults — ends `failed` with reason `agent`, the vendor's text in a `log.line`. `reeve.hello` offers `reeve.delegate` only when the target has an agent to hand a task to.

`sync` is `wip` (HEAD and the uncommitted work), `head` (HEAD only) or `none`. With `wip` or `head` the repository travels as a bundle the proxy pushes before the call and names in it (8.3), so `repos.allow` is not asked: the agent works in a worktree under the target's data root, and a paired principal may use only its own pushes. With `none` the repository is read on the target, under `repos.allow`.

The thread's sandbox is the vendor's own, gated to the worktree: the adapter asks Codex for `workspace-write` and `on-request` (a profile's `-c sandbox_mode` / `-c approval_policy` is the thread's value instead, and the two that would switch the vendor's gate off are refused at 8.6), so an edit inside the worktree runs unasked and a request still comes for what the sandbox would refuse — the network, a write outside the worktree. A permission request from the agent pauses the job in `auth-required` (section 6) with the request on the job; the agent resumes once it is answered, and a `cancelled` outcome ends the job `canceled`. The adapter's events are the job's: `agent.message`, `tool.call`, `tool.result`, `file.edit` and `log.line`, each text cut at 64 KiB. A Codex permission request carries no option ids of its own, so the options offered are the vendor's decisions (`accept`, `acceptForSession`, `decline`, `cancel`) with the ACP kinds, and the chosen id is returned as the decision.

Finalizing writes `changes.patch` and the files the agent put under the worktree's `outputs/` (a secret-looking name left out, a file over `transfer.maxFileBytes` skipped) into the job's artifact directory (8.4), commits the agent's changes on the base as `headCommit`, and records `usage.report`, the vendor's `sessionId`, the diffstat and the final message on the job. A turn the agent could not finish ends the job `failed` with reason `agent`, or `canceled` when the orchestrator stopped the turn, keeping the message, usage and artifacts it produced. The ceiling is `timeoutSec`, else `durations.maxSec`, else the default of section 15, and ends the job `failed` with reason `timeout`. It is the agent's time, not the human's: it stops while a permission request waits (section 6) and goes on from where it stopped once the request is answered, the job's `deadline` moving by the wait; the wait itself is bounded by the approval window, which refuses the request when it closes. Until bundles arrive, `sync` is `none` (the repository's HEAD as the target has it); `wip` and `head` are `invalid_params sync`, and a `profile` is `profile_unknown`.

### 8.3 transfer

Precondition: the manifest is computed on the originating side by the local `reeve mcp` proxy, never on the target. A remote daemon cannot read the orchestrator's disk; a direct remote-HTTP MCP connection therefore has no local push and pull.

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
   any mismatch -> -32008, the staging directory is discarded whole; a manifestHash that is not the one the
   manifest call answered is -32008 manifest_hash and keeps the record for the right one
```

Pull: `transfer.pull{target, jobId, glob}` (or `paths` under `cwd`) answers the manifest and one signed URL per artifact:
`/v1/transfer/{tx}/file?path=&exp=<unix>&sig=<hex>` where `sig = HMAC-SHA256(K, "{tx}|file:{path}|{exp}")`, `K` a key derived
from the node key (HKDF); a chunk signs `{tx}|{n}|{exp}`, the whole pull as `bundle.tar` signs `{tx}|bundle.tar|{exp}`. Valid 10 minutes;
a bad signature is 403 `url_signature`, an old one 403 `url_expired`. The proxy downloads and verifies against `sha256` before writing locally. A pull takes one of two forms. A job that has ended keeps its artifacts where they are (immutable by contract, 8.5): the record holds only the manifest and a download reads the files under `artifacts/{jobId}/`. A pull by `paths`, and a pull of a running job's artifacts so far, takes a **snapshot**: the target copies each file under the transfer's own directory while hashing it, so the manifest's `sha256` is by construction the hash of the bytes every download answers, whatever the source file does afterwards; the copy is kept `transfer.pullTTL` (24 h by default) for a resumed download, and the store holds at most `transfer.storeMaxBytes` (20 GiB) of snapshots, the sweep dropping the least recently read first, never a push in flight nor a snapshot still being copied, and keeping the newest even alone over the cap. `paths` name files under `cwd`, the home by default; when every path is absolute no `cwd` is needed, the shallowest directory among them is the root (one pull reads under one root: a path outside it is `-32602` `cwd`, pull the files of one directory at a time or name the cwd, and a relative path beside an absolute one needs the cwd said). An entry of `paths` with `*`, `?` or `[` is a glob, relative to `cwd` (an absolute or `home://` one is `-32602` `paths`), matched as a job's `glob` is (against the path, its base name and every suffix at a part boundary; `**` names everything under `cwd`): directories, links and other entries that are no regular file are skipped (a link's target is pulled by its real path), secret-looking names too, the walk reads only the directory the glob's literal prefix names, is cut after 10 s (`-32602` `paths`, naming a narrower `cwd`), and a pull names at most `transfer.maxFiles` (4096) files, glob matches included (`policy_denied` `transfer.maxFiles`). The signed `/file` URL of a pull answers HTTP range requests (RFC 9110): `Accept-Ranges: bytes`, an `ETag` of the file's sha256, a `Range` request as `206` with `Content-Range` or `416` past the end, `If-Range` checked against the ETag, so a client resumes with `Range: bytes=N-` and `If-Range`, and `curl -C -` or `wget -c` work against the URL with no reeve code on the client; a push's `/file` streams as before, with no ranges. A URL stays valid 10 minutes: an interrupted download asks for the pull again, and a snapshot's ETag, the same sha256, lets the client go on from the bytes it already holds. The proxy's download of a file keeps a partial beside its target under `dest`, named `.<base>.<sha12>.part` for the first twelve hex characters of the manifest's sha256, and resumes from the bytes it holds: a partial of 0 < N < size asks for the rest with `Range: bytes=N-` and `If-Range: "<sha256>"`; a `206` hashes the held prefix first and appends the rest, a `200` (an ETag that changed, or a push's file, which streams) starts the file over, and a `206` whose `Content-Range` does not start where the partial ends is `pull_read` with the partial kept, and a partial as long as the file is hashed whole before anything is asked. Nothing lands without the whole file's sha256: a partial whose bytes were proven wrong is removed at once, one left by a timeout or a dropped link stays for the next pull of the same file, as does one the target refused to answer for (a URL that expired, a snapshot the store dropped, a busy or failing target: `403`, `404`, `429`, a `5xx`; a `416`, the file shorter than the partial, goes), one of another content beside the same target is removed, and one left by a pull nobody resumes is the caller's to remove, as anything under their `dest` is. A target that appeared under `dest` during the download is not replaced: `dest_exists`, the verified partial left beside it. The `pull` tool answers the files' progress as section 12 says. `fetch` asks the target to download itself: `transfer.fetch{url, dest, sha256}` is a job (Op `transfer.fetch`) through the gates as an exec plan is, the `transfer` surface, the dest under the policy's roots, and egress since a fetch is egress by definition (`policy.egress` deny is `policy_denied` with the rule `egress`, ask pauses the job `auth-required` with an `egress` approval whose subject is the whole plan: the url, the dest, the sha256). The bytes stream into `dest.part-{jobId}` beside dest, capped at `transfer.maxFileBytes` and `durations.maxSec`; only a 200 whose bytes hash to the plan's sha256 is renamed onto dest. A job ends `failed` with `fetch_http`, `fetch_hash`, `fetch_too_large`, `dest_exists` (a fetch never overwrites), `dest_write` or `timeout`, `rejected` when the human refused, `canceled` by `jobs.cancel`; nothing of a failed fetch is left behind.

A git repository travels as a bundle. The proxy builds it on the originating side: `HEAD` and the branch it names (a clone of a bundle without a `HEAD` entry would guess its branch from its own `init.defaultBranch`), plus for `sync: wip` the dirty tree as a WIP commit (`reeve: WIP`) made through a temporary shared clone and a temporary index, so the user's index, HEAD and refs are never touched, and ignored files are not sent, as a commit would not send them. The bundle is one file, pushed like any directory, and then named in `reeve.delegate`: `sync`, `bundleTx` (the push's transfer id on the target) and `baseCommit` (the WIP commit for wip, the repository's HEAD for head); `repo` is kept only to name the worktree. The target refuses, with no job: a `sync` that is not none, wip or head; wip or head without `bundleTx` or `baseCommit` (40 or 64 lowercase hex); a push that is not landed, is not a push, carries other than one file, or belongs to another principal (`policy_denied`); a `bundleTx` or `baseCommit` with `sync: none`. The plan has no `repo` and carries the push's manifest hash in `transfers`, so an approval binds the exact bundle. In the syncing phase the bundle is verified (`git bundle verify`), cloned into `worktrees/<name>-<jobId>/` under the data root and put at `baseCommit` (checked out for wip; for head the bundle's HEAD must be it). The worktree holds the bundle's bytes: the clone runs with `core.autocrlf=false` and records it, so the target's git does not rewrite line endings (Git for Windows would check out CRLF); a repository that wants CRLF says so in `.gitattributes`, which still holds. Otherwise the job fails with reason `worktree` and nothing stays behind. A bundle over `transfer.confirmBytes` is refused up front as `policy_denied transfer.confirm_bytes` and the push is discarded: delegate does not confirm, and a bundle confirmed by hand with the push tool cannot be attached to a delegate yet, so a repository that size needs a higher limit on the target.

### 8.4 Artifacts without a local proxy

An orchestrator with no local disk (a web or phone client connected directly to the daemon) reads a job's artifacts through MCP resources. A job's artifacts are the files under the job's artifact directory, `<data home>/artifacts/{jobId}/`, where `exec` writes stdout and stderr and a delegate its patch and outputs (8.5), the ones `transfer.pull` by `jobId` serves; a secret-looking name is left out of every listing, since nobody asked for it by name.

MCP 2026-07-28 has no resource containers, and a `resources/read` answer carries text or blob contents only, so there is neither a listing of a container nor a `resource_link`. The face offers:

- `resources/list` answers one resource, `reeve://jobs`; `resources/templates/list` answers `reeve://job/{jobId}/artifact/{+name}` and the file templates: `reeve://home{+path}` and `reeve://file{+path}` on a daemon, `reeve://node/{target}/home{+path}` and `reeve://node/{target}/file{+path}` on a proxy.
- `resources/read` on `reeve://jobs` is the caller's jobs that left artifacts, the most recent 50, each with its state and its artifacts (`name`, `size`, `mimeType`, `uri`), as JSON text. The owner sees every job; a paired principal sees only the jobs it submitted.
- `resources/read` on `reeve://job/{jobId}/artifact/{name}` is one page of the artifact: at most 1 MiB, `text` when the page is valid UTF-8 and `blob` otherwise, with `_meta.reeve` carrying `size`, `offset`, the whole artifact's `sha256`, `nextOffset` while a page remains, and `url`, a signed download of the whole file as a `pull` answers, for the first page of an artifact larger than a page (a caller sending `url: false`, the stdio proxy, gets none and opens no pull). The request's `_meta.reeve.offset` names the page; absent is the first. Through the stdio proxy there is no `url`: the proxy owns the connection, and the client pages. An empty artifact reads as a page with neither `text` nor `blob`; an artifact over `transfer.maxFileBytes`, which the store would not take for a pull, is read in pages only, without a `url`. A job's directory may hold a link out of it: the listing leaves it out as it leaves a secret, and reading it by name is refused as a pull refuses it. An artifact's `url` is a snapshot pull while the job is still running (as `reeve.transfer.pull` by `jobId` snapshots) and an in-place pull once the job has ended.
- `resources/read` on a file template is one page of any one file on the node, named by its path as a pull's `paths` entry would spell it: `reeve://home/logs/a.log` is `home://logs/a.log`, `reeve://file/var/log/a.log` is `/var/log/a.log`, and the node forms put the node first. The page is read from the file as it is: at most 1 MiB, `text` or `blob`, `_meta.reeve` carrying `size` as the file was when read, `offset`, `nextOffset` while a page remains, `pageSha256` of the bytes carried (there is no whole-file `sha256` to claim: a file on disk may still be written; `pull` is the way to fetch a whole file verified against its manifest), and `url` on the first page of a file larger than a page while it is under `transfer.maxFileBytes`, a signed download of a snapshot pull of that one file (a `GET` answers the whole file, a `Range` a `206`), dropped through the stdio proxy, which asks for none (`url: false`); when the store refuses that download (over `transfer.maxBytes`, a copy that failed) the page still answers, without `url`, the refusal audited as a pull's. The path is refused at the face as `-32602` `target` (a node form whose target is not a node name or id) or `path` (no leading slash, a NUL, a backslash, a `..` segment, or a glob: a file resource names one file, `pull` expands a glob); a relative spelling never reaches the daemon. The read goes through the gates a `pull` does with the pull's refusals: a sensitive name, a path outside every `repos.allow` root, a directory.

All go through the gates a `pull` does (the `transfer` surface, the policy over the paths, audited as `pull`), and a refusal is a JSON-RPC error with reeve's code and data, since a `resources/read` answer has no `isError`. (The Go MCP SDK, v1.8.0, reserves `-32003` and `-32004` for its own connection-closed sentinels, so a Go SDK client reports a `target_unavailable` or `stale_card` error from `resources/read` under that name; the error still carries reeve's code and data.) The proxy itself uses `reeve.resources.list`, `reeve.resources.read` and `reeve.resources.file` (section 7).

### 8.5 Returning results

Three kinds of result travel by three channels:

| Kind | Examples | Channel |
|---|---|---|
| summary | terminal state, diffstat, usage, the agent's final message, `sessionId`, `baseCommit`, `headCommit` | the Job object: `jobs.get`, `tasks/get`, or the terminal `job.phase` summary |
| process | messages, tool calls, edits, approval requests, log lines | the event stream (section 9) |
| bytes | `changes.patch`, test results, build output, stdout beyond 1 MiB | artifacts on the target, listed on the job with `size` and `sha256`, fetched with `transfer.pull` or `resources/read` (8.4) |

Finalizing on the target: the daemon stages the worktree (`git add -A`) and diffs it against the WIP commit the orchestrator sent, so untracked files are included; writes `changes.patch` and the declared outputs under `artifacts/<job-id>/`; commits the agent's changes on top as `headCommit`; emits `artifact.created` per file, then `usage.report`, then `job.phase` with the summary. The orchestrator applies the patch to the same base locally, or pushes the branch from the target. A failed finalization ends the job `failed`, but the agent's message, usage and the artifacts already written stay on the job.

### 8.6 Profiles: model and endpoint changes from the orchestrator

A profile is a named set of runtime overrides kept by reeve on the target (`agent_profiles` in `reeve.yaml`) and compiled when the daemon starts the agent: Codex as `--config key=value` arguments after the subcommand (including inline `model_providers.<id>` tables, `model_provider`, `model`, `model_reasoning_effort`; `--profile` is not among `app-server`'s options, so it is not used); Claude Code as environment (`ANTHROPIC_MODEL`, `ANTHROPIC_BASE_URL`, `ANTHROPIC_AUTH_TOKEN` or `ANTHROPIC_API_KEY`, `ANTHROPIC_CUSTOM_HEADERS`). The vendor's own configuration files are never written: a delegate runs on what the target's user configured — codex's `~/.codex/config.toml` (`$CODEX_HOME` when set), Claude Code's settings — with the profile's overrides on top, so a node whose codex talks to a third-party `model_provider` runs as it is, and a profile is only what changes from that.

The credential follows the same rule. A provider's key, or an API key, is read from the environment at request time, and reaches a run three ways: the daemon's own environment (what launchd, systemd or the Scheduled Task starts it with), a profile that names the secret (a codex provider's `env_key`, a `*_FROM` key in a claude `env`), or a held secret under the very name the agent reads — `reeve secret set ZAI_API_KEY` for a codex provider whose `env_key` is `ZAI_API_KEY`, `OPENAI_API_KEY`, Claude Code's `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN` or `CLAUDE_CODE_OAUTH_TOKEN`. The last needs no profile to name it, and only those names flow: nothing else in the store reaches a run. Detect (section 14) runs in the same environment, so what doctor, the card and a delegate say agree.

Three scopes: `delegate({profile})` applies to one job; `agent.configure({target, profile, verify:true})` changes the machine default and is a policy mutation (approval per `policy.configure`, audit row, card updated); the orchestrator loops over targets for a fleet change. `profile.set` upserts a profile from the orchestrator.

Where the two live (M5.3): a profile set over RPC is kept in `<home>/profiles.json` and shadows a profile of the same name in `reeve.yaml`, which reeve never rewrites; the machine default is `<home>/agent_default.json` (`profile`, `setBy`, `setAt`), read at every use, and wins over `policy.delegate.defaultProfile` for the agents the profile covers. The gate for both is the owner, or a paired principal with the `delegate` surface, then `policy.configure`: `owner` refuses a non-owner (`-32002` `configure.owner`); `approval` makes `agent.configure` wait `auth-required` on a `configure` request the owner decides, while `profile.set` is refused (`configure.approval`), a profile being configuration the owner sets on the machine. `verify` is one minimal model call per agent the profile covers ("Reply with exactly: OK", two minutes, every permission request denied, so the call runs no tool) under the compiled profile; the first failure ends the job `failed` with reason `verify` and the vendor's text prefixed with the agent's name, and the default is written only after every call passed, which is the whole of the rollback: the previous default was never replaced. `profile_set` refuses a spec that carries a literal secret before it leaves the proxy (8.6: tool arguments end up in orchestrator transcripts).

```
agent_profiles:
  gateway:
    codex:  { model: gpt-6.1-sol,
              provider: { id: gw, base_url: https://llm.internal, env_key: LLAM_KEY, wire_api: responses } }
    claude: { model: claude-sonnet-5,
              env: { ANTHROPIC_BASE_URL: https://llm.internal, ANTHROPIC_AUTH_TOKEN_FROM: LLAM_KEY } }
policy:
  delegate:  { default: codex, defaultProfile: gateway }
  configure: approval          # owner | approval
```

- A profile names secrets (`env_key`, `*_FROM`); it never contains values. Values live in the target's OS keychain, set once by `reeve secret set NAME [--target <node name or id>]` (CLI only; reads stdin; sends the value in the `X-Reeve-Secret` header, base64url, over the control endpoint, or over TLS to a paired node that approved this machine as an owner). They MUST NOT appear in cards, events, logs, audit rows or idempotency storage, and there is no MCP tool for them, because tool arguments end up in orchestrator transcripts.
- A secret's value lives in the target's OS keychain where the platform has one: the login keychain on macOS (one generic password under the service `reeve`, account `sha256(nodeId/name)`), Credential Manager on Windows (`reeve/<digest>`), the Secret Service on Linux through `secret-tool`; otherwise, or when the keychain cannot hold it (macOS: the `security` prompt carries one line of at most 128 bytes; Windows: a 2560-byte blob), it is sealed on disk under `<home>/secrets` with a key derived (HKDF-SHA256) from the node's encryption key, one 0600 file per name. The sealed index records per name which backend holds the value (`file` | `keychain`), so a mixed store reads each value from where it was written and nothing moves by itself: a name keeps the backend it was first written under; `secret rm` then `secret set` moves it. `secrets.backend` in `reeve.yaml` is `auto` (default: the keychain where the platform has one, the files elsewhere), `keychain` (serve refuses to start without one, naming the key) or `file`. A keychain that cannot be reached is an error naming the digest of the item, never a fallback to a file under the same hash; an index entry whose item is gone reads as not set, so `doctor` says so. The value reaches the platform tool on stdin only, and never a process argument, a log line, an error text or an audit row. `reeve secret set NAME` reads the value from stdin and hands it to the local daemon over the control endpoint; `reeve.secret.set`, `reeve.secret.delete` and `reeve.secret.list` exist on that face only, answer the owner only, are audited by name and are neither advertised in `hello` nor an idempotent method (nothing of them is recorded); over TLS they answer an owner principal only (a node approved with `--owner` or in `owner.nodes`), -32601 to every other paired node. The header is not among the signed components of section 3: TLS is its integrity over the network, and a plaintext trusted-network pairing carries it in the clear as it does the bearer. A profile that names a secret the target does not hold refuses `delegate` with `invalid_params` naming the secret, before any job exists; `profile_unknown` names a profile the file does not define. `codex.extra` may not set `approval_policy=never` or `sandbox_mode=danger-full-access`: Codex's own gates stay on.
- `verify` runs one minimal model call under the new profile before the switch is committed; failure restores the previous profile and puts the vendor's error text on the job. Known limits are reported as doctor findings, not guessed away: a codex provider's `wire_api` is `responses` — the one protocol codex speaks, `chat` having been removed in 0.95.0 and refused at config load, so a profile naming it is refused before that — and must match what the endpoint serves (a gateway that speaks only Chat Completions needs a translator in front of it); behind a non-Anthropic `ANTHROPIC_BASE_URL`, Claude Code turns off Remote Control and some connectors.
- `delegate.default` picks the agent when a call names none; placement falls back along `delegate.defaultProfile` when an agent's `auth` is `expired`.

### 8.7 Setup, doctor and login assistance

- `doctor` turns cards into findings: an agent missing, `auth: expired` — the vendor's login is the way in and there is none, or the agent's provider needs a key the environment lacks (`secret-missing`, the fix `reeve secret set <env_key>` or the daemon's environment; never the login) —, an agent whose own configuration its vendor refuses (`config-refused`, the fix the vendor's text, which names the file and the line; a login is never the fix), a profile whose endpoint fails, a network without TLS. Each finding carries the exact fix: the vendor's official install command for the platform, the login command or the key's, the policy key. An agent whose credential is a third-party provider's key, an API key or a cloud provider in the environment is `ok`, with no finding.
- Doctor also reports an available reeve release (M6.2): subject `reeve`, state `outdated`, fix `reeve upgrade: reeve <want> is available (this node runs <current>)`, which `reeve doctor` prints like any finding (`reeve  outdated  reeve upgrade: …`). It appears only when `upgrade.check` is on (8.9; the default), the signed manifest at `upgrade.manifestURL` resolves within 3 s under the release key pinned in the binary, and its version is newer than the daemon's by semver precedence (pre-releases included: `1.2.3-alpha.2` is newer than `1.2.3-alpha.1` and older than `1.2.3`). Equal, older, offline, 404, unsigned, unparsable or a build without the key give no finding and no error: an unreachable update server is not a finding about this machine. Only the manifest and its signature are fetched, once per doctor call, on the node doctor runs on (the daemon's own handler, which the proxy's `doctor` tool reaches with a `target`); nothing is downloaded and a model is never called.
- `setup.prepare({target, agent})` builds a plan whose commands are the vendor's official installers verbatim (Codex: `chatgpt.com/codex/install.sh` or `install.ps1`, `brew install --cask codex`, `winget install -e --id OpenAI.Codex`; Claude Code: `claude.ai/install.sh` or `install.ps1`, `brew install --cask claude-code`, `winget install Anthropic.ClaudeCode`), with `approvalKinds:["install"]`; approval is always required. The plan runs through the normal exec gates; the daemon re-probes and the card shows the result. Reeve hosts no binaries of its own.
- `agent.login({target, agent})` runs the vendor's login as a detached job. `codex login --device-auth` prints a URL and a code; they travel as `auth.required` events so the human completes the login from any device. Claude Code's login shows a URL and takes a pasted code on stdin; where that is impossible the finding names `claude setup-token` on a machine with a browser and the `CLAUDE_CODE_OAUTH_TOKEN` placement, with its known costs. The token lands in the vendor's own storage on the target; reeve never reads it. The login is refused before a job exists (`-32602`, saying why) where it is not the agent's credential: codex talks to a third-party provider or reads `OPENAI_API_KEY`, claude talks to Bedrock or Vertex or holds an API key or an auth token —, or the provider's key is missing, and the refusal names it, or the vendor refuses the node's own configuration, and the refusal carries its text (a login stores nothing the owner configured). A device login the vendor's endpoint refuses by region or network (its 403) ends `failed` with reason `region_blocked`, and the text names the ways that need no login.
- Landed (M6.1): the installer is one command for the platform: macOS with `brew` on the `PATH` takes `brew install --cask <name>`, Windows with `winget` takes `winget install -e --id <Id>`, otherwise the vendor's script (`curl -fsSL <url> | sh` or `| bash`, carried through `sh -c` because the runner has no shell; PowerShell `irm <url> | iex`). The four script URLs answered 200 to a HEAD on the day this landed; nothing was executed to learn that. The `install` kind is set whatever the policy decides, which still judges the command and the egress under the exec rules: a `commands.shell` rule refuses a pipeline unless the exact line is allowed, so a file that wants the script installer names it. The card is re-probed when the job ends, whatever way it ended. The device login's URL and code travel in one `auth.required` event, emitted once both are known (two seconds later, so the expiry line is with them); the pattern parsed is the one the guides publish, unit-tested, since observing it needs a real login.
- On the orchestrator machine, `reeve setup` (landed in M3.2) registers reeve into the Claude Code and Codex it finds on the `PATH` through their own CLIs, never by editing their files: `claude mcp add --scope user reeve -- <absolute reeve> mcp serve --home <absolute home>` (`--scope project` is Claude Code's; Codex has one scope, its own config file) and `codex mcp add reeve -- <absolute reeve> mcp serve --home <absolute home>`, each after `mcp get reeve` says the name is not registered. One line per CLI: registered, already registered, not found (with the vendor's install command) or failed. `--dry-run` prints the commands and runs nothing. The `setup` tool of section 12, which installs an agent on a target, is a different thing and lands with M6.

### 8.8 Pairing

Every machine owns an ed25519 signing key (`identity/node.key`; `nodeId = ed19:<first 8 bytes of the public key>`) and an X25519 encryption key (`identity/enc.key`). Reeve issues no keys; it records which nodes it trusts. The handshake below is implemented (M2.5a and M2.5b).

1. **Request.** The caller sends `reeve.pair.request{nodeId, signingKey, encryptionKey, surfaces, clientInfo, owner?}` signed with its signing key (`owner` is the caller's wish to be an owner of this machine: the owner decides at approval, and `reeve.pending.list` shows the wish) (`keyid = nodeId`) and carrying no bearer: there is no pairing yet, and the daemon dispatches the method before any principal is resolved. The server checks that both keys are 32 bytes in base64, that `nodeId` is derived from `signingKey`, that every surface is one of `exec`, `delegate`, `transfer`, and that the signature verifies under `signingKey` from the signed body. An unknown node is recorded as pending, in memory: `{pairingId (p- plus 12 hex), nodeId, signingKey, encryptionKey, surfaces, clientInfo, firstSeen}`; the reply is `-32001` with `data:{pending:true, pairingId}`. A signature that does not verify is `-32001` without `pending`. Any other call from an unknown node is `-32001`, with `data.pending:true` only when a request is pending for the key it signed with. Pending requests are not stored (a daemon restart forgets them; the caller asks again) and expire after `policy.pairing.pendingTTL`, 1 hour by default.
2. **Approval.** The owner approves on the device, over the control socket: `reeve.pending.approve{pairingId, surfaces?, owner?}`, which `reeve pending approve [<pairingId>] [--surface exec,transfer] [--owner|--no-owner]` sends. Surfaces are command-surface granularity: what the node may call, and the owner decides them whatever was asked; omitted, they are what the request asked for. `owner` omitted means true for the first pairing a fresh machine gets — no pairing with the owner bit and nothing in `owner.nodes`: the person at the keyboard is pairing their own machine — and false for one after that; `--owner` and `--no-owner` say it either way. The CLI's id is omitted when exactly one request waits. The daemon mints the token (32 random bytes, base64url), stores the pairing in bbolt under the node id (`nodeId, signingKey, sha256(token), surfaces, owner, createdAt, lastSeen`; the token itself is never stored), keeps the sealed blob in memory until the caller's poll takes it, and writes an audit row (`kind: pairing`). `--owner` makes the node an owner of this machine; a node id in `owner.nodes` is an owner whatever the approval said. `reeve.pending.deny` remembers the refusal until the request would have expired; `reeve.pending.list` shows the pending and the approved-undelivered requests, oldest first. An id approved already is `-32602`: revoke it to change it.
3. **Delivery.** The caller polls `reeve.pair.poll{pairingId}`, signed with the same key; another node polling the id gets `-32001` and learns nothing, not even that it exists. Once approved the server answers `{token, surfaces}` with the token sealed to `encryptionKey`: the blob is the ephemeral X25519 public key (32 bytes), the AES-GCM nonce (12 bytes), then the ciphertext with its 16-byte tag; the AES-256 key is HKDF-SHA256 over the ECDH shared secret, with the ephemeral and the recipient public keys as the salt and `reeve pair token v1` as the info; standard library only. Delivered once: a second poll is `-32001`. While pending the answer is `-32001` with `data:{pending:true, pairingId}`; once denied, `-32001` with `data:{denied:true, pairingId}`. The token never crosses the wire in the clear and is never printed. The caller opens it with `identity/enc.key` and keeps the credential in `identity/pairings.json` (0600, keyed by the server's node id: `url, token, name, surfaces, pairedAt`) until the OS keychain replaces that file in M5 (`reeve.pair.<server nodeId>`); that node id is also the pin the caller verifies the server's certificate with from then on (ARCHITECTURE, TLS trust). A credential under another node id at the same `url` is dropped when a new one is stored: a machine reinstalled is a new node, and its old credential is dead. `reeve pair forget <node-id|url|name>` drops one credential; the target's side is `reeve.revoke`. A node this machine holds a credential for is a peer (section 10), and the CLI calls `reeve.fleet.refresh` after storing one, so `reeve list` shows it at once. `reeve pair join <url#node-id>` is request, wait and store in one step: the argument is the pair line `reeve serve` prints on the target (`pair: reeve pair join https://<addr>:<port>#<nodeId>`, one per private address for a wildcard listener, none for loopback), so the node id after `#` is what the certificate is held to and nothing is compared by eye; a name is the one the daemon here found. It asks for the three surfaces unless `--surface` says otherwise.
4. **Use.** Every later request carries the bearer token and an RFC 9421 signature (section 3); the daemon resolves the two together or not at all. `reeve.revoke{nodeId}` deletes the pairing: the token and the key stop working together from the next request on, an approved token not yet delivered goes with it, and the audit chain gets a row. An unknown node is `-32602`.

**Owner.** The owner principals of a node are: the local control socket; the nodes in `owner.nodes` and the nodes approved with `--owner`; the logins in `owner.logins`; and, where the network supplies identity, the login the daemon resolves for itself at start through the Tailscale LocalAPI, which is an owner principal for that run (logged; `owner.logins` is read live and never written). `policy.configure: owner` means only these may change profiles and defaults; `approval` means any principal that passes the surface gate may propose and a human decides.

Cards follow the principal: no pairing and no recognized network identity, a trimmed card; paired or recognized, the full signed card; `profile`, `model` and `endpoint` only for an owner.

On a network that carries identity none of this is needed: the principal is the login or the client certificate, pairing is skipped, and signatures are optional.

### 8.9 Self-update

`upgrade.prepare{target, version?}` resolves the latest or the named release and returns a plan: version, the asset for the target's OS and architecture, its sha256, and the release manifest's signature. The manifest is signed with the project release key pinned in the binary (ed25519, minisign format) and lists every asset's sha256; HTTPS only. `upgrade.run{planId}` downloads, verifies the manifest signature and the asset hash, keeps the running binary as `reeve.prev`, writes the new one beside it, starts the new process, which must answer `hello` with the new version before the job completes. Any failure is `-32011` and the previous binary keeps running. `reeve upgrade --rollback` swaps back. Approval is always required (`approvalKinds:["upgrade"]`); an orchestrator loops over targets to upgrade a fleet. Reeve installs itself under its data root, `~/reeve/bin/reeve`, user-writable, so no administrator is involved either way.

Where it lives: the release publishes `manifest.json` and `manifest.json.minisig` beside the archives (`minisign -S -m manifest.json -x manifest.json.minisig`, trusted comment `reeve <version>`); the manifest names every asset's os, arch, file name, URL, sha256 and size; `upgrade.manifestURL` in `reeve.yaml` says where (default: the project's latest GitHub release). The key pinned in the binary is the minisign key line (`-ldflags -X …internal/upgrade.ReleaseKey=…`); a build without one answers `-32011` `no release key pinned`. `upgrade.run` downloads the archive (at most 256 MiB, HTTPS, plain HTTP to loopback only, every redirect hop under the same rule), checks its size and sha256, fetches and verifies the manifest again and requires it to hash to the plan's `manifestHash`, extracts the one `reeve` in the archive, and runs `<new> version`, which must print the plan's version before anything is swapped. Then `reeve.new` is written beside the running binary, fsynced, the running one is renamed `reeve.prev`, the new one takes its place, and the job says `restarting`. The handoff: the daemon starts the new binary detached as `serve --home <root> [--listen <addr>]` with `REEVE_UPGRADE_HANDOFF=<jobId>`, closes its listeners and exits; the new daemon waits for the address (at most 30 s), serves, asks `hello` over its own control socket, and completes the job only when the version matches. When it does not, the new daemon puts `reeve.prev` back, fails the job `upgrade_failed`, starts the previous binary with `REEVE_UPGRADE_HANDOFF=<jobId>:failed`, and stops: the previous binary keeps running. The job survives the restart (`jobs.OpenHandoff`); a plain restart fails a job left mid-handoff. The stream to the orchestrator breaks across the restart: it resumes by `Last-Event-ID` and reads the job's end.

`upgrade.check` in `reeve.yaml` (default `true`) says whether doctor looks for a newer release (8.7): `false` opts out, and a file without the key, or written before it existed, reads as `true`. The check resolves the manifest at `upgrade.manifestURL` under the pinned key within 3 s, once per doctor call; it fetches nothing else and never downloads.

**Running as a service** (M6.2). `reeve service install [--home H] [--listen ADDR]` registers the daemon with the user's service manager, per user and without an administrator (on Windows the firewall rule for a listener other machines reach is the one step that wants one, and `install` prints its lines when it is not elevated), so nobody starts `reeve serve` by hand. The service runs the reeve that installed it, by absolute path with symlinks resolved (never a name off the `PATH`), as `serve --home <H>`, with `--listen ADDR` only when given (otherwise the daemon reads `<H>/config/reeve.yaml` as `reeve serve` does); the data root and its `run` directory are created when missing; the unit carries the installer's `PATH`, because a manager hands its units a sparse one and the daemon finds the vendor CLIs on the `PATH`. What the manager gets:

- macOS: a LaunchAgent at `~/Library/LaunchAgents/dev.reeve.serve.plist` (label `dev.reeve.serve`, `RunAtLoad`, `KeepAlive` with a 5 s `ThrottleInterval`, output in `<H>/run/service.log`), an agent loaded already booted out, then `launchctl bootstrap gui/<uid> <plist>`, which starts it at once and at every login.
- Linux: a systemd user unit at `~/.config/systemd/user/reeve.service` (or `$XDG_CONFIG_HOME`; `Restart=always`, `RestartSec=5`, `WantedBy=default.target`), `systemctl --user daemon-reload`, then `enable --now reeve.service`. It needs a login session: without `systemctl` on the `PATH` (a container, Alpine, WSL 1) nothing is written and the error names the daemon's own command; with `XDG_RUNTIME_DIR` unset the unit is written and the error names the two commands to run from a session. There is no cron `@reboot` fallback.
- Windows: a Scheduled Task named `reeve serve`, built as the Task Scheduler's XML (`internal/service/taskdefinition.go`, kept at `<H>/run/task.xml` as UTF-16 LE with a byte-order mark: `schtasks /XML` reads the file's bytes before its declaration and refuses UTF-8 with `cannot switch encoding`) and registered with `schtasks /Create /F /TN "reeve serve" /XML <H>/run/task.xml`, then `schtasks /Run` (the logon trigger fires at logons only). The XML's logon trigger is scoped to the installing user's sid: an unscoped one (`/SC ONLOGON`) means any user's logon and is refused to a non-elevated token — the UAC-filtered one an administrator's ordinary terminal has too — whatever the tool registers it. The principal is that user with an interactive token at the least privilege, so the daemon runs in their session, never elevated. The action is the machine's `%SystemRoot%\System32\conhost.exe` with `--headless` and `serve --home <H>` (`--listen <addr>` when given) by the installing binary's absolute path after it: reeve is a console program — one binary is the CLI too — and a console program started in the interactive session gets a window at every logon and restart, where closing it killed the daemon; the scheduler has no setting for a hidden window, and a task run without the user logged on would leave the owner's session. A headless console host gives the daemon its console and no window and lives as long as the daemon does, so the one-instance policy reads the same (its exit code is its own 0, not the daemon's). A machine without conhost.exe — none has been seen — gets the daemon as the action itself, window and all. The settings undo the schema's short-job defaults: `ExecutionTimeLimit` PT0S (the default stops a task after 72 hours, with no logon to start it again) and both battery conditions false. A second trigger repeats every minute, which is the daemon's restart: the repetition starts the task when nothing runs and is ignored while an instance does (`MultipleInstancesPolicy` IgnoreNew), so a crash is followed by a start within the minute; `RestartOnFailure` would be none, as it retries a launch that failed, never a process that exited. A real Windows service needs a wrapper that talks to the service control manager, so the task is the shape. The scheduler holds the task (no unit file) and gives neither a pid nor a start time; its words are never read, since they come in the system's language: whether the task exists is the first column of `schtasks /Query /FO CSV /NH`, whether the daemon runs is the control endpoint answering. A machine whose policy refuses a non-administrator the Task Scheduler answers `Access is denied` to this too, and the error names the command and the XML for an elevated terminal.

**Under a manager that restarts the daemon** (launchd, systemd, the Windows task's repetition): once the manager has been told, `service install` writes `<H>/service.json` `{"manager":"launchd"}` (0600) and `serve` reads it; under one, `upgrade.run`'s handoff spawns nothing, since a process of the daemon's own would race the manager's restart for the address: the job id goes into `<H>/run/upgrade-handoff` and the daemon only stops; the start the manager makes reads it (`REEVE_UPGRADE_HANDOFF` first, the marker otherwise, both gone afterwards) and completes the job or rolls back exactly as the spawned daemon would, writing the marker with `:failed` for the previous binary's start when it rolls back. `upgrade.rollback` under one just stops, the binary being back already. A bootstrap, a daemon-reload or an enable that fails takes the record back, and `service uninstall` removes it first: a daemon the manager does not restart must not stop for a restart. On Windows the record names `schtasks`: the repetition is the restart, so there too the handoff leaves the marker and only stops — the scheduler runs the task's action in a job object it closes when that process exits, which would take a child of the old daemon with it.

Both `install` and `uninstall` first stop a daemon already serving `<H>` — one an earlier install started, one by hand, a self-update's handoff — over the control endpoint (`reeve.stop`), and wait for the endpoint to go, so the manager's start never races a second daemon for the address: one that is not there is nothing to do, and one that will not stop is an error naming the way out, before the manager is touched. `reeve service uninstall [--home H]` reverses it (`launchctl bootout` and the plist removed; `systemctl --user disable --now` and the unit removed; `schtasks /End`, `/Delete /F` and the XML removed) and is idempotent: nothing registered prints `not registered`, exit 0. `reeve service status [--home H]` prints one line and starts nothing: `running (pid N, since …)` (`running` alone on Windows, where the scheduler gives neither), `registered, not running` (exit 1) or `not registered` (exit 3). Every command that fails is an error naming the exact command to run by hand and where the unit is. An upgrade swaps the binary at the path the unit names, so the manager runs the new one from its next restart; the daemon `upgrade.run` starts by hand during the handoff holds the address meanwhile, and the manager's unit, restarted when the old daemon exits, finds the address taken and retries at its throttle interval until the handoff daemon stops (section 18).

## 9. Event stream

```
GET /v1/events?job=j-8f2
Last-Event-ID: 17
-> 200 text/event-stream
: ping                                  (every 15 s)
id: 18
event: approval.requested
data: {"seq":18,"kind":"dev.reeve/evt/approval.requested",...}
```

- `id:` is the event `seq`. A client reconnecting with `Last-Event-ID` gets everything after it; without it, from the cursor the caller names. The SSE `event:` field is the kind without its prefix, for readability; the `data.kind` is authoritative.
- This is reeve's own stream: MCP's Streamable HTTP dropped SSE resumability in 2026-07-28, so nothing durable depends on MCP's stream.
- The stream closes after the job reaches a terminal state and the last event is sent.
- Polling is always available through `jobs.events{cursor, waitMs}`; the two return the same events. A call the daemon's own restart cuts (a self-update, a rollback) answers `-32603` with reason `daemon_restarting`: the stream was not cut by a fault, and a client resumes with the last event id, as the CLI does across the restart.

## 10. Peer rules

- Peers find each other through the static list (`discovery.static`) or mDNS. A static entry is `host:port` or an `http://` URL base for a plaintext listener on a trusted network (section 3), or an `https://` URL base with the node id its certificate must derive after `#` (`https://win-box:4747#ed19:…`): the pin is the owner's statement and never reaches the wire; the card is fetched over TLS verified against it and cached only when it names that node, the three facts a browsed instance proves below, and a server that is not that node is a static failure on every refresh, nothing cached. An `https://` entry without a pin, a pin on a plaintext entry and a pin that is not a node id are startup errors. A daemon listening on a non-loopback address over TLS advertises `<label>._reeve._tcp.local.` for as long as it serves (`discovery.mdns`, default on); a listener in plaintext (a trusted network, section 3) is not advertised, because a record is a promise of TLS and `discovery.static` names that network. SRV port is the listener's port, the A records are the listener's address or, for a wildcard listener, the private IPv4 addresses of its multicast interfaces, and TXT is `node=<nodeId> proto=<protocolVersion> name=<name> ver=<server version>`; the label is the name with what a DNS label cannot carry folded to `-` and trimmed, the node id's hex when nothing is left, then a `-` and the first six hex digits of the node id (`mac-studio-012345`), 63 bytes at most, so two machines with one name do not collide on the wire. A listener named by a hostname, or by an IPv6 address, is not advertised (the record carries IPv4 only) and says so in the log. A registration that fails is retried, one warning. Every daemon browses the same service, and keeps browsing; a browse that fails is restarted the same way. A browsed instance becomes a peer at `https://<addr>:<port>` pinned to the TXT `node`: its card is fetched with the TLS leaf verified against that id (`identity.VerifyPeer`; the system roots say nothing about these leaves) and cached only when the card names the same node, so a record that points at another machine is refused and logged, never cached. The TXT record names a node and grants nothing: the card a stranger gets is the trimmed projection below, and calls still need pairing or a network identity. Discovered peers refresh with the rest; one that stops answering is retried on the slow cadence and never puts the daemon on the fast retry, is logged once per outage, and keeps its last card like any peer. One that never answered is forgotten after one TTL, and a record that names this node is dropped at once. A node this machine holds a pairing credential for (section 8.8; `identity/pairings.json`) is a peer too: read at every refresh, so a pairing that just landed needs no restart or config edit; fetched pinned to the node id its credential is keyed by, first with the credential itself — a signed `GET /v1/card` over TLS verified against that id — which answers the node's full card, cached once it names that node and its signature verifies against the key the TLS leaf presented; when that is not to be had (a plaintext pairing, a refused credential, an unsigned card, another node's) the anonymous trimmed fetch every node answers is cached instead, logged once per outage; kept while it is away, never expired like a record's — the owner vouched for it; and a static entry naming the same address is the one fetched. The owner's `reeve.fleet.refresh` reads the pairings and the network now, so `pair join`/`pair poll` makes the node a peer at once (section 7). The set a record feeds is bounded (`fleet.MaxDiscovered`, 64 addresses; past it a record is dropped with one warning): a record is unauthenticated, so what it costs is capped. The owner's CLI resolves a target's address with `reeve.fleet.resolve` over the control endpoint (section 7), so `pair request --to` takes a name or node id as well as a URL; a name two cached nodes carry is refused as `ambiguous`, never resolved by address order, and the owner names the node id. Each daemon pulls each peer's `GET /v1/card` (what `reeve.fleet` with `depth:1` returns) and caches it under the peer's address, never under the `nodeId` the card claims. A pulled card is cached only if it is a trimmed card (no signature, `trimmed:true`) or its signature verifies against a key this machine holds for the node — one pinned by pairing (section 8.8), or the TLS leaf's own key when a paired node's card was fetched with its credential over TLS pinned to that node id; a signed card with no such key, an unsigned full card, a malformed `nodeId`, and a card claiming this node's own id or name are rejected, not cached. Strings from a peer lose their control characters at the cache boundary, before they reach a cache, a response or a terminal. Refresh runs at once at start, then every TTL/3, and every 2 seconds while any peer is failing; a peer that stops answering keeps its last card, served with `stale:true` once it expires.
- Fleet merging never recurses more than one hop; loops are impossible because `depth` is capped.
- Leases are advisory and per node: `lease.acquire{resource:"gpu:0", ttlSec}` keeps the resource in the node's state.db until the expiry, judged on read and deleted on the next touch; a ttl is one second to a day; the holder re-acquires to extend, another principal is told `lease_busy`, the owner releases any; placement honors them as the `leases` filter term (section 5).

## 11. Naming and extension

| Thing | Form | Owner |
|---|---|---|
| event kind | `dev.reeve/evt/<name>`; third parties use their own reverse-domain prefix | this document |
| capability id | `dev.reeve/cap/<domain>.<name>`; `shell`, `toolchain.*`, `agent.*`, `gpu.*`, `camera`, `browser`, `notify` are defined here | this document; third parties add their own |
| error reason | snake_case string in `data.reason` | this document |
| card extension (A2A / OASF) | `https://reeve.dev/ext/card/v1` | see section 13 |

Capability ids are compared by exact string. New ids are added freely; an existing id never changes meaning.

## 12. MCP face (public)

MCP 2026-07-28 Streamable HTTP on the same endpoint: one `POST /v1/rpc` per request, required `Mcp-Method` and `Mcp-Name` headers, `MCP-Protocol-Version` in the header and `_meta`, no session header. The response to a `tools/call` is either one JSON object or an SSE stream carrying request-scoped notifications and then the final response. On the daemon (M3.1) the `Mcp-Method` header is what routes a `POST /v1/rpc` to the face: the request goes whole to the SDK's stateless Streamable HTTP handler with the principal of the face it arrived on (the owner over the control endpoint, whatever the resolvers said on the network listener); an unresolved caller reaches the tools unresolved and every one of them answers `principal_unknown`. `hello.capabilities` carries `mcp.face` (always) and `pairing` (with a job store).

Sixteen tools are specified and shipped (two by the proxy alone), with exactly the annotations below and a closed input schema: `describe`, `place`, `exec`, `job_events`, `approve` (M3.1, `internal/mcpface`) and `push`, `pull`, `fetch` (M4.2: `push` and `pull` on the proxy over `internal/transferclient`, the daemon's own face answering `proxy_only` (-32601) for them; `fetch` on both), `delegate` (M5.0), `profile_set` and `agent_configure` (M5.3), `doctor`, `setup` and `agent_login` (M6.1), each listed only when the daemon's `hello` advertises the RPC behind it; `profile_list` is not a tool, the orchestrator reads profiles off the Card. `upgrade` and `upgrade_rollback` are M6's (8.9). `target` is a node name or node id. `tools/list` is per server: the proxy's face lists a tool only while the daemon's `hello` advertises the RPC behind it, a daemon's own face lists what it serves, and a call whose RPC the daemon does not serve is `method_not_found`; `hello.serverInfo.methods` is the truth. `Job`, `Card`, `Event` and `ApprovalRequest` are the objects of section 5.

| Tool | Input | Output | Annotations |
|---|---|---|---|
| `describe` | `{target?: string, includeStale?: bool}` | `Card` | `readOnlyHint:true`, `destructiveHint:false`, `idempotentHint:true`, `openWorldHint:false` |
| `place` | `{filter: Filter, limit?: int}` | `{targets:[{card: Card, reason: string}]}` | readOnly, idempotent, openWorld:false |
| `exec` | `{target: string, cmd: string, cwd?: string, env?: object, timeoutSec?: int, egress?: bool, shell?: bool, waitMs?: int}` | the terminal `Job` with its `result` (`exitCode`, `durationMs`, `stdoutTail`, `stderrTail`; or `reason` with the `rule` and `detail` of a denial — section 5), after waiting up to `waitMs` (30 000 when omitted, 60 000 at most, in rounds under the transport's own timeout; `0` returns the job as submitted; a job still running at the deadline comes back as it is, for `job_events`), or `{status:"approval_required", jobId, request: ApprovalRequest}` | `readOnlyHint:false`, `destructiveHint:true`, `idempotentHint:false`, `openWorldHint:true` |
| `delegate` | `{target: string, task: string, agent?: string, profile?: string, repo?: string, sync?: "wip"\|"head"\|"none", sessionId?: string, timeoutSec?: int}` | `Job`, or `approval_required` as above; `sync` `wip`/`head` pushes the repository as a bundle first (8.3) | `readOnlyHint:false`, `destructiveHint:true`, `idempotentHint:false`, `openWorldHint:true` |
| `job_events` | `{jobId: string, cursor?: string, limit?: int, waitMs?: int}` | `{events: Event[], nextCursor: string, state: string, job?: Job}`; `job` is present once the state is terminal. Without `waitMs` the call waits for the terminal state — up to 30 s, in rounds, a full page ending it early — and returns every event since `cursor` with the job; with `waitMs`, one long-poll of up to that many milliseconds (30 000 at most) for an event or a terminal state | readOnly, openWorld:false |
| `approve` | `{jobId: string, requestId: string, optionId: string}`: one of `request.options[].optionId` (an exec command request's `allow-once`, `allow-for-session`, `reject-once`; a Codex command request's `accept`, `acceptForSession`, `decline`, `cancel` — the vendor's decisions, 8.2; an install's or an egress's `allow-once`, `reject-once`), the user's choice and never the agent's own; it travels as `{outcome:"selected", optionId}` on `reeve.approvals.decide`, and a rejection is the request's `reject-once`. An option that was not offered is `approval_outcome_invalid` (-32010) and is never read as approval | `Job` | `readOnlyHint:false`, `destructiveHint:false`, `idempotentHint:false`, `openWorldHint:false` |
| `push` (proxy only) | `{target: string, src: string, ignore?: string[], txId?: string, confirmHash?: string}` | step 1: `{txId, needsConfirm:true, manifestHash, root, files, totalBytes, excluded}` and nothing sent; step 2 (with `txId` and `confirmHash`): `{txId, needsConfirm:false, staged, cwd, files, bytes, ...}` — `cwd` is `staged` as exec takes it (`home://inbox/TX` by default, a `dest` the caller spelled absolute as it is), so the call after a push is an exec in it; a `txId` alone resumes (the summary again while the target still confirms, else the missing chunks and the landing). `src` is an absolute directory; a symlink inside it is `invalid_params` with the reason `symlink` | `destructiveHint:true`, `openWorldHint:false` |
| `pull` (proxy only) | `{target?: string, dest?: string, jobId?: string, glob?: string, paths?: string[], cwd?: string, waitSec?: int, txId?: string}`: a new pull takes `dest` and `target` (the local daemon when omitted), with `txId` alone neither and the mix refused as `-32602` `txId`; `jobId` with `glob`, or `paths` under `cwd` (the two forms of `reeve.transfer.pull`, section 8.3; an entry of `paths` with a glob character names many under `cwd`; absolute paths need no `cwd`: the shallowest directory among them is the root, section 8.3); with `txId` alone, the state of a pull already asked for. `dest` an absolute directory on the proxy's machine. `waitSec`, 0 to 600, is how long the call waits for the last byte: 60 when omitted, 0 answering once the manifest is known | `{status: "done", txId, snapshot, files:[{path, size, sha256, mode, downloaded, url}], bytes:{done, total}}` once every file landed verified; `{status: "downloading", txId, snapshot, files, bytes}` while the pull goes on in the proxy: ask again with `txId` (remembered an hour after it ends); `{status: "failed", txId, snapshot?, files, bytes, error}` when it ended on an error, the daemon's own (`dest_exists`, `pull_hash`, `target_unreachable`). `downloaded` is what landed of the file, `url` the signed path the target answered for it (section 8.3). A call that named a progress token receives `notifications/progress` (`progress` the bytes landed, `total` their sum, `message` the file's path). A `txId` this proxy does not remember is `-32602` `txId`: pull again, a partial resumes | readOnly on the remote, writes `dest` locally; `openWorldHint:false` |
| `fetch` | `{target: string, url: string, dest: string, sha256: string}` | `Job`, or `approval_required` with the `egress` request when `policy.egress` is `ask` (section 8.3) | `destructiveHint:true`, `openWorldHint:true` |
| `doctor` | `{target?: string}` | `{findings:[{subject, state, fix?}]}` | readOnly, idempotent, openWorld:false |
| `setup` | `{target: string, agent: string}` | `approval_required` with the install plan, then `Job`; the daemon re-probes at the end | `destructiveHint:true`, `idempotentHint:false`, `openWorldHint:true`; approval always |
| `agent_login` | `{target: string, agent: string}` | `Job`; the URL and the code in the tool's text once the job is `auth-required` | `destructiveHint:false`, `idempotentHint:false`, `openWorldHint:true`; the `delegate` surface |
| `profile_set` | `{target: string, name: string, spec: object}` | `Card` | `destructiveHint:true`, `openWorldHint:false`; policy mutation |
| `agent_configure` | `{target: string, profile: string, verify?: bool}` | `Job` | `destructiveHint:true`, `idempotentHint:true`, `openWorldHint:true`; policy mutation |
| `upgrade` | `{target: string, version?: string}` | `approval_required` with the release plan, then `Job` | `destructiveHint:true`, `idempotentHint:false`, `openWorldHint:true`; approval always; listed when the daemon advertises `reeve.upgrade.prepare` and `reeve.upgrade.run` |
| `upgrade_rollback` | `{target: string}` | `{binary, previous, restarting}` | `destructiveHint:true`, `idempotentHint:false`, `openWorldHint:false`; the owner's face only |

Input schemas are JSON Schema 2020-12 objects with `additionalProperties:false`, built in code (`internal/mcpface/schema.go`) as maps so the wire carries a literal `false` rather than the `{"not":{}}` the SDK's inference emits; the SDK validates arguments against the resolved schema before a handler runs, so an unknown key is refused by the face. Required: `exec` takes `target` and `cmd`; `place` takes `filter`; `job_events` takes `jobId`; `approve` takes `jobId`, `requestId` and `optionId`. This table is normative for names and annotations. A `tools/call` answer is the object as `structuredContent` and the same JSON as text content, so a client that ignores `structuredContent` still sees it; a policy denial or any protocol error is a result with `isError:true` whose `structuredContent` is `{error:{code, message, data}}`, so an agent can read the rule. A paused job returned as `approval_required` carries the full ACP-shaped request so the orchestrator can render it in its own permission UI; the decision goes back through `approve` with the same `requestId`.

| MCP mechanism | reeve use |
|---|---|
| `io.modelcontextprotocol/tasks` extension | `exec` and `delegate` return a task handle when the client declares the extension; `tasks/get` maps to `jobs.get`, `tasks/cancel` to `jobs.cancel`, `tasks/update` carries an approval `outcome` |
| MRTR (`InputRequiredResult` + retry) | when the client declares it, a paused job returns `inputRequests:[{kind:"approval", requestId, request}]`; the client retries with `inputResponses` carrying the `outcome` |
| elicitation (`elicitation/create`, 2025-06-18 and later, in-band) | the stdio face speaks the handshake-era protocol (2025-11-25 at the newest) and, when the client declares `elicitation`, asks the approval inside the paused call: message = the request's title and description, one required field `decision` whose `enum` is the offered `optionId`s; `accept` with an offered option is `approvals.decide selected`, `decline`, `cancel`, an unoffered option or no capability is no answer and the call returns `approval_required` (section 8.1). The stateless HTTP face does not use it |
| resources | artifacts without a local proxy: one resource `reeve://jobs`, the templates `reeve://job/{jobId}/artifact/{+name}` and the file ones (`reeve://home{+path}`, `reeve://file{+path}` on a daemon; `reeve://node/{target}/…` on a proxy), a page at a time (section 8.4; shipped with M4.3 and M4.5c) |
| `notifications/progress` | best-effort hint on the request stream; never the source of truth |
| `subscriptions/listen` | P2: fleet change notifications |

Registration goes through the local proxy, and `reeve setup` (M3.2) does it: `claude mcp add --scope <user|project> reeve -- <absolute reeve> mcp serve --home <absolute home>` and `codex mcp add reeve -- <absolute reeve> mcp serve --home <absolute home>`, through the vendors' own CLIs. The proxy (M3.2, M3.3) is an MCP stdio server on one side and a reeve client on the other: every tool call goes to the daemon serving that data root over its control endpoint as the owner, a target that names another node is reached with the pairing credential `identity/pairings.json` holds for it (token, signature under the local node key, the server pinned to its node id), and the job is remembered with its node so `job_events` and `approve` follow it. Manifests and bytes travel as section 8.3 says: `push` and `pull` run on the proxy itself (M4.2). Whether Claude Code and Codex implement MRTR and the tasks extension is unverified at the time of writing; the `approval_required` plus `approve` path is the one the demo relies on. A paired principal must sign every request (section 3) and MCP clients cannot, so on a network without identity the proxy is the only supported MCP path.

## 13. A2A face and card externalization (deferred)

`GET /.well-known/agent-card.json` advertises the node as an A2A agent with one skill per delegate-able local agent. `SendMessage` starts a delegate job; `GetTask` is `jobs.get`; stream events map `job.phase` to `TaskStatusUpdateEvent` and `artifact.created` to `TaskArtifactUpdateEvent`; `input-required` and `auth-required` map one to one.

The card is embedded through the extension `https://reeve.dev/ext/card/v1`. The URI is a placeholder: implementations MUST compare it by exact string, so it has to be fixed before the first external consumer reads it.

| Reeve card | A2A Agent Card | OASF record |
|---|---|---|
| `capabilities[]` with `agent.*` | one `skills[]` entry per delegate-able agent | `skills[]` with taxonomy ids |
| `capabilities[]` with `toolchain.*`, `gpu.*`, `shell` | extension field | `modules[]` (there is no runtime module since OASF 0.7; this is the gap the extension fills) |
| `name`, `nodeId` | `name`, extension `nodeId` | `name` |
| `policy.delegate` | `capabilities` flags, extension field | `annotations` |
| `os`, `arch`, `presence`, `load`, `link` | extension field | extension field |

## 14. Adapter boundary

The daemon-to-local-agent hop speaks the vendor's protocol and is normalized into events:

| Source | permission request | event source |
|---|---|---|
| Codex app server (JSON-RPC over stdio, newline-delimited; the `jsonrpc` field is omitted on the wire) | server-initiated approval requests | turn and item events |
| Claude Code CLI (`-p --output-format stream-json --verbose`) | `--permission-prompt-tool mcp__reeve__approve` on a reeve bridge MCP server, `reeve bridge serve --socket <path>`, that the `--mcp-config` names: the Agent SDK's `canUseTool` semantics without the SDK. The run's token reaches the bridge in its environment; a bridge that cannot reach the adapter, is refused the token or cannot read the answer answers a deny, never an allow | assistant and tool content blocks; the `result` line ends the turn |
| ACP | `session/request_permission` | `session/update` notifications |

All three map to `approval.requested{kind: command | file-write | egress, options[], plan}`; an ACP request's `options` and `subject` pass through unchanged, so the orchestrator's decision returns as the same `optionId`. Every adapter run is bounded by a wall-clock ceiling in addition to the agent's own permission handling, because a headless agent waiting on a prompt nothing can answer looks like progress; the ceiling is the run's context, which the daemon stops while a permission request waits — the wait is bounded by the approval window instead (8.2) — so the adapter is given no ceiling of its own.

Detect never starts a turn, and answers about the credential a delegate run would use, in the environment a delegate run would get (8.6: the daemon's, the profiles' and the held secrets named as the agent reads). It runs the vendor's own version command, then reads what the vendor reads: for codex, `config.toml` first — a third-party `model_provider` makes that provider's `env_key` the credential, looked up in the environment, and `codex login status` does not decide it, since it reads `auth.json` alone and answers "Not logged in" over a node that runs —, then `codex login status` on every node, for what else it does: it loads the config.toml a delegate's app-server loads, and reports one the vendor refuses — a line it no longer takes (`wire_api = "chat"`, removed in 0.95.0), a provider it cannot find — before it answers the login question. The app-server itself does not refuse: it logs "Invalid configuration; using defaults" and starts on the vendor's defaults, not the owner's provider, which is why that answer is `config-refused` with the vendor's text, and a delegate ends before a turn (reason `agent`). Whether the file defines the provider is the vendor's to say, since it builds some in (ollama, lmstudio). The vendor's own provider asks `login status` first and `OPENAI_API_KEY` second. Claude Code's `auth status --json` reads its own settings and its environment and already knows an API key, an auth token or a cloud provider is a login, when it runs in that environment. The answer is `ready` — by the vendor's login (`viaLogin`), or by a key in the environment, named in `envKey` —, `login-required`, `secret-missing` (the key's name), `config-refused` or `unknown`, with `provider` as the vendor names it; the daemon copies it to the card (`ok` or `expired`), to doctor and to a delegate's pre-flight, so one judgment serves all three.

## 15. Defaults and limits

| Setting | Value | Policy-overridable |
|---|---|---|
| card TTL / probe period | 60 s | no |
| listen address | `127.0.0.1:4747` | yes; a non-loopback listener speaks TLS (`network.tls: auto`, a self-signed leaf whose key is the node key) unless `network.trusted: true`, and with `network.tls: off` it needs `network.trusted: true` |
| SSE heartbeat | 15 s | no |
| approval window | 10 min | yes; raise it when the human may be away, since the orchestrator's own UI is the only approval path |
| an adapter run's ceiling | `timeoutSec`, else `durations.maxSec`, else 1 h | yes; every adapter run is bounded (section 14) |
| one agent event's text | 64 KiB | no |
| exec approval | `allow` is the shipped policy: every plan runs and nothing asks — the pairing is the gate, and the owner's `commands.deny`, `repos.allow` and `delegate.allow` are the fence. `on-risk`: a `commands.allow` match is the owner's pre-approval, anything else asks; `always` asks for every command; `never` runs only `commands.allow` and asks for nothing. A plan that sets a redirecting environment asks under `on-risk` and `always`, runs under `allow`, is denied under `never`. `egress: ask` asks on its own, whatever exec approval says | yes |
| policy lists | for `repos.allow` and `commands.allow`, empty allows nothing: the shipped `repos.allow` is `["*"]`, every directory, and the shipped `commands.allow` is the read-only probes (`git status*`, `git log*`, `git diff*`, `ls*`, `dir*`, `ver`, `whoami*`, `go version*`, `dotnet --version*`, `node --version*`), which pre-approve under `on-risk`; a list is what an owner writes to fence a node in. `delegate.allow` is the other way round: empty, or `*`, is every agent — the pairing, the `delegate` surface and the agent's own installed check have already been asked, and a list is only how an owner narrows that to some agents, by exact name (`acp:*` is a name, not a pattern). The shipped policy is every directory, every agent, `execApproval: allow` and `egress: allow`: a fresh node needs no policy file to exec, `setup` or delegate, and nothing on it asks; `reeve policy init` writes it out as a file to start a narrower one from, never over one that exists. `repos.allow` in a file replaces the shipped list; `commands.allow` in a file adds to the shipped one, and `commands.deny` takes an entry out of either. A `repos.allow` pattern of the form `<literal>/*` also allows the directory it descends from (`home://src/*` allows `home://src`; `home://src/*/build` allows only what matches), `home://` and `~` name the user's home (`~src` is not a home form), traversal is resolved before matching and a cwd that climbs out of the home or, through a symlink, out of its allowed root is denied at `prepare` and again at `run` against the resolved path, and a command containing a shell control character (`;`, `|`, `&`, backtick, `$`, `<`, `>`, newline) is denied unless a `commands.allow` pattern containing that same character matches it | yes |
| environment that redirects execution | a plan whose `env` sets `PATH`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `DYLD_FRAMEWORK_PATH`, `GIT_SSH_COMMAND`, `GIT_SSH`, `SSH_ASKPASS`, `NODE_OPTIONS`, `GOFLAGS`, `PYTHONPATH`, `PYTHONSTARTUP`, `RUBYOPT`, `PERL5OPT`, `PERL5LIB`, `BASH_ENV`, `ENV` or `PROMPT_COMMAND` needs approval under `on-risk` and `always` whatever `commands.allow` says (rule `env.redirect`), runs under `allow`, and is denied under `execApproval: never` | yes |
| batch scripts | a program ending in `.bat` or `.cmd` runs through `cmd.exe`, so it is denied (`commands.shell`) unless a `commands.allow` pattern names one | yes |
| a shell line (`exec.shell: true`) | the line is the platform shell's to parse, so neither the control-character nor the batch rule applies; no wildcard pattern pre-approves it — a prefix cannot see past an `&&` — only a `commands.allow` entry naming the whole line does (the shipped `ver`, `dir` among them); under `allow` it runs, under `on-risk` and `always` anything else asks for a command approval, and `never` denies it (`commands.shell`); `commands.deny` and the redirecting environment still apply | yes |
| duration cap | `durations.maxSec` caps every plan, including one with no `timeoutSec`, for which it is the timeout | yes |
| profile verify call | one model request, 60 s cap | no |
| signature nonce and clock window | 5 min | no |
| pending pairing expiry | 1 h | yes |
| artifact and worktree retention | 7 days | yes |
| single event | 64 KiB; an output line longer than that arrives as several `log.line` events | no |
| events per `jobs.events` answer | 500 events and about 512 KiB (half of `MaxBody`); the rest is the next page | no |
| stdout tail kept inline | 1 MiB | yes |
| inline artifact in `resources/read` | 1 MiB (base64 on the wire between the proxy and the daemon) | no |
| one RPC answer (`rpcclient.MaxAnswer`) | 4 MiB; `MaxBody` bounds what a caller may send | no |
| chunk size | 4 MiB | no |
| transfer confirmation threshold | 50 MiB | yes |
| pull URL validity | 10 min | no |
| pull snapshot retention | 24 h (`policy.transfer.pullTTL`): a pull by paths, or of a running job, serves a copy kept for a resumed download | yes |
| transfer store snapshots | 20 GiB (`policy.transfer.storeMaxBytes`); over it the sweep drops the least recently read snapshot first (by the daemon's own memory of reads; after a restart, by creation), never a push in flight nor a snapshot still being copied, and the newest stays even alone over the cap | yes |
| transfer size caps | `transfer.maxBytes` 10 GiB per pull, `transfer.maxFileBytes` 50 MiB per file; a file over the second is read in pages only (8.4) | yes |
| files per pull | 4096 (`policy.transfer.maxFiles`), a glob's matches included | yes |
| glob walk | 10 s; a walk past it is `-32602` `paths`, naming a narrower `cwd` | no |
| job and event retention | 7 days | yes |
| idempotency key retention | 24 h from the reservation, swept at the next reserve | no |
| upgrade limits | manifest 64 KiB; archive 256 MiB; 30 s for the manifest, 30 min for the archive, 10 s for the version check, 15 min for the job; 30 s for the new daemon to take the address | no |
| lease bounds | resource 1..120 chars of `[A-Za-z0-9_.:/-]`; `ttlSec` 1..86400; the expiry rounded up to the next second | no |
| fleet depth | 1 | no |

## 16. Conformance

A server MUST:

- refuse a request with no principal (`-32001`) and never resolve to allow;
- reject a body with duplicate keys, a non-scalar `id`, or a number that underflows to zero (`-32602`, `-32600`), so no two byte encodings of a request hash alike by accident;
- recompute the plan hash on `run` and fail with `-32006` on mismatch;
- match `optionId` against the offered options and treat anything else as not approved (`-32010`);
- run the stored plan after approval and ignore later parameter edits;
- include `reason` in every error and `rule` in every policy denial;
- cache a pulled card only when it is trimmed or its signature verifies against a pinned key, keyed by peer address and never by the `nodeId` the card claims;
- serve trimmed cards to principals outside the owner's;
- keep `toolchains` and `agents` consistent with `capabilities[]`;
- canonicalize with RFC 8785 before every hash and signature, parse numbers without a float detour, and pass the RFC 8785 test vectors;
- verify every chunk and the whole manifest before `finalize` reports success;
- honor `Last-Event-ID` on `/v1/events`;
- record `principal` and `onBehalfOf` on the job and on every audit row;
- carry the job summary on the terminal `job.phase` event and return the job from `job_events` once terminal;
- treat `profile.set`, `agent.configure` and `setup` as policy mutations: approval per `policy.configure`, an audit row, never without a principal;
- answer a busy or refused lease with the resource and the expiry and never the holder, and keep `leases` off a card that holds none;
- never write the vendor's configuration files, and never let a secret value reach a card, an event, a log line, an audit row or idempotency storage;
- roll a profile back when its verify call fails and keep the previous profile on the card;
- verify an RFC 9421 signature with a fresh nonce and a matching `Content-Digest` on every request from a paired principal, and treat a reused nonce as `principal_unknown`;
- deliver a pairing token only sealed to the requesting node's encryption key, never in the clear and never in a log;
- write audit rows as a hash chain, `hash = sha256(JCS(row with prev))` with `prev` the previous row's hash, serialize appends so concurrent requests cannot interleave rows, refuse to open a chain that does not verify, and make `reeve audit verify` fail on any edited, removed or reordered row;
- verify the release manifest signature and the asset sha256 before swapping a binary, require the new binary to print the new version before the swap, keep `reeve.prev`, and keep the previous binary running on any failure;
- ignore event kinds it does not know;
- listen on loopback by default, and refuse a non-loopback plaintext listener unless the network is marked trusted or encrypted by an overlay.

A client MUST:

- send `Reeve-Protocol-Version`, `traceparent`, and `Idempotency-Key` on mutating methods;
- ignore unknown fields and unknown event kinds;
- verify signatures by re-parsing and canonicalizing, never by hashing received bytes;
- send secret values only through `reeve secret set`, never as tool arguments;
- sign with RFC 9421, with a fresh nonce per request, whenever paired;
- treat `stale` card fields as unknown;
- never send a path containing `~`;
- never present a blanket skip-permissions as a substitute for routing an approval.

## 17. Examples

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
                               "request":{"requestId":"q-3","title":"dotnet tool restore",
                                          "options":[{"optionId":"allow-once","name":"Allow once","kind":"allow_once"},
                                                     {"optionId":"reject-once","name":"Reject","kind":"reject_once"}], ...}}
tools/call approve {"jobId":"j-8f2","requestId":"q-3","outcome":{"outcome":"selected","optionId":"allow-once"}}
                          -> {"jobId":"j-8f2","state":"working"}
tools/call job_events {"jobId":"j-8f2","cursor":"18"} -> {"events":[...],"nextCursor":"31"}
```

Artifact read without a proxy:

```
resources/read {"uri":"reeve://job/j-8f2/artifact/TestResults.trx"}
-> {"contents":[{"uri":"reeve://job/j-8f2/artifact/TestResults.trx","mimeType":"application/xml",
                 "blob":"<base64>"}]}
resources/read {"uri":"reeve://job/j-8f2/artifact/model.bin"}
-> {"contents":[{"type":"resource_link","uri":"/v1/transfer/…/chunk/0?exp=…&sig=…",
                 "name":"model.bin"}],
    "_meta":{"reeve":{"nextOffset":4194304}}}
```

## 18. Open questions

- Whether Claude Code and Codex implement MRTR and the tasks extension today. Measured for elicitation (mcpclients.dev, 2026-10-29): Claude Code's interactive terminal renders a form both in-band and as the 2026-07-28 `input_required` retry and negotiates down to 2025-11-25 when a server speaks no newer; Codex CLI renders forms in its TUI at 2025-06-18; VS Code with Copilot and Cursor render in-band at 2025-11-25; a client driven by a controller answers `decline` without drawing anything. MRTR and the tasks extension are unmeasured; the stdio face's pin is the one place that moves when they are.
- Signed per-principal card projections instead of unsigned trimmed cards.
- The card extension URI and domain, and whether to propose the card as an A2A or OASF extension after three machines run it.
- Remote-to-remote transfer: whether the originating proxy stays in the loop for confirmation or delegates it to the target owner's policy.
- Fan-out to several targets and streaming stdin are not modeled; whether they belong in a later revision or in non-goals for good.
- Whether `codex app-server` accepts per-thread configuration overrides; the fallback is starting it with `--config` arguments.
- Keychain backends without cgo (macOS `security`, Windows DPAPI, Linux Secret Service over D-Bus) and the 0600 file fallback.
- A `waitSec` on `delegate` for clients that would rather block than poll.
- Anchoring the audit head somewhere other than the file (another node, a printed daily head), so truncation of the tail is detectable.
- Swapping a running binary on Windows (rename to `reeve.prev`, write beside, restart) versus a helper process.
