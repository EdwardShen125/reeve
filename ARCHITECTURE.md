# Reeve architecture

How reeve is built. [DESIGN.md](DESIGN.md) owns the what, [PROTOCOL.md](PROTOCOL.md) owns the bytes, this document owns the how: stack, process model, packages, state on disk, platform hazards, build order. Stack facts below were checked against the toolchain and the module index on 2026-11-27 (Go 1.26.11, darwin/arm64; codex-cli 0.144.6; Claude Code 2.1.296).

## 1. Constraints that decide the stack

1. **One binary, three OSes, cross-compiled from any machine.** `CGO_ENABLED=0` everywhere; pure Go only. Anything that needs cgo (sqlite3 bindings, X11 idle libraries) is out by construction.
2. **It runs in the owner's user session, never as root or a service.** A delegated agent must see the owner's login, PATH, rules files and credentials (DESIGN section 13). This rules out system daemons and anything that needs elevated install.
3. **A remote-exec daemon is a security product.** Small dependency surface, every module justified, `go.sum` pinned, `govulncheck` in CI. Hand-roll what is small and load-bearing (the JSON-RPC envelope, trace propagation); take a dependency only where the thing is large and externally specified (MCP, JCS, zstd, mDNS).
4. **Two externally pinned protocols we do not control:** the Codex app-server protocol and Claude Code's CLI. Both are consumed over stdio from a child process, behind one adapter interface each, with recorded fixtures.

## 2. Stack

| Concern | Choice | Why | Rejected |
|---|---|---|---|
| Language | Go 1.26 (`go.mod` says `go 1.26.0` and pins `toolchain go1.26.11`, the version CI's `setup-go` resolves; the pin closes two stdlib findings govulncheck reported) | static single binary; cross-compiles to `windows/amd64` and `linux/*` from an arm64 Mac with `CGO_ENABLED=0`; stdlib `crypto/ed25519`, `net/http` (pattern routing since 1.22), `os/exec`, `log/slog`; a goroutine per job is the whole concurrency model | Rust: slower iteration before a first demo, same Windows session work; TypeScript (OpenClaw's choice): no clean single binary on Windows, weaker process control; Python: packaging on Windows |
| HTTP server | `net/http` stdlib, HTTP/2 through stdlib TLS | six endpoints | gin, chi, echo: nothing to gain |
| JSON-RPC 2.0 | hand-rolled in `internal/wire` | a six-page spec; we need custom codes (`-3200x`), a machine-readable `data.reason`, no batch, and JCS hashing of params for plan ids | `sourcegraph/jsonrpc2` v0.2.3: a dependency whose error type cannot carry our `data` |
| MCP | `github.com/modelcontextprotocol/go-sdk` v1.8.0 | official; full `2026-07-28` support since v1.7.0: stateless streamable HTTP (`StreamableHTTPOptions.Stateless = true`, required for that version), `Mcp-Method` / `Mcp-Name` / `Mcp-Protocol-Version` headers, MRTR, `subscriptions/listen`, `server/discover`; stdio server transport for the proxy and the approval bridge; request-cancellation propagation and stream keep-alive in the v1.8 line; do not write a protocol by hand: `internal/mcpface` builds the tools on it, `daemon` mounts the stateless handler, `cmd/reeve` the stdio transport | hand-rolling MCP: hundreds of pages; the TypeScript SDK: wrong runtime |
| Canonical JSON | `github.com/gowebpki/jcs` v1.0.2 (RFC 8785) | every hash (card signature, plan hash, manifest, idempotency body) must come out identical on every machine; JCS fixes key order, number formatting and string escaping so two implementations agree | hand-rolled: the rules are short, but number formatting is where implementations diverge; fuzz the library against the RFC's Appendix B vectors instead. The library computes in float64, so `wire.Canonical` rejects integers beyond 2^53 instead of hashing a rounded neighbour |
| Signatures, hashes, HMAC | stdlib `crypto/ed25519`, `crypto/sha256`, `crypto/hmac` | | |
| TLS, mTLS, self-signed | stdlib `crypto/tls`, `crypto/x509` | self-signed cert generated at first start when the network is not trusted. Design (M2.6): the certificate's public key IS the node key: an X.509 Ed25519 leaf, self-signed, CN = the node id, SAN URI `reeve:<nodeId>` (the opaque form: `net/url` refuses `reeve://ed19:<hex>` as a non-numeric port), DNS SANs = the node name and the hostname, IP SANs = the interface addresses, DigitalSignature + ServerAuth, ten years, regenerated when it expires within 30 days, the node key changes or the SAN set differs; stored as `identity/tls/tls.crt` (0644) with no second copy of the key. A client that knows a server's node id (identity/pairings.json after pairing, `--pinned-node` otherwise) verifies with `InsecureSkipVerify` + `VerifyConnection = identity.VerifyPeer`: the leaf is self-signed, valid, and `KeyID(leaf.PublicKey)` is the expected id. No CA to distribute, no trust-on-first-use after the first pairing. The first contact (a pair request or poll to an unknown server) checks only that the leaf is self-signed (`identity.VerifySelfSigned`) and prints the presented node id to compare with `reeve hello` on that machine before approving. mTLS (`identity.mtls.ca`) is not wired | step, mkcert: another install |
| WebSocket | none | `codex app-server` defaults to `stdio://` (newline-delimited JSON), which its docs call stable; WebSocket is "experimental and unsupported". ACP is stdio too | `coder/websocket`, `gorilla/websocket` |
| State | `go.etcd.io/bbolt` v1.5.0 | pure Go, one file, range scans for event cursors, TTL by bucket; blobs stay on the filesystem | SQLite (`modernc.org/sqlite`, pure Go): SQL we do not need and a far larger dependency; JSONL files only: cursor scans and retention get fiddly; etcd or Redis: a second process |
| Compression | `github.com/klauspost/compress` v1.20.5 with `archive/tar` | zstd for chunked directories | |
| Git | shell out to `git bundle`, `git worktree` | git is a prerequisite on a target only for `delegate(sync)` | go-git: history and `.gitattributes` handling is not worth re-implementing |
| Config and policy | `go.yaml.in/yaml/v3` v3.0.6 (yaml.v3's current home), strict decoding into typed structs, unknown keys rejected | the design already names `reeve.yaml`; allowlists of globs read better as YAML than as flags | TOML: no advantage |
| CLI | `github.com/spf13/cobra` v1.10.2 | twenty-one verbs, flags with help, shell completion; each verb registers from its own file through a hook in the root | stdlib `flag`: fine for three verbs |
| mDNS | `github.com/grandcat/zeroconf` v1.0.0 | the common pure-Go choice; behind the Discovery seam | `hashicorp/mdns` |
| Windows system calls | `golang.org/x/sys` v0.50.0 for job objects and for unix peer credentials (`SO_PEERCRED`, `LOCAL_PEERCRED`) on the control socket; `syscall.NewLazyDLL("user32.dll")` for `GetLastInputInfo` | no cgo | |
| Windows named pipes | `github.com/Microsoft/go-winio` v0.6.4 | the control endpoint on Windows: `ListenPipe` with an SDDL for the owner, SYSTEM and Administrators, `DialPipe`, first-instance semantics; the package Docker ships | `CreateNamedPipe` through `x/sys/windows` by hand: the same error paths, written again |
| Keychain | macOS: `security` CLI; Windows: DPAPI through `syscall`; Linux: Secret Service over D-Bus (`github.com/godbus/dbus/v5`), 0600 file fallback | provider keys a profile names must live on the target, not in reeve's files, and `CGO_ENABLED=0` stays | `zalando/go-keyring`: cgo on macOS |
| HTTP message signatures | `github.com/remitly-oss/httpsig-go` v1.2.2 (RFC 9421, RFC 9530 digests, ed25519) | a paired principal must sign every request; the signature base and canonicalization are where hand-rolled code fails conformance; do not write a protocol by hand. `internal/pairing` keeps the checks the RFC leaves to the application in its own hands (`keyid` against the pairing's node id, the 5-minute window against the daemon's clock, `Content-Digest` against the body, the nonce cache) and hands the base and the ed25519 verification to the library | hand-rolled: run the RFC 9421 test vectors against a library instead; `yaronf/httpsign` v0.6.5 is the alternative |
| Structured field values | `github.com/dunglas/httpsfv` v1.0.2 (RFC 8941) | the grammar of `Signature-Input`, `Signature` and `Content-Digest`: `internal/pairing` parses the `sig1` inner list and its parameters with it and builds the client-side signature base, `identity.SignatureKeyID` reads `keyid` off it to tell a caller waiting on its own pairing request from a stranger; httpsig-go's own dependency, imported directly; do not write a protocol by hand | hand-rolled SFV: a short grammar whose edges (parameters, inner lists, byte sequences) are where a hand parser diverges |
| Telemetry | `log/slog` JSON handler; hand-rolled W3C `traceparent` parse and format (one 55-character header) | the protocol requires propagation, not export | `go.opentelemetry.io/otel` v1.47.0 now: several modules for a demo; it goes behind the same seam later |
| Helpers | `golang.org/x/sync` | errgroup for parallel probes, singleflight for fleet refresh | |
| Terminal detection | `golang.org/x/term` v0.48.0 | `reeve exec` asks the human at the terminal only when stdin is a tty; a file-mode check reads /dev/null (a character device) as a terminal and EOF as "no" | hand-rolled ioctl on three platforms: the same code, less tested |
| Build and release | Makefile; GoReleaser v2 (`.goreleaser.yaml`) for six targets with checksums | `goreleaser check` and a single-target snapshot build run in CI; publishing stays off until the self-update milestone needs signed releases | |
| Lint and checks | `gofumpt`, `go vet`, `golangci-lint` (installed), `govulncheck` | | |

Direct dependencies: fourteen modules once every milestone lands; ten today (M0's three, `x/sys`, `go-winio`, `bbolt`, `x/term`, the MCP SDK, `httpsig-go`, `httpsfv`), and `go mod tidy` keeps the rest out until something imports them. Every addition changes this table.

### Hashing in `internal/wire`

`wire.Canonical(v any) ([]byte, error)`, `wire.Hash(v any) (string, error)` and `wire.DigestBytes(v any) ([]byte, error)` are the only functions allowed to produce bytes for a hash; both go through `gowebpki/jcs`. Rules (PROTOCOL.md section 5, Canonical form and hashes): parse with `json.Decoder.UseNumber`, never through `float64`; integers a double cannot hold exactly (beyond 2^53) and non-zero literals that underflow to zero (`1e-400`, which would hash like `0`) are rejected by `checkIntegers`, because the library itself works in float64; the result is `sha256:<hex>` of the canonical bytes; `sig`, `planId`, `hash` or `manifestHash` are stripped before hashing, as the recipe table says, and so is `stale`: it is a serving hint set after signing, so a card served stale still verifies. `wire.DigestBytes` returns the 32 raw bytes a signature covers; `Card.Digest()` and `Plan.Digest()` return the `sha256:<hex>` string form. Transmission uses `encoding/json` and is never hashed as received: a verifier re-parses and canonicalizes. The fuzz target feeds the RFC 8785 Appendix B vectors and random trees; the failure it guards against is two implementations that agree inside one language and disagree across two.

## 3. Process model

One binary, three long-running modes and the one-shot verbs:

```
Mac (orchestrator)                                   Windows (target)
+---------------------------+                        +---------------------------------------+
| Claude Code               |  stdio MCP             | reeve serve (daemon, user session)    |
|   |  mcp__reeve__*        |<---------------------->|   internal/rpcclient  ---> POST /v1/rpc  --+
| reeve mcp serve (proxy)   |                        |   /v1/events (SSE)     /v1/transfer/...   |
|   identity/pairings.json  |  HTTP JSON-RPC + SSE   | reeve serve  --------------------------+
+---------------------------|----------------------->|   |- exec.Runner  -> child process (job object / pgid)
                            |                        |   |- agents.Codex -> codex app-server (stdio JSONL)
                            |                        |   |- agents.Claude -> claude -p --output-format stream-json
                            |                        |        |  spawns via --mcp-config: reeve approve-bridge --job j-8f2
                            |                        |        |  --permission-prompt-tool mcp__reeve__approve
                            |                        |        v  control socket (loopback, 0600)  -> RequestApproval
                            |                        | reeve pending / policy edit / jobs  (CLI over the same control socket)
                            |                        +---------------------------------------+
```

Rules:

- **Daemon.** One per user per data root. Listens at `127.0.0.1:4747` by default (port 4747 is the default; the protocol does not depend on it, mDNS advertises the real port). Since M2.6 the network listener speaks plaintext on loopback and on a network `network.trusted: true` names as already encrypted, and TLS elsewhere with the node's own certificate (`network.tls: auto`, the node key as the certificate key; `user` serves the owner's files; `off` is plaintext everywhere, so `serve` refuses a non-loopback listener without `network.trusted`; the key is the mode alone or the mapping `{ mode: user, cert: …, key: … }`; the rule the certificate is trusted by is in TLS trust, below). One line at start names the transport, the listen address, the node id and the certificate fingerprint. A second listener is the control endpoint, `~/reeve/run/control.sock` under a 0700 `run/` with the socket at 0600 (a named pipe `\\.\pipe\reeve-<sid>-<tag>` on Windows, the tag being eight hex characters of the data root's hash so every root has its own pipe as it has its own socket on unix, with an owner, SYSTEM and Administrators ACL): the local CLI and the approval bridge use it, and whoever reaches it is the owner. On unix the daemon also reads the peer uid (`SO_PEERCRED`, `LOCAL_PEERCRED`) and closes a connection from another uid before it speaks; a socket file left by a dead daemon is taken over, a live one is refused, and a data root whose socket path would pass the platform's limit (104 bytes on macOS) is named in the error. Nothing on the TCP listener is the owner by address. Landed in M2.1: `internal/control`, `internal/rpcclient`.
- **Proxy** (`reeve mcp serve`). An MCP stdio server on one side, a reeve client on the other (`internal/mcpx`, M3.2). Every tool call goes to the daemon serving the data root over its control endpoint, as the owner: the proxy holds no job state, it asks. A target that is another node (M3.3) is looked up by name or node id in the fleet that daemon caches (`reeve.fleet`) and reached with the credential `identity/pairings.json` holds for it: the bearer token, a signature under the local node key, and the server's node id as the TLS pin (`mcpx.PairingRemote`); `exec.prepare` and `exec.run` then happen there, the job is remembered with its node so `job_events` and `approve` follow it, and a target without a credential answers `not_paired` naming `reeve pair request`. An approval is the owner's surface on the target, so through the proxy it works only when that node paired this one with `--owner`; the refusal says where the decision has to be made. `push` and `pull` run on the proxy itself (M4.2, `internal/transferclient`), since the tree to send and the disk to write are the proxy's: to the node the target names, over the same client; `fetch` is one RPC to that node, answered by a job as `exec` is. The resources (M4.3) are two RPCs to the job's daemon, every page inline since the proxy's clients cannot fetch the daemon's signed url themselves. The keychain entries (`reeve.pair.<nodeId>`) arrive with M5. Logs go to `logs/mcp.log`, because stdout carries MCP and nothing else.
- **Approval bridge** (`reeve approve-bridge --job <id>`). An MCP stdio server with one tool, `approve`, spawned by Claude Code through `--mcp-config` and named by `--permission-prompt-tool mcp__reeve__approve`. It forwards the permission request over the control socket and blocks until the daemon returns the orchestrator's decision or the approval window closes. The daemon emits `approval.requested` for every such request, so the orchestrator sees it whatever adapter produced it.
- **Jobs are detached.** The request that starts a job returns; a goroutine owns the child process and the adapter. An SSE disconnect drops the stream, never the job. Only `jobs.cancel`, the plan's timeout, or daemon shutdown ends it. Shutdown is SIGTERM (or a control-socket `stop`): cancel running jobs (kill the process group on Unix, close the job object on Windows), flush the store, exit within 10 s.
- **`POST /v1/rpc` carries two kinds of traffic.** The daemon reads the body (capped at 1 MiB; chunks have their own endpoints) and routes by the `Mcp-Method` header (M3.1): a request that carries it goes whole to the MCP SDK's `StreamableHTTPHandler` (`Stateless: true`) with the principal of the face it arrived on, the owner over the control endpoint and whatever the resolvers said on the network listener; everything else is decoded as the reeve.* RPC. Same endpoint, same principal, two dispatch tables. `reeve.pair.request` and `reeve.pair.poll` are answered in the second before any principal is resolved, because the caller is by definition not paired yet.
- **One keypair per machine, and one encryption key** (`identity/node.key`, ed25519; `identity/enc.key`, X25519; both 0600 under a 0700 `identity/`). The node key signs cards when the machine serves, signs every request when the machine calls as a paired principal (RFC 9421, `keyid` = its node id), and is the key of the TLS leaf; the X25519 key opens the sealed pairing token. A machine that only orchestrates still has both. Reeve issues no keys: it records which nodes it trusts.
- **Doctor, setup, configure, login** are ordinary verbs on the same surfaces. `doctor` reads cards and recipes; `setup` builds a plan of the vendor's official install commands and runs it through the exec gates with approval always on; `agent configure` compiles a profile, switches it and runs one verify call with rollback; `agent login` runs the vendor's device-code login as a detached job whose URL and code travel as `auth.required` events. The daemon never writes `~/.codex` or `~/.claude`; secret values move only through `reeve secret set` and the target's keychain.
- **Pairing and signing** (M2.5). `internal/pairing` holds the RFC 9421 verification and the handshake's crypto: one `Verifier` per daemon (`@method`, `@target-uri`, `content-digest`, `reeve-protocol-version`; `alg` ed25519 only, `keyid` equal to the pairing's node id, `created` and `expires` within 5 minutes of the daemon's clock, the digest checked against the body before any signature math, the nonce recorded only once everything else passed, remembered as long as the window) and `Seal` / `Open` for the token. `internal/identity` owns the resolver side: `PairingResolver`, the last step of the chain, pairs a bearer token with the pairing whose `sha256(token)` it is and accepts it only if the signature verifies under that pairing's signing key, so the token alone is never a principal; it reads the body once to check the digest and puts the bytes back for the dispatcher and the MCP handler. The handshake runs as `pair.request` (signed with the caller's node key, keys in the body, dispatched before any principal is resolved, recorded pending in memory for `policy.pairing.pendingTTL`, 1 hour), `pending.approve` over the control socket (the surfaces to grant, `--owner`), then `pair.poll` returning the token sealed with an ephemeral X25519 ECDH, HKDF-SHA256 (`reeve pair token v1`) and AES-256-GCM from the standard library, delivered once. The approved pairings live in the bbolt `pairings` bucket (node key, `sha256(token)`, surfaces, owner, `createdAt`, `lastSeen`); the caller's credential lives in `identity/pairings.json` (0600) until the OS keychain replaces that file in M5. `revoke` deletes the record, and the token and the key stop working together. `owner.nodes` makes a paired node an owner whatever the approval said.
- **Upgrade.** `upgrade.prepare` fetches the release manifest and verifies the pinned release key (ed25519, minisign) and the asset sha256; `upgrade.run` keeps `reeve.prev`, writes beside it, starts the new process, which must answer `hello` before the job completes. Reeve lives at `~/reeve/bin/reeve`, user-writable; the installer puts `bin/` on PATH.

### TLS trust

There is no CA. The node id is the pin, and the certificate is only the node key in X.509 form (M2.6, `internal/identity/tls.go`).

- **The leaf's key is the node key.** `identity.EnsureCert` issues an X.509 Ed25519 leaf, self-signed, CN = the node id, SAN URI `reeve:<nodeId>`, DNS SANs = the node name and the hostname, IP SANs = the interface addresses, DigitalSignature + ServerAuth, not a CA, ten years, regenerated when it expires within 30 days, the node key changes or the SAN set differs. Only `identity/tls/tls.crt` (0644) is stored: the private key is `identity/node.key` and never has a second copy. The server speaks TLS 1.2 at the least.
- **A client that knows the node id checks self-signature and `KeyID`.** Over https, `rpcclient.Credentials{NodeID}` turns standard verification off (`InsecureSkipVerify`, the system roots say nothing about a self-signed leaf) and makes `VerifyConnection = identity.VerifyPeer` the whole check: the leaf verifies against its own TBS certificate, is inside its validity window, and `identity.NodeID(leaf.PublicKey)` equals the expected id; anything else is refused naming both node ids, and an empty pin is refused too. After pairing the id comes from `identity/pairings.json`; before it, from `--pinned-node`. The URL keeps its `https` scheme, so the signature's `@target-uri` says what the server derives.
- **First contact prints the id to compare before approving.** A pair request or poll to a server whose node id this machine does not know yet uses `Credentials{InsecureFirstContact}`: `identity.VerifySelfSigned` checks that the leaf is self-signed and valid, which proves continuity of the connection and nothing more. `reeve pair request` then reads the target's card, prints the node id it presented with the words `compare the node id with reeve hello on that machine before approving`, and the owner approves on the control endpoint only after that comparison. `pair.poll` is signed with the same key, so the token can only be collected by the requester.
- **No trust-on-first-use after the first pairing, and no downgrade.** A credential's `url` is the one the owner paired with; a pinned client refuses a plaintext target (`rpcclient` refuses `NodeID` or `InsecureFirstContact` on an `http://` URL). `network.trusted: true` is the explicit decision to carry plaintext on a network that already encrypts. mTLS (`identity.mtls.ca`) is not wired.

## 4. Packages and dependency rules

```
cmd/reeve/            main; one file per verb, each registering through a hook in the root: serve, mcp (mcp serve), secret (secret set, rm, ls), setup, probe, hello, list, exec (exec, jobs, job, approvals, approve), audit, policy, pair (request, poll), pending (list, approve, deny), pairings (pairings, revoke), version. `run`, `cp`, `doctor`, `agent`, `secret` and `approve-bridge` arrive with M5 and M6
internal/wire/        Card, Plan, Job, Event, ApprovalRequest, Manifest, Filter; JSON-RPC codec; error codes; JCS hashing. Leaf: no I/O, imports nothing internal. Response envelopes go through `wire.EncodeResponse` only: it fills `jsonrpc`, and a handler that marshals the struct directly emits `"jsonrpc":""`
internal/config/      reeve.yaml (strict), paths (data root ~/reeve, REEVE_HOME override), env
internal/identity/    Principal and the ordered resolver Chain; the node key and the X25519 enc key; the pairing resolver (bearer plus a signature checked through pairing.Verifier, the last step) and the caller's credentials (identity/pairings.json, 0600); the Tailscale LocalAPI resolver; the self-signed TLS leaf (EnsureCert, VerifyPeer, VerifySelfSigned); the owner mark of the control endpoint
internal/pairing/     the device layer of a daemon's pairings (PROTOCOL 8.8): the sealed token (ephemeral X25519 ECDH, HKDF-SHA256, AES-256-GCM), the RFC 9421 request signature (Verifier with the nonce cache, Sign), the pending requests and their TTL; crypto, storage and verification only, the daemon wires it
internal/card/        build, sign, verify, per-tier projection (stranger / principal / owner); the stale hint
internal/fleet/        depth-1 cache of peer cards keyed by peer address, static list first; a card is cached only if trimmed or verified against a pinned key
internal/probe/       host, toolchain, agents, gpu, presence, link probers behind one Probe interface, each with a deadline; "unknown" is a value
internal/place/       Filter evaluation; the --where sugar compiler
internal/policy/      four gates on a plan, allowlist matching, the verdict as a policy_denied error. Pure: no I/O; cmd maps reeve.yaml into Rules
internal/jobs/         bbolt store: plans with their principal, jobs, per-job event log (the job's cursor moves in the same write), approval requests decided once; `UpdateJob` is the only way an existing job changes, `AppendEvents` writes a batch in one transaction, and opening the store fails every job a dead daemon left non-terminal (`daemon restarted`)
internal/store/       TTL GC over the job store (retention, M6); the bbolt store itself is internal/jobs
internal/audit/       JSONL audit writer, hash-chained; verify
internal/exec/        process runner, no shell (proc_unix.go: process group; proc_windows.go: job object with kill-on-close), lines to a sink, 1 MiB tails, full streams to artifact files; pumps that drain to EOF so a cancel or a long line never hangs Wait; `ResolveDir` (a symlink-aware cwd under the home) and `JoinArgs` (the CLI's argv as one command string)
internal/agents/      the adapter boundary: Adapter, Session, Sink, Run, TurnError, Registry; codex/ (app-server stdio client over the pinned schema, `Detect` from `codex --version` and `login status`, a stub-replayed fixture per test), claude/ (stream-json, bridge), acp/ (stdio); profile/ (runtime-override compiler: Codex `--config`, Claude environment); event normalization
internal/transfer/    the target's store: manifests (hashed, refused whole for a sensitive path or a limit), confirming/receiving/committed/finalized, content-addressed chunks, verification and landing, signed pull URLs (file, chunk, bundle.tar), the sweep
internal/transferclient/  the proxy's transfer half: the walk into a manifest (.gitignore, .reeveignore, ignore globs, the secret deny list as excluded; symlinks refused), the upload of the missing chunks, the pull through signed URLs verified before they land
internal/discovery/   static list, mDNS, Tailscale peer enumeration
internal/setup/        install recipes per platform and agent (vendor official installers only); doctor findings
internal/secret/       provider keys and pairing tokens by name: macOS security, Windows DPAPI, Linux Secret Service, 0600 file fallback
internal/upgrade/      release manifest (minisign), asset fetch and hash, binary swap and restart, rollback
internal/daemon/      HTTP wiring, job hub (SSE fan-out with cursors), the control endpoint's face (`ControlHandler`: every request on it is the owner); mcp.go: the MCP face mounted stateless behind the `Mcp-Method` header with the in-process Backend; pair.go: `pair.request` / `poll` before the principal check, the owner's `pending.*`, `pairings`, `revoke`, the pending list and the verifier one daemon owns
internal/mcpface/     the MCP face (PROTOCOL 12): the nine tools (describe, place, exec, job_events, approve, push, pull, fetch, delegate) with closed input schemas and annotations, the resources of 8.4 (`reeve://jobs` and the artifact template, paged, over an optional `ResourcesBackend`; the delegate tool over an optional `DelegateBackend`), the Filter evaluator (`Evaluate`, shared by the daemon and the proxy), and the `Backend` interface with its optional halves; the only package that defines tools
internal/mcpx/        the proxy's mcpface.Backend: every tool is one or more reeve.* calls to the daemon serving a data root over its control endpoint, where this user is the owner; a target that is another node is reached through PairingRemote with the credential identity/pairings.json holds (M3.3)
internal/control/     the control endpoint: listen (unix socket 0600, named pipe with an ACL), peer credentials, stale-socket takeover, dial
internal/rpcclient/   internal RPC client: JSON-RPC and GET over the control endpoint (unix socket, named pipe) or HTTP; with Credentials it signs every request with the node key and carries the bearer token; over https the server is pinned by node id (identity.VerifyPeer) or met for the first time (identity.VerifySelfSigned); SSE with Last-Event-ID, chunk upload and download; `Do` without the client's round-trip timeout so a body is bounded by its size, an answer bounded by `MaxAnswer` (4 MiB)
internal/trace/       traceparent parse and format; slog context keys
```

Rules:

- `wire` imports nothing internal. `policy` and `place` import only `wire`. `pairing` imports `identity` (for `NodeID`) and `wire`; `identity` names its verifier through the `SignatureVerifier` interface, so the two never import each other in a cycle. Adapters import `wire` and the `jobs` interfaces, never `daemon`. `daemon` wires everything. `mcpface` is the only package that defines tools; it, `daemon` (the stateless Streamable HTTP handler) and `cmd/reeve` (the stdio transport) are the three that import the MCP SDK, the last two for transports only. Nothing lives outside `internal/`: the public interface is MCP, so there is no Go API to keep stable.
- Each seam in DESIGN section 9 is a Go interface with one implementation and a fake in tests: `identity.Resolver`, `discovery.Source`, `agents.Adapter`, `policy.Engine`, `exec.Runner`, `transfer.Backend`, `jobs.Store`.

## 5. Interfaces that carry the design

```go
// internal/agents
type Adapter interface {
    Name() string                                           // "codex", "claude", "acp:<binary>"
    Detect(ctx context.Context) (AgentStatus, error)        // version and auth state, for the card
    Start(ctx context.Context, s Session, sink Sink) (Run, error)
}
type Session struct {
    Worktree, Task, Resume string
    Timeout       time.Duration
    OnBehalfOf    wire.Subject
}
type Sink interface {                                      // adapter to reeve
    Event(ctx context.Context, e wire.Event)
    // RequestApproval blocks until the orchestrator decides or the window closes.
    RequestApproval(ctx context.Context, r wire.ApprovalRequest) (wire.Outcome, error)
}
type Run interface{ Wait() (Result, error); Cancel() }

// internal/identity
type Resolver interface { Resolve(r *http.Request) (Principal, bool, error) } // the request, not the address: network identity reads the peer address or a TLS client certificate, pairing reads the bearer and the signature. The control endpoint never goes through it (identity.WithOwner marks those requests)
// ordered; the first that answers wins; an error is never an allow.

// internal/identity (pairing, M2.5); the resolver is the chain's last step
type PairingSource interface {               // the job store's pairings, as the resolver reads them
    Pairings() ([]Paired, error)             // node id, signing key, sha256(token), owner, surfaces
    Touch(nodeID string, now time.Time) error
}
type SignatureVerifier interface {           // *pairing.Verifier: one per daemon, it holds the nonce memory
    Verify(r *http.Request, body []byte, signingKey ed25519.PublicKey) error
}
// internal/mcpface
type Backend interface {                     // the daemon implements it in process; mcpx over RPC
    Describe(ctx context.Context, p wire.Principal, target string, includeStale bool) (wire.Card, error)
    Place(ctx context.Context, p wire.Principal, filter wire.Filter, limit int) ([]Placement, error)
    Exec(ctx context.Context, p wire.Principal, req ExecRequest) (ExecResult, error)
    JobEvents(ctx context.Context, p wire.Principal, jobID, cursor string, limit, waitMs int) (EventsPage, error)
    Approve(ctx context.Context, p wire.Principal, jobID, requestID string, outcome wire.ApprovalOutcome) (wire.Job, error)
}

// internal/policy (a concrete engine over Rules; pure, so tests need no fake)
type Engine struct{ /* Rules */ }
func New(r Rules) *Engine
func (e *Engine) Evaluate(p wire.Principal, plan wire.Plan) Decision
type Decision struct {
    Allowed, NeedsApproval bool
    Rule, Detail string    // the rule that denied, or the rule that asks on an allowed plan
    ApprovalKinds []string // "command", "egress"
    TimeoutSec int         // what the daemon enforces: the plan's, capped at durations.maxSec
}

// internal/exec, internal/jobs
type Runner func(ctx context.Context, x wire.ExecPlan, o exec.Options) (exec.Result, error)   // exec.Run; a fake in tests
// A non-zero exit and a timeout are results; a cancel is an error (ctx.Err()).
type Store struct{ /* bbolt */ }
func (s *Store) PutPlan(p StoredPlan) error          // plan + the principal that prepared it
func (s *Store) PutJob(j wire.Job) error             // insert
func (s *Store) UpdateJob(id string, mutate func(*wire.Job)) error   // the only way an existing job changes
func (s *Store) AppendEvent(jobID, kind string, payload any) (wire.Event, error)  // seq = cursor + 1; cursor moves in the same tx
func (s *Store) Events(jobID string, after uint64, limit int) ([]wire.Event, error)
func (s *Store) PutApproval(jobID string, req wire.ApprovalRequest) error
func (s *Store) DecideApproval(jobID, requestID string, o wire.ApprovalOutcome) error  // once
// pairings (M2.5): PutPairing, Pairing, Pairings, DeletePairing, TouchPairing; idempotency keys and leases arrive with their milestones
```

```go
// internal/agents/profile, internal/secret
type Compiler interface { Compile(p Profile, agent string) (args []string, env []string, err error) }
type SecretStore interface { Set(ctx context.Context, name, value string) error; Get(ctx context.Context, name string) (string, error) }
```

A profile holds names of secrets, never values: the compiler resolves nothing; at spawn the daemon reads the value from the target's keychain and puts it into the child's environment only. Profiles are opaque per-vendor maps, and the compiler is pinned by golden files per validated vendor version.

Adapters:

- **Codex** spawns `codex app-server` (stdio, newline-delimited JSON-RPC without the `jsonrpc` field). It creates a thread with the worktree as cwd and runs the task as a turn. Server-to-client approval requests (command execution, file change) become `RequestApproval`; the decision is returned as the server expects. Item and turn events map to `agent.message`, `tool.call`, `tool.result`, `file.edit`. The protocol is pinned by `codex app-server generate-json-schema` into `internal/agents/codex/schema/` and by recorded JSONL fixtures; a Codex version range is declared in the adapter and `Detect` reports the installed version on the card.
- **Claude** spawns `claude -p <task> --output-format stream-json --verbose --mcp-config <tmp> --permission-prompt-tool mcp__reeve__approve` in the worktree, and `--resume <sessionId>` for a follow-up. It never passes `--strict-mcp-config` and never runs in bare mode: the user's own MCP servers, hooks and rules files are the reason to delegate, and the bridge is added with `--mcp-config`. Stream events map by type: `system/init`, `assistant` content blocks (`agent.message`, `tool.call`), `user` tool results (`tool.result`), `result` (usage, cost, session id). Permission prompts arrive as calls to the bridge tool; the bridge reaches the daemon through the control socket; the daemon emits `approval.requested` and blocks until the orchestrator answers. "Allow for this job" is the daemon caching the decision per (tool name, input hash) for the rest of the job. Headless Claude Code denies anything it cannot ask about (and older versions waited forever), so the adapter never runs without the prompt tool and never uses skip-permissions. Verified on 2.1.296: the flags exist; the exact allow/deny result shape the tool must return is taken from the CLI reference in M5 and frozen in a fixture. Claude's ACP mode (a third-party adapter binary) is optional behind the same `Adapter` interface.
- **ACP** spawns the agent binary over stdio (NDJSON): `initialize`, `session/new`, `session/prompt`; `session/request_permission` passes its `options` and `subject` through unchanged; `session/update` notifications map to events.

## 6. State on disk

```
~/reeve/                              data root (REEVE_HOME overrides)
  config/reeve.yaml                   listen, network, identity, discovery, policy
  identity/node.key                   ed25519 private key, 0600; nodeId = ed19:<first 8 bytes of the public key>; signs cards, requests as a paired caller, and the TLS leaf
  identity/enc.key                    X25519 private key, 0600; opens the sealed pairing token
  identity/pairings.json              the caller's credentials, keyed by server node id: url, token, name, surfaces, pairedAt (0600; the OS keychain replaces it in M5)
  bin/reeve, bin/reeve.prev           the running binary and the previous one; the installer puts bin/ on PATH
  identity/tls/tls.crt                the self-signed leaf whose key is the node key (0644; there is no key file)
  state.db                            bbolt: jobs, events, approvals, idempotency, leases, pairings
  cas/<aa>/<sha256>                   content-addressed chunks
  inbox/<job-id>/                     pushed payloads, TTL
  worktrees/<repo>-<job-id>/          delegate worktrees
  artifacts/<job-id>/                 stdout overflow, diffs, results
  audit/YYYY-MM-DD.jsonl              append-only
  run/control.sock                    loopback control endpoint (named pipe on Windows)
  logs/
```

bbolt buckets: `plans` (planId to the stored plan with its principal), `jobs` (jobId to Job), `events` (a nested bucket per job keyed by the 8-byte big-endian `seq`, range-scanned for cursors and deleted by job on retention), `approvals` (a nested bucket per job); `pairings` (node id to the pairing: signing key, token hash, surfaces, owner, `createdAt`, `lastSeen`; M2.5, created on the first write so a `state.db` from before opens unchanged); `idem` (key to stored response with expiry) and `leases` arrive with their milestones. One writer process per user, which bbolt's single-process model matches. Audit stays JSONL so it is greppable and shippable to something else.

## 7. Platform hazards, with the mitigation

| Hazard | Where | Mitigation |
|---|---|---|
| PowerShell 5.1 emits the OEM code page | exec, Claude and Codex children | launch through `powershell -NoProfile -NonInteractive -Command "[Console]::OutputEncoding=[Text.Encoding]::UTF8; ..."`, prefer `pwsh` when installed, strip `\r` at the edge |
| Killing a process tree on cancel or timeout | exec | Unix: `Setpgid` then signal the group; Windows: a Job Object with `KILL_ON_JOB_CLOSE` (`x/sys/windows`) |
| Console window flash | exec on Windows | `SysProcAttr.HideWindow` |
| Service versus user session | install | LaunchAgent, systemd user unit, or a Startup shortcut / logon task; never root or SYSTEM. A service cannot see the user's agent login (DESIGN section 13) |
| Human presence | probe | macOS: `ioreg` HIDIdleTime and the console session lock flag; Windows: `GetLastInputInfo` and the input desktop; Linux: `loginctl` `LockedHint` plus a desktop idle DBus call where one exists. Anything unavailable is `unknown`, never a guess |
| File modes and line endings | transfer | modes ignored on Windows; `.gitattributes` owns line endings for bundles; tar preserves modes elsewhere |
| Windows path limits and reserved names | transfer finalize | `\\?\` prefix for long paths; reject `CON`, `NUL`, `AUX`, trailing dots and spaces in the manifest before writing |
| Tailscale LocalAPI differs per platform | identity | Linux: `/run/tailscale/tailscaled.sock` with `Host: local-tailscaled.sock`, `GET /localapi/v0/whois?addr=<ip>`; darwin and Windows default to no socket (`identity.tailscale.socket` names one) until their endpoints are verified, so `auto` resolves nobody there. Landed in M2.6: Linux and macOS are verified against a fake LocalAPI over a unix socket (the test suite), not against a real tailscaled; darwin and Windows are off by default (`auto` resolves nobody there) until their endpoint is verified. `identity.TailscaleResolver` asks the LocalAPI over the unix socket (3 s, 64 KiB caps), decodes `{LoginName, UserProfile{LoginName}}`, answers `Principal{Subject: login, Kind: tailscale, Source: tailscale, Owner: login in owner.logins or the daemon's own login, Surfaces: network.identity.surfaces}`; unreachable, malformed or unknown is "not resolved", never an error, and the caller falls through to pairing. The daemon's own login, resolved at start for the listen address and the interface addresses, is an owner principal for that run (logged; owner.logins is read live, never written) |
| Unsigned binary | install | documented; code signing is a release milestone, not a prerequisite |
| Windows Firewall blocks inbound `:4747` and mDNS 5353 until allowed | first `reeve serve` on Windows | the first run shows the firewall prompt when a user is present; otherwise `setup --print` includes the one `netsh advfirewall` rule (administrator, once) |
| A running `.exe` cannot be overwritten | upgrade | rename to `reeve.prev.exe`, write beside it, start the new process, exit; rollback renames back |

## 8. Configuration draft

Finalized with the policy engine in M2; the shape it will keep:

```yaml
node:
  name: win11-pro                 # default: hostname
listen: "127.0.0.1:4747"         # loopback by default; plaintext there, TLS with the node's own certificate elsewhere unless network.trusted (M2.6)
network:
  trusted: false                  # the owner's decision that this network already encrypts (WireGuard, Tailscale): plaintext there, whatever the listen address
  tls: auto                       # auto | off | user: auto = self-signed (the node key is the certificate key) on any address that is not loopback or trusted; off = plaintext everywhere, so a non-loopback listen needs network.trusted; user = { mode: user, cert: home://reeve/config/tls.crt, key: home://reeve/config/tls.key } (the mapping form; cert and key are refused under any other mode)
  identity:
    surfaces: []                  # exec | delegate | transfer: what a Tailscale or mTLS principal that is not an owner may call; nothing until granted
identity:
  tailscale: auto                 # auto | on | off: auto asks when the platform's LocalAPI socket exists (Linux); darwin and Windows have none until verified, so auto resolves nobody there; on without a socket logs a warning
  socket: ""                      # identity.tailscale.socket: the LocalAPI socket, when it is not the platform default
  mtls: { ca: home://reeve/config/ca.pem }
owner:
  nodes: []                       # node ids (ed19: plus 16 hex) that are owners of this machine whatever the pairing approval said
  logins: []                      # Tailscale logins that are owners; read live, never written
discovery:
  static: [mac-studio:4747]
  mdns: true
  tailscale-peers: true
policy:
  presence: refuse                # refuse | throttle | ignore
  approvalWindowSec: 600
  pairing: { pendingTTL: 1h }     # how long a pairing request waits for the owner; 1h by default, 1m at least (a startup error below that)
  repos:    { allow: [home://src/*] }
  commands: { allow: ["dotnet *", "go test*", "npm *"], deny: ["rm -rf *"] }
  delegate:  { default: codex, defaultProfile: gateway, allow: [codex, claude] }   # allow is exactly what the card's policy.delegate lists; empty = no delegation
  durations: { maxSec: 3600 }
  egress: ask                     # allow | ask | deny
  execApproval: on-risk           # never | on-risk | always; never = allow list only, no prompts; on-risk = the allow list is pre-approved, the rest asks
  transfer: { maxBytes: 10GiB, confirmBytes: 50MiB, denyGlobs: ["**/.env*", "**/id_*"], secretScan: true }
  resources: { cpuCores: 0, gpus: [] }
```

An unknown key in `reeve.yaml` is a startup error that names the key; a missing or empty file means all defaults. So are a `network.tls` value that is not `auto`, `off` or `user`, a mapping without its `mode`, `cert` and `key` under a mode other than `user`, a surface name that is not `exec`, `delegate` or `transfer`, an `owner.nodes` entry that is not a node id (`ed19:` plus 16 hex digits), and `policy.pairing.pendingTTL` below 1m (written with a unit, `1h`, `30m`). A card says `exec:true` exactly when the daemon runs jobs (since M2.4) and keeps `delegate` empty until M5, whatever is installed: a card states what the daemon does.

## 9. Build order

| Milestone | Delivers | Done when |
|---|---|---|
| M0 (landed) | `internal/wire` (types, codec, JCS hashing with RFC 8785 vectors and a fuzz target); `internal/config` (strict `reeve.yaml`, paths); `internal/identity` (node key, loopback resolver); `internal/probe` and `internal/card` (unsigned card); `internal/daemon` serving `reeve.hello`, `reeve.describe` and `reeve.fleet`; `cmd/reeve` with `serve`, `probe`, `hello`; CI matrix on ubuntu, macOS, Windows | `curl` of `hello` returns the principal and capabilities on all three |
| M1 (landed) | signing (Ed25519 over the card digest, with `stale` outside it), per-tier projections, the TTL refresh loop (`daemon.Run`: re-probe every TTL/3, a failed probe keeps the last card), static fleet (`internal/fleet`: refresh at start, every TTL/3, every 2 s while a peer fails), `reeve probe` (signed) and `reeve list`; `GET /v1/card` pulls cached under the peer address (trimmed or verified, never a stripped signature); `serverInfo.methods`; the review fix cycle (duplicate-key and scalar-id checks, the six-field trimmed card, concurrent tool probes with deadlines, atomic node-key creation, loopback default listener, per-verb files in `cmd/reeve`, JSON logs); govulncheck and `golangci-lint fmt --diff` in CI; `.goreleaser.yaml`; THREAT_MODEL.md | AC1: `reeve list` shows this node and its static peers, with stale and trimmed marked |
| M2.1 (landed) | `internal/control` (unix socket 0600 under a 0700 `run/`, named pipe with an ACL for the owner, SYSTEM and Administrators, peer-credential check, stale-socket takeover, the path limit named in the error), `internal/rpcclient` (JSON-RPC and GET over the control endpoint or a URL, protocol header required, a `DialError` told apart from a daemon's error answer), `identity.WithOwner` and `daemon.ControlHandler`, the one-shot verbs over the control endpoint | `reeve hello --home <root>` answers `owner: true` over the control endpoint while `curl 127.0.0.1:4747` gets the trimmed card and `principal_unknown` |
| M2.2 (landed) | `internal/audit`: JSONL rows under `audit/YYYY-MM-DD.jsonl` (0600 in a 0700 directory, fsynced per row), `hash = sha256(JCS(row with prev))` computed over the line as it will be read back, a fixed genesis for the first row, a writer that serializes appends, resumes from the last row and refuses to open a chain that does not verify (the whole chain, at open), `Verify` naming the first broken line; `reeve audit verify` | AC19: an edited line is named as `audit/<date>.jsonl:<n>` with the reason; removed and reordered rows are caught by the prev link, an unparsable line by name |
| M2.3 (landed) | `internal/policy`: `Evaluate(principal, plan)` runs the gates in order and stops at the first denial: pairing (a principal with no subject is refused before any other gate), surface (exec and delegate; anything else is denied by name), node policy (`repos.allow` with traversal resolved and the pattern's own directory allowed, `commands.deny` over `commands.allow`, shell control characters denied unless an allow pattern containing the same character matches, a cwd that climbs out of the home denied and the stem rule limited to `<literal>/*` patterns, `~` only as `~` or `~/x`, environment that redirects execution needs approval (`env.redirect`), `.bat`/`.cmd` denied unless named, `durations.maxSec` as the cap also for a plan without a timeout, `delegate.allow`, `durations.maxSec`, egress deny/ask), exec approval (`never` = allow list only, `on-risk` = allow list pre-approves, `always`). `Decision.Err` is the protocol's `policy_denied` with `rule`, `detail`, `planId`. `reeve policy explain` evaluates a would-be plan against the file, no daemon. Per-principal surface grants arrive with pairing (M2.5) | AC5: every denial names the rule; an allowed prefix is pre-approval, everything else asks |
| M2.4 (landed) | `internal/exec` (no shell; process group / job object kill the tree; lines to a sink, 1 MiB tails, full streams to `artifacts/<job>/`), `internal/jobs` (bbolt `state.db` 0600: plans with principal, jobs, events, approvals; an existing job changes only through `UpdateJob`), daemon methods `reeve.exec.prepare` (gates, verdict inside the hash, stored under a fresh `planId`), `reeve.exec.run` (plan for its own principal, hash recomputed → `-32006`, job goroutine), `reeve.jobs.get/list/cancel/events`, `reeve.approvals.list/decide` (offered options only; `-32010`; decided once), approval window → `rejected` with `approval_timeout`, `cancelled` → `canceled`; audit rows for every policy decision and approval outcome; CLI `exec`, `jobs`, `job`, `approvals`, `approve`. The review cycle hardened it: pumps drain to EOF (a cancel during chatty output or a line over 64 KiB no longer hangs `Wait`), lines are batched into one transaction, approval waits are `auth-required` and a cancel then ends the job `canceled`, stdin reaches the child, `exec.*` and `approvals.*` are the owner's surface, the policy is re-checked at run against the resolved cwd, the approval request echoes the whole plan, the card advertises `exec:true`, and `reeve exec` quotes its arguments and exits with the job's code. `exec.Run` is the daemon's default runner; tests inject a fake and one test runs the real one | AC2: `reeve exec "go test ./..."` runs through the gates, output streams as events, exit code is the job's; with `execApproval: always` the verb waits and `reeve approve` from another terminal lets it finish |
| M2.5 (landed) | `internal/pairing` (M2.5a: `Seal` / `Open` with an ephemeral X25519 ECDH, HKDF-SHA256 with the info `reeve pair token v1`, AES-256-GCM; `Verifier`, one per daemon: RFC 9421 over `@method`, `@target-uri`, `content-digest`, `reeve-protocol-version`, `keyid` = the pairing's node id, `alg` ed25519, a 5-minute window on the daemon's clock, the digest against the body, the nonce recorded after everything else; `Sign` for the client; `PendingList` with `PendingTTL` 1 h), the `pairings` bucket in `internal/jobs` (key, token hash, surfaces, owner), the policy's surface gate per principal, `identity.EnsureEncKey` and `identity/pairings.json` (0600). M2.5b: `identity.PairingResolver` as the chain's last step, reading the body once and putting it back; daemon `pair.request` / `pair.poll` dispatched before the principal check and the owner's `pending.list / approve / deny`, `pairings`, `revoke`, each approved, denied or revoked with an audit row; `owner.nodes`; `policy.pairing.pendingTTL`; `hello.capabilities` carries `pairing`; CLI `pair request` (prints the id, the first-contact check and the approve command, waits, opens the seal, stores the credential), `pair poll`, `pending`, `pairings`, `revoke` | AC6: a stolen token alone never resolves (a bearer without a verifying signature is `principal_unknown`); a replayed nonce is refused; the token arrives sealed, and only to the requester's key |
| M2 (landed) | exec runner, policy engine (four gates, plan binding), pairing handshake with RFC 9421 (`pair.request`, `pending`, sealed `pair.poll`, `revoke`), audit hash chain, TLS auto, Tailscale resolver on Linux | AC2, AC5, AC10, AC19, AC21 |
| M3.1 (landed) | `internal/mcpface`: one go-sdk server built from the `Backend` interface with the five tools `describe`, `place`, `exec`, `job_events`, `approve`, the section 12 annotations and closed input schemas authored as maps; `Evaluate`, the Filter evaluator, shared with the proxy (lower load first, the reason on each); `daemon/mcp.go`: a `POST /v1/rpc` that carries `Mcp-Method` goes whole to the stateless `StreamableHTTPHandler` (`Stateless: true`, `PropagateRequestCancellation`) with the principal of the face it arrived on, the in-process backend calling the daemon's own job methods; `exec` answers `approval_required` once the job is `auth-required` (a 5 s grace) with the undecided request; a failure is `isError` with `{error:{code, message, data}}`; `hello.capabilities` carries `mcp.face` | AC11: `tools/list` answers the five tools; a stranger on the network face gets `principal_unknown` from every one |
| M3.2 (landed) | `cmd/reeve/mcp.go`: `reeve mcp serve`, one MCP stdio server over the control endpoint with the face's tools, the owner as the principal of every call, logs in `logs/mcp.log` (0600) because stdout carries MCP only; `internal/mcpx`: the `Backend` over `rpcclient`, a `daemon_unreachable` answer naming the home when nothing answers; `cmd/reeve/setup.go`: `reeve setup` runs `claude mcp add --scope <user\|project> reeve -- <this binary> mcp serve --home <abs home>` and `codex mcp add reeve -- …` after `mcp get reeve` says not registered, one line per CLI (registered, already registered, not found with the install hint, failed), `--dry-run`, `--scope` for Claude Code only; verbs register from their own files through `extraCommands` | the proxy answers `tools/list` and runs a pre-approved command through the daemon; `setup` registers through the vendor CLIs as the tests record them, and those tests run against stub CLIs on a stub-only `PATH` |
| M3 (landed) | MCP face on the daemon (`Stateless: true`), `reeve mcp serve` proxy, one-line registration, `approval_required` + `approve` | AC11, first five-minute demo |
| M2.6 (landed) | `identity.EnsureCert` / `Certificate` / `Fingerprint` / `VerifyPeer` / `VerifySelfSigned` (the self-signed Ed25519 leaf whose key is the node key, `identity/tls/tls.crt`), `config` `network.tls` (auto | off | user with cert and key), `network.identity.surfaces`, `identity.tailscale` (auto | on | off) and `identity.tailscale.socket`, `listenAllowed` keyed on the mode, `openListener` in `serve` (plaintext | tls, the start-up line), `rpcclient.Credentials{NodeID, InsecureFirstContact}` (TLS 1.2, `VerifyConnection` is the pin, the https scheme kept in `@target-uri`), `identity.TailscaleResolver` over the LocalAPI unix socket with the daemon's own login as an owner for the run, `reeve hello --pinned-node`, `reeve pair request|poll --pinned-node` and the printed first-contact check | AC10, AC21: a certificate for another node id is refused naming both; a non-loopback plaintext listener without `network.trusted` is refused |
| M3.3 (landed) | the proxy reaches another node: `mcpx.Remote` / `PairingRemote` resolve a name or node id through the local fleet (`reeve.fleet`), present the credential `identity/pairings.json` holds for that node (token, signature under the local node key, `NodeID` as the TLS pin) and run prepare + run there; the job is remembered with its node so `job_events` and `approve` follow it (an unknown job is local); an approval refused by the target comes back with the sentence that says where the decision has to be made; a target without a credential names `reeve pair request` | AC11 across two nodes: two daemons in-process, one paired to the other, the proxy with the first one's home runs the job with the second one's runner and approves it there |
| M4.1 (landed) | `internal/transfer`: manifests hashed over JCS and refused whole (a sensitive path, a limit) before any byte is stored; `confirming` when `excluded` is non-empty or the total is over `transfer.confirmBytes`, then `receiving` on the hash, `committed`, `finalized` (the inbox keeps the files until the record's 7 days are over), `expired`; content-addressed chunks under `transfers/chunks/`, a chunk already held skipped and still counted as received; `finalize` verifies every chunk and file hash and lands under `home://inbox/TX` or a dest the policy allowed, a content mismatch discarding the staging directory with the record while a wrong manifestHash keeps it; a pull answers one HMAC-signed URL per artifact (`file`, `chunk`, `bundle.tar`; 403 `url_signature` / `url_expired`); the daemon's `reeve.transfer.manifest/status/finalize/pull/list/discard` and `PUT/GET /v1/transfer/{tx}/...`; `SweepTransfers` every 10 minutes | PROTOCOL 8.3 as written; `TestTransferPushEndToEnd`, `TestTransferPullSignedURLs` |
| M4.2 (landed) | the proxy's `push`, `pull` and `fetch` over `internal/transferclient`: the walk (`.gitignore` by gitignore(5) without character classes, `.reeveignore`, the call's ignore globs, the secret deny list as `excluded`, a symlink refused; an ignored file is neither sent nor listed, an ignored directory is pruned whole), the upload of the missing chunks by the manifest's offsets (a 409 re-read once), the pull through signed URLs with every artifact verified against its sha256 before it lands (a path that climbs, or an existing target, refused), bodies bounded by their size through `rpcclient.Client.Do`; the target's `reeve.transfer.fetch` as a job: validated, gated like an exec (the `transfer` surface, the dest under the policy's roots, egress: deny a denial, ask an `egress` approval whose subject is the whole plan), streamed to `dest.part-JOBID` beside dest, capped at `transfer.maxFileBytes` and `durations.maxSec`, renamed only once the bytes hash to the plan's sha256 (`fetch_http`, `fetch_hash`, `fetch_too_large`, `dest_exists`, `dest_write`, `timeout`); the daemon's face answers `proxy_only` for push and pull | AC7, AC8, AC9; `TestPushLandsATreeByteForByte`, `TestPullWritesTheArtifacts`, `TestFetchCompletesAndLandsTheBytes`, `TestFetchEgressAskAllowOnceCompletes` |
| M4.3 (landed) | a job's artifacts as MCP resources (PROTOCOL 8.4): `reeve.resources.list{jobId?}` and `reeve.resources.read{jobId, name, offset?}` on the daemon, gated as a pull (the `transfer` surface, the policy over the paths, audited), the listing per principal (the owner every job, a paired principal only its own, the most recent 50), a secret-looking name or a link out of the job's directory left out of a listing and refused by name, a page at most 1 MiB (`text` when UTF-8, `blob` otherwise) with the whole file's sha256, the next offset and, for the first page of a larger file the store would take, a signed download; `mcpface.ResourcesBackend` registers `reeve://jobs` and `reeve://job/{jobId}/artifact/{+name}` on both faces, the daemon's in process and the proxy's over the two RPCs (pages inline, the url dropped); `rpcclient.MaxAnswer` 4 MiB so a full page crosses whole | AC7; `TestResourcesListShowsAJobsArtifactsWithoutSecrets`, `TestResourcesReadPagesABinaryFile`, `TestMCPResourcesListAndReadThroughTheFace`, `TestAFullPageCrossesTheProxyWhole` |
| M4.4 (landed) | a repository as a bundle for delegate's `sync` wip/head (PROTOCOL 8.3): `transferclient.Bundle` builds `HEAD`, or `HEAD` plus the dirty tree as a WIP commit through a temporary shared clone and a temporary index (the user's index, HEAD and refs are never touched, `.gitignore` holds); the proxy pushes it with the ordinary push and sends `reeve.delegate{sync, bundleTx, baseCommit}`; the target checks the push is landed, one file and the caller's, puts the manifest in the plan's `transfers` instead of a `repo`, verifies the bundle, clones it into `worktrees/<name>-<jobId>/` and checks out `baseCommit` | `TestBundleWIPCarriesTheDirtyTreeAndLeavesTheRepositoryAlone`, `TestDelegateWithWIPPushesTheBundleThenDelegates`, `TestDelegateSyncWIPEndToEnd`, `TestDelegateBundleRefusals` |
| M5.0 (landed) | delegate jobs (PROTOCOL 8.2): `reeve.delegate` and the job goroutine syncing (a detached worktree of the repository at its HEAD, or a scratch directory), running (an `agents.Adapter` over a Sink: events into the job's stream, permission requests through the same store and `approvals.decide` path as exec, the job `auth-required` meanwhile, a `cancelled` outcome canceling the job), finalizing (`changes.patch`, the worktree's `outputs/`, `headCommit`, `usage.report`, the summary); the Codex adapter over `codex app-server` with its schema pinned, registered by `serve` and detected on the card (version and login state, so `describe` says whether a target can take a task); the `delegate` tool on both faces, the proxy routing by node | AC3, AC4; `TestDelegateHappyPathWithAGitRepo`, `TestDelegateApprovalRoundTrip`, `TestDelegateTimeoutEndsTheJobFailed`, `TestTurnMapsItemsAndCompletes`, `TestCommandApprovalSelectedReturnsTheOptionId` |
| M5.1 (landed) | the Claude adapter (PROTOCOL appendix, the adapter table): `claude -p <task> --output-format stream-json --verbose --mcp-config <tmp> --permission-prompt-tool mcp__reeve__approve [--resume <session>]` in the worktree, stream-json mapped onto the Sink (init, assistant text, tool use and result, file edits from Write/Edit results, the `result` line's usage and cost, an error subtype as a `TurnError`); the bridge, `reeve bridge serve --socket <path>`, an MCP server on stdio with the one tool `approve` that forwards each call to the adapter over a token-protected socket (0600 under a 0700 directory, a named pipe with the control endpoint's ACL on Windows; the token in the bridge's environment) and answers a deny on any failure; the forbidden switches (`--dangerously-skip-permissions`, `--bare`, `--strict-mcp-config`, the prompt tool, the permission mode) are refused from a profile's args; registered by `serve`, detected from `claude --version` (2.1.x) and `claude auth status --json` | `TestTurnMapsStreamAndCompletes`, `TestApprovalRoundTrip`, `TestBridgeSocketRequiresTheToken`, `TestServeBridgeOverPipes`, `TestBridgeServe` |
| M5.2 (landed) | profiles for one job (PROTOCOL 8.6): `agent_profiles`, `policy.configure` and `policy.delegate.defaultProfile` in `reeve.yaml`, validated so a profile names secrets and never holds them; `internal/secrets`, a store sealed under a key derived from the node's encryption key; `reeve secret set/rm/ls` and the owner-only control RPCs behind them; `delegate({profile})` compiled into the agent session (`internal/daemon/profile.go`: Codex `-c` overrides, Claude environment), the secret's value only in that session's environment |
| M5 (next) | `agent_configure` (`agent.configure` with verify and rollback), `profile.set`, the OS keychain as the secret store's backend | AC7, AC17 |
| M6 | `--where` sugar, leases, doctor, setup recipes, login job, self-update with signed releases, Windows parity pass | AC12 to AC15, AC18, AC20, AC22 |

Tests precede features where it is cheap (wire, filter, policy, manifest, path safety); adapters are built against recorded fixtures first and live processes second.

## 10. CI and tests

- GitHub Actions matrix (ubuntu, macOS, Windows): `golangci-lint fmt --diff` (gofumpt, fails on any diff), `go vet`, `golangci-lint`, `govulncheck`, `go test -race` (race on ubuntu and macOS; it needs cgo on Windows), `CGO_ENABLED=0 GOOS=windows go build ./...` on every leg, `govulncheck`.
- Unit, table-driven: wire error encoding, filter operators including semver `ge`, policy gates and plan binding, manifest hashing, Windows path rejection.
- Fuzz: JCS hash against the RFC 8785 vectors; `--where` compiler round trip (sugar, filter, evaluate); manifest over random trees with ignored and secret files.
- Integration with `httptest`: daemon plus `rpcclient` end to end with a fake runner; SSE resume with `Last-Event-ID`; approval timeout; idempotency conflict; trimmed cards by principal.
- Adapter fixtures: recorded `codex app-server` and `claude -p` sessions replayed; approval round trips against a fake bridge. Live runs only in the macOS leg, behind a secret.
- Platform tests run only on the matching leg (presence, process groups, job objects).
- Profile compiler golden files per vendor and validated version; keychain round trip per OS leg; `agent_configure` rollback on a failing verify; a terminal `job_events` call carries the job.
- RFC 9421 and RFC 9530 test vectors against the library; a pairing round trip with a substituted encryption key and a replayed nonce; audit chain verification with one edited line; an upgrade with a bad manifest signature refused on every OS leg.
- Pairing end to end in `internal/daemon`: request, approve as the owner, sealed poll, then a bearer with and without a verifying signature, a replayed nonce, `revoke`; the TLS pin refused for another node id (`identity`, `rpcclient`); the Tailscale resolver against a fake LocalAPI over a unix socket.
- The MCP face on the daemon and in the proxy (`tools/list`, a pre-approved exec, `approval_required` + `approve`, a stranger refused); two daemons in-process, one paired to the other, the proxy running a job on the second.
- A test that execs a vendor CLI (`reeve setup`) runs against stub `claude` and `codex` shell scripts on a `PATH` that holds nothing else, checks before running that no real CLI is reachable, and skips on Windows, where the stubs would not run. The rule it encodes: a test must never be able to reach the developer's real vendor CLI and register into its configuration.

## 11. Open decisions

- Resolved in M2.1: the owner is whoever reached the daemon over the control endpoint; a TCP caller, loopback or not, is a stranger until pairing or network identity resolves it. The listener still defaults to loopback and `network.trusted: true` is the explicit decision to widen it. A consequence for development: two daemons on one loopback now see each other as trimmed peers, because each reaches the other over TCP and gets the stranger projection, which the fleet cache accepts.

- Default port `4747` is a proposal.
- Where OTel spans go when export is added, and in what form the threat model is published.
- Keychain or DPAPI for `node.key` instead of a 0600 file; the file is the M0 behavior.
- Whether the proxy should seed its fleet view from a local daemon when one runs on the same machine, or always discover on its own.
- Whether `codex app-server` accepts per-thread configuration overrides; the fallback is starting it with `--config` arguments.
- A `waitSec` on `delegate` for clients that would rather block than poll.
- Anchoring the audit head off the machine.
