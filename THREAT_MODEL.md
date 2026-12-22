# Threat model

What reeve protects, against whom, with which control, and whether that
control exists in the code yet. The protocol ([PROTOCOL.md](PROTOCOL.md)) is
the source for every mechanism named here; this document only says why each
one is there and what it does not cover.

Status column: **landed** means in the repository with tests; **designed**
means specified and scheduled (the milestone is in brackets); **assumption**
means reeve relies on something it does not provide.

## 1. Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| The machine's shell and files | the target machine | remote exec is the product and the botnet primitive |
| The user's coding agents and their logins | the vendor's own storage on the target | a delegated task runs with the user's vendor account |
| Provider API keys the owner hands to reeve | the target's OS keychain | money and quota |
| The node identity key | `~/reeve/identity/node.key` (0600) | signs every card; losing it means impersonating the node |
| Pairing tokens | both ends | a token is a principal |
| The audit log | `~/reeve/audit/` (hash-chained) | the only after-the-fact record of who ran what |
| The orchestrator's attention | the human behind it | approvals are the last line; a tired human is the weakest link |
| Data in motion | cards, plans, events, chunks | facts about the machine, source code, secrets in flight |

## 2. Trust boundaries

1. **Network to listener** (`:4747`): anyone who can reach the port on the LAN or overlay.
2. **Orchestrator to proxy** (`reeve mcp serve` over stdio): the model's tool calls arrive here.
3. **Daemon to vendor agent**: reeve spawns `codex` / `claude` with runtime overrides; the agent's own permission system is in the loop.
4. **Disk**: `~/reeve/` holds keys, the job database, worktrees, the audit log.
5. **Other nodes**: peers are both sources of cards and consumers of this node's card.
6. **The update channel** (M6): GitHub Releases and a key pinned in the binary.

## 3. Adversaries

| | Adversary | Capability |
|---|---|---|
| A | Unpaired device on the network | can open TCP connections to the listener |
| B | Paired node that turned hostile, or a stolen pairing token | a recognized principal |
| C | Prompt-injected orchestrator | the model asks for things the human did not intend |
| D | Hostile task content | a repository whose tests or scripts misbehave |
| E | Another local user or process on the target | filesystem and loopback access |
| F | Man in the middle on a plaintext network | read and modify traffic |
| G | Compromised release or dependency | a tainted binary or module |

## 4. Controls

### A. Unpaired device

| Threat | Control | Status |
|---|---|---|
| Call any RPC | every method requires a resolved principal; otherwise `-32001 principal_unknown` | landed |
| Read machine facts | `GET /v1/card` returns the trimmed projection: schema, node id, name, os, presence collapsed to `busy` / `unavailable`, no signature, nothing else. It is a separate six-field type, not a zero-valued card, and the daemon test asserts the exact key set | landed |
| Slow or ambiguous request body | `ReadTimeout` 30 s and `IdleTimeout` 120 s on the HTTP server, a 1 MiB body cap; duplicate keys at any depth, a non-scalar `id` and a number that underflows to zero are rejected before decoding | landed |
| Reach a plaintext daemon from the network | the listener defaults to `127.0.0.1:4747`; `serve` speaks TLS on any non-loopback address unless `network.trusted: true`, and refuses it with `network.tls: off` | landed (M2.6) |
| Trust a rogue TLS server | the leaf's key is the node key: a client that knows a server's node id (its credential store after pairing) accepts the server only when the leaf is self-signed, inside its validity, and its key derives that id; there is no CA to distribute or to subvert, and no trust on first use after the first pairing | landed (M2.6) |
| Learn the fleet | `.well-known/reeve.json` publishes node id, versions and endpoint paths only | landed |
| Become a principal | pairing is a request the owner approves over the control endpoint (`reeve pending approve`, naming the surfaces to grant); the token is sealed to the requester's X25519 key (ephemeral ECDH, HKDF-SHA256, AES-256-GCM) and delivered once to a poll signed by the same node key; the first contact prints the server's node id to compare with `reeve hello` on that machine before approving | landed (M2.5) |
| Replay a request | RFC 9421 signature per request over `@method @target-uri content-digest reeve-protocol-version`; the key id is bound to the paired node key, every nonce is fresh (in-process cache), the clock window is 5 minutes, the digest is checked against the body; a bearer token without a signature never resolves | landed (M2.5) |
| A retry that runs a mutating call twice (the client's connection died after the server executed) | `Idempotency-Key` REQUIRED on `exec.run`, `delegate`, `approvals.decide` and `transfer.finalize`, scoped to method, principal subject and key, the body hashed as `JCS(params)`: the same key and body replays the stored answer, another body is `idempotency_conflict`; 24 h | landed; residual: a daemon crash between a handler's side effects and the record's completion lets the retry run again |
| Forge a card | cards are signed; a forged card fails verification against the pinned key | landed (signing), M2 (pinned keys from pairing) |
| Forge an mDNS record: a known node's name pointing at this device | the discovered peer's TLS leaf is verified against the node id in the TXT record and its card must name that id (`fleet.refreshDiscovered`); a mismatch is refused and logged, nothing cached; the card is cached under the address, never the name; a record naming this node is dropped; a peer that never answered is forgotten after one TTL and the set is capped at 64 (`fleet.MaxDiscovered`), so flooding records costs at most 64 dials per tick for one TTL; a plaintext listener is never advertised, so a record cannot promise an address that speaks without TLS; and discovery grants no call, pairing is still the owner's on the target | landed |
| Answer at a static https entry with another machine: the owner's list names an address whose server is not the node the entry pins | the node id after `#` in the entry is the pin: the TLS leaf is verified against it and the card must name it (`fleet.fetchPinned`, the mDNS path's own check); either failure is a static failure on every refresh and nothing is cached; the card is cached under the address, and the pin grants no call, pairing is still the owner's on the target | landed |

### B. Hostile paired node or stolen token

| Threat | Control | Status |
|---|---|---|
| See profiles, models, endpoints | those three fields are in the owner tier only; a paired principal gets the full card re-signed without them | landed |
| Run anything | pairing grants identity, not permission: policy gates apply per principal; `policy.execApproval`, command allow/deny, repo allow, sensitive-path deny, egress `ask`, duration cap; a command carrying a shell control character cannot ride in behind an allowed prefix; a plan runs only for the principal that prepared it and only if it still hashes to what was approved (`-32006`); the command runs without a shell, in its own process group / job object, under the plan's timeout — or, with `shell: true`, the whole line goes to the platform shell, and since a prefix cannot see past an `&&`, no wildcard pre-approves such a line: only a `commands.allow` entry naming it whole, else it asks; the line is in the hash the human approved; a cwd that climbs out of the home or leaves its allowed root through a symlink is refused, and environment that redirects execution (`PATH`, `LD_PRELOAD`, ...) needs approval whatever the allowlist says | landed (M2.3 policy, M2.4 exec; the shell line with revision 7); sensitive-path deny and per-principal surface grants with pairing (M2.5) |
| Approve with an option that was never offered | `approvals.decide` matches `optionId` against the offered options before anything else; an unoffered id or unknown outcome is `-32010` and never reads as approval; a decision is recorded once and only by the owner (a peer gets `-32002 surface.exec`); no answer within `approvalWindowSec` rejects | landed (M2.4) |
| Edit the plan after approval | `exec.run` recomputes `sha256(JCS(plan without planId and hash))` over the stored plan and refuses with `-32006`; the approval requirement itself is inside the hash | landed (M2.4) |
| Outlive a cancel | the child runs in its own process group (unix) or job object with kill-on-close (Windows); a timeout or cancel kills the tree | landed (M2.4; the unix tree kill is tested, the Windows job object runs in CI's exec step on a real Windows runner, its kill path has no Windows test yet) |
| Relay a card as if verified | a pulled signature is verified against the key pinned by pairing and dropped when no key is pinned | landed (drop), M2 (pinned keys) |
| Hold every resource | leases are advisory and per node: a paired peer may hold a resource for a day at most and steer placement away from it while it does, and never learns who holds it (a busy answer names the resource and the expiry); the owner releases any lease; every acquire, release and refused release is an audit row of kind `lease` | landed |
| Keep access after being removed | `reeve.revoke` deletes the pairing: its token and its key stop together from the next request, and the audit chain records the revocation | landed (M2.5) |

### C. Prompt-injected orchestrator

| Threat | Control | Status |
|---|---|---|
| Run something the human never saw | every plan is hashed (`JCS(plan without planId and hash)`); the approval binds to that hash; `run` recomputes and fails with `-32006 approval_mismatch`; the approval request echoes the whole plan (command, cwd, env, stdin) | landed (M2.4) |
| Approve on the human's behalf | approvals render in the orchestrator's own permission UI: on the stdio face the request is put to the user in the client's own dialog (an elicitation inside the paused call), and an answer counts only when it names an option the request offered — `decline`, `cancel`, an unoffered option or a client that drew nothing is no answer, the request stays pending and the call returns `approval_required`; reeve has no page, no channel, no way to say yes | landed (M3); the dialog landed with revision 5 |
| A remembered yes runs more than was approved | `allow-for-session` is keyed by the job's principal, the plan's hash (command, cwd, env, stdin, timeout) and the request's kind, held in the daemon's memory alone for eight hours at most and a thousand decisions at most, the oldest dropped first; each run it lets through is an audit row `remembered`; a restart forgets it, and `commands.deny` still denies | landed (revision 6) |
| Skip approvals | `--dangerously-skip-permissions`, bare mode and `--strict-mcp-config` are never used by the adapters, the Claude adapter refuses them, and a Codex profile may not set `approval_policy=never` or `sandbox_mode=danger-full-access` from a profile's args; a delegate's Codex thread asks for `workspace-write` and `on-request` (a profile's `sandbox_mode` or `approval_policy` is the thread's value instead), so the worktree is writable inside the vendor's sandbox and everything outside it — the network, a write elsewhere — still asks; headless Claude runs with the approve bridge, whose every failure (adapter unreachable, token refused, answer unreadable) is a deny; the run's socket is 0600 under a 0700 directory and its token travels in the bridge's environment, not on a command line | landed (M5.1) |
| A vendor protocol change read as approval | the adapters read approval requests strictly: a method the adapter does not know, params that do not decode, or an outcome naming no offered option ends the turn or denies and approves nothing; an agent version newer than the adapter's verified one runs under that guard with a doctor note, never a guess, and the Codex schema bundle is diffed shape by shape before the verified version moves | landed |
| Read secrets through tool arguments | secret values never enter cards, events, logs, audit rows or tool params; `secret_set` is deliberately not an MCP tool; `reeve.secret.*` answer the owner over the control endpoint, or over TLS to a paired node approved as an owner; the value travels in the `X-Reeve-Secret` header alone (`b64:` base64url), never in a body, so never in an idempotency record, a log line, an audit row or an error text; the header is not signed, TLS is its integrity; `reeve secret --target` dials the paired node pinned to its node id. Residual: a plaintext trusted-network pairing carries the header in the clear, as it does the bearer and are not advertised; the proxy's `profile_set` refuses a spec carrying a literal secret before it is sent, naming the key and never the value | landed (M5.2, M5.3) |
| A held secret reaches an agent unbidden | a delegate run's environment gets the daemon's own variables, the profile's, and from the store only a secret a profile names (`env_key`, `*_FROM`) or one held under the very name the agent reads its credential from — codex's `model_providers.<id>.env_key` as its own `config.toml` names it, `OPENAI_API_KEY`; Claude Code's `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN`; nothing else in the store reaches a process; Detect runs the vendor's status command in that same environment, and what it says of the provider (`provider`, `auth`) is on the card, never a value | landed (revision 9) |
| Stop the daemon through the RPC surface | `reeve.stop` is the owner's on every surface (the control endpoint, a node approved as an owner) and is never in `hello`'s `methods`: anyone else gets `-32601`; it is audited as `policy_mutation`, and a daemon under a service manager is back with the manager's next start | landed (M6.2) |
| Install software on a target | the command is the vendor's own installer for the platform, verbatim, never one reeve hosts; the `install` approval is set whatever the policy says and the policy's command and egress rules still apply (`commands.shell` refuses a pipeline unless the exact line is allowed); the installer runs as a normal exec job, audited | landed (M6.1) |
| Vendor login | the vendor's CLI writes the vendor's own storage; reeve reads only the URL and the code the device login prints, and never the token | landed (M6.1) |
| Switch a target's model or endpoint | `profile.set` and `agent.configure` need the owner or a paired principal with the `delegate` surface and then `policy.configure` (`owner` refuses the rest; `approval` holds the configure job on a `configure` request the owner decides); a default changes only after a verify call passed under the compiled profile, every permission request of that call denied; audited by profile name | landed (M5.3) |
| Read a secret at rest | where the platform has an OS keychain the value is in it, the item named by a digest of the node id and the name (macOS login keychain, Windows Credential Manager, Linux Secret Service); elsewhere, and for a value the keychain cannot carry (macOS: over 128 bytes or multi-line), it is sealed under a key derived from the node's encryption key (`identity/enc.key`, 0600), one 0600 file per name, with the names and their backend in a sealed index. Residual: an attacker with the data root still holds the sealed-file values and their key | landed (M5.2 files, M5.3 keychain) |

### D. Hostile task content

| Threat | Control | Status |
|---|---|---|
| Escape the job | each job works in its own worktree under `~/reeve/worktrees/`; repos are restricted to the `repos.allow` globs (shipped `["*"]`, every directory: the approval is the gate, and the owner narrows the list to fence a node in — a paired node holding the `transfer` surface reads under the same list, so narrow it before granting `transfer` to a node you do not trust with the whole home); an exec cwd is resolved (symlinks included) and checked against them at prepare and again at run | landed for the exec cwd (M2.3/M2.4) and for delegate worktrees (M5.0): a repository must be under `repos.allow`, a scratch worktree is the daemon's own under the data root, and whatever the agent runs comes back as a permission request the orchestrator answers; a bundled repository is data from the orchestrator (M4.4): a bundle carries objects, never hooks or configuration, so the clone runs with the target's own git, the bundle is reached only through the landed push's record (`resolveUnder`), a paired principal may use only its own pushes, the worktree name is reduced to letters, digits, `-`, `_`, `.`, and a failed sync leaves no worktree |
| Exfiltrate | `policy.egress` defaults to `ask` and gates every fetch (M4.2); transfers need a manifest, are confirmed over `transfer.confirmBytes` and capped by `transfer.maxFileBytes`; `denyGlobs` and the secret deny list refuse or isolate files before anything is sent | landed (M2.3 egress, M4.1/M4.2 transfers) |
| Run forever | `policy.durations.maxSec` and per-plan `timeoutSec`; `maxSec` and `approvalWindowSec` below 1 are startup errors | landed (M2.3/M2.4: `maxSec` caps every plan, also one without a `timeoutSec`, and a timeout kills the tree) |

### E. Another local user or process

| Threat | Control | Status |
|---|---|---|
| Read the node key | `node.key` is 0600 under a 0700 directory; on Windows the profile ACL is the protection | landed |
| Take over the control endpoint | a live daemon is detected before its socket is touched (a second start is refused); a socket left by a dead daemon is taken over while a file that is not a socket is refused, never removed; the socket is never reachable by others even while it is created, because the directory is 0700 first | landed |
| Race the node key at first start | the key is written to a temp file, fsynced and published with an atomic link (`O_EXCL` fallback where hard links are unsupported), then always re-read from disk: two concurrent starts end on one key, and a corrupt file is an error, never a regeneration | landed |
| Use loopback as the owner | resolved in M2.1: the owner is whoever reached the daemon over the control endpoint, a unix socket at 0600 under a 0700 directory whose peer uid is read (`SO_PEERCRED`, `LOCAL_PEERCRED`) and closed if it is not the daemon's, or on Windows a named pipe with an owner, SYSTEM and Administrators ACL; a TCP caller from 127.0.0.1 is a stranger like any other | landed |
| Tamper with the audit log | hash chain (`sha256(JCS(row with prev))`, genesis-anchored first row, fsynced 0600 files in a 0700 directory); `reeve audit verify` names the first edited, removed, reordered or unparsable line, appends are serialized so concurrent requests cannot interleave rows, and the daemon refuses to open a chain that does not verify. A truncated tail is not detectable without anchoring the head elsewhere (PROTOCOL section 18) | landed (M2.2, hardened in the M2 review), designed (anchoring) |

### F. Man in the middle

| Threat | Control | Status |
|---|---|---|
| Alter a card | the signature covers the card; a changed card fails verification by anyone holding the pinned key | landed |
| Poison the fleet cache | entries are keyed by peer address, never by a claimed `nodeId`; a card is cached only if trimmed or verified against a pinned key; a card claiming this node's own id or name is rejected; peer strings lose control characters before any cache, response or terminal | landed |
| Alter a request or a chunk | RFC 9421 `content-digest` on requests, checked against the body (M2.5); every chunk arrives with its `sha256` and is verified before it is written, and every file is verified again before a transfer is committed or lands (M4.1) | landed |
| Make the target fetch something else (a fetch is egress by definition, and the url is the caller's) | `policy.egress` gates every fetch: `deny` is a denial before a byte leaves, `ask` pauses the job with an `egress` approval whose subject is the url, the dest and the sha256; the dest must be under the policy's roots and is never overwritten; the bytes land at `dest.part-JOBID` and are renamed only once they hash to the approved sha256, so a redirect or a swapped body ends `fetch_hash` with nothing left behind; at most 5 redirects, none from https to http, anything but a 200 is `fetch_http`, over `transfer.maxFileBytes` is `fetch_too_large`; no address is special-cased, the human sees the url | landed (M4.2) |
| Change a pulled file under a download, or splice two files with a resumed one | a pull by paths, and of a running job, serves a snapshot hashed as it was copied, so the manifest's sha256 is the served bytes' by construction; its signed `/file` answers ranges with an ETag of that sha256 and honours `If-Range`, so a resumed request against other bytes gets the whole file, never a splice; the proxy verifies the whole file's sha256 before it lands, keeps its partial across a refused answer (a URL that expired, a snapshot the store dropped) and never replaces a target that appeared during the download (a hard link, `dest_exists`); the sweep spares a snapshot still being copied | landed (M4.5a) |
| Read any file on the node through the file resources | the path resolves as a pull's entry does (no climb out of its root, a sensitive name refused, a directory refused; a link aliasing a secret is refused as the secret is, the name asked for and the file it is both against the deny list), the policy sees a pull of that one file, and the read is audited as a pull; the page carries the file as it is with its own sha256 and never a whole-file claim | landed (M4.5c) |
| Read another principal's artifacts through the resources | the listing is per principal (the owner every job, a paired principal only the jobs it submitted, the most recent 50); a read is gated as a pull is (the `transfer` surface, the policy over the path, audited); a name must be a clean relative path before anything is resolved; a secret-looking name is left out of every listing and refused by name with the store's rule; a link out of the job's directory is left out of a listing and refused by name; a page is at most 1 MiB | landed (M4.3) |
| Read traffic | plaintext HTTP only when `network.trusted` is set or the listener is loopback; otherwise TLS 1.2 with a self-signed certificate (`tls: auto`) whose key is the node key | landed (M2.6) |
| Impersonate a node | the server certificate must be self-signed and its public key must derive the pinned node id (`identity.VerifyPeer`, the pin from identity/pairings.json or `--pinned-node`); a leaf for another node id is refused naming both, no CA and no trust-on-first-use after the first pairing; the first contact checks only the self-signature and prints the node id to compare with `reeve hello` on that machine | landed (M2.6) |
| Pretend to be a Tailscale login | the login comes from tailscaled's LocalAPI over its unix socket, never from the request; unreachable or malformed is not resolved and falls through to pairing; a login that is not in `owner.logins` (or the daemon's own) has only `network.identity.surfaces`, nothing by default | landed (M2.6, fake LocalAPI; not a real tailscaled) |
| Downgrade to plaintext | a client pinned to a node id refuses a plaintext target, and the credential's `url` is the one the owner paired with; `network.trusted` is an explicit owner decision | landed (M2.6) |

### G. Release or dependency

| Threat | Control | Status |
|---|---|---|
| Tainted update | release manifest signed with a key pinned in the binary (minisign: key id, the signature over the manifest or its BLAKE2b-512 prehash, the global signature over the signature and the trusted comment), asset sha256 and size under the loopback-HTTPS rule on every redirect hop, the manifest verified again at run against the plan's hash, the new binary must print the new version before the swap, `reeve.prev` kept, the new daemon must answer `hello` over its control socket with that version before the job completes or it rolls back; the approval of kind `upgrade` cannot be removed; rollback is the owner's on the control endpoint | landed (M6); residual: a rollback whose previous binary cannot be put back or started leaves the new binary serving with the job `failed`, and the owner restarts by hand |
| Tainted dependency | `go.sum`, `go mod tidy`, govulncheck in CI, the dependency table in ARCHITECTURE.md with a reason per module | landed (CI runs govulncheck; `toolchain go1.26.11` is pinned for two stdlib findings) |

## 5. What a signature proves

A verified card signature proves two things: the card was produced by the holder of the pinned key, and it was not changed on the way. It does not prove the machine is healthy, that the facts were true when signed, or that the key holder is benevolent. `nodeId` is the first 8 bytes of the public key and is a label, not an identity; identity comes from the pinned key. A static-list peer without pairing is transport trust only, which is why it receives the trimmed projection, and why its own card is cached only as that trimmed projection or as a signature a pinned key verifies.

## 6. Residual risks and assumptions

- **The daemon runs as the user.** Anything the user can do, a compromised daemon can do. Reeve adds no privilege and removes none; the controls are approval gates, policy and the audit log, not a sandbox.
- **Jobs do not resume.** A daemon that dies fails its running jobs at the next start (`daemon restarted`); a client that needs the work prepares the plan again.
- **The trimmed projection is unsigned by design** and rests on transport trust; signed per-principal projections are an open question in the protocol.
- **Approvals depend on a human** who may be away or may click through; the approval window is the lever, and the consequence of absence is `rejected`, never silent approval.
- **Side channels, physical access and a compromised vendor agent binary** are out of scope.
