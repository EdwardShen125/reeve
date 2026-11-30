# reeve

**Your coding agent can use your other computers.**

Reeve is the device layer for AI agents on machines you own, on any network that already reaches them: a LAN, WireGuard, Tailscale, ZeroTier, Nebula, a VPC subnet. It tells an orchestrating agent what each machine can do and is allowed to do, then runs work there: as a plain command, or as a goal handed to the agent already installed on that machine.

> **Status: M2.1 to M2.6 and M3.1 to M3.3 landed (control endpoint, audit chain, policy gates, exec, pairing, TLS auto, Tailscale resolver on Linux, the MCP face with five tools, `reeve mcp serve`, `reeve setup`), pre-release.** `go build ./cmd/reeve` gives a binary whose `serve` answers `reeve.hello`, `reeve.describe`, `reeve.fleet` and `reeve.place` over a control endpoint only the local user can reach (`hello` and `list` use it) and, as trimmed cards, over the network listener, with this machine's Ed25519-signed card, re-probes it on the TTL cadence, merges a static peer list (depth 1) and feeds `reeve list`, on macOS, Linux and Windows (CI matrix). It runs exec plans through the four policy gates, with approvals that bind to the plan hash and a hash-chained audit log (`reeve exec`, `reeve audit verify`). Two machines pair in three commands (`reeve pair request`, `reeve pending approve`, `reeve pair poll`): the owner approves on the target, the token arrives sealed to the caller's X25519 key, and every later request carries it under an RFC 9421 signature, so a stolen token alone is useless. A listener that is not loopback speaks TLS with a certificate whose key is the node key. `reeve mcp serve` is the MCP face on stdio with the tools `describe`, `place`, `exec`, `job_events` and `approve`, `reeve setup` registers it with Claude Code and Codex through their own CLIs, and the proxy reaches a paired node with the credential it holds for it. Delegate is still design; transfer is documented with its own slice; [THREAT_MODEL.md](THREAT_MODEL.md) says what is protected today and what is only specified. [DESIGN.md](DESIGN.md) is the source of truth, [PROTOCOL.md](PROTOCOL.md) specifies the bytes and [ARCHITECTURE.md](ARCHITECTURE.md) the build. The roadmap is at the bottom.

## Build

```sh
go build ./cmd/reeve   # one binary, no cgo
./reeve probe          # this machine's card, as JSON
./reeve serve &        # daemon: 127.0.0.1:4747 for the network, ~/reeve/run/control.sock for the owner
./reeve hello          # reeve.hello over the control endpoint, printed (you are the owner there)
./reeve list           # the fleet a daemon sees: itself and its static peers
./reeve policy explain --cmd "go test ./..." --cwd home://src   # what the policy would do, before anything runs
./reeve exec --cwd home://src -- 'go test ./...'   # through the gates; asks (here, or from `reeve approvals` + `reeve approve`) when the policy says so
./reeve jobs           # jobs on record; `reeve job <id> --events` for the story
make test race lint    # what CI runs
```

## The gap

Vendors solved *human to remote agent*: Codex Remote SSH, Claude's remote control, the phone apps. Nobody solved *agent to device*. An orchestrator that SSHes into a Windows box bypasses the Codex living there (its login, its settings, its rules files, its approval flow) and has to model the machine's quirks itself. Reeve puts that knowledge back where it executes.

## What it looks like

Claude Code on a Mac, a Windows box with .NET 9 and Codex on it, on the same network. The shape the tools take, not a transcript of a build that exists yet. `exec` assumes the tree is already on the target; when it is not, `push` it or use `delegate` with `sync`:

```
you:            run dotnet test on the Windows box
claude code:    place({filter:{all:[{field:"os",op:"eq",value:"windows"}]}})
                -> win11-pro  (dotnet 9.0.3, codex logged in, human idle 20m)
                exec({target:"win11-pro", cmd:"dotnet test", cwd:"home://src/api"})
                -> exit 1, 3 failed, 41s

you:            make it pass
claude code:    delegate({target:"win11-pro", agent:"codex", repo:".", sync:"wip",
                          task:"run dotnet test and make it pass"})
                -> job j-8f2
  win11-pro     codex: edit src/Api/RateLimiter.cs
  win11-pro     codex: approval requested: `dotnet tool restore` (egress)
claude code:    Codex on win11-pro wants network access to restore .NET tools. Allow?
                [y] once   [a] this job   [n] deny          <- Claude Code's own prompt
you:            y
  win11-pro     codex: 212/212 passed
                -> diff +37/-12, TestResults.trx, 41k tokens, 6m12s
```

Setup, once: `reeve serve` on each machine (loopback speaks plaintext; a non-loopback `--listen` speaks TLS with the node's own certificate unless `network.trusted: true` in `~/reeve/config/reeve.yaml` names an overlay that already encrypts), `reeve pair request` from the orchestrator and `reeve pending approve` on the target, then `reeve setup` in the orchestrator: it runs `claude mcp add` and `codex mcp add` through the vendors' own CLIs, naming this binary and the data root, and never edits their files. The exact commands are in the quickstart below.

## Two machines in ten commands

A target at `192.168.1.20` that will run the work, and the machine where Claude Code or Codex runs. Every flag below is in the binary at `HEAD`; `--home` names the data root (`$REEVE_HOME`, else `~/reeve`).

On the target:

```sh
reeve serve --home ~/reeve --listen 192.168.1.20:4747   # not loopback, so TLS: the certificate's key is the node key (network.tls: auto)
reeve hello --home ~/reeve                               # over the control socket: this node's id (ed19:…) and owner: true
```

On the caller:

```sh
reeve serve --home ~/reeve &                             # the proxy and the one-shot verbs reach this daemon over its control socket
reeve pair request --to https://192.168.1.20:4747 --surface exec,transfer --home ~/reeve
```

`pair request` prints the pairing id, the node id the target presented over its self-signed certificate (compare it with `reeve hello` on that machine before approving), the exact approve command, and then waits. On the target:

```sh
reeve pending list --home ~/reeve                        # id, node id, pending, the name the caller gave, the surfaces it asked for
reeve pending approve p-1a2b3c4d5e6 --surface exec,transfer --home ~/reeve   # the owner decides the surfaces; --owner makes the node an owner
reeve pairings --home ~/reeve                            # the approved node, its surfaces, paired and last seen
reeve secret set LLAM_KEY --home ~/reeve < ~/.llam.key   # a value a profile names: from stdin, in the OS keychain, never printed
reeve secret set LLAM_KEY --target mac-studio < ~/.llam.key   # on a paired node that approved this machine as an owner (--owner, or owner.nodes)
reeve profile set gateway gw.yaml --home ~/reeve         # a profile (model, provider, env) kept by reeve; reeve.yaml is never rewritten
reeve agent configure gateway --home ~/reeve             # make it the machine default after one verify call per agent
```

The waiting `pair request` now prints `paired with <name> (<nodeId>)  surfaces: exec, transfer` and `credential stored in ~/reeve/identity/pairings.json`: the token arrived sealed to the caller's X25519 key, never in the clear. Back on the caller:

```sh
reeve hello https://192.168.1.20:4747 --home ~/reeve      # pinned to the paired node id through the stored credential; the paired view
reeve setup --home ~/reeve                                # claude mcp add / codex mcp add, through the vendors' own CLIs
reeve doctor --home ~/reeve                               # what is wrong here, each finding with the exact fix
reeve setup codex --home ~/reeve                          # the vendor's official installer, approval always, the card re-probed
reeve agent login codex --home ~/reeve                    # the device login's URL and code, then the end
reeve exec --home ~/reeve --cwd home://src -- 'go version'   # the local path through the gates, as a check
```

Start Claude Code or Codex in a project on the caller: it launches `reeve mcp serve --home ~/reeve`, and the agent sees five tools: `describe`, `place`, `exec`, `job_events`, `approve`. A call whose `target` names another node goes there with the credential the caller holds for it (bearer plus a signature under the caller's node key, the server pinned to its node id) once the caller's daemon lists that node in its fleet: put it in `discovery.static` in the caller's `reeve.yaml`, which pulls cards over plain `http://` today, so a TLS-only listener is not listed yet and such a target answers `target_unavailable` until that lands. An approval on another node is the owner's surface there: it works when that node paired the caller with `--owner`, and the refusal says so.

## Verbs

Every verb takes `--home` (the data root; `$REEVE_HOME`, else `~/reeve`); the table lists the other flags.

| Verb | Does |
|---|---|
| `serve [--listen IP:4747] [--log-level debug\|info\|warn\|error]` | the daemon: the control socket for the owner, the network listener (plaintext on loopback or a trusted network, TLS elsewhere), one start-up line naming the transport, the address, the node id and the certificate fingerprint |
| `probe` | this machine's signed card, as JSON, then exit |
| `hello [target] [--pinned-node ed19:…]` | `reeve.hello`; by default this machine's daemon over the control socket; an `https://` target is pinned to a node id, or met for the first time over a self-signed leaf (and with a stored credential, called again as the paired principal) |
| `list [target]` | the fleet a daemon sees: itself and its peers |
| `exec [--cwd DIR] [--env KEY=VALUE]... [--timeout-sec N] [--egress] -- <command>` | run a command on this machine through the gates; asks at the terminal (or from `reeve approvals` + `reeve approve`); exits with the job's code |
| `jobs [state]` | jobs on record, newest first |
| `job <jobId> [--events]` | a job record, and with `--events` its events, one JSON line each |
| `approvals` | approval requests waiting for a human |
| `approve <jobId> <requestId> [--option ID\|cancel]` | answer one with an option it offered, or cancel |
| `audit verify` | check the hash chain; name the first line that does not hold |
| `policy explain --cmd "…" [--cwd DIR] [--timeout-sec N] [--egress]` or `--delegate AGENT [--repo REPO]` | what the policy would do with a command or a delegate plan, before anything runs |
| `pair request --to URL --surface exec[,delegate\|transfer] [--name NAME] [--no-wait] [--pinned-node ed19:…]` | ask a target to pair with this machine; prints the id and the approve command, then waits and stores the credential (`--no-wait` returns at once) |
| `pair poll --to URL --pairing ID [--pinned-node ed19:…]` | collect the token of a request made earlier, or hear that it is still pending or denied |
| `pending list` | pairing requests waiting for a decision or for their pickup |
| `pending approve <pairingId> --surface exec[,…] [--owner]` | approve with the surfaces to grant |
| `pending deny <pairingId>` | deny; the caller's poll hears `denied` |
| `pairings` | the nodes paired with this machine |
| `revoke <nodeId>` | drop a pairing; its token and key stop working together |
| `mcp serve` | the MCP face on stdin and stdout, as Claude Code and Codex launch it |
| `setup [AGENT] [--dry-run] [--scope user\|project] [--wait]` | with an AGENT: the vendor's official installer on the target through the gates, approval always, the card re-probed; without: register reeve into the Claude Code and Codex it finds, through `claude mcp add` and `codex mcp add` (`--scope` is Claude Code's; Codex has one scope) |
| `doctor [--target T]` | the findings, each with the exact fix: an agent missing or logged out, a profile's endpoint not answering, plaintext on a non-loopback listen, a named secret not set, no exec root allowed |
| `agent login AGENT [--target T]` | codex: the device login's URL and code, then the end; claude: the setup-token finding (its login needs a pasted code) |
| `upgrade [VERSION] [--target T] [--wait]` | the signed release, verified against the key pinned in the binary, one approval of kind `upgrade`, then the swap and the restart; the stream resumes across the restart |
| `upgrade --rollback` | put `reeve.prev` back and restart as it; the owner's own machine |
| `version` | the version |

## How it works

- **Card.** `reeve probe` produces a signed card per machine: OS, toolchains, installed agents and their auth state, GPU, load, whether a human is at the keyboard. Cards are served on your network and merge into a fleet view; a stale card is labeled stale.
- **Place.** The orchestrator asks for a machine by constraint, `os=windows && dotnet>=9 && !human_active` in the CLI and a structured filter on the wire, and gets a target plus the reason it was chosen.
- **exec.** Run a command on the target; structured result; policy-gated. Build, test, a GPU job. This is the everyday path.
- **delegate.** Hand a goal to the agent already on the target, headless, under its own login and rules. Its event stream comes back normalized; its permission prompts come back to the human behind the orchestrator. Any vendor's agent, from any vendor's orchestrator.
- **Files.** Push a repo with its uncommitted changes as a bundle, or a directory as content-addressed chunks; pull a job's artifacts back; or let the target fetch a large file itself. The manifest goes first: files, bytes and secret hits, then the bytes.
- **Policy.** Enforced by the daemon on the target, not by prompts: allowed repos, commands, directories, durations, egress. Four gates: pairing, command surface, node policy, exec approval. An approval covers exactly the plan that was shown; changed parameters re-ask.
- **Network.** Any IP network that reaches the machine. When the network carries identity (Tailscale peer identity, mTLS) reeve uses it; when it does not (a plain LAN) it pairs callers and issues revocable per-caller credentials. No cloud relay.
- **Profiles.** Switch a machine's agent to another model or endpoint from the orchestrator: a named set of runtime overrides applied when the agent starts, verified by one live call, rolled back if it fails. The vendor's own config files are never edited; secrets are named, never kept in reeve's files.
- **Doctor.** The card already knows what is missing; `doctor` says what to run, `setup` runs the vendor's official installer with approval and re-probes, `agent login` routes the vendor's device-code login back to wherever you are.

## Tools

The public interface is MCP. Fourteen tools, each with a declared schema and annotations; five are shipped today (`describe`, `place`, `exec`, `job_events`, `approve`), the others follow with their milestones:

| Tool | Does |
|---|---|
| `describe` | one machine's card |
| `place` | machines matching a structured filter, each with a reason |
| `exec` | run a command on a target; may pause for approval |
| `delegate` | hand a goal to the agent on a target; may pause for approval |
| `job_events` | a job's events by cursor; long-poll with `waitMs`; the full job once terminal |
| `approve` | answer an approval with one of the options it offered |
| `push` | send a local directory to a target (local proxy only) |
| `pull` | fetch a job's artifacts to this machine (local proxy only) |
| `fetch` | have the target download a URL itself, hash-checked |
| `doctor` | what is wrong on a machine, and the exact fix |
| `setup` | install a vendor's agent on a target with approval; re-probes |
| `profile_set` | define or update a profile on a target |
| `agent_configure` | switch a target's agent to a profile, verified |
| `upgrade` | upgrade reeve on a target to a signed release; rollback on failure |

Artifacts are also MCP resources, so a client with no local disk can read them. Underneath, reeve is JSON-RPC 2.0 over HTTP with A2A's task vocabulary and ACP's permission shape; that layer is internal and may change.

## Security

A remote-exec daemon is a botnet primitive, so the defaults are the product:

- **Default deny.** Unknown caller, undeclared command, unknown platform: refused.
- **Four gates in order.** Pairing (is this principal known), command surface (what may it call), node policy (allowlists over repos, commands, directories, durations, egress), exec approval (does this plan need a human).
- **A retry is not a second run.** `exec.run`, `delegate`, `approvals.decide` and `transfer.finalize` require an `Idempotency-Key`; the same key and body replay the first answer, another body is a conflict.
- **Approvals bind to a plan.** What gets approved is a hash of the exact plan; the stored plan is what runs; a decision must name an option the request offered. There is no skip-permissions fallback.
- **Manifest-first transfer.** Files, bytes and secret-pattern hits (`.env`, `id_*`, `.npmrc` excluded by default) are shown before anything moves.
- **Cards follow the caller.** No pairing and no recognized network identity sees busy or unavailable, not toolchains; a paired caller sees the full signed card; profiles and endpoints only for the owner.
- **No cloud relay; no vendor login tokens.** Delegated work runs under the target machine's own agent login. Provider API keys you hand to reeve live in the target's OS keychain and never appear in cards, events, logs or tool arguments.
- **Vendor files stay untouched.** Model and endpoint changes are runtime overrides applied when the agent starts, verified by a live call, rolled back on failure.
- **Paired callers sign every request.** RFC 9421 message signatures with a fresh nonce; a stolen token is useless without the node's key. On a network that carries identity, pairing is skipped.
- **The audit log is hash-chained.** `reeve audit verify` fails on any edited, removed or reordered row.
- **Updates are signed.** Release manifests carry a key pinned in the binary; assets are hash-verified; the previous binary is kept for rollback.

A written threat model lands before the first release anyone else runs.

## Why not X

| Neighbor | What it does | Why it is not this |
|---|---|---|
| SSH, over Tailscale or any other overlay | A reachable shell | Bypasses the local agent's knowledge, login and approvals |
| Codex Remote SSH, Claude remote control | The vendor's own agent on your own machine, for the vendor's own clients | Solves human to remote agent, not agent to device; no cross-vendor path, no fleet facts |
| OpenClaw nodes | Mature device node with four-gate approvals | Open only to OpenClaw's own gateway |
| ahpd (Agent Host Protocol) | Self-hosted host running Claude, Codex, Copilot with users and permissions | Single-host session view; host selection is explicitly left to the app |
| AI Commander | Host agent plus relay: remote shell, detached jobs, file transfer | SaaS relay, shell only, the machine code is the credential; no card, no policy |
| A2A, MCP, ACP, AHP | Wire protocols for tasks, tools, agent control, sessions | Reeve speaks them; none of them describes a machine |

OpenAI and Microsoft are each building the vendor-locked version of this for their own agents. The parts that stay open are the agent to device path and machine facts.

## Publishing a release

The release key is a minisign key the owner keeps offline; its key line is pinned in the binary, so a build without one refuses to upgrade (`no release key pinned`).

```
minisign -G                                    # once; the .pub file's second line is REEVE_RELEASE_KEY
REEVE_RELEASE_KEY=<the key line> goreleaser release --clean   # on the tag; the binary pins the key
go run ./cmd/reeve release-manifest --dir dist   # dist/manifest.json over the archives
minisign -S -m dist/manifest.json -x dist/manifest.json.minisig -t "reeve 1.2.3"   # the version in the tag
```

Upload the archives, `manifest.json` and `manifest.json.minisig` to the same release. The private key never enters the repository or the binary. An archive holds the binary alone; `upgrade` refuses one with anything else beside it.

## Contracts

What users may rely on, in every version:

- A card is live-probed and versioned. A stale card is labeled stale, never silently trusted.
- A card's signature is presented as verified only when the signer's key was pinned; an unverified signature is dropped, never forwarded as if it were.
- A rejected action names the rule that rejected it.
- An approval is bound to the exact plan shown. Changed parameters mean a new approval.
- Results come back whole: the summary on the job, the process as events, bytes as checksummed artifacts.
- Reeve never edits a vendor's configuration files; a model or endpoint switch is a verified runtime override.
- Delegated work runs under the target machine's own agent identity. Reeve never holds vendor login tokens; provider API keys you give it live in the target's keychain.
- Any IP network that reaches the machine works. Identity comes from the network when it has one, otherwise from a one-time pairing whose token is delivered sealed to the caller's key. No cloud relay either way.
- The public interface is MCP: fourteen tools with declared schemas and annotations, artifacts as resources. The `reeve.*` RPC underneath is internal and may change between minor revisions.

## Roadmap

The first deliverable is a demo: an agent running a job on another machine within five minutes of install.

- [x] M0: wire types, JSON-RPC codec, JCS hashing, strict `reeve.yaml`, unsigned card probe, `serve` with `hello` / `describe` / `fleet`, CI on three OSes
- [x] M1: Ed25519 card signing with per-tier projections, TTL refresh loop, static-list fleet (depth 1), `reeve list`, GoReleaser config, threat model
- [ ] Fleet discovery beyond the static list (mDNS, Tailscale peers)
- [x] M2.1: control endpoint (unix socket 0600 / Windows named pipe with an ACL), the CLI over it, loopback-is-owner retired
- [x] M2.2: audit hash chain (`audit/YYYY-MM-DD.jsonl`) and `reeve audit verify` that names the first broken line
- [x] M2.3: the four gates in `internal/policy` (default deny; every denial names its rule) and `reeve policy explain`
- [x] M2.4: exec plans (hash-bound, approval-bound) run without a shell as a killable tree; jobs, events and approvals in bbolt; `reeve exec / jobs / job / approvals / approve`
- [x] M2.5a: pairing primitives: sealed tokens, RFC 9421 signatures, the pairings store
- [x] M2.5b: pairing end to end: `pair.request`, `pending approve`, sealed `poll`, a bearer that must be signed
- [x] M2.6: TLS auto with a certificate that is the node key; Tailscale resolver on Linux (darwin and Windows stay off until their LocalAPI endpoint is verified)
- [x] M3.1: the MCP face on `POST /v1/rpc`: `describe`, `place`, `exec`, `job_events`, `approve` (placement by structured constraints is `place`)
- [x] M3.2: the stdio proxy and `reeve setup`, so an agent reaches the daemon through its own MCP client
- [x] M3.3: the proxy reaches a paired node
- [x] Approval routing into the orchestrator's own prompt through `approval_required` + `approve` (M3.1); the MRTR path stays open
- [x] M4.1: the target's transfer store: hashed manifests, a confirmation over `transfer.confirmBytes` or an excluded secret, content-addressed chunks, whole verification before landing, signed pull URLs (PROTOCOL 8.3)
- [x] M4.2: the proxy's `push`, `pull` and `fetch`; the target's fetch as a job, egress-approved, sha256-verified, nothing left behind on a failure
- [x] M4.3: a job's artifacts as MCP resources (`reeve://jobs`, `reeve://job/{jobId}/artifact/{name}`), a page at a time, gated as a pull
- [x] M4.4: a git repository as a bundle (HEAD, or HEAD plus the uncommitted work as a WIP commit) for delegate's repo sync
- [x] M5.0: delegate mode: the Codex adapter (app server over stdio), delegate jobs with approval routing, a worktree per job, `changes.patch` and outputs as artifacts
- [x] M5.1: the Claude adapter (CLI `stream-json`; permission prompts routed through the `reeve bridge` MCP server, a deny on any failure)
- [x] M5.2: profiles for one job (`delegate({profile})`: Codex `--config` overrides, Claude environment), the sealed secret store and `reeve secret set NAME`
- [x] M5.3: profiles over RPC (`profile_set`, `reeve profile set`), the machine default switched by a verified `agent_configure` (`reeve agent configure`), gated by `policy.configure`
- [x] M5: the OS keychain as the secret store's backend (macOS, Windows, Linux with a Secret Service), `reeve secret set --target` over the pairing credentials; `reeve.place` served by the daemon
- [x] M6.1: `doctor` (findings with the exact fix), `setup AGENT` (the vendor's installer, approval always, re-probe), `agent login` (codex's device login as `auth.required`; claude's finding)
- [x] M6: self-update (PROTOCOL 8.9): a minisign-signed manifest verified against the key pinned in the binary, the archive hashed and its one binary made to print the new version before the swap, `reeve.prev` kept, a restart handoff whose self-check is `hello` over the control socket, rollback when the version differs; `reeve upgrade`, `reeve upgrade --rollback`, the `upgrade` tool
- [ ] next: Windows parity pass, A2A-compatible task wire

## License

MIT
