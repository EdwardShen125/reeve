# reeve

**Your coding agent can use your other computers.**

Reeve is the device layer for AI agents on machines you own, on any network that already reaches them: a LAN, WireGuard, Tailscale, ZeroTier, Nebula, a VPC subnet. It tells an orchestrating agent what each machine can do and is allowed to do, then runs work there: as a plain command, or as a goal handed to the agent already installed on that machine.

> **Status: pre-code.** The requirements, the design and the wire protocol are written; there is no binary to install yet. [DESIGN.md](DESIGN.md) is the source of truth, [PROTOCOL.md](PROTOCOL.md) specifies the bytes and [ARCHITECTURE.md](ARCHITECTURE.md) the build. The roadmap is at the bottom.

## The gap

Vendors solved *human to remote agent*: Codex Remote SSH, Claude's remote control, the phone apps. Nobody solved *agent to device*. An orchestrator that SSHes into a Windows box bypasses the Codex living there (its login, its settings, its rules files, its approval flow) and has to model the machine's quirks itself. Reeve puts that knowledge back where it executes.

## What it looks like

Claude Code on a Mac, a Windows box with .NET 9 and Codex on it, on the same network. The shape the tools take, not a transcript of a build that exists yet:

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

Setup, once: `reeve probe` then `reeve serve` on each machine (it prints one registration line), and `claude mcp add reeve -- reeve mcp serve` or `codex mcp add reeve -- reeve mcp serve` in the orchestrator. Nothing else is typed by hand.

## How it works

- **Card.** `reeve probe` produces a signed card per machine: OS, toolchains, installed agents and their auth state, GPU, load, whether a human is at the keyboard. Cards are served on your network and merge into a fleet view; a stale card is labeled stale.
- **Place.** The orchestrator asks for a machine by constraint, `os=windows && dotnet>=9 && !human_active` in the CLI and a structured filter on the wire, and gets a target plus the reason it was chosen.
- **exec.** Run a command on the target; structured result; policy-gated. Build, test, a GPU job. This is the everyday path.
- **delegate.** Hand a goal to the agent already on the target, headless, under its own login and rules. Its event stream comes back normalized; its permission prompts come back to the human behind the orchestrator. Any vendor's agent, from any vendor's orchestrator.
- **Files.** Push a repo with its uncommitted changes as a bundle, or a directory as content-addressed chunks; pull a job's artifacts back; or let the target fetch a large file itself. The manifest goes first: files, bytes and secret hits, then the bytes.
- **Policy.** Enforced by the daemon on the target, not by prompts: allowed repos, commands, directories, durations, egress. Four gates: pairing, command surface, node policy, exec approval. An approval covers exactly the plan that was shown; changed parameters re-ask.
- **Network.** Any IP network that reaches the machine. When the network carries identity (Tailscale peer identity, mTLS) reeve uses it; when it does not (a plain LAN) it pairs callers and issues revocable per-caller credentials. No cloud relay.

## Tools

The public interface is MCP. Nine tools, each with a declared schema and annotations:

| Tool | Does |
|---|---|
| `describe` | one machine's card |
| `place` | machines matching a structured filter, each with a reason |
| `exec` | run a command on a target; may pause for approval |
| `delegate` | hand a goal to the agent on a target; may pause for approval |
| `job_events` | a job's events by cursor; long-poll with `waitMs` |
| `approve` | answer an approval with one of the options it offered |
| `push` | send a local directory to a target (local proxy only) |
| `pull` | fetch a job's artifacts to this machine (local proxy only) |
| `fetch` | have the target download a URL itself, hash-checked |

Artifacts are also MCP resources, so a client with no local disk can read them. Underneath, reeve is JSON-RPC 2.0 over HTTP with A2A's task vocabulary and ACP's permission shape; that layer is internal and may change.

## Security

A remote-exec daemon is a botnet primitive, so the defaults are the product:

- **Default deny.** Unknown caller, undeclared command, unknown platform: refused.
- **Four gates in order.** Pairing (is this principal known), command surface (what may it call), node policy (allowlists over repos, commands, directories, durations, egress), exec approval (does this plan need a human).
- **Approvals bind to a plan.** What gets approved is a hash of the exact plan; the stored plan is what runs; a decision must name an option the request offered. There is no skip-permissions fallback.
- **Manifest-first transfer.** Files, bytes and secret-pattern hits (`.env`, `id_*`, `.npmrc` excluded by default) are shown before anything moves.
- **Cards are trimmed per caller.** A principal outside the owner's sees busy or unavailable, not toolchains.
- **No cloud relay, no vendor credentials.** Delegated work runs under the target machine's own agent login; reeve never holds it.

A written threat model lands before the first binary.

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

## Contracts

What users may rely on, in every version:

- A card is live-probed and versioned. A stale card is labeled stale, never silently trusted.
- A rejected action names the rule that rejected it.
- An approval is bound to the exact plan shown. Changed parameters mean a new approval.
- Delegated work runs under the target machine's own agent identity. Reeve never holds vendor credentials.
- Any IP network that reaches the machine works. Identity comes from the network when it has one, otherwise from a one-time pairing. No cloud relay either way.
- The public interface is MCP: nine tools with declared schemas and annotations, artifacts as resources. The `reeve.*` RPC underneath is internal and may change between minor revisions.

## Roadmap

The first deliverable is a demo: an agent running a job on another machine within five minutes of install.

- [ ] Card probe, signing, fleet view (static list, mDNS, Tailscale peers)
- [ ] exec mode, policy engine, pairing and network identity
- [ ] MCP face with tool schemas and annotations; one-line registration into Claude Code and Codex
- [ ] delegate mode: Codex (app server over stdio) and Claude (CLI `stream-json` with an approval bridge, or ACP) adapters
- [ ] Approval routing into the orchestrator's native permission prompt
- [ ] Placement by structured constraints
- [ ] Transfer: git bundle, chunked tar, fetch hints
- [ ] Windows parity
- [ ] A2A-compatible task wire

## License

MIT
