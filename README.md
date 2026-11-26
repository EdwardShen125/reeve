# reeve

**Your coding agent can use your other computers.**

Reeve is the device layer for AI agents on machines you own, on any network that already reaches them: a LAN, WireGuard, Tailscale, ZeroTier, Nebula, a VPC subnet. It tells an orchestrating agent what each machine can do and is allowed to do, then runs work there: as a plain command, or as a goal handed to the agent already installed on that machine.

## The gap

Vendors solved *human to remote agent*: Codex Remote SSH, Claude's remote control, the phone apps. Nobody solved *agent to device*. An orchestrator that SSHes into a Windows box bypasses the Codex living there (its login, its settings, its rules files, its approval flow) and has to model the machine's quirks itself. Reeve puts that knowledge back where it executes.

## How it works

- Every machine runs `reeve`. `reeve probe` produces a signed **card**: OS, toolchains, installed agents and their auth state, GPU, load, whether a human is using it. Cards are served on your network and merge into a fleet view.
- An orchestrator (Claude Code, Codex, anything that speaks MCP) calls `place` with a structured filter (`--where "os=windows && dotnet>=9 && !human_active"` is CLI sugar for it), then picks one of two modes:
  - **exec**: run a command, structured result, policy-gated. For deterministic jobs. This is the everyday path: build, test, a GPU job.
  - **delegate**: hand a goal to the agent on that machine in headless mode, with its own login and rules. Normalized event stream back; approval requests route to the human behind the orchestrator. Any vendor's agent, from any vendor's orchestrator.
- Policy is enforced by the daemon on the target, not by prompts: allowed repos, commands, directories, durations, egress. Four gates (pairing, command surface, node policy, exec approval). An approval covers exactly the plan that was shown and names one of the options the request offered (ACP's permission shape); any parameter change re-asks.
- No cloud relay. When the network carries identity (Tailscale peer identity, mTLS), reeve uses it. When it does not (a plain LAN), reeve pairs callers itself and issues revocable per-caller credentials. The network is a seam, not an assumption.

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

## Status

Pre-code. [DESIGN.md](DESIGN.md) is the source of truth and [PROTOCOL.md](PROTOCOL.md) specifies the wire; the unchecked items are the roadmap, in order. The first deliverable is a demo: an agent running a job on another machine within five minutes of install.

- [ ] Card probe, signing, fleet view (static list, mDNS, Tailscale peers)
- [ ] exec mode, policy engine, pairing and network identity
- [ ] MCP face (the public interface) with tool schemas and annotations; one-line registration into Claude Code and Codex
- [ ] delegate mode: Codex (app server) and Claude (Agent SDK / ACP) adapters
- [ ] Approval routing into the orchestrator's native permission prompt
- [ ] Placement by structured constraints
- [ ] Transfer: git bundle, chunked tar, fetch hints
- [ ] Windows parity
- [ ] A2A-compatible task wire

## License

MIT
