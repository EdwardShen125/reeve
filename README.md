# reeve

Reeve is the device layer for AI agents on your own network. It tells an orchestrating agent what each of your machines can do and is allowed to do, then runs work there: either as a plain command, or by handing the task to the agent already installed on that machine.

Tailscale makes devices reachable. It does not make them usable. An agent that SSHes into a Windows box bypasses the Codex living there (its login, its settings, its rules files, its approval flow) and has to model the machine's quirks itself. Reeve puts that knowledge back where it executes.

## How it works

- Every machine runs `reeve`. `reeve probe` produces a signed **card**: OS, toolchains, installed agents and their auth state, GPU, load, whether a human is using it. Cards are served over the tailnet and merge into a fleet view.
- An orchestrator (Claude Code, Codex, anything that speaks MCP) calls `place` with structured constraints (`os=windows && dotnet>=9 && !human_active`), then picks one of two modes:
  - **exec**: run a command, structured result, policy-gated. For deterministic jobs.
  - **delegate**: hand a goal to the agent on that machine in headless mode, with its own login and rules. Normalized event stream back; approval requests route to the human behind the orchestrator.
- Policy is enforced by the daemon on the target, not by prompts: allowed repos, commands, directories, durations, egress. Four gates (pairing, command surface, node policy, exec approval). An approval covers exactly the plan that was shown; any parameter change re-asks.

## Why not X

| Neighbor | What it does | Why it is not this |
|---|---|---|
| SSH / Tailscale SSH | A reachable shell | Bypasses the local agent's knowledge, login and approvals |
| Codex Remote SSH, Claude remote control | The vendor's own agent on your own machine | Only the vendor's client can drive it; no cross-vendor path, no fleet facts |
| OpenClaw nodes | Mature device node with four-gate approvals | Open only to OpenClaw's own gateway |
| ahpd (Agent Host Protocol) | Self-hosted host running Claude, Codex, Copilot with users and permissions | Single-host session view; host selection is explicitly left to the app |
| AI Commander | Host agent plus relay: remote shell, detached jobs, file transfer | SaaS relay, shell only, the machine code is the credential; no card, no policy |
| A2A, MCP, ACP, AHP | Wire protocols for tasks, tools, agent control, sessions | Reeve speaks them; none of them describes a machine |

OpenAI and Microsoft are each building the vendor-locked version of this for their own agents. The parts that stay open are cross-vendor delegation and machine facts.

## Contracts

What users may rely on, in every version:

- A card is live-probed and versioned. A stale card is labeled stale, never silently trusted.
- A rejected action names the rule that rejected it.
- An approval is bound to the exact plan shown. Changed parameters mean a new approval.
- Delegated work runs under the target machine's own agent identity. Reeve never holds vendor credentials.
- No cloud relay. Traffic stays inside the tailnet. The tailnet identity is the principal.

## Status

Pre-code. [DESIGN.md](DESIGN.md) is the source of truth; the unchecked items are the roadmap, in order.

- [ ] Card probe, signing, fleet view
- [ ] exec mode, policy engine, tailnet-identity auth
- [ ] delegate mode: Codex (app server) and Claude (Agent SDK / ACP) adapters
- [ ] Approval routing into the orchestrator's native permission prompt
- [ ] Placement by structured constraints
- [ ] Transfer: git bundle, chunked tar, fetch hints
- [ ] MCP server surface; A2A-compatible task wire
- [ ] Windows parity

## License

MIT
