# reeve

**English** | [简体中文](README.zh-CN.md)

**Your coding agent, on every machine you own.**

Reeve is the MCP server that lets Claude Code, Codex or any MCP client run work on your other machines — a command, or a goal handed to the agent already installed there — with the policy enforced on the machine itself. Any network, no cloud relay.

One Go binary per machine. It tells an orchestrating agent what the machine **is** (a signed, live-probed card), what it **may do** (the owner's policy, enforced on the machine), and runs the work there under the target's own login and approval flow.

[![CI](https://github.com/EdwardShen125/reeve/actions/workflows/ci.yml/badge.svg)](https://github.com/EdwardShen125/reeve/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/EdwardShen125/reeve)](https://github.com/EdwardShen125/reeve/releases) MIT · one Go binary, no cgo · macOS, Linux, Windows

**16** MCP tools, all shipped · **1052** tests, run on **3** OSes in CI · **1** Go binary, no cgo · installs in one line, upgrades itself from a signed release

Quick links: [The problem](#the-problem) · [Who&nbsp;it&nbsp;is&nbsp;for](#who-it-is-for) · [Install](#install) · [Two&nbsp;machines&nbsp;in&nbsp;five&nbsp;commands](#two-machines-in-five-commands) · [Verbs](#verbs) · [Tools](#tools) · [Security](#security) · [Why&nbsp;not&nbsp;X](#why-not-x) · [Contracts](#contracts) · [Roadmap](#roadmap)  
Docs: [CONTRIBUTING.md](CONTRIBUTING.md) · [DESIGN.md](DESIGN.md) · [PROTOCOL.md](PROTOCOL.md) · [ARCHITECTURE.md](ARCHITECTURE.md) · [THREAT_MODEL.md](THREAT_MODEL.md) · [Publishing&nbsp;a&nbsp;release](#publishing-a-release)

Pre-release. Everything below is in the binary at `HEAD`; the roadmap lists what is not.

## The problem

You have a laptop, a Linux build box, a Windows machine with the .NET SDK on it, maybe a GPU workstation, and a coding agent on one of them. The other machines are reachable: a LAN, a WireGuard or Tailscale overlay, a VPC subnet. The agent can get a shell on any of them. That is where it stops working well, for four reasons.

**The agent does not know what a machine has.** Which machine has the .NET SDK, where Codex is installed and logged in, whether the GPU is busy, whether somebody is at the keyboard. A written inventory goes stale, so the agent probes by shell every time or asks you, and picks a target by guesswork.

**A shell runs around the agent that is already there.** The Codex or Claude Code installed on the target has what a remote run needs: the owner's login, the project's rules files, its own approval policy. An SSH session uses none of it. The orchestrator has to re-create those rules in its own prompts and permissions, and the result is a weaker agent than the one sitting idle on the machine.

**Remote work has no policy layer.** An SSH key is all-or-nothing. Nothing on the target decides which repositories, commands, directories or network destinations a remote caller may use, nothing asks the human behind the orchestrator when a plan needs it, and nothing keeps a record the owner can verify. Remote runs therefore tend to be either unsupervised, with permissions skipped, or not attempted.

**Keeping machines usable is manual work.** Install and log into the agent on each machine by hand, copy API keys into env files, upgrade each copy when the vendor ships, and learn about the breakage from a failed run.

Why the tools at hand stop short:

- **SSH, over any overlay**, gives the shell and nothing above it: no machine facts, no policy, no approval path, and it bypasses the local agent's identity. The overlay solves reachability, and Tailscale's peer identity is one reeve uses; what runs over it is still the open part.
- **The vendors' remote modes** (Codex Remote SSH, Claude remote control) connect a human to the vendor's own agent on the human's own machine, through the vendor's own client. They do not describe the machine to a third-party orchestrator, do not cross vendors, and carry no policy for one.
- **A2A, MCP, ACP, AHP** define tasks, tools, control and sessions between agents. None of them describes a machine: its facts, its owner's policy, the agent installed on it. An orchestrator speaking all four still reaches a device as a shell.

What is missing is a layer between the orchestrator and the machine — call it the device layer: the knowledge of what a machine is and may do, living on the machine and enforced there, with a path to the agent already installed on it. That is what reeve is.

```mermaid
flowchart TD
    ORCH["Claude Code · Codex<br/>any MCP client"]
    H(("you"))
    subgraph YOUR["your machine"]
        PROXY["reeve mcp serve<br/>the sixteen tools"]
    end
    subgraph TARGET["the target"]
        D["reeve serve<br/>card · fleet · policy<br/>jobs · audit log"]
        K[("OS keychain<br/>secrets")]
        E["exec<br/>a command"]
        A["codex · claude<br/>their login, rules, approvals"]
    end
    ORCH -- "approves at its prompt" --- H
    ORCH -- "MCP over stdio" --> PROXY
    PROXY -- "TLS, or loopback<br/>every call signed" --> D
    D --- K
    D -- "policy gates, approval" --> E
    D -- "delegate, the same gates" --> A
    D -. "approval requests, job events" .-> PROXY
    PROXY -.-> ORCH
```

| The problem | What reeve does |
|---|---|
| The orchestrator does not know what a machine has, and picks a target by guesswork | A signed card per machine, live-probed: OS, toolchains, which agents are installed and logged in, GPU, load, whether a human is at the keyboard. `place` selects by filter and returns the reason |
| A shell bypasses the agent on the target; its login, rules and approvals are rebuilt in the orchestrator's prompts | `delegate` hands the goal to that agent, headless, under its own login and rules; its permission prompts come back to your terminal. Any orchestrator to any agent |
| An SSH key is all-or-nothing; remote runs are unsupervised or not attempted | Four gates on the target — pairing, surface, node policy, and a human where the policy asks — enforced by the daemon, an approval bound to the plan's hash, and a hash-chained audit log; the shipped policy is open for a paired owner and the lists are the fence |
| API keys copied into env files on every machine, and they surface in transcripts | Secrets in the target's OS keychain, named by profiles, never a tool argument, a card, an event or a log line |
| A vendor relay, or one overlay as a prerequisite | Any IP network that reaches the machine. Identity from the network when it carries one (Tailscale peer identity, mTLS), otherwise a one-time pairing whose token arrives sealed. No relay |
| Install, login and upgrades by hand on each machine | One line to install; `doctor` names what is missing and `setup` installs the vendor's agent with approval; a minisign-signed self-update hands the running job across the restart; `upgrade --rollback` undoes it |

## Who it is for

- A laptop with Claude Code or Codex, and a GPU box or a build machine it should use without being handed a shell on it.
- A Mac and a Windows machine: the .NET SDK, the tests and the Codex login live on the Windows box, and the work is handed to that Codex.
- A homelab or an office fleet on one network, a LAN, WireGuard, Tailscale or a VPC subnet, where each machine's owner decides what a remote caller may run there.
- An orchestrator from one vendor and an agent from another on the target: Claude Code driving Codex, or the other way round.

## Install

Binaries for linux, darwin and windows, amd64 and arm64, are on the [releases page](https://github.com/EdwardShen125/reeve/releases) with checksums, a signed `manifest.json`, and a `reeve` that upgrades itself from them.

### One line

macOS and Linux:

```sh
curl -fsSL https://github.com/EdwardShen125/reeve/releases/latest/download/install.sh | sh
```

Windows, PowerShell 5.1 or newer:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -Command "iex (iwr -UseBasicParsing https://github.com/EdwardShen125/reeve/releases/latest/download/install.ps1).Content"
```

The script verifies the manifest's minisign signature against the release key pinned in it when `minisign` is installed (otherwise it checks the archive's sha256 against the manifest and says so), installs the one binary to `~/.reeve/bin` (`%LOCALAPPDATA%\reeve\bin` on Windows), prints the `PATH` line when the directory is not on `PATH`, and the next steps: `reeve doctor`, `reeve service install`, `reeve setup`. `REEVE_VERSION=v0.9.1` installs a version instead of the latest; `REEVE_INSTALL_DIR` chooses the directory.

### Homebrew or Scoop

```sh
brew install --cask EdwardShen125/homebrew-tap/reeve
```

```powershell
scoop bucket add reeve https://github.com/EdwardShen125/scoop-bucket; scoop install reeve
```

### From source

The build carries no release key, so `reeve upgrade` refuses from it; the releases carry the key:

```sh
go install github.com/EdwardShen125/reeve/cmd/reeve@latest
```

### What runs where

| | macOS | Linux | Windows |
|---|---|---|---|
| Binaries | amd64, arm64 | amd64, arm64 | amd64, arm64 |
| Secrets | the login keychain | the Secret Service (`secret-tool`), else sealed files | Credential Manager |
| As a service | a LaunchAgent | a systemd user unit | a logon task, scoped to the user |
| Identity | Tailscale peer identity, mTLS, or pairing | the same | the same |
| Run for real | install, upgrade, rollback, a delegate job | install, tests in CI and a container | the install script and the service tests in CI (schtasks through stubs, and the task XML handed to the real schtasks on the Windows runner); the upgrade handoff has not run on a real machine yet |

Agents: Codex (`codex-cli` 0.144.6: a real delegate job ran; the schema bundle is from 0.179.0, which changed nothing the adapter reads, and a newer minor runs with a doctor note rather than a refusal) and Claude Code (2.1.296: detected, its login state read, a delegate job ending `auth_required` on a real machine; the turn protocol against the vendor's documented shape).

### Five minutes, one machine

```sh
mkdir -p ~/reeve/config
cat > ~/reeve/config/reeve.yaml <<'EOF'
policy:
  commands:
    allow: ["go test*"]  # pre-approved on top of the shipped read-only probes; anything else asks you
EOF

# the daemon: 127.0.0.1:4747 on the network, ~/reeve/run/control.sock for the owner;
# reeve service install has launchd or systemd keep it running instead
reeve serve &
# registers reeve in the Claude Code and Codex it finds, through their own CLIs
reeve setup
# what is wrong here, each finding with the exact fix; a newer release when there is one
reeve doctor
```

Then open Claude Code or Codex in any project and ask it to run `go version` on this machine in `home://src`. It calls `exec`, and with the shipped policy the job just runs — nothing asks: the pairing is the gate, and every command, directory and agent is open until you fence them in. To see the approval path, put `execApproval: on-risk` in `config/reeve.yaml` (`reeve policy init` writes the file out for you) and ask for `uname -a`: the request — the command, the directory, the options — comes up in your client's own dialog inside that `exec` call (Claude Code's terminal and Codex's TUI draw it); you pick *allow once*, and the same call carries on and returns the output. The agent is not in that exchange. In a client that draws no dialog, `exec` answers `approval_required` instead: the agent shows you the request and waits for your word; say *allow once*, it calls `approve`, and the job runs. What ran is on record either way: `reeve jobs`, `reeve job <id> --events`, `reeve audit verify`.

`home://src` is a directory under your home; name one you have — the cwd has to exist. Every directory is open to an exec, a `pull` and `setup` by default (`repos.allow: ["*"]`), and nothing asks: `execApproval: allow` and `egress: allow` ship, the pairing is the gate, and a paired principal with the `exec` surface runs any command on the node. What you write is the fence. `execApproval: on-risk` asks for every command a `commands.allow` entry does not pre-approve — `git status/log/diff`, `ls`, `dir`, `ver`, `whoami`, `go version`, `dotnet --version` and `node --version` ship pre-approved (a line with a shell control character never is), your `commands.allow` adds to them and `commands.deny` takes one out — and `always` asks for everything; `egress: ask` asks when a plan needs the network; `commands.deny`, `repos.allow` and `delegate.allow` refuse outright. Under `on-risk`, a command you would otherwise be asked for every turn has a third choice in the dialog, *allow for this session*: the daemon remembers it for exactly that command in that directory, on the audit record, until it restarts or eight hours pass — a `commands.allow` entry is what makes it permanent. By default `exec` splits the line into words with no shell; pass `shell: true` (or `reeve exec --shell`) to hand the line to the platform shell — `cmd.exe` on Windows, `/bin/sh` elsewhere — for a builtin such as `ver` or `dir` on Windows, a pipe or an `&&`. Under `on-risk` such a line asks unless `commands.allow` names it whole; a wildcard never pre-approves it, since a prefix cannot see past an `&&`. To fence a machine in, write `repos: { allow: [home://src] }`: every other directory is then refused as `repos.allow`, `doctor` says so when the list is empty, and says so too (`narrow`) when the list leaves `home://` out, which refuses every exec that names no cwd. `delegate` is open the same way: with no `policy.delegate.allow` every agent on the node may be handed a task (the pairing, the `delegate` surface and the agent's own check have already been asked), and `delegate: { allow: [codex] }` is how you narrow that — a list naming no agent the node has closes delegate, and `doctor` names it. `reeve policy init` writes the shipped policy out as `config/reeve.yaml`, once, to start a narrower one from. Every key is in [PROTOCOL.md](PROTOCOL.md).

The same gates from the terminal, for when no agent is around — the CLI is the fallback, and the owner's tools for pairing, approvals and upgrades:

```sh
reeve probe                                                    # this machine's signed card, as JSON
# allowed, needs approval, or refused: before anything runs
reeve policy explain --cmd "go test ./..." --cwd home://src
# asks at the terminal; exits with the job's code
reeve exec --cwd home://src -- 'go test ./...'
```

## What it looks like

One machine, a minute, the recommended path: Codex on a Mac calling reeve's tools through `reeve mcp serve`. A `git --version` the policy pre-approves runs at once; a `sw_vers` comes back as `approval_required`, the agent shows the request and waits, and your answer lets it run. Recorded from [`docs/demo.tape`](docs/demo.tape) with [VHS](https://cassidoo.co/vhs).

![Codex on a Mac using reeve over MCP: asked to run git --version, it calls reeve.exec and reports git version 2.54.0; asked for sw_vers, reeve.exec answers approval_required with the request and its options, the agent shows them and asks how to respond, the user says allow it once, the agent calls reeve.approve and reports the sw_vers output](docs/demo.gif)

Claude Code on a Mac, a Windows box with .NET 9 and Codex on it, on the same network. The shape the tools take; `exec` assumes the tree is already on the target, and when it is not, `push` it or use `delegate` with `sync`:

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

The same job as a sequence — the part that matters is where the permission prompt goes and where the answer comes from:

```mermaid
sequenceDiagram
    autonumber
    participant O as orchestrator
    participant D as reeve daemon
    participant A as codex on the target
    participant Y as you
    O->>D: delegate(target, agent,<br/>task, sync), JSON-RPC<br/>signed under the caller's node key
    D->>D: gates 1–3: paired, delegate on the surface, policy allows
    D->>A: start headless,<br/>under its own login
    A-->>D: events: edits,<br/>tool calls, output
    D-->>O: job_events,<br/>normalized
    A->>D: permission requested:<br/>dotnet tool restore (egress)
    D-->>O: approval_required,<br/>with the plan's hash
    O->>Y: Codex on win11-pro<br/>wants network access.<br/>Allow?
    Y->>O: once
    O->>D: approve(jobId,<br/>requestId, option), signed
    D->>A: allowed, once
    A-->>D: 212/212 passed, diff,<br/>TestResults.trx
    D-->>O: job completed,<br/>artifacts as resources
```

## Two machines in five commands

The machine that will run the work (here `mac-studio`, its hostname; `node.name` in `reeve.yaml` when two share one), and the machine where Claude Code or Codex runs; both installed with the line above. The commands use the default data root, `~/reeve` (`--home` names another).

On the target, one command, which prints the pair line:

```sh
reeve serve --listen 0.0.0.0:4747        # beyond loopback: TLS, and announced on the LAN (mDNS)
```

```
reeve 0.17.0  node ed19:1a2b3c4d5e6f (mac-studio)  listening on 0.0.0.0:4747  transport tls  fingerprint …
pair: reeve pair join https://192.168.1.20:4747#ed19:1a2b3c4d5e6f
```

On the caller, paste that line (a name the LAN announced works too: `reeve pair join mac-studio`):

```sh
reeve serve &                            # loopback is enough here
reeve pair join https://192.168.1.20:4747#ed19:1a2b3c4d5e6f
```

`pair join` asks for the three surfaces and waits. Over TLS the node id after `#` is what the certificate is held to, so nothing is compared by eye. It prints the request, what the target presented, and the approve line — on the target that is one word: the one request waiting gets what it asked for, and the first pairing a machine gets is its owner's.

```sh
reeve pending approve
```

`pair join` prints `paired with mac-studio (ed19:…)`, stores the credential under `identity/pairings.json`, and the node is in `reeve list` at once: a paired node is a peer with no `discovery.static` entry and no restart. One command left, on the caller:

```sh
reeve setup                              # registers reeve in the Claude Code or Codex it finds
```

Open Claude Code or Codex in a project on the caller and ask it to run `go version` on `mac-studio` (which carries the same `commands.allow` line as [Five minutes, one machine](#five-minutes-one-machine)): it calls `exec` there with the credential the caller holds, through the target's policy. An approval on another node is the owner's surface there: it works when that node paired the caller with `--owner`, and the refusal says so. The CLI fallback runs on this machine only (`reeve exec --cwd home://src -- 'go version'`); another machine is the agent's `target`.

**When the LAN has no multicast** (guest and corporate networks often block UDP 5353; a WireGuard link never has it), the pair line is the whole story: it carries the address, so there is nothing to find. `pair request` and `pair poll` remain for a request made in two steps (`--no-wait`, then collect the token), and `pair forget <node-id|url|name>` drops a credential this machine holds: a machine reinstalled is a new node, and the next pairing at its old address replaces the dead one. Nodes that speak plaintext (a trusted network) are never advertised: the caller's `reeve.yaml` lists them under `discovery.static` as `host:port`. A TLS-only listener on such a network is listed with its node id after `#`, `https://192.168.1.20:4747#ed19:…`, and its card is then held to that id like a paired node's.

Discovery only names a node. An mDNS record is anyone's to send, so the card behind it has to prove the node id; a name two nodes share is refused until you name the node id; `discovery.mdns: false` turns it off. [Security](#security) has the rest.

Secrets and profiles, when a job needs them: `reeve secret set LLAM_KEY < ~/.llam.key` on the target (stdin, the OS keychain, never printed), or `--target mac-studio` from a machine that node approved as an owner; `reeve profile set gateway gw.yaml` keeps a profile (model, provider, env) beside `reeve.yaml`, which reeve never rewrites; `reeve agent configure gateway` makes it the machine default after one verify call per agent. A delegate runs on the agent's own configuration on the target — a codex whose `~/.codex/config.toml` names a third-party `model_provider` runs as it is — and a provider's key is read from the environment at request time: the daemon's, a profile's (`env_key`, `*_FROM`), or a secret held under the very name the agent reads (`reeve secret set ZAI_API_KEY` for `env_key = "ZAI_API_KEY"`; `OPENAI_API_KEY`; Claude Code's `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN`). `doctor` and the card judge the credential the same way, so such a node is `ok`, not `auth-expired`.

## Verbs

Day to day an MCP client calls the tools in [Tools](#tools); the CLI is the fallback — `exec` when no agent is around — and the owner's tools: pairing, approvals from another terminal, `service`, `upgrade`. Every verb takes `--home` (the data root; `$REEVE_HOME`, else `~/reeve`); the table lists the other flags.

### The daemon and the fleet

| Verb | Does |
|---|---|
| `serve [--listen IP:4747] [--log-level debug\|info\|warn\|error]` | the daemon: the control socket for the owner, the network listener (plaintext on loopback or a trusted network, TLS elsewhere), one start-up line naming the transport, the address, the node id and the certificate fingerprint, then the pair line another machine pastes into `pair join`; a TLS listener other machines can reach advertises itself over mDNS, and every daemon browses for the others |
| `probe` | this machine's signed card, as JSON, then exit |
| `hello [target] [--pinned-node ed19:…]` | `reeve.hello`; by default this machine's daemon over the control socket; an `https://` target is pinned to a node id, or met for the first time over a self-signed leaf (and with a stored credential, called again as the paired principal) |
| `list [target]` | the fleet a daemon sees: itself, its configured peers, the nodes mDNS found and the nodes it holds a pairing for |

### Jobs and approvals

| Verb | Does |
|---|---|
| `exec [--cwd DIR] [--env KEY=VALUE]... [--timeout-sec N] [--egress] [--shell] -- <command>` | run a command on this machine through the gates; asks at the terminal (or from `reeve approvals` + `reeve approve`); exits with the job's code |
| `jobs [state]` | jobs on record, newest first |
| `job <jobId> [--events] [--target node]` | a job record, and with `--events` its events, one JSON line each; on a paired node with `--target` |
| `approvals [--target node]` | approval requests waiting for a human, here or on a paired node |
| `approve <jobId> <requestId> [--option ID\|cancel] [--target node]` | answer one with an option it offered, or cancel; on a paired node with `--target` |
| `audit verify` | check the hash chain; name the first line that does not hold |
| `policy explain --cmd "…" [--cwd DIR] [--timeout-sec N] [--egress] [--shell]` or `--delegate AGENT [--repo REPO]` | what the policy would do with a command or a delegate plan, before anything runs |
| `policy init` | write the shipped policy out as `config/reeve.yaml`, once — the start of a narrower one; an existing file is never touched |

### Pairing

| Verb | Does |
|---|---|
| `pair join <url[#node-id]\|name> [--surface exec,delegate,transfer] [--name NAME] [--owner]` | the short path: ask for the three surfaces, print the one-word approve, wait, store the credential and make the node a peer here; the argument is the pair line `reeve serve` printed on the target — over TLS the node id after `#` is what the certificate is held to — or a name the daemon found |
| `pair request --to URL\|name\|node-id --surface exec[,delegate\|transfer] [--name NAME] [--no-wait] [--pinned-node ed19:…]` | the two-step form: ask a target to pair with this machine; prints the id and the approve command, then waits and stores the credential (`--no-wait` returns at once); a name or node id is the one the daemon found, pinned to the node id its card carried, and a name two nodes carry is refused |
| `pair poll --to URL --pairing ID [--pinned-node ed19:…]` | collect the token of a request made earlier, or hear that it is still pending or denied |
| `pending list` | pairing requests waiting for a decision or for their pickup |
| `pending approve [<pairingId>] [--surface exec[,…]] [--owner\|--no-owner]` | approve; no id names the one request waiting, no `--surface` grants what was asked for, and the first pairing a fresh machine gets is its owner's — one after that is not, unless `--owner` |
| `pair forget <node-id\|url\|name>` | drop a credential this machine holds; the daemon here stops listing the node at once |
| `pending deny <pairingId>` | deny; the caller's poll hears `denied` |
| `pairings` | the nodes allowed to call this machine, what `pending approve` granted; the credentials this machine holds for others are in `identity/pairings.json` |
| `revoke <nodeId>` | drop a pairing; its token and key stop working together |

### Secrets, profiles, agents

| Verb | Does |
|---|---|
| `secret set NAME [--target T]` · `secret rm NAME [--target T]` · `secret ls [--target T]` | a secret a profile names: from stdin, in the target's OS keychain, never printed; `--target` needs that node to have approved this machine as an owner |
| `profile list` · `profile set <name> <file>` | the profiles kept beside `reeve.yaml` (model, provider, env, named secrets), never a value |
| `agent configure <profile> [--target T] [--no-verify] [--wait\|--no-wait]` | the machine's default agent profile, switched after one verify call per agent, rolled back on a failure |
| `agent login AGENT [--target T]` | codex: the device login's URL and code, then the end; claude: the setup-token finding (its login needs a pasted code); refused, saying why, where the agent's credential is a provider's key or an API key, not a login |
| `setup [AGENT] [--target T] [--dry-run] [--scope user\|project] [--wait\|--no-wait]` | with an AGENT: the vendor's official installer on the target through the gates, approval always, the card re-probed; without: register reeve into the Claude Code and Codex it finds, through `claude mcp add` and `codex mcp add` (`--scope` is Claude Code's; Codex has one scope) |
| `doctor [--target T]` | the findings, each with the exact fix: an agent missing, logged out, or lacking its provider's key, a profile's endpoint not answering, plaintext on a non-loopback listen, a named secret not set, no exec root allowed; `reeve outdated` with fix `reeve upgrade` when the signed manifest names a newer release (`upgrade.check`, on by default; a fetch that fails is not a finding) |

### Service and upgrades

| Verb | Does |
|---|---|
| `service install\|uninstall\|status [--home H] [--listen ADDR]` | register the daemon with the user's service manager (a LaunchAgent on macOS, a systemd user unit on Linux, a logon task on Windows), per user, no administrator for the service (on Windows the firewall rule for a listener other machines reach wants one, and `install` prints the two lines for an elevated terminal): the unit runs the reeve that installed it as `serve --home <H>`; `status` exits 0 running, 1 registered and not running, 3 not registered. Under launchd, systemd or the Windows task a self-update stops for the manager's restart instead of starting the new daemon itself; `install` and `uninstall` stop a daemon already running first |
| `upgrade [VERSION] [--target T] [--wait]` | the signed release, verified against the key pinned in the binary, one approval of kind `upgrade`, then the swap and the restart; the stream resumes across the restart |
| `upgrade --rollback` | put `reeve.prev` back and restart as it; the owner's own machine |
| `mcp serve` | the MCP face on stdin and stdout, as Claude Code and Codex launch it |
| `release-manifest --dir dist [--url-base URL]` | write a release's `manifest.json` over a GoReleaser dist and print the `minisign -S` line |
| `version` | the version |

## How it works

- **Card.** `reeve probe` produces a signed card per machine: OS, toolchains, installed agents and their auth state, GPU, load, whether a human is at the keyboard. Cards are served on your network and merge into a fleet view; a stale card is labeled stale.
- **Place.** The orchestrator asks for a machine by a structured filter, `{all:[{field:"os",op:"eq",value:"windows"}]}`, and gets a target plus the reason it was chosen.
- **exec.** Run a command on the target; structured result; policy-gated. Build, test, a GPU job. This is the everyday path.
- **delegate.** Hand a goal to the agent already on the target, headless, under its own login and rules. Its event stream comes back normalized; its permission prompts come back to the human behind the orchestrator. Any vendor's agent, from any vendor's orchestrator.
- **Files.** Push a repo with its uncommitted changes as a bundle, or a directory as content-addressed chunks; pull a job's artifacts back, or any file on the node by its path (a snapshot, verified, resumable); or let the target fetch a large file itself. The manifest goes first: files, bytes and secret hits, then the bytes.
- **Policy.** Enforced by the daemon on the target, not by prompts: allowed repos, commands, directories, durations, egress, then the question of whether a plan needs a human. [Security](#security) has the gates.
- **Profiles.** Switch a machine's agent to another model or endpoint from the orchestrator: a named set of runtime overrides applied when the agent starts, verified by one live call, rolled back if it fails. The vendor's own config files are never edited; secrets are named, never kept in reeve's files.
- **Doctor.** The card already knows what is missing; `doctor` says what to run, `setup` runs the vendor's official installer with approval and re-probes, `agent login` routes the vendor's device-code login back to wherever you are — and is refused, saying why, where the login is not the credential: a codex on a third-party provider, an API key in the environment, a Claude on Bedrock. A missing provider key is its own finding (`secret-missing`), never a login. So is a config the vendor refuses (`config-refused`, in the vendor's words) — codex no longer takes `wire_api = "chat"`, and over such a line its app-server silently runs on defaults, so a delegate ends before a turn instead. The policy files are read the same way: a `repos.allow` that leaves `home://` out, or a `delegate.allow` naming no agent the node has, is a finding with the way out, not a denial you find at the first call.

Who may call, by network:

```mermaid
flowchart TD
    N["a call reaches reeve serve"] --> L{"loopback,<br/>or a trusted network?"}
    L -- "yes" --> P["plaintext, as configured"]
    L -- "no" --> T["TLS: the certificate's key is the node key"]
    P --> I{"does the network<br/>carry identity?"}
    T --> I
    I -- "Tailscale peer identity, mTLS" --> K["the principal is the network's"]
    I -- "a plain LAN, a VPC subnet" --> PA["pairing: the owner approves once,<br/>the token arrives sealed to the caller's key"]
    PA --> S["every request signed, RFC 9421, a fresh nonce"]
    K --> G["the four gates, then the job"]
    S --> G
```

A release is a minisign-signed manifest over hashed archives, verified against the key pinned in the binary; the old binary stays as `reeve.prev`. The self-update, as a sequence:

```mermaid
sequenceDiagram
    autonumber
    participant Y as you
    participant O as old reeve
    participant R as releases
    participant N as new reeve
    Y->>O: reeve upgrade
    O->>R: GET manifest.json<br/>and its signature
    O->>O: verify against the pinned key, hash the archive
    O-->>Y: approval of kind upgrade:<br/>the version, the hash
    Y->>O: allow
    O->>N: install beside itself,<br/>it must print the new version
    O->>N: the handoff: the running job,<br/>by env or by the marker
    O->>O: stop, reeve.prev kept
    N->>N: serve, the event stream resumes
    N-->>Y: reeve X.Y.Z is serving
    Note over O,N: a failed self-check leaves the old binary serving,<br/>and reeve upgrade --rollback puts reeve.prev back
```

## Tools

The public interface is MCP: sixteen tools, each with a declared schema and annotations, all shipped.

| Tool | Does |
|---|---|
| `describe` | one machine's card |
| `place` | machines matching a structured filter, each with a reason |
| `exec` | run a command on a target; waits for the result by default (30 s) and returns the job with `exitCode` and the output tails; may pause for approval |
| `delegate` | hand a goal to the agent on a target; may pause for approval |
| `job_events` | a job's events by cursor; waits for the terminal state by default, or long-polls one round with `waitMs`; the full job once terminal |
| `approve` | answer an approval with one of the options it offered, by `optionId` |
| `push` | send a local directory to a target (local proxy only); the landed directory comes back as exec's `cwd` |
| `pull` | fetch a job's artifacts, or files by their path, to this machine (local proxy only) |
| `fetch` | have the target download a URL itself, hash-checked |
| `doctor` | what is wrong on a machine, and the exact fix |
| `setup` | install a vendor's agent on a target with approval; re-probes |
| `agent_login` | the vendor's device login on a target, its URL and code as events |
| `profile_set` | define or update a profile on a target |
| `agent_configure` | switch a target's agent to a profile, verified |
| `upgrade` | upgrade reeve on a target to a signed release; the swap undone on a failed self-check |
| `upgrade_rollback` | put the previous binary back on a target and restart as it |

Secrets are set from the CLI alone, never through a tool: tool arguments end up in transcripts. Artifacts are also MCP resources, and so is any one file on a node by its path, so a client with no local disk can read them a page at a time. Underneath, reeve is JSON-RPC 2.0 over HTTP with A2A's task vocabulary and ACP's permission shape; that layer is internal and may change.

## Security

A remote-exec daemon is a botnet primitive, so the gates are the product: a stranger gets a trimmed card and nothing else; a paired principal gets only the surfaces it was granted, under the node's policy; and a plan the policy asks about is approved by a human against the exact plan's hash. The shipped policy asks for nothing on a node whose owner paired it — the pairing is the gate — and the fence is what the owner writes: `execApproval: on-risk` or `always`, `egress: ask`, `commands.deny`, `repos.allow`, `delegate.allow`. A decision must name an option the request offered, and there is no skip-permissions fallback.

```mermaid
flowchart TD
    C["a call from an orchestrator"] --> G1{"gate 1 · pairing<br/>is this principal known?"}
    G1 -- "no: the pairing rule" --> R["refused,<br/>the rule named"]
    G1 -- "yes" --> G2{"gate 2 · command surface<br/>what may this caller call?"}
    G2 -- "not this method: the surface rule" --> R
    G2 -- "yes" --> G3{"gate 3 · node policy<br/>repos · commands · dirs<br/>egress · duration"}
    G3 -- "outside the allowlists: the policy rule" --> R
    G3 -- "allowed" --> RUN["the stored plan runs"]
    G3 -- "needs a human" --> G4{"gate 4 · approval<br/>the exact plan's hash"}
    G4 -- "a changed plan re-asks" --> G4
    G4 -- "deny or cancel: on record" --> R
    G4 -- "allow, an option it offered" --> RUN
    RUN --> A["the audit row, then the job's end"]
```

- **A retry is not a second run.** `exec.run`, `delegate`, `approvals.decide` and `transfer.finalize` require an `Idempotency-Key`; the same key and body replay the first answer, another body is a conflict.
- **Approvals bind to a plan.** The stored plan is what runs; changed parameters re-ask.
- **Manifest-first transfer.** Files, bytes and secret-pattern hits (`.env`, `id_*`, `.npmrc` excluded by default) are shown before anything moves.
- **Cards follow the caller.** No pairing and no recognized network identity sees busy or unavailable, not toolchains; a paired caller sees the full signed card; profiles and endpoints only for the owner.
- **No cloud relay; no vendor login tokens.** `delegate` work runs under the target machine's own agent login. Provider API keys you hand to reeve live in the target's OS keychain and never appear in cards, events, logs or tool arguments.
- **Vendor files stay untouched.** Model and endpoint changes are runtime overrides applied when the agent starts, verified by a live call, rolled back on failure.
- **Paired callers sign every request.** RFC 9421 message signatures with a fresh nonce; a stolen token is useless without the node's key. On a network that carries identity, pairing is skipped.
- **The audit log is hash-chained.** `reeve audit verify` fails on any edited, removed or reordered row, and the row is written before the job's end is.
- **A discovered node is a name, not a trust.** An mDNS record is anyone's to send: the card behind it must be served over TLS by the node id in the record, the set a record feeds is capped and a peer that never answered is forgotten after one TTL, a plaintext listener is never advertised, and discovery grants no call. A static https entry is the owner's own pin: the leaf and the card must both match the node id after `#`.
- **Updates are signed.** Release manifests carry a key pinned in the binary; assets are hash-verified; the previous binary is kept for rollback.

[THREAT_MODEL.md](THREAT_MODEL.md) lists each attack with what stops it and what is residual today. Report a vulnerability privately through the repository's Security tab (Report a vulnerability), never in an issue; [SECURITY.md](.github/SECURITY.md) says what a report should carry.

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

The release key is a minisign key the owner keeps offline; its key line is pinned in the binary, so a build without one refuses to upgrade (`no release key pinned`). The current key line:

```
RWRGFipeO5jWuG3AsCaGSp1t21grrUJHKW+l1REz1lUcufcItYaI19ys
```

A release is `make release` on a tag with the private key at `~/.minisign/reeve-release.key`: six targets, checksums, `manifest.json` over the archives and its minisign signature, `install.sh` and `install.ps1`, and the Homebrew cask and the Scoop manifest pushed to their repositories; [ARCHITECTURE.md](ARCHITECTURE.md) has the steps and what each refuses. What anyone can check:

```
minisign -Vm manifest.json -P <the key line>
```

The private key never enters the repository or the binary. An archive holds the binary alone; `upgrade` refuses one with anything else beside it.

## Contracts

What users may rely on, in every version:

- A card is live-probed and versioned. A stale card is labeled stale, never silently trusted.
- A card's signature is presented as verified only when the signer's key was pinned; an unverified signature is dropped, never forwarded as if it were.
- A rejected action names the rule that rejected it.
- An approval is bound to the exact plan shown. Changed parameters mean a new approval.
- Results come back whole: the summary on the job, the process as events, bytes as checksummed artifacts.
- Reeve never edits a vendor's configuration files; a model or endpoint switch is a verified runtime override.
- `delegate` work runs under the target machine's own agent identity. Reeve never holds vendor login tokens; provider API keys you give it live in the target's keychain.
- Any IP network that reaches the machine works. Identity comes from the network when it has one, otherwise from a one-time pairing whose token is delivered sealed to the caller's key. No cloud relay either way.
- The public interface is MCP: sixteen tools with declared schemas and annotations, artifacts and a node's files as resources. The `reeve.*` RPC underneath is internal and may change between minor revisions.

## Roadmap

Landed: cards, placement, exec and delegate with approval routing, manifest-first transfer with snapshotted, range-resumable pulls, pairing with signed requests, TLS listeners, discovery over mDNS and static peers over https pinned to the node id, profiles and secrets in the OS keychain, doctor, setup and the device login, the signed self-update with its handoff and rollback, leases, and the daemon as a launchd, systemd or logon-task service; every `reeve.*` method of [PROTOCOL.md](PROTOCOL.md) section 7 is served, with a test per gate.

Open:

- The Windows install from a non-elevated terminal and the upgrade handoff under its task, on a real machine: the task is registered from the Task Scheduler's XML with its logon trigger scoped to the user (the `/SC ONLOGON` form is refused to a non-elevated token). The first real machine (a Chinese Windows) refused the XML in UTF-8 (`cannot switch encoding`), so the file is UTF-16 LE with a byte-order mark and the Windows runner hands the real schtasks the file; the registration from a non-elevated terminal there, and the restart under the task, are still to be seen (the restart has run on macOS and Linux). The task starts the daemon through `conhost.exe --headless` — the Task Scheduler has no hidden-window setting, and a task run without the user logged on would leave the owner's session — so no console window opens at logon or at a restart; the first real machine checked it by hand, and an install by 0.11.0 or earlier keeps its window until `reeve service install` runs once more.

## License

MIT
