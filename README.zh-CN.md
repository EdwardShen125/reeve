# reeve

[English](README.md) | **简体中文**

> 本文是 [README.md](README.md) 的简体中文翻译。英文版是契约；两者不一致时以英文版为准。

**你的编码 agent，在你的每一台机器上干活。**

Reeve 是一个 MCP server：让 Claude Code、Codex 或任何 MCP client 在你的其他机器上干活——跑一条命令，或者把一个目标交给那台机器上已经装好的 agent——而策略在机器本地强制执行。任何网络，没有云中继。

每台机器一个 Go 二进制。它告诉编排器（调用 reeve 的 agent）这台机器**是什么**（一张签名、实时探测的卡片）、**可以做什么**（机器所有者的策略，在本地强制执行），并在目标机自己的登录态和审批流程下把活干了。

[![CI](https://github.com/EdwardShen125/reeve/actions/workflows/ci.yml/badge.svg)](https://github.com/EdwardShen125/reeve/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/EdwardShen125/reeve)](https://github.com/EdwardShen125/reeve/releases) MIT · 单个 Go 二进制，无 cgo · macOS、Linux、Windows

**16** 个 MCP 工具，全部已发布 · **1052** 个测试，CI 跑在 **3** 种 OS 上 · **1** 个 Go 二进制，无 cgo · 一行安装，从签名 release 自升级

快速导航：[问题所在](#问题所在) · [适合谁](#适合谁) · [安装](#安装) · [五条命令连起两台机器](#五条命令连起两台机器) · [命令](#命令) · [工具](#工具) · [安全](#安全) · [为什么不是&nbsp;X](#为什么不是-x) · [契约](#契约) · [路线图](#路线图)  
文档：[CONTRIBUTING.md](CONTRIBUTING.md) · [DESIGN.md](DESIGN.md) · [PROTOCOL.md](PROTOCOL.md) · [ARCHITECTURE.md](ARCHITECTURE.md) · [THREAT_MODEL.md](THREAT_MODEL.md) · [发布一个版本](#发布一个版本)

Pre-release。下面写的每一样都在 `HEAD` 的二进制里；还没有的在路线图里。

## 问题所在

你有一台笔记本、一台 Linux 构建机、一台装了 .NET SDK 的 Windows，也许还有一台 GPU 工作站，其中一台上面跑着一个编码 agent。其他机器都能连上：局域网、WireGuard 或 Tailscale overlay、VPC 子网。agent 在任何一台机器上都能拿到 shell。问题从这里开始，有四个原因。

**agent 不知道一台机器上有什么。** 哪台机器有 .NET SDK，Codex 装在哪台、登没登录，GPU 忙不忙，键盘前有没有人。写在文档里的清单会过期，于是 agent 每次用 shell 探一遍，或者问你，然后靠猜选目标。

**一个 shell 绕开了本来就在那台机器上的 agent。** 目标机上装着的 Codex 或 Claude Code 拥有远程运行需要的一切：所有者的登录、项目的规则文件、它自己的审批策略。一次 SSH 会话一样都不用。编排器只能在它自己的提示词和权限里重新造一遍这些规则，结果是一个比机器上闲着的那个更弱的 agent。

**远程干活没有策略层。** 一把 SSH key 要么全给要么全不给。目标机上没有任何东西决定一个远程调用者能用哪些仓库、命令、目录和网络目的地，没有一个方案需要人时去问编排器背后的人，也没有留下所有者能核验的记录。于是远程运行要么无人监督、跳过权限，要么干脆不试。

**让这些机器保持可用是手工活。** 在每台机器上手动安装、登录 agent，把 API key 复制进 env 文件，厂商一发版就逐台升级，而坏没坏要从一次失败的运行里才知道。

手边的工具为什么不够：

- **SSH，跑在任何 overlay 上**，给你 shell，shell 之上什么都没有：没有机器事实，没有策略，没有审批路径，还绕过了本地 agent 的身份。overlay 解决的是可达性，Tailscale 的节点身份是 reeve 会用的一种；上面跑什么仍是空白。
- **厂商自己的远程模式**（Codex Remote SSH、Claude remote control）是把人经厂商自己的客户端连到人自己机器上厂商自己的 agent。它们不向第三方编排器描述机器，不跨厂商，也不为别家带策略。
- **A2A、MCP、ACP、AHP** 定义的是 agent 之间的任务、工具、控制和会话。没有一个描述机器：它的事实、它所有者的策略、它上面装着的 agent。一个四种协议都会说的编排器，到设备面前仍然只是一个 shell。

缺的是编排器和机器之间的一层——叫它设备层：知道一台机器是什么、可以做什么，放在机器上、在机器上强制执行，并且有一条通向机器上已装好那个 agent 的路。这就是 reeve。

```mermaid
flowchart TD
    ORCH["Claude Code · Codex<br/>任何 MCP client"]
    H(("你"))
    subgraph YOUR["你的机器"]
        PROXY["reeve mcp serve<br/>十六个工具"]
    end
    subgraph TARGET["目标机"]
        D["reeve serve<br/>卡片 · 机群 · 策略<br/>作业 · 审计日志"]
        K[("系统钥匙串<br/>秘密")]
        E["exec<br/>跑一条命令"]
        A["codex · claude<br/>它们的登录、规则、审批"]
    end
    ORCH -- "在自己的提示里批准" --- H
    ORCH -- "MCP over stdio" --> PROXY
    PROXY -- "TLS，或 loopback<br/>每次调用都签名" --> D
    D --- K
    D -- "策略门，审批" --> E
    D -- "delegate，同一套门" --> A
    D -. "审批请求，作业事件" .-> PROXY
    PROXY -.-> ORCH
```

| 问题 | reeve 做的事 |
|---|---|
| 编排器不知道机器有什么，靠猜选目标 | 每台机器一张签名的卡片，实时探测：OS、工具链、装了哪些 agent、登没登录、GPU、负载、键盘前有没有人。`place` 按过滤器选，并给出选中的理由 |
| shell 绕过了目标机上的 agent；它的登录、规则、审批要在编排器的提示词里重造 | `delegate` 把目标交给那个 agent，无头运行，用它自己的登录和规则；它的权限提示回到你的终端。任何编排器对任何 agent |
| SSH key 全有或全无；远程运行要么无人监督要么不试 | 目标机上四道门——配对、surface、节点策略、策略要问时的人——由守护进程强制执行，审批绑定到方案哈希，外加哈希链审计日志；出厂策略对已配对的 owner 全开，名单才是围栏 |
| 每台机器的 env 文件里都复制了 API key，还会出现在对话记录里 | 秘密放在目标机的系统钥匙串，由 profile 按名引用，永不作为工具参数、卡片、事件或日志行出现 |
| 一个厂商中继，或者某个 overlay 是前提条件 | 任何能连到机器的 IP 网络。网络自带身份就用它（Tailscale 节点身份、mTLS），否则一次性配对、token 密封送达。没有中继 |
| 每台机器手工安装、登录、升级 | 一行安装；`doctor` 指出缺什么，`setup` 经审批装上厂商的 agent；minisign 签名的自升级把正在跑的作业带过重启；`upgrade --rollback` 可以撤销 |

## 适合谁

- 一台装着 Claude Code 或 Codex 的笔记本，和一台 GPU 机或构建机：该用，但不想把 shell 直接交出去。
- 一台 Mac 和一台 Windows：.NET SDK、测试和 Codex 的登录都在 Windows 上，活交给那个 Codex。
- 同一网络里的家庭实验室或办公机群——局域网、WireGuard、Tailscale 或 VPC 子网——每台机器的所有者决定远程调用者能在上面跑什么。
- 编排器是一个厂商的，目标机上的 agent 是另一家的：Claude Code 驱动 Codex，或者反过来。

## 安装

linux、darwin、windows 的二进制，amd64 和 arm64，都在 [releases 页](https://github.com/EdwardShen125/reeve/releases)，带校验和、一份签名的 `manifest.json`，以及能从它们自升级的 `reeve`。

### 一行安装

macOS 和 Linux：

```sh
curl -fsSL https://github.com/EdwardShen125/reeve/releases/latest/download/install.sh | sh
```

Windows，PowerShell 5.1 或更新：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -Command "iex (iwr -UseBasicParsing https://github.com/EdwardShen125/reeve/releases/latest/download/install.ps1).Content"
```

脚本的行为：装了 `minisign` 时用脚本里钉死的发布密钥验证 manifest 的 minisign 签名（没装则用 manifest 校验归档的 sha256，并说明）；把那一个二进制装到 `~/.reeve/bin`（Windows 是 `%LOCALAPPDATA%\reeve\bin`）；目录不在 `PATH` 上时打印 `PATH` 那一行；然后打印下一步：`reeve doctor`、`reeve service install`、`reeve setup`。`REEVE_VERSION=v0.9.1` 装指定版本而不是最新；`REEVE_INSTALL_DIR` 指定目录。

### Homebrew 或 Scoop

```sh
brew install --cask EdwardShen125/homebrew-tap/reeve
```

```powershell
scoop bucket add reeve https://github.com/EdwardShen125/scoop-bucket; scoop install reeve
```

### 从源码

这种构建不带发布密钥，所以 `reeve upgrade` 会拒绝；release 里带了：

```sh
go install github.com/EdwardShen125/reeve/cmd/reeve@latest
```

### 什么跑在哪里

| | macOS | Linux | Windows |
|---|---|---|---|
| 二进制 | amd64、arm64 | amd64、arm64 | amd64、arm64 |
| 秘密 | 登录钥匙串 | Secret Service（`secret-tool`），否则密封文件 | Credential Manager |
| 作为服务 | LaunchAgent | systemd 用户单元 | 登录任务（限定到用户）|
| 身份 | Tailscale 节点身份、mTLS，或配对 | 同左 | 同左 |
| 真机跑过 | 安装、升级、回滚、一次 delegate 作业 | 安装；CI 和容器里的测试 | CI 里的安装脚本和服务测试（schtasks 走桩，任务 XML 在 Windows runner 上交给真 schtasks）；升级交接还没在真机上跑过 |

Agent：Codex（`codex-cli` 0.144.6：跑过真实的 delegate 作业；schema 包取自 0.179.0，它没改 adapter 读的任何东西，更新的 minor 版本只在 doctor 里给一条说明而不是拒绝）和 Claude Code（2.1.296：检测到、读到登录态、真机上一次以 `auth_required` 结束的 delegate 作业；turn 协议按厂商文档的形态验证）。

### 五分钟，一台机器

```sh
mkdir -p ~/reeve/config
cat > ~/reeve/config/reeve.yaml <<'EOF'
policy:
  commands:
    allow: ["go test*"]  # 在出厂预批的只读探测之上再加的；其他命令会问你
EOF

# 守护进程：网络上 127.0.0.1:4747，所有者走 ~/reeve/run/control.sock；
# reeve service install 会让 launchd 或 systemd 替你保活
reeve serve &
# 把 reeve 注册进它找到的 Claude Code 和 Codex，通过厂商自己的 CLI
reeve setup
# 这里哪里不对，每条带精确修法；有新版本时也告诉你
reeve doctor
```

然后在任何项目里打开 Claude Code 或 Codex，让它在本机的 `home://src` 跑 `go version`。它调用 `exec`，出厂策略下作业直接跑——什么都不问：配对才是闸，每个命令、每个目录、每个 agent 都开着，直到你把它们圈起来。想看审批那一路，在 `config/reeve.yaml` 里写上 `execApproval: on-risk`（`reeve policy init` 会把文件给你写出来），再让它跑 `uname -a`：请求——命令、目录、选项——直接在你客户端自己的对话框里弹出来，就在那次 `exec` 调用里（Claude Code 的终端和 Codex 的 TUI 会画它）；你选「允许一次」，同一个调用接着跑完并把输出带回来，这一来一回里没有 agent。在不画对话框的客户端里，`exec` 回的是 `approval_required`：agent 把请求摆给你，等你一句话；你说「允许一次」，它调用 `approve`，作业才跑。两种情况跑过什么都有记录：`reeve jobs`、`reeve job <id> --events`、`reeve audit verify`。

`home://src` 是你家目录下的一个目录；换成你有的——cwd 必须真实存在。默认每个目录都对 exec、`pull` 和 `setup` 开放（`repos.allow: ["*"]`），而且什么都不问：`execApproval: allow` 和 `egress: allow` 出厂即开，配对才是闸，拿到 `exec` surface 的已配对主体可以在节点上跑任何命令。你写下去的才是围栏。`execApproval: on-risk` 对每一条 `commands.allow` 没预批的命令都问——`git status/log/diff`、`ls`、`dir`、`ver`、`whoami`、`go version`、`dotnet --version` 和 `node --version` 出厂预批（带 shell 控制字符的命令行永远不预批），你写的 `commands.allow` 追加在它们之后，`commands.deny` 可以去掉其中一条——`always` 对每条命令都问；`egress: ask` 在方案需要联网时问；`commands.deny`、`repos.allow`、`delegate.allow` 直接拒。在 `on-risk` 下，一条每轮都要问你的命令，对话框里有第三个选择——「本次会话都允许」：daemon 只为那个目录里的那条命令记住它，记在审计里，直到它重启或八小时过去；要永久，靠 `commands.allow` 的条目。默认 `exec` 把命令行拆成词、不起 shell；传 `shell: true`（或 `reeve exec --shell`）就把整行交给平台 shell——Windows 上是 `cmd.exe`，别处是 `/bin/sh`——给 Windows 的 `ver`、`dir` 这类内建命令，给管道和 `&&`。在 `on-risk` 下，这样的行除非 `commands.allow` 里有一条一字不差地写着它，否则都会问；带通配符的条目永远不预批它，因为前缀看不见 `&&` 后面的东西。要把一台机器圈起来，写 `repos: { allow: [home://src] }`：其他目录都会以 `repos.allow` 被拒，列表为空时 `doctor` 会这么说，列表把 `home://` 漏掉时也会（`narrow`）——那会拒掉每一条不写 cwd 的 exec。`delegate` 默认同样是开的：不写 `policy.delegate.allow`，节点上每个 agent 都可以接任务（配对、`delegate` surface、agent 自己的检测都已经问过），`delegate: { allow: [codex] }` 是你收窄它的方式——名单里没有一个是节点上有的 agent，delegate 就关着，`doctor` 会点名。`reeve policy init` 把出厂策略一次性写成 `config/reeve.yaml`，作为收窄的起点。每个键都在 [PROTOCOL.md](PROTOCOL.md)。

身边没有 agent 时，同样的门也可以从终端走——CLI 是兜底，也是所有者的工具：配对、在另一个终端审批、升级：

```sh
reeve probe   # 这台机器签名的卡片，JSON
# allowed、needs approval 或 refused：在任何东西运行之前
reeve policy explain --cmd "go test ./..." --cwd home://src
# 在终端问你；以作业的退出码退出
reeve exec --cwd home://src -- 'go test ./...'
```

## 它长什么样

一台机器，一分钟，推荐路径：Mac 上的 Codex 通过 `reeve mcp serve` 调用 reeve 的工具。策略预批准的 `git --version` 直接跑；`sw_vers` 回来的是 `approval_required`，agent 把请求摆给你看并等你，你一句话它才跑。由 [`docs/demo.tape`](docs/demo.tape) 用 [VHS](https://cassidoo.co/vhs) 录制。

![Mac 上的 Codex 经 MCP 使用 reeve：让它跑 git --version，它调用 reeve.exec 并报告 git version 2.54.0；让它跑 sw_vers，reeve.exec 答 approval_required 并附请求与选项，agent 展示后问怎么回，用户说 allow it once，agent 调用 reeve.approve 并报告 sw_vers 的输出](docs/demo.gif)

一台 Mac 上的 Claude Code，同一网络里一台装着 .NET 9 和 Codex 的 Windows。工具调用的形态；`exec` 假定代码树已经在目标机上，不在的话先 `push`，或者用带 `sync` 的 `delegate`：

```
你:             在 Windows 机上跑 dotnet test
claude code:    place({filter:{all:[{field:"os",op:"eq",value:"windows"}]}})
                -> win11-pro  (dotnet 9.0.3, codex logged in, human idle 20m)
                exec({target:"win11-pro", cmd:"dotnet test", cwd:"home://src/api"})
                -> exit 1, 3 failed, 41s

你:             让它过
claude code:    delegate({target:"win11-pro", agent:"codex", repo:".", sync:"wip",
                          task:"run dotnet test and make it pass"})
                -> job j-8f2
  win11-pro     codex: edit src/Api/RateLimiter.cs
  win11-pro     codex: approval requested: `dotnet tool restore` (egress)
claude code:    win11-pro 上的 Codex 想访问网络来还原 .NET 工具。允许吗？
                [y] 一次   [a] 本作业   [n] 拒绝          <- Claude Code 自己的提示
你:             y
  win11-pro     codex: 212/212 passed
                -> diff +37/-12, TestResults.trx, 41k tokens, 6m12s
```

同一个作业画成时序——要紧的是权限提示去了哪里、答案从哪里来：

```mermaid
sequenceDiagram
    autonumber
    participant O as 编排器
    participant D as reeve 守护进程
    participant A as 目标机上的 codex
    participant Y as 你
    O->>D: delegate(target, agent,<br/>task, sync)，JSON-RPC<br/>用调用者的节点密钥签名
    D->>D: 门 1–3：已配对、调用面上有 delegate、策略允许
    D->>A: 无头启动，<br/>用它自己的登录
    A-->>D: 事件：编辑、<br/>工具调用、输出
    D-->>O: job_events，<br/>已归一化
    A->>D: 请求权限：<br/>dotnet tool restore（出网）
    D-->>O: approval_required，<br/>带方案的哈希
    O->>Y: win11-pro 上的 Codex<br/>想访问网络。允许吗？
    Y->>O: 一次
    O->>D: approve(jobId,<br/>requestId, option)，已签名
    D->>A: 允许，一次
    A-->>D: 212/212 通过、diff、<br/>TestResults.trx
    D-->>O: 作业完成，<br/>产物作为 resources
```

## 五条命令连起两台机器

跑工作的一台（这里叫 `mac-studio`，就是它的主机名；两台同名时在 `reeve.yaml` 里设 `node.name`），和跑 Claude Code 或 Codex 的一台；两台都用上面那一行装好。命令都用默认数据根 `~/reeve`（`--home` 指定别的）。

目标机上，一条命令，它会打印配对行：

```sh
reeve serve --listen 0.0.0.0:4747        # 超出 loopback：TLS，并在局域网上宣告自己（mDNS）
```

```
reeve 0.17.0  node ed19:1a2b3c4d5e6f (mac-studio)  listening on 0.0.0.0:4747  transport tls  fingerprint …
pair: reeve pair join https://192.168.1.20:4747#ed19:1a2b3c4d5e6f
```

调用方上，把那一行粘过去（局域网宣告过的名字也行：`reeve pair join mac-studio`）：

```sh
reeve serve &                            # 这里 loopback 就够
reeve pair join https://192.168.1.20:4747#ed19:1a2b3c4d5e6f
```

`pair join` 要三个调用面并等待。走 TLS 时 `#` 后的节点 id 就是证书被钉住的对象，不用拿眼睛对。它打印请求、目标机出示的身份和 approve 那一行——在目标机上就是一个词：等着的那一个请求拿到它要的，机器得到的第一个配对就是它所有者的。

```sh
reeve pending approve
```

`pair join` 打印 `paired with mac-studio (ed19:…)`，凭据存到 `identity/pairings.json`，节点立刻出现在 `reeve list` 里：配对过的节点就是对等节点，不用写 `discovery.static`，不用重启。调用方上最后一条：

```sh
reeve setup                              # 在找到的 Claude Code 或 Codex 里注册 reeve
```

在调用方的某个项目里启动 Claude Code 或 Codex，让它到 `mac-studio` 上跑 `go version`（目标机也带[五分钟，一台机器](#五分钟一台机器)里那行 `commands.allow`）：它带着调用方持有的凭据调用 `exec`，过目标机的策略。别的节点上的审批是那边所有者的调用面：那个节点用 `--owner` 配对了调用方时才行，拒绝时会说明。CLI 兜底只跑本机（`reeve exec --cwd home://src -- 'go version'`）；另一台机器是 agent 的 `target`。

**局域网没有组播时**（访客网络和公司网常常屏蔽 UDP 5353；WireGuard 链路从来没有），配对行就是全部：地址就在里面，没什么要找的。`pair request` 和 `pair poll` 留给分两步的请求（`--no-wait`，之后再取 token）；`pair forget <节点id|url|名字>` 丢掉本机持有的一份凭据：重装过的机器是新节点，下一个在它旧地址上的配对会替换掉死掉的那个。说明文的节点（可信网络）从不宣告：调用方的 `reeve.yaml` 在 `discovery.static` 下以 `host:port` 列出它们。这样的网络上只走 TLS 的监听，条目在 `#` 后带上它的节点 id：`https://192.168.1.20:4747#ed19:…`，它的卡片像配对过的节点一样被钉到那个 id。

发现只是叫出名字。mDNS 记录谁都能发，所以记录背后的卡片必须证明那个节点 id；两台机器共用一个名字时会被拒绝、要改写节点 id；`discovery.mdns: false` 关掉。[安全](#安全)有其余的。

作业需要秘密和 profile 时：在目标机上 `reeve secret set LLAM_KEY < ~/.llam.key`（走 stdin，进系统钥匙串，永不打印），或者从一台被那个节点批准为所有者的机器上用 `--target mac-studio`；`reeve profile set gateway gw.yaml` 把一个 profile（模型、提供商、env）放在 `reeve.yaml` 旁边，reeve 从不改写它；`reeve agent configure gateway` 在每个 agent 一次验证调用之后把它设为机器默认。 delegate 跑在目标机上 agent 自己的配置之上——`~/.codex/config.toml` 指向第三方 `model_provider` 的 codex 原样就能跑——提供商的密钥在请求时从环境读：daemon 自己的环境、profile 的（`env_key`、`*_FROM`），或一个按 agent 读取的名字存的秘密（`env_key = "ZAI_API_KEY"` 就 `reeve secret set ZAI_API_KEY`；`OPENAI_API_KEY`；Claude Code 的 `ANTHROPIC_API_KEY`、`ANTHROPIC_AUTH_TOKEN`、`CLAUDE_CODE_OAUTH_TOKEN`）。`doctor` 和卡片按同一套规则判断凭据，这样的节点是 `ok`，不是 `auth-expired`。

## 命令

日常是 MCP client 调用[工具](#工具)一节里的工具；CLI 是兜底——身边没有 agent 时的 `exec`——也是所有者的工具：配对、在另一个终端审批、`service`、`upgrade`。每个命令都接受 `--home`（数据根；`$REEVE_HOME`，否则 `~/reeve`）；表里列的是其余 flag。

### 守护进程与机群

| 命令 | 做什么 |
|---|---|
| `serve [--listen IP:4747] [--log-level debug\|info\|warn\|error]` | 守护进程：给所有者的控制 socket、网络监听（loopback 或可信网络上明文，其余 TLS），一行启动信息写明传输、地址、节点 id 和证书指纹，然后是另一台机器粘进 `pair join` 的配对行；别的机器能连上的 TLS 监听会经 mDNS 宣告自己，每个守护进程都浏览其他的节点 |
| `probe` | 这台机器签名的卡片，JSON，然后退出 |
| `hello [target] [--pinned-node ed19:…]` | `reeve.hello`；默认走控制 socket 找本机守护进程；`https://` 目标钉到一个节点 id，或首次通过自签叶子证书见面（有存下的凭据时，以配对的身份再调用） |
| `list [target]` | 一个守护进程看到的机群：自己、配置里的对等节点、mDNS 找到的节点和持有配对凭据的节点 |

### 作业与审批

| 命令 | 做什么 |
|---|---|
| `exec [--cwd DIR] [--env KEY=VALUE]... [--timeout-sec N] [--egress] [--shell] -- <command>` | 在本机过门跑一条命令；在终端问你（或从 `reeve approvals` + `reeve approve`）；以作业的退出码退出 |
| `jobs [state]` | 记录在案的作业，最新的在前 |
| `job <jobId> [--events] [--target node]` | 一条作业记录，带 `--events` 时是它的事件，每行一个 JSON；带 `--target` 时读已配对的节点 |
| `approvals [--target node]` | 等人决定的审批请求，本机或已配对的节点 |
| `approve <jobId> <requestId> [--option ID\|cancel] [--target node]` | 用它提供的一个选项作答，或取消；带 `--target` 时在已配对的节点上 |
| `audit verify` | 校验哈希链；指出第一条不成立的行 |
| `policy explain --cmd "…" [--cwd DIR] [--timeout-sec N] [--egress] [--shell]` 或 `--delegate AGENT [--repo REPO]` | 对一条命令或一个 delegate 方案，策略会怎么判，在任何东西运行之前 |
| `policy init` | 把出厂策略一次性写成 `config/reeve.yaml`，作为收窄的起点；已有文件绝不碰 |

### 配对

| 命令 | 做什么 |
|---|---|
| `pair join <url[#节点id]\|名字> [--surface exec,delegate,transfer] [--name NAME] [--owner]` | 短路径：要三个调用面、打印一个词的 approve、等待、存凭据并让节点成为本机的对等节点；参数是目标机 `reeve serve` 打印的配对行——走 TLS 时 `#` 后的节点 id 就是证书被钉住的对象——或守护进程找到的名字 |
| `pair request --to URL\|名字\|节点id --surface exec[,delegate\|transfer] [--name NAME] [--no-wait] [--pinned-node ed19:…]` | 分两步的形式：请一台目标机与本机配对；打印 id 和 approve 命令，然后等待并存下凭据（`--no-wait` 立即返回）；名字或节点 id 是守护进程找到的那台，钉到卡片带来的节点 id，两台共用一个名字会被拒绝 |
| `pair poll --to URL --pairing ID [--pinned-node ed19:…]` | 取回早先请求的 token，或得知它仍在等待、已被拒 |
| `pending list` | 等决定或等领取的配对请求 |
| `pending approve [<pairingId>] [--surface exec[,…]] [--owner\|--no-owner]` | 批准；不给 id 就是等着的那一个请求，不给 `--surface` 就给它要的，新机器得到的第一个配对是它所有者的——之后的不是，除非 `--owner` |
| `pair forget <节点id\|url\|名字>` | 丢掉本机持有的一份凭据；本机守护进程立刻不再列出它 |
| `pending deny <pairingId>` | 拒绝；调用方的 poll 听到 `denied` |
| `pairings` | 允许调用本机的节点，即 `pending approve` 批准过的；本机为别的节点持有的凭据在 `identity/pairings.json` |
| `revoke <nodeId>` | 解除一个配对；它的 token 和密钥一起失效 |

### 秘密、profile 与 agent

| 命令 | 做什么 |
|---|---|
| `secret set NAME [--target T]` · `secret rm NAME [--target T]` · `secret ls [--target T]` | profile 引用的秘密：从 stdin 来，进目标机的系统钥匙串，永不打印；`--target` 需要那个节点已批准本机为所有者 |
| `profile list` · `profile set <name> <file>` | 放在 `reeve.yaml` 旁边的 profile（模型、提供商、env、按名引用的秘密），永不含值 |
| `agent configure <profile> [--target T] [--no-verify] [--wait\|--no-wait]` | 机器的默认 agent profile，每个 agent 一次验证调用后切换，失败则回滚 |
| `agent login AGENT [--target T]` | codex：设备登录的 URL 和码，直到结束；claude：setup-token 的发现（它的登录需要粘贴一个码）；agent 的凭据是提供商密钥或 API key 而非登录时直接拒绝，并说明原因 |
| `setup [AGENT] [--target T] [--dry-run] [--scope user\|project] [--wait\|--no-wait]` | 带 AGENT：经门在目标机上跑厂商的官方安装器，必定审批，重新探测卡片；不带：把 reeve 注册进它找到的 Claude Code 和 Codex，通过 `claude mcp add` 和 `codex mcp add`（`--scope` 是 Claude Code 的；Codex 只有一个 scope） |
| `doctor [--target T]` | 发现，每条带精确修法：agent 缺失、未登录或缺提供商密钥、profile 的端点不响应、非 loopback 监听上的明文、按名引用的秘密未设置、没有允许的 exec 根；签名 manifest 指向更新版本时 `reeve outdated`，修法 `reeve upgrade`（`upgrade.check`，默认开；拉取失败不算发现） |

### 服务与升级

| 命令 | 做什么 |
|---|---|
| `service install\|uninstall\|status [--home H] [--listen ADDR]` | 把守护进程注册到用户的服务管理器（macOS LaunchAgent、Linux systemd 用户单元、Windows 登录任务），按用户，服务本身不需要管理员（Windows 上非回环监听的防火墙规则需要一次管理员，`install` 会打印给提升终端的两行）：单元以 `serve --home <H>` 运行安装它的那个 reeve；`status` 运行中退出 0，已注册未运行 1，未注册 3。在 launchd、systemd 或 Windows 任务下，自升级停下来等管理器重启，而不是自己启动新守护进程；`install` 和 `uninstall` 会先停掉已在运行的守护进程 |
| `upgrade [VERSION] [--target T] [--wait]` | 签名的 release，用二进制里钉死的密钥验证，一次 `upgrade` 类审批，然后替换和重启；事件流跨重启续上 |
| `upgrade --rollback` | 把 `reeve.prev` 放回去并以它重启；所有者自己的机器 |
| `mcp serve` | stdin 和 stdout 上的 MCP 面，Claude Code 和 Codex 就是这么拉起它的 |
| `release-manifest --dir dist [--url-base URL]` | 在 GoReleaser 的 dist 上写一个 release 的 `manifest.json`，并打印 `minisign -S` 那一行 |
| `version` | 版本 |

## 工作原理

- **卡片。** `reeve probe` 为每台机器产出一张签名的卡片：OS、工具链、装了的 agent 及其认证状态、GPU、负载、键盘前有没有人。卡片在你的网络上提供，合并成机群视图；过期的卡片标为 stale。
- **Place。** 编排器用结构化过滤器 `{all:[{field:"os",op:"eq",value:"windows"}]}` 要一台机器，拿到目标加选它的理由。
- **exec。** 在目标机上跑命令；结构化结果；受策略约束。构建、测试、一个 GPU 作业。这是日常路径。
- **delegate。** 把目标交给目标机上已有的 agent，无头，用它自己的登录和规则。它的事件流归一化后回来；它的权限提示回到编排器背后的人。任何厂商的 agent，来自任何厂商的编排器。
- **文件。** 把一个仓库连同未提交改动作为 bundle 推过去，或把一个目录作为内容寻址的块；把作业的产物拉回来，或按路径把目标机上的任意文件拉回来（快照、校验、可续传）；或者让目标机自己去取大文件。manifest 先行：文件、字节和秘密命中，然后才是字节。
- **策略。** 由目标机上的守护进程强制执行，而不是靠提示词：允许的仓库、命令、目录、时长、出网，然后是一个方案需不需要人。[安全](#安全)有那几道门。
- **Profile。** 从编排器把一台机器的 agent 换到另一个模型或端点：一组命名的运行时覆盖，在 agent 启动时应用，一次真实调用验证，失败回滚。厂商自己的配置文件永不被编辑；秘密按名引用，从不进 reeve 的文件。
- **Doctor。** 卡片已经知道缺什么；`doctor` 说该跑什么，`setup` 经审批跑厂商的官方安装器并重新探测，`agent login` 把厂商的设备码登录送回你在的地方——登录不是凭据的节点上（走第三方提供商的 codex、环境里有 API key、Bedrock 上的 Claude）直接拒绝并说明原因；缺提供商密钥是单独一条发现（`secret-missing`），从不是登录。厂商拒绝自己的配置也是单独一条（`config-refused`，用厂商的原话）——codex 已不再接受 `wire_api = "chat"`，遇到这一行它的 app-server 会静默改跑默认值，所以 delegate 改为在起 turn 之前就结束。策略文件同样读给你听：`repos.allow` 漏掉 `home://`，或 `delegate.allow` 里没有一个是节点上有的 agent，都是一条带修法的发现，而不是第一次调用才撞上的拒绝。

谁能调用，按网络：

```mermaid
flowchart TD
    N["一个调用到达 reeve serve"] --> L{"loopback，<br/>或可信网络？"}
    L -- "是" --> P["明文，按配置"]
    L -- "否" --> T["TLS：证书的密钥就是节点密钥"]
    P --> I{"网络<br/>带身份吗？"}
    T --> I
    I -- "Tailscale 节点身份、mTLS" --> K["身份就是网络的"]
    I -- "普通局域网、VPC 子网" --> PA["配对：所有者批准一次，<br/>token 密封给调用方的密钥"]
    PA --> S["每个请求都签名，RFC 9421，新 nonce"]
    K --> G["四道门，然后是作业"]
    S --> G
```

一个 release 是一份 minisign 签名、覆盖各归档哈希的 manifest，用二进制里钉死的密钥验证；旧二进制留作 `reeve.prev`。自升级画成时序：

```mermaid
sequenceDiagram
    autonumber
    participant Y as 你
    participant O as 旧 reeve
    participant R as releases
    participant N as 新 reeve
    Y->>O: reeve upgrade
    O->>R: GET manifest.json<br/>及其签名
    O->>O: 用钉死的密钥验证，给归档算哈希
    O-->>Y: upgrade 类审批：<br/>版本、哈希
    Y->>O: 允许
    O->>N: 装在自己旁边，<br/>必须打印出新版本
    O->>N: 交接：正在跑的作业，<br/>经 env 或 marker
    O->>O: 停下，保留 reeve.prev
    N->>N: serve，事件流续上
    N-->>Y: reeve X.Y.Z 正在服务
    Note over O,N: 自检失败则旧二进制继续服务，<br/>reeve upgrade --rollback 把 reeve.prev 放回去
```

## 工具

公开接口是 MCP：十六个工具，各有声明的 schema 和注解，全部已发布。

| 工具 | 做什么 |
|---|---|
| `describe` | 一台机器的卡片 |
| `place` | 匹配结构化过滤器的机器，每台带理由 |
| `exec` | 在目标机上跑命令；默认等结果（30 秒），带回带 `exitCode` 和输出尾部的作业；可能停下等审批 |
| `delegate` | 把目标交给目标机上的 agent；可能停下等审批 |
| `job_events` | 按游标取作业事件；默认等到终态，给了 `waitMs` 则长轮询一轮；终态时给完整作业 |
| `approve` | 用它提供的选项之一、按 `optionId` 答一个审批 |
| `push` | 把本地目录送到目标机（仅本地代理）；落地的目录作为 exec 的 `cwd` 带回 |
| `pull` | 把作业产物或按路径指定的文件取到本机（仅本地代理） |
| `fetch` | 让目标机自己下载一个 URL，校验哈希 |
| `doctor` | 机器上哪里不对，以及精确修法 |
| `setup` | 经审批在目标机上装厂商的 agent；重新探测 |
| `agent_login` | 目标机上厂商的设备登录，URL 和码作为事件 |
| `profile_set` | 在目标机上定义或更新一个 profile |
| `agent_configure` | 把目标机的 agent 切到一个 profile，经验证 |
| `upgrade` | 把目标机上的 reeve 升到签名的 release；自检失败则撤销替换 |
| `upgrade_rollback` | 把目标机上的前一个二进制放回去并以它重启 |

秘密只能从 CLI 设置，从不经过工具：工具参数会进对话记录。产物也是 MCP resources，节点上任一按路径指定的文件也是，没有本地磁盘的 client 也能一页一页地读它们。底层是 JSON-RPC 2.0 over HTTP，用 A2A 的任务词汇和 ACP 的权限形态；这一层是内部的，可能变。

## 安全

一个远程执行守护进程是僵尸网络的原始材料，所以这几道门就是产品：陌生人只拿到一张裁剪过的卡片，别的没有；已配对的主体只拿到它被授予的 surface，而且受节点策略约束；策略要问的方案，由人对着精确方案的哈希来批。所有者配对过的节点上，出厂策略什么都不问——配对才是闸——围栏是所有者写下去的：`execApproval: on-risk` 或 `always`、`egress: ask`、`commands.deny`、`repos.allow`、`delegate.allow`。决定必须点名请求提供的选项之一，没有 skip-permissions 的后路。

```mermaid
flowchart TD
    C["来自编排器的调用"] --> G1{"门 1 · 配对<br/>这个身份认识吗？"}
    G1 -- "不：配对规则" --> R["拒绝，<br/>点名规则"]
    G1 -- "是" --> G2{"门 2 · 调用面<br/>这个调用者能调什么？"}
    G2 -- "没有这个方法：调用面规则" --> R
    G2 -- "有" --> G3{"门 3 · 节点策略<br/>仓库 · 命令 · 目录<br/>出网 · 时长"}
    G3 -- "不在允许清单：策略规则" --> R
    G3 -- "允许" --> RUN["存下的方案运行"]
    G3 -- "需要人" --> G4{"门 4 · 审批<br/>精确方案的哈希"}
    G4 -- "方案变了重新问" --> G4
    G4 -- "拒绝或取消：记录在案" --> R
    G4 -- "允许，它提供的选项之一" --> RUN
    RUN --> A["审计行，然后作业终态"]
```

- **重试不是第二次运行。** `exec.run`、`delegate`、`approvals.decide` 和 `transfer.finalize` 要求 `Idempotency-Key`；同一 key 同一 body 重放第一次的答案，不同 body 是冲突。
- **审批绑定方案。** 运行的是存下来的方案；参数变了就重新问。
- **Manifest 先行的传输。** 文件、字节和秘密模式命中（`.env`、`id_*`、`.npmrc` 默认排除）在任何东西移动之前先展示。
- **卡片跟随调用者。** 没有配对、也没有被识别的网络身份，看到的是忙或不可用，不是工具链；配对的调用者看到完整的签名卡片；profile 和端点只给所有者。
- **没有云中继；没有厂商登录 token。** `delegate` 的工作在目标机自己的 agent 登录下运行。你交给 reeve 的提供商 API key 住在目标机的系统钥匙串，从不出现在卡片、事件、日志或工具参数里。
- **厂商文件不碰。** 模型和端点的改动是在 agent 启动时应用的运行时覆盖，一次真实调用验证，失败回滚。
- **配对的调用者给每个请求签名。** RFC 9421 消息签名加新 nonce；偷到的 token 没有节点的密钥没用。在带身份的网络上，配对省掉。
- **审计日志是哈希链。** `reeve audit verify` 对任何被改、被删、被重排的行都会失败，而且这一行写在作业终态之前。
- **发现的节点只是名字，不是信任。** mDNS 记录谁都能发：记录背后的卡片必须由记录里的节点 id 经 TLS 提供，记录能喂进的集合有上限、从未应答的节点一个 TTL 后被忘掉，明文监听从不宣告，发现不授予任何调用。https 静态条目是所有者自己钉的：证书和卡片都必须对上 `#` 后的节点 id。
- **更新是签名的。** Release manifest 带二进制里钉死的密钥；资产校验哈希；保留前一个二进制用于回滚。

[THREAT_MODEL.md](THREAT_MODEL.md) 列了每种攻击、什么挡住它、今天什么是残余。漏洞请经仓库的 Security tab（Report a vulnerability）私下报告，不要开 issue；[SECURITY.md](.github/SECURITY.md) 说了报告该带什么。

## 为什么不是 X

| 邻居 | 它做什么 | 为什么不是这个 |
|---|---|---|
| SSH，跑在 Tailscale 或任何 overlay 上 | 一个可达的 shell | 绕过本地 agent 的知识、登录和审批 |
| Codex Remote SSH、Claude remote control | 厂商自己的 agent 在你自己的机器上，给厂商自己的 client | 解决的是人到远程 agent，不是 agent 到设备；没有跨厂商路径，没有机群事实 |
| OpenClaw 节点 | 成熟的设备节点，带四道门审批 | 只对 OpenClaw 自己的 gateway 开放 |
| ahpd（Agent Host Protocol） | 自托管的主机跑 Claude、Codex、Copilot，带用户和权限 | 单主机会话视图；主机选择明确留给应用 |
| AI Commander | 主机 agent 加中继：远程 shell、分离作业、文件传输 | SaaS 中继，只有 shell，机器码就是凭据；没有卡片，没有策略 |
| A2A、MCP、ACP、AHP | 任务、工具、agent 控制、会话的线协议 | Reeve 说它们；没有一个描述机器 |

OpenAI 和微软都在为自家 agent 造这个的厂商锁定版。留白的仍是 agent 到设备的路径和机器事实。

## 发布一个版本

发布密钥是所有者离线保管的 minisign 密钥；它的 key line 钉在二进制里，所以没有它的构建拒绝升级（`no release key pinned`）。当前的 key line：

```
RWRGFipeO5jWuG3AsCaGSp1t21grrUJHKW+l1REz1lUcufcItYaI19ys
```

发版是在 tag 上 `make release`，私钥在 `~/.minisign/reeve-release.key`：六个目标、校验和、覆盖归档的 `manifest.json` 及其 minisign 签名、`install.sh` 和 `install.ps1`，再把 Homebrew cask 和 Scoop manifest 推到各自的仓库；[ARCHITECTURE.md](ARCHITECTURE.md) 有步骤和每一步拒绝什么。任何人都能核对的：

```
minisign -Vm manifest.json -P <the key line>
```

私钥从不进仓库或二进制。一个归档只装这一个二进制；旁边多了任何东西 `upgrade` 都拒绝。

## 契约

用户在每个版本都可以依赖的：

- 卡片是实时探测的、带版本的。过期的卡片标为 stale，从不被默默信任。
- 卡片的签名只在签名者的密钥被钉死时才呈现为已验证；未验证的签名被丢弃，从不当作已验证的转发。
- 被拒绝的动作点名拒绝它的规则。
- 审批绑定到展示的精确方案。参数变了就是新的审批。
- 结果完整回来：摘要在作业上，过程作为事件，字节作为带校验和的产物。
- Reeve 从不编辑厂商的配置文件；模型或端点的切换是经验证的运行时覆盖。
- `delegate` 的工作在目标机自己的 agent 身份下运行。Reeve 从不持有厂商登录 token；你给它的提供商 API key 住在目标机的钥匙串。
- 任何能连到机器的 IP 网络都行。网络有身份就用网络的，否则用一次性配对、token 密封给调用方的密钥。两种情况下都没有云中继。
- 公开接口是 MCP：十六个带声明 schema 和注解的工具，产物和节点上的文件作为 resources。底下的 `reeve.*` RPC 是内部的，次版本之间可能变。

## 路线图

已落地：卡片、placement、带审批路由的 exec 和 delegate、manifest 先行的传输（拉取走快照、可断点续传）、带签名请求的配对、TLS 监听、mDNS 发现、钉到节点 id 的 https 静态对等节点、profile 和系统钥匙串里的秘密、doctor、setup 和设备登录、带交接和回滚的签名自升级、租约，以及作为 launchd、systemd 或登录任务服务的守护进程；[PROTOCOL.md](PROTOCOL.md) 第 7 节的每个 `reeve.*` 方法都已实现，每道门一个测试。

未完成：

- 真机 Windows 上从非提升终端安装，以及任务下的升级交接：任务由 Task Scheduler 的 XML 注册，登录触发器限定到用户（`/SC ONLOGON` 形式会被非提升令牌拒绝）。第一台真机（中文 Windows）拒收了 UTF-8 的 XML（`cannot switch encoding`），所以文件改为带 BOM 的 UTF-16 LE，Windows runner 会把文件交给真 schtasks；真机上非提升终端的注册和任务下的重启还没看到结果（重启在 macOS 和 Linux 上跑过）。任务通过 `conhost.exe --headless` 拉起 daemon——Task Scheduler 没有隐藏窗口的设置，而「用户未登录也运行」会离开 owner 的会话——所以登录和每次重启都不再弹出控制台窗口；第一台真机手工验过，0.11.0 及更早装的要多跑一次 `reeve service install` 才换掉带窗口的任务。

## 许可证

MIT
