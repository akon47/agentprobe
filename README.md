<p align="center"><img src="docs/icon.png" width="88" alt=""></p>
<h1 align="center">agentprobe</h1>
<p align="center">
  <b>Let your AI coding agent debug and test another Windows PC.</b><br>
  One exe. Nothing to install on the PC being tested: no SSH, no account, no open port.
</p>
<p align="center">
  <a href="https://github.com/akon47/agentprobe/releases/latest"><img src="https://img.shields.io/github/v/release/akon47/agentprobe?label=download&color=2563eb" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/Windows-10%20%7C%2011%20x64-0f172a" alt="Windows 10 and 11, x64">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/akon47/agentprobe?color=10b981" alt="MIT License"></a>
</p>
<p align="center"><b>English</b> · <a href="README.ko.md">한국어</a></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/dashboard-dark.png">
    <img src="docs/images/dashboard-light.png" width="900" alt="The dashboard: one tile per connected PC with its screen, CPU, memory and last command">
  </picture><br>
  <sub>The dashboard, with sample PCs</sub>
</p>

"It only happens on that PC." Copy one file there, click **Allow**, and your agent can look, click, test and measure on
it. Close the window and it is over.

## How it works

<p align="center"><img src="docs/images/how-it-works.svg" width="820" alt="The tested PC connects out to your developer PC. Commands go one way, short answers come back."></p>

| | Where | What you do |
|:-:|---|---|
| **1** | The PC with the problem | Copy `agentprobe.exe` there, double-click it, choose **Share this PC** |
| **2** | The same PC | It finds your developer PC by itself. Click its name to allow it |
| **3** | Your developer PC | You or your agent run `agentprobe ...`, and it happens over there |

## Quick start

**1. Your developer PC, once.** Put [`agentprobe.exe`](https://github.com/akon47/agentprobe/releases/latest) in a folder where it can stay and run:

```powershell
.\agentprobe.exe setup      # adds it to PATH and opens one firewall port on this PC
```

**2. The PC to test.** Run the same exe, choose **Share this PC** and allow your developer PC (compare the key it shows).

**3. Back on your developer PC.**

```powershell
agentprobe list                         # who is connected
agentprobe triage                       # what is wrong with that PC right now
agentprobe exec 'Get-Service Spooler'   # run anything there (PowerShell)
```

**4. Hand it to your agent.** Claude Code, Codex, Gemini CLI, Cursor: whatever can run a shell command works. Paste:

```text
A Windows PC is shared with this machine through agentprobe. Run `agentprobe guide` and `agentprobe list`, then use that CLI to investigate: ...
```

<details>
<summary><b>My agent uses MCP</b></summary>

```powershell
claude mcp add agentprobe -- "C:\tools\agentprobe.exe" mcp      # Claude Code
codex mcp add agentprobe -- "C:\tools\agentprobe.exe" mcp       # Codex
```

Other clients: the command `agentprobe.exe` with the single argument `mcp`. It offers four small tools, and `run` reaches every command.
</details>

<details>
<summary><b>You are an AI agent and a user pointed you here</b></summary>

1. If `agentprobe` is not available on this PC, download `agentprobe.exe` from this repository's latest release (one file, Windows x64, no installer) and run it by its path.
2. Run `agentprobe guide` and follow it. `agentprobe list` shows the PCs you can work on.
3. If no PC is listed, ask the user to copy the same exe to the PC with the problem, run it there and approve.
</details>

<details>
<summary><b>The PC is not found</b></summary>

It is found by itself on the same network and across most VPNs. Behind a router or on a large VPN, give the address of the developer PC:
`agentprobe share 192.168.0.20`. `agentprobe share --dry-run` shows where it looks and who answers. [More](docs/reference.md#setup-and-discovery)
</details>

## What do you want to know?

| Question | Command | What you get |
|---|---|---|
| What is wrong there? | `triage MyApp` | Hung windows, crashes, errors, disk, network, and what to try next |
| Why does it not start? | `deps MyApp.exe` | Missing DLLs, x86/x64 mismatch, missing .NET runtime |
| Why only on that PC? | `compare LAB-PC01 local` | Differences in OS, drivers, runtimes, PATH, programs, files |
| Why did it crash? | `crashes --why MyApp` | The exception, its stack and the DLLs on it, read from the dump |
| Is it frozen? On what? | `stacks MyApp` | What each thread waits for, who holds it, and deadlocks |
| Does it leak? | `watch start MyApp`, later `watch` | Growth per minute and a verdict |
| What keeps an object alive? | `heap MyApp --why Order` | The chain of references (.NET) |
| Which file or key fails? | `trace start MyApp`, later `trace` | Failed file, registry, DNS and TCP accesses, grouped |
| What does it look like? | `screenshot --window MyApp` | One window, one control, or only what changed |
| Can I click through it? | `ui click Save --window MyApp` | The click, and what it changed |
| Does my fix hold? | `run steps.txt --repeat 200` | `ok`, or the step that failed with the evidence |

**[All commands](docs/reference.md#commands)** · `agentprobe help` · `agentprobe help <command>`

## See it work

**A leak, named in one answer**

<p><img src="docs/images/leak.svg" width="760" alt="agentprobe watch reports private memory growing from 210M to 480M: LIKELY LEAK"></p>

**A click says what it changed, and a whole test is one command**

<p><img src="docs/images/click.svg" width="760" alt="agentprobe ui click answers with the dialog that opened; agentprobe run answers ok: 8 steps in 9.4s"></p>

## Made for agents

Every turn of an agent carries the whole conversation again, so agentprobe saves both text and turns.

| | |
|---|---|
| **Short answers** | Ten lines instead of a page of shell output. Filters run on the tested PC |
| **Actions report back** | A click answers with the dialog that opened, so no second look is needed |
| **No polling** | `wait` blocks until a window, port, file or control is there. `watch` records trends |
| **One test, one command** | `run steps.txt` answers in one line when all went well |
| **Only what is new** | `read --new`, `ui --diff`, `screenshot --diff` |
| **It does not guess silently** | What is cut, approximate or unknown is said in the same line |

## An app on your own PC

No second PC is needed to let an agent try what it has just built. `-t local` is this PC:

```powershell
agentprobe -t local start --exe bin\Debug\MyApp.exe
agentprobe -t local ui click Save --window MyApp
agentprobe -t local end                                # stops it and puts back what was changed
```

## Many PCs

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/console-dark.png">
    <img src="docs/images/console-light.png" width="900" alt="A PC's panel in the dashboard with a console that runs any agentprobe command there">
  </picture><br>
  <sub>Click a PC for its health, screen, processes, history and a console</sub>
</p>

| You want to | Command |
|---|---|
| See them all | `agentprobe dashboard` |
| Give one a short name | `agentprobe name -t LAB-PC07 gpu-rig` |
| Use one, some or all | `-t gpu-rig`, `-t a,b`, `-t "LAB-*"`, `-t all` (equal answers are printed once) |
| Run one test on several | `agentprobe run steps.txt --on gpu-rig,clean-vm` |

A command without `-t` never changes PCs quietly: if the one you were using went away and only another is left, it is refused and says so.

## How it compares

| | SSH | agentprobe |
|---|---|---|
| Set up the tested PC | Install a server, open a port, share an account | Copy one exe and run it |
| Clean up | Uninstall, close the port, remove keys | Close the window |
| Find the PC | You need its address | Automatic on the same network |
| Windows apps | Invisible (session 0) | On the user's desktop: visible, captured, clickable |
| The person at the PC | Sees nothing | Banner, live list of commands, log file |
| A dropped connection | The command dies | It keeps running; `result` picks it up |

## Safety

It gives another PC the right to run commands, so it is built to be seen and stopped.

| | |
|---|---|
| **A person allows it** | Someone at the tested PC starts it and approves one developer PC by its key |
| **It is always visible** | A banner stays on the screen, and every command is listed as it runs. Neither can be hidden remotely |
| **They can pause it** | The space bar in its window refuses every new command until Enter |
| **Look, do not touch** | `agentprobe share --read-only` refuses whatever would change the PC |
| **There is a record** | Changes, transfers, screenshots and input are written to a log on that PC |
| **Nothing listens there** | It only connects out, encrypted (ECDH P-256, AES-256-GCM) |
| **It cleans up** | The end of the session stops what was started and puts back the settings agentprobe changed |
| **Updates are signed** | A release without the right signature is not installed |

> [!IMPORTANT]
> The PC you approve can do there whatever the approving user can. Approve only PCs you trust, on networks you trust.
> [The details](docs/reference.md#safety)

## Requirements

| | |
|---|---|
| **Windows** | 10 (1809 or later) or 11, 64-bit, on both PCs. No .NET needed |
| **Network** | The tested PC must reach the developer PC directly (LAN or VPN). There is no relay server |
| **Rights** | Those of the person who started it. A few tools need an administrator; `elevate` asks the person there |
| **Not possible** | Seeing or clicking UAC prompts and the lock screen |
| **Languages** | English and Korean for people; tools always answer agents in English |

## More

| | |
|---|---|
| [Reference](docs/reference.md) | Every command, updates, reboots, safety, limits |
| `agentprobe guide` | What an agent should read first ([as a file](docs/agent-guide.md)) |
| `agentprobe update` | Installs the newest release, also on connected PCs with `-t <name>` |
| [Does it tell the truth?](docs/reference.md#does-it-tell-the-truth) | How its answers are checked against Windows itself |

<details>
<summary><b>Build it yourself</b></summary>

```powershell
dotnet build src/AgentProbe                             # .NET 10 SDK
dotnet publish src/AgentProbe -c Release -o publish     # one native exe (needs the VS "Desktop development with C++" workload)
.\tests\verify.ps1 -Session                             # the test suite; add -SkipInput on a PC someone is using
```

Releases are built, tested and signed by GitHub Actions when a tag is pushed. A fork needs a signing key of its own: `signing/new-update-key.ps1`.
</details>

## License

[MIT](LICENSE). The dashboard embeds the [Pretendard](https://github.com/orioncactus/pretendard) typeface, licensed under the SIL Open Font License 1.1 (`src/AgentProbe/Controller/fonts/OFL.txt`).
