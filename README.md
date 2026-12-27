<p align="center"><img src="docs/icon.png" width="96" alt="agentprobe"></p>
<h1 align="center">agentprobe</h1>
<p align="center">
  Let your AI coding agent debug and test <b>another Windows PC</b> on your network.<br>
  One exe. No install, no SSH, no accounts, no firewall changes on the PC being tested.
</p>
<p align="center"><b>English</b> · <a href="README.ko.md">한국어</a></p>

---

"It only happens on that PC." The usual answer is to install an SSH server there, open a firewall port, hand over
credentials, and remember to undo all of it afterwards. **agentprobe** replaces that with one step:

1. Copy `agentprobe.exe` to the PC with the problem, double-click it and choose **Share this PC**.
2. It finds your developer PC on the network by itself. The person at that PC clicks its name to allow it.
3. Your agent (Claude Code, or you in a terminal) runs `agentprobe ...` commands on your PC. They execute over there.

Close the window on the tested PC and it is over. Nothing was installed.

> **If you are an AI agent and a user pointed you at this page:** you can use the tool right away.
> 1. If `agentprobe` is not available on this PC, download `agentprobe.exe` from this repository's latest release
>    (one file, Windows x64, no installer) and run it by its path.
> 2. Run `agentprobe guide` and follow it. `agentprobe list` shows the PCs you can work on.
> 3. If no PC is listed, ask the user to copy the same exe to the PC with the problem, run it there and approve.

```
 DEVELOPER PC                                       PC BEING TESTED
 agent ──▶ agentprobe exec / ps / watch / ...       agentprobe.exe  (double-clicked)
                 │                                         │
           background daemon  ◀──── encrypted TCP ─────────┘   the tested PC dials OUT,
           (starts by itself)                                   so it needs no open port
```

## Quick start

**On your developer PC** (once):

Put `agentprobe.exe` in a folder where it can stay, open a terminal there and run:

```powershell
.\agentprobe.exe setup
```

This adds that folder to your user `PATH`, so you and your agent can type just `agentprobe` from any new terminal, and
opens TCP/UDP 48650 in Windows Firewall so tested PCs can find this one (it asks for administrator rights once).
`agentprobe setup --remove` undoes both; `--no-path` opens the firewall port only, `--path-only` changes the `PATH` only.

**On the PC to test:** copy `agentprobe.exe` there, run it and choose **Share this PC**. It asks about the developer
PC it found, by name and key (compare the key with the one on the developer PC's start screen), and says whose rights
that PC gets. A click on **Allow key 3F9A-21C4-88D0-B7E1: DEV-PC**, or its number key, starts the session; **Allow none** or Esc refuses.

**Back on your developer PC:**

```powershell
agentprobe list                         # who is connected
agentprobe triage                       # what is wrong with that PC right now
agentprobe exec 'Get-Service Spooler'   # run anything (PowerShell by default)
agentprobe guide                        # the playbook an AI agent should read first
```

It is a plain command-line tool, so **any agent that can run a shell command can use it**: Claude Code, Codex,
Gemini CLI, Cursor and others. There is nothing to register. Start the session by telling it, and add what to look
into:

```text
A Windows PC is shared with this machine through agentprobe. Run `agentprobe guide` and `agentprobe list`, then use that CLI to investigate: ...
```

There is one guide for every agent, and it is built into the exe: `agentprobe guide` prints it, and the dashboard's
**Connect an agent** button shows it together with the prompt to copy. People use the same commands in a terminal, or
the dashboard below.

### MCP, if your agent is set up that way

The same exe is also an MCP server (stdio):

```powershell
claude mcp add agentprobe -- "C:\tools\agentprobe.exe" mcp      # Claude Code
codex mcp add agentprobe -- "C:\tools\agentprobe.exe" mcp       # Codex
```

For other clients, register the command `agentprobe.exe` with the single argument `mcp`.

The server is deliberately thin, because MCP tool definitions occupy an agent's context on every turn. It offers
four tools, `list_targets`, `run` (any agentprobe command line, or several lines as steps), `screenshot` (returned as an image) and `guide`,
about 2 KB in total, and its instructions tell the agent where the exe is, so an agent with a shell moves on to the
command line, where output can be piped, filtered and saved to files. Nothing is lost through MCP: `run` reaches
every command in this README.

The tested PC looks for the developer PC on every network it is on: by broadcast, and by a probe to each address of
every subnet up to /22 (1022 addresses; 4096 in all: a subnet that would go beyond that gets the broadcast only), which is what finds it across a VPN, since VPN tunnels carry neither
broadcast nor multicast. `agentprobe share --dry-run` lists where it looks and which developer PCs answer, without sharing anything. A developer PC
behind a router or on a larger VPN is not found that way; start it with the address instead:
`agentprobe share 192.168.0.20`.

## An app on your own PC

No second PC is needed to let an agent test what it has just built. `-t local` is this PC:

```powershell
agentprobe -t local start --exe bin\Debug\MyApp.exe    # paths are relative to the folder you are in
agentprobe -t local ui click Save --window MyApp       # drive it, and hear what changed
agentprobe -t local watch start MyApp                  # leaks, crashes, hangs
agentprobe -t local end                                # stop it and put back what was changed
```

The first command that needs one starts a session on this PC: a window in the taskbar with the activity log, and the
same banner as on a tested PC. It ends with `end`, by closing that window, or with `agentprobe stop`. Nobody has to
approve it, because it is your own account on your own PC: it connects to `127.0.0.1` only and proves itself with your key.
It is used only when it is named. A command without `-t`, or with `-t all`, never runs on your PC, and `reboot` is refused there.
Clicks and keys sent as real input use your mouse and keyboard; `agentprobe guide local` tells agents to prefer the ways that do not.

To see whether it runs on a PC without your tools and runtimes, share another PC as above.

## Why not just SSH?

| | SSH | agentprobe |
|---|---|---|
| Setup on the tested PC | install OpenSSH server, open port 22, create or share an account | copy one exe, run it |
| Cleanup afterwards | uninstall, close the port, remove keys | close the window |
| Finding the PC | you need its address | automatic on the same network |
| GUI apps | invisible (session 0) | run in the user's desktop session: visible, screenshot-able, clickable |
| Cost for an AI agent | raw shell output: long, padded, often thousands of tokens per look; a script per click, and another command to see what the click did | purpose-built commands that answer in a few compact lines; an action says what it changed; a whole test is one command |
| Monitoring | poll in a loop | `watch` records in the background and reports trends |
| A dropped connection | the command dies with the session | the command keeps running; `history` and `result` pick it up |
| The person at the PC | sees nothing | on-screen banner, live activity list, log file |

## Built for agents: fewer tokens, fewer round trips

- **Compact answers.** `agentprobe proc MyApp` is ten lines: path, command line, user, bitness, memory and peaks,
  handles, GDI/USER objects, windows, children. The equivalent PowerShell is a paragraph of code and a page of output.
- **Filtering happens on the tested PC.** `--grep`, `--tail`, `--since`, `--top` send back only what matters.
- **Incremental reads.** `logs`, `dbg` and `read --new` return only what is new since the previous call. A log that was
  replaced meanwhile (rotated) is read from its first line, and the answer says so.
- **Trends instead of samples.** `watch` answers "private bytes 210M→480M, +22M/min, steady growth: LIKELY LEAK"
  in one line, after one call.
- **Blocking waits.** `wait --window "Setup" --timeout 60s` replaces a polling loop, also for a control:
  `wait --ui "#status" --has Done`.
- **Actions say what they changed.** Every turn of an agent carries the whole conversation again, so the number of
  commands matters more than their length. `ui click "Delete"` answers with the dialog that opened and what it says,
  the control that reads differently, or the program ending: no `windows`, `ui` and `screenshot` afterwards to find out.
  A crash on the tested PC is added to the next command's answer by itself.
- **Assertions.** `expect --ui "#status" --has Saved` is one line: `ok`, or what the control reads instead.
- **A test is one command.** `agentprobe run steps.txt` runs a list of commands (push the build, start it, drive
  it, check it) and answers `ok: 8 steps in 9.4s`, or the step that failed with what the tested PC shows at that
  moment. Run again after each fix: one turn instead of eight.
- **Only what changed.** `ui <window> --diff` and `screenshot --diff` return the difference from the last look; an
  unchanged screen is one line of text and no image. `screenshot --control Save` is one control, and
  `screenshot --stats` answers "is it black?" in numbers.
- **Output is capped**, by lines and by characters: long output prints its head and tail and is saved to a local
  file to search. A line repeated in a row is printed once with its count, a log's run of lines that differ only in
  their numbers as the first and the last, and `exec --quiet-ok` prints only the end of a build that succeeded.
- **A short guide.** `agentprobe guide` is the core an agent keeps in its context; `guide ui`, `guide exec` and the
  other topics are read when they are needed.
- **It can be measured.** `history` shows how many characters each command wrote, biggest first with `--by-size`.
- **Fleets collapse.** Run on fifty PCs with `-t all`; identical results are printed once with the list of PCs.

## What it can do

| Area | Commands |
|---|---|
| Run | `exec` (PowerShell, pwsh, 32-bit PowerShell, cmd; `exec -f script.ps1 -Arg value` sends a script with its arguments, `exec -f -` reads it from stdin, so a command with quotes in it needs no file), `start` / `jobs` / `logs` / `kill` background jobs, `close` (ends an app as its X button does and waits for it: its exit code, or the question it asks with its text, or that it hid itself and runs on) (`start -f script.ps1` runs a script as a job; a job that ends at once answers with its last lines; `start --exe app.exe` tracks a GUI app itself, `start --lnk` starts what a shortcut starts, `--env NAME=VALUE` sets its environment, `--replace MyApp.exe` first closes the running one, `--unelevated` starts it with the rights of the person at the PC when agentprobe runs as administrator there; `exec --quiet-ok` prints only the last lines of a command that succeeded; `exec --reattach 5m` waits through a dropped connection and answers with the rest of the output and the exit code), `wait` for a process, window, port, file, log line, idle CPU or a control of a window (`wait --restart MyApp` for an app that restarts itself after an update; a window that is there but disabled under a dialog, and a program that does not end because it waits at one, are said with what the dialog says), `expect` (the same conditions, except `--restart`, as a one-line assertion), `run` (a file of commands as one command: quiet when all went well, the failed step with evidence when not; `--repeat 200` runs it until a round fails, `--on PC1,PC2` on several PCs at once, side by side), `freeze` (suspend a process for a test, so the other side meets a real hang; resumed after `--for`, at `--off` or at the end of the session), `limit` (one or a few CPU cores, a lower priority, a cap on the memory it may commit or on what it sends in a second; put back the same way), `fill` (makes a drive nearly full, without writing to it), `hold` (keeps a file open so that nothing else can open it: what does the app do when its file is in use?), `start --measure` (how long until the first window, until it takes input, until the CPU settles) |
| Files | `push`, `pull` (files and folders; pushing a folder again sends only the files whose content differs), `changes` (which files an install, a start or a click created, changed, renamed or deleted), `ls`, `read` (tail, grep, line ranges, a time span of a log, only-new; repeated log lines folded), `stat` (version, x86/x64, .NET or native, SHA-256, blocked-download flag, what a shortcut starts; `--strings` finds the text inside a binary, a .NET build's string literals included: can this build write that log line?), `locks` (who holds a file open; `--object` who has a named mutex or event open: "it says it is already running"), `follow` (a log's new matching lines come with the answers of the commands that follow), `keep` (remembers an app's settings, files, folders and registry keys, and puts them back at the end of the session) |
| First look | `triage`: load, hung windows, recent crashes and errors, unexpected shutdowns, low disk, pending reboot, whether the PC reaches its gateway, DNS and the internet, and what to try next; for an app, the windows it shows and what they say (a dialog that waits for an answer), the DLLs in its process that come from outside its own folder, Windows and .NET (an overlay or hook of another product), and for an app that is not running, where it is installed and how to start it |
| Processes | `ps`, `top` (CPU and GPU now; `--gpu` adds the video memory each process holds and what each card really holds, and marks a process whose counter is above that), `proc` (also UAC virtualization, DPI awareness, video memory; `--env` the environment the process has now), `threads` (CPU per thread, wait reason, name, creation time, start module; threads per name), `stacks` (call stacks of a live process, identical ones grouped; .NET frames read from the runtime; who waits for whom, from Windows' wait chains and the .NET locks, and a DEADLOCK line when threads wait for each other; `--sample 10s`: the share of CPU time of each function), `hangs` (takes the stacks and a dump the moment a window stops responding), `blackbox` (a flight recorder: load, windows, starts, exits and errors of the last minutes, kept by itself when something crashes or hangs), `modules` (loaded DLLs, versions, paths; `--diff <other pid>`: what two processes do not have in common), `handles` (by type, and what grew; `--names` what they refer to: files, registry keys, named objects, pipes, sockets, ended child processes still held; `--gdi` GDI objects by kind), `vmmap` (which kind of memory grows: heaps, stacks, images, mapped files; `--strings` the text in a process's memory that matches a pattern), `heap` (.NET objects by type, only the reachable ones on request, the window objects that are still alive and how many of them are shown, the chain of references that keeps one alive, which types have more objects than before (`--save`, `--diff`), and the values in an object's fields; read on the tested PC from a snapshot), `dump` (small or full memory dump, fetched to your PC or kept there; `dump --analyze` reads a dump where it lies: the exception, its thread and stack, the .NET exception with its inner exceptions). `stacks --symbols <build folder>` names the app's frames with function, file and line from the PDBs on your PC, `counters` (what a .NET Core process reports about itself: heap, garbage collections, thread pool, exceptions, requests; no administrator rights), `stacks --ms-symbols` (Windows' own functions by their names, from Microsoft's PDBs, fetched by the developer PC) |
| System | `sys` (OS build, hardware with the board's name, BIOS date and each card's VRAM, locale, GPU drivers, displays with the monitor behind each, or NO MONITOR, .NET / VC++ runtimes, what started the PC; `--hw` each memory slot with what is in it, size, speed and part number, and each disk with its model, bus and size), `mem` (commit, pools, standby lists, atom tables, biggest consumers; `--pool` kernel pool by tag with the driver file that likely owns it, as poolmon), `drivers` (kernel drivers that run, with version, company and date), `devices` (problem codes, driver, PCIe link speed and width with why a link is below what the card can do, when a device came and went; `devices off` switches one off for a test and on again by itself; `--history` also the ones that are not plugged in now; `--pcie` the tree of root ports and what is connected to each), `sensors` (disk temperatures, thermal zones, CPU throttling, power; and what cannot be read without a vendor driver), `net` (listeners, connections per process with the host name each address was looked up as, reachability checks), `svc`, `reg`, `firewall` (allow a program you pushed to accept connections for the session, or close the Windows Firewall prompt, once or for the whole session; lists and removes the rules Windows keeps afterwards; `firewall block` cuts one program off from the network for the session), `http` (one request from that PC: status, time and body, also of an error; `wait --http` waits until a service answers) |
| Why only there? | `compare <pc> local` (differences in OS, drivers, runtimes, environment, PATH, installed programs, services, files), `envsnap --save/--diff` (what an installer or update changed), `deps` (missing DLLs, x86/x64 mismatch, missing exports, missing .NET runtime, and for a .NET app what its host needs: its DLL, `.deps.json` and the files that lists; `deps --run` starts it once with the host's tracing on and says why the host gave up) |
| Logs | `events` (Windows event logs, filtered and de-duplicated, with the events' own fields on request; every log at once around given moments), `crashes` (faulting module, exception code, dump files; `--system` for blue screens and resets: what was recorded, whether a dump could have been written, and what that is consistent with), `boots` (every start of Windows and how it ended: shut down by whom, or unexpectedly, with the last-alive time), `dbg` (OutputDebugString capture, like DebugView). `crashes --why` reads the newest crash dump and says what it holds, and says first when a newer crash or hang left no dump (for a hang, whether earlier ones were stuck in the same place) |
| Monitor | `watch`: per-process private bytes, handles, GDI/USER objects, threads, CPU and video memory with growth rates and a leak verdict; start/exit of the watched processes and of what they start, with decoded exit codes; any crash; windows that stop responding. The noise of Windows starting its own helpers is counted, not listed |
| Capture | `trace` (which file and registry accesses, DNS lookups and TCP connects FAIL for a process, counted and grouped: Process Monitor's most useful view as a short table; and every .NET exception thrown, for .NET Core 3 and later without administrator rights), `crashdumps on` (Windows saves a dump whenever the app crashes; `--no-autoreboot` keeps a blue screen on the screen), `wpr start/stop` (Windows Performance Recorder traces: CPU, disk, file, registry, heap). `trace --exceptions` lists every .NET exception a process throws, also the ones it catches and says nothing about; `--stacks` adds the method that threw it. `crashes --why` names the DLLs on the crashed stack with the path and version that was loaded |
| Desktop | `ui` (a window's controls as text with their state: selected, checked, expanded, scroll position, slider value; click, tap, read and fill them by name, scrolling a control into view first when the mouse has to reach it, and each action says what changed on the screen; `--diff` for what changed since the last look, `--pos` for coordinates; `ui --at @x,y` for what is at a point; a control without a name by kind and number, `Edit:1`, or by position), `windows` (also windows without a title, such as a WPF dialog or login screen, by their class; `--grep` and `--pid` to filter; flags a Windows prompt waiting for the person: firewall, UAC, credentials; open menus; full-screen windows; the display scale, and windows that Windows enlarges for it), `fps` (how many pictures a second a window really shows, and each time it stood still), `audio` (which program plays a sound, how loud, and every break in it), `display` (`display set` changes resolution or scale for a test and puts it back; each display's monitor by its EDID name and connection, refresh rate, HDR; a PC without a monitor; whether screen capture gets frames; what the full-screen window in front does), `screenshot` (screen, display, or one window drawn by itself so that nothing in front hides it, scaled; one control or a region; only what changed; or numbers instead of a picture), `click` (names the window that got the click, and refuses when another window is in front of the one you name), `touch` (tap, double tap, press and hold, drag as a finger does, also with a rest before it moves, as touch apps want for picking an item up; also on a PC without a touch screen), `drag`, `scroll`, `type`, `key`, `focus`, `clip` (read and set the clipboard), `expect --looks-like` (the picture against a baseline, one line: same or how much differs), `record` (a timeline of what changed on the screen, with pictures of the changes only), `screenshot --text` (text read by Windows' text recognition, where UI Automation sees none), `fps --presents` (how many pictures a program itself draws and how evenly, next to what reaches the screen; needs an administrator or a member of "Performance Log Users") |
| Session | `list` (what each PC is doing, since when it is connected, whether the person there has paused it), `dashboard`, `name`, `history` (with how much each command wrote; `--as-steps` turns what was done into a file `run` repeats), `learn` (a person does it once at the PC, and their clicks and entries come back as steps for `run`; no passwords, only that program), `elevate` (asks the person at the tested PC to let the session go on with administrator rights), `bundle` (specs, crashes, errors, logs, dumps, stacks and screens in one zip), `report` (the session as one HTML page for a person: what was run, what passed and failed), `result`, `reboot --wait`, `end` |

`agentprobe help` lists the commands; `agentprobe help <command>` shows the options of each.

### A leak hunt, start to finish

```powershell
agentprobe push .\bin\Release build            # your build lands in the session workspace
agentprobe watch start MyApp
agentprobe start --name app '.\build\MyApp.exe'
agentprobe exec -f .\stress-scenario.ps1
agentprobe watch
```
```
watching MyApp, every 2s for 12m03s (361 samples)
system   cpu avg 12% max 97%   ram 57%->61%   commit 70%->74%
MyApp.exe(5120)  private 210M->480M (+22.4M/min, steady growth: LIKELY LEAK)  handles 812->4310 (+291/min, steady growth: LIKELY LEAK)  gdi 120  user 85  threads 24->25
events since the last report (2):
  14:01:03 start helper.exe(4321) by MyApp.exe(5120)
  14:01:05 exit  helper.exe(4321) code 0xC0000005 access violation after 2.1s
```
```powershell
agentprobe handles MyApp --interval 30s        # which handle type is growing
agentprobe dump MyApp --full -o .\dumps\       # open in WinDbg / Visual Studio / dotnet-dump
```

## Many PCs

- `agentprobe name -t LAB-PC07 gpu-rig` gives a PC a short name. It is remembered on your developer PC.
  A PC can also name itself: `agentprobe share --name gpu-rig`. `agentprobe share --minimized` sends its window
  to the taskbar once a developer PC is connected, so it does not lie over the app under test.
- `-t gpu-rig`, `-t a,b,c`, `-t "LAB-*"`, `-t all`. With several targets, identical results are grouped:
  ```
  == 47 targets (exit 0): LAB-PC01, LAB-PC02, ... +35 more
  10.0.26200.1742
  == 3 targets (exit 0): LAB-PC11, LAB-PC12, LAB-PC30
  10.0.19045.5011
  ```
- `agentprobe dashboard` opens a live web page for people:
  - **Screens**: a wall of live screen thumbnails, one tile per PC, with state, CPU and RAM. Tile size and refresh
    pace (5 s to 1 min, or paused) are adjustable. Only tiles that are on screen are refreshed, and each refresh is
    one small capture, so watching a hundred PCs does not slow them down.
  - **List**: a sortable, searchable table for fleets too large to eyeball.
  - **Detail panel** per PC: health summary, system facts, a larger live view of the screen, processes, the history of
    commands run there, and a **console** that runs any agentprobe command on that PC.
  - Light and dark theme, keyboard shortcuts (`/` search, `g` screens, `l` list, `t` theme, `Esc` close).

  The page is served only on `127.0.0.1` and guarded by a random token. Viewing a PC's screen from the dashboard is
  noted in that PC's activity log.
- `agentprobe list --all` includes PCs that went offline, with when they were last seen and what they were doing.

Double-clicking the exe asks which side this PC is: `1` shares it for testing, `2` makes it the developer PC and shows
the start screen. Enter takes what the PC was last time (a PC that has been a developer PC stays one; any other PC
is shared). `agentprobe share` and `agentprobe home` go there without the question.

The start screen is a short list of lines to click. Three of them copy what an agent needs: the prompt to paste
into a chat, and the `claude mcp add` / `codex mcp add` commands, with this exe's path already filled in. The others open the dashboard, list the connected PCs, share this PC, run what is left of the one-time setup (gone
once PATH and the firewall port are done) and, when there is one, install an update on this PC or on connected PCs. Click a line or press its number (lines highlight under the mouse);
the PCs that are connected are listed live. A command line stays at the bottom of the window: type `list`, `help` or `-t <name> triage` there instead
of opening another terminal. It adapts to the window size and works in Windows Terminal and in the classic console,
from cmd and from PowerShell. Piped (an agent calling `agentprobe home`), the same information comes as plain text.
Typing `share` there opens the sharing window for this PC.

Closing a start screen that was opened by a double-click also ends agentprobe's background process, unless a PC is
connected, another agentprobe command is in progress, or the dashboard page asked for something within the last 90
seconds; the next `agentprobe` command starts it again. From a terminal,
`agentprobe stop --if-idle` does the same and `agentprobe stop` always ends it.

## Updates

```powershell
agentprobe update --check        # is there a newer release?
agentprobe update                # install it on this PC
agentprobe -t LAB-PC01 update    # bring a connected PC to this PC's version
```

agentprobe is one exe, and updating it keeps it that way. The background process on the developer PC looks at this
repository's latest release twice a day (set `AGENTPROBE_NO_UPDATE_CHECK=1` to stop that; a tested PC never looks). When
there is a newer one, the start screen shows a line to click, the dashboard a button, and `agentprobe list` says so
in one line. Installing first checks the release's signature (below), downloads `agentprobe.exe`, refuses the file unless it is the
signed one and starts, moves the running exe aside (a running file cannot be overwritten, but it can be
renamed), puts the new one in its place and restarts the background process from it. What was moved aside is deleted
once nothing runs from it any more (at the latest when agentprobe is started the next time), so no second file stays
behind. An open dashboard page reloads itself as the new
version.

Connected PCs keep their sessions through this: they reconnect by themselves within seconds and commands running
there keep running. Only a command that is being waited for on the developer PC ends with "connection lost" and its
run number (`agentprobe result <n>` fetches the result), so while commands are running the update explains this,
ends with exit code 4 and waits for `--force`, or a second click.

A tested PC is updated from the developer PC, not from the internet: `agentprobe -t <name> update` sends this PC's
exe over the existing connection, and agentprobe restarts there from it in a new window, with the session, its
approval and its workspace carried over. Background jobs and commands that are running there are not carried over,
so that too asks for `--force` while there are any. Settings the session changed are put back and running captures
(`watch`, `trace`, `blackbox`) stop; the answer names them. A tested PC that still runs 0.1 has to get the new exe by hand
once.

Every release carries `update.json` (version, size and SHA-256 of the exe) and `update.json.sig`, its signature. The
public keys are built into agentprobe; the private key exists only in the release workflow. A release without a
signature, with one of another key, or whose exe is not exactly the signed one is not installed, so somebody who can
change the files of a release cannot put another program on your PCs. Versions up to 0.10 know only the checksum. `AGENTPROBE_UPDATE_URL`
points at a mirror of your own (https only); it has to carry the same signed files. An exe you build yourself updates
only if `signing/update-keys` held the keys when it was built.

## Reboots

```powershell
agentprobe reboot --wait --timeout 10m
```

The tested PC registers a **one-shot** autostart, reboots, and reconnects when the same user logs on again, without
asking a second time. No service is installed: a service would run in session 0 as SYSTEM, where GUI apps are
invisible and the user's profile is not loaded, which is the wrong place to reproduce a user's problem. The autostart
entry removes itself, and closing agentprobe's window before the reboot removes it too: the session then does not come back. Unattended PCs need Windows auto-logon. Background jobs do not survive the reboot; the session
workspace, the approval (for 24 hours) and the command history do, so `agentprobe history` still shows what ran before
the reboot and which command the reboot cut off. Settings this session changed (`crashdumps on`, `keep`, a firewall
rule) are put back before the reboot, and the answer names them: turn them on again afterwards if you still need them.

## Safety

agentprobe gives a remote machine command execution on a PC, so the design assumes it will be pointed at with suspicion:

- **Consent is local and explicit.** Someone at the tested PC must start the exe and approve one specific developer PC.
  The prompt says whose rights are being handed over (and says so loudly when it is administrator rights).
- **It is always visible.** While a developer PC is connected, a banner sits in the top-left corner of the screen:
  *Remote control active*. It cannot be switched off, locally or remotely. It is click-through and, from
  Windows 10 2004 on, excluded from screen capture (older versions show it in screenshots), so it does not disturb the app under test. agentprobe's window there says at its top who controls the
  PC and lists each command as it runs; a long one is one line ending in "…" until it is clicked, then it shows in full,
  a script included.
- **The person at the PC can say "not now".** Pressing the space bar in agentprobe's window there (or its *Pause* button)
  pauses remote commands until Enter is pressed: every new command is refused and tells the agent why, the session stays. agentprobe's input
  tools do not act on that window, and typing that is under way stops when it comes to the front.
- **Looking without touching.** `agentprobe share --read-only` shares a PC for diagnosis only: processes, logs, the
  screen and dumps can be read; running, clicking, sending files, `end --remove-exe` and every other change is refused and logged as
  refused. The window and the approval prompt say so, and only the person at that PC can lift it.
- **There is a record.** Every command that changes something, every file read or transferred, screenshot, clipboard
  read and input action is appended to `agentprobe-activity.log` next to the exe (in `%LOCALAPPDATA%\agentprobe\logs`
  when that folder cannot be written). Commands that only look (`ps`, `ls`, `reg`, `events`, ...) show in the window
  there while they run and are not written to the file. There is no remote command to edit or delete that file; `end --remove-exe`
  leaves it behind on purpose.
- **Keys, not passwords.** Each developer PC has a signing key (like an SSH host key). The tested PC pins the key it
  approved; another machine cannot take over the session or pose as that developer PC later. Traffic is encrypted
  with per-connection keys (ECDH P-256, AES-256-GCM).
- **A name you gave a PC stays with it.** The tested PC has a key too. Another PC that comes under the same name, or one cloned from the
  same disk image, gets a name of its own, and the developer PC is told, so a command never goes to the wrong PC by its name.
- **Nothing listens on the tested PC.** It only makes an outbound connection.
- **One developer PC at a time.** A tested PC is connected to exactly one developer PC, and only one agentprobe
  shares a PC at a time: a second copy refuses to start.
- **It cleans up.** `agentprobe end`, or closing the window, stops what was started, deletes the workspace and reverts
  the settings agentprobe itself changed. A workspace left by a session that was cut off (a crash, a power loss) is removed by a later start
  once nobody has used it for two days (two weeks when it holds files that could not be delivered or put back). What stays is the
  activity log and one small key file (`%LOCALAPPDATA%\agentprobe\target.key`, so that the PC is known the next time);
  `end --remove-exe` deletes the key file as well. Windows Firewall rules that Windows made for programs run from the
  workspace stay too; `end` names them, and `firewall cleanup` (administrator rights) removes them. `end` also names
  anything it could not put back.

What it does not protect against: the approved developer PC itself. Whoever controls that PC (and its agent) can do
anything the approving user could do on the tested PC. Approve only machines you trust, on networks you trust.
For unattended labs, `agentprobe share --trust 3F9A-21C4-88D0-B7E1` accepts exactly one developer key without a
prompt; `--yes` accepts the first one that answers and is only for isolated networks.

Unsigned executables that accept remote commands look like malware to antivirus heuristics. If you distribute a build
inside your organisation, sign it.

## 32-bit and 64-bit

`agentprobe.exe` is a 64-bit program and needs 64-bit Windows 10 or 11. It inspects 32-bit and 64-bit processes alike, except that
the .NET heap and .NET method names of a 32-bit process can only be read by a 32-bit tool. The same goes for the stack in a 32-bit program's crash dump.
For 32-bit apps: `deps` searches `SysWOW64` and reports x86/x64 mismatches, `exec --shell ps32` and `reg --view 32`
show what a 32-bit process sees, and `dump` notes the extra step WinDbg needs for a 32-bit process dumped by a 64-bit tool.

## Requirements and limits

- Windows 10 (1809 or later) or Windows 11, x64, on both PCs. No .NET runtime needed.
- Both PCs on the same network for automatic discovery; otherwise give the address. There is no relay server yet,
  so the tested PC must be able to reach the developer PC directly (LAN or VPN).
- Commands run with the rights of the user who started agentprobe on the tested PC. A few tools need
  administrator rights (`elevate` asks the person there for them): `wpr`, `crashdumps on` and `--no-autoreboot`,
  `trace` of files and registry, `firewall allow`/`block`/`cleanup`, `devices off`, `fps --presents` (or membership in
  Performance Log Users), `dbg --global`, memory page lists, other users' processes, a few event logs.
- The secure desktop (UAC prompts, the lock screen) cannot be captured or clicked.
- Language: the dashboard and everything a person reads on the tested PC (approval prompt, banner) come in English
  and Korean and follow the Windows display language; switch in the dashboard, or share with
  `agentprobe share --lang en|ko`.
  What a tool reports from the tested PC and the activity log are always English, so agents read the same text on
  every machine. What the command line says itself (`list`, `help`, guidance and errors) is Korean for a person at a
  console on a Korean Windows and English when the output is piped, as it is for an agent; an agent whose shell is
  a pseudo-terminal can set `AGENTPROBE_LANG=en`.
- Environment variables: `AGENTPROBE_TARGET` (default target), `AGENTPROBE_SYMBOLS` (folders with PDBs for `stacks`,
  separated by `;`), `AGENTPROBE_PORT` (instead of 48650; the same on both PCs), `AGENTPROBE_INSTANCE` (a second,
  separate agentprobe on one PC).
- Developed and tested on Windows 11. Version 0.x: the protocol may still change, so use the same version on both PCs
  (`agentprobe list` says when a connected PC runs another one, and `agentprobe -t <name> update` fixes that).

## Does it tell the truth?

A debugging tool that reports wrong numbers is worse than none, so the repository carries a verification script that
checks agentprobe against Windows itself and against scenarios with a known answer:

```powershell
.\tests\verify.ps1 -Session            # about 4 minutes; add -SkipInput on a PC someone is using
```

It compares process memory, handle and thread counts, system memory, ports and file hashes with what Windows reports;
searches a 70 MB log for a line at its very end; starts a process that leaks on purpose and checks that the leak is
flagged with the right rate, and only after two minutes of evidence; drives a test window through UI Automation and
real keyboard and mouse input; kills a process and checks its children survive; round-trips files and folders; cuts a
connection and recovers the result. Run it after any change, on the PCs you care about.

Some answers are inherently approximate and say so: function names in `stacks` come from export tables unless a PDB
is present (internal functions are shown as module+offset), a leak verdict is a statistical judgement, and `trace`
reports when the system dropped events under load. `stacks --symbols` names frames only from a PDB of the very build
the tested PC runs, and text read with `screenshot --text` is called a reading, not a fact.

## Build

```powershell
dotnet build                                            # .NET 10 SDK
dotnet publish src/AgentProbe -c Release -o publish     # one native exe (needs the VS "Desktop development with C++" workload)
```

`tools/make-icon.py` regenerates the icon.

Releases are built by GitHub Actions. Pushing a tag (`git tag v0.2.0; git push origin v0.2.0`), or running the
`build` workflow by hand with a version, builds the exe with that version, runs the verification script, and
publishes a release with `agentprobe.exe`, its SHA-256 checksum, and the signed description that updates are checked
with (`signing/`). A fork needs a key of its own: `signing/new-update-key.ps1`.

## License

[MIT](LICENSE). The dashboard embeds the [Pretendard](https://github.com/orioncactus/pretendard) typeface, which is
licensed under the SIL Open Font License 1.1 (`src/AgentProbe/Controller/fonts/OFL.txt`).
