# agentprobe: guide for AI agents

You are on the developer PC. `agentprobe` lets you run commands and diagnostics on another Windows PC (the *target*)
that a person has shared with this PC. The person there sees what you run; what changes something, reads a file, takes
a picture or sends input is also written to a log there. An app on the developer PC itself is tested the same way, with
`-t local` on every command and nothing to share (`agentprobe guide local`).

If `agentprobe` is not found, it is not on PATH yet: call the exe by its full path, or ask the user to run
`agentprobe.exe setup` once and open a new terminal.

This is the short guide. Topics to read when you need them are listed at the end (`agentprobe guide <topic>`).

## Rules of thumb

1. **Look before you run.** `agentprobe list` shows connected targets. For work of more than a few commands name
   the target from the start (`-t <name>`, or set `AGENTPROBE_TARGET=<name>`): another PC may connect while you work.
2. **Start with `agentprobe triage`** (add the app's name: `triage MyApp`). It tells you which tool to use next.
3. **Prefer a built-in tool over `exec`.** Built-ins answer in a few compact lines; a PowerShell pipeline that does the
   same costs several times more tokens and is easy to get subtly wrong.
4. **Every command is a turn, and every turn carries the whole conversation again.** So:
   - An action (`ui click`, `click`, `key`, `type`, `touch`) already says what it changed: the window or menu that
     opened with its text and buttons, the control that reads differently, the program ending. Do not follow it
     with `windows`, `ui` or `screenshot` to see its effect.
   - Say what you expect instead of looking: `expect --ui "#status" --has Saved` is one line, pass or fail.
   - A sequence you will repeat (push the build, start it, drive it, check it) goes in a file and runs as ONE
     command: `agentprobe run steps.txt` (see below).
   - A crash, or a window that stopped responding (with what its thread waits for), is added to the next
     command's answer by itself: no need to ask `crashes` or `windows` after every step. `follow <log> --grep ERROR`
     does the same for a log: its new matching lines come with the answers that follow.
5. **Filter on the target.** Use `--grep`, `--tail`, `--since`, `--top`, `--new` so only the relevant lines come back.
   Read a window again with `ui --diff` (only what changed), take a picture with `screenshot --diff` / `--control`.
6. **Do not poll.** `wait` blocks until something happens (also a control: `wait --ui "#status" --has Done`), and
   `watch` records trends while a test runs.
7. **Long output is cut for you** (head and tail, by lines and by characters) and saved to a local file whose path
   is printed. Search that file locally instead of re-running with `--full`. For a build or an installer use
   `exec --quiet-ok`: nothing but the last lines when it succeeds.
8. **After a dropped connection or a new session, run `agentprobe history`** to see how far the work got
   (`result <#>` returns an earlier output). Its OUT column is how much each command wrote: where your context went.
9. Leave the target as you found it. Things agentprobe itself changed are undone by `agentprobe end`; things you
   changed with `exec` are yours to undo.
10. **`paused by the person at the target` (exit 5) means stop.** Someone at that PC needs it. Nothing was run. Do not
    retry in a loop: tell the user, and go on when they say so. **Exit 6: the PC is shared read-only** (`list` says
    so): looking works, whatever would change the PC is refused. Do not look for a way around it; tell the user.

## Which tool for which question

| Question | Command |
|---|---|
| What is wrong right now? | `triage [app]` (with the app: its windows and what they say; always: does the PC reach its gateway, DNS and the internet) |
| What machine is this (OS build, runtimes, locale, GPU driver)? | `sys` |
| Which parts: board, memory modules, disks, VRAM (a part to replace)? | `sys --hw` |
| Why does it work on my PC but not there? | `compare <target> local` (add `--dir <app folder>`, `--reg <key>`; `--grep` keeps the matching differences) |
| Why does the app not start? | `triage <app>` (where it is installed), `start --exe <path>` or `start --lnk <shortcut>` (the exit code, named), `deps <exe>`, `deps <exe> --run` (.NET host), then `stat <exe>`, `crashes`, `events` |
| Is it running? How big? | `ps <name>`, `proc <name>` |
| What is in that folder, that registry key? Does the service run? | `ls <folder> --sort time`, `reg <key>` (`--view 32` for a 32-bit app), `svc <name>` |
| Did it restart after its own update? | `wait --restart <name> --timeout 5m` (the same program only, not its setup; says when the old one ended, with its exit code, and the new pid) |
| What is using the CPU? The GPU? Which thread? | `top` (`--gpu`), `threads <pid>` (`--grep <name>`, `--by-name`) |
| Is it frozen? Where is it stuck? | `windows` (NOT RESPONDING), `stacks <pid>` (what each thread waits for and who holds it; `! DEADLOCK`; .NET frames), then `dump <pid>` |
| It hangs sometimes, when nobody looks? | `hangs on MyApp` (stacks and a dump, taken while it hangs; not for a UI thread that waits in a .NET lock or Task: `stacks`), `hangs show 1` |
| What happened just before it went wrong? | `blackbox on MyApp` (keeps the last 10 minutes; a crash or a hang saves them), `blackbox --at "14:32"`, `blackbox show 1` (`--at` there too) |
| Does it make a sound? Does the picture stutter? | `audio MyApp --for 5s` (level, every break), `fps --window MyApp` (new pictures a second, every standstill), `fps --presents MyApp` (does the program itself draw evenly?) |
| The person there can show how it happens | `learn on MyApp`, they do it, `learn off > steps.txt`, `run steps.txt --repeat 50` |
| Somebody else has to look at it, or later | `bundle MyApp --logs <folder> --since 2h` (specs, crashes, logs, dumps, stacks, screens in one zip) |
| It needs administrator rights | `elevate --why "..."` (the person there is asked; the session goes on elevated) |
| Which files did that write? | `changes on "%LOCALAPPDATA%\MyApp"`, do it, `changes` |
| Which function and line of MY code is that? | `stacks <pid> --symbols <your build output folder>` (native code: names and lines from the PDBs on this PC; nothing is pushed. .NET methods come by name, without a line); inside Windows' own files: `--ms-symbols` |
| .NET: starved thread pool, too much garbage collection, exceptions all the time? | `counters <name> --for 5s` (.NET Core 3 and later; what the process reports itself) |
| Which function uses the processor? | `stacks <pid> --sample 10s` (share of each function; .NET and native, no administrator rights) |
| Is it leaking memory / handles / GDI objects? | `watch start <name>` ... run scenario for 2+ minutes ... `watch`; `handles <pid> --names --interval 30s` (which file, key or object); `handles <pid> --gdi` (which GDI kind); `vmmap <pid> --interval 30s` |
| Is a driver leaking kernel memory? | `mem --pool --interval 60s` (the tag that grows, and the driver file it is in) |
| .NET app: how many objects of a type are alive, and what holds them? | `heap <name> --windows`, `heap <name> --live --type "A,B"`, `heap <name> --why <Type>`, `heap <name> --show <Type> --fields a,b` |
| It grows: objects of which type? | `heap <name> --save a`, do the thing 20 times, `heap <name> --diff a` (the type that has 20 more), then `--why <Type>` |
| Which file or registry access fails? | `trace start <name>` ... reproduce ... `trace` (needs an elevated target) |
| Nothing happens and nothing is logged (an exception the app swallows)? | `trace start <name> --exceptions --stacks` ... reproduce ... `trace` (every .NET exception thrown, caught or not, and the method that threw it; .NET Core 3 and later also without administrator rights) |
| Did it crash? Why? | `crashes`, then `crashes --why [app]` (reads the dump: the exception, its thread and stack, the .NET exception; says first when a newer crash or hang left no dump); `events --level error`, `watch` (exit codes), `crashdumps on` before reproducing |
| Did the PC itself crash, reset or lose power ("a blue screen sometimes")? | `crashes --system`, `boots`, `events --around unexpected --all-logs` (see `guide system`) |
| Which driver, which device? Is the card there, at what PCIe link? Too hot? | `drivers`, `devices --grep <VEN_xxxx\|name> --long`, `devices --pcie` (which slot or root port each card is on), `sensors`; what WAS plugged in: `devices --history --grep <name>` |
| What does the app log? | `read <file> --new` / `--grep` / `--between 12:02 12:05`, `follow <file> --grep ERROR` (new lines come with your next answers), `dbg` (OutputDebugString), `logs <job>` |
| Which DLL version did it load, from where? What did another product put into it? | `modules <pid> --grep <name>`; `triage <app>` (its `foreign` line: DLLs from outside the app's folder, Windows and .NET) |
| It breaks in one process and not in another (the person's copy and mine, before and after)? | `modules <pid> --diff <other pid>` (the DLLs only one has, and those that are another file in each) |
| Which server, path or setting is it really using? | `proc <pid> --env --grep <name>`, `vmmap <pid> --strings 'https?://\S+'`, `net --name <app>` (with host names) |
| Works as admin only? Settings not saved? | `proc <name>` (elevated, UAC virtualization), `trace start <name>` (ACCESS DENIED) |
| It breaks for the person, not in the copy I started? | `list` says `admin`? Then what you start is elevated, and other products' overlays and hooks stay out of it: `start --unelevated --exe <path>` starts it their way |
| Can this installed build write that log line? | `stat <exe or dll> --strings <regex>` |
| Who holds this file open? "Already running"? | `locks <file>`, `locks --object Local\MyApp.SingleInstance` |
| Does the service answer, and what does it say? | `http localhost:8080/health` (status, time, body, also of a 500; `--json`), `wait --http <url> --says Healthy` |
| Can it reach the server? Who listens on the port? | `net check host:port`, `net --listen`, `net --name <app>`; `trace start <app>` (failed DNS lookups and connects; needs an elevated target unless Windows lets the account trace) |
| What does the app do when its server hangs, its device is unplugged, the disk is full, the line is slow, the file is in use, on a weak PC or a small screen? | `freeze`, `devices off`, `fill`, `limit`, `hold`, `firewall block`, `display set`: each is put back by itself (`guide conditions`) |
| How long does it take to start? | `start --measure --exe <path>` (first window, ready for input, CPU settled) |
| The test changes the app's settings? | `keep "%APPDATA%\MyApp" "HKCU\Software\MyApp"` first: put back at `end`, or with `keep --restore` |
| What did the installer / update change? | `envsnap --save before` ... `envsnap --diff before` (`--dir`, `--reg`) |
| What is in this window? Press a button, fill a field | `ui <window>` (controls as text with their state), `ui click <name>`, `ui set <name> <text>`, `ui get <name>`, `ui rclick` / `dblclick` |
| Did that have the effect I expect? | it is in the action's own answer; later: `expect --ui <name> --has <regex>`, `wait --ui ...`, `ui <window> --diff` |
| Does it work by touch? | `touch tap <x> <y>`, `touch dtap`, `touch hold`, `touch drag`, `ui tap <name>`, `ui dtap <name>` |
| What does the screen show? Is a menu open? | `windows` first (cheap; an open menu is a `popup` line), `ui` for the controls; pixels only when you must judge how something looks: `screenshot --control <name>`, `--window <title> --scale 0.5`, `--diff` |
| Is it black / is the video moving? | `screenshot --window <title> --stats` (numbers, no image), twice with `--diff --stats` |
| Is a monitor connected? Why is the screen black or not captured? | `display` (the monitor behind each display, NO MONITOR, does capture get frames, full screen in front) |
| Does it still look as it should? | `expect --looks-like baseline.png --window <title>` (one line; `--update` writes the baseline) |
| What happened on the screen meanwhile (a dialog that flashed)? | `record start --window <title>` ... act ... `record stop` (a timeline; pictures only of the changes) |
| Text that `ui` cannot read (a game, a video overlay)? | `screenshot --window <title> --text` (Windows' text recognition: a reading, not a fact) |
| What is on the clipboard? Did Copy work? | `clip`, `clip set <text>` |
| What did I do, as a repeatable test or for a person to read? | `history --as-steps > steps.txt` (for `run`), `report -o report.html` |
| Where is the time going (deep)? | `wpr start cpu file` ... `wpr stop` (needs an elevated target) |

## Running things

```
agentprobe exec 'Get-ChildItem C:\App | Select-Object -First 5'     # PowerShell; exit code is the remote exit code
agentprobe exec --shell cmd 'dir /b C:\App'
agentprobe exec --timeout 10m -f .\repro.ps1 -Port 8080              # send a local script and run it
agentprobe exec --quiet-ok --timeout 20m 'msbuild App.sln'           # success: its last 5 lines; failure: the output
agentprobe start --name app --exe 'C:\App\MyApp.exe' --verbose      # an app with a window: the job IS the app
agentprobe start --replace MyApp.exe --exe app\MyApp.exe             # close the running one, start the build under test
agentprobe logs app            # only output that is new since the last call
agentprobe wait --window "MyApp" --timeout 30s
agentprobe close app           # as its X button does: it saves its settings; says what it asks, if it asks
agentprobe kill app            # by force
```

- agentprobe's own options go BEFORE the command (`exec --timeout 5m '<command>'`). Quote the command with single
  quotes. When it holds double quotes too, pipe it in as a script: `@'<newline>...<newline>'@ | agentprobe exec -f -`
  (`start -f -` for a job). Windows PowerShell 5.1 drops double quotes inside a single-quoted argument; agentprobe
  sees that and refuses the command (exit 2), whichever it is, instead of running it without them.
- An option a command does not take is refused (exit 2) with the ones it takes, never ignored, and so is one given twice
  and a value that is missing, or not a number or a length of time where one is wanted: `agentprobe help <command>` explains the options.
- A pattern (regex) gets 3 s on one text: one like `(a+)+$` that takes longer ends the command and says so.
- Notes agentprobe adds to an answer (a crash, a followed log, a window that hangs, a system dialog) come on stdout,
  in [brackets] after the output; stderr carries errors and warnings. Windows PowerShell 5.1 turns each stderr line into an error record
  (`agentprobe.exe : ...`, `NativeCommandError`): the text after `agentprobe.exe :` is the message.
- Start a GUI app with `start --exe`, not as a command. stdin is closed: pass `-Force`/`-Confirm:$false`/`/quiet`.
- The default folder is the session workspace: `agentprobe push .\bin\Release build` puts a folder there. It is
  deleted at `end`. A new file has the permissions of the folder it is pushed into, a replaced one keeps its own. One file pushed to a name without an extension goes into a folder of that name
  (`push .\pub\Probe.exe probe` gives `probe\Probe.exe`); the answer says where it went. A pushed `.ps1` that is
  UTF-8 with non-ASCII text and no byte-order mark gets one (Windows PowerShell 5.1 reads it wrongly without), and
  the answer says so. Rights are those of whoever started agentprobe on the target; only the person there can raise them (`elevate` asks).
- `pull <remote> [local]` works like `copy`: a file of that name on this PC is replaced, a folder is merged into the
  one that is there. Give another local name to keep what you have.
- Lengths of time are written 30s, 10m, 2h, 6h30m or 7d.

## A test as one command

```
# steps.txt: what you would type after `agentprobe`, one per line
push .\bin\Release app
start --replace MyApp.exe --exe app\MyApp.exe
wait --window "MyApp" --timeout 30s
ui click "Open" --window MyApp
ui set "#fileName" "report.txt" --window MyApp
key enter
expect --ui "#status" --has Loaded --in MyApp
show ui get "#result" --window MyApp
```

`agentprobe run steps.txt` answers `ok: 8 steps in 9.4s` after the output of the `show` step. When a step fails
it stops there and prints that step's output, the target's `windows` and the path of a screenshot. Fix, run it
again: one turn each time instead of eight. `try` in front of a step lets it fail; `sleep 500ms` pauses.
For a bug that comes now and then: `run steps.txt --repeat 200` (or `--for 2h`) stops at the first round that fails,
with the evidence of that moment; `--keep-going` counts how often; `--watch MyApp` adds whether it leaks.
`--on LAB-PC01,LAB-PC02` runs it on several PCs at once and puts their answers side by side.
In a step a quote inside quotes is doubled (`'it''s'`). `agentprobe run --help` has the rest.

## Exit codes

The remote command's own exit code for `exec`; `0` success; `1` a tool's "no" (`expect` failed); `2` wrong
usage, or it could not be done (no such window, no rights: the text says which); `3` no such target, or several and
none named; `4` held back because something is running, or `update` would put an older version there (`update`, `elevate`:
`--force`); `5` paused, or `elevate`
refused, by the person at the target (ask the user); `6` refused: the PC is shared read-only; `7` `http` got no answer; `75` connection
lost (the command may still be running: see `history`; `exec --reattach 5m` waits for it instead); `124` timeout; `130` cancelled. Crash codes are decoded,
e.g. `0xC0000005 access violation`, `0xC0000135 DLL not found`, `0xE0434352 .NET exception`; `0x80008081` to
`0x800080A7` come from the .NET host (`deps <exe>` says why). Several PCs (`-t a,b`): the highest of their codes, so `0` means all of them.

Full option lists: `agentprobe help <command>`.

<!-- topic: ui | driving the UI by name, coordinates and touch; what a screenshot shows and what it does not -->
## Driving the UI

Prefer names over pixels. `ui "<window title>"` lists the controls; `ui click "Save"`,
`ui set "#fileName" "report.txt"` and `ui get "#status"` act on them, and keep working when the layout or DPI changes.
`ui` prints each control's state as the control reports it: `(selected)` on the current tab or list item,
`(checked)`/`(unchecked)`, `(expanded)`/`(collapsed)`, and `(maximized)`/`(minimized)`/`(normal)` on the window's
line, which also has the window's position and size; a list says `(scroll v=52.8%)`, a slider `=0.739 (0..1)`.
`ui --grep` searches the whole tree. When several controls have the same name the first is taken and the answer says
so: `--nth 2` picks (the text inside a button or list item that is its own label is not counted, nor are controls
scrolled out of sight while one of that name is in sight). One control per command: a name of several words goes in
quotes. A control with neither name nor id is named by its kind and number (`Edit:1` is the first edit
field `ui` lists, `Button:2` the second button) or by where it is (`ui get '@512,294'`, the innermost control at
that point). `ui get` gives a control's name and value as long as they are; a listing cuts long ones with `…` and
its first line says so; `--grep`, `--diff` and `expect --has` go by the whole text all the same.

A window is named by its title or part of it, or by its handle (`0x403A6`). Many dialogs, login and splash screens
of WPF apps have no title: `windows` lists such a window by its class in brackets
(`[HwndWrapper[MyApp;;5f1c…]]`), and `ui`, `screenshot --window` and `focus` find it by that class, pasted as it is
or by part of it. When several windows fit the name (a dialog titled "Settings" and the Windows Settings app), the one
in front is taken, else one of the program in front, else one on the screen, and the answer names the others: give
the handle (0x...) for another.

What `ui` leaves out, to keep it short:
- positions. `ui --pos` adds each control's center as `@x,y` (screen coordinates); `ui get <name>` always has it,
  and so does a control that has neither name nor id. You need them only for `click`, `touch`, `drag`, `scroll`.
- a long run of list, tree or grid items: the first 8 and any selected one are listed, with a line that says how
  many are not. `--items` lists them all, `--grep` finds one.
- the text inside a button, menu item or list item that only repeats its name (`--all` has it).
- what did not change: `ui <window> --diff` prints only the controls that appeared, went or read differently since
  your last `ui` of that window. (With the same `--depth`, `--max`, `--all` and `--items` as that one: otherwise the
  whole window is listed.)

Every action answers with what it did and what changed in the moment after (about a second):

```
invoked Button "Delete"
changed within 0.6s:
  + window "Confirm" (MyApp.exe pid 4120) opened, 420x180
      Text "Delete 3 files?"
      Button "Yes"
      Button "No"
  ~ window "MyApp" (MyApp.exe pid 4120) is now disabled: it takes no input, usually because a dialog that belongs to it is open
```

`~` reads differently (with what it read before), `+` appeared, `-` went. A window that opens is read as soon as it
is seen, so a toast of that program that is gone again within the look is still reported with what it said
("opened, and closed again within this look"). `no change seen within 0.5s` is an answer too: the click did nothing visible in that time. What happens later is for `wait --ui` / `expect`; `--no-watch`
leaves the look out (a quick series of keys).

`ui click` uses the control's own action where there is one and the mouse otherwise; a button that can only be
toggled (a WPF ToggleButton) and a radio button are clicked with the mouse, because their own action would set them
without running the app's click handler or command (a setting that looks chosen and is not saved), and `--mouse`
forces the mouse for any control. What needs the mouse or a finger and is scrolled out of sight (an item above the
top of a drop-down list) is scrolled into view first, by the control or its list item where they offer that, else by
paging its list, and the answer says so ("it was scrolled into view first"). `ui set` reads the value back: it fails when
the control kept its old value, and for a combo box it writes into the edit field inside.

Fall back to `screenshot` then `click <x> <y>` (coordinates of that image; `--hover` only moves the pointer, for
tooltips and hover states). That is your own latest screenshot: another agent's, told by the program it runs in, does
not change it. (Subagents inside one program are not told apart: let only one of them click by coordinates, or use
`ui` and `--screen`.) The `@x,y` that `ui --pos` prints are SCREEN coordinates, not screenshot pixels: pass
them as `click @x,y`, never as two plain numbers after a scaled screenshot (a point outside the desktop is refused).
Positions and sizes from `windows` and `ui` are screen pixels too. When a display is not at 100%, `windows` says the
scale in its first line: an app's own sizes (its code, settings or log) are then usually smaller by that scale, and a
window marked `scaled` is one that Windows enlarges as a picture because its program does not scale itself.
`type <text>` types literally, apart from `--no-watch` and agentprobe's own `-t`, `-o`, `--full` (`type -- <text>` types even that; use `key enter` /
`key tab` for those keys). A word by which other commands pick a window (`--window`, `--pid`) is refused before
anything is typed: `type` goes to the window in front. `key ctrl+s` presses keys (the plus key is `plus`: `key ctrl+plus`); `focus <title>` brings the
window forward when a control has no name to act on. Prefer `windows` and `wait --window` over screenshots when you only need to know that
something appeared.

A click goes to whatever window is in front at that point, which need not be the one you read the coordinates
from: agentprobe's own window on the target often lies over the app. `click` and `touch` say which window got the
input, and with `--window <title>` refuse when another window is in front (`--raise` brings the named one forward
first; `focus <title>` does the same on its own). `ui rclick`, `ui dblclick` and `ui tap` check this by themselves.
No input tool acts on agentprobe's own window: a click, touch, drag or scroll at a point on it is refused, and so are
`type` and `key` while it is the foreground window. The answer says so; `focus` the app and repeat. Input to a window
of an elevated program is refused when agentprobe is not elevated (Windows would drop it without an error):
`elevate` first. `focus` exits 1 when Windows did not bring the window to the front. A bug that only
shows with a finger needs `touch`, not `click`: the mouse does not reproduce it. Many touch apps start to drag an
item (reorder a list, tear off a tab) only after the finger rests a moment, and scroll when it moves at once:
`touch drag x1 y1 x2 y2 --hold 600ms` rests that long before it moves. `windows --hwnd <title>` gives a
window's handle for a script that needs one.

A window that `windows` marks `not shown` exists but is not on the screen (a Store app Windows keeps in the
background, another virtual desktop): nobody sees it, and `wait --window` does not count it.

A window that `windows` marks `disabled` takes no mouse or keyboard input: a dialog that belongs to it is open
(its own, or one of Windows). `click` on such a window says so instead of silently doing nothing. Close the
dialog first; `ui click` goes through UI Automation instead of the mouse where the control allows it, and may
still work.

### Screenshots

An image costs by its pixels, not by its file size: ask for the part you need.
`screenshot --control <name>` is one control, `--region X,Y,W,H` a rectangle of the screen, `--window <title>` one
window, `--scale 0.5` half the size. `screenshot --diff` gives only the part that changed since your previous
screenshot of the same area, and one line of text with no image when nothing changed. `screenshot --stats` gives
numbers instead of a picture (average color, share near black and near white), which is enough for "is the window
black?"; with `--diff` also how many pixels changed. A screenshot is saved in the developer PC's temp folder unless
`-o` names a place; its path is printed.

`screenshot` without `--window` is the screen as it is: whatever lies in front is in the picture, agentprobe's own
window included (`share --minimized` on the target keeps that one out of the way). `screenshot --window <title>`
asks the window to draw itself, with the dialogs and message boxes it owns, so it comes out whole even when it is
covered; the answer says when it is covered on the screen, because a click there would go to what is in front.
`windows` marks a window that is mostly behind others as `covered`.

A screenshot is not always what the person at the PC sees. A window can keep itself out of screen captures
(players of protected video, password managers, meeting apps): `windows` marks it `no-capture`, and `screenshot`
names every such window in the area it captured and says whether it came out black or was left out. `ui` reads
those windows all the same. agentprobe's own "remote control" banner on the target is left out of screenshots too.

The answer says how the picture was made: "a GDI copy of the screen", or "the window drew itself (PrintWindow)".
A window that does not answer (hung, or its program is suspended) is cut out of the screen, and the answer says so.
A full-screen game can bypass the desktop composer, and a GDI copy then shows it black or stale: `windows` marks
such a window `fullscreen` (`exclusive` when Windows reports exclusive Direct3D full screen), and a mostly black
picture says when a full-screen window or a missing monitor may be the reason. A black picture is then not proof
that the app draws black. `display` answers the questions behind it in one command: which monitor is behind each
display and how it is connected, NO MONITOR when there is none at all (a headless PC with a simulated display), the
monitors Windows remembers that are not connected now (a dummy plug, a capture dongle), whether desktop duplication,
which screen sharing and recording tools use, gets frames ("opens but gave NO FRAME" is typical of a PC without a
monitor), and whether the window in front is full screen.

<!-- topic: exec | running commands, scripts and apps on the target: quoting, jobs, swapping a build, what goes wrong -->
## Running things, in detail

```
agentprobe exec --shell ps32 '...'                                   # 32-bit PowerShell (what a 32-bit app sees)
agentprobe exec --timeout 10m -f .\repro.ps1 -Port 8080 -Fast       # what follows the file name goes to its param() block
agentprobe start --name build 'msbuild App.sln'                      # background job (a command); survives disconnects
agentprobe start --name app --exe 'C:\App\MyApp.exe' --verbose -x 1  # what follows the path goes to the APP
agentprobe start --env COREHOST_TRACE=1 --cwd 'C:\Temp' --exe 'C:\App\MyApp.exe'   # options go BEFORE --exe
agentprobe start --lnk 'C:\Users\Public\Desktop\My App.lnk'         # as the person at the PC starts it
agentprobe start --unelevated --exe 'C:\App\MyApp.exe'                # with their rights, from an elevated agentprobe
agentprobe wait --idle MyApp --below 25                              # "finished starting" for an app that never idles (3 s are judged as one)
agentprobe wait --exit MyApp                                         # the exact name, as for --start and --restart; what is only like it is named
```

- agentprobe's own options go BEFORE the command (`exec --full '<command>'`, `exec --timeout 5m '<command>'`):
  after it they would be sent to the target as part of the command, so that form is refused.
- Quote the command with single quotes so your local shell leaves `$` and `|` alone. When the command itself
  needs both kinds of quotes, or holds C# for `Add-Type`, do not fight the quoting: send it as a script, from a
  file (`exec -f run.ps1`) or piped in (`@'<newline>...<newline>'@ | agentprobe exec -f -`). `start -f` does the
  same for a background job (`start --name tests -f .\run-tests.ps1 -Filter 'A&B'`). `--shell cmd` takes one line as
  a command (cmd runs only the first of several, so more are refused): several go as a batch file with `-f`.
- Windows PowerShell 5.1 passes a single-quoted argument that contains double quotes to a program without them
  (`'Get-ChildItem "C:\My App"'` arrives as `Get-ChildItem C:\My App`; PowerShell 7.3 and later do not do this).
  agentprobe sees it in its own command line and refuses the command (exit 2, nothing run) instead of sending it
  without them; so for every command (`--grep '"level":"error"'`), where `\"` keeps them: `'\"level\":\"error\"'`. Piping a script in Windows PowerShell 5.1 sends `$OutputEncoding`, which is ASCII there: a script
  with Korean or other non-ASCII text arrives with `?` in their place. Set
  `$OutputEncoding = [Text.UTF8Encoding]::new($false)` first, or save the script as UTF-8 and use `-f <file>`.
- Save a script you send with `-f` as UTF-8. On the target it is stored with a byte-order mark, so Windows PowerShell
  reads Korean or other non-ASCII text in it correctly (run directly from a BOM-less file it would not).
- Start a GUI app with `start --exe`, not as a command: a shell does not wait for a windowed program, so that job
  would end at once while the app runs on untracked. With `--exe` the job has the app's pid and its exit code
  (crash codes and .NET host errors are named), and `kill <job>` / `wait --job <job>` act on the app. The answer
  gives the folder it started in (`cwd=`, by default the exe's own folder, as a double-click does): an app can
  start from one folder and fail from another. An app that is gone within moments is reported with its exit code.
- An agentprobe that runs as administrator on the target (`list` says `admin`) starts programs as administrator
  too, and that is not the environment the person runs them in. What other products put into every ordinary
  process (a game overlay, the hook of a sound or input tool, some security software) cannot get into an elevated
  one; drag and drop from Explorer does not reach it; it sees other mapped drives. A fault that needs one of
  those shows in the person's copy and never in yours. `start --unelevated --exe <path>` (or `--lnk`) starts the
  program with the rights of the desktop shell, as the Start menu does, and says which rights it got; it gets that
  person's environment, with `--env` on top, and what it writes is not captured. To see what differs between two copies: `modules <pid> --diff <other pid>` lists the
  DLLs only one of them has. `triage <app>` names the DLLs in the app's process that come from outside its own
  folder, Windows and .NET (its `foreign` line): a lead, not a verdict, as a plug-in of the app looks the same.
- A .NET app that shows no window and writes no log may have failed in its host, before any of its own code ran
  (`crashes` then often says "its .NET host could not start it", but some of these failures leave no event): `deps <exe>` checks what the host needs (the app's DLL, `.runtimeconfig.json`,
  `.deps.json` and the files it lists, the runtime), and `deps <exe> --run` starts it once with the host's
  tracing on and says which mode the host took, what it wrote and the exit code. No administrator rights needed.
  An app packed into one file is checked for its runtime too; where its configuration cannot be read, the `ok` line says so.
- `deps` takes DLLs as Windows 11 does: one for the other bitness is passed over when one that fits comes later in the
  search (a `passed over:` line), and is WRONG ARCH only when none does.
- Swapping the installed app for a build under test: `start --replace MyApp.exe --exe <new build>` closes the
  running one by closing its windows, waits for it to end, then starts the other. Where Program Files cannot be
  written (a target without administrator rights), copy the installed folder into the workspace on the target and
  push only what changed over it: `exec 'Copy-Item -Recurse "C:\Program Files\MyApp" app'`, then
  `push .\fixed app` (a push into an existing folder merges), then `start --exe app\MyApp.exe`.
- The script files `exec -f` runs from are removed from the workspace when the command has ended.
- A command that takes minutes can outlive the connection (a VPN that changes the address, a network blip): it goes
  on there, and `exec` ends with exit 75. `exec --reattach 5m` waits that long for the target to connect again and
  for the command to end, and then answers with the rest of its output and its exit code: no `list`, `history` and
  `result` afterwards. If agentprobe was started anew there, the output is lost with the old session and that is said. `result <#> --wait 5m` does the same for a run that is already cut off (exit 124: it still runs).
- `close <app>` ends an app as its X button does, so it can save its settings, and waits for it: the answer gives
  its exit code, or what keeps it from ending (the question it asks, with its text and buttons; a window it hid
  while it runs on). An app whose window is disabled under a dialog is not asked at all: answer the dialog first.
  `close --window <title>` closes one window, and is the way for a Store app (Calculator), whose window belongs to a
  process of Windows.
  `kill` ends a program by force, without either.
- `program | Select-Object -First 15` as the last command of a script: Select-Object stops the program once it has
  its 15 lines, and PowerShell reports -1 for a program it stopped. With that many lines out, `exec` answers exit 0
  and says so; with fewer the program ended by itself, and its -1 stays.
- A test window that a script opens from a process started hidden (`Start-Process -WindowStyle Hidden`) stays
  hidden: Windows applies "hidden" to the first window that process shows. Start the helper with `start --exe`, or
  call `Show()` on the window a second time.
- `start --exe` of a program that only hands over (notepad.exe and calc.exe of Windows 11 start the Store app) ends at
  once with exit 0; the answer names the window that opened since. Read its title before typing into it: Notepad
  opens the files it had open last time, not an empty page.
- In Git Bash a word beginning with / is turned into a Windows path before agentprobe sees it (`/c` arrives as
  `C:/`): write `//c`, or set `MSYS_NO_PATHCONV=1`.
- A job that ends within moments of `start` answers with the last lines it wrote (a script that does not parse
  says why right there). Windows PowerShell writes its error records as CLIXML when its output is redirected:
  `logs` gives them as the messages a person would read.
- `wait --exit <name>` waits for the processes of that name that run when the wait begins; one that starts
  meanwhile (an app that restarts itself after an update) is named in the answer, not waited for. A program that
  does not end in time is often waiting at a dialog: the timeout answer names it with its text.
- `wait --window <title>` succeeds once the window is there, and adds when it is disabled under a dialog of its
  program (an update notice, a sign-in) or another window of the program is in front, with what that one says.
  `wait --restart <name>` waits for both: the old ones ended and a new one of the same program running (a file of
  the same name: the app's setup program, MyApp_Setup.exe, is not it; one from another folder is, and the answer
  says which folder).
- An app that a script launches with `exec` keeps writing into that command's output for as long as it runs. `exec`
  stops listening when the script itself has ended and says so; start the app with `start --exe` to get its output
  apart (`logs <job>`).
- stdin is closed: anything that prompts fails immediately instead of hanging. Pass `-Force`/`-Confirm:$false`/`/quiet`.
- Commands run as the logged-on user **in their desktop session**: a GUI app you start is visible there.
- Rights are those of whoever started agentprobe on the target (`list` shows `user` or `admin`). If a tool needs an
  elevated target, `elevate --why "..."` asks the person there; it works only when their account is an administrator.
  Otherwise ask the user to restart agentprobe there with *Run as administrator*.
- `exec` has no time limit unless you give `--timeout` (up to 24 days); when it passes, the command and everything it
  started are killed (exit 124), as `kill <job>` does with a job. What could not be ended is named.
- `logs` shows a line that has no line break yet (a prompt, "Listening on 5000") as `[a line that has not ended yet: ...]`.
  Of jobs that ended, the last 10 keep their output (4 MB each), older ones its last 64K characters; `logs` says so.
- Output: a line that comes several times in a row is printed once with its count; `read` (log lines), `logs` and
  `dbg` print lines that differ only in their numbers as the first one plus how many followed and the last one
  (`--no-fold` prints them all). The same PowerShell error from the same place of a script (a loop in which one
  step fails) is printed once with how many more came and the last one's message (`exec --no-fold` prints each).

<!-- topic: firewall | Windows Firewall and other system prompts (UAC, credentials, SmartScreen) that block a test -->
## System prompts and the firewall

A program that opens a network port from a new path (anything you `push` and run) makes Windows Firewall ask
the person at the target to allow it. On an elevated target run `firewall allow <exe>` BEFORE starting it: that is
the prompt's "Allow" as a rule for this session, and the prompt never appears. If one is already up,
`firewall dismiss <pid>` closes it like "Cancel" (its buttons cannot be pressed remotely); the pid is the
PROMPT's (the warning line gives the exact command), and `firewall dismiss` alone closes every such prompt.
Where the target is not elevated, `firewall allow` is not possible and the prompt comes back at every start:
`firewall dismiss --auto` closes every such prompt for the rest of the session (also the ones a script causes),
`start --dismiss-firewall --exe <app>` does it for one start. A closed prompt allows nothing, and Windows may keep
block rules for that program's path: `firewall leftovers` lists them, `end` says how many stay, and removing them
takes an elevated target (`firewall cleanup`).

`windows`, `triage` and the end of `exec`/`start` output report such a SYSTEM PROMPT with its title (also UAC,
credentials, SmartScreen, a packaged app's file picker); you cannot answer it remotely, so tell the user. This is
found by the system process that shows the dialog, as Windows 11 does it: on a Windows that shows the firewall
question another way it is not reported, so a silent stall after starting a server still deserves a `screenshot`.
Connections to 127.0.0.1 work without an answer; once answered, the rule stays for that path. While such a prompt
is up, the program it is about may not react to mouse input or to requests to close its windows (seen with the
firewall prompt; `ui click` still worked), so answer or dismiss it before concluding that the app is broken.

<!-- topic: conditions | making the PC misbehave for a test: no device, a slow line, a full disk, a hung server, a small screen -->

# Conditions for a test

Each of these is put back after its `--for`, with its `--off` (`reset`, `on`), and at the end of the session.

| The app meets | Command |
|---|---|
| a server or helper that hangs | `freeze <pid> --for 30s` (it answers nothing; what does the other side do?) |
| a weak PC, too little memory | `limit <pid> --cores 1 --priority below --memory 300MB` |
| a slow line | `limit <pid> --upload 100KB`, set BEFORE it connects: connections that are open already are not slowed. Only what it sends; Windows cannot slow what a program receives |
| no network | `firewall block <exe>`, `firewall unblock <exe>` (administrator rights) |
| a full disk | `fill D: --leave 10MB --for 2m` (reserves the space, writes nothing). Better a drive only the app uses: on the one Windows runs from everything meets the full disk, so at least 200MB stay free there |
| a file in use | `hold <file> --for 30s` (others get a sharing violation; `--allow-read`) |
| a device that is unplugged | `devices off "USB Capture" --for 10s` (administrator rights). It is Device Manager's "Disable": programs are asked first, and one that does not let go of the device prevents it |
| a small or scaled screen | `display set --resolution 1366x768 --for 1m`, `display set --scale 150 --for 1m`, then `screenshot`; `display modes` lists what there is |

If agentprobe itself is killed meanwhile, nothing puts a frozen or limited program back: end it and start it again.

They go well with `run --repeat`: the condition, the action and `expect` in one steps file. Look at the app while the
condition lasts (`expect --ui`, `windows`), and once more after it: does it recover by itself?

<!-- topic: system | the PC as a whole: blue screens, resets and power loss, drivers and devices, temperatures -->
## Blue screens, resets, drivers and devices

"It shows a blue screen sometimes" is often not a bugcheck: a PC that resets or loses power several times in a row
starts Windows' Automatic Repair, whose screen is blue too. Find out what the log says before guessing:

```
agentprobe crashes --system --since 60d     # unexpected ends, bugchecks, dumps, could a dump be written, WHEA, Startup Repair
agentprobe boots --since 60d --logs 'C:\App\Logs'   # each start: how long it ran, how it ended; the app's last log line
agentprobe events --around unexpected --since 60d --all-logs   # every log, just before each unexpected end
agentprobe drivers                          # kernel drivers that are not from Microsoft: version, company, dates
agentprobe devices --grep VEN_10EE --long   # that card: problem code, location, PCIe link, arrivals and removals, PnP events
agentprobe devices --history --class Monitor   # also what is NOT plugged in now: when each last arrived and was removed
agentprobe sensors                          # disk temperatures, thermal zones, throttling, power
agentprobe crashdumps --no-autoreboot       # (elevated target) a bugcheck stays on the screen instead of restarting
```

- An unexpected end has a last-alive time: the last time Windows stamped that it was running. The end came after
  it and before the next start, which `boots` also gives. Kernel-Power 41 says whether a bugcheck code was recorded
  and whether the power button was held; `events --id 41 --data` shows all its fields.
- `crashes --system` ends with what the evidence is consistent with and what it cannot rule out. "No bugcheck, no
  dump although dumps are set up and could be written" points to a hard reset or a power loss, not to proof of one.
  `crashdumps --no-autoreboot` settles it: after it, a reset that leaves no blue screen on the display was not a
  bugcheck. Windows may read that setting only when it starts, and `agentprobe reboot` cannot be used for that: it
  puts the setting back first. It is also put back when the session ends, or, if the PC resets before that, when
  agentprobe next starts there. `crashdumps on MyApp.exe --no-autoreboot` does both.
- `boots` knows only what the System log still holds (it says how far back that is). The SMBIOS wake-up type in
  `sys` and `boots` ("power switch", "AC power restored") is the firmware's value for the current start only, and
  some boards report the same value every time.
- `events --around TIME[,TIME...]` takes the times `boots` prints (11-24 06:35:22) and answers which (log, provider,
  id) came up in how many of the windows, the last events of each, and which windows had no event at all. It takes
  `--grep`, `--long` and `--data` too. `--grep` looks in the events' own fields only with `--data`. A time without a
  date is the last time it was that late.
  `--provider` accepts a classic source name (BugCheck) and says when a name is not registered on the PC.
- `drivers` lists drivers that run as a service of their own; one loaded only as a dependency of another is not
  listed. MODIFIED is the file's date, INF DATE the driver date Device Manager shows. `devices` without options
  lists only devices with a problem; a device that is unplugged or switched off in the firmware is not present.
  `--history` (with `--grep` or `--class`) adds the devices Windows remembers that are not present, marked "not
  present" with when each last arrived and was removed: the monitor or dongle that was there last week.
- `crashes` gives a HANG with its pid, how long the process had run, and the hang type Windows recorded
  (its own label; "Cross-process": it was waiting for another process). The event does not record who closed the app (usually the person at the PC) nor where it was
  stuck: `stacks <app>` while it hangs says that. Windows keeps no dump of a hang. `crashes --why` says first when
  the newest crash or hang left no dump and the dump it reads is older (that dump is about another failure), and for
  a hang gives the hang signature from Windows' error report, and how many other hangs of the program have the same
  one: most likely stuck in the same place.
- `sys` names the board and the BIOS date, and the VRAM of each card; `sys --hw` lists each memory slot (empty, or
  size, type, speed, maker and part number) and each physical disk (model, NVMe/SATA/USB, size, its drive letters),
  as the firmware and the disks report them.
- `devices` explains a PCIe link below what the card can do where it can be seen: a root port that shares its
  controller's lanes with another one in use (x8/x8 when two slots are filled, most likely normal), a graphics card that lowers
  its speed while idle. Windows does not report what a root port itself can give, so a narrower link with nothing
  sharing the lanes is either a slot wired for less (the board's manual) or one that trained narrower (reseat the
  card). `devices --pcie` is the tree: each root port with the board's name for it (which lanes are the
  processor's and which the chipset's differs by board: its manual says) and what is connected below it, with each link.
- `sensors` reads what Windows can read without a vendor driver. An ACPI thermal zone is a firmware value and often
  not the CPU's temperature; voltages and fan speeds are not readable, and the answer says so.
- Event messages come in English where Windows has the English text (Event Viewer may show the PC's language);
  the values inside them (a user's name, a reason) are as Windows recorded them.

<!-- topic: sessions | typical sessions step by step: a leak hunt, a crash on start, a reboot in the middle -->
## Typical sessions

Leak hunt:
```
agentprobe watch start MyApp --interval 2s
agentprobe exec -f .\run-scenario.ps1
agentprobe watch                 # private bytes / handles / GDI / USER with growth per minute and a leak verdict
agentprobe handles MyApp --interval 30s    # which handle type grows
agentprobe heap MyApp --windows                    # .NET: window objects per type: COUNT, SHOWN, CLOSED (closed but still referenced)
agentprobe heap MyApp --live --type EditorWindow   # .NET: how many are still referenced (closed 20, expect 0)
agentprobe heap MyApp --why EditorWindow           # .NET: what keeps one alive, root first
agentprobe heap MyApp --save a                     # ... repeat the action 20 times ... heap MyApp --diff a: the types that have more now
agentprobe dump MyApp --full --keep-remote # native heap, or a 32-bit .NET app: the dump stays on the target
                                           # (it is often gigabytes); without --keep-remote it comes to this PC
```

Frozen window:
```
agentprobe windows                        # NOT RESPONDING (a process stopped with `freeze` shows SUSPENDED)
agentprobe stacks MyApp                   # "> waits for ..." under each stack; "! DEADLOCK:" when threads wait for each other
agentprobe stacks MyApp --tid 4128 --frames 40   # the UI thread, deeper
agentprobe stacks MyApp --sample 10s       # where the CPU time goes, by function
agentprobe dump MyApp --full --keep-remote       # only if that does not say enough
```

The other side of a hang (a client's timeout and reconnect, a watchdog), and a weak PC:
```
agentprobe freeze MyServer --for 30s      # every thread suspended; resumes by itself
agentprobe limit MyApp --cores 1 --priority below   # races and ordering bugs show more often
agentprobe limit MyApp --memory 300MB     # allocations beyond it fail: the out-of-memory path
agentprobe limit MyApp --off              # (and `end` puts back whatever is still frozen or limited)
```

Crash on start:
```
agentprobe triage MyApp                   # not running: where it is installed, and the shortcut that starts it
agentprobe start --lnk 'C:\Users\Public\Desktop\My App.lnk'   # as the person starts it: exit code, named
agentprobe deps 'C:\App\MyApp.exe'        # missing DLL / x86-x64 mismatch / missing .NET runtime / what the .NET host needs
agentprobe deps 'C:\App\MyApp.exe' --run  # .NET app that just vanishes: what its host decided, and its exit code
agentprobe crashdumps on MyApp.exe        # (elevated target) capture a dump at the moment of the crash; `crashdumps` lists them
agentprobe exec 'C:\App\MyApp.exe'; agentprobe crashes MyApp
agentprobe crashes --why MyApp            # the newest dump, read on the target: exception, thread, stack, .NET exception
agentprobe pull 'C:\Users\...\CrashDumps\MyApp.exe.1234.dmp' .\dumps\
```

Reboot in the middle of a test:
```
agentprobe reboot --wait --timeout 10m    # returns when the target has logged on again and reconnected
agentprobe history                        # confirm where you were
```
Unattended targets need Windows auto-logon; background jobs do not survive a reboot, the workspace does.
Settings this session changed (`crashdumps on`, `keep`, a firewall rule) are put back before the reboot, and the
answer names them: turn them on again afterwards if you still need them. Snapshots of `envsnap --save` are
gone too. With `keep` in use, commands and jobs that
still run are ended first: they could write those settings again.
History also survives a reboot of the target and an update of agentprobe there (those entries have no output any
more). `orphaned` runs finished after the connection dropped; `agentprobe result <#>` returns their output.
`history` keeps the last 300 commands (60 of them across a reboot or an update), and `result` the end of each one's
output, at least the last 192K.

<!-- topic: trust | how far to trust an answer: what each tool measures, estimates or cannot see -->
## How far to trust an answer

Counters (`ps`, `mem`, `handles`) are what Windows reports. A process's GPU memory (`proc`, `top --gpu`, `watch`) is
Windows' per-process counter, which also counts textures the process opened that another process made: an app that
opens a shared texture every frame, or the desktop composer, can show many times what the whole card holds while
nothing leaks. `top --gpu` gives what each card really holds (all processes) and marks a process above that with
`!`; `proc` says so in its gpu line; `watch` then takes its leak verdict from the card's own figure, and says why. `watch` calls a leak only after two minutes of steady
growth and says "too early" before that. With named processes its event list holds those processes, what they
started, any other process that ended with a crash code and any hang; starts and exits of unrelated processes are
counted, and `watch --all-events` lists them. A crash shows by the exit code, which can only be read for processes
the target may open: the report says how many exits it could not judge. A program that lived shorter than `--interval`
may not have been seen at all: a report that saw nothing says so.

What an action says changed is what was different about a second after it: the top-level windows, and the controls
of the window acted on (the first 400; with more, only controls that read differently are reported, and the answer
says so). "no change seen" means none in that time and in those places, not that nothing will happen. The crash
line added to a command's answer comes from the Application event log, which Windows writes a moment after the
crash: a crash at the very end of a command is reported with the next one.

`history`'s OUT is characters of text produced on the target; tokens are roughly a quarter of that for English and
it is an estimate. `screenshot --stats` counts pixels of the captured image, at the scale asked for; "the most common
color" is rounded to 16 steps per channel.

`heap --type` looks at a type's own name (`--type Window` finds MyApp.SettingsWindow, not all of System.Windows);
`--ns` filters by namespace, and `--type "MyApp.*Window"` is a pattern for the whole name. Every `heap` call stops
the app for the moment its snapshot is taken (the "snapshot taken in N ms" of the answer): ask for several types in
one call (`--type "A,B"`) rather than one call each. In a .NET Framework app an object that only a local variable of a
running method holds can be missing from `--live`, `--why` and the other walks; the answer says so. `heap --show` prints fields, not WPF dependency properties, and
enums as numbers. `threads` shows a thread's name only when the app set one that Windows knows (.NET Core and later,
native code); .NET Framework names stay empty. `read --between` goes by the time of day at the start of each line
and knows nothing about dates; so does `read --since 07:40` (from that time of day on), and `read --since 10m` counts
back from the target's clock (a log written in UTC is then off by the time zone). `stacks --sample` counts by the
processor cycles each thread used; its first line says how much of what the process used is NOT in the table. `stacks` names internal functions
as module+offset unless a PDB is present. `stacks --symbols <folder>` names the app's own native frames from the PDBs on the
developer PC (.NET methods have their names from the runtime, and no source line), and only from a file that is the very build the target runs (same link time stamp and size): for
another build it names nothing and its last line says so. Without a PDB a frame in a Windows file carries the nearest
exported name, which can be another function than the real one: `stacks --ms-symbols` gives the real one, from Microsoft's
PDB for exactly that build. This PC fetches it from msdl.microsoft.com (file name and build id of the Windows file are sent,
nothing about the app; the first time takes a while). Where the internet is not to be used, do without it. `trace` says so if events were dropped.

`dump --analyze` and `crashes --why` read a dump on the target: the exception and its thread are what Windows wrote
into the dump; native frames are named from the files on that PC (exports, so internal functions are module+offset);
the .NET exception, its inner exceptions and stack come from the runtime's own data in the dump. A small dump has
no heap: then the answer says that the exception object could not be read, and `crashdumps on --full` gets a full
one for the next crash. A file that is shorter than the memory it lists begins with CUT SHORT: copy it again. Dumps of 32-bit or ARM64 programs give only the exception and its place: their stack and .NET
side are not read, and the answer says so. `trace --exceptions` lists exceptions as they are THROWN: most apps throw and catch some as
a matter of routine, so a line there is not a bug by itself; look for the one that belongs to what you just did.
With `--stacks` the report gives the top frames of the first throw of each: the stack is recorded by Windows and by
the .NET runtime when the exception is thrown, and named when you ask for the report, by reading the live process
(paused for the time the answer gives). A process that has ended by then can no longer have its frames named.
When the first line of the report says INCOMPLETE, events were dropped and failures may be missing: trace one process
or fewer kinds. A new `trace start` ends the running trace. Messages of one exception that differ only in numbers are one
line, which says how many there are (`--grep` finds each). Without administrator rights a .NET process that does not answer
(frozen, stopped by a debugger, another user's) is named with the reason: its exceptions are missing, not absent.
Trace events come about a second after they happen, and a .NET runtime takes the trace a moment after `trace start`:
for the processes named in `trace start`, the report says when the first exception of each was thrown. An exception
you caused before that time may not have been seen: cause it again. An async method throws an exception again at
each await it passes on its way up, within milliseconds: the report counts the throws (N) and, when they came in
fewer runs, the BURSTS (throws within 0.1 s of a burst's first count once), an estimate of the failures.

The hang line added to an answer is Windows' own verdict (the window has not taken a message for 5 seconds), told
once per window. A UI thread that waits in .NET (a `lock`, `Task.Wait`, `.Result`, `WaitOne`) still answers Windows and is never
called hung, nor caught by `hangs`: `stacks` shows it. `expect --looks-like` takes no other condition (give that an `expect` of its own) and one PC at a time. It compares pixels (a color channel may be off by `--tolerance`, default 8): a title
bar is drawn differently when the window is not in front, so compare `--control` or a region when that matters, and
a picture of another size is "DIFFERENT SIZE", never compared. `record` looks every `--interval` (default 250 ms):
something shorter than that can be missed, and its times are exact to one interval. `screenshot --text` is Windows'
text recognition in the languages installed on the target: small or stylized text comes out wrong or not at all
(`1` and `l`, `0` and `O`), so match it loosely and prefer `ui` where `ui` can read the control.
`start --measure` counts from the creation of the process; "CPU settled" is the start of the first second, after
the first window, in which the process used under 5% of one core, and "waits for input" is not known for a console program.

`stacks` "waits for" lines come from two places. Windows' wait chains name the owner of a critical section or mutex,
the thread whose window a SendMessage waits for and the server of an ALPC/RPC call; an event or a semaphore has no
owner, so a wait on one says nothing. Windows 11 24H2 and Server 2025 (build 26100) give no wait chain for a critical
section at all, and no build does for one made without debug information: then the critical section itself is read
(the line says "read from the critical section"), or the line says who holds it could not be read. In a .NET process the runtime gives the owner of each `lock` (Monitor) and
System.Threading.Lock; which lock a thread waits for is the one its stack refers to that another thread holds, and
when that is not one object the line says it could not tell. Reading the .NET side pauses the whole process for the
time the answer gives (usually well under a second); `--native` does not.

`fps` counts what the screen was given, `fps --presents` what the program handed to Windows through DXGI or Direct3D 9
(not OpenGL, Vulkan or GDI): the first low and the second high means the pictures do not get to the screen (covered,
minimized, more than the display's refresh rate). `counters` is what the process says about itself, once a second; the first
second after it is asked often reads 0. `http` measures from the target, through its proxy settings, which is what the app sees only if
the app uses them too; a failure on the way through a proxy names the proxy. A compressed answer is unpacked, and its size given both ways.

`keep` puts back exactly what it saw when it was given: also what the person at that PC changed in those folders since.
What it cannot look at then (no access, a drive that is away) it refuses, and it never goes through a link (a junction): a
link that came in since stays, is named as NOT put back (exit 1), and what it leads to is not touched.
Settings a program holds in memory come back when it writes them: close it before `keep --restore`. `end` stops this
session's jobs first and says what could NOT be put back; the copy then stays on that PC, and its activity log says where.

`handles --names` copies each handle into agentprobe for a moment to ask its name; a pipe or console with a read
waiting on it would make that question wait too, so it is given up on after half a second and counted as not looked at.
`handles --gdi` reads the GDI handle table Windows shares with the process; the table keeps only the low 16 bits of a
process id and the answer names any process that shares them. `sys` and `triage` ask each DNS server the same way: one query, sent again after a second, and an answer within 3s;
one later than a second is marked slow. Host names in `net` come from this PC's DNS cache: a
name looked up recently that resolved to that address, not a reverse lookup. A web server on HTTP.sys (IIS, .NET's
HttpListener) listens as `System(4)`, so `net --name <app>` does not show its port; `net --port N` says so. In `mem --pool` the driver files of a tag
are the running drivers whose file contains those four bytes: the likely owner, not proof. `freeze` suspends every
thread; Windows does not mark such a window NOT RESPONDING (`windows` says SUSPENDED). `kill --pid` ends that one process; add
`--tree` to include what it started (not what a program that has ended since had started: parent ids do not lead there). `boots` and `crashes --system` read the System log, which keeps a limited amount: they say how far back it reaches.

<!-- topic: local | testing an app on the developer PC itself (-t local), without another PC -->
## An app on this PC (`-t local`)

Every command takes `-t local`; there is nothing to share, approve or push:
```
agentprobe -t local start --name app --exe bin\Debug\MyApp.exe    # relative to the folder you are in
agentprobe -t local ui MyApp ; agentprobe -t local ui click Save --window MyApp
agentprobe -t local watch start MyApp ; agentprobe -t local stacks MyApp --symbols bin\Debug
agentprobe -t local end                                           # stops the app, puts back what was changed
```
Set `AGENTPROBE_TARGET=local` to leave the `-t` out, also for `run steps.txt`.

- The first command that has to keep something (`start`, `watch`, `freeze`, `keep`, `ui --diff`, ...) starts a session on
  this PC and says so; until then commands that only look run by themselves. The session is a window in the taskbar
  and a banner in the corner of the screen. From then on every command goes to it: `history`, crash notes and `follow` work as
  on another PC. It has one owner in mind: another agent that uses `-t local` shares it, and its `end` ends yours.
- **The user works on this PC.** Real input (`click`, `key`, `type`, `drag`, `focus`, `screenshot --raise`) takes their mouse,
  keyboard and focus: prefer `ui click <name>` and `ui set`, which mostly work without, and ask before a longer run of real
  input, or before `display`, `devices off`, `fill`, `limit` or `freeze` on anything but the app under test. A
  screenshot of the whole screen shows what they have open: take `--window`.
- Rebuilding: a running app keeps its files locked. `kill app` (the job), build, `start` again.
- `exec` and `start` run in the folder you are in (`start --exe` in the program's own) with the environment variables of
  your terminal, with or without a session.
- `push` is not needed (it refuses unless given a full path to copy to). `reboot`, `elevate`, `selfupdate` and
  `end --remove-exe` are refused here. The session has the rights of agentprobe's background process: for administrator
  rights the user runs `agentprobe stop`, then agentprobe from an administrator terminal.
- `end` when you are done. `agentprobe stop`, closing the session's window and logging off end it the same way; without its
  background process it ends by itself after 5 minutes, unless the user has paused it.
- "Works on this PC" is not "works on a clean PC": the SDK, runtimes and settings here hide missing files. `deps <exe>` finds some;
  the real answer is another PC.

<!-- topic: targets | several targets at once, which PC a command goes to, versions and updates -->
## Several targets, versions and updates

Approval is given at the tested PC, not here: every PC on which somebody shares with this developer PC appears in
`list`, without a question on this side. While it is the only one connected, a command without `-t` goes to it, unless
another PC was in use before (below). So look at `list` first, and name the target for work that changes something.

With one target you can omit `-t`. When another PC connects while you work, commands without `-t` keep going to the
PC you were using and say so in a `[...]` line (for half an hour after the last one; `end` and `reboot` always need
the name then). When the PC the last command went to is away and another one is connected, an unnamed command is refused
(exit 3) rather than run there, however long ago that was and also after agentprobe was restarted here. The answer names
both: add the `-t <name>` it gives if the other PC is the one you want. `end` on a PC means that you are done with it.
`list` shows when each PC connected.

`-t <name>` picks one, `-t a,b` or `-t "LAB-*"` or `-t all` runs on many at once: identical results are printed once
with the list of targets that produced them. `agentprobe name -t LAB-PC07 gpu-rig` gives a target a short name.
A name stays with its PC. When it is away, `-t gpu-rig` says offline, and another PC that comes under that name is
listed under one of its own with a note: ask the user which PC it is. If it is the same one (Windows was installed again), or takes its
place, `agentprobe name -t <its name now> gpu-rig` gives it the name.
`<name> is offline` or `is not connected` (exit 3): nothing was run. After a network break, sleep or a reboot the PC connects again by
itself: wait and try again. If it stays away, or its session was ended, a person has to go there.
`agentprobe list --all` also shows targets that went offline, with their last command; of those not seen since
agentprobe's background process started it knows only the names. ADDRESS is the address
the PC connects from; a PC with several network adapters is listed with its other addresses below the table, as it
reports them now (a target sends them again when they change).
STATE is about commands (`busy(1) 42m` = one has been running that long, `idle 12s` = the last one ended then, or the PC connected then and has run none,
`paused` = the person there paused remote commands); CONNECTED is when the PC connected.
`-t local` is the developer PC itself (`guide local`). It is used only when it is named: `-t all`, `-t "*"` and commands
without `-t` never go there.

`agentprobe list` adds a line when a newer release exists (`agentprobe update`) or when a target runs another
version than this PC (`agentprobe -t <name> update`: sends this PC's exe; the target restarts agentprobe and its
session, approval and workspace carry over; settings this session changed are put back and captures stop, as with
`elevate`). When the target has the newer version, or is shared read-only, the line says what to do instead. Tell the user instead of updating on your own: an update restarts
agentprobe's background process, and a command you are waiting for ends with exit 75 (fetch it with `result <#>`).
Both commands hold back with exit 4 and an explanation while commands are running, also for one that was started during the
download; `--force` is the user's call. With several PCs a failed update counts before one that was held back.
`update --check` (with or without `-t`) only reports. If your shell is a pseudo-terminal on a Korean Windows and
agentprobe's own messages come out in Korean, set `AGENTPROBE_LANG=en`.

`paused by the person at the target` (exit 5): someone at that PC pressed the space bar in agentprobe's window
(Enter there resumes) because they need the PC. Commands and jobs that were already running go on.

A PC shared with `agentprobe share --read-only` (`list` shows `read-only`) may be looked at and not touched:
`triage`, `ps`, `stacks`, `events`, `read`, `ui` without an action, `screenshot`, `dump`, `pull`, `trace`, `record`,
`wait` and `expect` work; `exec`, `start`, `kill`, `push`, clicks and keys, `freeze`, `end --remove-exe` and every other
command that changes something end with exit 6 (plain `end` works) and are written to that PC's activity log as refused. Only the person there can
change it, by starting agentprobe again without `--read-only`.
