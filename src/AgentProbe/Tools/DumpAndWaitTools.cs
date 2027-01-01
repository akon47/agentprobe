using System.Diagnostics;
using System.Net.Sockets;
using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>Memory dumps: the hand-off from "it hangs/leaks on that PC" to a real debugger on the developer PC.</summary>
internal static class DumpTool
{
    public static IEnumerable<Tool> Tools =>
    [
        new("dump", "Processes", "Write a memory dump of a process and bring it to the developer PC",
            """
            dump <pid|name> [--full] [-o folder-or-file] [--keep-remote]
            dump --analyze <file.dmp on the target>
              --analyze reads a crash dump where it lies and says what it holds: the exception Windows recorded and
              where (module+offset, a null pointer named as one), the stack of the thread that crashed with names
              from the binaries on that PC, and for a .NET process the exception with its message, its own stack
              and what caused it. `crashes --why [app]` does this for the newest dump Windows kept. A .NET
              exception needs a dump with the heap (`crashdumps on --full`); a small one still gives the code,
              the place and the native stack. The stack and the .NET side are read from dumps of x64 code only:
              the crash dump of a 32-bit or ARM64 program gives the exception and its place, and says so.
              Default is a small dump (stacks, modules, handles, data segments): enough for "where is it stuck".
              --full includes all memory (heap contents, needed for leak analysis and .NET objects); it can be large.
              Open it with WinDbg / Visual Studio / dotnet-dump on the developer PC. The process keeps running.
              --keep-remote leaves the dump in the session workspace on the target and prints its path instead of
              sending it (a full dump is often gigabytes: analyse it there, or `pull` it later). It goes with the
              workspace at `end`. With -t local it is written to the folder you are in, and stays.
            """, DumpAsync),
    ];

    /// <summary>Writes a dump of a process into a file; false with the reason when that did not work (no file is left then).</summary>
    internal static bool Write(int pid, string file, bool full, out string? problem)
    {
        problem = null;
        var h = Win32.OpenProcess(Win32.PROCESS_QUERY_INFORMATION | Win32.PROCESS_VM_READ | Win32.PROCESS_DUP_HANDLE, false, pid);
        if (h == 0)
        {
            problem = $"the process could not be opened (0x{System.Runtime.InteropServices.Marshal.GetLastPInvokeError():X})";
            return false;
        }

        try
        {
            bool ok;
            int error;
            using (var fs = new FileStream(file, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
                ok = InspectTools.WriteDump(h, pid, fs.SafeFileHandle.DangerousGetHandle(), full ? FullDump : SmallDump, out error);

            if (ok) return true;
            File.Delete(file);
            problem = $"MiniDumpWriteDump failed (0x{error:X8})";
            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            problem = ex.Message;
            return false;
        }
        finally
        {
            Win32.CloseHandle(h);
        }
    }

    // small: DataSegs | HandleData | UnloadedModules | ProcessThreadData | ThreadInfo
    // full:  FullMemory | HandleData | UnloadedModules | FullMemoryInfo | ThreadInfo
    private const uint SmallDump = 0x1u | 0x4 | 0x20 | 0x100 | 0x1000;
    private const uint FullDump = 0x2u | 0x4 | 0x20 | 0x800 | 0x1000;

    private static async Task<int> DumpAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "full", "keep-remote");
        if (a.Get("analyze") is { Length: > 0 } dumpFile) return DumpAnalysis.Report(ctx, ctx.Runtime.ResolvePath(dumpFile));
        if (a.Has("analyze")) return ctx.Fail("dump --analyze: which dump file? (`crashes` lists the ones Windows kept; `crashes --why` analyses the newest)");
        if (a.Positionals.Count == 0) return ctx.Fail("dump: which process? pid or name.");
        var matches = ProcessTools.Find(ProcessSnapshot.Take(), a.Positionals[0]);
        if (matches.Count == 0) return ctx.Fail($"dump: no process matches '{a.Positionals[0]}'.");
        var p = matches.OrderByDescending(m => m.PrivateBytes).First();
        if (matches.Count > 1) ctx.Out.WriteLine($"[{matches.Count} processes match; dumping the largest, pid {p.Pid}]");

        var h = Win32.OpenProcess(Win32.PROCESS_QUERY_INFORMATION | Win32.PROCESS_VM_READ | Win32.PROCESS_DUP_HANDLE, false, p.Pid);
        if (h == 0) return ctx.Fail(ProcessTools.WhyNotOpen("dump", p.Name, p.Pid));
        var full = a.Flag("full");
        var keep = a.Flag("keep-remote");
        var file = keep
            ? Path.Combine(ctx.Runtime.BaseDir, $"{Path.GetFileNameWithoutExtension(p.Name)}-{p.Pid}-{DateTime.Now:HHmmss}.dmp")
            : Path.Combine(Path.GetTempPath(), $"{AppInfo.Name}-{Guid.NewGuid():N}.dmp");
        try
        {
            var type = full ? FullDump : SmallDump;
            bool ok;
            int error;
            try
            {
                await using var fs = new FileStream(file, FileMode.Create, FileAccess.ReadWrite, FileShare.None);
                ok = InspectTools.WriteDump(h, p.Pid, fs.SafeFileHandle.DangerousGetHandle(), type, out error);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                return ctx.Fail($"dump: could not write {file}: {ex.Message} Nothing was dumped." +
                                (keep ? " --keep-remote writes into the work folder (with -t local that is the current folder): use one you may write to." : ""));
            }

            if (!ok)
            {
                File.Delete(file);
                return ctx.Fail($"dump: MiniDumpWriteDump failed (0x{error:X8}).");
            }

            var size = new FileInfo(file).Length;
            var arch = ProcessDetails.Architecture(h);
            ctx.Runtime.Audit.Write($"dump of {p.Name} ({p.Pid}), {Format.Bytes(size)}");
            ctx.Out.WriteLine($"{(full ? "full" : "small")} dump of {p.Name} (pid {p.Pid}, {arch}), {Format.Bytes(size)}" +
                              (arch == "x86" ? "; 32-bit process dumped by a 64-bit tool: in WinDbg use `.load wow64exts` + `!sw`" : ""));
            if (keep) ctx.Out.WriteLine($"kept on the target: {file}");
            else await ctx.SendFile($"{Path.GetFileNameWithoutExtension(p.Name)}-{p.Pid}-{DateTime.Now:HHmmss}.dmp", file, false, true);
            return 0;
        }
        finally
        {
            Win32.CloseHandle(h);
        }
    }
}

/// <summary>Block until something happens, instead of polling in a loop (each poll costs a round trip and tokens).</summary>
internal static class WaitTool
{
    public static IEnumerable<Tool> Tools =>
    [
        new("wait", "Run", "Wait for a condition: process exit/start, window, port, file, log line, job, CPU idle",
            """
            wait [--timeout 60s] <condition> [more conditions: all must hold at the same time]
              --exit <pid|name>        the processes of that name that run when the wait begins have ended. One
                                       of that name started meanwhile (an app that restarts itself after an
                                       update) does not keep the wait going; the answer names it, and says when
                                       each ended and with what exit code. On a timeout it gives the dialog a
                                       window of the one still running is disabled under, with its text
              --restart <name>         they have ended AND a new one of the same program (file name) runs: the
                                       end of an update. Its setup program (MyApp_Setup.exe) does not count; a
                                       new one from another folder counts, and the answer names the folder
              --start <name>           a process with that name is running (here and for --exit, --restart and --idle:
                                       its whole file name, with or without .exe; MyApp is not MyApp_Helper.exe)
              --window <title>         a window on the screen (or minimized) whose title contains the text exists. When that window is
                                       disabled under a dialog of its program (an update notice, a sign-in), or
                                       another window of the program is in front, the answer says so and what
                                       that window says
              --no-window <title>      no such window (dialog closed)
              --port <n>               something is listening on TCP port n on the target (any address, IPv4 or IPv6)
              --http <url>             the address answers with 2xx or 3xx (asked from the target, 5s at most each time)
              --status <code>          with --http: ...with exactly this status
              --says <regex>           with --http: ...and its text matches: --http localhost:8080/health --says Healthy
              --file <path>            the file exists
              --file <path> --grep RE  ...and a line matches the pattern
              --job <id>               a background job finished
              --idle <pid|name>        the process used < 2% of a core over the last 3s (finished starting up / working)
              --below <percent>        with --idle: that limit instead of 2, in % of one core, for an app that is
                                       never quite idle (a video app at rest may sit at 15%: --idle app --below 25)
              --ui <name|#id>          a control with that name or id is on screen (found as `ui click` finds it)
              --has <regex>            with --ui: ...and its line, as `ui get` prints it without the position,
                                       matches: --ui "#status" --has Saved   --ui "Apply" --has "\(disabled\)"
              --no-ui <name|#id>       no such control is on screen (the progress bar went, the dialog's text is gone)
              --in <window>            the window --ui and --no-ui look in (default: the foreground window)
              Exit code 0 when met (prints how long it took), 124 on timeout (prints what was still missing,
              and for a control what it reads instead).
            """, WaitAsync),
        new("expect", "Run", "Check that something is the case now (or within a few seconds): one line, exit 0 or 1",
            """
            expect [--timeout 5s] <condition> [more conditions: all must hold at the same time]
              --exit <name> holds when no such process runs now; --restart goes with `wait` only.
              An assertion with the conditions of `wait` (see `help wait`): --ui <name> [--has <regex>],
              --no-ui <name>, --window <title>, --no-window <title>, --start <name>, --exit <name>, --port <n>,
              --http <url> [--status <code>] [--says <regex>],
              --file <path> [--grep RE], --job <id>, --idle <name>. Each has 5 seconds to come true (--timeout).
              Exit 0 and "ok: ..." when they hold. Exit 1 and what is the case instead when they do not:
                  expect --ui "#status" --has Saved
                  FAILED after 5s: control '#status' to read /Saved/ (it reads: Text "Disk full" #status)
              Say what you expect instead of reading the state and judging it: one short line either way.

            """ + "\n" + Controller.ClientSide.LooksLikeUsage, ExpectAsync),
    ];

    private static Task<int> WaitAsync(ToolContext ctx, string[] args) => CheckAsync(ctx, args, "wait");

    private static Task<int> ExpectAsync(ToolContext ctx, string[] args) => args.Any(x => x == "--looks-like" || x.StartsWith("--looks-like=", StringComparison.Ordinal))
        ? Task.FromResult(ctx.Fail("expect --looks-like is compared on the developer PC, with a picture that is there; this command reached the target instead (an older agentprobe on the developer PC?). Nothing was checked."))
        : CheckAsync(ctx, args, "expect");

    /// <summary>What `expect --looks-like` takes besides the baseline: left out without a word, `expect --window X --control Y` answered "ok" without looking at Y.</summary>
    private static readonly string[] ScreenshotOptions = ["control", "nth", "region", "display", "scale", "tolerance", "allow", "update", "raise"];

    /// <summary>The processes a condition means: that pid, or those whose program file has exactly that name.</summary>
    private static List<ProcessEntry> Meant(List<ProcessEntry> all, string spec) => int.TryParse(spec, out _) ? ProcessTools.Find(all, spec) : ProcessTools.Named(all, spec);

    /// <summary>"MyApp_Helper.exe runs, which is another program", or "": what the name given may have been meant for.</summary>
    private static string OnlySimilar(string spec)
    {
        if (int.TryParse(spec, out _) || ProcessTools.BareName(spec) is not { } bare) return "";
        var all = ProcessSnapshot.Take();
        if (ProcessTools.Named(all, spec).Count > 0) return "";
        var others = all.Where(p => p.Pid != Environment.ProcessId && p.Name.Contains(bare, StringComparison.OrdinalIgnoreCase)).Select(p => p.Name).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return others.Count == 0 ? "" : $"no {bare}.exe; {string.Join(", ", others.Take(4))}{(others.Count > 4 ? $" and {others.Count - 4} more" : "")} run{(others.Count == 1 ? "s" : "")}, which {(others.Count == 1 ? "is another program" : "are other programs")}";
    }

    /// <summary><c>wait</c> and <c>expect</c>: the same conditions; they differ in how long they wait by default and in how they answer.</summary>
    private static async Task<int> CheckAsync(ToolContext ctx, string[] args, string tool)
    {
        var a = ArgParser.Parse(args);
        var expect = tool == "expect";
        var timeout = a.GetDuration("timeout") ?? TimeSpan.FromSeconds(expect ? 5 : 60);
        var checks = new List<(string name, Func<bool> met)>();
        using var owned = new OwnedHandles(); // process handles opened to read exit codes; closed when this ends
        string? windowChoice = null; // --in named a window several have: which was looked in (the last time)
        var notes = new Dictionary<string, Func<string>>(); // per condition: what is the case instead, for the answer when it is not met
        Func<string>? idleNote = null; // what --idle last measured, for the timeout message

        // A condition that is left out without a word would let the others alone answer "ok".
        string[] options = ["ui", "has", "in", "no-ui", "exit", "restart", "start", "window", "no-window", "port", "http", "status", "says", "job", "file", "grep", "idle", "below"];
        bool IsOption(string word, params string[] others) => word.StartsWith("--", StringComparison.Ordinal) && options.Concat(others).Contains(word[2..], StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i + 1 < args.Length && args[i] != "--"; i++)
        {
            if (!IsOption(args[i], "timeout")) continue;
            if (IsOption(args[i + 1], "timeout")) return ctx.Fail($"{tool}: {args[i]} needs a value after it; {args[i + 1]} is an option ({args[i]}={args[i + 1]} if it is meant as text). Nothing was waited for.");
            i++;
        }

        foreach (var option in options)
        {
            if (a.Has(option) && string.IsNullOrEmpty(a.Get(option))) return ctx.Fail($"{tool}: --{option} needs a value after it. Nothing was waited for.");
            if (a.Has(option) && a.GetAll(option).Count > 1) return ctx.Fail($"{tool}: --{option} is there {a.GetAll(option).Count} times, and only one is looked at: give each a `{tool}` of its own. Nothing was waited for.");
        }

        if (a.Unknown([.. options, "timeout"]) is { } unknown)
            return ctx.Fail($"{tool}: --{unknown} is no condition of `{tool}`{(expect && ScreenshotOptions.Contains(unknown, StringComparer.OrdinalIgnoreCase) ? ": it goes with --looks-like <baseline.png>, which compares a picture" : "")} (see `agentprobe help {tool}`). Nothing was waited for.");
        if (a.Has("grep") && !a.Has("file")) return ctx.Fail($"{tool}: --grep goes with --file <path>.");
        if (a.Has("has") && !a.Has("ui")) return ctx.Fail($"{tool}: --has goes with --ui <name|#id>.");
        if (a.Has("in") && !a.Has("ui") && !a.Has("no-ui")) return ctx.Fail($"{tool}: --in <window> goes with --ui or --no-ui.");
        if (a.Get("ui") is { } control)
        {
            System.Text.RegularExpressions.Regex? has = null;
            if (a.Get("has") is { } hasPattern)
            {
                try
                {
                    has = new System.Text.RegularExpressions.Regex(hasPattern, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
                }
                catch (ArgumentException ex)
                {
                    return ctx.Fail($"{tool}: bad --has pattern: " + ex.Message);
                }
            }

            var name = has != null ? $"control '{control}' to read /{a.Get("has")}/" : $"control '{control}' on screen";
            var reads = "";
            notes[name] = () => reads;
            checks.Add((name, () =>
            {
                var probe = UiaTools.Probe(a.Get("in"), control, 1, out var picked);
                if (picked != null) windowChoice = picked;
                if (probe.status != 0)
                {
                    reads = probe.status == 1 ? probe.text : "the window could not be looked in: " + probe.text;
                    return false;
                }

                reads = "it reads: " + (has == null ? probe.text : Format.Clip(probe.whole, 600)); // what was looked in, not a part of it
                if (probe.offscreen)
                {
                    reads = "it exists but is not visible on screen: " + probe.text;
                    return false;
                }

                return has == null || has.IsMatch(probe.whole);
            }));
        }

        if (a.Get("no-ui") is { } absent)
        {
            var name = $"control '{absent}' to be gone";
            var reads = "";
            notes[name] = () => reads;
            checks.Add((name, () =>
            {
                var probe = UiaTools.Probe(a.Get("in"), absent, 1, out var picked);
                if (picked != null) windowChoice = picked;
                if (probe.status == 1 || (probe.status == 0 && probe.offscreen)) return true;
                if (probe.status == 0)
                {
                    reads = "it is there: " + probe.text;
                    return false;
                }

                // Its window is gone: so is the control. A window that could not be read is not "gone".
                if (probe.text.Contains("no window matches", StringComparison.Ordinal)) return true;
                reads = "the window could not be looked in: " + probe.text;
                return false;
            }));
        }

        // `expect --exit`: no such process now. `wait --exit`: the processes of that name that run NOW have ended
        // (a new one of the same name, an app restarting itself after an update, does not keep the wait going, and
        // the answer names it). `wait --restart`: they have ended and a new one runs.
        var outcomes = new Dictionary<string, Func<string>>(); // per condition: what happened, for the answer either way
        var stillRunning = new List<Func<IEnumerable<int>>>(); // --exit / --restart: the pids that have not ended yet
        foreach (var option in new[] { "exit", "restart", "start", "idle" })
            if (a.Get(option) is { } program) ProcessTools.NeedName(program); // no process has an empty name: "ok" for --exit, and any process for --start
        if (a.Get("exit") is { } exit)
        {
            if (!expect) ExitOf(exit, restart: false);
            else
            {
                checks.Add(($"exit of {exit}", () => Meant(ProcessSnapshot.Take(), exit).Count == 0));
                if (OnlySimilar(exit).Length > 0) outcomes[$"exit of {exit}"] = () => OnlySimilar(exit) is { Length: > 0 } similar ? similar : "it runs now";
            }
        }

        if (a.Get("restart") is { } again)
        {
            if (expect) return ctx.Fail("expect: --restart waits for something to happen; it goes with `wait`, not `expect`.");
            ExitOf(again, restart: true);
        }

        void ExitOf(string name, bool restart)
        {
            var atStart = ProcessSnapshot.Take();
            var running = atStart.Select(p => (p.Pid, p.CreateTime)).ToHashSet(); // what ran when the wait began: never "new"
            var first = Meant(atStart, name).Where(p => p.Pid != Environment.ProcessId).ToList();
            var similar = first.Count == 0 ? OnlySimilar(name) : "";
            var handles = first.ToDictionary(p => (p.Pid, p.CreateTime), p => OpenSame(p));
            owned.AddRange(handles.Values.Where(h => h != 0));
            var ended = new Dictionary<(int, long), (DateTime at, bool exact, string code)>();
            var later = new Dictionary<(int, long), (ProcessEntry p, bool running, string? path)>();

            // A new process counts only when it is the same program as one that ran: the same file name, not just a
            // name that contains the text (an app's setup program, MyApp_Setup.exe, is not MyApp.exe starting again).
            var bare = name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name;
            var programs = first.Select(p => p.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (!int.TryParse(name, out _)) programs.Add(bare + ".exe"); // the program named, also when only its setup ran at the start
            var firstPaths = handles.Values.Where(h => h != 0).Select(Win32.GetProcessImagePath).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var label = restart ? $"restart of {name}" : $"exit of {name}";
            stillRunning.Add(() => first.Where(p => !ended.ContainsKey((p.Pid, p.CreateTime))).Select(p => p.Pid));
            checks.Add((label, () =>
            {
                var now = ProcessSnapshot.Take();
                foreach (var p in first)
                {
                    if (ended.ContainsKey((p.Pid, p.CreateTime)) || now.Any(x => x.Pid == p.Pid && x.CreateTime == p.CreateTime)) continue;
                    // When it ended, from Windows when the handle gives it (else when this look noticed, said as "by").
                    var h = handles[(p.Pid, p.CreateTime)];
                    var at = h != 0 && Win32.GetProcessTimes(h, out _, out var exitTime, out _, out _) && exitTime > 0 ? DateTime.FromFileTimeUtc(exitTime) : (DateTime?)null;
                    ended[(p.Pid, p.CreateTime)] = (at ?? DateTime.UtcNow, at != null, h != 0 && Win32.HasEnded(h, out var code) ? ProcessDetails.ExitCodeName(code) : "");
                }

                var matching = now.Where(p => p.Pid != Environment.ProcessId && programs.Contains(p.Name)).ToList();
                foreach (var key in later.Keys.ToList()) later[key] = (later[key].p, matching.Any(x => (x.Pid, x.CreateTime) == key), later[key].path);
                foreach (var p in matching.Where(p => !running.Contains((p.Pid, p.CreateTime)) && !later.ContainsKey((p.Pid, p.CreateTime))))
                    later[(p.Pid, p.CreateTime)] = (p, true, PathOf(p));
                var allEnded = ended.Count == first.Count;
                return restart ? allEnded && later.Values.Any(x => x.running) : allEnded;
            }));
            outcomes[label] = () =>
            {
                static string At(DateTime t) => t.ToLocalTime().ToString("HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
                var parts = new List<string>();
                if (first.Count == 0) parts.Add($"none was running when the wait began{(similar.Length > 0 ? $": {similar}" : "")}{(restart ? "; it waited for one to start" : "")}");
                foreach (var p in first)
                {
                    parts.Add(ended.TryGetValue((p.Pid, p.CreateTime), out var e)
                        ? $"{p.Name} pid {p.Pid} ended {(e.exact ? "at" : "by")} {At(e.at)}{(e.code.Length > 0 ? $", exit {e.code}" : " (its exit code could not be read)")}"
                        : $"{p.Name} pid {p.Pid} is still running");
                }

                foreach (var (p, running, path) in later.Values)
                {
                    var elsewhere = path != null && firstPaths.Count > 0 && !firstPaths.Contains(path, StringComparer.OrdinalIgnoreCase)
                        ? $" from {path} (the one that ran at the start ran from {firstPaths[0]})" : "";
                    parts.Add($"{(restart ? "then" : "meanwhile")} a new {p.Name} pid {p.Pid} started{(p.StartTimeUtc is { } st ? $" at {At(st)}" : "")}{elsewhere}{(running ? "" : " and ended again")}");
                }

                return string.Join("; ", parts);
            };
        }

        if (a.Get("start") is { } start)
        {
            checks.Add(($"start of {start}", () => Meant(ProcessSnapshot.Take(), start).Count > 0));
            notes[$"start of {start}"] = () => OnlySimilar(start);
        }

        List<WindowInfo>? windowsFound = null; // --window: the windows that have that title, once there is one
        if (a.Get("window") is { } win)
        {
            var off = ""; // only windows that are not on the screen have that title
            notes[$"window \"{win}\""] = () => off;
            checks.Add(($"window \"{win}\"", () =>
            {
                var titled = UiTools.EnumerateWindows().Where(w => w.Visible && w.Title.Contains(win, StringComparison.OrdinalIgnoreCase) && w.Pid != Environment.ProcessId).ToList();
                var found = titled.Where(w => w.Minimized || !UiTools.Cloaked(w.Hwnd)).ToList();
                off = titled.Count > found.Count ? $"0x{(long)titled[0].Hwnd:X} {UiTools.Describe(titled[0].Hwnd)} exists but is not on the screen: a Store app in the background, or another virtual desktop" : "";
                if (found.Count > 0) windowsFound = found;
                return found.Count > 0;
            }));
        }

        if (a.Get("no-window") is { } nowin) checks.Add(($"window \"{nowin}\" to close", () => !UiTools.EnumerateWindows().Any(w => w.Visible && (w.Minimized || !UiTools.Cloaked(w.Hwnd)) && w.Title.Contains(nowin, StringComparison.OrdinalIgnoreCase))));
        if (a.Has("port"))
        {
            // A port that is not one is refused: left out, the other conditions alone would answer "ok".
            var port = a.GetInt("port", 0);
            if (port is < 1 or > 65535) return ctx.Fail($"{tool}: --port wants a TCP port from 1 to 65535; '{a.Get("port")}' is not one. Nothing was waited for.");
            checks.Add(($"port {port}", () => NetTools.IsListening(port)));
        }
        if ((a.Has("status") || a.Has("says")) && !a.Has("http")) return ctx.Fail($"{tool}: --status and --says go with --http <url>.");
        if (a.Get("http") is { } address)
        {
            if (HttpTools.Address(address) is not { } uri) return ctx.Fail($"{tool}: '{address}' is not an http or https address.");
            int? status = a.Has("status") ? a.GetInt("status", 200) : null;
            System.Text.RegularExpressions.Regex? says = null;
            try
            {
                if (a.Get("says") is { } pattern) says = new System.Text.RegularExpressions.Regex(pattern, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            }
            catch (ArgumentException ex)
            {
                return ctx.Fail($"{tool}: bad --says pattern: " + ex.Message);
            }

            var name = $"{uri} to answer{(status != null ? $" {status}" : "")}{(says != null ? $" with /{a.Get("says")}/" : "")}";
            var instead = "";
            notes[name] = () => instead;
            checks.Add((name, () =>
            {
                (var met, instead) = HttpTools.Check(uri, status, says, ctx.Ct);
                return met;
            }));
        }

        if (a.Get("job") is { } jobId)
        {
            if (ctx.Runtime.Jobs.Find(jobId) == null) return ctx.Fail($"{tool}: there is no job '{jobId}' (see `jobs`).");
            checks.Add(($"job {jobId}", () => ctx.Runtime.Jobs.Find(jobId) is not { ExitCode: null }));
        }
        if (a.Get("file") is { } file)
        {
            var path = ctx.Runtime.ResolvePath(file);
            if (a.Get("grep") is { } grep)
            {
                System.Text.RegularExpressions.Regex re;
                try
                {
                    re = new System.Text.RegularExpressions.Regex(grep, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
                }
                catch (ArgumentException ex)
                {
                    return ctx.Fail($"{tool}: bad --grep pattern: " + ex.Message);
                }

                checks.Add(($"/{grep}/ in {Path.GetFileName(path)}", () => FileContains(path, re)));
            }
            else
            {
                checks.Add(($"file {path}", () => File.Exists(path)));
            }
        }

        if (a.Has("below") && !a.Has("idle")) return ctx.Fail($"{tool}: --below goes with --idle <pid|name>.");
        if (a.Get("idle") is { } idle)
        {
            var limit = a.GetDouble("below", 2);
            if (limit is <= 0 or > 6400) return ctx.Fail($"{tool}: --below needs a percentage of one core, for example 25.");
            // Judged over the last 3 seconds as a whole. Windows counts CPU time in steps of 16 ms: within one look of
            // 0.3 s a single step is 5% of a core, and a program that uses 0.5% would never have been "below 2%".
            var window = TimeSpan.FromSeconds(3);
            var looks = new List<(long at, Dictionary<(int, long), long> cpu)>();
            var (lastBusy, lastOver) = (-1.0, TimeSpan.Zero); // only ever a measured figure
            var running = true;
            idleNote = () => !running ? $" ({idle} is not running{(OnlySimilar(idle) is { Length: > 0 } similar ? ": " + similar : "")})"
                : lastBusy >= 0 ? $" ({idle} used {Format.Pct(lastBusy)}% of a core over the last {Format.Duration(lastOver)}; --below sets the limit)" : "";
            checks.Add(($"{idle} to stay below {Format.Pct(limit)}% of a core for 3s", () =>
            {
                var cpu = Meant(ProcessSnapshot.Take(), idle).ToDictionary(p => (p.Pid, p.CreateTime), p => p.CpuTime);
                var now = Stopwatch.GetTimestamp();
                running = cpu.Count > 0;
                if (looks.Count > 0 && looks[^1].cpu.Keys.Any(k => !cpu.ContainsKey(k))) looks.Clear(); // one has ended: what it used at last is not known
                if (!running)
                {
                    lastBusy = -1; // gone: nothing measured counts any more
                    return false;
                }

                looks.Add((now, cpu));
                while (looks.Count > 2 && Stopwatch.GetElapsedTime(looks[1].at, now) >= window) looks.RemoveAt(0);
                var over = Stopwatch.GetElapsedTime(looks[0].at, now);
                if (looks.Count < 2 || over.Ticks <= 0) return false; // the first look has nothing to compare with
                var from = looks[0].cpu;
                (lastBusy, lastOver) = (100.0 * cpu.Sum(p => p.Value - from.GetValueOrDefault(p.Key)) / over.Ticks, over); // one that started meanwhile counts from 0
                return over >= window && lastBusy < limit;
            }));
        }

        if (checks.Count == 0) return ctx.Fail($"{tool}: no condition given. See `agentprobe help {tool}`.");
        var failed = new Dictionary<string, string>(); // per condition: why it could not be looked at (no access, a file somebody has locked)
        bool Holds((string name, Func<bool> met) c)
        {
            try
            {
                failed.Remove(c.name);
                return c.met();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                failed[c.name] = ex.Message.TrimEnd('.');
                return false;
            }
        }

        // How busy a program is has to be measured all the time: once met, --idle is looked at on every round.
        static bool Measured(string name) => name.Contains("% of a core", StringComparison.Ordinal);
        string Missing(List<(string name, Func<bool> met)> pending) => string.Join(", ", pending.Select(c => c.name + (failed.TryGetValue(c.name, out var broke) ? $" (could not be checked: {broke})" : notes.TryGetValue(c.name, out var why) && why() is { Length: > 0 } text ? $" ({text})" : outcomes.TryGetValue(c.name, out var what) ? $" ({what()})" : "")));
        string Met() => string.Join(", ", checks.Select(c => c.name + (outcomes.TryGetValue(c.name, out var what) ? $" ({what()})" : "")));

        var sw = Stopwatch.StartNew();
        var pending = checks.ToList();
        while (true)
        {
            var looked = checks.Where(c => pending.Contains(c) || Measured(c.name)).ToList();
            pending = looked.Where(c => !Holds(c)).ToList();
            if (pending.Count == 0) pending = checks.Where(c => !looked.Contains(c) && !Holds(c)).ToList(); // all must hold at the same time
            if (pending.Count == 0)
            {
                ctx.Out.WriteLine(expect
                    ? $"ok: {Met()}{(sw.Elapsed.TotalSeconds >= 1 ? $" (after {Format.Duration(sw.Elapsed)})" : "")}"
                    : $"ok after {Format.Duration(sw.Elapsed)}: {Met()}");
                if (windowChoice != null) ctx.Out.WriteLine(windowChoice);

                // The window is there, but the app may already wait for an answer (an update notice, a sign-in):
                // the window then takes no input, and a request to close it does nothing.
                if (windowsFound is { Count: > 0 } there && AppDialogs.Over(there.FirstOrDefault(w => w.Disabled) ?? there[0]) is { } waiting)
                    foreach (var line in waiting) ctx.Out.WriteLine(line);
                return 0;
            }

            if (sw.Elapsed >= timeout)
            {
                var note = idleNote != null && pending.Any(c => Measured(c.name)) ? idleNote() : "";
                var waited = sw.Elapsed - timeout > TimeSpan.FromSeconds(1) ? sw.Elapsed : timeout; // a look can take longer than the time it was given
                ctx.Out.WriteLine(expect
                    ? $"FAILED after {Format.Duration(waited)}: {Missing(pending)}{note}"
                    : $"timed out after {Format.Duration(waited)}; still waiting for: {Missing(pending)}{note}");
                if (windowChoice != null) ctx.Out.WriteLine(windowChoice);

                // A program that does not end often waits at a dialog: its window is disabled under it.
                foreach (var pid in stillRunning.SelectMany(f => f()).Distinct().Take(2))
                    if (AppDialogs.OfProcess(pid) is { } waiting)
                        foreach (var line in waiting) ctx.Out.WriteLine(line);
                return expect ? 1 : 124;
            }

            await Task.Delay(300, ctx.Ct);
        }
    }

    /// <summary>The program file a process runs from, or null when it cannot be opened.</summary>
    private static string? PathOf(ProcessEntry p)
    {
        var h = OpenSame(p);
        if (h == 0) return null;
        try
        {
            return Win32.GetProcessImagePath(h);
        }
        finally
        {
            Win32.CloseHandle(h);
        }
    }

    /// <summary>A handle to the very process of the snapshot (same creation time), or 0: a pid can be reused in between.</summary>
    private static nint OpenSame(ProcessEntry p)
    {
        var h = Win32.OpenProcess(Win32.PROCESS_QUERY_LIMITED_INFORMATION | Win32.SYNCHRONIZE, false, p.Pid);
        if (h == 0 || (Win32.GetProcessTimes(h, out var created, out _, out _, out _) && created == p.CreateTime)) return h;
        Win32.CloseHandle(h);
        return 0;
    }

    private sealed class OwnedHandles : List<nint>, IDisposable
    {
        public void Dispose()
        {
            foreach (var h in this) Win32.CloseHandle(h);
            Clear();
        }
    }


    private static bool FileContains(string path, System.Text.RegularExpressions.Regex re)
    {
        if (!File.Exists(path)) throw new IOException("the file is not there, or its folder may not be looked at"); // said in the answer
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var carried = ""; // the end of a piece of a line of more than 1 MB: what is looked for may lie across the cut
        foreach (var (text, _, _, more) in FileTools.Pieces(fs, 0, FileTools.DetectUtf16(fs)))
        {
            if (re.IsMatch(text) || (carried.Length > 0 && re.Matches(carried + text).Any(m => m.Index + m.Length > carried.Length))) return true;
            carried = more ? text[^Math.Min(text.Length, 4096)..] : "";
        }

        return false;
    }
}
