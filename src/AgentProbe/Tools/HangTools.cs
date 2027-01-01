using System.Diagnostics;
using System.Runtime.InteropServices;
using AgentProbe.Native;
using AgentProbe.Target;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>One time a program stopped responding, as it was found while it still hung.</summary>
internal sealed class HangCapture
{
    public int No;
    public int Pid;
    public nint Hwnd;
    public DateTime? GoneUtc; // its window is not there any more, and what became of the program is not clear yet
    public string Process = "";
    public string Window = "";
    public DateTime AtUtc;
    public DateTime? EndUtc;
    public string Outcome = "still not responding";
    public string Why = "";         // what its window thread waits for, in one line
    public string Stacks = "";      // every thread, at the first look
    public string Later = "";       // its window thread again, a moment later: stuck in one place, or moving
    public string? Dump;
    public string? DumpProblem;
}

/// <summary>
/// Watches for programs that stop responding and takes their stacks and a dump while they hang. Windows keeps neither:
/// its hang event says that a program was closed, not where it was stuck, and once the person at the PC has closed the
/// greyed-out window there is nothing left to look at.
/// </summary>
internal sealed partial class HangWatch : IDisposable
{
    private readonly TargetRuntime _runtime;
    private readonly CancellationTokenSource _stop = new();
    private readonly List<HangCapture> _captures = [];
    private readonly Dictionary<int, HangCapture> _open = [];
    private const int Most = 30;

    public HangWatch(TargetRuntime runtime, List<string> names, TimeSpan after, bool dump, bool full)
    {
        _runtime = runtime;
        (Names, After, WithDump, Full) = (names, after, dump, full);
        _ = Task.Factory.StartNew(Loop, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
    }

    public List<string> Names { get; }

    public TimeSpan After { get; }

    public bool WithDump { get; }

    public bool Full { get; }

    public DateTime SinceUtc { get; } = DateTime.UtcNow;

    public int Left { get; private set; } // hangs after the limit: counted, not captured

    public List<HangCapture> Captures()
    {
        lock (_captures) return [.. _captures];
    }

    /// <summary>The capture of a process that hangs now, or null.</summary>
    public HangCapture? Open(int pid)
    {
        lock (_captures) return _open.GetValueOrDefault(pid);
    }

    private void Loop()
    {
        while (!_stop.Token.WaitHandle.WaitOne(500))
        {
            try
            {
                Look();
            }
            catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
            {
                // one look that failed (a process went away in the middle of it): the next one goes on
            }
        }
    }

    private void Look()
    {
        HashSet<int> frozen;
        lock (_runtime.Controls.Gate) frozen = _runtime.Controls.FrozenProcesses.Values.Select(f => f.Pid).ToHashSet();
        var processes = ProcessSnapshot.Take();
        var wanted = Names.Count == 0 ? null : Names.SelectMany(n => ProcessTools.Find(processes, n)).Select(p => p.Pid).ToHashSet();
        var windows = UiTools.EnumerateWindows().Where(w => w.Visible && w.Title.Length > 0 && w.Pid != Environment.ProcessId && w.Class != "Ghost"
                                                            && !frozen.Contains(w.Pid) && (wanted == null || wanted.Contains(w.Pid))).ToList();
        // A program that agentprobe itself holds (while a dump of it is written, say) cannot answer: asked about after the
        // windows were, because that takes its time.
        var hung = windows.Where(Hangs).GroupBy(w => w.Pid).Where(g => _open.ContainsKey(g.Key) || !InspectTools.StoppedHere(g.Key)).ToDictionary(g => g.Key, g => g.First());

        foreach (var (pid, capture) in _open.ToList())
        {
            if (hung.ContainsKey(pid) || frozen.Contains(pid)) continue; // frozen by `freeze`: it cannot answer, whatever it would do
            var now = DateTime.UtcNow;
            string how;
            if (windows.Any(w => w.Hwnd == capture.Hwnd))
            {
                how = "answered again {0} after it was caught";
                capture.GoneUtc = null;
            }
            else
            {
                // A program that is ended loses its windows first and is in the process list a moment longer: that its
                // window hangs no more is then not an answer. Wait for what becomes of it.
                capture.GoneUtc ??= now;
                if (!processes.Any(p => p.Pid == pid)) how = "ended {0} later, still hanging (closed by somebody, or by itself)";
                else if (now - capture.GoneUtc < TimeSpan.FromSeconds(3)) continue;
                else how = "its window went after {0}; the program runs on";
                now = capture.GoneUtc.Value;
            }

            capture.EndUtc = now;
            capture.Outcome = string.Format(how, Format.Duration(now - capture.AtUtc));
            lock (_captures) _open.Remove(pid);
        }

        foreach (var (pid, window) in hung)
        {
            if (_open.ContainsKey(pid)) continue;
            if (_captures.Count >= Most)
            {
                Left++;
                continue;
            }

            Capture(window, processes.FirstOrDefault(p => p.Pid == pid)?.Name ?? "?");
        }
    }

    /// <summary>Windows' own verdict (five seconds without taking a message), or the window's answer to a message within a shorter time.</summary>
    private bool Hangs(WindowInfo w)
    {
        if (w.Hung || After >= TimeSpan.FromSeconds(5)) return w.Hung;
        return SendMessageTimeoutW(w.Hwnd, 0, 0, 0, 0, (uint)After.TotalMilliseconds, out _) == 0 && Marshal.GetLastPInvokeError() == 1460; // WM_NULL, SMTO_NORMAL; ERROR_TIMEOUT
    }

    private void Capture(WindowInfo window, string name)
    {
        var tid = (int)Win32.GetWindowThreadProcessId(window.Hwnd, out _);
        var c = new HangCapture { Pid = window.Pid, Hwnd = window.Hwnd, Process = name, Window = window.Title, AtUtc = DateTime.UtcNow };
        c.Stacks = Stacks(window.Pid, "--frames", "30", "--top", "40");
        c.Why = InspectTools.WhyBlocked(_runtime, window.Pid, tid);
        lock (_captures)
        {
            c.No = _captures.Count + 1;
            _captures.Add(c);
            _open[window.Pid] = c;
        }

        _runtime.Audit.Write($"hang captured: {name} ({window.Pid}) \"{Format.Clip(window.Title, 60)}\"{(WithDump ? ", with a dump" : "")}");
        if (_stop.Token.WaitHandle.WaitOne(1500)) return;
        c.Later = Stacks(window.Pid, "--tid", tid.ToString(), "--frames", "30");
        if (!WithDump) return;
        var folder = Path.Combine(_runtime.WorkDir, "hangs");
        try
        {
            Directory.CreateDirectory(folder);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            c.DumpProblem = ex.Message.ReplaceLineEndings(" ");
            return;
        }

        var file = Path.Combine(folder, $"{Path.GetFileNameWithoutExtension(name)}-{window.Pid}-{DateTime.Now:HHmmss}.dmp");
        c.Dump = DumpTool.Write(window.Pid, file, Full, out c.DumpProblem) ? file : null;
    }

    private string Stacks(int pid, params string[] options)
    {
        var output = new StringWriter { NewLine = "\n" };
        var ctx = new ToolContext { Out = output, Err = output, Ct = _stop.Token, Runtime = _runtime, SendFile = (_, _, _, _) => Task.CompletedTask };
        ToolRegistry.Find("stacks")!.Run(ctx, [pid.ToString(), .. options]).GetAwaiter().GetResult();
        return output.ToString().TrimEnd();
    }

    public void Dispose() => _stop.Cancel();

    [LibraryImport("user32.dll", SetLastError = true)]
    private static partial nint SendMessageTimeoutW(nint hwnd, uint message, nint w, nint l, uint flags, uint timeout, out nint result);
}

internal static class HangTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("hangs", "Monitor", "Catch a program that stops responding: its stacks and a dump, taken while it hangs",
            """
            hangs on [name|pid ...] [--after 5s] [--no-dump] [--full]
            hangs                    what was caught so far: which program, when, where it was stuck, how it ended
            hangs show <N>           every thread of that one, and its window thread again a moment later
            hangs off
              Windows records that a program hung and was closed, not where it was stuck, and keeps no dump of it: once
              the greyed-out window is closed there is nothing left to look at. With this on, the moment a window stops
              responding its program's stacks are taken (who waits for whom, .NET frames, a deadlock), its window
              thread's again after 1.5s (waiting in the same place: stuck; running, or in another: busy), and a dump.
              NOT caught: a window thread that waits in .NET (a lock, Task.Wait, .Result, WaitOne). It still answers
              Windows and repaints, and takes no input: `stacks MyApp` while it does shows what it waits for.
              Without names every program with a window is watched. --after: how long a window has not answered before
              it counts (250ms to 5s; 5s is Windows' own measure). Less than 5s needs names, because it asks each of
              their windows with a message twice a second.
              The dump is a small one (stacks, modules, no heap) in the session workspace on the target; --full has all
              memory, --no-dump takes none. `pull` brings it here; it goes with the workspace at `end`.
              A hang caught is also said in the answer of your next command.
            """, HangsAsync) { Quiet = true, LoudVerbs = ["on", "off"], Flags = HangsFlags },
    ];

    private static string[] HangsFlags => ["no-dump", "full"];

    private static Task<int> HangsAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, HangsFlags);
        var watch = ctx.Runtime.HangWatch;
        switch (a.Positionals.FirstOrDefault()?.ToLowerInvariant())
        {
            case "on":
            {
                var names = a.Positionals.Skip(1).ToList();
                var after = a.GetDuration("after") ?? TimeSpan.FromSeconds(5);
                if (after < TimeSpan.FromMilliseconds(250) || after > TimeSpan.FromSeconds(5)) return Task.FromResult(ctx.Fail("hangs on: --after is from 250ms to 5s (after 5s Windows itself calls a window hung)."));
                if (after < TimeSpan.FromSeconds(5) && names.Count == 0) return Task.FromResult(ctx.Fail("hangs on: --after below 5s needs the names of the programs to ask."));
                if (a.Flag("no-dump") && a.Flag("full")) return Task.FromResult(ctx.Fail("hangs on: --no-dump and --full exclude each other."));
                foreach (var name in names) ProcessTools.NeedName(name);
                var before = watch?.Captures().Count ?? 0;
                watch?.Dispose();
                ctx.Runtime.HangWatch = watch = new HangWatch(ctx.Runtime, names, after, !a.Flag("no-dump"), a.Flag("full"));
                ctx.Out.WriteLine($"catching hangs of {Who(watch)}: when a window has not answered for {Format.Duration(after)}, the program's stacks{(watch.WithDump ? $" and a {(watch.Full ? "full" : "small")} dump" : "")} are taken. " +
                                  "The next command's answer says so; `hangs` lists them, `hangs off` stops it.");
                if (before > 0) ctx.Out.WriteLine($"[it starts anew: the {before} hang{(before == 1 ? "" : "s")} caught until now {(before == 1 ? "is" : "are")} no longer listed; a dump taken stays in the workspace]");
                return Task.FromResult(0);
            }

            case "off":
                if (watch == null) return Task.FromResult(ctx.Fail("hangs: not on."));
                List(ctx, watch);
                watch.Dispose();
                ctx.Runtime.HangWatch = null;
                ctx.Out.WriteLine("no longer catching hangs" + (watch.Captures().Any(c => c.Dump != null) ? " (the dumps stay in the workspace)" : ""));
                return Task.FromResult(0);
            case "show":
            {
                if (watch == null) return Task.FromResult(ctx.Fail("hangs: not on."));
                var captures = watch.Captures();
                var no = a.Positionals.Count > 1 && int.TryParse(a.Positionals[1].TrimStart('#'), out var n) ? n : captures.Count;
                if (captures.FirstOrDefault(x => x.No == no) is not { } c) return Task.FromResult(ctx.Fail(captures.Count == 0 ? "hangs show: none was caught." : $"hangs show: which one? 1 to {captures.Count}."));
                ctx.Out.WriteLine(Line(c));
                ctx.Out.WriteLine(c.Stacks);
                if (c.Later.Length > 0)
                {
                    ctx.Out.WriteLine("--- its window thread 1.5s later" + (Frames(c.Later) is { Count: > 0 } later && Frames(c.Stacks, c.Later) is { } first ? later.SequenceEqual(first) ? Waits(c.Later) ? " (the same place: stuck there)" : " (the same function, and it runs: busy in there, not waiting)" : " (another place: it is busy, not stuck)" : ""));
                    ctx.Out.WriteLine(string.Join('\n', c.Later.Split('\n').Skip(1)));
                }

                return Task.FromResult(0);
            }

            case null:
                if (watch == null)
                {
                    ctx.Out.WriteLine("not on. `hangs on MyApp` catches the moment it stops responding: its stacks and a dump.");
                    return Task.FromResult(0);
                }

                List(ctx, watch);
                return Task.FromResult(0);
            case var other:
                return Task.FromResult(ctx.Fail($"hangs: unknown subcommand '{other}'. Use on, show, off, or nothing for the list."));
        }
    }

    private static string Who(HangWatch w) => w.Names.Count == 0 ? "every program with a window" : string.Join(", ", w.Names);

    private static void List(ToolContext ctx, HangWatch watch)
    {
        var captures = watch.Captures();
        ctx.Out.WriteLine($"catching hangs of {Who(watch)} for {Format.Duration(DateTime.UtcNow - watch.SinceUtc)}: {captures.Count} caught{(watch.Left > 0 ? $"; more came after that and were not captured (the limit is {captures.Count})" : "")}" +
                          (captures.Count == 0 ? ". (A window thread that waits in .NET, for a lock or a Task, still answers Windows and is not caught: `stacks` shows it.)" : ""));
        foreach (var c in captures) ctx.Out.WriteLine(Line(c));
    }

    private static string Line(HangCapture c) =>
        $"#{c.No} {Format.Time(c.AtUtc)} {c.Process} (pid {c.Pid}) \"{Format.Clip(c.Window, 50)}\": {c.Outcome}. {c.Why}" +
        (c.Dump != null ? $"\n   dump {c.Dump}" : c.DumpProblem != null ? $"\n   no dump: {c.DumpProblem}" : "");

    private static bool Waits(string thread) => thread.Split('\n').FirstOrDefault(l => l.StartsWith("== ", StringComparison.Ordinal))?.Contains("wait:", StringComparison.Ordinal) == true;

    /// <summary>The frames of the one thread in <paramref name="text"/>; with <paramref name="of"/>, of the thread that text is about, out of all of them.</summary>
    private static List<string>? Frames(string text, string? of = null)
    {
        var lines = text.Split('\n');
        var tid = System.Text.RegularExpressions.Regex.Match(of ?? text, @"(?m)^== .*\(tid (\d+)").Groups[1].Value;
        var at = Array.FindIndex(lines, l => l.StartsWith("== ", StringComparison.Ordinal) && System.Text.RegularExpressions.Regex.IsMatch(l, $@"\b{tid}\b"));
        return tid.Length == 0 || at < 0 ? null : lines.Skip(at + 1).TakeWhile(l => !l.StartsWith("== ", StringComparison.Ordinal)).Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('>')).ToList();
    }
}
