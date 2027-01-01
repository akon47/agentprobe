using System.Runtime.InteropServices;
using AgentProbe.Native;
using AgentProbe.Target;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>What this session did to other processes, so that it can be put back exactly (and only that).</summary>
internal sealed class ProcessControls
{
    public sealed class Frozen
    {
        public required int Pid;
        public required long CreateTime;
        public required string Name;
        public required Action Undo;
        public required bool WasSuspended; // by something else, before this session froze it
        public CancellationTokenSource? Timer;
    }

    public sealed class Limited
    {
        public required int Pid;
        public required long CreateTime;
        public required string Name;
        public required Action Undo;
        public nuint? Affinity;     // the mask before this session changed it
        public uint? Priority;      // the priority class before
        public long Since = DateTime.UtcNow.ToFileTimeUtc(); // what the process starts from here on inherits its limits
        public readonly HashSet<nuint> GivenAffinity = [];   // what this session set, to know what was inherited from it
        public readonly HashSet<uint> GivenPriority = [];
        public nint Job;            // the job object this session put the process in (a memory or upload limit)
        public bool Upload;
        public readonly List<string> What = [];
    }

    public sealed class Held
    {
        public required string Path;
        public required FileStream Stream;
        public required Action Undo;
        public required bool OthersMayRead;
        public CancellationTokenSource? Timer;
    }

    public readonly object Gate = new();
    public readonly Dictionary<string, Held> HeldFiles = new(StringComparer.OrdinalIgnoreCase);
    public readonly Dictionary<(int, long), Frozen> FrozenProcesses = [];
    public readonly Dictionary<(int, long), Limited> LimitedProcesses = [];
}

/// <summary>
/// Making a process misbehave on purpose, for a test: hang it (freeze), or give it less of the PC (limit). Both are
/// put back at `--off` or when the session ends, and both write what they do to the activity log on the target.
/// </summary>
internal static partial class ControlTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("freeze", "Run", "Suspend a process for a test (it hangs as if stuck); resumed at --off, after --for, or at session end",
            """
            freeze <pid|name> [--for 10s]
            freeze <pid|name> --off
              Every thread of the process stops: its windows take no input and it answers nothing, as in a real
              hang (but Windows does not ghost its windows as NOT RESPONDING; `windows` marks them SUSPENDED). Tests what the other side does then: a client's timeout and reconnect, a watchdog, the
              "not responding" handling. Without --for it stays frozen until `freeze <name> --off` or the end of the
              session. Refused for Windows' own processes and for whatever shows agentprobe's window.
              If agentprobe itself is killed meanwhile, nothing resumes the process: end it and start it again.
            """, FreezeAsync),
        new("limit", "Run", "Give a process less of the PC for a test: fewer CPU cores, a lower priority, a memory limit",
            """
            limit <pid|name> [--cores N | --cpus 0,2] [--priority idle|below|normal|above|high] [--memory 500MB] [--upload 100KB]
            limit <pid|name> --off
              --cores 1 runs it on one core: races and ordering bugs show more often, and the PC behaves like a
              weak one. --priority lets other work go first. --memory caps what it may commit (a Job object):
              allocations beyond it fail, as on a PC without enough memory (out-of-memory handling).
              --upload is the most it may send to other PCs in a second, as over a slow line (what it sends to this same
              PC is not slowed). Only connections it opens AFTER this are slowed: set it before the program connects, or
              make it connect again. Windows can only slow what a program sends, not what it receives.
              Put back at `limit <name> --off` or at the end of the session, also for what the program started meanwhile
              (as far as parent ids lead); not when agentprobe itself is killed. A memory or upload limit is lifted then, but
              the process stays in the job agentprobe made (Windows cannot take a process out of a job).
            """, LimitAsync),
        new("hold", "Run", "Keep a file locked for a test: the app meets \"in use by another process\"",
            """
            hold <file> [--for 30s] [--allow-read]
            hold --off [file]
              Opens the file and keeps it open so that nothing else can open it (a sharing violation, what an
              antivirus scan, a backup or a second instance does to an app). --allow-read lets others read it but
              not write, rename or delete it. Tests what the app does when its settings, log or data file is in
              use: an error message, a retry, or a crash. Released after --for, at `hold --off`, or at the end of
              the session. Files of Windows and agentprobe's own files are refused.
            """, HoldAsync),
    ];

    // ------------------------------------------------------------------ hold

    private static Task<int> HoldAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "off", "allow-read");
        var controls = ctx.Runtime.Controls;
        if (a.Flag("off"))
        {
            List<ProcessControls.Held> hits;
            lock (controls.Gate)
            {
                var wanted = a.Positionals.Count > 0 ? ctx.Runtime.ResolvePath(a.Positionals[0]) : null;
                hits = controls.HeldFiles.Values.Where(h => wanted == null || h.Path.Equals(wanted, StringComparison.OrdinalIgnoreCase)).ToList();
            }

            if (hits.Count == 0) return Task.FromResult(ctx.Fail(a.Positionals.Count == 0 ? "hold --off: this session holds no file." : $"hold --off: this session does not hold '{a.Positionals[0]}'."));
            foreach (var h in hits) ctx.Out.WriteLine(Release(ctx.Runtime, h, "released (hold --off)"));
            return Task.FromResult(0);
        }

        if (a.Positionals.Count == 0) return Task.FromResult(ctx.Fail("hold: which file?"));
        var path = ctx.Runtime.ResolvePath(a.Positionals[0]);
        if (Directory.Exists(path)) return Task.FromResult(ctx.Fail($"hold: {path} is a folder; name a file in it."));
        if (!File.Exists(path) && PathLook.At(path, out var cannot) == null && cannot != null) return Task.FromResult(ctx.Fail($"hold: {PathLook.NotThere(path)}"));
        if (!File.Exists(path)) return Task.FromResult(ctx.Fail($"hold: {path} does not exist on the target (it is not created: an app that makes the file itself would find it there)."));
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (path.StartsWith(windows + "\\", StringComparison.OrdinalIgnoreCase)) return Task.FromResult(ctx.Fail($"hold: {path} belongs to Windows; locking it can stop more than the app under test. Nothing was changed."));
        if (path.Equals(AppInfo.ExePath, StringComparison.OrdinalIgnoreCase) || path.Equals(ctx.Runtime.Audit.FilePath, StringComparison.OrdinalIgnoreCase))
            return Task.FromResult(ctx.Fail("hold: that is agentprobe's own file. Nothing was changed."));
        var duration = a.GetWait("for");
        if (a.Has("for") && (duration == null || duration <= TimeSpan.Zero)) return Task.FromResult(ctx.Fail("hold: --for needs a duration such as 30s or 2m."));
        lock (controls.Gate)
        {
            if (controls.HeldFiles.ContainsKey(path)) return Task.FromResult(ctx.Fail($"hold: this session already holds {path}; `hold --off \"{path}\"` releases it."));
        }

        FileStream stream;
        try
        {
            stream = new FileStream(path, FileMode.Open, FileAccess.Read, a.Flag("allow-read") ? FileShare.Read : FileShare.None);
        }
        catch (IOException ex)
        {
            var holders = FileTools.WhoHolds(path);
            return Task.FromResult(ctx.Fail($"hold: {path} is open in another program in a way that does not allow locking it ({ex.Message.TrimEnd('.')})" +
                                            (holders.Length > 0 ? $": {holders}" : "") + ". Close it there first, or the app already meets the situation. Nothing was changed."));
        }
        catch (UnauthorizedAccessException)
        {
            return Task.FromResult(ctx.Fail($"hold: no access to {path} with the rights agentprobe has on the target. Nothing was changed."));
        }

        ProcessControls.Held? entry = null;
        Action undo = () =>
        {
            entry!.Timer?.Cancel();
            entry.Stream.Dispose();
            lock (controls.Gate) controls.HeldFiles.Remove(path); // the session can go on after this (a reboot that did not happen)
        };
        entry = new ProcessControls.Held { Path = path, Stream = stream, Undo = undo, OthersMayRead = a.Flag("allow-read") };
        lock (controls.Gate) controls.HeldFiles[path] = entry;
        ctx.Runtime.AddUndo($"lock on {path}", undo);
        ctx.Runtime.Audit.Write($"holding {path} locked{(duration != null ? $" for {Format.Duration(duration.Value)}" : "")}" + (entry.OthersMayRead ? " (others may read)" : ""));
        if (duration != null)
        {
            entry.Timer = new CancellationTokenSource();
            var runtime = ctx.Runtime;
            _ = Task.Delay(duration.Value, entry.Timer.Token).ContinueWith(t =>
            {
                if (!t.IsCanceled) Release(runtime, entry, $"released after {Format.Duration(duration.Value)}");
            }, TaskScheduler.Default);
        }

        ctx.Out.WriteLine($"holding {path}: " + (entry.OthersMayRead ? "others can read it, but not write, rename or delete it" : "nothing else can open it (they get a sharing violation, \"in use by another process\")") +
                          (duration != null ? $". Released at {DateTime.Now.Add(duration.Value):HH:mm:ss} (after {Format.Duration(duration.Value)})." : $". Held until `hold --off` or the end of the session."));
        return Task.FromResult(0);
    }

    private static string Release(TargetRuntime runtime, ProcessControls.Held h, string how)
    {
        lock (runtime.Controls.Gate)
        {
            if (!runtime.Controls.HeldFiles.Remove(h.Path)) return $"{h.Path} was already released";
        }

        h.Timer?.Cancel();
        runtime.RemoveUndo(h.Undo);
        h.Stream.Dispose();
        runtime.Audit.Write($"lock on {h.Path} {how}");
        return $"{h.Path} {how}";
    }

    private static readonly HashSet<string> Untouchable = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Idle", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe",
        "dwm.exe", "svchost.exe", "fontdrvhost.exe", "Registry", "Memory Compression", "MsMpEng.exe",
    };

    /// <summary>Why this process must not be frozen or limited, or null.</summary>
    private static string? Refusal(ProcessEntry p)
    {
        if (p.Pid == Environment.ProcessId) return "that is agentprobe itself";
        if (Untouchable.Contains(p.Name)) return $"{p.Name} is part of Windows: stopping it can stop the whole PC";
        if (UiTools.EnumerateWindows().Any(w => w.Pid == p.Pid && UiTools.IsOwnWindow(w.Hwnd))) return $"{p.Name} shows agentprobe's own window on the target, which the person there must always see";
        return IsCritical(p.Pid) ? $"{p.Name} is a critical process: Windows stops when it does" : null;
    }

    /// <summary>Does Windows stop when this process ends? False when it cannot be asked.</summary>
    internal static bool IsCritical(int pid)
    {
        var h = Win32.OpenProcess(Win32.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == 0) return false;
        try
        {
            return IsCritical(h);
        }
        finally
        {
            Win32.CloseHandle(h);
        }
    }

    private static unsafe bool IsCritical(nint process)
    {
        uint critical = 0;
        return Win32.NtQueryInformationProcess(process, 29, &critical, 4, out _) >= 0 && critical != 0; // ProcessBreakOnTermination
    }

    private static ProcessEntry? Pick(ToolContext ctx, string tool, ArgParser a)
    {
        if (a.Positionals.Count == 0)
        {
            ctx.Fail($"{tool}: which process? Give a pid or a name.");
            return null;
        }

        var matches = ProcessTools.Find(ProcessSnapshot.Take(), a.Positionals[0]).Where(p => p.Pid != Environment.ProcessId).ToList();
        if (matches.Count == 0)
        {
            ctx.Fail($"{tool}: no process matches '{a.Positionals[0]}'.");
            return null;
        }

        if (matches.Count > 1)
        {
            ctx.Fail($"{tool}: {matches.Count} processes match '{a.Positionals[0]}' ({string.Join(", ", matches.Take(8).Select(m => $"{m.Name} {m.Pid}"))}); give the pid. Nothing was changed.");
            return null;
        }

        return matches[0];
    }

    /// <summary>Which of the processes this session froze or limited `--off [pid|name]` means: by the same rule that found them.</summary>
    private static List<T> Meant<T>(ArgParser a, IReadOnlyCollection<T> all, Func<T, int> pid, Func<T, string> name)
        => a.Positionals.Count == 0 ? [.. all]
            : int.TryParse(a.Positionals[0], out var id) ? all.Where(x => pid(x) == id).ToList()
            : ProcessTools.ByName(all, name, a.Positionals[0]);

    // ------------------------------------------------------------------ freeze

    private static Task<int> FreezeAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "off");
        var controls = ctx.Runtime.Controls;
        if (a.Flag("off"))
        {
            // --off also finds a frozen process by name after it is the only one left of several.
            List<ProcessControls.Frozen> hits;
            lock (controls.Gate)
            {
                hits = Meant(a, controls.FrozenProcesses.Values, f => f.Pid, f => f.Name);
            }

            if (hits.Count == 0)
            {
                if (a.Positionals.Count == 0) return Task.FromResult(ctx.Fail("freeze --off: this session has frozen nothing."));
                var others = ProcessTools.Find(ProcessSnapshot.Take(), a.Positionals[0]).Take(20).Where(x => InspectTools.AllSuspended(x.Pid)).Take(3).ToList();
                return Task.FromResult(ctx.Fail($"freeze --off: this session has not frozen '{a.Positionals[0]}'." + (others.Count == 0 ? "" :
                    $" {string.Join(", ", others.Select(x => $"{x.Name} ({x.Pid})"))} {(others.Count == 1 ? "is" : "are")} suspended all the same, by something else (a debugger, Windows for a Store app, an agentprobe that was killed): this session cannot undo that. Ending the program and starting it again does.")));
            }

            var left = 0;
            foreach (var f in hits)
            {
                ctx.Out.WriteLine(Thaw(ctx.Runtime, f, "resumed (freeze --off)", out var resumed));
                if (!resumed) left++;
            }

            return Task.FromResult(left > 0 ? 1 : 0);
        }

        var p = Pick(ctx, "freeze", a);
        if (p == null) return Task.FromResult(2);
        if (Refusal(p) is { } why) return Task.FromResult(ctx.Fail($"freeze: {why}. Nothing was changed."));
        var key = (p.Pid, p.CreateTime);
        var duration = a.GetWait("for");
        if (a.Has("for") && (duration == null || duration <= TimeSpan.Zero)) return Task.FromResult(ctx.Fail("freeze: --for needs a duration such as 10s or 2m."));
        var h = Win32.OpenProcess(PROCESS_SUSPEND_RESUME, false, p.Pid);
        if (h == 0) return Task.FromResult(ctx.Fail(ProcessTools.WhyNotOpen("freeze", p.Name, p.Pid)));
        var what = $"freeze of {p.Name} (pid {p.Pid})";
        ProcessControls.Frozen? entry = null;
        Action undo = () =>
        {
            // Thrown, so that the end of the session says "could not revert" and not "reverted" for a process that stays frozen.
            if (Resume(entry!, out _) is { } problem) throw new InvalidOperationException(problem);
            entry!.Timer?.Cancel();
            lock (controls.Gate) controls.FrozenProcesses.Remove(key); // the session can go on after this (a reboot that did not happen)
        };
        try
        {
            // Looked up, suspended and noted in one go: of two `freeze` at the same moment the second would suspend it
            // once more, and --off would leave it frozen.
            lock (controls.Gate)
            {
                if (controls.FrozenProcesses.ContainsKey(key)) return Task.FromResult(ctx.Fail($"freeze: {p.Name} ({p.Pid}) is already frozen by this session; `freeze {p.Pid} --off` resumes it."));
                entry = new ProcessControls.Frozen { Pid = p.Pid, CreateTime = p.CreateTime, Name = p.Name, Undo = undo, WasSuspended = InspectTools.AllSuspended(p.Pid) };
                var status = NtSuspendProcess(h);
                if (status < 0) return Task.FromResult(ctx.Fail($"freeze: Windows refused to suspend {p.Name} ({p.Pid}): 0x{status:X8}. Nothing was changed."));
                controls.FrozenProcesses[key] = entry;
            }
        }
        finally
        {
            Win32.CloseHandle(h);
        }

        ctx.Runtime.AddUndo(what, undo);
        ctx.Runtime.Audit.Write($"froze {p.Name} (pid {p.Pid}){(duration != null ? $" for {Format.Duration(duration.Value)}" : "")}: its threads are suspended");

        if (duration != null)
        {
            entry.Timer = new CancellationTokenSource();
            var token = entry.Timer.Token;
            var runtime = ctx.Runtime;
            _ = Task.Delay(duration.Value, token).ContinueWith(t =>
            {
                if (!t.IsCanceled) Thaw(runtime, entry, $"resumed after {Format.Duration(duration.Value)}", out _);
            }, TaskScheduler.Default);
        }

        var windows = UiTools.EnumerateWindows().Count(w => w.Pid == p.Pid && w.Visible && w.Title.Length > 0);
        ctx.Out.WriteLine($"froze {p.Name} ({p.Pid}): all its threads are suspended" + (windows > 0 ? $"; its {windows} window{(windows == 1 ? "" : "s")} take no input and answer nothing (Windows does not mark a suspended process NOT RESPONDING; `windows` says SUSPENDED)" : "") +
                          (duration != null ? $". It resumes at {DateTime.Now.Add(duration.Value):HH:mm:ss} (after {Format.Duration(duration.Value)})" : ". It stays frozen until `freeze " + p.Pid + " --off` or the end of the session") + ".");
        if (entry.WasSuspended) ctx.Out.WriteLine("  it was suspended already, by something else (a debugger, Windows for a Store app, an agentprobe that was killed): it stays so when this freeze ends.");
        return Task.FromResult(0);
    }

    /// <summary>Resumes a process this session froze and forgets it; the text says what happened.</summary>
    /// <param name="resumed">
    /// False when it does not run: Windows refused (it stays remembered, for another try and for the end of the
    /// session), or something else suspended it as well.
    /// </param>
    private static string Thaw(TargetRuntime runtime, ProcessControls.Frozen f, string how, out bool resumed)
    {
        resumed = true;
        lock (runtime.Controls.Gate)
        {
            if (!runtime.Controls.FrozenProcesses.Remove((f.Pid, f.CreateTime))) return $"{f.Name} ({f.Pid}) was already resumed";
        }

        if (Resume(f, out var gone) is { } problem)
        {
            // Not "has ended while frozen": it is there and frozen. It is remembered again, with its undo.
            lock (runtime.Controls.Gate) runtime.Controls.FrozenProcesses[(f.Pid, f.CreateTime)] = f;
            resumed = false;
            var failed = $"{f.Name} ({f.Pid}) could NOT be resumed and is still frozen: {problem}";
            runtime.Audit.Write(failed);
            return failed;
        }

        f.Timer?.Cancel();
        runtime.RemoveUndo(f.Undo);
        if (!gone && InspectTools.AllSuspended(f.Pid))
        {
            // This session's freeze is taken back, and yet the program does not run: "resumed" would be a lie.
            resumed = false;
            var held = $"{f.Name} ({f.Pid}): the freeze is taken back, but it is STILL suspended, by something else ({(f.WasSuspended ? "it was before this freeze" : "since this freeze")}: a debugger, Windows for a Store app, an agentprobe that was killed). Ending the program and starting it again helps.";
            runtime.Audit.Write(held);
            return held;
        }

        var text = gone ? $"{f.Name} ({f.Pid}) has ended while frozen (nothing to resume)" : $"{f.Name} ({f.Pid}) {how}";
        runtime.Audit.Write(gone ? text : $"resumed {f.Name} (pid {f.Pid}) ({how})");
        return text;
    }

    /// <summary>Null when the process runs again or is gone (or is another process now that has its id); else why it is still frozen.</summary>
    private static string? Resume(ProcessControls.Frozen f, out bool gone)
    {
        gone = !ProcessSnapshot.Take().Any(x => x.Pid == f.Pid && x.CreateTime == f.CreateTime);
        if (gone) return null;
        var h = Win32.OpenProcess(PROCESS_SUSPEND_RESUME, false, f.Pid);
        if (h == 0) return $"it could not be opened (0x{Marshal.GetLastPInvokeError():X})";
        try
        {
            var status = NtResumeProcess(h);
            return status >= 0 ? null : $"Windows refused to resume it (0x{status:X8})";
        }
        finally
        {
            Win32.CloseHandle(h);
        }
    }

    // ------------------------------------------------------------------ limit

    private static Task<int> LimitAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "off");
        var controls = ctx.Runtime.Controls;
        if (a.Flag("off"))
        {
            List<ProcessControls.Limited> hits;
            lock (controls.Gate)
            {
                hits = Meant(a, controls.LimitedProcesses.Values, l => l.Pid, l => l.Name);
            }

            if (hits.Count == 0) return Task.FromResult(ctx.Fail(a.Positionals.Count == 0 ? "limit --off: this session has limited nothing." : $"limit --off: this session has not limited '{a.Positionals[0]}'."));
            var left = 0;
            foreach (var l in hits)
            {
                ctx.Out.WriteLine(Unlimit(ctx.Runtime, l, out var complete));
                if (!complete) left++;
            }

            return Task.FromResult(left > 0 ? 1 : 0);
        }

        if (!a.Has("cores") && !a.Has("cpus") && !a.Has("priority") && !a.Has("memory") && !a.Has("upload"))
            return Task.FromResult(ctx.Fail("limit: say what to limit: --cores N, --cpus 0,2, --priority below, --memory 500MB, --upload 100KB (or --off)."));
        var p = Pick(ctx, "limit", a);
        if (p == null) return Task.FromResult(2);
        if (Refusal(p) is { } why) return Task.FromResult(ctx.Fail($"limit: {why}. Nothing was changed."));

        // Everything is checked before anything is changed: a half-applied limit would be a surprise.
        nuint? mask = null;
        if (a.Has("cores") || a.Has("cpus"))
        {
            if (Environment.ProcessorCount > 64) return Task.FromResult(ctx.Fail("limit: this PC has more than 64 logical processors (several processor groups), which --cores/--cpus do not handle. Nothing was changed."));
            if (a.Get("cpus") is { } list)
            {
                nuint m = 0;
                foreach (var part in list.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    if (!int.TryParse(part, out var cpu) || cpu < 0 || cpu >= Environment.ProcessorCount)
                        return Task.FromResult(ctx.Fail($"limit: --cpus takes processor numbers from 0 to {Environment.ProcessorCount - 1}; '{part}' is not one. Nothing was changed."));
                    m |= (nuint)1 << cpu;
                }

                mask = m;
            }
            else
            {
                var n = a.GetInt("cores", 0);
                if (n < 1 || n > Environment.ProcessorCount) return Task.FromResult(ctx.Fail($"limit: --cores takes 1 to {Environment.ProcessorCount}. Nothing was changed."));
                mask = n == 64 ? nuint.MaxValue : ((nuint)1 << n) - 1;
            }
        }

        uint? priority = null;
        if (a.Get("priority") is { } pr)
        {
            priority = pr.ToLowerInvariant() switch
            {
                "idle" or "low" => 0x40,
                "below" or "belownormal" => 0x4000,
                "normal" => 0x20,
                "above" or "abovenormal" => 0x8000,
                "high" => 0x80,
                _ => null,
            };
            if (priority == null) return Task.FromResult(ctx.Fail($"limit: --priority takes idle, below, normal, above or high (not '{pr}'; realtime is not offered). Nothing was changed."));
        }

        long? memory = null;
        if (a.Get("memory") is { } mem)
        {
            memory = ParseSize(mem);
            if (memory is null or < 1 << 20) return Task.FromResult(ctx.Fail($"limit: --memory takes a size such as 500MB or 2GB (not '{mem}'). Nothing was changed."));
        }

        long? upload = null;
        if (a.Get("upload") is { } up)
        {
            upload = ParseSize(up.Replace("/s", "", StringComparison.OrdinalIgnoreCase));
            if (upload is null or < 1024) return Task.FromResult(ctx.Fail($"limit: --upload takes bytes a second, such as 100KB or 2MB, from 1KB (not '{up}'). Nothing was changed."));
        }

        var h = Win32.OpenProcess(Win32.PROCESS_QUERY_INFORMATION | PROCESS_SET_INFORMATION | PROCESS_SET_QUOTA | Win32.PROCESS_TERMINATE, false, p.Pid);
        if (h == 0) return Task.FromResult(ctx.Fail(ProcessTools.WhyNotOpen("limit", p.Name, p.Pid)));
        var key = (p.Pid, p.CreateTime);
        ProcessControls.Limited? entry;
        var fresh = false;
        lock (controls.Gate)
        {
            if (!controls.LimitedProcesses.TryGetValue(key, out entry))
            {
                ProcessControls.Limited? created = null;
                Action undo = () =>
                {
                    // Thrown, so that the end of the session says "could not revert" and not "reverted" for a limit that stays.
                    var text = Restore(controls, created!, out var complete);
                    if (!complete) throw new InvalidOperationException(text);
                    lock (controls.Gate) controls.LimitedProcesses.Remove(key); // the session can go on after this (a reboot that did not happen)
                };
                created = new ProcessControls.Limited { Pid = p.Pid, CreateTime = p.CreateTime, Name = p.Name, Undo = undo };
                entry = created;
                controls.LimitedProcesses[key] = entry;
                fresh = true;
            }
        }

        // Applied one after the other; a step Windows refuses stops there, and the answer says what was changed before it.
        var done = new List<string>();
        string? failure = null;
        try
        {
            if (mask != null)
            {
                if (!GetProcessAffinityMask(h, out var current, out var system)) failure = $"could not read the CPU affinity of {p.Name}: 0x{Marshal.GetLastPInvokeError():X}";
                else if (!SetProcessAffinityMask(h, mask.Value & system)) failure = $"Windows refused to set the CPU affinity of {p.Name}: 0x{Marshal.GetLastPInvokeError():X}";
                else
                {
                    entry.Affinity ??= current;
                    entry.GivenAffinity.Add(mask.Value & system);
                    done.Add($"runs on CPU {Cpus(mask.Value & system)} ({System.Numerics.BitOperations.PopCount((ulong)(mask.Value & system))} of {Environment.ProcessorCount})");
                }
            }

            if (failure == null && priority != null)
            {
                var before = GetPriorityClass(h);
                if (!SetPriorityClass(h, priority.Value)) failure = $"Windows refused to change the priority of {p.Name}: 0x{Marshal.GetLastPInvokeError():X}";
                else
                {
                    entry.Priority ??= before;
                    entry.GivenPriority.Add(priority.Value);
                    done.Add($"priority {PriorityName(priority.Value)} (was {PriorityName(before)})");
                }
            }

            if (failure == null && (memory != null || upload != null))
            {
                if (entry.Job == 0)
                {
                    var job = CreateJobObjectW(0, 0);
                    if (job == 0 || !AssignProcessToJobObject(job, h))
                    {
                        failure = $"{p.Name} could not be put into a job for the limit: 0x{Marshal.GetLastPInvokeError():X}";
                        if (job != 0) Win32.CloseHandle(job);
                    }
                    else
                    {
                        entry.Job = job;
                    }
                }

                if (failure == null && upload != null)
                {
                    if (!SetUploadLimit(entry.Job, upload.Value)) failure = $"Windows refused the upload limit: 0x{Marshal.GetLastPInvokeError():X}";
                    else
                    {
                        entry.Upload = true;
                        var open = NetTools.OpenToOthers(p.Pid);
                        done.Add($"sends at most {Format.Bytes(upload.Value)} a second to other PCs over connections it opens from now on{(open > 0 ? $" (the {open} it has open now {(open == 1 ? "is" : "are")} NOT slowed)" : "")}");
                    }
                }

                if (failure == null && memory != null)
                {
                    if (!SetMemoryLimit(entry.Job, memory.Value)) failure = $"Windows refused the memory limit: 0x{Marshal.GetLastPInvokeError():X}";
                    else done.Add($"may commit at most {Format.Bytes(memory.Value)} (it has {Format.Bytes(p.PrivateBytes)} now)");
                }
            }
        }
        finally
        {
            Win32.CloseHandle(h);
            if (done.Count > 0 || entry.Job != 0)
            {
                entry.What.AddRange(done);
                ctx.Runtime.RemoveUndo(entry.Undo); // registered once, also when an earlier undo was tried and failed
                ctx.Runtime.AddUndo($"limits on {p.Name} (pid {p.Pid})", entry.Undo);
                if (done.Count > 0) ctx.Runtime.Audit.Write($"limited {p.Name} (pid {p.Pid}): {string.Join("; ", done)}");
            }
            else if (fresh)
            {
                lock (controls.Gate) controls.LimitedProcesses.Remove(key);
            }
        }

        if (failure != null)
        {
            return Task.FromResult(ctx.Fail($"limit: {failure}. " + (done.Count > 0
                ? $"Changed before that: {string.Join("; ", done)} (put back at `limit {p.Pid} --off` or the end of the session)."
                : "Nothing was changed.")));
        }

        ctx.Out.WriteLine($"{p.Name} ({p.Pid}) now {string.Join("; ", done)}. Put back at `limit {p.Pid} --off` or the end of the session.");
        return Task.FromResult(0);
    }

    /// <param name="complete">False when a part of it could not be put back; the text says which.</param>
    private static string Unlimit(TargetRuntime runtime, ProcessControls.Limited l, out bool complete)
    {
        complete = true;
        lock (runtime.Controls.Gate)
        {
            if (!runtime.Controls.LimitedProcesses.Remove((l.Pid, l.CreateTime))) return $"{l.Name} ({l.Pid}) was already put back";
        }

        var text = Restore(runtime.Controls, l, out complete);
        if (complete) runtime.RemoveUndo(l.Undo);
        else lock (runtime.Controls.Gate) runtime.Controls.LimitedProcesses[(l.Pid, l.CreateTime)] = l; // for another try, and for the end of the session
        runtime.Audit.Write($"limits on {l.Name} (pid {l.Pid}) {(complete ? "put back" : "NOT put back completely")}: {text}");
        return $"{l.Name} ({l.Pid}): {text}";
    }

    /// <summary>Puts back what this session changed; says what it did.</summary>
    /// <param name="complete">False when a part of it could not be put back.</param>
    private static string Restore(ProcessControls controls, ProcessControls.Limited l, out bool complete)
    {
        complete = true;
        var all = ProcessSnapshot.Take();
        var now = all.FirstOrDefault(x => x.Pid == l.Pid);
        var ended = now == null || now.CreateTime != l.CreateTime;
        var (children, childrenLeft) = RestoreChildren(controls, l, ProcessSnapshot.Descendants(all, l.Pid, l.Since, ended && now != null ? now.CreateTime : long.MaxValue));
        var parts = new List<string>();
        var meanwhile = new List<string>();
        if (children > 0) meanwhile.Add($"{children} process{(children == 1 ? "" : "es")} it started meanwhile put back too");
        if (childrenLeft.Count > 0) meanwhile.Add($"what it started meanwhile could NOT be put back: {string.Join(", ", childrenLeft)}");
        if (ended)
        {
            if (l.Job != 0)
            {
                // What it started is in the job as well, and may still run.
                SetUploadLimit(l.Job, 0);
                SetMemoryLimit(l.Job, 0);
                Win32.CloseHandle(l.Job);
            }

            l.Job = 0;
            complete = childrenLeft.Count == 0;
            return meanwhile.Count > 0 ? "has ended; " + string.Join("; ", meanwhile) : "has ended; nothing to put back";
        }

        var ok = childrenLeft.Count == 0;
        string Not(string what)
        {
            ok = false;
            return what;
        }

        var h = Win32.OpenProcess(Win32.PROCESS_QUERY_INFORMATION | PROCESS_SET_INFORMATION, false, l.Pid);
        if (h != 0)
        {
            if (l.Affinity is { } mask) parts.Add(SetProcessAffinityMask(h, mask) ? $"CPU {Cpus(mask)} again" : Not("the CPU affinity could NOT be put back"));
            if (l.Priority is { } prio) parts.Add(SetPriorityClass(h, prio) ? $"priority {PriorityName(prio)} again" : Not("the priority could NOT be put back"));
            Win32.CloseHandle(h);
        }
        else if (l.Affinity != null || l.Priority != null)
        {
            parts.Add(Not("could NOT be opened to put its CPU affinity and priority back"));
        }

        if (l.Job != 0)
        {
            var others = ok;
            ok = true;
            if (l.Upload) parts.Add(SetUploadLimit(l.Job, 0) ? "no upload limit" : Not("the upload limit could NOT be lifted"));
            parts.Add(SetMemoryLimit(l.Job, 0) ? "no memory limit (it stays in an unlimited job)" : Not("the memory limit could NOT be lifted"));
            if (ok) // else the job is kept, to try again
            {
                Win32.CloseHandle(l.Job);
                l.Job = 0;
            }

            ok &= others;
        }

        complete = ok;
        return string.Join("; ", parts.Concat(meanwhile));
    }

    /// <summary>
    /// Windows hands the CPU affinity, and a priority below normal, down to what a process starts. Put back is what
    /// still has exactly the value this session gave. One this session limited by itself keeps its own limit, and
    /// goes back to what it would have had without this one.
    /// </summary>
    private static (int done, List<string> left) RestoreChildren(ProcessControls controls, ProcessControls.Limited l, List<ProcessEntry> children)
    {
        var done = 0;
        var left = new List<string>();
        if (l.Affinity == null && l.Priority == null) return (done, left);
        foreach (var child in children)
        {
            lock (controls.Gate)
            {
                if (controls.LimitedProcesses.TryGetValue((child.Pid, child.CreateTime), out var own))
                {
                    if (own.Affinity is { } wasMask && l.GivenAffinity.Contains(wasMask)) own.Affinity = l.Affinity;
                    if (own.Priority is { } wasClass && l.GivenPriority.Contains(wasClass)) own.Priority = l.Priority;
                    continue;
                }
            }

            var h = Win32.OpenProcess(Win32.PROCESS_QUERY_INFORMATION | PROCESS_SET_INFORMATION, false, child.Pid);
            var changed = false;
            var ok = h != 0;
            if (h != 0)
            {
                if (l.Affinity is { } mask && GetProcessAffinityMask(h, out var current, out _) && l.GivenAffinity.Contains(current) && current != mask)
                {
                    changed = true;
                    ok &= SetProcessAffinityMask(h, mask);
                }

                if (l.Priority is { } priority && GetPriorityClass(h) is var has && l.GivenPriority.Contains(has) && has != priority)
                {
                    changed = true;
                    ok &= SetPriorityClass(h, priority);
                }

                Win32.CloseHandle(h);
            }

            if (ok && changed) done++;
            else if (!ok && ProcessSnapshot.Take().Any(p => p.Pid == child.Pid && p.CreateTime == child.CreateTime)) left.Add($"{child.Name} ({child.Pid})");
        }

        return (done, left);
    }

    private static string Cpus(nuint mask)
    {
        var list = Enumerable.Range(0, 64).Where(i => ((ulong)mask & (1UL << i)) != 0).ToList();
        if (list.Count > 2 && list[^1] - list[0] == list.Count - 1) return $"{list[0]}-{list[^1]}";
        return string.Join(",", list);
    }

    private static string PriorityName(uint priorityClass) => priorityClass switch
    {
        0x40 => "idle",
        0x4000 => "below normal",
        0x20 => "normal",
        0x8000 => "above normal",
        0x80 => "high",
        0x100 => "realtime",
        _ => $"0x{priorityClass:X}",
    };

    internal static long? ParseSize(string text)
    {
        text = text.Trim().ToUpperInvariant().Replace(" ", "");
        var units = new (string suffix, long factor)[] { ("GB", 1L << 30), ("G", 1L << 30), ("MB", 1L << 20), ("M", 1L << 20), ("KB", 1L << 10), ("K", 1L << 10), ("B", 1) };
        foreach (var (suffix, factor) in units)
        {
            if (text.EndsWith(suffix, StringComparison.Ordinal) && double.TryParse(text[..^suffix.Length], System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var n)) return (long)(n * factor);
        }

        return long.TryParse(text, out var bytes) ? bytes : null;
    }

    /// <summary>Sets (or with 0 lifts) the per-process commit limit of a job.</summary>
    private static unsafe bool SetMemoryLimit(nint job, long bytes)
    {
        var info = stackalloc byte[144]; // JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        new Span<byte>(info, 144).Clear();
        *(uint*)(info + 16) = bytes > 0 ? 0x100u : 0u; // BasicLimitInformation.LimitFlags: JOB_OBJECT_LIMIT_PROCESS_MEMORY
        *(nuint*)(info + 112) = (nuint)Math.Max(0, bytes); // ProcessMemoryLimit
        return SetInformationJobObject(job, 9, info, 144); // JobObjectExtendedLimitInformation
    }

    /// <summary>Sets (or with 0 lifts) how much the processes of a job may send in a second.</summary>
    private static unsafe bool SetUploadLimit(nint job, long bytes)
    {
        var info = stackalloc byte[16]; // JOBOBJECT_NET_RATE_CONTROL_INFORMATION: bytes a second, flags, DSCP tag
        new Span<byte>(info, 16).Clear();
        *(ulong*)info = (ulong)Math.Max(0, bytes);
        *(uint*)(info + 8) = bytes > 0 ? 3u : 0u; // ENABLE | MAX_BANDWIDTH
        return SetInformationJobObject(job, 32, info, 16); // JobObjectNetRateControlInformation
    }

    private const uint PROCESS_SUSPEND_RESUME = 0x0800;
    private const uint PROCESS_SET_INFORMATION = 0x0200;
    private const uint PROCESS_SET_QUOTA = 0x0100;

    [LibraryImport("ntdll.dll")]
    private static partial int NtSuspendProcess(nint process);

    [LibraryImport("ntdll.dll")]
    private static partial int NtResumeProcess(nint process);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetProcessAffinityMask(nint process, out nuint processMask, out nuint systemMask);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetProcessAffinityMask(nint process, nuint mask);

    [LibraryImport("kernel32.dll")]
    private static partial uint GetPriorityClass(nint process);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetPriorityClass(nint process, uint priorityClass);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint CreateJobObjectW(nint attributes, nint name);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AssignProcessToJobObject(nint job, nint process);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool SetInformationJobObject(nint job, int infoClass, void* info, uint length);
}
