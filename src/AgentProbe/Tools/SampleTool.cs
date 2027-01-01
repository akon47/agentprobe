using System.Diagnostics;
using System.Runtime.InteropServices;
using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>
/// `stacks --sample`: which functions a process spends its processor time in, from many looks at its stacks. The
/// question `wpr` answers for an administrator with a trace of hundreds of megabytes, answered in a few lines.
/// </summary>
internal static partial class InspectTools
{
    private sealed class Profile
    {
        public double Total;                                    // the weight of all looks that found a thread running
        public double Cut;                                      // of it, on stacks deeper than what could be read of them
        public readonly Dictionary<string, double> Self = [];   // the function that ran
        public readonly Dictionary<string, double> Within = []; // the function, or something it called
        public readonly Dictionary<string, double> Stacks = [];
        public readonly Dictionary<long, double> Threads = [];

        public void Add(long thread, List<string> frames, double weight, bool cut)
        {
            if (frames.Count == 0) return;
            Total += weight;
            if (cut) Cut += weight;
            Self[frames[0]] = Self.GetValueOrDefault(frames[0]) + weight;
            foreach (var f in frames.Distinct()) Within[f] = Within.GetValueOrDefault(f) + weight;
            var stack = string.Join('\n', frames);
            Stacks[stack] = Stacks.GetValueOrDefault(stack) + weight;
            Threads[thread] = Threads.GetValueOrDefault(thread) + weight;
        }
    }

    /// <summary>
    /// The processor cycles of each thread of a process, from look to look. The threads are listed anew at every look:
    /// one that is born and ends between two lists a second apart would have used nothing, as far as anybody could tell.
    /// </summary>
    private sealed unsafe class ThreadClocks(nint process, int onlyTid) : IDisposable
    {
        public sealed class Clock
        {
            public int Tid;
            public nint Handle;
            public ulong Last, Now; // cycles: counted up to, and at this look
            public long LastAt;     // when Last was read
        }

        private readonly Dictionary<int, Clock> _clocks = [];
        private readonly HashSet<int> _ended = [];
        private bool _first = true;

        private ulong _used;                                       // of the thread that was asked for (--tid), since Begin
        private (ulong cycles, long cpu, long at) _from, _to;      // of the whole process: at Begin, and at the last look

        /// <summary>The cycles used from <see cref="Begin"/> to the last look: of the thread that was asked for, else of the whole process.</summary>
        public ulong Used => onlyTid != 0 ? _used : _to.cycles - _from.cycles;

        /// <summary>The processor time of the process in that time, in 100 ns, and how long that was.</summary>
        public (long cpu, TimeSpan over) Time => (_to.cpu - _from.cpu, Stopwatch.GetElapsedTime(_from.at, _to.at));

        /// <summary>When the process ended (FILETIME), or 0.</summary>
        public long Ended { get; private set; }

        public bool Seen { get; private set; }

        /// <summary>Counts from now on.</summary>
        public void Begin()
        {
            foreach (var c in Look()) (c.Last, c.LastAt) = (c.Now, Stopwatch.GetTimestamp());
            (_from, _used) = (_to, 0);
        }

        /// <summary>The threads there are, with their cycles now. Those that have ended since the look before come once more.</summary>
        public List<Clock> Look()
        {
            List<nint> listed = [];
            nint from = 0;
            while (NtGetNextThread(process, from, 0x0800, 0, 0, out var next) >= 0) // QUERY_LIMITED_INFORMATION
            {
                listed.Add(next);
                from = next;
            }

            var now = Stopwatch.GetTimestamp();
            foreach (var h in listed)
            {
                var tid = (int)GetThreadId(h);
                if (_clocks.ContainsKey(tid) || (onlyTid != 0 && tid != onlyTid) || (HasEnded(h) && !_ended.Add(tid)) || !QueryThreadCycleTime(h, out var cycles))
                {
                    Win32.CloseHandle(h);
                    continue;
                }

                // One that was not there at the look before has done all its work since.
                _clocks[tid] = new Clock { Tid = tid, Handle = h, Last = _first ? cycles : 0, LastAt = now };
                Seen = true;
            }

            _first = false;
            QueryProcessCycleTime(process, out var total);
            Win32.GetProcessTimes(process, out _, out var exit, out var kernel, out var user);
            (_to, Ended) = ((total, kernel + user, now), exit);
            var all = _clocks.Values.ToList();
            foreach (var c in all)
            {
                var ended = HasEnded(c.Handle);
                if (QueryThreadCycleTime(c.Handle, out var cycles))
                {
                    if (onlyTid != 0) _used += cycles - Math.Max(c.Now, c.Last);
                    c.Now = cycles;
                }

                if (!ended) continue;
                _ended.Add(c.Tid);
                _clocks.Remove(c.Tid);
                Win32.CloseHandle(c.Handle);
            }

            return all;
        }

        public void Dispose()
        {
            foreach (var c in _clocks.Values) Win32.CloseHandle(c.Handle);
            _clocks.Clear();
        }
    }

    private const ulong WokeUp = 200_000; // cycles, less than 0.1 ms or so: the thread only woke up

    private static int Sample(ToolContext ctx, ProcessEntry p, nint process, TimeSpan length, int onlyTid, int top, bool native, bool wow)
    {
        length = TimeSpan.FromSeconds(Math.Clamp(length.TotalSeconds, 1, 120));
        var profile = new Profile();
        string how;
        var net = !native && !wow && EventPipe.Available().Contains(p.Pid);
        ctx.Runtime.Audit.Write($"stacks of {p.Name} ({p.Pid}) sampled for {Format.Duration(length)}: {(net ? "by the .NET runtime, the process paused for a moment at the end" : "each thread that runs stopped for an instant at a time")}");
        using var clocks = new ThreadClocks(process, onlyTid);
        clocks.Begin();
        if (onlyTid != 0 && !clocks.Seen) return ctx.Fail($"stacks --sample: thread {onlyTid} is not in {p.Name}.");
        if (net)
        {
            if (DotNetSamples(process, p.Pid, length, onlyTid, clocks, profile, ctx.Ct, out how) is { } problem) return ctx.Fail($"stacks --sample: {problem}");
        }
        else
        {
            if (NativeSamples(process, length, clocks, profile, wow, ctx.Ct, out how) is { } problem) return ctx.Fail($"stacks --sample: {problem}");
        }

        // It ended right after the last look, or is ending: Windows gives the exit code first, and the time only when the last
        // thread is gone.
        var gone = Win32.HasEnded(process, out _);
        for (var wait = 0; gone && clocks.Ended == 0 && wait < 200; wait++)
        {
            if (wait > 0) Thread.Sleep(10);
            if (wait == 0 || (Win32.GetProcessTimes(process, out _, out var exit, out _, out _) && exit != 0)) clocks.Look();
        }

        var (used, over) = clocks.Time;
        var ended = clocks.Ended != 0 ? $"; then it ENDED (at {DateTime.FromFileTimeUtc(clocks.Ended).ToLocalTime().ToString("HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture)})" : gone ? "; then it ENDED" : "";
        var cpu = used / (double)Math.Max(1, over.Ticks) * 100;

        // What the whole process used against what the looks could give to a function: threads that had ended or waited
        // again when they were looked at, code of no thread's own (a .NET collection). It is said, not left to be guessed.
        var all = clocks.Used;
        var missing = all > 0 ? Math.Clamp(1 - profile.Total / all, 0, 1) : 0;
        var unknown = profile.Total > 0 && missing >= 0.02 ? $" {missing * 100:0}% of the processor time of {(onlyTid != 0 ? "the thread" : "the process")} is NOT in the table: {(net ? "threads of its own native code, garbage collection, the sampling itself, and threads that waited again when looked at" : "used by threads that waited again, or had ended, when looked at")}." : "";
        ctx.Out.WriteLine($"{p.Name} ({p.Pid}): {Format.Pct(cpu)}% of one core in use over {Format.Duration(over)}{ended}.{unknown} {how}");
        if (profile.Total <= 0)
        {
            ctx.Out.WriteLine(cpu < 1 ? "it did next to nothing: `stacks` (without --sample) shows what its threads wait for" : net ? "no .NET code was seen running: what it spends is in native code (try --native)" : "it runs in short bursts: no thread was running at the moment it was looked at, so which functions use the time is not known (a longer --sample may catch some)");
            return 0;
        }

        string Share(double w) => $"{w / profile.Total * 100,5:0.0}%";
        ctx.Out.WriteLine("by thread: " + string.Join(", ", profile.Threads.OrderByDescending(t => t.Value).Take(5).Select(t => $"{t.Key} {t.Value / profile.Total * 100:0}%")) + (profile.Threads.Count > 5 ? $", {profile.Threads.Count - 5} more {profile.Threads.Values.OrderDescending().Skip(5).Sum() / profile.Total * 100:0}%" : ""));
        ctx.Out.WriteLine("SELF: the share of the running time in the function itself; WITHIN: with everything it called" +
                          (profile.Cut > 0 ? $" ({Share(profile.Cut).Trim()} was on stacks of more than {MostFrames} frames, which are read only so far: for the functions outside of that WITHIN is too low)" : ""));
        var t = new Table(">SELF", ">WITHIN", "FUNCTION");
        var selves = profile.Self.OrderByDescending(f => f.Value).Take(top).Select(f => f.Key).ToList();

        // The program's own functions by what they cost altogether: the hot one is often a library's, and these say who asked for it.
        var owners = profile.Within.Where(f => f.Value >= profile.Total * 0.05 && !selves.Contains(f.Key) && !Library(f.Key)).OrderByDescending(f => f.Value).Take(Math.Max(5, top / 2)).Select(f => f.Key).ToList();
        foreach (var f in selves.Where(f => profile.Self[f] >= profile.Total * 0.01)) t.Add(Share(profile.Self[f]), Share(profile.Within[f]), Format.Clip(f, 130));
        foreach (var f in owners) t.Add(Share(profile.Self.GetValueOrDefault(f)), Share(profile.Within[f]), Format.Clip(f, 130));
        ctx.Out.Write(t.ToString());
        var hottest = profile.Stacks.OrderByDescending(s => s.Value).First();
        ctx.Out.WriteLine($"the stack seen most ({Share(hottest.Value).Trim()}):");
        var frames = hottest.Key.Split('\n');
        foreach (var f in frames.Take(16)) ctx.Out.WriteLine("   " + Format.Clip(f, 130));
        if (frames.Length > 16) ctx.Out.WriteLine($"   … {(frames.Length >= MostFrames ? "at least " : "")}{frames.Length - 16} more frames, outwards");
        return 0;
    }

    private const int MostFrames = 100; // of one stack: what the .NET runtime gives, and as far as a native one is walked

    /// <summary>A function of Windows, the C runtime or .NET itself, by its name.</summary>
    private static bool Library(string f)
    {
        if (f.StartsWith("System.", StringComparison.Ordinal) || f.StartsWith("Microsoft.", StringComparison.Ordinal) || f.StartsWith("MS.", StringComparison.Ordinal) || f.StartsWith('[')) return true;
        var end = f.IndexOfAny(['!', '+']);
        if (end <= 0) return false;
        var module = f[..end]; // with its extension, or its folder too, where two modules have one name (see ModuleLabels)
        if (module.Contains('\\')) return module.StartsWith("System32\\", StringComparison.OrdinalIgnoreCase) || module.StartsWith("SysWOW64\\", StringComparison.OrdinalIgnoreCase);
        return File.Exists(Path.Combine(Environment.SystemDirectory, module.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ? module : module + ".dll"));
    }

    private sealed class SameStack : IEqualityComparer<ulong[]>
    {
        public bool Equals(ulong[]? a, ulong[]? b) => a.AsSpan().SequenceEqual(b);

        public int GetHashCode(ulong[] stack)
        {
            var hash = new HashCode();
            hash.AddBytes(MemoryMarshal.AsBytes(stack.AsSpan()));
            return hash.ToHashCode();
        }
    }

    /// <summary>Looks of the runtime that found a thread in one place, one after the other.</summary>
    private struct Stay
    {
        public long From, To; // UTC ticks
        public int Count;
        public int Stack;
        public bool Managed;  // it ran .NET code; else it was outside of it: in native code it had called, or waiting
    }

    /// <summary>
    /// The .NET runtime's own sampler (.NET Core 3 and later, no rights needed): the stack of every thread that runs
    /// .NET code, about every millisecond. The runtime does not know whether a thread has the processor. So how much
    /// each used is read from Windows, every few milliseconds, and given to what the runtime saw it do in that time.
    /// Returns why it could not be done, or null.
    /// </summary>
    private static string? DotNetSamples(nint process, int pid, TimeSpan length, int onlyTid, ThreadClocks clocks, Profile profile, CancellationToken ct, out string how)
    {
        how = "";
        var stacks = new List<ulong[]>();
        var known = new Dictionary<ulong[], int>(new SameStack());
        var stays = new Dictionary<long, List<Stay>>();
        var used = new List<(int tid, long from, long to, ulong cycles)>();
        try
        {
            using var session = EventPipe.Start(pid, [("Microsoft-DotNETCore-SampleProfiler", 0, 4)], e =>
            {
                // One event a thread and look; its payload says whether the thread ran .NET code (2) or was outside it (1).
                var mode = e.Payload.Length < 4 ? 0 : BitConverter.ToInt32(e.Payload);
                if (mode is not (1 or 2) || e.Stack.Length == 0 || (onlyTid != 0 && e.Thread != onlyTid)) return;
                lock (stays)
                {
                    if (!known.TryGetValue(e.Stack, out var stack))
                    {
                        known[e.Stack] = stack = stacks.Count;
                        stacks.Add(e.Stack);
                    }

                    if (!stays.TryGetValue(e.Thread, out var list)) stays[e.Thread] = list = [];
                    var at = e.TimeUtc.Ticks;
                    var managed = mode == 2;
                    if (list.Count > 0 && CollectionsMarshal.AsSpan(list)[^1] is var last && last.Stack == stack && last.Managed == managed && at >= last.To)
                    {
                        last.To = at;
                        last.Count++;
                        list[^1] = last;
                    }
                    else list.Add(new Stay { From = at, To = at, Count = 1, Stack = stack, Managed = managed });
                }
            });
            var sw = Stopwatch.StartNew();
            var (zeroUtc, zero) = (DateTime.UtcNow.Ticks, Stopwatch.GetTimestamp());
            long Utc(long timestamp) => zeroUtc + Stopwatch.GetElapsedTime(zero, timestamp).Ticks;
            clocks.Begin(); // what the start of the session set off is not the program's
            while (sw.Elapsed < length && !ct.IsCancellationRequested && !Win32.HasEnded(process, out _))
            {
                Thread.Sleep(15);
                var now = Stopwatch.GetTimestamp();
                foreach (var c in clocks.Look())
                {
                    if (c.Now - c.Last < WokeUp) continue; // counted once it is more
                    used.Add((c.Tid, Utc(c.LastAt), Utc(now), c.Now - c.Last));
                    (c.Last, c.LastAt) = (c.Now, now);
                }
            }
        }
        catch (IOException ex)
        {
            return "the .NET runtime did not take the sampling session: " + ex.Message;
        }

        ct.ThrowIfCancellationRequested();
        lock (stays)
        {
            how = "Sampled by the .NET runtime.";
            if (stays.Count == 0) return null;
            var names = AccessTracer.NameFrames(pid, stacks.SelectMany(s => s).Distinct().ToList(), out var problem, out var paused);
            if (names == null) return problem ?? "its functions could not be named";
            var named = stacks.Select(stack => stack.Select(a => names.GetValueOrDefault(a, $"0x{a:X}")).ToList()).ToList();
            var waits = named.Select(frames => NetWaits(frames[0])).ToList();
            var weights = new Dictionary<(long thread, int stack), double>();
            var cyclesPerTick = CyclesPerTick();
            var looks = 0;
            var nextStay = new Dictionary<int, int>();
            foreach (var (tid, from, to, cycles) in used)
            {
                if (!stays.TryGetValue(tid, out var list)) continue;
                var i = nextStay.GetValueOrDefault(tid);
                while (i < list.Count && list[i].To < from) i++;
                nextStay[tid] = i;
                double all = 0, managed = 0, outside = 0;
                var here = new List<(Stay stay, double count)>();
                for (; i < list.Count && list[i].From <= to; i++)
                {
                    var s = list[i];
                    var span = Math.Max(1, s.To - s.From);
                    var count = s.Count == 1 ? 1 : Math.Max(1, s.Count * (Math.Min(to, s.To) - Math.Max(from, s.From)) / (double)span);
                    all += count;
                    if (waits[s.Stack]) continue; // it had run before or after this look, and waits now: the wait used nothing
                    here.Add((s, count));
                    if (s.Managed) managed += count;
                    else outside += count;
                }

                if (here.Count == 0) continue;

                // Outside .NET code a thread either computes in native code it called or stands still there, which the
                // runtime cannot tell. What it used beyond the looks that found it in .NET code was used out there.
                var ran = Math.Min(1, cycles / (cyclesPerTick * Math.Max(1, to - from)));
                var inside = outside == 0 ? 1 : managed == 0 ? 0 : Math.Min(1, managed / all / ran);
                foreach (var (s, count) in here)
                {
                    var weight = cycles * (s.Managed ? inside * count / managed : (1 - inside) * count / outside);
                    if (weight > 0) weights[(tid, s.Stack)] = weights.GetValueOrDefault((tid, s.Stack)) + weight;
                }

                looks += (int)(managed + outside);
            }

            foreach (var ((thread, stack), weight) in weights) profile.Add(thread, named[stack], weight, stacks[stack].Length >= MostFrames);
            how = $"{looks:N0} samples by the runtime itself of threads that ran, counted by the processor cycles each used (native code counts for the .NET method that called it); paused for {paused} ms at the end to name the functions.";
            return null;
        }
    }

    /// <summary>How many cycles a thread that runs all the time is counted per 100 ns: the best of some short runs, since any can be interrupted.</summary>
    private static double CyclesPerTick()
    {
        var best = 0.0;
        for (var i = 0; i < 5; i++)
        {
            var from = Stopwatch.GetTimestamp();
            QueryThreadCycleTime(GetCurrentThread(), out var before);
            while (Stopwatch.GetElapsedTime(from).Ticks < 5000) Thread.SpinWait(20);
            QueryThreadCycleTime(GetCurrentThread(), out var after);
            best = Math.Max(best, (after - before) / (double)Stopwatch.GetElapsedTime(from).Ticks);
        }

        return Math.Max(best, 1);
    }

    /// <summary>A method of .NET in which a thread stands still: a sleep, a lock, an event, the pool waiting for work, an I/O.</summary>
    private static bool NetWaits(string method)
    {
        var name = method[..(method.IndexOf('(') is > 0 and var end ? end : method.Length)];
        if (!name.StartsWith("System.", StringComparison.Ordinal) && !name.StartsWith("Interop", StringComparison.Ordinal) && !name.StartsWith("Microsoft.Win32.", StringComparison.Ordinal)) return false;
        return WaitingMethods.Any(w => name.Contains(w, StringComparison.Ordinal));
    }

    private static readonly string[] WaitingMethods =
    [
        "Threading.Thread.Sleep", "Threading.Thread.Join", "Threading.Thread.UninterruptibleSleep", "Threading.WaitHandle.", "Threading.Monitor.Wait", "Threading.Monitor.ObjWait",
        "Threading.Monitor.Enter", "Threading.Monitor.ReliableEnter", "Threading.LowLevelLifoSemaphore.", "Threading.LowLevelLock.", "Threading.LowLevelMonitor.", "Threading.PortableThreadPool+IOCompletionPoller.",
        "Kernel32.WaitFor", "Kernel32.Sleep", "Kernel32.GetQueuedCompletionStatus", "User32.GetMessage", "User32.WaitMessage", "User32.MsgWaitFor", "UnsafeNativeMethods.WaitMessage", "UnsafeNativeMethods.GetMessage",
        "UnsafeNativeMethods.MsgWaitFor", "UnsafeNativeMethods.IntGetMessage",
    ];

    /// <summary>Looks at the threads that have used the processor since the look before, weighted by how much (their cycle count).</summary>
    private static unsafe string? NativeSamples(nint process, TimeSpan length, ThreadClocks clocks, Profile profile, bool wow, CancellationToken ct, out string how)
    {
        how = "";
        var modules = ProcessDetails.Modules(process).OrderBy(m => (long)m.baseAddr).ToList();
        var labels = ModuleLabels(modules);
        var looks = 0;
        var hasPdb = false;
        lock (DbgHelpLock)
        {
            if (!OpenSymbols(process, modules, wow)) return "its module list could not be read (it may be just starting or ending). No thread was looked at.";
            try
            {
                var dbghelp = NativeLibrary.Load(AppInfo.WindowsProgram("dbghelp.dll"));
                var functionTable = NativeLibrary.GetExport(dbghelp, "SymFunctionTableAccess64");
                var moduleBase = NativeLibrary.GetExport(dbghelp, "SymGetModuleBase64");
                var sw = Stopwatch.StartNew();
                while (sw.Elapsed < length && !ct.IsCancellationRequested && !Win32.HasEnded(process, out _))
                {
                    Thread.Sleep(15);
                    looks++;
                    foreach (var c in clocks.Look())
                    {
                        if (c.Now - c.Last < WokeUp) continue; // counted once it is more
                        var cycles = c.Now - c.Last;
                        c.Last = c.Now;
                        if (WalkThread(process, c.Tid, modules, labels, MostFrames + 1, functionTable, moduleBase, ref hasPdb, wow: wow) is not { Count: > 0 } frames) continue;
                        var cut = frames.Count > MostFrames;
                        var names = frames.Take(MostFrames).Select(f => WithoutOffset(f.Split("  (internal")[0])).ToList();

                        // It ran since the look before and waits again by now: where it ran is not known, and the wait
                        // it is in used none of that time. Counting it there would name the one function that did nothing.
                        if (!Waits(names[0])) profile.Add(c.Tid, names, cycles, cut);
                    }
                }
            }
            finally
            {
                SymCleanup(process);
            }
        }

        ct.ThrowIfCancellationRequested();
        how = $"{looks:N0} looks at its native stacks (a thread is stopped for an instant only when it has run since the look before, and counts by the processor cycles it used). " +
               (hasPdb ? "Names from PDBs where one was found." : "No PDBs found: names come from export tables, internal functions are module+offset (grouped by 256 bytes).");
        return null;
    }

    /// <summary>A system call in which a thread waits (for time, an object, a message, an I/O, work from the thread pool).</summary>
    private static bool Waits(string function)
    {
        var name = function[(function.IndexOf('!') + 1)..];
        if (!name.StartsWith("Nt", StringComparison.Ordinal) && !name.StartsWith("Zw", StringComparison.Ordinal)) return false;
        return name.Contains("Wait", StringComparison.Ordinal) || name[2..] is "DelayExecution" or "RemoveIoCompletion" or "RemoveIoCompletionEx" or "UserGetMessage" or "ReplyWaitReceivePort" or "YieldExecution";
    }

    /// <summary>"mod!Function+0x1F" is one function wherever in it the thread was; an unnamed place is put together with its neighbours.</summary>
    private static string WithoutOffset(string frame)
    {
        var plus = frame.LastIndexOf("+0x", StringComparison.Ordinal);
        if (plus < 0) return frame;
        if (frame.Contains('!')) return frame[..plus];
        return long.TryParse(frame[(plus + 3)..], System.Globalization.NumberStyles.HexNumber, null, out var offset) ? $"{frame[..plus]}+0x{offset & ~0xFFL:X}" : frame;
    }

    [LibraryImport("ntdll.dll")]
    private static partial int NtGetNextThread(nint process, nint thread, uint access, uint attributes, uint flags, out nint next);

    [LibraryImport("kernel32.dll")]
    private static partial uint GetThreadId(nint thread);

    [LibraryImport("kernel32.dll")]
    private static partial nint GetCurrentThread();

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryProcessCycleTime(nint process, out ulong cycles);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryThreadCycleTime(nint thread, out ulong cycles);
}
