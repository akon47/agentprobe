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
        public readonly Dictionary<string, double> Self = [];   // the function that ran
        public readonly Dictionary<string, double> Within = []; // the function, or something it called
        public readonly Dictionary<string, double> Stacks = [];
        public readonly Dictionary<long, double> Threads = [];

        public void Add(long thread, List<string> frames, double weight)
        {
            if (frames.Count == 0) return;
            Total += weight;
            Self[frames[0]] = Self.GetValueOrDefault(frames[0]) + weight;
            foreach (var f in frames.Distinct()) Within[f] = Within.GetValueOrDefault(f) + weight;
            var stack = string.Join('\n', frames.Take(24));
            Stacks[stack] = Stacks.GetValueOrDefault(stack) + weight;
            Threads[thread] = Threads.GetValueOrDefault(thread) + weight;
        }
    }

    private static int Sample(ToolContext ctx, ProcessEntry p, nint process, TimeSpan length, int onlyTid, int top, bool native, bool wow)
    {
        length = TimeSpan.FromSeconds(Math.Clamp(length.TotalSeconds, 1, 120));
        Win32.GetProcessTimes(process, out _, out _, out var k0, out var u0);
        var sw = Stopwatch.StartNew();
        var profile = new Profile();
        string how;
        var net = !native && !wow && EventPipe.Available().Contains(p.Pid);
        ctx.Runtime.Audit.Write($"stacks of {p.Name} ({p.Pid}) sampled for {Format.Duration(length)}: {(net ? "by the .NET runtime, the process paused for a moment at the end" : "each thread that runs stopped for an instant at a time")}");
        if (net)
        {
            if (DotNetSamples(p.Pid, length, onlyTid, profile, ctx.Ct, out how) is { } problem) return ctx.Fail($"stacks --sample: {problem}");
        }
        else
        {
            if (NativeSamples(process, p.Pid, length, onlyTid, profile, wow, ctx.Ct, out how) is { } problem) return ctx.Fail($"stacks --sample: {problem}");
        }

        Win32.GetProcessTimes(process, out _, out _, out var k1, out var u1);
        var cpu = (k1 - k0 + u1 - u0) / (double)sw.Elapsed.Ticks * 100;
        ctx.Out.WriteLine($"{p.Name} ({p.Pid}): {Format.Pct(cpu)}% of one core in use over {Format.Duration(sw.Elapsed)}. {how}");
        if (profile.Total <= 0)
        {
            ctx.Out.WriteLine(cpu < 1 ? "it did next to nothing: `stacks` (without --sample) shows what its threads wait for" : net ? "no .NET code was seen running: what it spends is in native code (try --native)" : "it runs in short bursts: no thread was running at the moment it was looked at, so which functions use the time is not known (a longer --sample may catch some)");
            return 0;
        }

        string Share(double w) => $"{w / profile.Total * 100,5:0.0}%";
        ctx.Out.WriteLine("by thread: " + string.Join(", ", profile.Threads.OrderByDescending(t => t.Value).Take(5).Select(t => $"{t.Key} {t.Value / profile.Total * 100:0}%")));
        ctx.Out.WriteLine("SELF: the share of the running time in the function itself; WITHIN: with everything it called");
        var t = new Table(">SELF", ">WITHIN", "FUNCTION");
        var selves = profile.Self.OrderByDescending(f => f.Value).Take(top).Select(f => f.Key).ToList();

        // The program's own functions by what they cost altogether: the hot one is often a library's, and these say who asked for it.
        var owners = profile.Within.Where(f => f.Value >= profile.Total * 0.05 && !selves.Contains(f.Key) && !Library(f.Key)).OrderByDescending(f => f.Value).Take(Math.Max(5, top / 2)).Select(f => f.Key).ToList();
        foreach (var f in selves.Where(f => profile.Self[f] >= profile.Total * 0.01)) t.Add(Share(profile.Self[f]), Share(profile.Within[f]), Format.Clip(f, 130));
        foreach (var f in owners) t.Add(Share(profile.Self.GetValueOrDefault(f)), Share(profile.Within[f]), Format.Clip(f, 130));
        ctx.Out.Write(t.ToString());
        var hottest = profile.Stacks.OrderByDescending(s => s.Value).First();
        ctx.Out.WriteLine($"the stack seen most ({Share(hottest.Value).Trim()}):");
        foreach (var f in hottest.Key.Split('\n').Take(16)) ctx.Out.WriteLine("   " + Format.Clip(f, 130));
        return 0;
    }

    /// <summary>A function of Windows, the C runtime or .NET itself, by its name.</summary>
    private static bool Library(string f)
    {
        if (f.StartsWith("System.", StringComparison.Ordinal) || f.StartsWith("Microsoft.", StringComparison.Ordinal) || f.StartsWith("MS.", StringComparison.Ordinal) || f.StartsWith('[')) return true;
        var end = f.IndexOfAny(['!', '+']);
        return end > 0 && !f[..end].Contains('.') && File.Exists(Path.Combine(Environment.SystemDirectory, f[..end] + ".dll"));
    }

    /// <summary>
    /// The .NET runtime's own sampler (.NET Core 3 and later, no rights needed): the stack of every thread that runs
    /// .NET code, about every millisecond. Returns why it could not be done, or null.
    /// </summary>
    private static string? DotNetSamples(int pid, TimeSpan length, int onlyTid, Profile profile, CancellationToken ct, out string how)
    {
        how = "";
        var samples = new Dictionary<(long thread, string key), (ulong[] stack, int count)>();
        var looks = 0;
        try
        {
            using var session = EventPipe.Start(pid, [("Microsoft-DotNETCore-SampleProfiler", 0, 4)], e =>
            {
                // One event a thread and look; its payload says whether the thread ran .NET code (2) or was outside it, mostly waiting (1).
                if (e.Payload.Length < 4 || BitConverter.ToInt32(e.Payload) != 2 || e.Stack.Length == 0 || (onlyTid != 0 && e.Thread != onlyTid)) return;
                lock (samples)
                {
                    looks++;
                    var key = (e.Thread, string.Join(',', e.Stack.Take(32)));
                    samples[key] = (e.Stack, samples.GetValueOrDefault(key).count + 1);
                }
            });
            ct.WaitHandle.WaitOne(length);
        }
        catch (IOException ex)
        {
            return "the .NET runtime did not take the sampling session: " + ex.Message;
        }

        ct.ThrowIfCancellationRequested();
        lock (samples)
        {
            if (samples.Count == 0)
            {
                how = "Sampled by the .NET runtime.";
                return null;
            }

            var names = AccessTracer.NameFrames(pid, samples.Values.SelectMany(s => s.stack.Take(48)).Distinct().ToList(), out var problem, out var paused);
            if (names == null) return problem ?? "its functions could not be named";
            foreach (var ((thread, _), (stack, count)) in samples) profile.Add(thread, stack.Take(48).Select(a => names.GetValueOrDefault(a, $"0x{a:X}")).ToList(), count);
            how = $"{looks:N0} samples of running .NET code by the runtime itself (native code it calls counts for the .NET method that called it); paused for {paused} ms at the end to name the functions.";
            return null;
        }
    }

    /// <summary>Looks at the threads that have used the processor since the look before, weighted by how much (their cycle count).</summary>
    private static unsafe string? NativeSamples(nint process, int pid, TimeSpan length, int onlyTid, Profile profile, bool wow, CancellationToken ct, out string how)
    {
        how = "";
        var modules = ProcessDetails.Modules(process).OrderBy(m => (long)m.baseAddr).ToList();
        var handles = new Dictionary<int, (nint handle, ulong cycles)>();
        var looks = 0;
        var waiting = 0.0;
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
                var threadsAt = -10_000L;
                while (sw.Elapsed < length && !ct.IsCancellationRequested)
                {
                    if (sw.ElapsedMilliseconds - threadsAt > 1000)
                    {
                        threadsAt = sw.ElapsedMilliseconds;
                        foreach (var t in ProcessSnapshot.Take(true).FirstOrDefault(x => x.Pid == pid)?.ThreadList ?? [])
                        {
                            if (handles.ContainsKey(t.Tid) || (onlyTid != 0 && t.Tid != onlyTid)) continue;
                            var h = OpenThread(0x0800, 0, (uint)t.Tid); // QUERY_LIMITED_INFORMATION
                            if (h != 0 && QueryThreadCycleTime(h, out var now)) handles[t.Tid] = (h, now);
                        }
                    }

                    Thread.Sleep(15);
                    looks++;
                    foreach (var (tid, (h, before)) in handles.ToList())
                    {
                        if (!QueryThreadCycleTime(h, out var now) || now - before < 200_000) continue; // less than 0.1 ms or so: it only woke up
                        handles[tid] = (h, now);
                        if (WalkThread(process, tid, modules, 40, functionTable, moduleBase, ref hasPdb, wow: wow) is not { Count: > 0 } frames) continue;
                        var names = frames.Select(f => WithoutOffset(f.Split("  (internal")[0])).ToList();

                        // It ran since the look before and waits again by now: where it ran is not known, and the wait
                        // it is in used none of that time. Counting it there would name the one function that did nothing.
                        if (Waits(names[0])) waiting += now - before;
                        else profile.Add(tid, names, now - before);
                    }
                }
            }
            finally
            {
                SymCleanup(process);
                foreach (var (_, (h, _)) in handles) Win32.CloseHandle(h);
            }
        }

        ct.ThrowIfCancellationRequested();
        how = $"{looks:N0} looks at its native stacks (a thread is stopped for an instant only when it has run since the look before, and counts by the processor cycles it used). " +
               (waiting > 0 ? $"{waiting / (waiting + profile.Total) * 100:0}% of the cycles were used by threads that were waiting again when looked at: where those went is NOT known, and they are left out below. " : "") +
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

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryThreadCycleTime(nint thread, out ulong cycles);
}
