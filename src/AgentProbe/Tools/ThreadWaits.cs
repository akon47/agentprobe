using System.Runtime.InteropServices;
using AgentProbe.Util;
using Microsoft.Diagnostics.Runtime;

namespace AgentProbe.Tools;

/// <summary>What one thread waits for, and the thread that has to act first (when that is known).</summary>
/// <param name="Hop">The first link only ("waits for X held by thread N"), for a summary that lists every link of a cycle.</param>
internal sealed record ThreadWait(string Text, int? OwnerTid, bool Certain, string? Hop = null);

/// <summary>
/// Who waits for whom, from Windows' Wait Chain Traversal (what Task Manager's "Analyze wait chain" shows): critical
/// sections, mutexes, SendMessage to another thread's window, ALPC/RPC calls, and waits for a thread or process to end,
/// also across processes. It knows nothing about .NET locks (those are read from the runtime, see
/// <see cref="ManagedThreads"/>) or about plain events, which have no owner.
/// </summary>
internal static unsafe partial class WaitChains
{
    private const int NodeSize = 280;   // sizeof(WAITCHAIN_NODE_INFO)
    private const int MaxNodes = 16;    // WCT_MAX_NODE_COUNT
    private const uint Flags = 0x1 | 0x4; // WCT_OUT_OF_PROC_FLAG | WCT_OUT_OF_PROC_CS_FLAG

    /// <summary>
    /// The wait chain of each given thread, read while the threads run (a suspended thread would show the suspension
    /// instead of its real wait). Threads whose chain says nothing (an event, a sleep, no access) are left out.
    /// </summary>
    public static Dictionary<int, ThreadWait> Read(IEnumerable<int> tids, int ownPid, Func<int, string> processName)
    {
        var result = new Dictionary<int, ThreadWait>();
        var session = OpenThreadWaitChainSession(0, 0); // synchronous
        if (session == 0) return result;
        var nodes = (byte*)NativeMemory.AllocZeroed(NodeSize * MaxNodes);
        try
        {
            foreach (var tid in tids)
            {
                var count = (uint)MaxNodes;
                if (!GetThreadWaitChain(session, 0, Flags, (uint)tid, ref count, nodes, out var cycle) || count < 2) continue;
                if (Describe(nodes, (int)Math.Min(count, MaxNodes), cycle != 0, ownPid, processName) is { } wait) result[tid] = wait;
            }
        }
        finally
        {
            NativeMemory.Free(nodes);
            CloseThreadWaitChainSession(session);
        }

        return result;
    }

    private static ThreadWait? Describe(byte* nodes, int count, bool cycle, int ownPid, Func<int, string> processName)
    {
        var text = new System.Text.StringBuilder("waits for ");
        int? owner = null;
        var said = false;    // anything beyond "blocked on something without an owner"
        var lastType = 0;
        string? hop = null;
        for (var i = 1; i < count; i++)
        {
            var n = nodes + (i * NodeSize);
            var type = *(int*)n;
            var status = *(int*)(n + 4);
            if (type == 8) // WctThreadType: the thread that owns what the previous node waits for
            {
                if (lastType == 0) break;
                var pid = *(int*)(n + 8);
                var tid = *(int*)(n + 12);
                owner ??= tid != 0 && status is not (4 or 5) ? tid : null;
                var who = status is 4 or 5 // WctStatusPidOnly(Rpcss): only the process is known
                    ? $"process {processName(pid)}({pid}), thread unknown"
                    : $"thread {tid}" + (pid != ownPid && pid != 0 ? $" in {processName(pid)}({pid})" : "");
                text.Append(lastType switch
                {
                    1 or 3 => " held by ",
                    2 => " of ",
                    6 or 7 => ": ",
                    _ => " answered by ",
                }).Append(who);
                hop ??= text.ToString();
                if (status == 1) text.Append(" (no access to it)");          // WctStatusNoAccess
                else if (status == 2) text.Append(", which is running");     // WctStatusRunning
                else if (i + 1 < count && status == 3) text.Append(", which waits for "); // WctStatusBlocked, and the chain goes on
                lastType = 0;
                continue;
            }

            var name = new string((char*)(n + 8)).Trim();
            var what = type switch
            {
                1 => "a critical section",
                2 => "SendMessage to a window",
                3 => "a mutex" + (name.Length > 0 ? $" \"{Format.Clip(name, 80)}\"" : ""),
                4 => "an ALPC/RPC call",
                5 => "a COM call",
                6 => "a thread to end",
                7 => "a process to end",
                9 => "a COM activation",
                11 => "socket I/O",
                12 => "SMB (network file) I/O",
                _ => null,
            };
            if (what == null) break; // WctUnknownType: an event or another object that has no owner
            said = true;
            lastType = type;
            text.Append(what);
            if (status == 8) text.Append(" (abandoned)"); // WctStatusAbandoned
        }

        if (!said) return null;
        var s = text.ToString();
        if (s.EndsWith(", which waits for ", StringComparison.Ordinal)) s = s[..^", which waits for ".Length] + ", which is blocked";
        if (cycle) s += "  -> DEADLOCK: the chain comes back to a thread already in it";
        return new ThreadWait(s, owner, true, hop);
    }

    [LibraryImport("advapi32.dll")]
    private static partial nint OpenThreadWaitChainSession(uint flags, nint callback);

    [LibraryImport("advapi32.dll")]
    private static partial void CloseThreadWaitChainSession(nint session);

    [LibraryImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetThreadWaitChain(nint session, nint context, uint flags, uint threadId, ref uint nodeCount, byte* nodes, out int isCycle);
}

/// <summary>
/// The .NET side of a process's threads, read through the runtime's own debugging interface (ClrMD) while the process
/// is paused: managed frames, the exception a thread is handling, and the .NET locks (<c>lock</c> / Monitor and
/// System.Threading.Lock) each thread holds or waits for. Windows' wait chains cannot see these.
/// </summary>
internal sealed class ManagedThreads
{
    public readonly Dictionary<int, List<string>> Frames = [];
    public readonly Dictionary<int, string> Exceptions = [];
    public readonly Dictionary<int, ThreadWait> Waits = [];

    /// <summary>Locks held by a thread while another one waits for them: (object type, holder tid, waiting count).</summary>
    public readonly List<(string type, int holder, int waiters)> Contended = [];

    public string Runtime = "";

    /// <summary>Files of the .NET assemblies loaded (precompiled code runs from them, so a native walk must stop there).</summary>
    public readonly HashSet<string> Modules = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Opens the runtime once while the process still runs, and throws the answer away: the first time on a PC this
    /// reads the runtime's debugging DLL from disk, which would otherwise happen while the process stands still.
    /// </summary>
    public static void Warm(int pid)
    {
        try
        {
            using var target = DataTarget.AttachToProcess(pid, false);
            using var runtime = target.ClrVersions.FirstOrDefault()?.CreateRuntime();
            _ = runtime?.Threads.Length;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // a running process can read as nonsense; the real read, with the process paused, says what is wrong
        }
    }

    public static ManagedThreads? Read(int pid, int maxFrames, TimeSpan budget, out string? problem)
    {
        problem = null;
        var started = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            // The caller has paused the process: ClrMD reads a running process wrongly.
            using var target = DataTarget.AttachToProcess(pid, false);
            var clr = target.ClrVersions.FirstOrDefault();
            if (clr == null)
            {
                problem = "no .NET runtime found in the process";
                return null;
            }

            using var runtime = clr.CreateRuntime();
            var result = new ManagedThreads { Runtime = $".NET {(clr.Flavor == ClrFlavor.Core ? "" : "Framework ")}{clr.Version}" };
            var byAddress = runtime.Threads.ToDictionary(t => t.Address);
            var byManagedId = runtime.Threads.GroupBy(t => t.ManagedThreadId).ToDictionary(g => g.Key, g => g.First());
            var byOsId = runtime.Threads.Where(t => t.OSThreadId != 0).GroupBy(t => t.OSThreadId).ToDictionary(g => g.Key, g => g.First());
            foreach (var m in runtime.EnumerateModules())
                if (!string.IsNullOrEmpty(m.Name)) result.Modules.Add(m.Name);

            // Monitor locks somebody else waits for exist as sync blocks (an uncontended lock lives in the object header).
            var held = new Dictionary<ulong, (string type, int holder, int recursion)>();
            foreach (var sb in runtime.Heap.EnumerateSyncBlocks())
            {
                if (!sb.IsMonitorHeld || !byAddress.TryGetValue(sb.HoldingThreadAddress, out var holder) || holder.OSThreadId == 0) continue;
                var type = runtime.Heap.GetObjectType(sb.Object)?.Name ?? "?";
                held[sb.Object] = (type, (int)holder.OSThreadId, sb.RecursionCount);
                if (sb.WaitingThreadCount > 0) result.Contended.Add((type, (int)holder.OSThreadId, sb.WaitingThreadCount));
            }

            var unread = 0;
            foreach (var thread in runtime.Threads)
            {
                if (thread.OSThreadId == 0 || !thread.IsAlive) continue;
                if (started.Elapsed > budget)
                {
                    unread++;
                    continue;
                }

                var tid = (int)thread.OSThreadId;
                var frames = new List<string>();
                var methods = new List<string>();
                foreach (var f in thread.EnumerateStackTrace(false))
                {
                    if (frames.Count >= maxFrames)
                    {
                        frames.Add("… more .NET frames (--frames)");
                        break;
                    }

                    // A frame without a method is the runtime's own plumbing (GCFrame, a transition into native
                    // code): the native part of the stack already shows where the thread is, so it is left out.
                    if (f.Method == null) continue;
                    var method = Format.Clip(f.Method.Signature ?? $"{f.Method.Type?.Name}.{f.Method.Name}", 150);
                    var line = f.Kind == ClrStackFrameKind.Runtime ? $"[{f.FrameName ?? "runtime frame"}: {method}]" : method;
                    if (frames.Count > 0 && frames[^1] == line) continue; // the runtime often lists a transition twice
                    frames.Add(line);
                    methods.Add(method);
                }

                if (frames.Count > 0) result.Frames[tid] = frames;
                if (thread.CurrentException is { } ex)
                    result.Exceptions[tid] = $"handling {ex.Type?.Name ?? "an exception"}: {Format.Clip(ex.Message?.ReplaceLineEndings(" "), 160)}";

                if (WaitFor(thread, methods, held, byManagedId, byOsId) is { } wait) result.Waits[tid] = wait;
            }

            if (unread > 0) problem = $"the .NET frames of {unread} threads were not read (time limit)";
            return result;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            problem = ex.Message.ReplaceLineEndings(" ");
            return null;
        }
    }

    private static bool InLockEnter(string m) =>
        m.StartsWith("System.Threading.Monitor.Enter", StringComparison.Ordinal) ||
        m.StartsWith("System.Threading.Monitor.ReliableEnter", StringComparison.Ordinal) ||
        m.StartsWith("System.Threading.Monitor.TryEnter", StringComparison.Ordinal);

    private static bool InNewLockEnter(string m) => m.StartsWith("System.Threading.Lock.", StringComparison.Ordinal) && m.Contains("Enter", StringComparison.Ordinal);

    /// <summary>
    /// A thread whose newest .NET frames are Monitor.Enter (or Lock.Enter) waits for a lock. The object it waits for is
    /// one of the objects its stack refers to; when exactly one of those is a lock that another thread holds, that is
    /// the lock. Otherwise the answer says it could not be told.
    /// </summary>
    private static ThreadWait? WaitFor(ClrThread thread, List<string> methods, Dictionary<ulong, (string type, int holder, int recursion)> held, Dictionary<int, ClrThread> byManagedId, Dictionary<uint, ClrThread> byOsId)
    {
        var top = methods.Take(4).ToList();
        var tid = (int)thread.OSThreadId;
        if (top.Any(m => m.StartsWith("System.Threading.Monitor.Wait", StringComparison.Ordinal)) && !top.Any(InLockEnter))
            return new ThreadWait("waits in Monitor.Wait for another thread's Pulse (it gave its lock up while it waits)", null, true);

        var monitor = top.Any(InLockEnter);
        var newLock = !monitor && top.Any(InNewLockEnter);
        if (!monitor && !newLock) return null;

        var candidates = new List<(string type, int holder)>();
        var seen = new HashSet<ulong>();
        foreach (var root in thread.EnumerateStackRoots())
        {
            var obj = root.Object;
            if (obj.Address == 0 || !seen.Add(obj.Address)) continue;
            if (monitor && held.TryGetValue(obj.Address, out var h) && h.holder != tid) candidates.Add((h.type, h.holder));
            // System.Threading.Lock keeps its owner itself: the OS thread id on CoreCLR (a managed thread id elsewhere).
            if (newLock && obj.Type?.Name == "System.Threading.Lock" && obj.TryReadField<uint>("_owningThreadId", out var owner) && owner != 0)
            {
                var holder = byOsId.TryGetValue(owner, out var os) ? os : byManagedId.GetValueOrDefault((int)owner);
                if (holder != null && (int)holder.OSThreadId != tid) candidates.Add(("System.Threading.Lock", (int)holder.OSThreadId));
            }
        }

        var kind = monitor ? "lock (Monitor.Enter)" : "System.Threading.Lock";
        if (candidates.Count == 1)
            return new ThreadWait(monitor ? $"waits for lock (Monitor.Enter) on {candidates[0].type} held by thread {candidates[0].holder}" : $"waits for a System.Threading.Lock held by thread {candidates[0].holder}", candidates[0].holder, true);
        if (candidates.Count > 1)
            return new ThreadWait($"waits for a {kind}; it is one of these, held by other threads: " + string.Join(", ", candidates.Take(4).Select(c => $"{c.type} (thread {c.holder})")), null, false);
        return new ThreadWait($"waits for a {kind}; which one, and who holds it, could not be told", null, false);
    }
}
