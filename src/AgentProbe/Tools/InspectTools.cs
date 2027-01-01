using System.Runtime.InteropServices;
using System.Text;
using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>
/// Looking inside a live process without pulling a dump first:
/// <c>stacks</c> answers "where is each thread right now" and <c>vmmap</c> answers "what kind of memory is growing".
/// </summary>
internal static partial class InspectTools
{
    internal static readonly object DbgHelpLock = new(); // dbghelp is single-threaded

    public static IEnumerable<Tool> Tools =>
    [
        new("stacks", "Processes", "Call stacks of a live process, identical stacks grouped (where is it stuck / busy)",
            """
            stacks <pid|name> [--tid N] [--frames 14] [--top 12] [--native] [--symbols DIR-ON-THE-DEVELOPER-PC] [--ms-symbols]
            stacks <pid|name> --sample 10s [--tid N] [--top 15] [--native]
              --sample (1s to 2m): where its processor time goes, by function, from many looks at the threads that run: the
              function itself (SELF) and with what it called (WITHIN), the program's own functions behind a hot
              library call, and the stack seen most. .NET Core 3 and later: sampled by the runtime itself, about every
              millisecond, .NET methods only (--native looks at the native stacks instead). No administrator rights.
              Counted by the processor cycles each thread used, so one that only wakes up now and then does not look busy;
              the first line says how much of all the process used could not be given to a function.
              Suspends each thread for an instant, walks its stack and resumes it; the process keeps running. Also when
              agentprobe is killed in that instant (on Windows 11; on an older Windows what was stopped then stays so).
              Each call is written to the activity log on the target, with whose threads were stopped.
              Threads with the same stack are printed once. The thread that owns the windows is marked "UI thread".
              Function names come from PDB files when they sit next to the module (or _NT_SYMBOL_PATH is set on the
              target), otherwise from the nearest exported function: exact for Windows API calls, approximate inside a
              module. 64-bit processes only.
              --symbols DIR (or the environment variable AGENTPROBE_SYMBOLS on the developer PC): the folder with
              your build output, where the PDBs are. The frames of the app's own modules then come back with the
              function's name and its source file and line, looked up on the developer PC: nothing is pushed. Native code
              only: .NET methods have their names from the runtime, and no source line.
              Only for a file that is the very build the target runs; the last line says which modules were named.
              --ms-symbols: the frames inside Windows' own files with the names from Microsoft's PDBs, instead of the
              nearest export. The developer PC fetches them from msdl.microsoft.com, which so learns the file name and build
              of those Windows files (ntdll.pdb and an id) and this PC's address, and nothing about your program. They are kept
              in %LOCALAPPDATA%\agentprobe\symbols (1 to 100 MB each: the first time takes a while; delete the folder at any
              time). Only files of the stacks that are printed: --top and --tid keep it small. The target needs no internet.
              Who waits for whom ("> waits for ..." under a stack, "! DEADLOCK" at the top when threads wait for each
              other): Windows' wait chains (critical sections, mutexes, SendMessage to another thread's window,
              ALPC/RPC, a thread or process to end; also into other processes) and, in a .NET process, the .NET
              locks (lock/Monitor and System.Threading.Lock) with the thread that holds each one. Where Windows
              gives no wait chain for a critical section (build 26100: Windows 11 24H2, Server 2025), the critical
              section itself is read, and the line says so.
              .NET (Framework 4 and Core) processes: the .NET frames are read from the runtime, which needs the
              whole process paused for a moment (the answer says how long); runtime plumbing frames without a
              method are left out. --native skips that and leaves .NET frames as "[managed/JIT code]". Other
              JIT-compiled code (JavaScript) cannot be walked from outside: `dump --full` and WinDbg.
            """, StacksAsync) { Quiet = true },
        new("vmmap", "Processes", "What a process's memory consists of, and which kind grows (heap, stacks, images, mapped files)",
            """
            vmmap <pid|name> [--interval 30s]
            vmmap <pid|name> --strings REGEX [--images] [--top 30]
              Committed memory by kind: private data (heaps), thread stacks, JIT code, images (EXE/DLL), mapped files,
              plus reserved address space and the largest private allocations. With --interval it measures twice and
              shows what grew: private data = a heap leak, stacks = a thread leak, mapped = files/sections not released.
              --strings: the text in the process's memory that matches REGEX (ASCII/UTF-8 and UTF-16), each distinct
              text once with how often it occurs: "which server, path or setting is this process really using?".
              Private and mapped memory; --images also searches the loaded EXE/DLL images (their built-in text,
              which `stat --strings` reads from the file). Memory can hold passwords and tokens: ask for what you
              need, not for everything. The search and its pattern are written to the activity log on the target.
            """, VmmapAsync) { Quiet = true },
    ];

    // ------------------------------------------------------------------ stacks

    private static Task<int> StacksAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "native", "rva", "pdbs");

        // --rva (sent by a developer PC that has PDBs): frames in the app's own modules are given as module+offset,
        // without a guess from the export table, and each such module is described at the end, so that the
        // developer PC can name them from the build they came from.
        var ownModules = a.Flag("rva") ? new HashSet<string>(StringComparer.OrdinalIgnoreCase) : null;

        // --pdbs (sent with --ms-symbols): a frame in a file of Windows keeps its text and is followed by its offset, and
        // each such file is described at the end with the name and id of its PDB.
        var windowsModules = a.Flag("pdbs") ? new HashSet<string>(StringComparer.OrdinalIgnoreCase) : null;
        if (a.Positionals.Count == 0) return Task.FromResult(ctx.Fail("stacks: which process? pid or name."));
        var matches = ProcessTools.Find(ProcessSnapshot.Take(true), a.Positionals[0]);
        if (matches.Count == 0) return Task.FromResult(ctx.Fail($"stacks: no process matches '{a.Positionals[0]}'."));
        var p = matches.OrderByDescending(m => m.PrivateBytes).First();
        if (matches.Count > 1) ctx.Out.WriteLine($"[{matches.Count} processes match; using the largest, pid {p.Pid}]");
        if (p.Pid == Environment.ProcessId) return Task.FromResult(ctx.Fail("stacks: cannot walk agentprobe's own threads."));

        var process = Win32.OpenProcess(Win32.PROCESS_QUERY_INFORMATION | Win32.PROCESS_VM_READ, false, p.Pid);
        if (process == 0) return Task.FromResult(ctx.Fail(ProcessTools.WhyNotOpen("stacks", p.Name, p.Pid)));
        try
        {
            var arch = ProcessDetails.Architecture(process);
            if (arch == "arm") return Task.FromResult(ctx.Fail($"stacks: {p.Name} is a 32-bit ARM process, which this command cannot walk. Use `threads {p.Pid}` and `dump {p.Pid}`."));
            var wow = arch == "x86";

            if (a.GetDuration("sample") is { } sample)
            {
                if (ownModules != null || windowsModules != null) return Task.FromResult(ctx.Fail("stacks: --sample does not take --symbols or --ms-symbols."));
                if (a.Has("frames")) return Task.FromResult(ctx.Fail("stacks: --frames does not go with --sample, which counts whole stacks (--top: how many functions). Nothing was looked at."));
                return Task.FromResult(Sample(ctx, p, process, sample, a.Has("tid") ? a.GetInt("tid", 0) : 0, Math.Clamp(a.GetInt("top", 15), 3, 60), a.Flag("native"), wow));
            }

            var loaderPaths = new Dictionary<nint, string>();
            var modules = ProcessDetails.Modules(process, loaderPaths).OrderBy(m => (long)m.baseAddr).ToList();
            var maxFrames = Math.Clamp(a.GetInt("frames", 14), 3, 60);
            var onlyTid = a.Has("tid") ? a.GetInt("tid", 0) : 0;
            var uiThreads = UiTools.EnumerateWindows().Where(w => w.Pid == p.Pid && w.Visible).Select(w => (int)Win32.GetWindowThreadProcessId(w.Hwnd, out _)).ToHashSet();
            var threads = (p.ThreadList ?? []).Where(t => onlyTid == 0 || t.Tid == onlyTid).ToList();
            if (threads.Count == 0) return Task.FromResult(ctx.Fail($"stacks: thread {onlyTid} is not in {p.Name}."));

            // A .NET process is paused as a whole while its stacks are read: the runtime's view of a thread is only
            // right while the thread stands still, and every thread has to be seen at the same moment for "who holds
            // the lock that one waits for" to mean anything.
            var dotnet = modules.Any(m => Path.GetFileName(m.path) is var f && (f.Equals("coreclr.dll", StringComparison.OrdinalIgnoreCase) || f.Equals("clr.dll", StringComparison.OrdinalIgnoreCase)));
            ManagedThreads? managed = null;
            string? managedProblem = null;
            var readNet = dotnet && !a.Flag("native") && !wow; // a 64-bit program cannot read the runtime of a 32-bit one
            if (dotnet && wow && !a.Flag("native")) managedProblem = "a 32-bit runtime: only a 32-bit tool can read it, such as a 32-bit dotnet-dump on a full dump";
            if (readNet) ManagedThreads.Warm(p.Pid); // loads what reading needs, before the process is paused
            ctx.Runtime.Audit.Write($"stacks of {p.Name} ({p.Pid}) read: {(readNet ? "the process paused for a moment" : "each thread stopped for an instant")}");

            var stacks = new List<(ThreadEntry thread, List<string> frames, bool cut)>();
            var hasPdb = false;
            var labels = ModuleLabels(modules);
            var pausedFor = TimeSpan.Zero;
            Dictionary<int, ThreadWait> waits;
            var stoodStill = new HashSet<int>(); // threads with a wait chain that did not run while the chains were read
            var fromSection = new HashSet<int>(); // threads whose wait was read from a critical section, during the walk
            var suspender = readNet ? OpenToPause(p.Pid) : 0;
            try
            {
                // dbghelp's lock before anything is paused: a `stacks --sample` or a dump holds it for minutes, and the
                // process would stand still for as long.
                lock (DbgHelpLock)
                {
                    // Wait chains first, while the threads run: a paused thread shows its pause, not what it waits for.
                    var before = ProcessSnapshot.Take(true);
                    var names = before.GroupBy(x => x.Pid).ToDictionary(g => g.Key, g => g.First().Name);

                    // The wait for the lock can have been minutes: the threads and modules are those of now, not of then.
                    if (before.FirstOrDefault(x => x.Pid == p.Pid && x.CreateTime == p.CreateTime) is not { } current)
                        return Task.FromResult(ctx.Fail($"stacks: {p.Name} ({p.Pid}) has exited before it could be looked at."));
                    p = current;
                    var running = p.ThreadList ?? [];
                    threads = running.Where(t => onlyTid == 0 || t.Tid == onlyTid).ToList();
                    if (threads.Count == 0) return Task.FromResult(ctx.Fail($"stacks: thread {onlyTid} of {p.Name} has ended before it could be looked at."));
                    loaderPaths.Clear();
                    modules = ProcessDetails.Modules(process, loaderPaths).OrderBy(m => (long)m.baseAddr).ToList();
                    labels = ModuleLabels(modules);
                    waits = WaitChains.Read(running.Where(t => t.State == 5).Select(t => t.Tid), p.Pid, pid => names.GetValueOrDefault(pid, "?"));

                    // Each chain is true for the moment it was read at, and they are read one after the other. One
                    // of a thread that has run meanwhile (it waited for a moment only) may not be put together with
                    // the others into a deadlock: its context switches are counted before and after. Looked at
                    // before anything is paused, because a pause moves that count for some waits.
                    if (waits.Values.Any(w => w.OwnerTid != null))
                    {
                        var after = ProcessSnapshot.Take(true).FirstOrDefault(x => x.Pid == p.Pid && x.CreateTime == p.CreateTime)?.ThreadList?.ToDictionary(t => t.Tid, t => t.ContextSwitches) ?? [];
                        stoodStill = running.Where(t => after.TryGetValue(t.Tid, out var switches) && switches == t.ContextSwitches).Select(t => t.Tid).ToHashSet();
                    }

                    var pause = System.Diagnostics.Stopwatch.StartNew();
                    var paused = false;
                    if (readNet)
                    {
                        if (suspender != 0 && PauseProcess(suspender, p.Pid)) paused = true;
                        else managedProblem = "the process could not be paused to read them";
                    }

                    try
                    {
                        // The runtime first: it says which modules hold .NET code (precompiled code runs from the assembly
                        // images), where the native walk has to hand over to the runtime's own. It knows them by the
                        // path the loader was given, which is not always the path of the file.
                        if (paused) managed = ManagedThreads.Read(p.Pid, maxFrames, TimeSpan.FromSeconds(5), out managedProblem);
                        HashSet<string>? managedModules = null;
                        if (managed != null)
                        {
                            managedModules = new HashSet<string>(managed.Modules, StringComparer.OrdinalIgnoreCase);
                            foreach (var m in modules)
                                if (loaderPaths.TryGetValue(m.baseAddr, out var given) && managedModules.Contains(given)) managedModules.Add(m.path);
                        }

                        if (!OpenSymbols(process, modules, wow)) return Task.FromResult(ctx.Fail($"stacks: could not read the module list of {p.Name} (0x{Marshal.GetLastPInvokeError():X})."));
                        try
                        {
                            var dbghelp = NativeLibrary.Load(AppInfo.WindowsProgram("dbghelp.dll"));
                            var functionTable = NativeLibrary.GetExport(dbghelp, "SymFunctionTableAccess64");
                            var moduleBase = NativeLibrary.GetExport(dbghelp, "SymGetModuleBase64");
                            foreach (var t in threads)
                            {
                                var candidates = new List<(ulong value, int frame)>();
                                // One frame more than is shown: without it a stack that is cut and one that ends there look the same.
                                var frames = WalkThread(process, t.Tid, modules, labels, maxFrames + 1, functionTable, moduleBase, ref hasPdb, managedModules, wow ? null : candidates, ownModules, wow, windowsModules);
                                var cut = frames?.Count > maxFrames && !frames[maxFrames].StartsWith('[');
                                if (cut) frames!.RemoveRange(maxFrames, frames.Count - maxFrames);
                                if (frames != null) stacks.Add((t, frames, cut));

                                // Windows' wait chain says nothing about critical sections on some builds (26100: Windows 11
                                // 24H2, Server 2025), nor about one made without debug information. The critical section
                                // itself says who holds it; it is found among the registers its frames kept.
                                if (frames != null && !wow && !waits.ContainsKey(t.Tid) && frames.Any(f => f.Contains("RtlEnterCriticalSection", StringComparison.Ordinal)))
                                {
                                    waits[t.Tid] = CriticalSectionWait(process, t.Tid, candidates, (p.ThreadList ?? []).Select(x => x.Tid).ToHashSet());
                                    fromSection.Add(t.Tid);
                                }
                            }
                        }
                        finally
                        {
                            SymCleanup(process);
                        }
                    }
                    finally
                    {
                        if (paused) ResumeProcess(suspender, p.Pid);
                        pausedFor = pause.Elapsed;
                    }
                }
            }
            finally
            {
                if (suspender != 0) Win32.CloseHandle(suspender);
            }

            if (stacks.Count == 0) return Task.FromResult(ctx.Fail($"stacks: could not read any thread of {p.Name} (protected process?)."));

            // Each thread: its frames (native down to the first JIT frame, then the .NET ones) and what it waits for.
            var rows = stacks.Select(s =>
            {
                var frames = Fold(s.frames, s.cut, (ownModules ?? []).Concat(windowsModules ?? []).Select(path => labels.GetValueOrDefault(path, "")).ToHashSet(StringComparer.OrdinalIgnoreCase));
                var handover = frames.Count > 0 && (frames[^1] == NetMarker || frames[^1].StartsWith("[managed/JIT", StringComparison.Ordinal));
                if (s.cut) frames.Add("… more native frames (--frames)");
                if (managed != null && managed.Frames.TryGetValue(s.thread.Tid, out var net))
                {
                    if (handover) frames.RemoveAt(frames.Count - 1);
                    frames.AddRange(net);
                }
                else if (handover && managed != null)
                {
                    frames[^1] = frames[^1] == NetMarker
                        ? "[.NET code: the runtime gave no frames for this thread]"
                        : "[JIT or generated code that is not .NET's: the frames below it cannot be walked from outside]";
                }

                var notes = new List<string>();
                var wait = managed?.Waits.GetValueOrDefault(s.thread.Tid) ?? waits.GetValueOrDefault(s.thread.Tid);
                if (wait != null) notes.Add(wait.Text);
                if (managed?.Exceptions.GetValueOrDefault(s.thread.Tid) is { } ex) notes.Add(ex);
                return (s.thread, frames, notes, wait);
            }).ToList();

            var how = hasPdb ? "Names come from PDBs where one was found, otherwise from export tables." : "No PDBs found: names come from export tables only, so internal functions show as module+offset.";
            var net = managed != null ? $" {managed.Runtime}: frames without '!' are .NET methods, read from the runtime while the process was paused for {Format.Duration(pausedFor)}." :
                dotnet && a.Flag("native") ? " .NET frames left out (--native)." :
                dotnet ? $" .NET frames could not be read ({managedProblem}): they show as [managed/JIT code]." : "";
            if (wow) net += " 32-bit: x86 code keeps no record of how its functions use the stack, so without a PDB a frame can be missing or wrong below the first few.";
            ctx.Out.WriteLine($"{p.Name} ({p.Pid}): {stacks.Count} threads, {rows.GroupBy(r => Key(r.frames, r.notes)).Count()} distinct stacks. {how}{net}");
            if (managed != null && managedProblem != null) ctx.Out.WriteLine($"! {managedProblem}");

            // Who waits for whom, in one place: a cycle is a deadlock, whether the links are .NET locks or Windows objects.
            // A wait chain counts only when its thread stood still while the chains were read; the .NET locks and the
            // critical sections were read when their threads were stopped.
            var edges = new Dictionary<int, (int owner, string text)>();
            foreach (var (tid, w) in (managed?.Waits ?? []).Concat(waits.Where(x => stoodStill.Contains(x.Key) || fromSection.Contains(x.Key))))
                if (w.OwnerTid != null) edges.TryAdd(tid, (w.OwnerTid.Value, w.Hop ?? w.Text)); // a .NET lock first: it says more than the event under it
            var reported = new HashSet<int>();
            foreach (var start in edges.Keys.OrderBy(k => k))
            {
                var path = new List<int>();
                var cur = start;
                while (edges.ContainsKey(cur) && !path.Contains(cur))
                {
                    path.Add(cur);
                    cur = edges[cur].owner;
                }

                if (!path.Contains(cur)) continue;
                var cycle = path.Skip(path.IndexOf(cur)).ToList();
                if (cycle.Any(reported.Contains)) continue;
                reported.UnionWith(cycle);
                ctx.Out.WriteLine("! DEADLOCK: " + string.Join("; ", cycle.Select(t => $"thread {t} {edges[t].text}")));
            }

            foreach (var (type, holder, waiters) in managed?.Contended ?? [])
                if (!reported.Contains(holder)) ctx.Out.WriteLine($"lock on {type} held by thread {holder}, {waiters} thread{(waiters == 1 ? "" : "s")} waiting for it");

            var groups = rows.GroupBy(r => Key(r.frames, r.notes)).OrderByDescending(g => g.Any(s => uiThreads.Contains(s.thread.Tid))).ThenByDescending(g => g.Any(s => s.wait != null)).ThenByDescending(g => g.Count()).ToList();
            var top = a.GetInt("top", 12);
            foreach (var g in groups.Take(top))
            {
                var list = g.ToList();
                var first = list[0].thread;
                var state = first.State == 5 ? "wait:" + ProcessSnapshot.WaitReasonName(first.WaitReason) : ProcessSnapshot.ThreadStateName(first.State);
                var ui = list.Any(s => uiThreads.Contains(s.thread.Tid)) ? "  UI thread" : "";
                var tids = string.Join(",", list.Take(8).Select(s => s.thread.Tid)) + (list.Count > 8 ? $",+{list.Count - 8}" : "");
                ctx.Out.WriteLine($"== {list.Count} thread{(list.Count == 1 ? "" : "s")} (tid {tids})  {state}{ui}");
                foreach (var n in list[0].notes) ctx.Out.WriteLine("   > " + n);
                foreach (var f in list[0].frames) ctx.Out.WriteLine("   " + f);
            }

            if (groups.Count > top) ctx.Out.WriteLine($"… {groups.Count - top} more distinct stacks ({groups.Skip(top).Sum(g => g.Count())} threads); raise --top or use --tid");
            foreach (var path in ownModules ?? [])
            {
                try
                {
                    using var pe = new System.Reflection.PortableExecutable.PEReader(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
                    ctx.Out.WriteLine($"#module|{labels.GetValueOrDefault(path, Path.GetFileNameWithoutExtension(path))}|{Path.GetFileName(path)}|{(uint)pe.PEHeaders.CoffHeader.TimeDateStamp:X}|{(uint)pe.PEHeaders.PEHeader!.SizeOfImage:X}");
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or BadImageFormatException)
                {
                    // then the developer PC cannot tell which build it is, and leaves its frames as offsets
                }
            }

            foreach (var path in windowsModules ?? [])
                if (PdbOf(path) is { } pdb) ctx.Out.WriteLine($"#pdb|{labels.GetValueOrDefault(path, Path.GetFileNameWithoutExtension(path))}|{Path.GetFileName(path)}|{pdb.name}|{pdb.id}|{pdb.size:X}");
            if (windowsModules != null) ctx.Out.WriteLine("#pdbs"); // an older agentprobe does not know the option and says nothing
            return Task.FromResult(0);
        }
        finally
        {
            Win32.CloseHandle(process);
        }
    }

    /// <summary>The PDB of a file of Microsoft's: its name, its GUID and age as a symbol server wants them, and the image's size.</summary>
    private static (string name, string id, uint size)? PdbOf(string path)
    {
        try
        {
            if (System.Diagnostics.FileVersionInfo.GetVersionInfo(path).CompanyName?.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) != true) return null;
            using var pe = new System.Reflection.PortableExecutable.PEReader(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
            foreach (var entry in pe.ReadDebugDirectory())
            {
                if (entry.Type != System.Reflection.PortableExecutable.DebugDirectoryEntryType.CodeView) continue;
                var cv = pe.ReadCodeViewDebugDirectoryData(entry);
                return (Path.GetFileName(cv.Path), cv.Guid.ToString("N").ToUpperInvariant() + cv.Age.ToString("X"), (uint)pe.PEHeaders.PEHeader!.SizeOfImage);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or BadImageFormatException)
        {
            // then its frames keep the names they have
        }

        return null;
    }

    /// <summary>
    /// One sentence about why a thread does not get on: what it waits for and who holds that (a deadlock named as
    /// such), or where it is busy. The `stacks` answer for that one thread, cut down to what a note can carry.
    /// </summary>
    internal static string WhyBlocked(Target.TargetRuntime runtime, int pid, int tid)
    {
        var output = new StringWriter { NewLine = "\n" };
        var ctx = new ToolContext { Out = output, Err = TextWriter.Null, Ct = CancellationToken.None, Runtime = runtime, SendFile = (_, _, _, _) => Task.CompletedTask };
        try
        {
            if (StacksAsync(ctx, [pid.ToString(), "--tid", tid.ToString(), "--frames", "8"]).GetAwaiter().GetResult() != 0) return "";
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException)
        {
            return "";
        }

        var lines = output.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries);
        if (lines.FirstOrDefault(l => l.StartsWith("! DEADLOCK", StringComparison.Ordinal) && l.Contains($"thread {tid} ", StringComparison.Ordinal)) is { } deadlock)
            return deadlock.TrimStart('!', ' ') + ".";
        if (lines.FirstOrDefault(l => l.StartsWith("   > waits", StringComparison.Ordinal)) is { } wait)
            return $"Its window thread ({tid}) {wait[5..].Split("  -> ")[0]}.";
        var header = Array.FindIndex(lines, l => l.StartsWith("== ", StringComparison.Ordinal));
        if (header < 0) return "";
        var state = lines[header].Contains("wait:", StringComparison.Ordinal) ? "waits" : "is busy";
        var frames = lines.Skip(header + 1).Where(l => l.StartsWith("   ", StringComparison.Ordinal) && !l.TrimStart().StartsWith('>') && !l.TrimStart().StartsWith('…')).Take(4).Select(l => Format.Clip(l.Trim().Split("  (")[0], 70));

        // The program's own method nearest to the top says more than the system call it ended in.
        var own = lines.Skip(header + 1).TakeWhile(l => l.StartsWith("   ", StringComparison.Ordinal)).Select(l => l.Trim())
            .FirstOrDefault(l => l.Contains('(') && !l.StartsWith('[') && !l.StartsWith('>') && !l.StartsWith('…') && !l.Contains('!') && !l.Contains("+0x", StringComparison.Ordinal)
                                 && !l.StartsWith("System.", StringComparison.Ordinal) && !l.StartsWith("Microsoft.", StringComparison.Ordinal) && !l.StartsWith("MS.", StringComparison.Ordinal) && !l.StartsWith("DomainNeutralILStubClass", StringComparison.Ordinal) && !l.StartsWith("DynamicClass", StringComparison.Ordinal) && !l.StartsWith("ILStubClass", StringComparison.Ordinal));
        return $"Its window thread ({tid}) {state} in: {string.Join(" < ", frames)}{(own != null ? $", called by {Format.Clip(own, 100)}" : "")}.";
    }

    private static string Key(List<string> frames, List<string> notes) => string.Join('\n', notes) + "\n--\n" + string.Join('\n', frames);

    /// <summary>
    /// What each module of a process (by path) is called in a frame: its file name without the extension, as long as
    /// no other module of the process would be called the same. "engine.dll" and "engine.exe", or two files of one
    /// name from two folders, are told apart, or the functions of one would be looked up in the other.
    /// Every 32-bit program has two ntdll.dll, its own and the 64-bit one that Windows runs it with: the name is its own one's.
    /// </summary>
    private static Dictionary<string, string> ModuleLabels(List<(nint baseAddr, uint size, string path)> modules)
    {
        var labels = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var paths = modules.Select(m => m.path).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        void Name(List<string> same, params Func<string, string>[] ways)
        {
            foreach (var group in same.GroupBy(ways[0], StringComparer.OrdinalIgnoreCase))
            {
                var list = group.ToList();
                if (ways.Length == 4 && list.Count == 2 && group.Key.Equals("ntdll", StringComparison.OrdinalIgnoreCase)
                    && list.Find(p => p.Contains(@"\SysWOW64\", StringComparison.OrdinalIgnoreCase)) is { } own)
                {
                    labels[own] = group.Key;
                    list.Remove(own);
                    foreach (var path in list) labels[path] = ways[2](path);
                }
                else if (list.Count > 1 && ways.Length > 1) Name(list, ways[1..]);
                else foreach (var path in list) labels[path] = ways[0](path);
            }
        }

        Name(paths, p => Path.GetFileNameWithoutExtension(p), p => Path.GetFileName(p), p => Path.Combine(Path.GetFileName(Path.GetDirectoryName(p)) ?? "", Path.GetFileName(p)), p => p);
        return labels;
    }

    /// <summary>
    /// Runs of three or more internal frames of the same module (a runtime's own plumbing, without names) become the
    /// first of them and a line that says how many followed (at least, when the stack was cut inside the run).
    /// </summary>
    /// <param name="kept">The modules whose frames the developer PC is going to name from its PDBs: those are not folded away.</param>
    private static List<string> Fold(List<string> frames, bool cut, HashSet<string> kept)
    {
        var result = new List<string>();
        for (var i = 0; i < frames.Count; i++)
        {
            var module = InternalModule(frames[i]);
            if (module != null && kept.Contains(module)) module = null;
            var j = i + 1;
            while (module != null && j < frames.Count && InternalModule(frames[j]) == module) j++;
            result.Add(frames[i]);
            if (module != null && j - i >= 3)
            {
                result.Add($"… {(cut && j == frames.Count ? "at least " : "")}{j - i - 1} more frames inside {module}");
                i = j - 1;
            }
        }

        return result;
    }

    /// <summary>The module of a frame shown as module+offset (no name for the function), else null.</summary>
    private static string? InternalModule(string frame)
    {
        var plus = frame.IndexOf("+0x", StringComparison.Ordinal);
        return plus > 0 && !frame.AsSpan(0, plus).Contains('!') && !frame.StartsWith('[') ? frame[..plus] : null;
    }

    private static readonly string WindowsFolder = Environment.GetFolderPath(Environment.SpecialFolder.Windows) + "\\";

    /// <summary>Where a native walk reaches .NET code and the runtime's frames take over.</summary>
    private const string NetMarker = "[.NET code]";

    /// <summary>
    /// What a thread inside RtlEnterCriticalSection waits for, read from the critical section. The registers are
    /// looked at frame by frame from the wait outwards: the nonvolatile registers of the frames inside ntdll's wait
    /// hold the critical section being entered (its address, and the address of its LockCount, which is what the
    /// thread waits on), while frames further out hold what their callers left there, which can be another critical
    /// section. The first frame with a value that points at a locked critical section owned by another thread of
    /// this process decides; two such values in that frame that disagree, and the answer says it could not tell.
    /// The volatile registers of the stopped thread (frame 0) are asked last: Windows does not keep them for a thread
    /// stopped inside a system call.
    /// </summary>
    private static unsafe ThreadWait CriticalSectionWait(nint process, int tid, List<(ulong value, int frame)> candidates, HashSet<int> threads)
    {
        var section = stackalloc byte[40]; // RTL_CRITICAL_SECTION: debug info, lock count, recursion, owner, semaphore, spin count
        HashSet<int> Owners(IEnumerable<ulong> values)
        {
            var owners = new HashSet<int>();
            foreach (var address in values.SelectMany(v => new[] { v, v - 8 }).Distinct())
            {
                if (address < 0x10000 || address > 0x7FFFFFFFFFF0 || (address & 7) != 0) continue;
                if (!ReadProcessMemory(process, (nint)address, section, 40, out var read) || read != 40) continue;
                var debugInfo = *(long*)section;
                var lockCount = *(int*)(section + 8);
                var recursion = *(int*)(section + 12);
                var owner = (long)*(nint*)(section + 16);
                if (debugInfo == 0 || (lockCount & 1) != 0 || recursion is < 1 or > 100000 || owner <= 0 || owner > int.MaxValue) continue;
                if ((int)owner == tid || !threads.Contains((int)owner)) continue;

                // Threads that wait on an address are chained by its hash, so a register can also hold the wait block
                // of another waiter: an address, then that waiter's thread id where a critical section has its owner.
                // There the lock count and the recursion are the two halves of a pointer into this process.
                var halves = *(nint*)(section + 8);
                long probe;
                if (ReadProcessMemory(process, halves, (byte*)&probe, 8, out var there) && there == 8) continue;
                owners.Add((int)owner);
            }

            return owners;
        }

        var found = new HashSet<int>();
        foreach (var frame in candidates.Select(c => c.frame).Distinct().OrderBy(f => f == 0 ? int.MaxValue : f))
        {
            found = Owners(candidates.Where(c => c.frame == frame).Select(c => c.value));
            if (found.Count > 0) break;
        }

        if (found.Count == 1)
        {
            var owner = found.First();
            return new ThreadWait($"waits for a critical section held by thread {owner} (read from the critical section; Windows' wait chain said nothing)", owner, true,
                $"waits for a critical section held by thread {owner}");
        }

        return new ThreadWait("waits to enter a critical section; " + (found.Count > 1 ? $"its registers point at critical sections of several threads ({string.Join(", ", found.Order())}), so which one could not be told" : "which one, and who holds it, could not be read") +
                              " (Windows' wait chain said nothing)", null, false);
    }

    /// <summary>Opens dbghelp on a process. The modules of a 32-bit one have to be given to it: it looks for 64-bit ones.</summary>
    private static bool OpenSymbols(nint process, List<(nint baseAddr, uint size, string path)> modules, bool wow)
    {
        SymSetOptions(0x2 | 0x4 | 0x200 | 0x80000); // UNDNAME | DEFERRED_LOADS | FAIL_CRITICAL_ERRORS | NO_PROMPTS
        if (!SymInitializeW(process, 0, wow ? 0 : 1)) return false;
        if (wow) foreach (var m in modules.Where(m => (ulong)m.baseAddr < 0x1_0000_0000)) SymLoadModuleExW(process, 0, m.path, null, (ulong)m.baseAddr, m.size, 0, 0);
        return true;
    }

    [LibraryImport("dbghelp.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial ulong SymLoadModuleExW(nint process, nint file, string image, string? module, ulong baseAddress, uint size, nint data, uint flags);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial uint Wow64SuspendThread(nint thread);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool Wow64GetThreadContext(nint thread, byte* context);

    private static unsafe List<string>? WalkThread(nint process, int tid, List<(nint baseAddr, uint size, string path)> modules, Dictionary<string, string> labels, int maxFrames, nint functionTable, nint moduleBase, ref bool hasPdb, HashSet<string>? managedModules = null, List<(ulong value, int frame)>? registers = null, HashSet<string>? ownModules = null, bool wow = false, HashSet<string>? windowsModules = null)
    {
        var thread = OpenThread(0x0002 | 0x0008 | 0x0040 | 0x0020, 0, (uint)tid); // SUSPEND_RESUME | GET_CONTEXT | QUERY_INFORMATION | SET_INFORMATION (see PauseThread)
        if (thread == 0) thread = OpenThread(0x0002 | 0x0008 | 0x0040, 0, (uint)tid);
        if (thread == 0) return null;
        var context = (byte*)NativeMemory.AlignedAlloc(1232, 16);
        var frame = stackalloc byte[264];
        var symbol = stackalloc byte[88 + 512];
        var suspended = false;
        try
        {
            if (!PauseThread(thread, wow)) return null;
            suspended = true;
            new Span<byte>(context, 1232).Clear();
            if (wow) *(uint*)context = 0x10003; // WOW64_CONTEXT_CONTROL | WOW64_CONTEXT_INTEGER
            else *(uint*)(context + 0x30) = 0x100003; // CONTEXT_CONTROL | CONTEXT_INTEGER (AMD64)
            if (!(wow ? Wow64GetThreadContext(thread, context) : GetThreadContext(thread, context))) return null;

            new Span<byte>(frame, 264).Clear();
            *(ulong*)frame = wow ? *(uint*)(context + 0xB8) : *(ulong*)(context + 0xF8);        // AddrPC = Eip, Rip
            *(int*)(frame + 12) = 3;                                                             // AddrModeFlat
            *(ulong*)(frame + 32) = wow ? *(uint*)(context + 0xB4) : *(ulong*)(context + 0xA0);  // AddrFrame = Ebp, Rbp
            *(int*)(frame + 44) = 3;
            *(ulong*)(frame + 48) = wow ? *(uint*)(context + 0xC4) : *(ulong*)(context + 0x98);  // AddrStack = Esp, Rsp
            *(int*)(frame + 60) = 3;

            var frames = new List<string>();
            var jit = 0;
            // The registers a thread had where it stopped, and the ones each frame down to RtlEnterCriticalSection
            // kept: the critical section it waits for is one of them (see CriticalSectionWait).
            var collecting = registers != null;
            if (collecting)
                foreach (var at in new[] { 0x80, 0x88, 0xB8, 0xC0, 0xC8 }) registers!.Add((*(ulong*)(context + at), 0)); // rcx, rdx, r8, r9, r10: frame 0
            for (var i = 0; i < maxFrames + 20 && frames.Count < maxFrames; i++)
            {
                if (!StackWalk64(wow ? 0x14Cu : 0x8664u, process, thread, frame, context, 0, functionTable, moduleBase, 0)) break;
                if (collecting)
                    foreach (var at in new[] { 0x90, 0xA0, 0xA8, 0xB0, 0xD8, 0xE0, 0xE8, 0xF0 }) registers!.Add((*(ulong*)(context + at), i + 1)); // rbx, rbp, rsi, rdi, r12-r15
                var pc = *(ulong*)frame;
                if (pc == 0) break;

                var module = modules.FirstOrDefault(m => pc >= (ulong)m.baseAddr && pc < (ulong)m.baseAddr + m.size);
                if (module.path == null)
                {
                    // JIT-compiled or generated code has no unwind data dbghelp can read from outside the process.
                    // Anything "walked" past this point would be guesswork from stale stack contents: stop here.
                    frames.Add("[managed/JIT or generated code: the frames below it cannot be walked from outside; use `dump --full` + dotnet-dump/WinDbg]");
                    break;
                }

                if (managedModules != null && (managedModules.Contains(module.path) || module.path.EndsWith(".ni.dll", StringComparison.OrdinalIgnoreCase)))
                {
                    frames.Add(NetMarker); // precompiled .NET code (NGEN, ReadyToRun): the runtime names these frames
                    break;
                }

                if (jit > 0)
                {
                    frames.Add($"[managed/JIT code, {jit} frame{(jit == 1 ? "" : "s")}]");
                    jit = 0;
                }

                var name = labels.GetValueOrDefault(module.path, Path.GetFileNameWithoutExtension(module.path));
                var offset = pc - (ulong)module.baseAddr;
                if (collecting && frames.Count > 0 && frames[^1].Contains("RtlEnterCriticalSection", StringComparison.Ordinal)) collecting = false;
                if (ownModules != null && !module.path.StartsWith(WindowsFolder, StringComparison.OrdinalIgnoreCase))
                {
                    ownModules.Add(module.path);
                    frames.Add($"{name}+0x{offset:X}");
                    continue;
                }

                var at0 = "";
                if (windowsModules != null && module.path.StartsWith(WindowsFolder, StringComparison.OrdinalIgnoreCase))
                {
                    windowsModules.Add(module.path);
                    at0 = $"\t#{name}|{offset:X}";
                }

                new Span<byte>(symbol, 88 + 512).Clear();
                *(uint*)symbol = 88;
                *(uint*)(symbol + 80) = 255;
                if (SymFromAddrW(process, pc, out var displacement, symbol))
                {
                    var fn = Format.Clip(new string((char*)(symbol + 84), 0, (int)Math.Min(*(uint*)(symbol + 76), 254u)), 90);
                    if (HasRealSymbols(process, (ulong)module.baseAddr))
                    {
                        hasPdb = true;
                        frames.Add($"{name}!{fn}+0x{displacement:X}{at0}");
                    }
                    else if (displacement <= 0x100)
                    {
                        // Without a PDB only exported names are known. Close to the export it is that function.
                        frames.Add($"{name}!{fn}+0x{displacement:X}{at0}");
                    }
                    else
                    {
                        // Far past the nearest export: most likely an internal function. Give the exact offset
                        // (resolvable with the module's PDB) and only hint at the neighbourhood.
                        frames.Add($"{name}+0x{offset:X}  (internal; nearest export below: {fn}){at0}");
                    }
                }
                else
                {
                    frames.Add($"{name}+0x{offset:X}{at0}");
                }
            }

            if (jit > 0) frames.Add($"[managed/JIT code, {jit} frame{(jit == 1 ? "" : "s")}]");
            return frames.Count > 0 ? frames : null;
        }
        finally
        {
            if (suspended) ResumePausedThread(thread);
            Win32.CloseHandle(thread);
            NativeMemory.AlignedFree(context);
        }
    }

    // ------------------------------------------------------------------ vmmap

    private sealed class MemoryMap
    {
        public long PrivateData, Stacks, JitCode, Images, Mapped, Reserved;
        public readonly Dictionary<long, long> PrivateAllocations = [];

        public long Committed => PrivateData + Stacks + JitCode + Images + Mapped;
    }

    /// <summary>True when dbghelp loaded a PDB (or other full debug info) for the module, false for export-table names.</summary>
    private static unsafe bool HasRealSymbols(nint process, ulong moduleBase)
    {
        var info = (byte*)NativeMemory.AllocZeroed(3264); // IMAGEHLP_MODULEW64
        try
        {
            *(uint*)info = 3264;
            if (!SymGetModuleInfoW64(process, moduleBase, info)) return false;
            return *(int*)(info + 32) is 1 or 2 or 3 or 7; // SymCoff, SymCv, SymPdb, SymDia
        }
        finally
        {
            NativeMemory.Free(info);
        }
    }

    private static unsafe MemoryMap? Map(nint process)
    {
        var map = new MemoryMap();
        var regions = new List<(long address, long allocationBase, long size, uint state, uint protect, uint type)>();
        var info = stackalloc byte[48];
        var name = stackalloc char[1024];
        nuint address = 0;
        while (VirtualQueryEx(process, address, info, 48) == 48)
        {
            var size = *(long*)(info + 24);
            if (size <= 0) break;
            regions.Add((*(long*)info, *(long*)(info + 8), size, *(uint*)(info + 32), *(uint*)(info + 36), *(uint*)(info + 40)));
            address = (nuint)(*(long*)info + size);
            if (address >= 0x7FFFFFFF0000) break;
        }

        if (regions.Count == 0) return null;

        // A private allocation that contains a guard page is a thread stack.
        var stackAllocations = regions.Where(r => r.type == 0x20000 && r.state == 0x1000 && (r.protect & 0x100) != 0).Select(r => r.allocationBase).ToHashSet();
        foreach (var r in regions)
        {
            if (r.state == 0x2000)
            {
                map.Reserved += r.size;
                continue;
            }

            if (r.state != 0x1000) continue;
            switch (r.type)
            {
                case 0x1000000:
                    map.Images += r.size;
                    break;
                case 0x40000:
                    // Code that is mapped and comes from no file was generated: .NET 7 and later keep theirs that way.
                    if ((r.protect & 0xF0) != 0 && ProcessDetails.GetMappedFileName(process, (nint)r.address, name, 1024) == 0) map.JitCode += r.size;
                    else map.Mapped += r.size;
                    break;
                default:
                    if (stackAllocations.Contains(r.allocationBase)) map.Stacks += r.size;
                    else if ((r.protect & 0xF0) != 0) map.JitCode += r.size; // executable private memory
                    else
                    {
                        map.PrivateData += r.size;
                        map.PrivateAllocations[r.allocationBase] = map.PrivateAllocations.GetValueOrDefault(r.allocationBase) + r.size;
                    }

                    break;
            }
        }

        return map;
    }

    private static async Task<int> VmmapAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "images");
        if (a.Has("strings")) return MemoryStrings(ctx, a);
        if (a.Positionals.Count == 0) return ctx.Fail("vmmap: which process? pid or name.");
        var matches = ProcessTools.Find(ProcessSnapshot.Take(), a.Positionals[0]);
        if (matches.Count == 0) return ctx.Fail($"vmmap: no process matches '{a.Positionals[0]}'.");
        var p = matches.OrderByDescending(m => m.PrivateBytes).First();
        if (matches.Count > 1) ctx.Out.WriteLine($"[{matches.Count} processes match; using the largest, pid {p.Pid}]");

        var process = Win32.OpenProcess(Win32.PROCESS_QUERY_INFORMATION | Win32.PROCESS_VM_READ, false, p.Pid);
        if (process == 0) return ctx.Fail(ProcessTools.WhyNotOpen("vmmap", p.Name, p.Pid));
        try
        {
            var before = Snapshot(process);
            if (before == null) return ctx.Fail("vmmap: could not read the address space (protected process?).");
            MemoryMap now = before;
            TimeSpan? interval = a.GetDuration("interval");
            if (interval != null)
            {
                await Task.Delay(interval.Value, ctx.Ct);
                var second = Snapshot(process);
                if (second == null) return ctx.Fail($"vmmap: {p.Name} ({p.Pid}) exited during the interval.");
                now = second;
            }

            ctx.Out.WriteLine($"{p.Name} ({p.Pid}): {Format.Bytes(now.Committed)} committed, {Format.Bytes(now.Reserved)} reserved" + (interval != null ? $"; change over {Format.Duration(interval.Value)} in the last column" : ""));
            var t = interval != null ? new Table("KIND", ">COMMITTED", ">CHANGE", "MEANING") : new Table("KIND", ">COMMITTED", "MEANING");
            void Row(string kind, long value, long old, string meaning)
            {
                if (interval != null) t.Add(kind, Format.Bytes(value), value == old ? "" : Format.SignedBytes(value - old), meaning);
                else t.Add(kind, Format.Bytes(value), meaning);
            }

            Row("private data", now.PrivateData, before.PrivateData, "heaps and other allocations; steady growth here is a heap leak");
            Row("thread stacks", now.Stacks, before.Stacks, "grows with the thread count (thread leak)");
            Row("JIT / dynamic code", now.JitCode, before.JitCode, ".NET, JavaScript and other generated code");
            Row("images", now.Images, before.Images, "EXE and DLL files");
            Row("mapped", now.Mapped, before.Mapped, "memory-mapped files and shared sections");
            ctx.Out.Write(t.ToString());

            var largest = now.PrivateAllocations.OrderByDescending(kv => kv.Value).Take(6).ToList();
            ctx.Out.WriteLine($"{now.PrivateAllocations.Count} private allocations; largest: " + string.Join("  ", largest.Select(kv => $"{Format.Bytes(kv.Value)}@0x{kv.Key:X}")));
            if (interval != null)
            {
                var fresh = now.PrivateAllocations.Where(kv => !before.PrivateAllocations.ContainsKey(kv.Key)).ToList();
                var grown = now.PrivateAllocations.Where(kv => before.PrivateAllocations.TryGetValue(kv.Key, out var old) && kv.Value > old).Sum(kv => kv.Value - before.PrivateAllocations[kv.Key]);
                ctx.Out.WriteLine($"during the interval: {fresh.Count} new private allocations ({Format.Bytes(fresh.Sum(kv => kv.Value))}), existing ones grew by {Format.Bytes(grown)}" +
                                  (fresh.Count > 20 && fresh.Sum(kv => kv.Value) > 4 << 20 ? "  -> many new allocations: look for something created repeatedly and never freed" : ""));
            }

            return 0;
        }
        finally
        {
            Win32.CloseHandle(process);
        }
    }

    private static MemoryMap? Snapshot(nint process) => Map(process);

    /// <summary>Text in a process's committed memory that matches a pattern, each distinct text once.</summary>
    private static unsafe int MemoryStrings(ToolContext ctx, ArgParser a)
    {
        if (a.Get("strings") is not { Length: > 0 } pattern) return ctx.Fail("vmmap --strings: give a pattern (a regular expression), e.g. --strings \"https?://\\S+\".");
        System.Text.RegularExpressions.Regex re;
        try
        {
            re = new System.Text.RegularExpressions.Regex(pattern, System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));
        }
        catch (ArgumentException ex)
        {
            return ctx.Fail("vmmap --strings: bad pattern: " + ex.Message);
        }

        if (a.Positionals.Count == 0) return ctx.Fail("vmmap: which process? pid or name.");
        var matches = ProcessTools.Find(ProcessSnapshot.Take(), a.Positionals[0]);
        if (matches.Count == 0) return ctx.Fail($"vmmap: no process matches '{a.Positionals[0]}'.");
        var p = matches.OrderByDescending(m => m.PrivateBytes).First();
        if (matches.Count > 1) ctx.Out.WriteLine($"[{matches.Count} processes match; searching the largest, pid {p.Pid}]");
        if (p.Pid == Environment.ProcessId) return ctx.Fail("vmmap --strings: not agentprobe's own memory.");
        var process = Win32.OpenProcess(Win32.PROCESS_QUERY_INFORMATION | Win32.PROCESS_VM_READ, false, p.Pid);
        if (process == 0) return ctx.Fail(ProcessTools.WhyNotOpen("vmmap", p.Name, p.Pid));
        ctx.Runtime.Audit.Write($"searched the memory of {p.Name} (pid {p.Pid}) for text matching: {pattern}");

        const long MaxBytes = 4L << 30;
        var limit = TimeSpan.FromSeconds(30);
        var clock = System.Diagnostics.Stopwatch.StartNew();
        const int MaxDistinct = 100_000, ChunkSize = 4 << 20, LongRun = 1 << 20;
        var found = new Dictionary<(string shown, int length, int hash), (int count, long address, string kind)>();
        long searched = 0, unreadable = 0, total = 0, times = 0, passedOver = 0, notListed = 0;
        var cut = "";
        bool Stop()
        {
            if (cut.Length > 0) return true;
            if (searched < MaxBytes && clock.Elapsed <= limit && !ctx.Ct.IsCancellationRequested) return false;
            cut = searched >= MaxBytes ? $"stopped after {Format.Bytes(MaxBytes)}" : $"stopped after {Format.Duration(clock.Elapsed)}";
            return true;
        }

        // Every match in the text, each with a little of the text around it: a run can be a whole JSON document.
        // `from`: matches that begin before it are known already. `until`: the ones from there on come with the next part.
        // Returns where the last one counted ends.
        int Search(string text, string kind, long at, int from, int until)
        {
            var last = 0;
            try
            {
                for (var m = re.Match(text); m.Success; m = m.NextMatch())
                {
                    if (m.Index >= until || Stop()) break;
                    if (m.Index < from) continue;
                    times++;
                    last = m.Index + m.Length;
                    var (left, right) = (Math.Max(0, m.Index - 40), Math.Min(text.Length, last + 40));
                    var around = text.AsSpan(left, right - left);
                    var shown = (left > 0 ? "…" : "") + (around.Length > 400 ? $"{around[..400]}…" : around.ToString()) + (right < text.Length && around.Length <= 400 ? "…" : "");
                    var key = (shown, around.Length, around.Length > 400 ? string.GetHashCode(around) : 0);
                    if (found.TryGetValue(key, out var f)) found[key] = (f.count + 1, f.address, f.kind);
                    else if (found.Count >= MaxDistinct) notListed++;
                    else found[key] = (1, at + (kind == "utf16" ? 2L * m.Index : System.Text.Encoding.UTF8.GetByteCount(text.AsSpan(0, m.Index))), kind);
                    if (m.Length == 0) break; // a pattern that matches nothing matches everywhere: once is enough
                }
            }
            catch (System.Text.RegularExpressions.RegexMatchTimeoutException)
            {
                passedOver++;
            }

            return last;
        }

        // Memory is read in parts, and a text may lie across two of them: one that reaches the end of a part is not
        // searched yet but carried to the next, which begins with it. Only its last MB when it is longer than that.
        void SearchRegion(long regionBase, long size)
        {
            byte[] carried = [];
            long carriedAt = regionBase, before = long.MinValue; // `before`: what ended before it was searched with the part before
            var resume = new Dictionary<(string kind, long parity), long>(); // a text longer than that: where its last match ended
            for (long offset = 0; offset < size; offset += ChunkSize)
            {
                if (Stop()) return;
                var want = (int)Math.Min(ChunkSize, size - offset);
                var buffer = new byte[carried.Length + want];
                carried.CopyTo(buffer, 0);
                nuint read;
                fixed (byte* b = buffer)
                {
                    if (!ReadProcessMemory(process, (nint)(regionBase + offset), b + carried.Length, (nuint)want, out read)) read = 0;
                }

                if (read < (nuint)want)
                {
                    unreadable += want - (long)read;
                    Array.Resize(ref buffer, carried.Length + (int)read);
                }

                searched += (long)read;
                var start = regionBase + offset - carried.Length;
                var isLast = offset + want >= size || read < (nuint)want;
                var open = buffer.Length - 4; // a run that ends from here on may go on in the next part
                long keep = Math.Max(0, buffer.Length - 64);
                var longOnes = new List<(long at, string kind, string text)>();
                foreach (var (at, end, kind, text) in BinaryStrings.Runs(buffer, 4))
                {
                    if (Stop()) return;
                    if (start + end < before) continue;
                    if (!isLast && end >= open)
                    {
                        if (buffer.Length - at > LongRun) longOnes.Add((at, kind, text));
                        else keep = Math.Min(keep, at);
                        continue;
                    }

                    Search(text, kind, start + at, From(at, kind, text), int.MaxValue);
                }

                if (longOnes.Count > 0) keep = Math.Min(keep, buffer.Length - LongRun);
                var next = new Dictionary<(string, long), long>();
                foreach (var (at, kind, text) in longOnes)
                {
                    var from = From(at, kind, text);
                    var last = Math.Max(from, Search(text, kind, start + at, from, CharAt(text, kind, keep - at)));
                    next[Which(kind, start + at)] = start + at + (kind == "utf16" ? 2L * last : System.Text.Encoding.UTF8.GetByteCount(text.AsSpan(0, last)));
                }

                // The same text as one that was cut: of its kind, at the very start, and for UTF-16 at an even or odd address as before.
                static (string, long) Which(string kind, long address) => (kind, kind == "utf16" ? address & 1 : 0);
                int From(long at, string kind, string text) => at <= 3 && resume.TryGetValue(Which(kind, start + at), out var known) ? CharAt(text, kind, known - start - at) : 0;

                resume = next;
                before = start + open;
                carried = isLast ? [] : buffer[(int)keep..];
                if (isLast) (before, resume) = (long.MinValue, []);
            }
        }

        static int CharAt(string text, string kind, long bytes)
        {
            if (bytes <= 0) return 0;
            if (kind == "utf16") return (int)Math.Min(text.Length, (bytes + 1) / 2);
            var i = 0;
            for (long n = 0; i < text.Length && n < bytes; i++) n += text[i] < 0x80 ? 1 : text[i] < 0x800 || char.IsSurrogate(text[i]) ? 2 : 3;
            return i;
        }

        try
        {
            var info = stackalloc byte[48];
            nuint address = 0;
            while (VirtualQueryEx(process, address, info, 48) == 48)
            {
                var regionBase = *(long*)info;
                var size = *(long*)(info + 24);
                if (size <= 0) break;
                address = (nuint)(regionBase + size);
                uint state = *(uint*)(info + 32), protect = *(uint*)(info + 36), type = *(uint*)(info + 40);
                if (state != 0x1000 || (protect & 0x101) != 0 || protect == 0) continue; // committed, not NOACCESS/GUARD
                if (type == 0x1000000 && !a.Flag("images")) continue;
                total += size;
                if (cut.Length == 0) SearchRegion(regionBase, size);
            }

            if (Win32.GetProcessTimes(process, out _, out var exit, out _, out _) && exit != 0)
                cut = $"INCOMPLETE: the process ended at {Format.Time(DateTime.FromFileTimeUtc(exit))}, during the search" + (cut.Length > 0 ? ", which was " + cut : "");
        }
        finally
        {
            Win32.CloseHandle(process);
        }

        ctx.Out.WriteLine($"{p.Name} ({p.Pid}): searched {Format.Bytes(searched)} of {Format.Bytes(total)} committed {(a.Flag("images") ? "memory" : "private and mapped memory (EXE/DLL images left out: --images)")}" +
                          (cut.Length > 0 ? $"; {cut}: NOT all of it was searched" : "") + (unreadable > 0 ? $"; {Format.Bytes(unreadable)} could not be read" : "") +
                          (passedOver > 0 ? $"; {passedOver} text{(passedOver == 1 ? " was" : "s were")} NOT searched to the end: the pattern takes too long on {(passedOver == 1 ? "it" : "them")}" : "") +
                          (times == 0 ? "; no text matches" : $"; {times} match{(times == 1 ? "" : "es")} in {found.Count} distinct text{(found.Count == 1 ? "" : "s")}{(notListed > 0 ? $" (and {notListed} in others, which were too many to keep)" : "")}"));
        var top = a.GetInt("top", 30);
        if (found.Count == 0) return 1;
        var t = new Table(">COUNT", "ADDRESS", "KIND", "TEXT");
        foreach (var (text, f) in found.OrderByDescending(kv => kv.Value.count).ThenBy(kv => kv.Value.address).Take(top)) t.Add(f.count, $"0x{f.address:X}", f.kind, Format.Clip(text.shown.ReplaceLineEndings(" "), 200));
        ctx.Out.Write(t.ToString());
        if (found.Count > top) ctx.Out.WriteLine($"… {found.Count - top} more distinct texts (--top, or a narrower pattern)");
        return 0;
    }

    // ------------------------------------------------------------------ what agentprobe has paused

    // A thread stays suspended when the program that suspended it is gone, and no finally runs when agentprobe ends
    // with Environment.Exit (the share window closed, `end`, an update). So whatever is paused here is written down
    // first, and ResumeAllPaused lets all of it go on.
    private static readonly object PausedGate = new();
    private static readonly Dictionary<nint, List<nint>> PausedProcesses = []; // handles with PROCESS_SUSPEND_RESUME, and how each was paused (see PauseThreads)
    private static readonly Dictionary<nint, nint> PausedThreads = [];   // the same for handles with THREAD_SUSPEND_RESUME
    private static readonly Dictionary<int, long> Stopped = [];         // processes stopped here as a whole: long.MaxValue while it lasts, then when it ended
    private static Dictionary<int, uint>? _dumpBefore;          // a dump is being written: its threads' suspend counts before dbghelp stopped them
    private static int _dumpPid;
    private static bool _ending, _exitHooked;

    /// <summary>
    /// Lets everything go on that agentprobe has paused in other programs (a .NET process while `stacks` reads it, a
    /// thread whose stack is walked). For the end of a session: a command still at work then fails or reads a program
    /// that runs. With <paramref name="ending"/>, for the end of agentprobe itself, nothing is paused from then on, and
    /// a process whose dump is being written goes on too; without it that dump is left to finish, which ends its pause.
    /// </summary>
    public static void ResumeAllPaused(bool ending = false)
    {
        lock (PausedGate)
        {
            _ending |= ending;
            foreach (var (thread, change) in PausedThreads) LetThreadGo(thread, change);
            foreach (var (process, changes) in PausedProcesses) LetProcessGo(process, changes);
            PausedThreads.Clear();
            PausedProcesses.Clear();
            foreach (var pid in Stopped.Where(s => s.Value == long.MaxValue && (ending || _dumpBefore == null || s.Key != _dumpPid)).Select(s => s.Key).ToList()) Stopped[pid] = Environment.TickCount64;
        }

        if (!ending) return;

        // A dump in the middle: dbghelp stopped every thread of the process and starts them when it is done. A small
        // dump is done in a moment; one that is not gets its threads back here, each as often as dbghelp stopped it
        // (a thread that `freeze` or the program itself suspended before stays that way).
        for (var i = 0; i < 10 && Volatile.Read(ref _dumpBefore) != null; i++) Thread.Sleep(50);
        Dictionary<int, uint>? before;
        int dumped;
        lock (PausedGate) (before, dumped) = (_dumpBefore, _dumpPid);
        if (before == null) return;
        foreach (var (tid, now) in SuspendCounts(dumped))
        {
            var thread = OpenThread(0x0002, 0, (uint)tid); // SUSPEND_RESUME
            if (thread == 0) continue;
            for (var extra = (long)now - before.GetValueOrDefault(tid); extra > 0; extra--) ResumeThread(thread);
            Win32.CloseHandle(thread);
        }
    }

    /// <summary>A handle for <see cref="PauseProcess"/>, or 0.</summary>
    internal static nint OpenToPause(int pid)
    {
        var h = Win32.OpenProcess(PROCESS_SUSPEND_RESUME | 0x0400, false, pid); // and PROCESS_QUERY_INFORMATION, to go through its threads
        return h != 0 ? h : Win32.OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
    }

    /// <summary>Pauses a whole process (a handle of <see cref="OpenToPause"/>). False when Windows refused, or agentprobe is ending.</summary>
    internal static bool PauseProcess(nint process, int pid)
    {
        lock (PausedGate)
        {
            if (_ending) return false;
            var changes = PauseThreads(process);
            if (changes.Count == 0 && NtSuspendProcess(process) < 0) return false;
            PausedProcesses[process] = changes;
            Stopped[pid] = long.MaxValue;
            HookExit();
            return true;
        }
    }

    /// <summary>Has agentprobe itself stopped this whole process, now or within the last two seconds (it may not have caught up yet)?</summary>
    internal static bool StoppedHere(int pid)
    {
        lock (PausedGate) return Stopped.TryGetValue(pid, out var until) && (until == long.MaxValue || Environment.TickCount64 - until < 2000);
    }

    /// <summary>
    /// Stops every thread of a process, each by <see cref="StateChange"/>, until a pass finds no new one. Windows 11 can
    /// stop a process as a whole in that way too, but then it no longer calls its window hung that is, and everything
    /// that looks meanwhile is told that it answers. Empty when it cannot be done for all of them: then none is stopped.
    /// </summary>
    private static List<nint> PauseThreads(nint process)
    {
        List<nint> changes = [];
        var stopped = new HashSet<uint>();
        for (var found = true; found;)
        {
            found = false;
            nint thread = 0;
            while (true)
            {
                var status = NtGetNextThread(process, thread, 0x0002 | 0x0020 | 0x0800, 0, 0, out var next); // SUSPEND_RESUME | SET_INFORMATION | QUERY_LIMITED_INFORMATION
                if (thread != 0) Win32.CloseHandle(thread);
                if (status == unchecked((int)0x8000001A)) break; // no more of them
                var change = (nint)0;
                if (status >= 0)
                {
                    thread = next;
                    if (!stopped.Add(GetThreadId(next))) continue;
                    change = StateChange(next);
                    if (change == 0 && HasEnded(next)) continue;
                }

                if (change == 0)
                {
                    if (status >= 0) Win32.CloseHandle(next);
                    foreach (var made in changes) Win32.CloseHandle(made);
                    return [];
                }

                changes.Add(change);
                found = true;
            }
        }

        return changes;
    }

    private static unsafe bool HasEnded(nint thread)
    {
        var ended = 0u;
        return NtQueryInformationThread(thread, 20, &ended, 4, out _) >= 0 && ended != 0; // ThreadIsTerminated
    }

    /// <summary>
    /// Stops a thread in the way Windows 11 has for it: it goes on by itself when the handle returned here is closed,
    /// and Windows closes it also when agentprobe is killed in the middle. 0 on an older Windows, or when it is
    /// refused: then the old way is left, where a thread stays stopped if that happens.
    /// </summary>
    private static nint StateChange(nint thread)
    {
        nint change = 0;
        try
        {
            if (NtCreateThreadStateChange(out change, 1, 0, thread, 0) < 0) return 0;
            if (NtChangeThreadState(change, thread, 0, 0, 0, 0) >= 0) return change; // 0: suspend
        }
        catch (EntryPointNotFoundException)
        {
            return 0; // before Windows 11
        }

        Win32.CloseHandle(change);
        return 0;
    }

    private static void LetThreadGo(nint thread, nint change)
    {
        if (change == 0) ResumeThread(thread);
        else Win32.CloseHandle(change);
    }

    private static void LetProcessGo(nint process, List<nint> changes)
    {
        if (changes.Count == 0) NtResumeProcess(process);
        foreach (var change in changes) Win32.CloseHandle(change);
    }

    /// <summary>Lets a process that <see cref="PauseProcess"/> paused go on, unless <see cref="ResumeAllPaused"/> already has.</summary>
    internal static void ResumeProcess(nint process, int pid)
    {
        lock (PausedGate)
        {
            if (!PausedProcesses.Remove(process, out var changes)) return;
            LetProcessGo(process, changes);
            Stopped[pid] = Environment.TickCount64;
        }
    }

    private static bool PauseThread(nint thread, bool wow)
    {
        lock (PausedGate)
        {
            if (_ending) return false;
            var change = StateChange(thread);
            if (change == 0 && (wow ? Wow64SuspendThread(thread) : SuspendThread(thread)) == uint.MaxValue) return false;
            PausedThreads[thread] = change;
            HookExit();
            return true;
        }
    }

    private static void ResumePausedThread(nint thread)
    {
        lock (PausedGate)
            if (PausedThreads.Remove(thread, out var change)) LetThreadGo(thread, change);
    }

    /// <summary>
    /// MiniDumpWriteDump, which stops every thread of the process while it writes, with that written down for
    /// <see cref="ResumeAllPaused"/>. False with ERROR_OPERATION_ABORTED when agentprobe is ending.
    /// </summary>
    internal static bool WriteDump(nint process, int pid, nint file, uint type, out int error)
    {
        lock (DbgHelpLock) // dbghelp is single-threaded; `stacks` uses it too
        {
            var before = SuspendCounts(pid);
            lock (PausedGate)
            {
                if (_ending)
                {
                    error = 995; // ERROR_OPERATION_ABORTED
                    return false;
                }

                (_dumpPid, _dumpBefore) = (pid, before);
                Stopped[pid] = long.MaxValue;
                HookExit();
            }

            try
            {
                var ok = Win32.MiniDumpWriteDump(process, pid, file, type, 0, 0, 0);
                error = Marshal.GetLastPInvokeError();
                return ok;
            }
            finally
            {
                lock (PausedGate) (_dumpBefore, Stopped[pid]) = (null, Environment.TickCount64);
            }
        }
    }

    /// <summary>Is every thread of the process suspended? False when that cannot be read.</summary>
    internal static bool AllSuspended(int pid) => SuspendCounts(pid) is { Count: > 0 } counts && counts.Values.All(c => c > 0);

    /// <summary>How often each thread of a process is suspended now (0: it runs).</summary>
    private static unsafe Dictionary<int, uint> SuspendCounts(int pid)
    {
        var counts = new Dictionary<int, uint>();
        foreach (var t in ProcessSnapshot.Take(true).FirstOrDefault(x => x.Pid == pid)?.ThreadList ?? [])
        {
            var thread = OpenThread(0x0800, 0, (uint)t.Tid); // QUERY_LIMITED_INFORMATION
            if (thread == 0) continue;
            uint count = 0;
            if (NtQueryInformationThread(thread, 35, &count, 4, out _) >= 0) counts[t.Tid] = count; // ThreadSuspendCount
            Win32.CloseHandle(thread);
        }

        return counts;
    }

    /// <summary>Environment.Exit runs this where it runs no finally.</summary>
    private static void HookExit()
    {
        if (_exitHooked) return;
        _exitHooked = true;
        AppDomain.CurrentDomain.ProcessExit += (_, _) => ResumeAllPaused(ending: true);
    }

    [LibraryImport("ntdll.dll")]
    private static unsafe partial int NtQueryInformationThread(nint thread, int infoClass, void* buffer, uint length, out uint returnLength);

    private const uint PROCESS_SUSPEND_RESUME = 0x0800;

    [LibraryImport("ntdll.dll")]
    private static partial int NtCreateThreadStateChange(out nint change, uint access, nint attributes, nint thread, ulong reserved);

    [LibraryImport("ntdll.dll")]
    private static partial int NtChangeThreadState(nint change, nint thread, int action, nint information, nuint length, ulong reserved);

    [LibraryImport("ntdll.dll")]
    private static partial int NtSuspendProcess(nint process);

    [LibraryImport("ntdll.dll")]
    private static partial int NtResumeProcess(nint process);

    [LibraryImport("kernel32.dll")]
    private static partial nint OpenThread(uint access, int inherit, uint tid);

    [LibraryImport("kernel32.dll")]
    private static partial uint SuspendThread(nint thread);

    [LibraryImport("kernel32.dll")]
    private static partial uint ResumeThread(nint thread);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool GetThreadContext(nint thread, byte* context);

    [LibraryImport("kernel32.dll")]
    private static unsafe partial nuint VirtualQueryEx(nint process, nuint address, byte* info, nuint length);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool ReadProcessMemory(nint process, nint address, void* buffer, nuint size, out nuint read);

    [LibraryImport("dbghelp.dll")]
    private static partial uint SymSetOptions(uint options);

    [LibraryImport("dbghelp.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SymInitializeW(nint process, nint searchPath, int invadeProcess);

    [LibraryImport("dbghelp.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SymCleanup(nint process);

    [LibraryImport("dbghelp.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool SymFromAddrW(nint process, ulong address, out ulong displacement, byte* symbol);

    [LibraryImport("dbghelp.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool SymGetModuleInfoW64(nint process, ulong address, byte* info);

    [LibraryImport("dbghelp.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool StackWalk64(uint machine, nint process, nint thread, byte* frame, byte* context, nint readMemory, nint functionTableAccess, nint getModuleBase, nint translateAddress);
}
