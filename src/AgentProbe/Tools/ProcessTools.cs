using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>Process Explorer in text form: list, live CPU, one-process detail, threads, modules, handles.</summary>
internal static partial class ProcessTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("ps", "Processes", "Process list: memory, handles, threads, CPU time",
            """
            ps [name-or-pid] [--sort mem|ws|cpu|handles|threads|start|name|pid] [--top 25] [--all] [--tree] [--cmd] [--user]
              name filters by substring of the image name. Memory is private bytes (what leaks show up in).
              The 25 largest; all of them with a name, --all or --tree, unless --top says how many lines.
              --tree shows parent/child nesting, in the order they started (--sort does not go with it);
              --cmd adds the command line; --user adds the account.
            """, PsAsync) { Quiet = true },
        new("top", "Processes", "Who is using CPU and GPU right now (sampled) and whose memory is moving",
            """
            top [--interval 1s] [--top 15] [--gpu] [name]
              CPU% is of the whole machine (like Task Manager). Also shows memory change and I/O during the interval.
              GPU% is the process's busiest GPU engine (3D, video decode, copy...), as Task Manager's GPU column.
              --gpu sorts by GPU% and adds the video memory each process holds (dedicated on the card, shared in RAM).
            """, TopAsync) { Quiet = true },
        new("proc", "Processes", "Everything about one process on one screen",
            """
            proc <pid|name> [--modules] [--threads] [--handles] [--env [--grep REGEX]]
              Path, command line, user, integrity, elevated, UAC virtualization (writes to Program Files/HKLM
              redirected to the VirtualStore), bitness, version, memory + peaks, GPU memory, handles, GDI/USER
              objects, windows (whether they are hung) and DPI awareness, children. Flags append the matching
              detail section. --env: the process's environment variables as it has them NOW (not as a new process
              would get them: an app started by a service, a launcher or a script can see another PATH). For a
              32-bit process they are the ones its own code sees (ProgramFiles is the x86 folder).
            """, ProcAsync) { Quiet = true },
        new("threads", "Processes", "Threads of a process with CPU use, state and start module (find the busy or stuck thread)",
            """
            threads <pid|name> [--interval 1s] [--top 20] [--grep REGEX] [--by-name]
              CPU% per thread over the interval, plus state/wait reason, when the thread was created, its name and
              the module it started in. A hung UI with ~0% CPU everywhere is a deadlock or blocking wait; one
              thread at 100/cores % is a busy loop. Follow up with `stacks` or `dump`.
              NAME is the thread's description: what .NET (Core) sets from Thread.Name and what native code sets
              with SetThreadDescription ("Stylus Input", ".NET Server GC"). A .NET Framework Thread.Name is not
              visible to other processes and stays empty here.
              --grep keeps the threads whose NAME or START matches (all of them, not only the top ones): "is the
              worker thread there, and since when?". --by-name counts the threads per name, for a process with
              hundreds of them.
            """, ThreadsAsync) { Quiet = true },
        new("modules", "Processes", "DLLs loaded in a process (spot the wrong version or an unexpected path)",
            """
            modules <pid|name> [--grep REGEX] [--all]
            modules <pid|name> --diff <other pid|name> [--grep REGEX]
              Windows system DLLs are summarized unless --all or --grep is given. Shows version and full path.
              --diff: what the two processes do not have in common: the DLLs only one of them has loaded, and
              those of one name that are another file (another folder or version) in each. For "it breaks in
              this process and not in that one": two copies of one program (the person's and the one under
              test, an elevated and an ordinary one), or the same build before and after it went wrong. A DLL
              from another product's folder in one of them only is the lead: an overlay, a hook, a plug-in.
            """, ModulesAsync) { Quiet = true },
        new("handles", "Processes", "Open handles of a process by type, and what they refer to (which kind is leaking, and which file/key/object)",
            """
            handles <pid|name> [--interval 10s] [--top N]
            handles <pid|name> --names [--interval 10s] [--type File,Key] [--grep REGEX] [--top 30]
            handles <pid|name> --gdi [--interval 10s]
              Counts per object type (all types, or the --top N largest). With --interval, samples twice and
              shows what grew.
              --names: what the handles refer to, grouped by name with a count: file paths, registry keys, named
              events/mutexes/sections (Local\X, Global\X; a mutex is of type Mutant), pipes (\\.\pipe\X), sockets, and the process or thread
              a Process/Thread handle points at ("MyChild.exe, ended  x400" is a leak of handles to child processes
              that have ended). With --interval: which names grew. --type keeps those object types, --grep
              filters the names. Handles whose name could not be read are counted, never dropped.
              --gdi: the GDI objects (which are not handles in this table) by kind: Bitmap, Font, DC, Brush, Pen,
              Region... A process can have 10,000; `watch` tells THAT they grow, this tells WHICH kind: Bitmap
              = images/icons not disposed, DC = GetDC without ReleaseDC, Font = Font objects not disposed.
            """, HandlesAsync) { Quiet = true },
    ];

    /// <summary>
    /// A program's name without its .exe. Null when nothing is left of it: a script whose variable was empty sends ""
    /// or ".exe", which every process matches (and `kill --name` would have ended each of them).
    /// </summary>
    public static string? BareName(string spec)
    {
        spec = spec.Trim();
        var bare = spec.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? spec[..^4].TrimEnd() : spec;
        return bare.Length > 0 ? bare : null;
    }

    /// <summary><see cref="BareName"/> of a name given to a command, which is refused when it names nothing.</summary>
    public static string NeedName(string spec) => BareName(spec) ?? throw new UsageException($"'{spec}' names no program (an empty variable?), and every process would match it. Nothing was done.");

    /// <summary>The processes whose program file has exactly this name (with or without .exe): none for an empty one.</summary>
    public static List<ProcessEntry> Named(List<ProcessEntry> all, string spec) => Exactly(all, p => p.Name, spec);

    private static List<T> Exactly<T>(IEnumerable<T> all, Func<T, string> name, string spec) => BareName(spec) is not { } bare ? []
        : all.Where(x => name(x).Equals(spec.Trim(), StringComparison.OrdinalIgnoreCase) || name(x).Equals(bare + ".exe", StringComparison.OrdinalIgnoreCase)).ToList();

    /// <summary>What has that name, or, when nothing has, what has it as a part of its name. Nothing for an empty name.</summary>
    public static List<T> ByName<T>(IReadOnlyCollection<T> all, Func<T, string> name, string spec)
        => BareName(spec) is not { } bare ? [] : Exactly(all, name, spec) is { Count: > 0 } exact ? exact : all.Where(x => name(x).Contains(bare, StringComparison.OrdinalIgnoreCase)).ToList();

    /// <summary>Resolves "1234" or "name" / "name.exe" to snapshot entries (several when the name matches more than one).</summary>
    public static List<ProcessEntry> Find(List<ProcessEntry> all, string spec)
        => int.TryParse(spec, out var pid) ? all.Where(p => p.Pid == pid).ToList() : ByName(all, p => p.Name, spec);

    /// <summary>Why OpenProcess failed: the process is gone, or it is protected / belongs to someone else. Never guess "access denied" for a process that exited.</summary>
    public static string WhyNotOpen(string tool, string name, int pid)
        => ProcessSnapshot.Take().Any(p => p.Pid == pid)
            ? $"{tool}: cannot open {name} ({pid}): access denied{(Environment.IsPrivilegedProcess ? " (protected process)" : "; run agentprobe elevated on the target")}."
            : $"{tool}: {name} ({pid}) has exited.";

    private static ProcessEntry? Single(ToolContext ctx, string tool, string[] positionals, bool threads = false)
    {
        if (positionals.Length == 0)
        {
            ctx.Fail($"{tool}: which process? Give a pid or a name.");
            return null;
        }

        var matches = Find(ProcessSnapshot.Take(threads), positionals[0]);
        if (matches.Count == 0)
        {
            ctx.Fail($"{tool}: no process matches '{positionals[0]}'.");
            return null;
        }

        if (matches.Count > 1)
        {
            var pick = matches.OrderByDescending(p => p.PrivateBytes).First();
            ctx.Out.WriteLine($"[{matches.Count} processes match; showing the largest, pid {pick.Pid}. Others: {string.Join(", ", matches.Where(m => m != pick).Take(12).Select(m => m.Pid))}]");
            return pick;
        }

        return matches[0];
    }

    private static string Age(ProcessEntry p) => p.StartTimeUtc is { } s ? Format.Duration(DateTime.UtcNow - s) : "-";

    private static string Cpu(long ticks) => Format.Duration(TimeSpan.FromTicks(ticks));

    // ------------------------------------------------------------------ ps

    private static Task<int> PsAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "all", "tree", "cmd", "user");
        var tree = a.Flag("tree");
        var sort = (a.Get("sort") ?? "mem").ToLowerInvariant();
        if (sort is not ("mem" or "priv" or "ws" or "cpu" or "handles" or "hnd" or "threads" or "thr" or "start" or "age" or "name" or "pid"))
            return Task.FromResult(ctx.Fail($"ps: --sort wants mem, ws, cpu, handles, threads, start, name or pid; '{a.Get("sort")}' is not one. Nothing was listed."));
        if (tree && a.Has("sort")) return Task.FromResult(ctx.Fail("ps: --sort does not go with --tree, which lists each process under its parent in the order they started. Nothing was listed."));

        // --top when it is given, with a name and with --tree too; without it 25, and all of them for a name, --all or --tree.
        var top = a.Has("top") ? Top(a, 25) : a.Flag("all") || tree || a.Positionals.Count > 0 ? int.MaxValue : 25;
        var all = ProcessSnapshot.Take();
        var list = a.Positionals.Count > 0 ? Find(all, a.Positionals[0]) : all;
        if (a.Get("name") is { } n) list = Find(list, n);
        if (list.Count == 0) return Task.FromResult(ctx.Fail("ps: no matching process."));

        ctx.Out.WriteLine($"{all.Count} processes, {all.Sum(p => p.Threads)} threads, {all.Sum(p => (long)p.Handles)} handles" +
                          (list.Count != all.Count ? $"; {list.Count} match" : ""));

        var wantCmd = a.Flag("cmd");
        var wantUser = a.Flag("user");
        var headers = new List<string> { ">PID", ">PPID", "NAME", ">PRIV(M)", ">WS(M)", ">HND", ">THR", ">CPU", ">AGE" };
        if (wantUser) headers.Add("USER");
        if (wantCmd) headers.Add("COMMAND LINE");
        var t = new Table([.. headers]);

        void AddRow(ProcessEntry p, string indent)
        {
            var cells = new List<object?> { p.Pid, p.ParentPid, indent + p.Name, Format.Mb(p.PrivateBytes), Format.Mb(p.WorkingSet), p.Handles, p.Threads, Cpu(p.CpuTime), Age(p) };
            if (wantUser || wantCmd)
            {
                var h = ProcessDetails.Open(p.Pid);
                if (wantUser) cells.Add(h != 0 ? ProcessDetails.TokenInfo(h).user ?? "?" : "?");
                if (wantCmd) cells.Add(h != 0 && ProcessDetails.CommandLine(h) is { } line ? Format.Clip(line, 160) : "?"); // not readable is not "none"
                if (h != 0) Win32.CloseHandle(h);
            }

            t.Add([.. cells]);
        }

        var rows = new List<(ProcessEntry p, string indent)>();
        if (tree)
        {
            var byParent = list.ToLookup(p => p.ParentPid);
            var pids = list.Select(p => p.Pid).ToHashSet();
            var printed = new HashSet<int>();
            void Walk(ProcessEntry p, int depth)
            {
                if (!printed.Add(p.Pid)) return;
                rows.Add((p, new string(' ', Math.Min(depth, 12) * 2))); // deeper ones stay at that indent: PPID has the parent
                foreach (var c in byParent[p.Pid].Where(c => c.Pid != p.Pid && c.CreateTime >= p.CreateTime).OrderBy(c => c.CreateTime)) Walk(c, depth + 1);
            }

            // Roots: parent no longer exists (or pid was reused by a younger process).
            foreach (var root in list.Where(p => !pids.Contains(p.ParentPid) || p.ParentPid == p.Pid || all.First(x => x.Pid == p.ParentPid).CreateTime > p.CreateTime).OrderBy(p => p.CreateTime))
                Walk(root, 0);
        }
        else
        {
            IEnumerable<ProcessEntry> sorted = sort switch
            {
                "ws" => list.OrderByDescending(p => p.WorkingSet),
                "cpu" => list.OrderByDescending(p => p.CpuTime),
                "handles" or "hnd" => list.OrderByDescending(p => p.Handles),
                "threads" or "thr" => list.OrderByDescending(p => p.Threads),
                "start" or "age" => list.OrderByDescending(p => p.CreateTime),
                "name" => list.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase),
                "pid" => list.OrderBy(p => p.Pid),
                _ => list.OrderByDescending(p => p.PrivateBytes),
            };
            rows.AddRange(sorted.Select(p => (p, "")));
        }

        foreach (var (p, indent) in rows.Take(top)) AddRow(p, indent);
        ctx.Out.Write(t.ToString());
        if (rows.Count > top)
            ctx.Out.WriteLine($"… {rows.Count - top} more{(tree ? ", further down the tree" : "")} ({(a.Has("top") ? "raise --top" : "--all") + ", or filter by name"})");
        return Task.FromResult(0);
    }

    /// <summary>--top as a number of lines: one below 1 is refused, not taken for "none" or "all".</summary>
    private static int Top(ArgParser a, int fallback)
    {
        var top = a.GetInt("top", fallback);
        return top >= 1 ? top : throw new UsageException($"--top wants a number from 1; '{a.Get("top")}' is not one. Nothing was done.");
    }

    // ------------------------------------------------------------------ top

    private static async Task<int> TopAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "gpu");
        var most = Top(a, 15);
        var interval = a.GetDuration("interval") ?? TimeSpan.FromSeconds(1);
        if (interval < TimeSpan.FromMilliseconds(200)) interval = TimeSpan.FromMilliseconds(200);

        using var gpu = GpuCounters.Open(out var gpuProblem);
        var before = ProcessSnapshot.Take().ToDictionary(p => (p.Pid, p.CreateTime));
        Win32.GetSystemTimes(out var idle0, out var kernel0, out var user0);
        var sw = Stopwatch.StartNew();
        await Task.Delay(interval, ctx.Ct);
        gpu?.Collect();
        var after = ProcessSnapshot.Take();
        Win32.GetSystemTimes(out var idle1, out var kernel1, out var user1);
        var elapsed = sw.Elapsed;
        var engines = gpu?.Engines() ?? [];
        var video = a.Flag("gpu") ? gpu?.Memory() ?? [] : [];
        var adapters = a.Flag("gpu") ? gpu?.Adapters() ?? [] : [];
        var cards = a.Flag("gpu") && adapters.Count > 0 ? DisplayInfo.GraphicsAdapters() : [];

        var cores = Environment.ProcessorCount;
        var capacity = elapsed.Ticks * (double)cores;
        var total = (kernel1 - kernel0) + (user1 - user0);
        var busy = total > 0 ? 100.0 * (total - (idle1 - idle0)) / total : 0;
        var mem = default(MEMORYSTATUSEX);
        mem.dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>();
        Win32.GlobalMemoryStatusEx(ref mem);
        ctx.Out.WriteLine($"cpu {Format.Pct(busy)}% of {cores} cores   ram {mem.dwMemoryLoad}% used ({Format.Bytes((long)(mem.ullTotalPhys - mem.ullAvailPhys))} of {Format.Bytes((long)mem.ullTotalPhys)})   sampled {Format.Duration(elapsed)}");

        // What each card really holds, all processes together: the per-process figures below can add up to far more.
        foreach (var (luid, use) in adapters.Where(x => x.Value.dedicated > 0 || (cards.ContainsKey(x.Key) && x.Value.shared > 0)))
        {
            var card = cards.GetValueOrDefault(luid);
            ctx.Out.WriteLine($"gpu {(card.name is { Length: > 0 } n ? n : luid)}: dedicated {Format.Bytes(use.dedicated)}{(card.vram > 0 ? $" of {Format.Bytes(card.vram)} VRAM" : "")} in use, shared {Format.Bytes(use.shared)} (all processes)");
        }

        var rows = new List<(ProcessEntry p, double cpu, long dPriv, long io)>();
        var anyInflated = false;
        bool Asked(ProcessEntry p) => p.Pid != 0 && (a.Positionals.Count == 0 || p.Name.Contains(a.Positionals[0].Replace(".exe", ""), StringComparison.OrdinalIgnoreCase) || p.Pid.ToString() == a.Positionals[0]);
        var attributed = 0.0;
        foreach (var p in after)
        {
            if (p.Pid == 0) continue;
            before.TryGetValue((p.Pid, p.CreateTime), out var b); // null: started during the sample, and all it did was done in it
            var cpu = 100.0 * (p.CpuTime - (b?.CpuTime ?? 0)) / capacity;
            attributed += cpu;
            if (!Asked(p)) continue;
            rows.Add((p, cpu, p.PrivateBytes - (b?.PrivateBytes ?? 0), p.ReadBytes + p.WriteBytes - ((b?.ReadBytes ?? 0) + (b?.WriteBytes ?? 0))));
        }

        if (rows.Count == 0 && a.Positionals.Count > 0) return ctx.Fail($"top: no process matches '{a.Positionals[0]}'.");

        string Gpu(int pid) => engines.TryGetValue(pid, out var e) && e.percent >= 0.05 ? Format.Pct(e.percent) + (a.Flag("gpu") ? " " + e.engine : "") : "";
        var t = a.Flag("gpu")
            ? new Table(">PID", "NAME", ">CPU%", ">GPU%", ">DEDICATED", ">SHARED", ">PRIV(M)", ">HND", ">THR")
            : new Table(">PID", "NAME", ">CPU%", ">GPU%", ">PRIV(M)", ">ΔPRIV", ">IO", ">HND", ">THR");
        var order = a.Flag("gpu")
            ? rows.OrderByDescending(r => engines.GetValueOrDefault(r.p.Pid).percent).ThenByDescending(r => video.GetValueOrDefault(r.p.Pid).dedicated + video.GetValueOrDefault(r.p.Pid).shared)
            : rows.OrderByDescending(r => r.cpu).ThenByDescending(r => r.p.PrivateBytes);
        var listed = order.Take(most).ToList();
        foreach (var (p, cpu, dPriv, io) in listed)
        {
            if (a.Flag("gpu"))
            {
                var v = video.GetValueOrDefault(p.Pid);
                var inflated = v.dedicated > 0 && gpu != null && GpuCounters.Inflated(gpu.OnCard(p.Pid).dedicated, gpu.LuidOf(p.Pid), adapters, cards) != null;
                anyInflated |= inflated;
                t.Add(p.Pid, p.Name, Format.Pct(cpu), Gpu(p.Pid), v.dedicated > 0 ? Format.Bytes(v.dedicated) + (inflated ? "!" : "") : "", v.shared > 0 ? Format.Bytes(v.shared) : "", Format.Mb(p.PrivateBytes), p.Handles, p.Threads);
            }
            else
            {
                t.Add(p.Pid, p.Name, Format.Pct(cpu), Gpu(p.Pid), Format.Mb(p.PrivateBytes), dPriv == 0 ? "" : Format.SignedBytes(dPriv), io == 0 ? "" : Format.Bytes(io), p.Handles, p.Threads);
            }
        }

        ctx.Out.Write(t.ToString());
        if (rows.Count > most)
        {
            var rest = order.Skip(most).ToList();
            ctx.Out.WriteLine($"… {rest.Count} more{(a.Positionals.Count > 0 ? " that match" : "")}, {Format.Pct(rest.Sum(r => r.cpu))}% CPU together (--top)");
        }

        static string Some(IEnumerable<ProcessEntry> list) => list.ToList() is var all && all.Count > 6 ? $"{string.Join(", ", all.Take(6).Select(p => $"{p.Name}({p.Pid})"))} and {all.Count - 6} more" : string.Join(", ", all.Select(p => $"{p.Name}({p.Pid})"));
        var born = listed.Where(r => !before.ContainsKey((r.p.Pid, r.p.CreateTime))).Select(r => r.p).ToList();
        if (born.Count > 0) ctx.Out.WriteLine($"started during the sample, so all they did is counted: {Some(born)}");

        // What ended meanwhile is in no row, and neither is the time Windows spends on interrupts.
        var ended = before.Values.Where(p => Asked(p) && !after.Any(x => x.Pid == p.Pid && x.CreateTime == p.CreateTime)).ToList();
        if (a.Positionals.Count > 0 ? ended.Count > 0 : busy - attributed >= 3)
            ctx.Out.WriteLine($"in no row: {(a.Positionals.Count > 0 ? "" : $"{Format.Pct(busy - attributed)}% CPU, of processes that ended during the sample and of interrupts{(ended.Count > 0 ? "; " : "")}")}{(ended.Count > 0 ? "ended during the sample: " + Some(ended) : "")}");
        if (anyInflated)
            ctx.Out.WriteLine("! = more than the whole card holds: the per-process counter also counts textures the process opened that another process made (the desktop composer, for one, opens every window's); it is not memory the process holds. The gpu line above is what the card holds.");
        if (gpu == null) ctx.Out.WriteLine($"GPU% empty: {gpuProblem}");
        return 0;
    }

    // ------------------------------------------------------------------ proc

    private static Task<int> ProcAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "modules", "threads", "handles", "env");
        if (a.Flag("env")) return Task.FromResult(EnvOf(ctx, a));
        if (a.Has("grep")) return Task.FromResult(ctx.Fail("proc: --grep goes with --env (modules, threads and handles --names have a --grep of their own). Nothing was read."));
        var all = ProcessSnapshot.Take(true);
        var p = Single(ctx, "proc", [.. a.Positionals], true);
        if (p == null) return Task.FromResult(2);
        p = all.FirstOrDefault(x => x.Pid == p.Pid) ?? p;

        var o = ctx.Out;
        var parent = all.FirstOrDefault(x => x.Pid == p.ParentPid && x.CreateTime <= p.CreateTime);
        var h = ProcessDetails.Open(p.Pid);
        var arch = h != 0 ? ProcessDetails.Architecture(h) : null;
        o.WriteLine($"{p.Name} (pid {p.Pid})  {arch ?? "?"}  running {Age(p)}  parent {(parent != null ? $"{parent.Name}({parent.Pid})" : $"{p.ParentPid} (exited)")}  session {p.SessionId}");
        if (h == 0)
        {
            o.WriteLine("  (access denied to this process: path, command line and user are unavailable" + (Environment.IsPrivilegedProcess ? "" : "; run agentprobe elevated on the target for more") + ")");
        }
        else
        {
            var path = Win32.GetProcessImagePath(h);
            o.WriteLine($"  path     {path}");
            o.WriteLine($"  cmdline  {(ProcessDetails.CommandLine(h) is { } line ? Format.Clip(line, 600) : "(not readable)")}");
            var (user, integrity, elevated) = ProcessDetails.TokenInfo(h);
            var virtualized = ProcessDetails.Virtualized(h);
            if (user == null && integrity == null)
                o.WriteLine("  user     not readable: Windows did not let agentprobe ask (the program runs with higher rights, as another user, or protects itself)" + (Environment.IsPrivilegedProcess ? "" : "; stacks, modules and vmmap of it need an elevated agentprobe too"));
            else o.WriteLine($"  user     {user ?? "?"}  integrity {integrity ?? "?"}  elevated {(elevated == true ? "yes" : elevated == false ? "no" : "?")}  " +
                        (virtualized == true ? "UAC virtualization ON: its writes to Program Files and HKLM go to the user's VirtualStore" : $"virtualized {(virtualized == false ? "no" : "?")}"));
            if (path != null)
            {
                try
                {
                    var vi = FileVersionInfo.GetVersionInfo(path);
                    if (FileVersions.WithText(vi) is { Length: > 0 } version) o.WriteLine($"  version  {version}  \"{Format.Clip(vi.FileDescription, 60)}\"  {Format.Clip(vi.CompanyName, 40)}");
                }
                catch (FileNotFoundException)
                {
                    // image deleted while running
                }
            }
        }

        o.WriteLine($"  memory   private {Format.Bytes(p.PrivateBytes)} (peak {Format.Bytes(p.PeakPrivateBytes)})  working set {Format.Bytes(p.WorkingSet)} (peak {Format.Bytes(p.PeakWorkingSet)})");
        o.WriteLine($"  pools    paged {Format.Bytes(p.PagedPool)}  nonpaged {Format.Bytes(p.NonPagedPool)}  page faults {p.PageFaults}  hard faults {p.HardFaults}");
        o.WriteLine($"  cpu      {Cpu(p.CpuTime)} total (user {Cpu(p.UserTime)}, kernel {Cpu(p.KernelTime)})  threads {p.Threads}");
        var gui = h != 0 ? ProcessDetails.GuiObjects(h) : (0u, 0u);
        var warn = new List<string>();
        if (p.Handles > 20000) warn.Add("handle count is very high (leak?)");
        if (gui.Item1 > 8000) warn.Add("GDI objects near the 10,000 per-process limit");
        if (gui.Item2 > 8000) warn.Add("USER objects near the 10,000 per-process limit");
        o.WriteLine($"  handles  {p.Handles}  " + (h != 0 ? $"gdi {gui.Item1}  user {gui.Item2}" : "gdi ?  user ? (it cannot be opened)") + (warn.Count > 0 ? "   ! " + string.Join("; ", warn) : ""));
        o.WriteLine($"  io       read {Format.Bytes(p.ReadBytes)}  write {Format.Bytes(p.WriteBytes)}  other {Format.Bytes(p.OtherBytes)}");
        using (var gpu = GpuCounters.Open(out var gpuProblem, engines: false))
        {
            var v = gpu?.Memory().GetValueOrDefault(p.Pid) ?? default;
            var inflated = gpu != null && v.dedicated > 0 ? GpuCounters.Inflated(gpu.OnCard(p.Pid).dedicated, gpu.LuidOf(p.Pid), gpu.Adapters(), DisplayInfo.GraphicsAdapters()) : null;
            o.WriteLine(gpu == null ? $"  gpu      ? ({gpuProblem})" : v.dedicated + v.shared == 0 ? "  gpu      no video memory"
                : $"  gpu      dedicated {Format.Bytes(v.dedicated)}  shared {Format.Bytes(v.shared)}" + (inflated != null ? $"   ! {inflated}" : " (`top --gpu` for how busy)"));
        }

        var windows = UiTools.EnumerateWindows().Where(w => w.Pid == p.Pid && w.Visible && w.Title.Length > 0).ToList();
        if (windows.Count > 0)
        {
            o.WriteLine("  windows  " + string.Join("; ", windows.OrderByDescending(w => w.Hung).Take(6).Select(w => $"\"{Format.Clip(w.Title, 50)}\"{(w.Hung ? " NOT RESPONDING" : "")}")) + (windows.Count > 6 ? $"; +{windows.Count - 6} more" : ""));
            if (h != 0 && ProcessDetails.DpiAwareness(h) is { } dpi) o.WriteLine($"  dpi      {dpi}");
        }
        var children = all.Where(c => c.ParentPid == p.Pid && c.CreateTime >= p.CreateTime && c.Pid != p.Pid).ToList();
        if (children.Count > 0) o.WriteLine("  children " + string.Join(", ", children.Take(15).Select(c => $"{c.Name}({c.Pid})")) + (children.Count > 15 ? $", +{children.Count - 15} more" : ""));
        if (h != 0) Win32.CloseHandle(h);

        if (a.Flag("threads"))
        {
            o.WriteLine();
            WriteThreads(ctx, p, null, TimeSpan.Zero, 15);
        }

        if (a.Flag("modules"))
        {
            o.WriteLine();
            WriteModules(ctx, p.Pid, null, false);
        }

        if (a.Flag("handles"))
        {
            o.WriteLine();
            WriteHandles(ctx, p.Pid, null);
        }

        return Task.FromResult(0);
    }

    private static int EnvOf(ToolContext ctx, ArgParser a)
    {
        var p = Single(ctx, "proc", [.. a.Positionals]);
        if (p == null) return 2;
        System.Text.RegularExpressions.Regex? grep = null;
        try
        {
            if (a.Get("grep") is { } pattern) grep = new System.Text.RegularExpressions.Regex(pattern, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        }
        catch (ArgumentException ex)
        {
            return ctx.Fail("proc: bad --grep pattern: " + ex.Message);
        }

        var h = ProcessDetails.Open(p.Pid, vmRead: true);
        if (h == 0) return ctx.Fail(WhyNotOpen("proc --env", p.Name, p.Pid));
        List<string>? env;
        bool nativeSide;
        try
        {
            env = ProcessDetails.EnvironmentOf(h, out nativeSide);
        }
        finally
        {
            Win32.CloseHandle(h);
        }

        if (env == null) return ctx.Fail($"proc --env: the environment of {p.Name} ({p.Pid}) could not be read.");
        var shown = env.Where(e => !e.StartsWith('=')) // "=C:=C:\dir": the current folder per drive, not a variable
            .Where(e => grep == null || grep.IsMatch(e)).OrderBy(e => e, StringComparer.OrdinalIgnoreCase).ToList();

        // A 32-bit process is read from its own 32-bit side. Where that failed, what is shown is not what its code sees.
        ctx.Out.WriteLine($"{p.Name} ({p.Pid}): {env.Count(e => !e.StartsWith('='))} environment variables as the process has them now" + (grep != null ? $", {shown.Count} match" : "") +
                          (nativeSide ? " (! a 32-bit process whose own environment could not be read: this is its 64-bit side, as it was started. Its own code sees the 32-bit folders in ProgramFiles and CommonProgramFiles, x86 in PROCESSOR_ARCHITECTURE, also PROCESSOR_ARCHITEW6432, and whatever it has changed since)" : ""));
        foreach (var e in shown) ctx.Out.WriteLine(e.Length > 2000 ? Format.Head(e, 2000) + $"… ({e.Length} characters; `--grep` it more narrowly)" : e);
        return 0;
    }

    // ------------------------------------------------------------------ threads

    private static async Task<int> ThreadsAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "by-name");
        System.Text.RegularExpressions.Regex? grep = null;
        if (a.Get("grep") is { } pattern)
        {
            try
            {
                grep = new System.Text.RegularExpressions.Regex(pattern, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            }
            catch (ArgumentException ex)
            {
                return ctx.Fail("threads: bad --grep pattern: " + ex.Message);
            }
        }

        var p = Single(ctx, "threads", [.. a.Positionals], true);
        if (p == null) return 2;
        if (p.Pid == 0) return ctx.Fail("threads: process 0 is the time nothing runs, not a program: it has no threads to tell apart.");
        var interval = a.GetDuration("interval") ?? TimeSpan.FromSeconds(1);
        var sw = Stopwatch.StartNew();
        await Task.Delay(interval, ctx.Ct);
        var later = ProcessSnapshot.Take(true).FirstOrDefault(x => x.Pid == p.Pid && x.CreateTime == p.CreateTime);
        if (later == null) return ctx.Fail($"threads: {p.Name} ({p.Pid}) exited during the sample.");
        WriteThreads(ctx, later, p, sw.Elapsed, a.GetInt("top", a.Flag("by-name") ? 40 : 20), grep, a.Flag("by-name"));
        return 0;
    }

    private static unsafe void WriteThreads(ToolContext ctx, ProcessEntry now, ProcessEntry? before, TimeSpan elapsed, int top, System.Text.RegularExpressions.Regex? grep = null, bool byName = false)
    {
        var threads = now.ThreadList ?? [];
        var prev = before?.ThreadList?.ToDictionary(t => t.Tid) ?? [];
        var modules = new List<(nint baseAddr, uint size, string path)>();
        var h = ProcessDetails.Open(now.Pid, vmRead: true);
        if (h != 0)
        {
            modules = ProcessDetails.Modules(h);
            Win32.CloseHandle(h);
        }

        var cores = Environment.ProcessorCount;
        var rows = threads.Select(t =>
        {
            // A thread that was born during the interval did all of its work inside it.
            var delta = prev.TryGetValue(t.Tid, out var b) && b.CreateTime == t.CreateTime ? (t.KernelTime + t.UserTime) - (b.KernelTime + b.UserTime) : (before != null ? t.KernelTime + t.UserTime : 0);
            return (t, pct: elapsed.Ticks > 0 ? 100.0 * delta / elapsed.Ticks : 0);
        }).OrderByDescending(r => r.pct).ThenByDescending(r => r.t.KernelTime + r.t.UserTime).ToList();

        var sumPct = rows.Sum(r => r.pct);
        var waiting = threads.Count(t => t.State == 5);
        // The process's own figure: it also counts threads that came and went inside the interval, which no row can show.
        var processBusy = before != null && elapsed.Ticks > 0 ? Math.Max(sumPct, 100.0 * (now.CpuTime - before.CpuTime) / elapsed.Ticks) : 0;
        ctx.Out.WriteLine($"{now.Name} ({now.Pid}): {threads.Count} threads, {waiting} waiting" +
                          (before != null ? $", {Format.Pct(processBusy)}% of one core in use over {Format.Duration(elapsed)} ({cores} cores)" : "") +
                          (processBusy - sumPct >= Math.Max(2, processBusy / 20) ? $"; {Format.Pct(processBusy - sumPct)} of that by threads that have ended since, which are not in the table" : ""));
        if (before != null && sumPct < 1 && processBusy < 1 && UiTools.EnumerateWindows().Any(w => w.Pid == now.Pid && w.Hung))
            ctx.Out.WriteLine("! a window of this process is not responding while its threads use no CPU: blocked/deadlocked, not busy. Take a `dump`.");

        // Name and start module need a handle to each thread. With --grep or --by-name every thread is asked,
        // otherwise only the ones that are listed.
        var details = new Dictionary<int, (string start, string name, bool nameRead, bool opened)>();
        (string start, string name, bool nameRead, bool opened) Detail(int tid)
        {
            if (!details.TryGetValue(tid, out var d)) details[tid] = d = ThreadDetail(tid, modules);
            return d;
        }

        static string Created(ThreadEntry t) => t.CreateTime > 0 ? Format.Time(DateTime.FromFileTimeUtc(t.CreateTime)) : "";

        if (byName)
        {
            var groups = rows.GroupBy(r => Detail(r.t.Tid) is { nameRead: true } d ? (d.name.Length > 0 ? d.name : "(no name)") : "(name not readable)")
                .Select(g => (name: g.Key, count: g.Count(), pct: g.Sum(r => r.pct), first: g.Min(r => r.t.CreateTime), last: g.Max(r => r.t.CreateTime)))
                .Where(g => grep == null || (g.name is not ("(no name)" or "(name not readable)") && grep.IsMatch(g.name))) // the two placeholders are not names
                .OrderByDescending(g => g.count).ThenBy(g => g.name, StringComparer.Ordinal).ToList();
            if (groups.Count == 0)
            {
                ctx.Out.WriteLine("[no thread name matches]");
                return;
            }

            static string When(long fileTime) => fileTime > 0 ? Format.Time(DateTime.FromFileTimeUtc(fileTime)) : "";
            var names = new Table(">COUNT", ">CPU%", "FIRST CREATED", "LAST CREATED", "NAME");
            foreach (var g in groups.Take(top)) names.Add(g.count, before != null ? Format.Pct(g.pct) : "", When(g.first), g.count > 1 ? When(g.last) : "", g.name);
            ctx.Out.Write(names.ToString());
            if (groups.Count > top) ctx.Out.WriteLine($"… {groups.Count - top} more names, {groups.Skip(top).Sum(g => g.count)} threads (--top)");
            return;
        }

        if (grep != null)
        {
            var total = rows.Count;
            rows = rows.Where(r => Detail(r.t.Tid) is var d && (grep.IsMatch(d.name) || grep.IsMatch(d.start))).ToList();
            var unopened = details.Values.Count(d => !d.opened);
            var unnamed = details.Values.Count(d => d.opened && !d.nameRead);
            ctx.Out.WriteLine($"{rows.Count} of {total} threads match in NAME or START" +
                              (unopened > 0 ? $"; {unopened} threads could not be opened and were NOT looked at (a protected process, or run agentprobe elevated on the target)" : "") +
                              (unnamed > 0 ? $"; the names of {unnamed} threads could not be read: those are judged by START alone" : ""));
            if (rows.Count == 0) return;
        }

        var table = new Table(">TID", ">CPU%", ">CPU TIME", "STATE", ">SWITCHES", "CREATED", "NAME", "START");
        foreach (var (t, pct) in rows.Take(top))
        {
            var state = t.State == 5 ? "wait:" + ProcessSnapshot.WaitReasonName(t.WaitReason) : ProcessSnapshot.ThreadStateName(t.State);
            var d = Detail(t.Tid);
            table.Add(t.Tid, before != null ? Format.Pct(pct) : "", Cpu(t.KernelTime + t.UserTime), state, t.ContextSwitches, Created(t), d.nameRead ? Format.Clip(d.name, 48) : "?", d.start);
        }

        ctx.Out.Write(table.ToString());
        if (rows.Count > top) ctx.Out.WriteLine($"… {rows.Count - top} more threads (--top)");
        if (rows.Take(top).Any(r => !Detail(r.t.Tid).nameRead))
        {
            ctx.Out.WriteLine(_noThreadNames
                ? "NAME ?: this Windows has no thread names (they came with Windows 10 version 1607)."
                : "NAME ?: that thread's name could not be read (a protected process, or run agentprobe elevated on the target).");
        }
    }

    /// <summary>
    /// What needs a handle to the thread: "module.dll+0x1234" for its user-mode start address, and its description
    /// (the name .NET or native code gave it). <c>nameRead</c> is false when the name could not be asked for, which
    /// is not the same as a thread without a name; <c>opened</c> is false when nothing at all could be asked.
    /// </summary>
    private static bool _noThreadNames; // GetThreadDescription does not exist on this Windows

    private static unsafe (string start, string name, bool nameRead, bool opened) ThreadDetail(int tid, List<(nint baseAddr, uint size, string path)> modules)
    {
        var start = "";
        var th = OpenThread(0x0040, 0, (uint)tid); // THREAD_QUERY_INFORMATION
        if (th != 0)
        {
            nint address = 0;
            if (NtQueryInformationThread(th, 9, &address, (uint)sizeof(nint), out _) >= 0 && address != 0) // ThreadQuerySetWin32StartAddress
            {
                start = "0x" + ((long)address).ToString("X");
                foreach (var (baseAddr, size, path) in modules)
                {
                    if (address >= baseAddr && address < baseAddr + (nint)size)
                    {
                        start = $"{Path.GetFileName(path)}+0x{(long)(address - baseAddr):X}";
                        break;
                    }
                }
            }
        }
        else
        {
            th = OpenThread(0x0800, 0, (uint)tid); // THREAD_QUERY_LIMITED_INFORMATION is enough for the name
        }

        if (th == 0) return (start, "", false, false);
        try
        {
            char* description = null;
            if (_noThreadNames || GetThreadDescription(th, &description) < 0) return (start, "", false, true);
            var name = description != null ? new string(description) : "";
            if (description != null) Win32.LocalFree((nint)description);
            return (start, name, true, true);
        }
        catch (EntryPointNotFoundException)
        {
            _noThreadNames = true; // Windows older than 10 version 1607 has no thread descriptions
            return (start, "", false, true);
        }
        finally
        {
            Win32.CloseHandle(th);
        }
    }

    // ------------------------------------------------------------------ modules

    private static Task<int> ModulesAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "all");
        var p = Single(ctx, "modules", [.. a.Positionals]);
        if (p == null) return Task.FromResult(2);
        if (a.Has("diff"))
        {
            if (string.IsNullOrWhiteSpace(a.Get("diff"))) return Task.FromResult(ctx.Fail("modules: --diff needs the other process (a pid or a name)."));
            var other = Single(ctx, "modules", [a.Get("diff")!]);
            if (other == null) return Task.FromResult(2);
            if (other.Pid == p.Pid)
                return Task.FromResult(ctx.Fail($"modules: --diff names the same process ({p.Name}, pid {p.Pid}). Give the other one by its pid (`ps {Path.GetFileNameWithoutExtension(p.Name)}` lists them)."));
            return Task.FromResult(WriteModuleDiff(ctx, p, other, a.Get("grep")));
        }

        return Task.FromResult(WriteModules(ctx, p.Pid, a.Get("grep"), a.Flag("all")));
    }

    /// <summary>The DLLs of a process by full path, or null when it cannot be read (it has ended, or is protected).</summary>
    private static List<string>? ModulePaths(int pid)
    {
        var h = ProcessDetails.Open(pid, vmRead: true);
        if (h == 0) return null;
        try
        {
            var mods = ProcessDetails.Modules(h);
            return mods.Count == 0 ? null : mods.Select(m => m.path).ToList();
        }
        finally
        {
            Win32.CloseHandle(h);
        }
    }

    private static string VersionOf(string path)
    {
        try
        {
            return FileVersions.Of(path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or ArgumentException)
        {
            return "(file gone)";
        }
    }

    private static int WriteModuleDiff(ToolContext ctx, ProcessEntry first, ProcessEntry second, string? grep)
    {
        System.Text.RegularExpressions.Regex? re = null;
        if (grep != null)
        {
            try
            {
                re = new System.Text.RegularExpressions.Regex(grep, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            }
            catch (ArgumentException ex)
            {
                return ctx.Fail("modules: bad --grep pattern: " + ex.Message);
            }
        }

        var a = ModulePaths(first.Pid);
        if (a == null) return ctx.Fail(WhyNotOpen("modules", first.Name, first.Pid));
        var b = ModulePaths(second.Pid);
        if (b == null) return ctx.Fail(WhyNotOpen("modules", second.Name, second.Pid));

        var inA = new HashSet<string>(a, StringComparer.OrdinalIgnoreCase);
        var inB = new HashSet<string>(b, StringComparer.OrdinalIgnoreCase);
        bool Kept(string path) => re == null || re.IsMatch(path);
        var onlyA = inA.Where(p => !inB.Contains(p) && Kept(p)).OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList();
        var onlyB = inB.Where(p => !inA.Contains(p) && Kept(p)).OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList();

        // One name in both, from another folder in each: the same DLL as another file (another version or copy),
        // not a DLL that one of them lacks.
        var namesA = onlyA.ToLookup(Path.GetFileName, StringComparer.OrdinalIgnoreCase);
        var namesB = onlyB.ToLookup(Path.GetFileName, StringComparer.OrdinalIgnoreCase);
        var twice = namesA.Where(g => namesB.Contains(g.Key)).Select(g => g.Key!).OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList();
        var twiceSet = new HashSet<string>(twice, StringComparer.OrdinalIgnoreCase);
        onlyA.RemoveAll(p => twiceSet.Contains(Path.GetFileName(p)));
        onlyB.RemoveAll(p => twiceSet.Contains(Path.GetFileName(p)));

        var same = inA.Count(inB.Contains);
        ctx.Out.WriteLine($"{first.Name} (pid {first.Pid}) has {inA.Count} modules, {second.Name} (pid {second.Pid}) has {inB.Count}; {same} are the same files in both" +
                          (re != null ? "; below, only those that match --grep" : ""));
        void Only(ProcessEntry p, List<string> paths)
        {
            if (paths.Count == 0)
            {
                ctx.Out.WriteLine($"only in pid {p.Pid}: none");
                return;
            }

            ctx.Out.WriteLine($"only in pid {p.Pid} ({paths.Count}):");
            var t = new Table("  MODULE", "VERSION", "PATH");
            foreach (var path in paths) t.Add("  " + Path.GetFileName(path), VersionOf(path), path);
            ctx.Out.Write(t.ToString());
        }

        Only(first, onlyA);
        Only(second, onlyB);
        if (twice.Count > 0)
        {
            ctx.Out.WriteLine($"one name, another file in each ({twice.Count}):");
            foreach (var name in twice)
            {
                ctx.Out.WriteLine("  " + name);
                foreach (var path in namesA[name]) ctx.Out.WriteLine($"    pid {first.Pid}  {VersionOf(path)}  {path}");
                foreach (var path in namesB[name]) ctx.Out.WriteLine($"    pid {second.Pid}  {VersionOf(path)}  {path}");
            }
        }

        if (onlyA.Count + onlyB.Count > 0)
            ctx.Out.WriteLine("[a DLL is loaded when it is first needed: a process may only not have come to use one yet. One from another product's folder is not that: something put it in.]");
        return 0;
    }

    /// <summary>
    /// The DLLs in a process that come from neither its own folder, Windows, .NET nor a Store package: what another
    /// product put into it (an overlay, a hook, an input method, a shell extension) or a plug-in it loaded from
    /// elsewhere. Grouped by folder. Empty when there are none or the process cannot be read. What a single-file
    /// .NET app unpacks for itself (under .net in the temporary folder) is its own; anything else loaded from the
    /// temporary folder is not.
    /// </summary>
    public static List<(string Folder, List<string> Names)> ModulesFromElsewhere(int pid)
    {
        var paths = ModulePaths(pid);
        if (paths == null || paths.Count == 0) return [];
        var own = new List<string> { Environment.GetFolderPath(Environment.SpecialFolder.Windows), Path.Combine(Path.GetTempPath(), ".net") };
        if (Path.GetDirectoryName(paths[0]) is { Length: > 0 } exeFolder) own.Add(exeFolder); // the first module is the program itself
        foreach (var root in new[] { Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) })
        {
            if (root.Length == 0) continue;
            own.Add(Path.Combine(root, "dotnet"));
            own.Add(Path.Combine(root, "WindowsApps"));
        }

        // Part of Windows though not under its folder: the antimalware scan interface of Defender (in every PowerShell
        // and many .NET processes) and the text input of tablets.
        if (Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData) is { Length: > 0 } programData)
            own.Add(Path.Combine(programData, "Microsoft", "Windows Defender"));
        foreach (var common in new[] { Environment.GetFolderPath(Environment.SpecialFolder.CommonProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.CommonProgramFilesX86) })
            if (common.Length > 0) own.Add(Path.Combine(common, "microsoft shared", "ink"));

        bool Under(string path, string folder)
        {
            folder = folder.TrimEnd('\\');
            return folder.Length > 0 && path.StartsWith(folder, StringComparison.OrdinalIgnoreCase) && (path.Length == folder.Length || path[folder.Length] == '\\');
        }

        return paths.Skip(1)
            .Where(p => !own.Any(folder => Under(p, folder)))
            .GroupBy(p => Path.GetDirectoryName(p) ?? "", StringComparer.OrdinalIgnoreCase)
            .Select(g => (g.Key, g.Select(p => Path.GetFileName(p)).OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList()))
            .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static int WriteModules(ToolContext ctx, int pid, string? grep, bool all)
    {
        var h = ProcessDetails.Open(pid, vmRead: true);
        if (h == 0) return ctx.Fail(WhyNotOpen("modules", "process", pid));
        List<(nint baseAddr, uint size, string path)> mods;
        try
        {
            mods = ProcessDetails.Modules(h);
        }
        finally
        {
            Win32.CloseHandle(h);
        }

        if (mods.Count == 0) return ctx.Fail("modules: could not enumerate modules (process exiting, or protected).");
        System.Text.RegularExpressions.Regex? re = null;
        if (grep != null)
        {
            try
            {
                re = new System.Text.RegularExpressions.Regex(grep, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            }
            catch (ArgumentException ex)
            {
                return ctx.Fail("modules: bad --grep pattern: " + ex.Message);
            }
        }

        var windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var shown = new Table("MODULE", "VERSION", ">SIZE", "PATH");
        var hidden = 0;
        foreach (var (_, size, path) in mods.OrderBy(m => m.path, StringComparer.OrdinalIgnoreCase))
        {
            if (re != null && !re.IsMatch(path)) continue;
            var system = path.StartsWith(windir, StringComparison.OrdinalIgnoreCase);
            if (system && !all && re == null)
            {
                hidden++;
                continue;
            }

            shown.Add(Path.GetFileName(path), VersionOf(path), Format.Bytes(size), path);
        }

        ctx.Out.WriteLine($"{mods.Count} modules loaded in pid {pid}" + (hidden > 0 ? $"; {hidden} under {windir} hidden (--all shows them)" : ""));
        if (shown.Count > 0) ctx.Out.Write(shown.ToString());
        else if (re != null) ctx.Out.WriteLine("[no module matches]");
        return 0;
    }

    // ------------------------------------------------------------------ handles

    private static async Task<int> HandlesAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "names", "gdi");
        if (a.Flag("gdi") && new[] { "names", "type", "grep", "top" }.FirstOrDefault(a.Has) is { } stray)
            return ctx.Fail($"handles: --{stray} does not go with --gdi, which lists the GDI objects by kind (a dozen lines). Nothing was read.");
        var top = a.Has("top") ? Top(a, 30) : (int?)null; // refused before anything is waited for
        var p = Single(ctx, "handles", [.. a.Positionals]);
        if (p == null) return 2;
        if (a.Flag("gdi")) return await GdiAsync(ctx, a, p);
        if (a.Flag("names") || a.Has("type") || a.Has("grep")) return await HandleNamesAsync(ctx, a, p, top ?? 30);
        Dictionary<string, int>? before = null;
        if (a.GetDuration("interval") is { } interval)
        {
            before = HandleSnapshot.CountByType(p.Pid).GetValueOrDefault(p.Pid) ?? [];
            await Task.Delay(interval, ctx.Ct);
            if (!ProcessSnapshot.Take().Any(x => x.Pid == p.Pid && x.CreateTime == p.CreateTime)) return ctx.Fail($"handles: {p.Name} ({p.Pid}) exited during the interval.");
        }

        return WriteHandles(ctx, p.Pid, before, top ?? int.MaxValue); // every type, unless --top says how many
    }

    private static async Task<int> GdiAsync(ToolContext ctx, ArgParser a, ProcessEntry p)
    {
        Dictionary<string, int>? before = null;
        var interval = a.GetDuration("interval");
        if (interval != null)
        {
            before = GdiObjects.ByKind(p.Pid, out var early);
            if (before == null) return ctx.Fail($"handles --gdi: {early} ({p.Name}, pid {p.Pid}).");
            await Task.Delay(interval.Value, ctx.Ct);
            if (!ProcessSnapshot.Take().Any(x => x.Pid == p.Pid && x.CreateTime == p.CreateTime)) return ctx.Fail($"handles: {p.Name} ({p.Pid}) exited during the interval.");
        }

        var now = GdiObjects.ByKind(p.Pid, out var problem);
        if (now == null) return ctx.Fail($"handles --gdi: {problem} ({p.Name}, pid {p.Pid}).");
        var h = ProcessDetails.Open(p.Pid);
        var windows = h != 0 ? (long)ProcessDetails.GuiObjects(h).gdi : -1;
        if (h != 0) Win32.CloseHandle(h);

        var total = now.Values.Sum();
        var line = $"{p.Name} ({p.Pid}): {total} GDI objects in the GDI handle table";
        if (windows >= 0) line += Math.Abs(windows - total) <= Math.Max(5, windows / 50) ? $" (Windows counts {windows})" : $"; Windows counts {windows}: the table does not account for {windows - total} of them";
        if (before != null) line += $"; {total - before.Values.Sum():+0;-0;+0} over {Format.Duration(interval!.Value)}";
        if (Math.Max(total, windows) > 8000) line += "  ! near the limit of 10,000 per process";
        ctx.Out.WriteLine(line);
        // The table keeps the low 16 bits of the owner's id: a process whose id matches in those bits is mixed in.
        var twins = ProcessSnapshot.Take().Where(x => x.Pid != p.Pid && (x.Pid & 0xFFFF) == (p.Pid & 0xFFFF)).ToList();
        if (twins.Count > 0) ctx.Out.WriteLine($"! the table identifies processes by the low 16 bits of their id: these counts include the GDI objects of {string.Join(", ", twins.Select(x => $"{x.Name}({x.Pid})"))}");
        if (total == 0)
        {
            ctx.Out.WriteLine("[no GDI objects: the process does not draw with GDI, or has not started to]");
            return 0;
        }

        var t = before != null ? new Table("KIND", ">COUNT", ">CHANGE") : new Table("KIND", ">COUNT");
        foreach (var kind in now.Keys.Union(before?.Keys.AsEnumerable() ?? []).OrderByDescending(k => before != null ? now.GetValueOrDefault(k) - before.GetValueOrDefault(k) : 0).ThenByDescending(k => now.GetValueOrDefault(k)))
        {
            var count = now.GetValueOrDefault(kind);
            if (before != null) t.Add(kind, count, (count - before.GetValueOrDefault(kind)) is var d and not 0 ? d.ToString("+0;-0") : "");
            else t.Add(kind, count);
        }

        ctx.Out.Write(t.ToString());
        return 0;
    }

    private static async Task<int> HandleNamesAsync(ToolContext ctx, ArgParser a, ProcessEntry p, int top)
    {
        System.Text.RegularExpressions.Regex? grep = null;
        try
        {
            if (a.Get("grep") is { } pattern) grep = new System.Text.RegularExpressions.Regex(pattern, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        }
        catch (ArgumentException ex)
        {
            return ctx.Fail("handles: bad --grep pattern: " + ex.Message);
        }

        var interval = a.GetDuration("interval");
        HashSet<string>? types = null;
        if (a.Get("type") is { } typeList)
        {
            // By the names Windows has for them: one it does not have would be counted as "0 handles".
            types = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var known = HandleSnapshot.TypeNames().Where(n => n != null).ToList();
            foreach (var asked in typeList.Split([',', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var wanted = asked.Equals("Mutex", StringComparison.OrdinalIgnoreCase) ? "Mutant" : asked;
                var type = known.Find(n => n.Equals(wanted, StringComparison.OrdinalIgnoreCase));
                if (type == null && known.Count > 0)
                    return ctx.Fail($"handles: Windows has no type '{asked}'. It has: {string.Join(", ", known.Order(StringComparer.OrdinalIgnoreCase))}. Nothing was read.");
                types.Add(type ?? wanted);
            }

            if (types.Count == 0) return ctx.Fail("handles: --type names no type. Nothing was read.");
        }

        bool Want(string type) => types == null || types.Contains(type);
        HandleNames.Result? Take() => HandleNames.Read(p.Pid, Want, remember: interval != null);

        HandleNames.Result? before = null;
        if (interval != null)
        {
            before = Take();
            if (before == null) return ctx.Fail(WhyNotOpen("handles", p.Name, p.Pid));
            await Task.Delay(interval.Value, ctx.Ct);
            if (!ProcessSnapshot.Take().Any(x => x.Pid == p.Pid && x.CreateTime == p.CreateTime)) return ctx.Fail($"handles: {p.Name} ({p.Pid}) exited during the interval.");
        }

        var now = Take();
        if (now == null) return ctx.Fail(WhyNotOpen("handles", p.Name, p.Pid));

        // A handle whose name was read in only one of the two looks is no change: it would be counted as one that was
        // opened or closed. It is taken out of the look that read it.
        var oneSided = 0;
        void LeaveOut(HandleNames.Result read, HandleNames.Result other)
        {
            foreach (var handle in other.Unread)
            {
                if (read.ByHandle == null || !read.ByHandle.TryGetValue(handle, out var key)) continue;
                oneSided++;
                if (--read.Counts[key] == 0) read.Counts.Remove(key);
            }
        }

        if (before != null)
        {
            LeaveOut(before, now);
            LeaveOut(now, before);
        }

        var rows = now.Counts.Select(kv => (kv.Key.type, kv.Key.name, count: kv.Value, change: before == null ? 0 : kv.Value - before.Counts.GetValueOrDefault(kv.Key)))
            .Concat(before == null ? [] : before.Counts.Where(kv => !now.Counts.ContainsKey(kv.Key)).Select(kv => (kv.Key.type, kv.Key.name, count: 0, change: -kv.Value)))
            .Where(r => grep == null || grep.IsMatch(r.name))
            .OrderByDescending(r => before != null ? r.change : r.count).ThenByDescending(r => r.count).ThenBy(r => r.type, StringComparer.Ordinal).ThenBy(r => r.name, StringComparer.OrdinalIgnoreCase)
            .ToList();
        var matching = rows.Sum(r => r.count); // all that match, before the rows are cut to those that changed
        if (before != null) rows = rows.Where(r => r.change != 0).ToList();

        var named = now.Total - now.NotRead.Values.Sum() - now.Blocked - now.NotAsked;
        ctx.Out.WriteLine($"{p.Name} ({p.Pid}): {now.Total} handles{(types != null ? " of type " + string.Join(",", types) : "")}" +
                          (before != null ? $" ({now.Total - before.Total:+0;-0;+0} over {Format.Duration(interval!.Value)})" : "") +
                          $", {named} of them looked at" + (oneSided > 0 ? $"; {oneSided} are left out below: their names could be read in only one of the two looks" : "") + (grep != null ? $"; {matching} have a name matching --grep" : ""));
        if (rows.Count == 0)
        {
            ctx.Out.WriteLine(before != null ? "[no name changed its count during the interval]" : grep != null ? "[no handle name matches]" : "[no handles]");
        }
        else
        {
            var t = before != null ? new Table("TYPE", ">COUNT", ">CHANGE", "NAME") : new Table("TYPE", ">COUNT", "NAME");
            foreach (var r in rows.Take(top))
            {
                if (before != null) t.Add(r.type, r.count, r.change.ToString("+0;-0"), r.name);
                else t.Add(r.type, r.count, r.name);
            }

            ctx.Out.Write(t.ToString());
            if (rows.Count > top) ctx.Out.WriteLine($"… {rows.Count - top} more names, {rows.Skip(top).Sum(r => r.count)} handles (--top, --type, --grep)");
        }

        if (now.Blocked + now.NotAsked > 0)
            ctx.Out.WriteLine($"{now.Blocked + now.NotAsked} File handles not looked at: " + string.Join("; ", new[]
            {
                now.Blocked > 0 ? $"{now.Blocked} did not answer within 0.5 s (a pipe or console with a read waiting on it)" : "",
                now.NotAsked > 0 ? $"{now.NotAsked} were not asked, because 8 questions were still waiting for such an answer" : "",
            }.Where(x => x.Length > 0)));
        if (now.NotRead.Count > 0) ctx.Out.WriteLine($"{now.NotRead.Values.Sum()} handles could not be copied to read their names: " + string.Join(", ", now.NotRead.OrderByDescending(kv => kv.Value).Select(kv => $"{kv.Key} {kv.Value}")));
        return 0;
    }

    private static int WriteHandles(ToolContext ctx, int pid, Dictionary<string, int>? before, int top = int.MaxValue)
    {
        Dictionary<string, int> now;
        try
        {
            now = HandleSnapshot.CountByType(pid).GetValueOrDefault(pid) ?? [];
        }
        catch (InvalidOperationException ex)
        {
            return ctx.Fail("handles: " + ex.Message);
        }

        var sb = new StringBuilder($"pid {pid}: {now.Values.Sum()} handles");
        if (before != null) sb.Append($" ({now.Values.Sum() - before.Values.Sum():+0;-0;+0} during the interval)");
        ctx.Out.WriteLine(sb.ToString());
        var t = before != null ? new Table("TYPE", ">COUNT", ">CHANGE") : new Table("TYPE", ">COUNT");
        var rows = now.Concat((before ?? []).Where(kv => !now.ContainsKey(kv.Key)).Select(kv => KeyValuePair.Create(kv.Key, 0))) // all closed meanwhile: a change too
            .OrderByDescending(kv => kv.Value).ToList();
        foreach (var (type, count) in rows.Take(top))
        {
            if (before != null)
            {
                var d = count - before.GetValueOrDefault(type);
                t.Add(type, count, d == 0 ? "" : d.ToString("+0;-0"));
            }
            else
            {
                t.Add(type, count);
            }
        }

        ctx.Out.Write(t.ToString());
        if (rows.Count > top) ctx.Out.WriteLine($"… {rows.Count - top} more types, {rows.Skip(top).Sum(kv => kv.Value)} handles (--top)");
        return 0;
    }

    [LibraryImport("kernel32.dll")]
    private static partial nint OpenThread(uint access, int inherit, uint tid);

    [LibraryImport("kernel32.dll")]
    private static unsafe partial int GetThreadDescription(nint thread, char** description);

    [LibraryImport("ntdll.dll")]
    private static unsafe partial int NtQueryInformationThread(nint thread, int infoClass, void* buffer, uint length, out uint returnLength);
}
