using System.Net.NetworkInformation;
using AgentProbe.Native;
using AgentProbe.Target;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>
/// A flight recorder: the last minutes of the PC, kept in memory and thrown away again, until something goes wrong.
/// `watch` answers "how did it develop since I started"; this answers "what happened just before", for a problem
/// that nobody could see coming, and keeps that stretch by itself when a program crashes or stops responding.
/// </summary>
internal sealed class Blackbox : IDisposable
{
    /// <summary>One look at the PC. Busy: the programs that used the most processor, as text.</summary>
    internal sealed record Look(DateTime At, double Cpu, double Ram, double Commit, double? Gpu, double IoPerSecond, string Busy, (double cpu, long bytes, int handles)? Named);

    /// <summary>Own: worth a line always. The rest (Windows starting and ending its helpers) is counted.</summary>
    internal sealed record Happening(DateTime At, string Text, bool Own);

    internal sealed class Incident
    {
        public int No;
        public DateTime AtUtc;
        public List<string> Whats = [];
        public List<DateTime> When = []; // the look that saw each of them
        public List<Look> Looks = [];
        public List<Happening> Events = [];
        public (DateTime own, DateTime others) Lost;
        public List<string> Untold = []; // went wrong since the last command's answer
        public bool Told;

        public string What => string.Join("; ", Whats);

        /// <summary>What went wrong, each thing with its program's name, also when there are many.</summary>
        public string Short => string.Join("; ", Whats.Take(4).Select(w => Format.Clip(w, 120))) + (Whats.Count > 4 ? $"; and {Whats.Count - 4} more" : "");
    }

    private static readonly TimeSpan After = TimeSpan.FromSeconds(30); // what still belongs to an incident
    private const int MostIncidents = 10;
    internal const int MostEvents = 20000;

    private readonly TargetRuntime _runtime;
    private readonly CancellationTokenSource _stop = new();
    private readonly object _gate = new();
    private readonly Queue<Look> _looks = new();
    private readonly Queue<Happening> _events = new(), _others = new(); // Own, and the rest: that one must not push out the first
    private (DateTime own, DateTime others) _lost; // what happened until then is not complete any more
    private readonly Dictionary<int, long> _named = []; // a pid that was given -> when its process was created
    private readonly List<Incident> _incidents = [];
    private readonly Dictionary<(int, long), (string name, nint handle, long cpu, long io, bool own)> _processes = [];
    private readonly Dictionary<nint, (string title, int pid, bool hung)> _windows = [];
    private readonly Dictionary<string, OperationalStatus> _networks = [];
    private readonly GpuCounters? _gpu = GpuCounters.Open(out _);
    private HashSet<string> _devices = [];
    private nint _front;
    private long _idle, _kernel, _user;
    private DateTime _last, _logsSeen = DateTime.UtcNow, _logsLooked = DateTime.UtcNow;

    public Blackbox(TargetRuntime runtime, List<string> names, TimeSpan keep, TimeSpan interval)
    {
        _runtime = runtime;
        (Names, Keep, Interval) = (names, keep, interval);
        new Thread(Loop) { IsBackground = true, Name = "blackbox" }.Start();
    }

    internal object Gate => _gate;

    public List<string> Names { get; }

    public TimeSpan Keep { get; }

    public TimeSpan Interval { get; }

    public DateTime SinceUtc { get; } = DateTime.UtcNow;

    public int NotKept { get; private set; }

    public (List<Look> looks, List<Happening> events, (DateTime own, DateTime others) lost) Window(DateTime from, DateTime to)
    {
        lock (_gate) return (_looks.Where(l => l.At >= from && l.At <= to).ToList(), _events.Concat(_others).Where(e => e.At >= from && e.At <= to).ToList(), _lost);
    }

    public List<Incident> Incidents()
    {
        lock (_gate) return [.. _incidents];
    }

    private void Loop()
    {
        var first = true;
        do
        {
            try
            {
                Take(first);
                first = false;
            }
            catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or NetworkInformationException or System.Xml.XmlException)
            {
                // one look that failed: the next one goes on
            }
        }
        while (!_stop.Token.WaitHandle.WaitOne(Interval));

        foreach (var p in _processes.Values) if (p.handle != 0) Win32.CloseHandle(p.handle);
        _gpu?.Dispose();
    }

    private bool IsNamed(ProcessEntry p) => Names.Any(n => int.TryParse(n, out var pid) ? p.Pid == pid && Same(p) : p.Name.Contains(n.Replace(".exe", "", StringComparison.OrdinalIgnoreCase), StringComparison.OrdinalIgnoreCase));

    /// <summary>Is it still the process whose pid was given? Windows gives the pid of an ended one to another.</summary>
    private bool Same(ProcessEntry p) => _named.TryAdd(p.Pid, p.CreateTime) || _named[p.Pid] == p.CreateTime;

    private void Take(bool first)
    {
        var now = DateTime.UtcNow;
        var seconds = Math.Max(0.001, (now - _last).TotalSeconds);
        var events = new List<Happening>();
        var wrong = new List<(string what, int pid)>(); // pid 0: from Windows' log, which every answer gives anyway (CrashNotes)
        void Say(string text, bool own = true) => events.Add(new Happening(now, text, own));
        if (!first && seconds > Math.Max(10, Interval.TotalSeconds * 4)) Say($"no look for {Format.Duration(now - _last)}: the PC slept, or stood still");

        // ---- processes
        var snapshot = ProcessSnapshot.Take();
        var byPid = snapshot.ToDictionary(p => p.Pid);
        var used = new List<(string name, double cpu)>();
        double io = 0;
        (double cpu, long bytes, int handles)? named = null;
        var seen = new HashSet<(int, long)>();
        foreach (var p in snapshot)
        {
            if (p.Pid is 0 or 4) continue;
            var key = (p.Pid, p.CreateTime);
            seen.Add(key);
            // No thread: a copy of a program's memory (`heap` reads one), or a program that is not running yet. A handle
            // to such a copy would keep it there, as if the program still ran.
            if (p.Threads == 0 && !_processes.ContainsKey(key)) continue;
            var bytes = p.ReadBytes + p.WriteBytes;
            var isNamed = IsNamed(p);
            if (_processes.TryGetValue(key, out var known))
            {
                var cpu = 100.0 * (p.CpuTime - known.cpu) / (seconds * TimeSpan.TicksPerSecond * Environment.ProcessorCount);
                used.Add((p.Name, cpu));
                io += Math.Max(0, bytes - known.io) / seconds;
                if (isNamed) named = ((named?.cpu ?? 0) + cpu, (named?.bytes ?? 0) + p.PrivateBytes, (named?.handles ?? 0) + p.Handles);
                _processes[key] = known with { cpu = p.CpuTime, io = bytes };
                continue;
            }

            if (isNamed) named = (named?.cpu ?? 0, (named?.bytes ?? 0) + p.PrivateBytes, (named?.handles ?? 0) + p.Handles);
            var handle = _processes.Count < 2048 ? Win32.OpenProcess(Win32.PROCESS_QUERY_LIMITED_INFORMATION | Win32.SYNCHRONIZE, false, p.Pid) : 0;
            _processes[key] = (p.Name, handle, p.CpuTime, bytes, isNamed);
            if (!first) Say($"start {p.Name}({p.Pid}){(byPid.GetValueOrDefault(p.ParentPid) is { } parent && parent.CreateTime <= p.CreateTime ? $" by {parent.Name}" : "")}", isNamed);
        }

        foreach (var (key, p) in _processes.Where(x => !seen.Contains(x.Key)).ToList())
        {
            _processes.Remove(key);
            var (code, crashed) = ("", false);
            if (p.handle != 0)
            {
                if (Win32.HasEnded(p.handle, out var exit))
                {
                    code = " code " + ProcessDetails.ExitCodeName(exit);
                    crashed = Watcher.IsCrashCode(exit);
                }

                Win32.CloseHandle(p.handle);
            }

            Say($"exit  {p.name}({key.Item1}){code}", p.own || crashed);
            if (crashed) wrong.Add(($"{p.name}({key.Item1}) ended with{code[5..]}", key.Item1));
        }

        // ---- windows
        string Name(int pid) => byPid.GetValueOrDefault(pid)?.Name ?? "?";
        var windows = UiTools.EnumerateWindows().Where(w => w.Visible && w.Title.Length > 0 && w.Pid != Environment.ProcessId && w.Class != "Ghost").ToList();
        foreach (var w in windows)
        {
            var title = Format.Clip(w.Title, 60);
            if (!_windows.TryGetValue(w.Hwnd, out var before) || before.pid != w.Pid)
            {
                if (!first) Say($"window \"{title}\" opened ({Name(w.Pid)})");
            }
            else if (before.title != title && !first)
            {
                Say($"window \"{before.title}\" is now \"{title}\" ({Name(w.Pid)})");
            }

            if (w.Hung && !before.hung)
            {
                Say($"hung  \"{title}\" ({Name(w.Pid)}) stopped responding");
                if (!first) wrong.Add(($"{Name(w.Pid)}({w.Pid}) stopped responding", w.Pid));
            }
            else if (!w.Hung && before.hung)
            {
                Say($"alive \"{title}\" ({Name(w.Pid)}) responds again");
            }

            _windows[w.Hwnd] = (title, w.Pid, w.Hung);
        }

        var here = windows.Select(w => w.Hwnd).ToHashSet();
        foreach (var (hwnd, w) in _windows.Where(x => !here.Contains(x.Key)).ToList())
        {
            _windows.Remove(hwnd);
            Say($"window \"{w.title}\" closed");
        }

        var front = Win32.GetForegroundWindow();
        if (front != _front && front != 0)
        {
            if (!first && _windows.TryGetValue(front, out var f)) Say($"in front: \"{f.title}\" ({Name(f.pid)})");
            _front = front;
        }

        // ---- network adapters
        foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (n.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            if (_networks.TryGetValue(n.Id, out var was) && was != n.OperationalStatus && !first) Say($"network \"{n.Name}\" is {(n.OperationalStatus == OperationalStatus.Up ? "up" : n.OperationalStatus == OperationalStatus.Down ? "down" : n.OperationalStatus)}");
            _networks[n.Id] = n.OperationalStatus;
        }

        // ---- devices
        var devices = DeviceTools.PresentIds();
        if (devices.Count > 0)
        {
            if (_devices.Count > 0)
            {
                // A dongle is a handful of devices (the hub, its interfaces, what they are): a line each, the first few.
                var gone = _devices.Except(devices, StringComparer.OrdinalIgnoreCase).ToList();
                var came = devices.Except(_devices, StringComparer.OrdinalIgnoreCase).ToList();
                foreach (var (ids, what) in new[] { (gone, "gone"), (came, "arrived") })
                {
                    foreach (var id in ids.Take(4)) Say($"device {what}: {DeviceTools.NameOf(id) switch { var (n, c) => c.Length > 0 ? $"{n} ({c})" : n }}");
                    if (ids.Count > 4) Say($"device {what}: {ids.Count - 4} more");
                }
            }

            _devices = devices;
        }

        // ---- what Windows logged: errors, and what it calls a crash or a hang
        if ((now - _logsLooked).TotalSeconds >= 5)
        {
            _logsLooked = now;
            var newest = _logsSeen;
            foreach (var log in new[] { "Application", "System" })
            {
                var xml = CrashNotes.Query(log, $"*[System[(Level=1 or Level=2) and TimeCreated[@SystemTime>'{_logsSeen.ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ", System.Globalization.CultureInfo.InvariantCulture)}']]]", 16);
                if (xml.Length == 0) continue;
                foreach (var e in EventTools.Parse(xml, log).Where(e => e.TimeUtc > _logsSeen))
                {
                    var crash = EventTools.CrashLine(e);
                    events.Add(new Happening(e.TimeUtc, $"logged {crash ?? $"error {e.Provider} {e.Id}: {Format.Clip(EventTools.DataLine(e), 110)}"}", true));
                    if (crash != null) wrong.Add((Format.Clip(crash, 160), 0));
                    if (e.TimeUtc > newest) newest = e.TimeUtc;
                }
            }

            _logsSeen = newest;
        }

        // ---- numbers
        Win32.GetSystemTimes(out var idle, out var kernel, out var user);
        var total = kernel - _kernel + (user - _user);
        var all = total > 0 ? 100.0 * (total - (idle - _idle)) / total : 0;
        (_idle, _kernel, _user) = (idle, kernel, user);
        var perf = SystemTools.Performance();
        double? gpu = null;
        if (_gpu != null)
        {
            _gpu.Collect();
            gpu = first ? null : _gpu.Engines().Values.Select(e => e.percent).DefaultIfEmpty(0).Max();
        }

        var busy = string.Join(", ", used.GroupBy(u => u.name).Select(g => (name: g.Key, cpu: g.Sum(x => x.cpu))).Where(g => g.cpu >= 1).OrderByDescending(g => g.cpu).Take(3).Select(g => $"{g.name} {g.cpu:0}%"));
        lock (_gate)
        {
            if (!first) _looks.Enqueue(new Look(now, all, SystemTools.Memory().dwMemoryLoad, perf.CommitLimit > 0 ? 100.0 * perf.CommitTotal / perf.CommitLimit : 0, gpu, io, busy, named));
            foreach (var e in events) (e.Own ? _events : _others).Enqueue(e);
            while (_looks.Count > 0 && now - _looks.Peek().At > Keep) _looks.Dequeue();
            while (_events.Count > 0 && now - _events.Peek().At > Keep) _events.Dequeue();
            while (_others.Count > 0 && now - _others.Peek().At > Keep) _others.Dequeue();
            while (_events.Count > MostEvents) _lost.own = _events.Dequeue().At;
            while (_others.Count > MostEvents) _lost.others = _others.Dequeue().At;
            foreach (var i in _incidents.Where(i => now - i.AtUtc <= After))
            {
                if (!first) i.Looks.Add(_looks.Last());
                i.Events.AddRange(events);
            }

            // The exit code, the .NET event and the Windows event of one crash come one after the other: one incident.
            foreach (var (what, pid) in wrong)
            {
                if (_incidents.LastOrDefault() is { } last && now - last.AtUtc <= After)
                {
                    if (last.Whats.Contains(what)) continue;
                    if (pid != 0 && !last.Whats.Any(w => w.Contains($"(pid {pid})", StringComparison.Ordinal))) last.Untold.Add(what); // another one than was told of
                    last.Whats.Add(what);
                    last.When.Add(now);
                    continue;
                }

                if (_incidents.Count >= MostIncidents)
                {
                    NotKept++;
                    continue;
                }

                _incidents.Add(new Incident { No = _incidents.Count + 1, AtUtc = now, Whats = [what], When = [now], Looks = [.. _looks], Events = [.. _events, .. _others], Lost = _lost });
                _runtime.Audit.Write($"blackbox kept the minutes before: {Format.Clip(what, 100)}");
            }
        }

        _last = now;
    }

    /// <summary>A stretch that was kept since the last command is said once, in the answer of whatever runs next.</summary>
    public static void Report(TargetRuntime runtime, TextWriter notes)
    {
        if (runtime.Blackbox is not { } box) return;
        foreach (var i in box.Incidents())
        {
            List<string> more;
            lock (box._gate)
            {
                more = i.Untold;
                i.Untold = [];
            }

            if (!i.Told) notes.WriteLine($"[blackbox kept what came before this: {i.Short}. `blackbox show {i.No}`]");
            else if (more.Count > 0) notes.WriteLine($"[blackbox: soon after that, in the same stretch: {string.Join("; ", more.Take(4).Select(w => Format.Clip(w, 120)))}{(more.Count > 4 ? $"; and {more.Count - 4} more" : "")}. `blackbox show {i.No}`]");
            i.Told = true;
        }
    }

    public void Dispose() => _stop.Cancel();
}

internal static class BlackboxTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("blackbox", "Monitor", "A flight recorder: what the PC did in the minutes before a problem",
            """
            blackbox on [name|pid ...] [--keep 10m] [--interval 2s]
            blackbox [--last 2m] [--at "14:32:10"] [--all-events]     the last minutes now, or the minutes before that time
            blackbox show <N> [--last 2m] [--at "14:32:10"] [--all-events]     a stretch that was kept
            blackbox off
              Keeps the last minutes (--keep, 1m to 2h) in memory: processor, memory, GPU and I/O every --interval, which
              programs used the processor, windows that opened, closed, changed their title or came to the front,
              network adapters going up and down, devices plugged in and unplugged, starts and exits, and the errors Windows logged. When a program ends
              with a crash code, stops responding, or Windows logs a crash, that stretch and the 30s after it are kept
              (the first 10 of them), and the next command's answer says so.
              For a problem the person at the PC notices: ask when, then --at.
              At most 40 events are listed: the newest, or the nearest to --at or to the problem that was kept.
              Output: one line for a stretch of time (CPU average and maximum; GPU: the busiest process on its busiest
              engine; I/O: all bytes programs read and wrote: files, network and pipes), with what happened in between.
              Named programs get a column of their own (processor, private memory, handles; several processes added
              up). Starts and exits of programs not named are counted, not listed (--all-events lists them).
              What begins and ends between two looks is not seen. It is kept in memory only and ends with the session.
            """, BlackboxAsync) { Quiet = true, LoudVerbs = ["on", "off"], Flags = BlackboxFlags },
    ];

    /// <summary>One `on` or `off` at a time: of two at once, one would go on with nobody to stop it.</summary>
    private static readonly Lock One = new();

    private static string[] BlackboxFlags => ["all-events"];

    private static Task<int> BlackboxAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, BlackboxFlags);
        var box = ctx.Runtime.Blackbox;
        var sub = a.Positionals.FirstOrDefault()?.ToLowerInvariant();
        if (sub != "on" && sub != null && box == null) return Task.FromResult(ctx.Fail("blackbox: not on. `blackbox on` starts it; it knows nothing of the time before."));
        var last = a.GetDuration("last");
        switch (sub)
        {
            case "on":
            {
                var keep = a.GetDuration("keep") ?? TimeSpan.FromMinutes(10);
                var interval = a.GetDuration("interval") ?? TimeSpan.FromSeconds(2);
                if (keep < TimeSpan.FromMinutes(1) || keep > TimeSpan.FromHours(2)) return Task.FromResult(ctx.Fail("blackbox on: --keep is from 1m to 2h."));
                if (interval < TimeSpan.FromMilliseconds(500) || interval > TimeSpan.FromMinutes(1)) return Task.FromResult(ctx.Fail("blackbox on: --interval is from 500ms to 1m."));
                foreach (var name in a.Positionals.Skip(1)) ProcessTools.NeedName(name);
                bool anew;
                lock (One)
                {
                    anew = ctx.Runtime.Blackbox != null;
                    ctx.Runtime.Blackbox?.Dispose();
                    ctx.Runtime.Blackbox = box = new Blackbox(ctx.Runtime, a.Positionals.Skip(1).ToList(), keep, interval);
                }

                ctx.Runtime.Audit.Write($"blackbox on: the last {Format.Duration(keep)} are kept in memory");
                ctx.Out.WriteLine($"on: the last {Format.Duration(keep)} are kept, a look every {Format.Duration(interval)}{(box.Names.Count > 0 ? $", {string.Join(", ", box.Names)} in detail" : "")}. A crash or a hang keeps the stretch before it by itself.");
                if (anew) ctx.Out.WriteLine("[it was on already and starts anew: what it had kept until now is gone]");
                return Task.FromResult(0);
            }

            case "off":
                lock (One)
                {
                    ctx.Runtime.Blackbox?.Dispose();
                    ctx.Runtime.Blackbox = null;
                }

                ctx.Out.WriteLine("off; what it kept is gone");
                return Task.FromResult(0);
            case "show":
            {
                var incidents = box!.Incidents();
                if (incidents.Count == 0) return Task.FromResult(ctx.Fail("blackbox show: nothing was kept: no crash and no hang since it was turned on."));
                var no = a.Positionals.Count > 1 && int.TryParse(a.Positionals[1].TrimStart('#'), out var n) ? n : incidents.Count;
                if (incidents.FirstOrDefault(x => x.No == no) is not { } i) return Task.FromResult(ctx.Fail($"blackbox show: which one? 1 to {incidents.Count}."));
                ctx.Out.WriteLine($"#{i.No} {Format.Time(i.AtUtc)} {i.What}");
                var until = DateTime.MaxValue;
                List<DateTime> near;
                lock (box.Gate) near = [.. i.When];
                if (a.Get("at") is { } moment)
                {
                    if (EventTools.ParseLocalTime(moment) is not { } time) return Task.FromResult(ctx.Fail($"blackbox: --at '{moment}' is not a time: \"14:32:10\" or \"2026-11-24 14:32:10\", the target's local time."));
                    if (i.Looks.Count == 0 || time < i.Looks[0].At - box.Interval || time > i.Looks[^1].At + box.Interval)
                        return Task.FromResult(ctx.Fail($"blackbox: {Format.Time(time)} is not in #{i.No}{(i.Looks.Count == 0 ? ", which has no look" : $": {Format.Time(i.Looks[0].At)} to {Format.Time(i.Looks[^1].At)} (the target's local time)")}."));
                    (until, near) = (time + TimeSpan.FromSeconds(10), [time]);
                }

                var from = (until == DateTime.MaxValue ? i.AtUtc : until) - (last ?? TimeSpan.FromMinutes(5));
                Print(ctx.Out, box, i.Looks.Where(l => l.At >= from && l.At <= until).ToList(), i.Events.Where(e => e.At >= from && e.At <= until).ToList(), a.Flag("all-events"), i.AtUtc <= until ? i.AtUtc : null, near, from, i.Lost);
                return Task.FromResult(0);
            }

            case null:
            {
                if (box == null)
                {
                    ctx.Out.WriteLine("not on. `blackbox on` keeps the last minutes of the PC, for a problem nobody can see coming.");
                    return Task.FromResult(0);
                }

                var to = DateTime.UtcNow;
                DateTime? around = null;
                if (a.Get("at") is { } at)
                {
                    if (EventTools.ParseLocalTime(at) is not { } time) return Task.FromResult(ctx.Fail($"blackbox: --at '{at}' is not a time: \"14:32:10\" or \"2026-11-24 14:32:10\", the target's local time."));
                    if (time > to || time < box.SinceUtc || to - time > box.Keep) return Task.FromResult(ctx.Fail($"blackbox: {Format.Time(time)} is not in what is kept: {Format.Time(box.SinceUtc > to - box.Keep ? box.SinceUtc : to - box.Keep)} to {Format.Time(to)} (the target's local time)."));
                    around = time;
                    to = time + TimeSpan.FromSeconds(10); // the moment itself belongs to it, and a person reads a clock roughly
                }

                var start = to - (last ?? TimeSpan.FromMinutes(5));
                var (looks, events, lost) = box.Window(start, to);
                Print(ctx.Out, box, looks, events, a.Flag("all-events"), null, around is { } there ? [there] : null, start, lost);
                var kept = box.Incidents();
                foreach (var i in kept) ctx.Out.WriteLine($"kept #{i.No} {Format.Time(i.AtUtc)} {i.Short}");
                if (box.NotKept > 0) ctx.Out.WriteLine($"{box.NotKept} more after those were not kept (the limit is {kept.Count})");
                return Task.FromResult(0);
            }

            default:
                return Task.FromResult(ctx.Fail($"blackbox: unknown subcommand '{sub}'. Use on, show, off, or nothing for the last minutes."));
        }
    }

    private static void Print(TextWriter output, Blackbox box, List<Blackbox.Look> looks, List<Blackbox.Happening> events, bool everything, DateTime? incident, List<DateTime>? near, DateTime from, (DateTime own, DateTime others) lost)
    {
        if (looks.Count == 0)
        {
            output.WriteLine("no look was taken in that time" + (DateTime.UtcNow - box.SinceUtc < box.Interval * 3 ? " (it was only just turned on)" : ""));
            return;
        }

        const int Rows = 12, MostEvents = 40;
        var span = looks[^1].At - looks[0].At;
        var size = Math.Max(1, Math.Ceiling(span.TotalSeconds / Rows / box.Interval.TotalSeconds)) * box.Interval.TotalSeconds;
        output.WriteLine($"{Format.Time(looks[0].At)} to {Format.Time(looks[^1].At)}: {looks.Count} looks, one line for {(size <= box.Interval.TotalSeconds ? "each" : "every " + Format.Duration(TimeSpan.FromSeconds(size)))}");
        var listed = events.Where(e => e.Own || everything).OrderBy(e => e.At).ToList();
        var unlisted = events.Count - listed.Count;
        var dropped = Math.Max(0, listed.Count - MostEvents);
        // The newest, or the nearest to the moment that is asked about; of one look those that are worth a line first.
        if (near != null) listed = listed.OrderBy(e => near.Min(n => (e.At - n).Duration())).ThenBy(e => !e.Own).Take(MostEvents).OrderBy(e => e.At).ToList();
        else listed = listed.Skip(dropped).ToList();
        var name = box.Names.Count > 0;
        output.WriteLine($"{"TIME",-8}  {"CPU",4} {"MAX",4}  {"RAM",4} {"COMMIT",6}  {"GPU",4}  {"I/O",8}  {(name ? $"{Format.Clip(string.Join(",", box.Names), 30),-30}  " : "")}BUSY");
        var lines = new List<(DateTime at, int order, string text)>();
        foreach (var g in looks.GroupBy(l => (int)((l.At - looks[0].At).TotalSeconds / size)))
        {
            var l = g.ToList();
            var gpu = l.Where(x => x.Gpu != null).Select(x => x.Gpu!.Value).DefaultIfEmpty(-1).Max();
            var peak = l.MaxBy(x => x.Cpu)!;
            var named = l.LastOrDefault(x => x.Named != null)?.Named;
            var own = named is { } n ? $"{l.Max(x => x.Named?.cpu ?? 0):0}% {Format.Bytes(n.bytes)} h{n.handles}" : "not running";
            lines.Add((l[0].At, 0, $"{l[0].At.ToLocalTime():HH:mm:ss}  {l.Average(x => x.Cpu),3:0}% {peak.Cpu,3:0}%  {l[^1].Ram,3:0}% {l[^1].Commit,5:0}%  {(gpu < 0 ? "-" : $"{gpu:0}%"),4}  {Format.Bytes((long)l.Average(x => x.IoPerSecond)) + "/s",8}  {(name ? $"{own,-30}  " : "")}{peak.Busy}".TrimEnd()));
        }

        lines.AddRange(listed.Select(e => (e.At, 1, $"{e.At.ToLocalTime():HH:mm:ss}    {e.Text}")));
        if (incident is { } moment) lines.Add((moment, 2, $"{moment.ToLocalTime():HH:mm:ss}  ^^^ noticed here"));
        foreach (var l in lines.OrderBy(l => l.at).ThenBy(l => l.order)) output.WriteLine(l.text);
        if (dropped > 0) output.WriteLine($"{dropped} {(near == null ? "earlier" : "other")} events are not listed (the {MostEvents} {(near is { Count: > 0 } ? $"nearest to {string.Join(", ", near.Distinct().Take(5).Select(n => n.ToLocalTime().ToString("HH:mm:ss")))}{(near.Distinct().Count() > 5 ? " ..." : "")}" : "newest")} are): --at \"HH:mm:ss\" shows those around another time");
        if (lost.own >= from) output.WriteLine($"! INCOMPLETE: more than {Blackbox.MostEvents:N0} events came, so those before {lost.own.ToLocalTime():HH:mm:ss} are gone");
        if (unlisted > 0) output.WriteLine($"{unlisted} starts and exits of other programs are not listed (--all-events){(lost.others >= from ? $"; those before {lost.others.ToLocalTime():HH:mm:ss} are gone and not counted: more than {Blackbox.MostEvents:N0} came" : "")}");
        else if (lost.others >= from) output.WriteLine($"! starts and exits of other programs before {lost.others.ToLocalTime():HH:mm:ss} are gone: more than {Blackbox.MostEvents:N0} came");
    }
}
