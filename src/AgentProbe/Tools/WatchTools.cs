using System.Text;
using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>
/// Background monitor on the target. It samples every process and the system, remembers process starts/exits (with
/// exit codes) and windows that stop responding, and answers with trends instead of raw samples:
/// "private bytes 210M -> 480M, +22M/min, steady" is one line where polling would have cost hundreds.
/// </summary>
internal sealed class Watcher : IDisposable
{
    private sealed class Series
    {
        public readonly List<(double t, double v)> Points = [];
        private double _first, _max, _sum;
        private long _count;

        public void Add(double t, double v)
        {
            if (_count == 0)
            {
                _first = v;
                _max = v;
            }

            _max = Math.Max(_max, v);
            _sum += v;
            _count++;
            Points.Add((t, v));

            // A long watch must still describe ALL of itself: instead of forgetting old samples, halve the
            // resolution of the older half. The first sample always stays.
            if (Points.Count > 3600)
            {
                var thinned = new List<(double, double)>(2700);
                for (var i = 0; i < 1800; i += 2) thinned.Add(Points[i]);
                thinned.AddRange(Points.GetRange(1800, Points.Count - 1800));
                Points.Clear();
                Points.AddRange(thinned);
            }
        }

        public double First => _first;

        public double Last => Points.Count > 0 ? Points[^1].v : 0;

        public double Max => _max;

        public double Avg => _count > 0 ? _sum / _count : 0;

        /// <summary>How long this series has been recorded, in seconds.</summary>
        public double Seconds => Points.Count > 1 ? Points[^1].t - Points[0].t : 0;

        /// <summary>The value half way through the recording.</summary>
        public double Middle
        {
            get
            {
                if (Points.Count == 0) return 0;
                var half = Points[0].t + (Seconds / 2);
                foreach (var (t, v) in Points)
                    if (t >= half) return v;
                return Last;
            }
        }

        /// <summary>Least-squares slope per minute and R² (how straight the growth is).</summary>
        public (double perMinute, double r2) Trend()
        {
            if (Points.Count < 4) return (0, 0);
            double n = Points.Count, sx = 0, sy = 0, sxx = 0, sxy = 0, syy = 0;
            foreach (var (t, v) in Points)
            {
                sx += t;
                sy += v;
                sxx += t * t;
                sxy += t * v;
                syy += v * v;
            }

            var den = (n * sxx) - (sx * sx);
            if (den == 0) return (0, 0);
            var slope = ((n * sxy) - (sx * sy)) / den;
            var varY = (n * syy) - (sy * sy);
            var r2 = varY <= 0 ? 0 : Math.Pow((n * sxy) - (sx * sy), 2) / (den * varY);
            return (slope * 60, r2);
        }
    }

    private sealed class Tracked
    {
        public int Pid;
        public long CreateTime;
        public string Name = "";
        public nint Handle;
        public long LastCpu;
        public ProcessEntry Latest = null!;
        public readonly Series Private = new(), Handles = new(), Threads = new(), Gdi = new(), User = new(), Cpu = new(), GpuMemory = new(), Gpu = new();

        /// <summary>The video memory of the whole card the process uses (all processes), and the process's own on that card.</summary>
        public readonly Series CardMemory = new(), OnCard = new();
        public string? Luid;
        public long Dedicated; // the process's dedicated video memory at the last sample
        public long CardDedicated; // the card's dedicated memory in use at the last sample
        public long FirstPrivate, FirstHandles;
        public bool Focus;

        /// <summary>A watched process, or one that a watched process (or one of its descendants) started.</summary>
        public bool Related;
        public DateTime? Exited;
    }

    private readonly Dictionary<(int, long), Tracked> _procs = [];
    /// <summary>
    /// own: about a watched process, something it started, a crash anywhere, or a window that stopped responding.
    /// The rest is Windows starting and ending its own helpers, which would bury the events that matter.
    /// </summary>
    /// <remarks>noCode: an exit whose exit code could not be read, so nobody can say whether it was a crash.</remarks>
    private readonly List<(DateTime time, string text, bool own, bool noCode)> _events = [];
    private readonly Dictionary<nint, (DateTime since, int pid, string name)> _hung = [];
    private readonly Series _cpu = new(), _ram = new(), _commit = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly List<string> _focus;
    private readonly object _gate = new();
    private readonly TimeSpan _interval;
    private readonly DateTime _started = DateTime.UtcNow;
    private readonly System.Diagnostics.Stopwatch _clock = System.Diagnostics.Stopwatch.StartNew();
    private int _eventCursor;
    private int _leftOutFrom = int.MaxValue; // the first event of the reports that left unrelated events out
    private int _handles;                    // process handles held open for exit codes
    private int _droppedUnreported, _droppedLeftOut; // events thrown away before any report showed them
    private bool _trimmed;
    private const int MaxEvents = 20000, TrimEvents = 5000, MaxHandles = 2048;
    private int _samples;
    private long _idle, _kernel, _user;
    private readonly GpuCounters? _gpu = GpuCounters.Open(out _);
    private double _lastSampleSeconds;

    public Watcher(List<string> focus, TimeSpan interval)
    {
        _focus = focus;
        _interval = interval;
        Win32.GetSystemTimes(out _idle, out _kernel, out _user);
        Sample(first: true);
        new Thread(Loop) { IsBackground = true, Name = "watch" }.Start();
    }

    public string Description => (_focus.Count > 0 ? string.Join(", ", _focus) : "all processes") + $", every {Format.Duration(_interval)}";

    private void Loop()
    {
        while (!_stop.Token.WaitHandle.WaitOne(_interval))
        {
            try
            {
                Sample(first: false);
            }
            catch (InvalidOperationException)
            {
                // a failed snapshot is skipped; the next one usually works
            }
        }
    }

    private readonly Dictionary<int, long> _named = []; // a pid that was given -> when its process was created

    /// <summary>Is it still the process whose pid was given? Windows gives the pid of an ended one to another.</summary>
    private bool Same(ProcessEntry p) => _named.TryAdd(p.Pid, p.CreateTime) || _named[p.Pid] == p.CreateTime;

    /// <summary>What a look every now and then cannot see, for a report that says nothing was seen.</summary>
    private string Unseen => $"one that lived shorter than {Format.Duration(_interval)}, the time between two looks, may not have been seen";

    private bool IsFocus(ProcessEntry p)
        => _focus.Any(f => int.TryParse(f, out var pid) ? p.Pid == pid && Same(p) : p.Name.Contains(f.Replace(".exe", ""), StringComparison.OrdinalIgnoreCase));

    private void Sample(bool first)
    {
        var snapshot = ProcessSnapshot.Take();
        var windows = UiTools.EnumerateWindows();
        var t = _clock.Elapsed.TotalSeconds;
        var dt = Math.Max(0.001, t - _lastSampleSeconds);
        Win32.GetSystemTimes(out var idle, out var kernel, out var user);
        var mem = SystemTools.Memory();
        var perf = SystemTools.Performance();

        lock (_gate)
        {
            // Video memory and GPU engines of the watched processes (once per sample; nothing when the PC has no GPU counters).
            Dictionary<int, (long dedicated, long shared)> video = [];
            Dictionary<int, (double percent, string engine)> engines = [];
            Dictionary<string, (long dedicated, long shared)> cards = [];
            if (_gpu != null && _focus.Count > 0)
            {
                _gpu.Collect();
                video = _gpu.Memory();
                engines = _gpu.Engines();
                cards = _gpu.Adapters();
            }

            _samples++;
            var total = (kernel - _kernel) + (user - _user);
            if (!first && total > 0) _cpu.Add(t, 100.0 * (total - (idle - _idle)) / total);
            (_idle, _kernel, _user) = (idle, kernel, user);
            _ram.Add(t, mem.dwMemoryLoad);
            _commit.Add(t, perf.CommitLimit > 0 ? 100.0 * perf.CommitTotal / perf.CommitLimit : 0);

            var seen = new HashSet<(int, long)>();
            foreach (var p in snapshot)
            {
                if (p.Pid is 0 or 4) continue;
                var key = (p.Pid, p.CreateTime);
                seen.Add(key);
                if (!_procs.TryGetValue(key, out var tr))
                {
                    // No thread: a copy of a program's memory (`heap` reads one), or a program that is not running
                    // yet. A handle to such a copy would keep it there, as if the program still ran.
                    if (p.Threads == 0) continue;
                    tr = new Tracked { Pid = p.Pid, CreateTime = p.CreateTime, Name = p.Name, FirstPrivate = p.PrivateBytes, FirstHandles = p.Handles, LastCpu = p.CpuTime, Focus = IsFocus(p) };
                    tr.Related = tr.Focus || (!first && StartedByRelated(p));
                    _procs[key] = tr;

                    // Keep a handle to every process Windows lets us open, so its exit code is readable when it ends:
                    // a crash is told from an ordinary exit by that code. Where no handle could be had (protected
                    // system processes, and most others' on a target that is not elevated) the exit is recorded
                    // without a code, and the report says how many such exits there were.
                    if (_handles < MaxHandles)
                    {
                        tr.Handle = Win32.OpenProcess(Win32.PROCESS_QUERY_LIMITED_INFORMATION | Win32.SYNCHRONIZE, false, p.Pid);
                        if (tr.Handle != 0) _handles++;
                    }

                    if (!first)
                    {
                        var parent = snapshot.FirstOrDefault(x => x.Pid == p.ParentPid);
                        _events.Add((DateTime.UtcNow, $"start {p.Name}({p.Pid}){(parent != null ? $" by {parent.Name}({parent.Pid})" : "")}", tr.Related, false));
                    }
                }

                tr.Latest = p;
                if (tr.Focus)
                {
                    tr.Private.Add(t, p.PrivateBytes);
                    tr.Handles.Add(t, p.Handles);
                    tr.Threads.Add(t, p.Threads);
                    if (!first) tr.Cpu.Add(t, 100.0 * (p.CpuTime - tr.LastCpu) / (dt * TimeSpan.TicksPerSecond));
                    if (tr.Handle != 0)
                    {
                        var (gdi, usr) = ProcessDetails.GuiObjects(tr.Handle);
                        tr.Gdi.Add(t, gdi);
                        tr.User.Add(t, usr);
                    }

                    // A process that has never touched the GPU has no counter instance: it gets no gpu numbers at all.
                    if (video.TryGetValue(p.Pid, out var v) || tr.GpuMemory.Points.Count > 0)
                    {
                        tr.GpuMemory.Add(t, v.dedicated + v.shared);
                        tr.Dedicated = v.dedicated;
                        tr.Luid = _gpu?.LuidOf(p.Pid) ?? tr.Luid;
                        if (tr.Luid != null && cards.TryGetValue(tr.Luid, out var card) && _gpu != null)
                        {
                            var own = _gpu.OnCard(p.Pid);
                            tr.CardMemory.Add(t, card.dedicated + card.shared);
                            tr.OnCard.Add(t, own.dedicated + own.shared);
                            tr.CardDedicated = card.dedicated;
                        }
                    }

                    if (!first && (engines.TryGetValue(p.Pid, out var e) || tr.Gpu.Points.Count > 0 || tr.GpuMemory.Points.Count > 0)) tr.Gpu.Add(t, e.percent);
                }

                tr.LastCpu = p.CpuTime;
            }

            if (first)
            {
                // What the watched processes had already started when the watch began: follow the parents until
                // nothing changes (the snapshot is in no particular order).
                for (var changed = true; changed;)
                {
                    changed = false;
                    foreach (var p in snapshot)
                    {
                        if (!_procs.TryGetValue((p.Pid, p.CreateTime), out var tr) || tr.Related || !StartedByRelated(p)) continue;
                        tr.Related = true;
                        changed = true;
                    }
                }
            }

            foreach (var tr in _procs.Values.Where(x => x.Exited == null && !seen.Contains((x.Pid, x.CreateTime))).ToList())
            {
                tr.Exited = DateTime.UtcNow;
                var code = "";
                var crashed = false;
                long ended = 0;
                if (tr.Handle != 0)
                {
                    if (!Win32.GetProcessTimes(tr.Handle, out _, out ended, out _, out _)) ended = 0;
                    if (Win32.HasEnded(tr.Handle, out var exit))
                    {
                        code = " code " + ProcessDetails.ExitCodeName(exit);
                        crashed = IsCrashCode(exit);
                    }

                    Win32.CloseHandle(tr.Handle);
                    tr.Handle = 0;
                    _handles--;
                }

                // Without its own word for it, only the time of this look is known: it ended at some point since the last one.
                var lived = tr.CreateTime <= 0 ? "" : ended >= tr.CreateTime ? " after " + Format.Duration(TimeSpan.FromTicks(ended - tr.CreateTime))
                    : " after at most " + Format.Duration(DateTime.UtcNow - DateTime.FromFileTimeUtc(tr.CreateTime));
                _events.Add((DateTime.UtcNow, $"exit  {tr.Name}({tr.Pid}){code}{lived}", tr.Related || crashed, code.Length == 0));

                // Its exit is told; only a watched one is read after that (the report lists it as exited). The others
                // go, or a long watch would keep, and look through, every process the PC ever ran.
                if (!tr.Focus) _procs.Remove((tr.Pid, tr.CreateTime));
            }

            // Windows that stop / resume responding.
            var names = snapshot.ToDictionary(p => p.Pid, p => p.Name);
            // Not the picture of a hung window that Windows puts over it (class Ghost, a window of dwm.exe with the same title): it
            // goes away when the program answers again, which would read as a window that never did.
            var hungNow = windows.Where(w => w.Visible && w.Hung && w.Title.Length > 0 && w.Class != "Ghost").ToDictionary(w => w.Hwnd);
            foreach (var (hwnd, w) in hungNow)
            {
                if (_hung.TryAdd(hwnd, (DateTime.UtcNow, w.Pid, names.GetValueOrDefault(w.Pid, "?"))))
                    _events.Add((DateTime.UtcNow, $"hung  {names.GetValueOrDefault(w.Pid, "?")}({w.Pid}) \"{Format.Clip(w.Title, 50)}\" stopped responding", true, false));
            }

            foreach (var (hwnd, was) in _hung.Where(h => !hungNow.ContainsKey(h.Key)).ToList())
            {
                // A window that is gone has not answered: it was closed, or its program ended, still hanging.
                var after = Format.Duration(DateTime.UtcNow - was.since);
                var window = windows.FirstOrDefault(w => w.Hwnd == hwnd);
                if (window is { Hung: true }) continue; // hidden or without a title now, and no more responsive for that
                _events.Add((DateTime.UtcNow, window != null
                    ? $"alive window 0x{(long)hwnd:X} responds again after {after}"
                    : $"gone  {was.name}({was.pid}) window 0x{(long)hwnd:X} is gone after {after} without responding again ({(snapshot.Any(p => p.Pid == was.pid) ? "closed, or its process is ending" : "its process has ended")})", true, false));
                _hung.Remove(hwnd);
            }

            if (_events.Count > MaxEvents)
            {
                // Throwing events away must not go unsaid: count the ones no report has shown yet.
                _droppedUnreported += Math.Max(0, TrimEvents - _eventCursor);
                _droppedLeftOut += Math.Max(0, TrimEvents - Math.Min(_leftOutFrom, _eventCursor));
                _events.RemoveRange(0, TrimEvents);
                _eventCursor = Math.Max(0, _eventCursor - TrimEvents); // keep pointing at the same event
                if (_leftOutFrom != int.MaxValue) _leftOutFrom = Math.Max(0, _leftOutFrom - TrimEvents);
                _trimmed = true;
            }

            _lastSampleSeconds = t;
        }
    }

    /// <summary>
    /// Was this process started by a watched process or by something a watched process started? The parent must
    /// be older than the child: Windows reuses process ids, and a new process may carry the pid of a parent that
    /// is long gone.
    /// </summary>
    private bool StartedByRelated(ProcessEntry p)
    {
        foreach (var parent in _procs.Values)
        {
            if (parent.Pid == p.ParentPid && parent.Exited == null && parent.Related && parent.CreateTime <= p.CreateTime) return true;
        }

        return false;
    }

    /// <summary>
    /// An exit code that means the process did not end by itself in the ordinary way: an exception or a fail-fast
    /// (0xC0000005, 0xC0000409, 0xE0434352 ...). Closing a console (0xC000013A) is not a crash, and neither is a small
    /// negative number: -1 is what Stop-Process and .NET's Process.Kill leave, and what programs return for "failed".
    /// </summary>
    internal static bool IsCrashCode(uint code) => code is >= 0x80000000 and < 0xFFFF0000 && code != 0xC000013A;

    private static string Range(Series s, Func<double, string> f) => s.Points.Count == 0 ? "?" : Math.Abs(s.First - s.Last) < 0.5 ? f(s.Last) : $"{f(s.First)}->{f(s.Last)}";

    /// <summary>Text for a growing counter, with a verdict when the growth is straight enough to look like a leak.</summary>
    /// <summary>A leak is only called after this long: start-up growth is a straight line too.</summary>
    private const double MinSecondsForVerdict = 120;

    /// <summary>Text for a growing counter, with a verdict once there is enough evidence for one.</summary>
    private static string Growth(string label, Series s, Func<double, string> f, double minDelta)
    {
        if (s.Points.Count == 0) return "";
        var text = $"{label} {Range(s, f)}";
        var delta = s.Last - s.First;
        if (Math.Abs(delta) < minDelta || s.Points.Count < 8) return text;
        var (perMin, r2) = s.Trend();
        text += $" ({(perMin >= 0 ? "+" : "-")}{f(Math.Abs(perMin))}/min";
        if (delta > 0 && s.Last > s.First * 1.05)
        {
            var secondHalf = s.Last - s.Middle; // growth that is still going on, not just a jump at the beginning
            if (s.Seconds < MinSecondsForVerdict) text += ", growing; too early to call it a leak: keep watching for 2+ minutes";
            else if (r2 >= 0.8 && secondHalf >= delta * 0.25) text += ", steady growth: LIKELY LEAK";
            else if (secondHalf <= delta * 0.1) text += ", grew earlier and has levelled off";
            else text += ", fluctuating";
        }

        return text + ")";
    }

    private static Dictionary<string, (string name, long vram)>? _cardsKnown;

    /// <summary>
    /// A process's video memory, checked against the card: Windows' per-process counter also counts textures the
    /// process opened that another process made (a shared surface opened every frame), so it can grow far beyond what
    /// the card holds while nothing leaks. When it is above the whole card's use, or grew much more than the card's
    /// use did, the leak verdict is taken from the card's own figure instead, and the answer says so.
    /// </summary>
    private static string GpuMemoryText(Tracked tr)
    {
        var own = Growth("gpu memory", tr.GpuMemory, v => Format.Bytes((long)v), 4 << 20);
        if (own.Length == 0 || tr.CardMemory.Points.Count < 2 || tr.OnCard.Points.Count < 2) return own;

        // Compared on the one card: what the process counts there against what that card holds in all.
        var grew = tr.OnCard.Last - tr.OnCard.First;
        var cardGrew = tr.CardMemory.Last - tr.CardMemory.First;
        _cardsKnown ??= DisplayInfo.GraphicsAdapters();
        var known = tr.Luid != null && _cardsKnown.TryGetValue(tr.Luid, out var c) ? c : default;
        var full = known.vram > 0 && tr.CardDedicated >= known.vram * 0.9; // a full card cannot show growth in its own figure
        var above = tr.OnCard.Last > tr.CardMemory.Last + (64L << 20);
        var outgrew = !full && grew > 64L << 20 && cardGrew < grew / 4;
        if (!above && !outgrew) return own;
        var vram = known.vram > 0 ? $", VRAM {Format.Bytes(known.vram)}" : "";
        var trend = grew > 0 && tr.GpuMemory.Points.Count >= 8 && tr.GpuMemory.Seconds > 0 ? $" ({Format.SignedBytes((long)tr.GpuMemory.Trend().perMinute)}/min)" : "";
        return $"gpu memory {Range(tr.GpuMemory, v => Format.Bytes((long)v))}{trend} ! " +
               (above ? "more than the whole card holds" : "grew far more than the card's use did") +
               ": the per-process counter also counts textures the process opened that another process made, not memory it holds; no leak verdict from it.  " +
               Growth("card (all processes)", tr.CardMemory, v => Format.Bytes((long)v), 4 << 20) + vram;
    }

    /// <param name="allEvents">List every event, also the starts and exits of unrelated processes that earlier reports left out.</param>
    public string Report(bool final, bool allEvents)
    {
        lock (_gate)
        {
            var sb = new StringBuilder();
            var elapsed = DateTime.UtcNow - _started;
            sb.Append($"watching {Description} for {Format.Duration(elapsed)} ({_samples} samples)\n");
            sb.Append($"system   cpu {(_cpu.Points.Count > 0 ? $"avg {Format.Pct(_cpu.Avg)}% max {Format.Pct(_cpu.Max)}%" : "not measured yet (it takes two samples)")}   ram {Range(_ram, v => v.ToString("0") + "%")}   commit {Range(_commit, v => v.ToString("0") + "%")}\n");

            foreach (var tr in _procs.Values.Where(p => p.Focus).OrderByDescending(p => p.Private.Last))
            {
                var state = tr.Exited != null ? " [exited]" : "";
                var parts = new List<string>
                {
                    Growth("private", tr.Private, v => Format.Bytes((long)v), 1 << 20),
                    Growth("handles", tr.Handles, v => v.ToString("0"), 20),
                    Growth("gdi", tr.Gdi, v => v.ToString("0"), 20),
                    Growth("user", tr.User, v => v.ToString("0"), 20),
                    Growth("threads", tr.Threads, v => v.ToString("0"), 5),
                    tr.Cpu.Points.Count > 0 ? $"cpu avg {Format.Pct(tr.Cpu.Avg)}% max {Format.Pct(tr.Cpu.Max)}% of a core" : "",
                    GpuMemoryText(tr),
                    tr.Gpu.Points.Count > 0 && tr.Gpu.Max >= 0.1 ? $"gpu avg {Format.Pct(tr.Gpu.Avg)}% max {Format.Pct(tr.Gpu.Max)}% (busiest engine)" : "",
                };
                sb.Append($"{tr.Name}({tr.Pid}){state}  {string.Join("  ", parts.Where(p => p.Length > 0))}\n");
            }

            if (_focus.Count > 0 && !_procs.Values.Any(p => p.Focus)) sb.Append($"(no process matching {string.Join(", ", _focus)} has been seen yet; {Unseen})\n");

            // Everything else: only what moved noticeably.
            var movers = _procs.Values.Where(p => !p.Focus && p.Exited == null && p.Latest != null)
                .Select(p => (p, dPriv: p.Latest.PrivateBytes - p.FirstPrivate, dHnd: p.Latest.Handles - p.FirstHandles))
                .Where(x => Math.Abs(x.dPriv) > 50L << 20 || Math.Abs(x.dHnd) > 1000)
                .OrderByDescending(x => Math.Abs(x.dPriv)).ToList();
            if (movers.Count > 0)
                sb.Append("others   " + string.Join("  ", movers.Take(6).Select(m => $"{m.p.Name}({m.p.Pid}) private {Format.SignedBytes(m.dPriv)}{(Math.Abs(m.dHnd) > 1000 ? $" handles {m.dHnd:+0;-0}" : "")}")) + (movers.Count > 6 ? $"  +{movers.Count - 6} more that moved less" : "") + "\n");

            // Events. With named processes, only what concerns them is listed: the processes themselves, what they
            // started, any crash, any window that stopped responding. Windows starts and ends dozens of its own
            // helpers per hour, and a report that lists those buries the one line that matters.
            var from = allEvents ? Math.Min(_leftOutFrom, _eventCursor) : _eventCursor;
            var fresh = _events.Skip(from).ToList();
            var listed = allEvents || _focus.Count == 0 ? fresh : fresh.Where(e => e.own).ToList();
            var leftOut = fresh.Count - listed.Count;
            var blind = fresh.Count(e => e.noCode && !(allEvents || _focus.Count == 0 || e.own)); // left out, and nobody knows how they ended
            var dropped = allEvents ? _droppedLeftOut : _droppedUnreported;
            _leftOutFrom = allEvents ? int.MaxValue : leftOut > 0 ? Math.Min(_leftOutFrom, _eventCursor) : _leftOutFrom;
            _eventCursor = _events.Count;
            _droppedUnreported = 0;
            if (_leftOutFrom == int.MaxValue) _droppedLeftOut = 0;
            var since = !allEvents ? "since the last report"
                : from == 0 && !_trimmed ? "since the watch started"
                : from < _events.Count ? $"since {_events[from].time.ToLocalTime():HH:mm:ss}"
                : "since the last report";
            var note = leftOut == 0 ? ""
                : $"{leftOut} start/exit event{(leftOut == 1 ? "" : "s")} of unrelated processes left out: " +
                  (final ? "`watch stop --all-events` would have listed them" : "`watch --all-events` lists them") +
                  (blind > 0 ? $"; {blind} of those exits had no readable exit code (processes this target may not open), so a crash among them would not show" : "");
            if (listed.Count > 0)
            {
                sb.Append($"{(allEvents ? "all events" : "events")} {since} ({listed.Count}{(note.Length > 0 ? "; " + note : "")}):\n");
                var most = allEvents ? 1000 : 60; // asked for all of them: only a runaway list is cut
                if (listed.Count > most) sb.Append($"  … {listed.Count - most} earlier events not shown\n");
                foreach (var (time, text, _, _) in listed.TakeLast(most)) sb.Append($"  {time.ToLocalTime():HH:mm:ss} {text}\n");
            }
            else if (leftOut > 0)
            {
                sb.Append($"no events for {string.Join(", ", _focus)} or anything they started, and no crash or hang was seen {since} ({Unseen}; {note})\n");
            }
            else
            {
                sb.Append($"no process start/exit or hang events {since} ({Unseen})\n");
            }

            if (dropped > 0)
                sb.Append($"({dropped:N0} older events were thrown away before any report showed them: more than {MaxEvents:N0} piled up. Ask for reports more often.)\n");

            if (final) sb.Append("watch stopped\n");
            return sb.ToString();
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        lock (_gate)
        {
            _gpu?.Dispose();
            foreach (var tr in _procs.Values.Where(t => t.Handle != 0))
            {
                Win32.CloseHandle(tr.Handle);
                tr.Handle = 0; // a sample still in flight must not use or close it again
            }
        }
    }
}

internal static class WatchTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("watch", "Monitor", "Monitor in the background; report trends, leaks, crashes and hangs on demand",
            """
            watch start [process names or pids ...] [--interval 2s]     (250ms to 1d)
            watch [--all-events]     report so far: trends for watched processes + events since the previous report
            watch stop [--all-events]  final report and stop
              Named processes get full tracking: private bytes, handles, GDI/USER objects, threads, CPU, and for a
              process that uses the GPU its video memory (dedicated + shared) and how busy it keeps the GPU, each
              with start->end and growth per minute. Steady growth that continues for 2+ minutes is flagged LIKELY LEAK;
              before that it says "too early to call it a leak", because start-up growth looks the same.
              Events: starts and exits (exit codes decoded, e.g. 0xC0000005 access violation) and windows that
              stop responding (then "responds again", or "is gone ... without responding again" when the window
              was closed or its process ended). With named processes the report lists the events of those processes and of what
              they started, plus any other process that ended with a crash code (an exception or fail-fast exit
              code) and any window that stopped responding; the starts and exits of unrelated processes are
              counted, not listed (--all-events lists them too, including those left out of earlier reports).
              An exit code can only be read for a process the target may open: where it could not (system
              processes, most of them when the target is not elevated) the report says how many such exits it
              left out. A child whose parent lived shorter than the interval is not recognised as started by a
              watched process. Without names every event is listed.
              A process that lives shorter than the interval may not be seen at all.
              There is one watch at a time: `watch start` ends the one that runs, and says so.
              Start it BEFORE the test, run the test, then ask for the report: one cheap call instead of polling
              `ps` in a loop.
            """, WatchAsync) { Quiet = true },
    ];

    /// <summary>One start or stop at a time: of two at once, one would go on with nobody to stop it.</summary>
    private static readonly Lock One = new();

    private static Task<int> WatchAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "all-events", "if-none");
        var sub = a.Positionals.Count > 0 ? a.Positionals[0].ToLowerInvariant() : "report";
        var watcher = ctx.Runtime.Watcher;
        switch (sub)
        {
            case "start":
                var interval = a.GetDuration("interval") ?? TimeSpan.FromSeconds(2); // before the running watch is ended: a bad value changes nothing
                if (interval > TimeSpan.FromDays(1)) return Task.FromResult(ctx.Fail("watch start: --interval is at most 1d. Nothing was changed."));
                foreach (var name in a.Positionals.Skip(1)) ProcessTools.NeedName(name);
                if (interval < TimeSpan.FromMilliseconds(250)) interval = TimeSpan.FromMilliseconds(250);
                lock (One)
                {
                    watcher = ctx.Runtime.Watcher;
                    if (watcher != null && a.Flag("if-none"))
                        return Task.FromResult(ctx.Fail($"a watch is running already (of {watcher.Description}) and would be lost: `watch stop` ends it and gives its report."));
                    if (watcher != null) ctx.Out.WriteLine($"[the watch that was running (of {watcher.Description}) has ended and what it recorded is gone; `watch stop` first would have given its report]");
                    watcher?.Dispose();
                    ctx.Runtime.Watcher = null;
                    ctx.Runtime.Watcher = watcher = new Watcher(a.Positionals.Skip(1).ToList(), interval);
                }

                ctx.Runtime.Audit.Write("watch started: " + watcher.Description);
                ctx.Out.WriteLine($"watching {watcher.Description}. Run the scenario, then `agentprobe watch` for the report.");
                return Task.FromResult(0);
            case "stop":
                lock (One)
                {
                    watcher = ctx.Runtime.Watcher;
                    ctx.Runtime.Watcher = null;
                }

                if (watcher == null) return Task.FromResult(ctx.Fail("watch: not running."));
                ctx.Out.Write(watcher.Report(final: true, a.Flag("all-events")));
                watcher.Dispose();
                return Task.FromResult(0);
            case "report" or "status":
                if (watcher == null) return Task.FromResult(ctx.Fail("watch: not running. Start it with: watch start [process ...]"));
                ctx.Out.Write(watcher.Report(final: false, a.Flag("all-events")));
                return Task.FromResult(0);
            default:
                return Task.FromResult(ctx.Fail($"watch: unknown subcommand '{sub}'. Use start, stop, or nothing for a report."));
        }
    }
}
