using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>
/// Captures OutputDebugString text from every process in the session, like Sysinternals DebugView.
/// It listens on the documented DBWIN_BUFFER shared section; lines are kept in a ring buffer on the target and
/// only the new or matching ones are sent, so chatty apps do not flood the agent.
/// </summary>
internal sealed unsafe partial class DebugCapture : IDisposable
{
    private const int MaxLines = 20000;
    private readonly List<(long seq, DateTime time, int pid, string text)> _lines = [];
    private readonly CancellationTokenSource _stop = new();
    private readonly List<Thread> _threads = [];
    private readonly Dictionary<int, (string name, long at)> _names = [];
    private long _seq;

    public long ReadCursor { get; set; }

    public bool Global { get; private set; }

    /// <summary>Lines are shared with another viewer: what this has is not all there was.</summary>
    public string? Split { get; private set; }

    /// <summary>Why --global could not be had.</summary>
    public string? NoGlobal { get; private set; }

    public IEnumerable<string> Warnings => new[] { Split, NoGlobal }.OfType<string>();

    public DateTime StartedUtc { get; } = DateTime.UtcNow;

    /// <summary>False when the channel could not be opened: then nothing is captured at all.</summary>
    public bool Start(bool global)
    {
        if (!StartListener("")) return false;
        if (global) AddGlobal();
        return true;
    }

    /// <summary>
    /// Listens to services and other sessions too; also on a capture that already runs. False, with
    /// <see cref="NoGlobal"/> saying why, when that could not be done.
    /// </summary>
    public bool AddGlobal()
    {
        if (Global) return true;
        if (Process.GetCurrentProcess().SessionId == 0) return Global = true; // the session of the services: its own channel is the global one
        if (Win32.EnablePrivilege("SeCreateGlobalPrivilege") || Environment.IsPrivilegedProcess) Global = StartListener("Global\\");
        else NoGlobal = "--global (services / other sessions) needs agentprobe elevated on the target; capturing this session only.";
        if (Global) NoGlobal = null;
        return Global;
    }

    private bool StartListener(string prefix)
    {
        // With the security a new object gets by default, the three made by an elevated agentprobe let only
        // administrators and SYSTEM write: OutputDebugString in an ordinary program then finds them, may not signal
        // the event or write the buffer, and drops its text without a word. So they are made for every signed-in
        // program to write to. Their owner keeps every right (OW), or another capture of the same user could not even
        // open them to say that it is not the only one. Where that descriptor cannot be made: as before.
        var attributes = stackalloc nint[3]; // SECURITY_ATTRIBUTES: length, descriptor, inherit
        nint descriptor = 0;
        var security = ConvertStringSecurityDescriptorToSecurityDescriptorW("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;GRGWGX;;;AU)", 1, out descriptor, 0) ? (nint)attributes : 0;
        (attributes[0], attributes[1], attributes[2]) = (3 * sizeof(nint), descriptor, 0);
        var bufferReady = Win32.CreateEvent(security, false, false, prefix + "DBWIN_BUFFER_READY");
        var dataReady = Win32.CreateEvent(security, false, false, prefix + "DBWIN_DATA_READY");
        var mapping = Win32.CreateFileMapping(-1, security, 4, 0, 4096, prefix + "DBWIN_BUFFER");
        var existed = Marshal.GetLastPInvokeError() == 183;
        if (descriptor != 0) Win32.LocalFree(descriptor);
        var view = mapping != 0 ? Win32.MapViewOfFile(mapping, 4, 0, 0, 0) : 0;
        if (bufferReady == 0 || dataReady == 0 || view == 0)
        {
            if (prefix.Length > 0) NoGlobal = "--global: could not open the global debug output channel; capturing this session only.";
            if (view != 0) Win32.UnmapViewOfFile(view);
            foreach (var handle in new[] { mapping, bufferReady, dataReady })
                if (handle != 0) Win32.CloseHandle(handle);
            return false;
        }

        if (existed)
            Split = $"another debug-output viewer (DebugView, an IDE) was already listening on this PC when this began{(prefix.Length > 0 ? " to listen to services and other sessions" : "")}; lines are split between the two. For all of them close it, then `dbg stop` and `dbg start`.";

        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        var ansi = Encoding.GetEncoding((int)Win32.GetACP());
        var thread = new Thread(() =>
        {
            // "The buffer is free" is said once for each text that was read: said while a program is writing, the next
            // one would write over it. After five quiet seconds it is said again, for a program that ended in between.
            var data = (byte*)view;
            var quiet = 0;
            Win32.SetEvent(bufferReady);
            while (!_stop.IsCancellationRequested)
            {
                if (Win32.WaitForSingleObject(dataReady, 200) != 0)
                {
                    if (++quiet % 25 == 0) Win32.SetEvent(bufferReady);
                    continue;
                }

                quiet = 0;
                var pid = *(int*)data;
                var len = 0;
                while (len < 4091 && data[4 + len] != 0) len++;
                var text = ansi.GetString(data + 4, len).TrimEnd('\r', '\n');
                Win32.SetEvent(bufferReady);
                if (text.Length == 0) continue;
                var owner = ProcessName(pid); // resolved now: the process may be gone, or its pid reused, by the time this is read
                lock (_lines)
                {
                    foreach (var line in text.Split('\n'))
                    {
                        _lines.Add((++_seq, DateTime.UtcNow, pid, owner + Separator + line.TrimEnd('\r')));
                    }

                    if (_lines.Count > MaxLines) _lines.RemoveRange(0, _lines.Count - MaxLines);
                }
            }

            Win32.UnmapViewOfFile(view);
            Win32.CloseHandle(mapping);
            Win32.CloseHandle(bufferReady);
            Win32.CloseHandle(dataReady);
        })
        {
            IsBackground = true,
            Name = "dbwin",
        };
        thread.Start();
        _threads.Add(thread);
        return true;
    }

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint revision, out nint descriptor, nint size);

    public (List<(long seq, DateTime time, int pid, string text)> lines, long lastSeq, long dropped) Read(long after)
    {
        lock (_lines)
        {
            var first = _lines.Count > 0 ? _lines[0].seq : _seq + 1;
            return (_lines.Where(l => l.seq > after).ToList(), _seq, Math.Max(0, first - 1 - after));
        }
    }

    /// <summary>Lines are stored as "process name, separator, text" so the name is the one that was true at capture time.</summary>
    private const char Separator = '\u0001';

    public static string NameOf(string stored) => stored[..Math.Max(0, stored.IndexOf(Separator))];

    public static string TextOf(string stored) => stored[(stored.IndexOf(Separator) + 1)..];

    private string ProcessName(int pid)
    {
        lock (_names)
        {
            // Pids are reused, so a cached name is only trusted for a few seconds.
            var now = Environment.TickCount64;
            if (_names.TryGetValue(pid, out var known) && now - known.at < 3000) return known.name;
            foreach (var p in ProcessSnapshot.Take()) _names[p.Pid] = (p.Name, now);
            return _names.TryGetValue(pid, out known) && known.at == now ? known.name : "?";
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        foreach (var t in _threads) t.Join(1000);
    }
}

internal static class DebugOutputTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("dbg", "Logs", "Debug output of all apps (OutputDebugString / Debug.WriteLine), like DebugView",
            """
            dbg [--grep REGEX] [--name PROCESS | --pid N] [--tail N] [--all] [--no-fold]
            dbg start [--global]      begin capturing now (plain `dbg` also starts it on first use)
            dbg stop
              --global: also services and other sessions (needs agentprobe elevated on the target; the answer
              says when it could not be had). Given to a capture that already runs, it is added to it.
              Each call returns only lines captured since the previous call, so call it after each test step.
              --all returns everything still buffered (20,000 lines). Start the capture BEFORE reproducing.
              Four or more lines in a row that differ only in their numbers are printed as the first one and
              a line that says how many followed and gives the last; --no-fold prints them all.
              Output of a process that has a debugger attached goes to that debugger instead.
            """, DbgAsync) { Quiet = true },
    ];

    /// <summary>One start or stop at a time: of two at once, one would run on with nobody to stop it, and take half of the lines.</summary>
    private static readonly Lock One = new();

    private static Task<int> DbgAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "all", "global", "no-fold");
        var sub = a.Positionals.Count > 0 ? a.Positionals[0].ToLowerInvariant() : "";
        if (sub is not ("" or "start" or "stop")) return Task.FromResult(ctx.Fail($"dbg: unknown subcommand '{sub}'. Use start, stop, or nothing for the new lines. Nothing was read."));

        // The options first: a call that is refused must not have taken the new lines, which the next call would no longer get.
        if (a.Has("pid") && a.Get("pid") == null) throw new UsageException("--pid needs a process id after it. Nothing was read.");
        int? onlyPid = a.Has("pid") ? a.GetInt("pid", 0) : null;
        int? tail = a.Has("tail") ? a.GetInt("tail", 50) : null;
        System.Text.RegularExpressions.Regex? re = null;
        if (a.Get("grep") is { } grep)
        {
            try
            {
                re = new System.Text.RegularExpressions.Regex(grep, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            }
            catch (ArgumentException ex)
            {
                return Task.FromResult(ctx.Fail("dbg: bad --grep pattern: " + ex.Message));
            }
        }

        var named = a.Get("name") is { } n ? ProcessTools.NeedName(n) : null;
        if (sub == "stop")
        {
            DebugCapture? running;
            lock (One)
            {
                running = ctx.Runtime.DebugCapture;
                ctx.Runtime.DebugCapture = null;
                running?.Dispose();
            }

            ctx.Out.WriteLine(running == null ? "debug capture was not running" : "debug capture stopped");
            return Task.FromResult(0);
        }

        DebugCapture? capture;
        var begun = false;
        lock (One)
        {
            capture = ctx.Runtime.DebugCapture;
            if (capture == null)
            {
                capture = new DebugCapture();
                begun = capture.Start(a.Flag("global"));
                if (begun) ctx.Runtime.DebugCapture = capture;
                else capture = null;
            }
        }

        if (capture == null) return Task.FromResult(ctx.Fail("dbg: could not open the debug output channel, so nothing is captured: another viewer (DebugView, an IDE) that runs as administrator keeps it to itself. Close it, or have agentprobe elevated on the target."));
        if (begun)
        {
            ctx.Runtime.Audit.Write("debug output capture started");
            ctx.Out.WriteLine("debug capture started: output from now on is recorded. Reproduce the problem, then run `dbg` again.");
            foreach (var w in capture.Warnings) ctx.Out.WriteLine("! " + w);
            return Task.FromResult(0);
        }

        // --global on a capture that runs without it is added to it, not passed over.
        var widened = "";
        if (a.Flag("global") && !capture.Global)
        {
            bool added;
            lock (One) added = capture.AddGlobal();
            if (added)
            {
                ctx.Runtime.Audit.Write("debug output capture: services and other sessions too (--global)");
                widened = "from now on the output of services and other sessions is recorded too (--global)";
            }
            else
            {
                widened = "! " + capture.NoGlobal;
            }
        }

        if (sub == "start")
        {
            ctx.Out.WriteLine($"debug capture already running for {Format.Duration(DateTime.UtcNow - capture.StartedUtc)}{(widened.Length > 0 ? "; " + widened.TrimStart('!', ' ') : "")}");
            if (capture.Split != null) ctx.Out.WriteLine("! " + capture.Split);
            return Task.FromResult(0);
        }

        if (widened.Length > 0) ctx.Out.WriteLine(widened);
        var (lines, last, dropped) = capture.Read(a.Flag("all") ? 0 : capture.ReadCursor);
        if (!a.Flag("all")) capture.ReadCursor = last;

        IEnumerable<(long seq, DateTime time, int pid, string text)> filtered = lines;
        if (onlyPid is { } pid) filtered = filtered.Where(l => l.pid == pid);
        if (named != null) filtered = filtered.Where(l => DebugCapture.NameOf(l.text).Contains(named, StringComparison.OrdinalIgnoreCase));
        if (re != null) filtered = filtered.Where(l => re.IsMatch(DebugCapture.TextOf(l.text)));

        var result = filtered.ToList();
        var total = result.Count;
        if (tail is { } most) result = result.TakeLast(most).ToList();
        var sb = new StringBuilder();
        var printed = result.Select(l => ($"{l.time.ToLocalTime():HH:mm:ss.fff} {DebugCapture.NameOf(l.text)}({l.pid}) {DebugCapture.TextOf(l.text)}", DebugCapture.NameOf(l.text) + " " + DebugCapture.TextOf(l.text))).ToList();
        foreach (var line in a.Flag("no-fold") ? printed.Select(l => l.Item1) : LineFold.Similar(printed)) sb.Append(line).Append('\n');
        ctx.Out.Write(sb.ToString());
        if (dropped > 0) ctx.Out.WriteLine(a.Flag("all") ? $"[the {dropped} oldest lines are no longer in the buffer: they are not in this]" : $"[{dropped} older lines were dropped from the buffer before being read]");
        if (total == 0) ctx.Out.WriteLine(lines.Count == 0 ? "[no new debug output]" : $"[{lines.Count} {(a.Flag("all") ? "" : "new ")}lines, none match the filter]");
        else if (total > result.Count) ctx.Out.WriteLine($"[{total} lines matched; showing the last {result.Count}]");
        if (capture.Split != null) ctx.Out.WriteLine("! " + capture.Split);
        if (capture.NoGlobal != null && total == 0 && widened.Length == 0) ctx.Out.WriteLine("! " + capture.NoGlobal);
        return Task.FromResult(0);
    }
}
