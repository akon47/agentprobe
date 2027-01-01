using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>
/// The part of Process Monitor that solves most "works everywhere except that PC" problems: which file and registry
/// accesses FAIL. A real-time ETW session on the Kernel-File and Kernel-Registry providers is filtered and counted
/// on the target, so the agent gets "ACCESS DENIED x12 C:\ProgramData\MyApp\settings.json" instead of a trace file
/// with a million rows. Needs administrator rights (ETW kernel providers).
/// </summary>
internal sealed unsafe partial class AccessTracer : IDisposable
{
    private static string SessionName => "agentprobe-access-trace" + AppInfo.Instance + Target.LocalSession.Suffix; // per instance, like everything else
    private static readonly Guid FileProvider = new("EDD08927-9CC4-4E65-B970-C2560FB5C289");
    private static readonly Guid RegistryProvider = new("70EB4F03-C1DE-4F73-A051-33D13D5413BD");
    private static readonly Guid ProcessProvider = new("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716");
    private static readonly Guid DnsProvider = new("1C95126E-7EEA-49A9-A3FE-A378B03DDB4D");   // Microsoft-Windows-DNS-Client
    private static readonly Guid TcpProvider = new("2F07E2EE-15DB-40F1-90EF-9D7BA282188A");   // Microsoft-Windows-TCPIP
    private static readonly Guid ClrProvider = new("E13C0D23-CCBC-4E12-931B-D9CC2EEE27E4");   // Microsoft-Windows-DotNETRuntime (.NET Framework and .NET)

    /// <summary>TCP connection (Tcb) -> the process that asked for it, from "connect proceeding": the failure event may not say.</summary>
    private readonly ConcurrentDictionary<ulong, int> _connecting = new();
    private static AccessTracer? _current; // the ETW callback is a static function

    private readonly ConcurrentDictionary<(string process, string kind, string path, uint status), int> _failures = new();
    private readonly ConcurrentDictionary<ulong, (int pid, string path)> _pendingCreates = new();
    private readonly ConcurrentDictionary<int, (string name, bool watched, long at)> _processes = new();
    private readonly List<string> _filter;
    private readonly Dictionary<string, string> _devices = DeviceMap();
    private readonly string _userSid = System.Security.Principal.WindowsIdentity.GetCurrent().User?.Value ?? "";
    private ulong _session;
    private ulong _trace = ulong.MaxValue;
    private Thread? _pump;

    /// <summary>
    /// pid -> image name, from a snapshot when the trace starts and from process-start events after that.
    /// ETW delivers events up to a second late, so a short-lived process (exactly the "crashes at startup" case) is
    /// already gone when its events arrive and cannot be asked for its name; the start event in the same trace can.
    /// </summary>
    private readonly ConcurrentDictionary<int, string> _names = new();

    public AccessTracer(List<string> filter, bool files, bool registry, bool network, bool exceptions, bool stacks = false, bool portsOnly = false)
    {
        PortsOnly = portsOnly;
        _filter = filter;
        Files = files;
        Registry = registry;
        Network = network;
        Exceptions = exceptions;
        Stacks = exceptions && stacks;
    }

    /// <summary>--stacks: where each kind of .NET exception was first thrown (the addresses of its stack, named at report time).</summary>
    public bool Stacks { get; }

    /// <summary>The stack of the first throw of each (process, exception text), as instruction pointers, top first.</summary>
    private readonly ConcurrentDictionary<(string process, string what), (int pid, ulong[] stack, bool fromRuntime, DateTime at)> _throwStacks = new();

    /// <summary>
    /// When the first exception of each watched process was seen. A .NET runtime takes the trace a moment after it
    /// is started (seconds, in a big app): exceptions it threw before that are not seen, and this says from when on
    /// they are.
    /// </summary>
    public readonly ConcurrentDictionary<int, DateTime> FirstException = new();

    /// <summary>The processes running now that this trace watches.</summary>
    public List<(int pid, string name)> WatchedRunning() => ProcessSnapshot.Take().Where(p => p.Pid > 4 && Watched(p.Pid)).Select(p => (p.Pid, p.Name)).ToList();

    /// <summary>A thread's last ExceptionThrown, waiting for the runtime's own stack walk (ClrStackWalk) that follows it.</summary>
    private readonly ConcurrentDictionary<int, (string process, string what, int pid)> _awaitingWalk = new();

    /// <summary>.NET exceptions as they are thrown, also the ones the app catches and says nothing about.</summary>
    public bool Exceptions { get; }

    public bool Files { get; }

    public bool Registry { get; }

    /// <summary>DNS lookups that fail and TCP connections that cannot be made.</summary>
    public bool Network { get; }

    public DateTime StartedUtc { get; } = DateTime.UtcNow;

    public long Events;

    /// <summary>Internal counters shown by `trace --debug`: which events arrive and where they are filtered out.</summary>
    public readonly ConcurrentDictionary<string, long> Stats = new();

    private void Stat(string key) => Stats.AddOrUpdate(key, 1, (_, n) => n + 1);

    private static uint _lastTdhError;

    private long _kept;   // characters of the distinct texts
    private int _unnamed; // failures whose path could not be read
    private long LostEvents;
    private long LostBuffers;
    private const int MostPlaces = 50000;
    private const long MostCharacters = 32L << 20; // a message can be 32,000 characters long

    /// <summary>Enough to report (which says so): it must not grow without bound.</summary>
    private bool Full => _failures.Count > MostPlaces || Interlocked.Read(ref _kept) > MostCharacters;

    public string Description => (_filter.Count > 0 ? string.Join(", ", _filter) : "all processes") +
                                 (Files && Registry && Network && Exceptions ? "" : " (" + string.Join(", ", new[] { Files ? "files" : null, Registry ? "registry" : null, Network ? "network" : null, Exceptions ? ".NET exceptions" : null }.Where(x => x != null)) + " only)");

    /// <summary>Starts the session. Returns an error message, or null on success.</summary>
    public string? Start()
    {
        var size = 120 + ((SessionName.Length + 1) * 2);
        var props = (byte*)NativeMemory.AllocZeroed((nuint)size);
        try
        {
            Fill(props, size);
            var rc = PortsOnly ? 5 : StartTraceW(out _session, SessionName, props);
            if (rc == 183) // a session from an earlier run that never stopped: take it down and start clean
            {
                Fill(props, size);
                ControlTraceW(0, SessionName, props, 1);
                Fill(props, size);
                rc = StartTraceW(out _session, SessionName, props);
            }

            foreach (var p in ProcessSnapshot.Take()) (_names[p.Pid], _created[p.Pid]) = (p.Name, p.CreateTime);
            if (rc == 5 && Exceptions)
            {
                // No trace session without administrator rights; but a .NET process tells its own user's programs
                // about its exceptions itself, on its diagnostics port.
                foreach (var (asked, what) in new[] { (Files, "files"), (Registry, "registry"), (Network, "DNS lookups"), (Network, "TCP connects") })
                    if (asked) Refused[what] = 5;
                Ports = true;
                LookForPorts(wait: true);
                _ports = new Timer(_ => LookForPorts(wait: false), null, 1000, 1000);
                return null;
            }

            if (rc == 5) return "needs agentprobe elevated on the target (ETW kernel providers are admin-only). Ask the person there to start it with Run as administrator.";
            if (rc != 0) return $"could not start the trace session (error {rc}).";

            // File: FILENAME | OP_END | CREATE. Registry: everything (its volume is modest).
            var file = FileProvider;
            var reg = RegistryProvider;
            var proc = ProcessProvider;
            // Windows may let the session start and then refuse a provider (the kernel ones need administrator
            // rights where the session itself does not): what was refused is not traced, and every answer says so.
            // Process starts only name short-lived processes; without them a pid is named by asking Windows.
            EnableTraceEx2(_session, &proc, 1, 4, 0x10, 0, 0, 0); // WINEVENT_KEYWORD_PROCESS: start/stop events
            if (Files) Enabled("files", EnableTraceEx2(_session, &file, 1, 4, 0x10 | 0x40 | 0x80, 0, 0, 0));
            if (Registry) Enabled("registry", EnableTraceEx2(_session, &reg, 1, 4, 0, 0, 0, 0));
            if (Network)
            {
                // Only the events that matter, filtered by Windows before they reach the session: TCPIP writes
                // several events for every packet otherwise.
                var dns = DnsProvider;
                var tcp = TcpProvider;
                Enabled("DNS lookups", EnableOnly(_session, &dns, [3008]));                 // query completed (name, type, status)
                Enabled("TCP connects", EnableOnly(_session, &tcp, [1031, 1033, 1034, 1045])); // connect proceeding / completed / failed / timed out
            }

            if (Exceptions)
            {
                // ExceptionThrown (80) only: keyword Exception. The runtime of every .NET process answers. With
                // --stacks also the stack: Windows records it with the event, and the runtime walks it itself
                // (ClrStackWalk, 82, keyword Stack), which reaches through .NET code where Windows' walk may stop.
                var clr = ClrProvider;
                Enabled(".NET exceptions", Stacks ? EnableOnly(_session, &clr, [80, 82], 0x8000 | 0x40000000, stackTrace: true) : EnableOnly(_session, &clr, [80], 0x8000));
            }

            if ((!Files || Refused.ContainsKey("files")) && (!Registry || Refused.ContainsKey("registry")) &&
                (!Network || (Refused.ContainsKey("DNS lookups") && Refused.ContainsKey("TCP connects"))) &&
                (!Exceptions || Refused.ContainsKey(".NET exceptions")))
            {
                Stop();
                return Refused.Values.All(rc => rc == 5)
                    ? "needs agentprobe elevated on the target (Windows refused every provider asked for). Ask the person there to start it with Run as administrator."
                    : "Windows refused every provider asked for: " + NotTraced + ".";
            }

            _current = this;
            var logfile = (byte*)NativeMemory.AllocZeroed(448);
            fixed (char* name = SessionName)
            {
                *(char**)(logfile + 8) = name;                 // LoggerName
                *(uint*)(logfile + 28) = 0x00000100 | 0x10000000; // PROCESS_TRACE_MODE_REAL_TIME | EVENT_RECORD
                *(delegate* unmanaged[Stdcall]<byte*, void>*)(logfile + 424) = &OnEvent;
                _trace = OpenTraceW(logfile);
            }

            NativeMemory.Free(logfile);
            if (_trace == ulong.MaxValue || _trace == 0xFFFFFFFF)
            {
                Stop();
                return $"could not read the trace session (error {Marshal.GetLastPInvokeError()}).";
            }

            _pump = new Thread(() =>
            {
                var handle = _trace;
                ProcessTrace(&handle, 1, 0, 0); // blocks until the session stops
            })
            {
                IsBackground = true,
                Name = "etw",
            };
            _pump.Start();
            return null;
        }
        finally
        {
            NativeMemory.Free(props);
        }
    }

    /// <summary>What Windows refused to trace, with its error code.</summary>
    public readonly Dictionary<string, uint> Refused = [];

    /// <summary>The exceptions come from the diagnostics port of each .NET process, not from a trace session of Windows.</summary>
    public bool Ports { get; private set; }

    /// <summary>--ports: use those ports although Windows would allow a trace session.</summary>
    private bool PortsOnly { get; }

    private Timer? _ports;
    private readonly object _portGate = new();
    private readonly Dictionary<int, Port> _portOf = []; // the watched processes that offer the port, by pid
    private readonly List<EventPipe> _sessions = [];     // also the ended ones: what they lost belongs to the report
    private bool _disposed;
    private int _looking;

    private sealed class Port
    {
        public long Created; // a pid is given to another process once its own has ended
        public long TriedAt;
        public bool Waiting, Answered, Over;
        public string? Problem;
    }

    /// <summary>The watched processes that have no such port (.NET Framework, or no .NET at all), by name.</summary>
    public List<string> WithoutPort()
    {
        var offered = EventPipe.Available();
        lock (_portGate) return WatchedRunning().Where(p => !_portOf.ContainsKey(p.pid) && !offered.Contains(p.pid)).Select(p => $"{p.name} ({p.pid})").ToList();
    }

    /// <summary>The watched processes that have one and whose exceptions are not received all the same, each with the reason.</summary>
    public List<string> PortProblems()
    {
        lock (_portGate) return WatchedRunning().Where(p => _portOf.TryGetValue(p.pid, out var port) && port.Problem != null).Select(p => $"{p.name} ({p.pid}): {_portOf[p.pid].Problem}").ToList();
    }

    private bool HasPort(int pid)
    {
        lock (_portGate) return _portOf.TryGetValue(pid, out var port) && port.Answered;
    }

    /// <summary>
    /// Connects to every watched process that offers its diagnostics port and is not connected yet: also ones started
    /// since, and every few seconds again ones that refused. Each on a thread of its own: one that stands still holds
    /// up neither the others nor the command.
    /// </summary>
    private void LookForPorts(bool wait)
    {
        if (Interlocked.Exchange(ref _looking, 1) != 0) return;
        var asked = new List<Thread>();
        try
        {
            var offered = EventPipe.Available();
            var now = Environment.TickCount64;
            lock (_portGate)
            {
                if (_disposed) return;
                foreach (var p in ProcessSnapshot.Take())
                {
                    Belongs(p.Pid, p.CreateTime, p.Name);
                    if (!offered.Contains(p.Pid) || p.Pid == Environment.ProcessId || !Watched(p.Pid)) continue;
                    if (_portOf.TryGetValue(p.Pid, out var known) && known.Created == p.CreateTime && (known.Waiting || known.Answered || now - known.TriedAt < 5000)) continue;
                    var port = _portOf[p.Pid] = new Port { Created = p.CreateTime, TriedAt = now, Waiting = true, Problem = known?.Created == p.CreateTime ? known.Problem : null };
                    var thread = new Thread(() => Ask(p.Pid, port)) { IsBackground = true, Name = "eventpipe-ask" };
                    thread.Start();
                    asked.Add(thread);
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Stat("port: " + ex.Message); // the next look goes on: an exception on a timer's thread would end agentprobe
        }
        finally
        {
            Volatile.Write(ref _looking, 0);
        }

        if (wait) asked.ForEach(t => t.Join(7000)); // longer than the two limits of EventPipe.Start together
    }

    private void Ask(int pid, Port port)
    {
        try
        {
            // Keyword Exception (with the stack of the throw, which the runtime always adds), level error.
            Connected(port, EventPipe.Start(pid, [("Microsoft-Windows-DotNETRuntime", 0x8000, 2)], e => PortEvent(pid, e), why =>
            {
                Stat("port: " + why);
                lock (_portGate) (port.Waiting, port.Over, port.Problem) = (false, true, port.Answered && why == "the process ended" ? null : why);
            }, late: session => Connected(port, session)));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Stat("port refused: " + ex.Message);
            lock (_portGate)
            {
                port.Waiting = ex is EventPipe.NoAnswerException && !port.Answered && !port.Over; // its answer is still waited for
                if (!port.Answered) port.Problem = ex.Message.TrimEnd('.') + (ex.InnerException is UnauthorizedAccessException && !Environment.IsPrivilegedProcess ? " (one that runs as another user or elevated needs an elevated target)" : "");
            }
        }
    }

    private void Connected(Port port, EventPipe session)
    {
        lock (_portGate)
        {
            if (!_disposed)
            {
                _sessions.Add(session);
                (port.Waiting, port.Answered, port.Problem) = (false, true, null);
                return;
            }
        }

        ThreadPool.QueueUserWorkItem(_ => session.Dispose()); // the trace was stopped while this process was asked
    }

    /// <summary>Notes which process a pid belongs to now; what was known of the one before is no longer said of it.</summary>
    private void Belongs(int pid, long created, string name)
    {
        if (_created.TryGetValue(pid, out var before) && before == created) return;
        if (before != 0) _passedOn[pid] = true;
        _created[pid] = created;
        _names[pid] = name;
        _processes.TryRemove(pid, out _);
        FirstException.TryRemove(pid, out _);
    }

    private readonly ConcurrentDictionary<int, long> _created = new();  // pid -> when its process was created
    private readonly ConcurrentDictionary<int, bool> _passedOn = new(); // pids that another process has by now: not the one that was named

    private void PortEvent(int pid, EventPipe.Event e)
    {
        Interlocked.Increment(ref Events);
        if (e.Id != 80) return; // ExceptionThrown: type, message, ...
        FirstException.TryAdd(pid, e.TimeUtc);
        var type = EventPipe.Text(e.Payload, out var used);
        var message = EventPipe.Text(e.Payload.AsSpan(used), out _).ReplaceLineEndings(" ");
        if (type.Length == 0) return;
        var what = message.Length > 0 ? $"{type}: {message}" : type;
        _ = Watched(pid); // names the process for the rows
        Count(pid, ".NET throw", what, 0xE0434352);
        Burst(pid, what, e.TimeUtc);
        if (Stacks && e.Stack.Length > 0) _throwStacks.TryAdd((_processes.TryGetValue(pid, out var known) ? known.name : pid.ToString(), what), (pid, e.Stack, true, DateTime.UtcNow));
    }

    private void Enabled(string what, uint rc)
    {
        if (rc != 0) Refused[what] = rc;
    }

    /// <summary>"files and registry (access denied: needs agentprobe elevated on the target)", or "" when everything asked for is traced.</summary>
    public string NotTraced => Refused.Count == 0 ? "" :
        string.Join(" and ", Refused.Keys) + (Refused.Values.All(rc => rc == 5) ? " (access denied: needs agentprobe elevated on the target)" : $" (error {string.Join(", ", Refused.Values.Distinct())})");

    /// <summary>What is being traced: "files, registry, DNS lookups, TCP connects" less what Windows refused.</summary>
    public string Traced => string.Join(", ", new[] { Files ? "files" : null, Registry ? "registry" : null, Network ? "DNS lookups" : null, Network ? "TCP connects" : null, Exceptions ? ".NET exceptions" : null }
        .Where(x => x != null && !Refused.ContainsKey(x!)));

    /// <summary>Enables a provider for the given event ids only (EVENT_FILTER_TYPE_EVENT_ID, Windows 8.1 and later).</summary>
    /// <param name="stackTrace">Also have Windows record the stack of the thread with each event (EVENT_ENABLE_PROPERTY_STACK_TRACE).</param>
    internal static uint EnableOnly(ulong session, Guid* provider, ushort[] ids, ulong keywords = 0, bool stackTrace = false)
    {
        var filterSize = 4 + (2 * ids.Length);
        var filter = stackalloc byte[filterSize];          // EVENT_FILTER_EVENT_ID: FilterIn, reserved, count, ids
        filter[0] = 1;
        filter[1] = 0;
        *(ushort*)(filter + 2) = (ushort)ids.Length;
        for (var i = 0; i < ids.Length; i++) *(ushort*)(filter + 4 + (2 * i)) = ids[i];
        var descriptor = stackalloc byte[16];              // EVENT_FILTER_DESCRIPTOR: pointer, size, type
        *(ulong*)descriptor = (ulong)filter;
        *(uint*)(descriptor + 8) = (uint)filterSize;
        *(uint*)(descriptor + 12) = 0x80000200;            // EVENT_FILTER_TYPE_EVENT_ID
        var parameters = stackalloc byte[48];              // ENABLE_TRACE_PARAMETERS
        new Span<byte>(parameters, 48).Clear();
        *(uint*)parameters = 2;                            // ENABLE_TRACE_PARAMETERS_VERSION_2
        if (stackTrace) *(uint*)(parameters + 4) = 0x4;    // EnableProperty: EVENT_ENABLE_PROPERTY_STACK_TRACE
        *(ulong*)(parameters + 32) = (ulong)descriptor;    // EnableFilterDesc
        *(uint*)(parameters + 40) = 1;                     // FilterDescCount
        return EnableTraceEx2(session, provider, 1, 5, keywords, 0, 0, (nint)parameters);
    }

    internal static void Fill(byte* props, int size)
    {
        new Span<byte>(props, size).Clear();
        *(uint*)props = (uint)size;        // Wnode.BufferSize
        *(uint*)(props + 40) = 1;           // Wnode.ClientContext: QPC timestamps
        *(uint*)(props + 44) = 0x00020000;  // Wnode.Flags: WNODE_FLAG_TRACED_GUID
        *(uint*)(props + 48) = 256;         // BufferSize (KB)
        *(uint*)(props + 52) = 16;          // MinimumBuffers
        *(uint*)(props + 56) = 128;         // MaximumBuffers
        *(uint*)(props + 64) = 0x00000100;  // LogFileMode: EVENT_TRACE_REAL_TIME_MODE
        *(uint*)(props + 68) = 1;           // FlushTimer: what has come is delivered every second, also from a quiet session
        *(uint*)(props + 116) = 120;        // LoggerNameOffset
    }

    private void Stop()
    {
        Control(1); // EVENT_TRACE_CONTROL_STOP
        if (_trace != ulong.MaxValue) CloseTrace(_trace);
        _trace = ulong.MaxValue;
    }

    public void Dispose()
    {
        _ports?.Dispose();
        List<EventPipe> sessions;
        lock (_portGate)
        {
            _disposed = true;
            sessions = [.. _sessions];
        }

        // Side by side: one that stands still takes a moment to give up on.
        var ending = sessions.Select(s => new Thread(s.Dispose) { IsBackground = true, Name = "eventpipe-end" }).ToList();
        ending.ForEach(t => t.Start());
        ending.ForEach(t => t.Join(4000));
        if (_session == 0) return;
        Stop();
        _session = 0;
        _pump?.Join(3000);
        if (_current == this) _current = null;
    }

    // ---------------------------------------------------------------- event handling (ETW thread)

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static void OnEvent(byte* record)
    {
        try
        {
            _current?.Handle(record);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // never let an exception cross into ETW; count it so `trace --debug` shows that something is wrong
            _current?.Stat("exception " + ex.GetType().Name + ": " + ex.Message);
        }
    }

    private void Handle(byte* record)
    {
        Events++;
        var pid = *(int*)(record + 12);
        var id = *(ushort*)(record + 40);
        var provider = new ReadOnlySpan<byte>(record + 24, 16);
        var isFile = provider.SequenceEqual(MemoryMarshal.AsBytes(new ReadOnlySpan<Guid>(in FileProvider)));
        if (!isFile && provider.SequenceEqual(MemoryMarshal.AsBytes(new ReadOnlySpan<Guid>(in ProcessProvider))))
        {
            if (*(ushort*)(record + 40) == 1) // ProcessStart
            {
                var started = (int)Number(record, "ProcessID");
                var image = Text(record, "ImageName");
                if (started != 0 && image.Length > 0)
                {
                    // The pid may have belonged to another program before; the start of one that was there when the
                    // trace began can come too. This event is written when the process is created.
                    var at = EventTime(record).ToFileTimeUtc();
                    if (_created.TryGetValue(started, out var before) && Math.Abs(at - before) < TimeSpan.TicksPerSecond / 10) at = before;
                    Belongs(started, at, Path.GetFileName(image));
                }
            }

            return;
        }

        var userData = *(byte**)(record + 96);
        var userLength = *(ushort*)(record + 86);
        Stat((isFile ? "file#" : "other#") + id);

        if (!isFile && provider.SequenceEqual(MemoryMarshal.AsBytes(new ReadOnlySpan<Guid>(in DnsProvider))))
        {
            // Written by the DNS client inside the process that asked, so the event's own process id is the asker.
            if (id != 3008 || !Watched(pid)) return;
            var status = Number(record, "QueryStatus");
            Stat("dns query completed, status " + status);
            if (status == 0) return;
            var name = Text(record, "QueryName");
            if (name.Length > 0) Count(pid, "dns", $"{name} ({DnsType(Number(record, "QueryType"))})", status);
            return;
        }

        if (!isFile && provider.SequenceEqual(MemoryMarshal.AsBytes(new ReadOnlySpan<Guid>(in ClrProvider))))
        {
            var thread = *(int*)(record + 8);
            if (id == 82)
            {
                // The runtime's own walk of the stack of the event just before it on this thread (the same process).
                if (!_awaitingWalk.TryRemove(thread, out var waiting) || waiting.pid != pid || userLength < 8) return;
                var frames = (int)Math.Min(*(uint*)(userData + 4), (uint)((userLength - 8) / 8));
                if (frames <= 0) return;
                var walked = new ulong[Math.Min(frames, 64)];
                for (var i = 0; i < walked.Length; i++) walked[i] = *(ulong*)(userData + 8 + (8 * i));
                _throwStacks.AddOrUpdate((waiting.process, waiting.what), (waiting.pid, walked, true, DateTime.UtcNow), (_, old) => old.fromRuntime ? old : (waiting.pid, walked, true, old.at));
                Stat(".net exception stack from the runtime");
                return;
            }

            if (id != 80 || !Watched(pid)) return;
            FirstException.TryAdd(pid, EventTime(record)); // when it was thrown, not when the event came (they come a second or so later)
            var type = Text(record, "ExceptionType");
            var message = Text(record, "ExceptionMessage").ReplaceLineEndings(" ");
            Stat(".net exception thrown");
            if (type.Length == 0) return;
            var what = message.Length > 0 ? $"{type}: {message}" : type;
            Count(pid, ".NET throw", what, 0xE0434352);
            Burst(pid, what, EventTime(record));
            if (Stacks)
            {
                // Every throw on a thread decides what the runtime's stack walk that follows it belongs to: a walk
                // that does not come (a lost buffer) must not end up with the next exception on that thread.
                var process = _processes.TryGetValue(pid, out var known) ? known.name : pid.ToString();
                if (!_throwStacks.ContainsKey((process, what)))
                {
                    if (EventStack(record) is { Length: > 0 } stack) _throwStacks.TryAdd((process, what), (pid, stack, false, DateTime.UtcNow));
                    _awaitingWalk[thread] = (process, what, pid);
                }
                else
                {
                    _awaitingWalk.TryRemove(thread, out _);
                }
            }

            return;
        }

        if (!isFile && provider.SequenceEqual(MemoryMarshal.AsBytes(new ReadOnlySpan<Guid>(in TcpProvider))))
        {
            var tcb = Pointer(record, "Tcb");
            var owner = (int)Number(record, "ProcessId");
            if (id == 1031) // connect proceeding: remember who asked, the failure may come in another process's context
            {
                if (_connecting.Count > 50000) _connecting.Clear();
                if (tcb != 0 && owner != 0) _connecting[tcb] = owner;
                return;
            }

            _connecting.TryRemove(tcb, out var asked);
            if (id == 1033) return; // connected: nothing to report
            if (owner == 0) owner = asked;
            Stat($"tcp connect failed #{id} pid {owner}");
            if (owner == 0 || !Watched(owner)) return;
            var status = id == 1045 ? 0xC00000B5 : Number(record, "Status"); // 1045: the connect request timed out
            Count(owner, "connect", Address(record, "RemoteAddress"), status);
            return;
        }

        if (isFile)
        {
            if (id == 12) // Create: remember it until its OperationEnd tells us how it went
            {
                if (!Watched(pid)) return;
                Stat("file create from watched pid");
                var path = Text(record, "FileName");
                if (path.Length == 0) Stat("file create without name, tdh error " + _lastTdhError);
                if (userLength < 8 || (path.Length == 0 && _lastTdhError == 0)) return;
                if (_pendingCreates.Count > 20000) _pendingCreates.Clear();
                _pendingCreates[*(ulong*)userData] = (pid, path);
            }
            else if (id == 24 && userLength >= 8 && _pendingCreates.TryRemove(*(ulong*)userData, out var create)) // OperationEnd; Irp is the first field
            {
                var status = Number(record, "Status");
                Stat("file end matched, status 0x" + status.ToString("X8"));
                if (status >= 0xC0000000 && create.path.Length == 0) _unnamed++;
                else if (status >= 0xC0000000) Count(create.pid, "file", FilePath(create.path), status);
            }

            return;
        }

        if (!Watched(pid)) return;
        var kind = id switch
        {
            1 => "reg create",
            2 => "reg open",
            3 => "reg delete",
            5 => "reg set",
            6 => "reg delete value",
            7 => "reg query",
            _ => null,
        };
        if (kind == null) return;
        var regStatus = Number(record, "Status");
        Stat("reg " + kind + " from watched pid, status 0x" + regStatus.ToString("X8"));
        if (regStatus < 0xC0000000) return;
        string key;
        if (id is 1 or 2)
        {
            var baseName = Text(record, "BaseName");
            var relative = Text(record, "RelativeName");
            key = baseName.Length > 0 && !relative.StartsWith('\\') ? baseName.TrimEnd('\\') + "\\" + relative : relative;
        }
        else
        {
            key = Text(record, "KeyName");
            var value = Text(record, "ValueName");
            if (value.Length > 0) key += " : " + value;
        }

        if (key.Length > 0) Count(pid, kind, RegistryPath(key), regStatus);
    }

    /// <summary>When the event was written: EVENT_HEADER.TimeStamp, which ProcessTrace gives as a FILETIME.</summary>
    private static DateTime EventTime(byte* record)
    {
        var stamp = *(long*)(record + 16);
        return stamp > 0 ? DateTime.FromFileTimeUtc(stamp) : DateTime.UtcNow;
    }

        /// <summary>The stack Windows recorded with an event (EVENT_HEADER_EXT_TYPE_STACK_TRACE64), top first; null when there is none.</summary>
    private static ulong[]? EventStack(byte* record)
    {
        var count = *(ushort*)(record + 84);
        var items = *(byte**)(record + 88);
        for (var i = 0; i < count && items != null; i++)
        {
            var item = items + (16 * i);
            if (*(ushort*)(item + 2) != 6) continue; // EVENT_HEADER_EXT_TYPE_STACK_TRACE64: MatchId, then the addresses
            var size = *(ushort*)(item + 6);
            var data = *(byte**)(item + 8);
            if (size < 16 || data == null) return null;
            var stack = new ulong[Math.Min((size - 8) / 8, 64)];
            for (var k = 0; k < stack.Length; k++) stack[k] = *(ulong*)(data + 8 + (8 * k));
            return stack;
        }

        return null;
    }

    /// <summary>
    /// When each exception was thrown (the event's own time), to count its throws in bursts at report time: an async
    /// method throws the exception again at each await it passes on its way up, all within milliseconds, so one
    /// failure can be a dozen throws. The event does not say whether it is the same object; the time tells. Events of
    /// a real-time session do not come in time order, so the times are kept and sorted, not compared as they come.
    /// </summary>
    private readonly ConcurrentDictionary<(string process, string what), List<DateTime>> _throwTimes = new();

    private const int MaxThrowTimes = 5000;
    private static readonly TimeSpan BurstSpan = TimeSpan.FromMilliseconds(100);

    private void Burst(int pid, string what, DateTime at)
    {
        if (Full) return; // as Count
        var process = _processes.TryGetValue(pid, out var p) ? p.name : pid.ToString();
        var times = _throwTimes.GetOrAdd((process, what), _ => []);
        lock (times)
        {
            if (times.Count < MaxThrowTimes) times.Add(at);
        }
    }

    /// <summary>The bursts of one row: throws within 0.1 s of the first throw of a burst count once. Null when not known; "5000+" style when cut.</summary>
    private string? Bursts(Row row)
    {
        var (all, cut) = (new List<DateTime>(), false);
        foreach (var text in row.Texts)
        {
            if (!_throwTimes.TryGetValue((row.Process, text), out var list)) continue;
            lock (list)
            {
                all.AddRange(list);
                cut |= list.Count >= MaxThrowTimes;
            }
        }

        DateTime[] times = [.. all];
        if (times.Length == 0) return null;
        Array.Sort(times);
        var bursts = 1;
        var start = times[0];
        foreach (var t in times.Skip(1))
        {
            if (t - start <= BurstSpan) continue;
            bursts++;
            start = t;
        }

        bursts = Math.Min(bursts, row.Count); // the throws were counted a moment before: never more bursts than throws
        return cut ? $"{bursts}+" : bursts.ToString();
    }

    private void Count(int pid, string kind, string path, uint status)
    {
        if (Full) return;
        var process = _processes.TryGetValue(pid, out var p) ? p.name : pid.ToString();
        if (_failures.AddOrUpdate((process, kind, path, status), 1, (_, n) => n + 1) == 1) Interlocked.Add(ref _kept, path.Length);
    }

    /// <summary>
    /// Is this pid one of the processes asked for? The name comes from the trace's own process-start events (exact,
    /// and available even after the process has exited); only for a pid the trace knows nothing about is Windows asked.
    /// </summary>
    private bool Watched(int pid)
    {
        var now = Environment.TickCount64;
        if (_processes.TryGetValue(pid, out var known) && now - known.at < 3000) return known.watched;
        var resolved = _names.TryGetValue(pid, out var name);
        if (!resolved)
        {
            name = ImageName(pid);
            if (name != null)
            {
                _names[pid] = name;
                resolved = true;
            }
        }

        name ??= pid.ToString();
        var watched = pid != Environment.ProcessId
                      && (_filter.Count == 0 || _filter.Any(f => int.TryParse(f, out var n) ? pid == n && !_passedOn.ContainsKey(pid) : name.Contains(f.Replace(".exe", ""), StringComparison.OrdinalIgnoreCase)));

        // A resolved name stays valid until a process-start event replaces it; an unresolved one is retried soon.
        _processes[pid] = (name, watched, resolved ? long.MaxValue / 2 : now);
        return watched;
    }

    private static string? ImageName(int pid)
    {
        var h = Win32.OpenProcess(Win32.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == 0) return null;
        try
        {
            var path = Win32.GetProcessImagePath(h);
            return path == null ? null : Path.GetFileName(path);
        }
        finally
        {
            Win32.CloseHandle(h);
        }
    }

    /// <summary>
    /// Asks the session about itself (0) or stops it (1). Both answer with what it had to drop because it came faster
    /// than it could be read, which is kept: the report after a stop needs it too.
    /// </summary>
    private void Control(uint control)
    {
        var size = 120 + ((SessionName.Length + 1) * 2);
        var props = (byte*)NativeMemory.AllocZeroed((nuint)size);
        try
        {
            *(uint*)props = (uint)size;
            *(uint*)(props + 116) = 120;
            if (ControlTraceW(_session, null, props, control) != 0) return;
            LostEvents = Math.Max(LostEvents, *(uint*)(props + 88));   // EventsLost
            LostBuffers = Math.Max(LostBuffers, *(uint*)(props + 100)); // RealTimeBuffersLost
        }
        finally
        {
            NativeMemory.Free(props);
        }
    }

    /// <summary>What makes the report incomplete, for its first line; "" when nothing is missing.</summary>
    private string Incomplete()
    {
        if (_session != 0) Control(0);
        var lost = new[] { LostEvents > 0 ? $"{LostEvents} events" : "", LostBuffers > 0 ? $"{LostBuffers} buffers of events" : "" }.Where(x => x.Length > 0).ToList();
        var why = new List<string>();
        if (lost.Count > 0) why.Add($"{string.Join(" and ", lost)} were dropped under load");
        long dropped;
        lock (_portGate) dropped = _sessions.Sum(s => s.Lost);
        if (dropped > 0) why.Add($"at least {dropped} exceptions were dropped by the .NET runtime that threw them, which was faster than they could be read");
        if (_unnamed > 0) why.Add($"the path of {_unnamed} failed file opens could not be read");
        if (Full) why.Add($"counting stopped at {_failures.Count} distinct places or messages");
        return why.Count > 0 ? $"; ! INCOMPLETE: {string.Join(", and ", why)}, so failures may be missing below (trace one process, or fewer kinds)" : "";
    }

    private static ulong Pointer(byte* record, string property)
    {
        var buffer = stackalloc byte[16];
        return Property(record, property, buffer, 16, out var size) && size >= 8 ? *(ulong*)buffer : size == 4 ? *(uint*)buffer : 0;
    }

    /// <summary>A SOCKADDR property as "address:port".</summary>
    private static string Address(byte* record, string property)
    {
        var buffer = stackalloc byte[64];
        if (!Property(record, property, buffer, 64, out var size) || size < 8) return "?";
        var port = (buffer[2] << 8) | buffer[3];
        return *(ushort*)buffer switch
        {
            2 => $"{new System.Net.IPAddress(new ReadOnlySpan<byte>(buffer + 4, 4))}:{port}",
            23 when size >= 24 => $"[{new System.Net.IPAddress(new ReadOnlySpan<byte>(buffer + 8, 16))}]:{port}",
            _ => "?",
        };
    }

    private static string DnsType(uint type) => type switch
    {
        1 => "A",
        28 => "AAAA",
        5 => "CNAME",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        33 => "SRV",
        65 => "HTTPS",
        _ => "type " + type,
    };

    private static string Text(byte* record, string property)
    {
        var buffer = stackalloc byte[2048];
        if (Property(record, property, buffer, 2048, out var size)) return size >= 2 ? new string((char*)buffer) : "";
        if (_lastTdhError != 0 || size == 0) return "";
        var larger = (byte*)NativeMemory.Alloc(size + 2); // an event, and so a text in it, is at most 64 KB
        try
        {
            return Property(record, property, larger, size + 2, out size) ? new string((char*)larger) : "";
        }
        finally
        {
            NativeMemory.Free(larger);
        }
    }

    internal static uint Number(byte* record, string property)
    {
        var buffer = stackalloc byte[16];
        return Property(record, property, buffer, 16, out var size) && size >= 4 ? *(uint*)buffer : 0;
    }

    internal static bool Property(byte* record, string property, byte* buffer, uint capacity, out uint size)
    {
        size = 0;
        fixed (char* name = property)
        {
            var descriptor = stackalloc ulong[2]; // PROPERTY_DATA_DESCRIPTOR { name pointer, array index + reserved }
            descriptor[0] = (ulong)name;
            descriptor[1] = 0xFFFFFFFF; // ArrayIndex = ULONG_MAX: not an array element
            _lastTdhError = TdhGetPropertySize(record, 0, 0, 1, descriptor, out size);
            if (_lastTdhError != 0 || size == 0 || size > capacity - 2) return false;
            new Span<byte>(buffer, (int)capacity).Clear();
            return (_lastTdhError = TdhGetProperty(record, 0, 0, 1, descriptor, size, buffer)) == 0;
        }
    }

    // ---------------------------------------------------------------- names

    /// <summary>\Device\HarddiskVolume3 -> C: for every drive letter.</summary>
    internal static Dictionary<string, string> DeviceMap()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var target = stackalloc char[512];
        for (var letter = 'A'; letter <= 'Z'; letter++)
        {
            var drive = letter + ":";
            if (QueryDosDeviceW(drive, target, 512) > 0) map[new string(target)] = drive;
        }

        return map;
    }

    private string FilePath(string devicePath)
    {
        foreach (var (device, drive) in _devices)
        {
            if (devicePath.StartsWith(device + "\\", StringComparison.OrdinalIgnoreCase)) return drive + devicePath[device.Length..];
        }

        return devicePath;
    }

    private string RegistryPath(string key)
    {
        if (key.StartsWith(@"\REGISTRY\MACHINE", StringComparison.OrdinalIgnoreCase)) return "HKLM" + key[17..];
        if (_userSid.Length > 0 && key.StartsWith(@"\REGISTRY\USER\" + _userSid + "_Classes", StringComparison.OrdinalIgnoreCase)) return @"HKCU\Software\Classes" + key[(15 + _userSid.Length + 8)..];
        if (_userSid.Length > 0 && key.StartsWith(@"\REGISTRY\USER\" + _userSid, StringComparison.OrdinalIgnoreCase)) return "HKCU" + key[(15 + _userSid.Length)..];
        if (key.StartsWith(@"\REGISTRY\USER", StringComparison.OrdinalIgnoreCase)) return "HKU" + key[14..];
        return key;
    }

    public static string StatusName(uint status) => status switch
    {
        0xE0434352 => "EXCEPTION THROWN",
        87 => "DNS: INVALID QUERY (87)",
        9003 => "DNS: NAME DOES NOT EXIST",
        9501 => "DNS: NO RECORD OF THAT TYPE",
        1460 => "DNS: TIMEOUT",
        9002 => "DNS: SERVER FAILURE",
        9005 => "DNS: REFUSED",
        1214 => "DNS: INVALID NAME",
        11001 => "DNS: HOST NOT FOUND",
        0xC0000236 => "CONNECTION REFUSED",
        0xC00000B5 => "CONNECT TIMEOUT",
        0xC000023C => "NETWORK UNREACHABLE",
        0xC000023D => "HOST UNREACHABLE",
        0xC000023F => "PORT UNREACHABLE",
        0xC0000241 => "CONNECTION ABORTED",
        0xC000020C => "CONNECTION DISCONNECTED",
        0xC0000034 => "NAME NOT FOUND",
        0xC000003A => "PATH NOT FOUND",
        0xC000000F => "NO SUCH FILE",
        0xC0000022 => "ACCESS DENIED",
        0xC0000043 => "SHARING VIOLATION",
        0xC0000035 => "NAME COLLISION",
        0xC00000BA => "IS A DIRECTORY",
        0xC0000103 => "NOT A DIRECTORY",
        0xC0000056 => "DELETE PENDING",
        0xC0000033 => "NAME INVALID",
        0xC0000061 => "PRIVILEGE NOT HELD",
        0xC0000054 => "LOCK CONFLICT",
        0xC000007F => "DISK FULL",
        0xC00000A2 => "WRITE PROTECTED",
        0xC0000121 => "CANNOT DELETE",
        0xC0000279 => "REPARSE / STOPPED ON SYMLINK",
        0xC000017C => "KEY DELETED",
        0xC0000023 => "BUFFER TOO SMALL",
        < 0x10000 => $"DNS: error {status}", // DNS statuses are Win32 errors; the others are NTSTATUS codes
        _ => $"0x{status:X8}",
    };

    public string Report(System.Text.RegularExpressions.Regex? re, string? statusFilter, int max)
    {
        var each = _failures.Select(kv => (kv.Key.process, kv.Key.kind, kv.Key.path, kv.Key.status, count: kv.Value)).ToList();
        var all = Rows(each);
        var sb = new StringBuilder();
        var age = DateTime.UtcNow - StartedUtc;
        sb.Append($"tracing {Description} for {Format.Duration(age)}: {Events} events seen, {all.Sum(f => f.Count)} failures in {all.Count} distinct places{(all.Any(f => f.Status == 0xE0434352) ? " or messages" : "")}" + Incomplete() +
                  (age < TimeSpan.FromSeconds(5) ? " (events come about a second after they happen: the last second may be missing)" : "") + "\n");
        if (NotTraced.Length > 0) sb.Append($"NOT traced: {NotTraced}. Failures of those kinds are missing from this report, not absent.\n");
        // From when on each watched process's exceptions were seen: one thrown before its runtime took the trace is not.
        if (Exceptions && !Refused.ContainsKey(".NET exceptions") && _filter.Count > 0)
        {
            var watched = WatchedRunning().Where(p => !Ports || HasPort(p.pid) || FirstException.ContainsKey(p.pid)).ToList(); // the others are named below
            var parts = watched.Take(6).Select(p => FirstException.TryGetValue(p.pid, out var first)
                ? $"{p.name} ({p.pid}) thrown {Format.Duration(first - StartedUtc)} after the start"
                : $"{p.name} ({p.pid}) none yet (it threw none, or its runtime has not taken the trace yet)").ToList();
            if (parts.Count > 0)
                sb.Append("first .NET exception seen: " + string.Join("; ", parts) + (watched.Count > 6 ? $"; and {watched.Count - 6} more processes" : "") +
                          " (an exception thrown earlier may not have been seen: a runtime takes the trace a moment after the start)\n");
        }

        if (Ports && WithoutPort() is { Count: > 0 } none && _filter.Count > 0)
            sb.Append($"no exceptions can be seen of {string.Join(", ", none.Take(6))}{(none.Count > 6 ? $" and {none.Count - 6} more" : "")}: {(none.Count == 1 ? "it offers" : "they offer")} no .NET diagnostics port: not .NET Core 3 or later, or the port is switched off (.NET Framework needs agentprobe elevated on the target)\n");
        if (Ports && PortProblems() is { Count: > 0 } problems)
            sb.Append($"no exceptions are received from {string.Join("; ", problems.Take(6))}{(problems.Count > 6 ? $"; and {problems.Count - 6} more" : "")}\n");
        if (all.Count == 0)
        {
            sb.Append(Events == 0 ? "no events yet: is the process running, and did it do anything since `trace start`?\n" : $"no failure of what was traced ({Traced}) by the watched processes was seen\n");
            return sb.ToString();
        }

        sb.Append("by result: " + string.Join(", ", all.GroupBy(f => f.Status).OrderByDescending(g => g.Sum(f => f.Count)).Select(g => $"{StatusName(g.Key)} x{g.Sum(f => f.Count)}")) + "\n");

        IEnumerable<(string process, string kind, string path, uint status, int count)> rows = each;
        if (statusFilter != null) rows = rows.Where(f => StatusName(f.status).Contains(statusFilter.Replace("notfound", "NOT FOUND").Replace("denied", "DENIED"), StringComparison.OrdinalIgnoreCase));
        if (re != null) rows = rows.Where(f => re.IsMatch(f.path) || re.IsMatch(f.process));

        // "Not found" on a probe is usually harmless and there are hundreds of them; real blockers come first.
        // A connection that cannot be made is a blocker too; "no AAAA record" is as harmless as a probe for a file.
        static int Rank(uint s) => s is 0xC0000022 or 0xC0000043 or 0xC0000061 or 0xC000007F or 0xC00000A2 or 0xC0000054 or 0xC0000236 or 0xC00000B5 or 0xC000023C or 0xC000023D or 0xC000023F ? 0
            : s is 0xC0000034 or 0xC000003A or 0xC000000F or 9501 ? 2 : 1;
        var ordered = Rows(rows).OrderBy(f => Rank(f.Status)).ThenBy(f => f.Kind.StartsWith("reg", StringComparison.Ordinal)).ThenByDescending(f => f.Count).ToList();
        if (ordered.Count == 0)
        {
            sb.Append($"none of the {all.Count} places matches {string.Join(" and ", new[] { re != null ? $"--grep {re}" : "", statusFilter != null ? $"--status {statusFilter}" : "" }.Where(x => x.Length > 0))}\n");
            return sb.ToString();
        }

        // Exceptions an async method threw again on its way up: their throws, and in how many bursts they came.
        var shown = ordered.Take(max).ToList();
        var bursts = shown.ToDictionary(f => f, f => f.Status == 0xE0434352 ? Bursts(f) : null);
        var anyRethrown = shown.Any(f => bursts[f] is { } b && int.TryParse(b.TrimEnd('+'), out var n) && n < f.Count);
        var t = anyRethrown ? new Table("RESULT", ">N", ">BURSTS", "PROCESS", "WHAT", "PATH") : new Table("RESULT", ">N", "PROCESS", "WHAT", "PATH");
        foreach (var f in shown)
        {
            if (anyRethrown) t.Add(StatusName(f.Status), f.Count, bursts[f] ?? "", f.Process, f.Kind, f.Shown);
            else t.Add(StatusName(f.Status), f.Count, f.Process, f.Kind, f.Shown);
        }

        sb.Append(t.ToString());
        if (anyRethrown)
            sb.Append("BURSTS: throws of the same exception within 0.1 s of a burst's first count once. An async method throws an exception again at each await it passes on its way up, within milliseconds: then each burst is likely one failure thrown about N/BURSTS times. BURSTS is an estimate of the failures: ones less than 0.1 s apart count together, and one whose throws take longer than 0.1 s counts more than once.\n");
        if (ordered.Count > max) sb.Append($"… {ordered.Count - max} more places (--grep <text>, --status denied|notfound, or --max N)\n");
        if (Stacks) sb.Append(ThrowSites(ordered.Take(max).Where(f => f.Status == 0xE0434352).Select(FirstThrown).ToList()));
        return sb.ToString();
    }

    /// <summary>One line of the report: a place, or the messages of an exception that differ only in numbers.</summary>
    private sealed record Row(string Process, string Kind, uint Status, int Count, List<string> Texts)
    {
        public string Shown => Format.Clip(Texts[0], 150) + (Texts.Count > 1 ? $" [and {Texts.Count - 1} more message{(Texts.Count == 2 ? "" : "s")} that differ{(Texts.Count == 2 ? "s" : "")} only in numbers]" : "");
    }

    /// <summary>A message with a number in it is another text at each throw, and still the same exception: one row, its most frequent text first.</summary>
    private static List<Row> Rows(IEnumerable<(string process, string kind, string path, uint status, int count)> each) =>
        each.GroupBy(f => (f.process, f.kind, f.status, text: f.status == 0xE0434352 ? LineFold.Shape(f.path) : f.path))
            .Select(g => new Row(g.Key.process, g.Key.kind, g.Key.status, g.Sum(f => f.count), g.OrderByDescending(f => f.count).ThenBy(f => f.path, StringComparer.Ordinal).Select(f => f.path).ToList())).ToList();

    /// <summary>The text of a row whose stack was recorded first.</summary>
    private (string process, string what) FirstThrown(Row row) =>
        (row.Process, row.Texts.Where(t => _throwStacks.ContainsKey((row.Process, t))).MinBy(t => _throwStacks[(row.Process, t)].at) ?? row.Texts[0]);

    /// <summary>
    /// `trace --stacks`: where each listed exception was first thrown, as the top frames of its stack, named by
    /// reading the live process (its .NET methods through the runtime's own data, other code as module+offset). The
    /// throwing machinery of Windows and the runtime is left off the top.
    /// </summary>
    private string ThrowSites(List<(string process, string what)> rows)
    {
        if (rows.Count == 0) return "";
        const int most = 8;
        var sb = new StringBuilder("where each was first thrown (top frames; the runtime's own throwing code left out):\n");
        foreach (var group in rows.Take(most).GroupBy(r => _throwStacks.TryGetValue(r, out var s) ? s.pid : 0))
        {
            var pid = group.Key;
            Dictionary<ulong, string>? names = null;
            string? problem = null;
            long pausedMs = 0;
            if (pid != 0)
            {
                // The process must be the one that threw: a pid is reused once its process has ended.
                var firstThrow = group.Where(r => _throwStacks.ContainsKey(r)).Min(r => _throwStacks[r].at);
                var now = Native.ProcessSnapshot.Take().FirstOrDefault(p => p.Pid == pid);
                if (now == null || now.StartTimeUtc is not { } started || started > firstThrow)
                {
                    problem = "the process has ended since: its frames can only be named while it runs";
                }
                else
                {
                    var addresses = group.SelectMany(r => _throwStacks.TryGetValue(r, out var t) ? t.stack : []).Distinct().ToList();
                    names = NameFrames(pid, addresses, out problem, out pausedMs);
                }
            }

            foreach (var (process, what) in group)
            {
                sb.Append("  ").Append(Format.Clip(what, 120)).Append('\n');
                if (!_throwStacks.TryGetValue((process, what), out var found))
                {
                    sb.Append("     (no stack was recorded for it)\n");
                    continue;
                }

                if (names == null)
                {
                    sb.Append("     (").Append(problem ?? "its frames could not be named").Append(")\n");
                    continue;
                }

                var frames = found.stack.Select(a => names.GetValueOrDefault(a, $"0x{a:X}")).ToList();
                var start = frames.FindIndex(f => !Machinery(f));
                var shown = (start < 0 ? frames : frames.Skip(start)).Take(5).ToList();
                foreach (var f in shown) sb.Append("     at ").Append(Format.Clip(f, 150)).Append('\n');
                if (shown.Count == 0) sb.Append("     (only the runtime's own frames were recorded)\n");
            }

            if (names != null && pausedMs > 0) sb.Append($"  (pid {pid} was paused for {pausedMs} ms to name its frames)\n");
        }

        if (rows.Count > most) sb.Append($"  … {rows.Count - most} more exceptions listed above: their frames are not shown here (--grep or --max narrows the report to them)\n");
        return sb.ToString();

        // Windows' exception dispatch and the runtime's throwing code, above the frame that threw.
        static bool Machinery(string frame) =>
            frame.StartsWith("ntdll", StringComparison.OrdinalIgnoreCase) || frame.StartsWith("KERNELBASE", StringComparison.OrdinalIgnoreCase) ||
            frame.StartsWith("kernel32", StringComparison.OrdinalIgnoreCase) || frame.StartsWith("coreclr", StringComparison.OrdinalIgnoreCase) ||
            frame.StartsWith("clr!", StringComparison.OrdinalIgnoreCase) || frame.StartsWith("clr+", StringComparison.OrdinalIgnoreCase) ||
            frame.StartsWith("clrjit", StringComparison.OrdinalIgnoreCase) || frame.StartsWith("mscorwks", StringComparison.OrdinalIgnoreCase) ||
            frame.StartsWith("System.Runtime.EH.", StringComparison.Ordinal) || frame.StartsWith("Internal.Runtime.", StringComparison.Ordinal) ||
            frame.StartsWith("System.Runtime.ExceptionServices.", StringComparison.Ordinal) || frame.StartsWith("0x", StringComparison.Ordinal);
    }

    /// <summary>Names instruction pointers of a live process: a .NET method by its signature, other code as module+offset.</summary>
    internal static Dictionary<ulong, string>? NameFrames(int pid, List<ulong> addresses, out string? problem, out long pausedMs)
    {
        problem = null;
        pausedMs = 0;
        nint suspender = 0;
        var held = false;
        var locked = false;
        try
        {
            ManagedThreads.Warm(pid); // what reading needs is loaded while the process still runs
            suspender = Native.Win32.OpenProcess(0x0800, false, pid); // PROCESS_SUSPEND_RESUME
            Monitor.Enter(InspectTools.DbgHelpLock, ref locked); // a dump that starts now would take our pause for the program's own
            var paused = System.Diagnostics.Stopwatch.StartNew();
            // Paused while it is read, by our own means: those let it go on also when agentprobe ends in the middle.
            held = suspender != 0 && InspectTools.PauseProcess(suspender);
            if (!held) throw new InvalidOperationException("the process could not be paused to read it");
            using var target = Microsoft.Diagnostics.Runtime.DataTarget.AttachToProcess(pid, false);
            var modules = target.EnumerateModules().Select(m => (start: m.ImageBase, end: m.ImageBase + (ulong)m.ImageSize, name: Path.GetFileNameWithoutExtension(m.FileName ?? "?"))).ToList();
            using var runtime = target.ClrVersions.FirstOrDefault()?.CreateRuntime();
            var names = new Dictionary<ulong, string>();
            foreach (var a in addresses)
            {
                if (runtime?.GetMethodByInstructionPointer(a) is { } method && (method.Signature ?? method.Name) is { Length: > 0 } signature)
                {
                    names[a] = signature;
                    continue;
                }

                var m = modules.FirstOrDefault(x => a >= x.start && a < x.end);
                names[a] = m.name != null ? $"{m.name}+0x{a - m.start:X}" : $"0x{a:X}";
            }

            pausedMs = paused.ElapsedMilliseconds;
            return names;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            problem = Native.ProcessSnapshot.Take().Any(p => p.Pid == pid)
                ? $"its frames could not be named: {Format.Clip(ex.Message.ReplaceLineEndings(" "), 120)}"
                : "the process has ended since: its frames can only be named while it runs";
            return null;
        }
        finally
        {
            if (held) InspectTools.ResumeProcess(suspender);
            if (locked) Monitor.Exit(InspectTools.DbgHelpLock);
            if (suspender != 0) Native.Win32.CloseHandle(suspender);
        }
    }

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint StartTraceW(out ulong session, string name, byte* properties);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint ControlTraceW(ulong session, string? name, byte* properties, uint control);

    [LibraryImport("advapi32.dll")]
    private static partial uint EnableTraceEx2(ulong session, Guid* provider, uint control, byte level, ulong matchAny, ulong matchAll, uint timeout, nint parameters);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    internal static partial ulong OpenTraceW(byte* logfile);

    [LibraryImport("advapi32.dll")]
    internal static partial uint ProcessTrace(ulong* handles, uint count, nint start, nint end);

    [LibraryImport("advapi32.dll")]
    internal static partial uint CloseTrace(ulong handle);

    [LibraryImport("tdh.dll")]
    private static partial uint TdhGetPropertySize(byte* record, uint contextCount, nint context, uint count, ulong* descriptor, out uint size);

    [LibraryImport("tdh.dll")]
    private static partial uint TdhGetProperty(byte* record, uint contextCount, nint context, uint count, ulong* descriptor, uint size, byte* buffer);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint QueryDosDeviceW(string device, char* target, uint max);
}

internal static class AccessTraceTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("trace", "Capture", "Which file, registry, DNS and connect attempts FAIL for a process (Process Monitor, summarized)",
            """
            trace start [process names or pids ...] [--files] [--registry] [--network] [--exceptions [--stacks] [--ports]]
            trace [--grep TEXT] [--status denied|notfound|dns|refused|thrown] [--max 40]     report so far
            trace stop                                                                 final report and stop
              Start it, reproduce the problem, then read the report: every failed open/create/query grouped by result,
              process and path, with counts. ACCESS DENIED, SHARING VIOLATION and connections that are refused or
              time out are listed first; NAME NOT FOUND is common and often harmless (programs probe for optional
              files), so look there for the one path that matters: a missing config file, DLL, or registry value.
              Network: DNS lookups that fail (the name and record type: "NAME DOES NOT EXIST" is a wrong or
              unknown host name; "NO RECORD OF THAT TYPE" for AAAA is usually harmless) and TCP connects that fail
              (CONNECTION REFUSED: the host answered, nothing listens on that port; CONNECT TIMEOUT: no answer, a
              firewall or a host that is down).
              .NET exceptions (EXCEPTION THROWN): every exception a .NET process throws, with its type and message
              and how often, ALSO the ones the app catches and hides: the error behind "nothing happens" that no
              log and no crash shows. Many apps throw and catch a few as a matter of routine; look for the one
              that matches what you just did.
              --stacks (with --exceptions) also records the stack of the first throw of each, and the report gives
              its top frames under the table: the method that threw, without searching the code for it. They are
              named by reading the live process (it is paused for a moment, the answer says how long), so they
              must be asked for while it still runs.
              Without --files/--registry/--network/--exceptions all four are traced.
              Without administrator rights the exceptions of .NET Core 3 and later still come, from the diagnostics
              port each such process offers to programs of its own user (--ports uses it in any case); .NET
              Framework needs an elevated target. A process that does not answer there is named, with the reason.
              Messages of one exception that differ only in numbers are one line, which says so.
              Files and registry need agentprobe elevated on the target; Windows may allow the DNS and TCP part
              without. What Windows refused is named in every answer ("NOT traced: ..."): failures of those kinds
              are missing, not absent. The trace session is stopped when the agentprobe session ends.
              For timing/CPU questions use `wpr` instead; this command only reports failures.
            """, TraceAsync),
    ];

    /// <summary>One start or stop at a time: of two at once, one trace would run on with nobody to stop it.</summary>
    private static readonly SemaphoreSlim One = new(1, 1);

    private static async Task<int> TraceAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "files", "registry", "network", "exceptions", "stacks", "ports", "debug");
        var sub = a.Positionals.Count > 0 ? a.Positionals[0].ToLowerInvariant() : "report";
        // Before anything is stopped: a bad value refuses the whole command, and a running trace goes on.
        var max = EventTools.AtLeastOne(a, "max", 40);
        var re = EventTools.Pattern(a);
        if (sub == "start") EventTools.Refuse(a, "that filters the report (`trace`, `trace stop`), not what is traced.", "grep", "status", "max");
        else EventTools.Refuse(a, "what is traced is chosen with `trace start`.", "files", "registry", "network", "exceptions", "stacks", "ports");
        var tracer = ctx.Runtime.Tracer;
        switch (sub)
        {
            case "start":
            {
                var everything = !a.Flag("files") && !a.Flag("registry") && !a.Flag("network") && !a.Flag("exceptions");
                if (a.Flag("stacks") && !(everything || a.Flag("exceptions"))) return ctx.Fail("trace: --stacks is about .NET exceptions: it goes with --exceptions (or with tracing everything).");
                if (a.Flag("ports") && !a.Flag("exceptions")) return ctx.Fail("trace: --ports is about .NET exceptions: it goes with --exceptions.");

                foreach (var name in a.Positionals.Skip(1)) ProcessTools.NeedName(name);

                await One.WaitAsync(ctx.Ct);
                try
                {
                    // Only now, with nothing left to refuse: there is one trace at a time, so the running one ends here.
                    if (ctx.Runtime.Tracer is { } old)
                    {
                        ctx.Runtime.Tracer = null;
                        old.Dispose();
                        ctx.Runtime.Audit.Write("access trace stopped for a new one: " + old.Description);
                        ctx.Out.WriteLine($"[the trace of {old.Description} that was running was stopped, its report is gone]");
                    }

                    tracer = new AccessTracer(a.Positionals.Skip(1).ToList(), everything || a.Flag("files"), everything || a.Flag("registry"), everything || a.Flag("network"), everything || a.Flag("exceptions"), a.Flag("stacks"), a.Flag("ports"));
                    if (tracer.Start() is { } error) return ctx.Fail("trace: " + error);
                    if (ctx.Ct.IsCancellationRequested) tracer.Dispose(); // whoever asked is gone
                    ctx.Ct.ThrowIfCancellationRequested();
                    ctx.Runtime.Tracer = tracer;
                    ctx.Runtime.Audit.Write("access trace started: " + tracer.Description);
                }
                finally
                {
                    One.Release();
                }

                // A .NET runtime takes the trace a moment after it is started (in the field: seconds, for a big app
                // with --stacks); exceptions thrown before that are not seen, and a runtime does not say when it has
                // taken it. The answer comes after a moment of its own, says so, and the report says from when on
                // each watched process's exceptions were seen.
                var ready = "";
                if (tracer.Exceptions && !tracer.Refused.ContainsKey(".NET exceptions"))
                {
                    try
                    {
                        await Task.Delay(1000, ctx.Ct);
                    }
                    catch (OperationCanceledException)
                    {
                        // Broken off: a trace nobody was told of must not run on.
                        if (ctx.Runtime.Tracer == tracer) ctx.Runtime.Tracer = null;
                        tracer.Dispose();
                        throw;
                    }

                    ready = "\n.NET exceptions: a runtime takes the trace a moment after this, and one thrown before is not seen; for the processes named here, `trace` says when the first exception of each was thrown. " +
                            "Events come about a second after they happen: give `trace` that second after reproducing.";
                }

                ctx.Out.WriteLine($"tracing what fails ({tracer.Traced}) for {tracer.Description}. Reproduce the problem, then run `agentprobe trace`." +
                                  (tracer.Ports ? "\n.NET exceptions come from the diagnostics port of each process (agentprobe is not elevated there): .NET Core 3 and later only" +
                                                  (tracer.WithoutPort() is { Count: > 0 } none && a.Positionals.Count > 1 ? $"; none from {string.Join(", ", none.Take(6))}, which {(none.Count == 1 ? "has" : "have")} no such port" : "") + "." : "") +
                                  (tracer.PortProblems() is { Count: > 0 } problems ? $"\n! no exceptions are received from {string.Join("; ", problems.Take(6))}{(problems.Count > 6 ? $"; and {problems.Count - 6} more" : "")}" : "") +
                                  (tracer.NotTraced.Length > 0 ? $"\nNOT traced: {tracer.NotTraced}." : "") + ready);
                return 0;
            }

            case "stop":
                await One.WaitAsync(ctx.Ct);
                try
                {
                    tracer = ctx.Runtime.Tracer;
                    ctx.Runtime.Tracer = null;
                    tracer?.Dispose();
                }
                finally
                {
                    One.Release();
                }

                if (tracer == null) return ctx.Fail("trace: not running.");
                ctx.Out.Write(tracer.Report(re, a.Get("status"), max));
                ctx.Out.WriteLine("trace stopped");
                return 0;

            case "report" or "status":
                if (tracer == null) return ctx.Fail("trace: not running. Start it with: trace start <process>");
                if (a.Flag("debug"))
                {
                    foreach (var kv in tracer.Stats.OrderByDescending(kv => kv.Value).Take(40)) ctx.Out.WriteLine($"{kv.Value,8}  {kv.Key}");
                    if (tracer.Stats.Count > 40) ctx.Out.WriteLine($"… {tracer.Stats.Count - 40} rarer kinds not shown");
                    return 0;
                }

                ctx.Out.Write(tracer.Report(re, a.Get("status"), max));
                return 0;

            default:
                return ctx.Fail($"trace: unknown subcommand '{sub}'. Use start, stop, or nothing for a report.");
        }
    }
}
