using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using AgentProbe.Tools;

namespace AgentProbe.Native;

/// <summary>
/// What each handle of a process refers to: the file, registry key or named object, the process or thread a
/// Process/Thread handle points at, a socket. Each handle is copied into agentprobe for the moment it takes to ask
/// for its name; nothing in the other process changes.
/// </summary>
internal static unsafe partial class HandleNames
{
    public sealed class Result
    {
        /// <summary>(type, name) -> how many handles. An object without a name is "(unnamed)".</summary>
        public readonly Dictionary<(string type, string name), int> Counts = [];

        public int Total;

        /// <summary>Handles that could not be copied (a protected object) or asked: counted per type, never dropped.</summary>
        public readonly Dictionary<string, int> NotRead = new(StringComparer.Ordinal);

        /// <summary>File handles whose name query did not answer in time (a pipe with a read waiting on it).</summary>
        public int Blocked;

        /// <summary>File handles that were not asked at all: too many queries were waiting already.</summary>
        public int NotAsked;

        /// <summary>What each handle that was read refers to, when it was asked for (see `remember`).</summary>
        public Dictionary<nint, (string type, string name)>? ByHandle;

        /// <summary>The handles that are there and were not read, when it was asked for.</summary>
        public readonly HashSet<nint> Unread = [];
    }

    private const uint DUPLICATE_SAME_ACCESS = 0x2;

    /// <summary>Reads the names of the handles of one process. Null when the process cannot be opened for that.</summary>
    /// <summary>What turning kernel names into readable ones needs; made once for a run over many processes.</summary>
    public sealed class Names
    {
        public readonly Dictionary<string, string> Devices = AccessTracer.DeviceMap();
        public readonly Dictionary<int, string> Processes = ProcessSnapshot.Take().GroupBy(p => p.Pid).ToDictionary(g => g.Key, g => g.First().Name);
        public readonly string UserSid = System.Security.Principal.WindowsIdentity.GetCurrent().User?.Value ?? "";
    }

    /// <param name="remember">Keep which handle had which name, to compare this look with another one.</param>
    public static Result? Read(int pid, Func<string, bool> wantType, List<(nint handle, string type)>? handles = null, Names? names = null, bool remember = false)
    {
        var source = Win32.OpenProcess(Win32.PROCESS_DUP_HANDLE | Win32.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (source == 0) return null;
        var result = new Result();
        names ??= new Names();
        var devices = names.Devices;
        var processes = names.Processes;
        var userSid = names.UserSid;
        var self = GetCurrentProcess();
        try
        {
            foreach (var (handle, type) in handles ?? HandleSnapshot.HandlesOf(pid))
            {
                if (!wantType(type)) continue;
                result.Total++;
                // A Process or Thread handle is copied with the right to ask which one it is, which the original may lack.
                var asked = type switch { "Process" => 0x1000u, "Thread" => 0x0800u, _ => 0u }; // QUERY_LIMITED_INFORMATION
                nint copy = 0;
                if ((asked == 0 || !DuplicateHandle(source, handle, self, out copy, asked, false, 0)) &&
                    !DuplicateHandle(source, handle, self, out copy, 0, false, DUPLICATE_SAME_ACCESS))
                {
                    result.NotRead[type] = result.NotRead.GetValueOrDefault(type) + 1;
                    if (remember) result.Unread.Add(handle);
                    continue;
                }

                string? name;
                if (type == "File")
                {
                    // A name query on a synchronous pipe with a read pending waits for that read: ask on another
                    // thread and give up on it after a moment.
                    name = FileName(copy, devices, out var blocked, out var asking);
                    if (blocked)
                    {
                        if (asking) result.Blocked++;
                        else result.NotAsked++;
                        if (remember) result.Unread.Add(handle);
                        continue; // the copy now belongs to the abandoned query
                    }
                }
                else
                {
                    name = type switch
                    {
                        "Process" => ProcessName(copy, processes),
                        "Thread" => ThreadName(copy, processes),
                        _ => ObjectName(copy) is { } raw ? Friendly(type, raw, userSid) : null,
                    };
                }

                Win32.CloseHandle(copy);
                var key = (type, string.IsNullOrEmpty(name) ? "(unnamed)" : name);
                result.Counts[key] = result.Counts.GetValueOrDefault(key) + 1;
                if (remember) (result.ByHandle ??= [])[handle] = key;
            }
        }
        finally
        {
            Win32.CloseHandle(source);
        }

        return result;
    }

    // ------------------------------------------------------------------ names

    private static string? ObjectName(nint handle)
    {
        const int ObjectNameInformation = 1;
        var size = 2048u;
        var buffer = (byte*)NativeMemory.Alloc(size);
        try
        {
            var status = NtQueryObject(handle, ObjectNameInformation, buffer, size, out var needed);
            if (status < 0 && needed > size && needed < 1 << 16)
            {
                NativeMemory.Free(buffer);
                size = needed;
                buffer = (byte*)NativeMemory.Alloc(size);
                status = NtQueryObject(handle, ObjectNameInformation, buffer, size, out _);
            }

            if (status < 0) return null;
            var length = *(ushort*)buffer;
            var text = *(char**)(buffer + 8);
            return text == null || length == 0 ? null : new string(text, 0, length / 2);
        }
        finally
        {
            NativeMemory.Free(buffer);
        }
    }

    /// <summary>Kernel names as a person writes them: registry hives, Local\ and Global\ objects, drive letters, pipes.</summary>
    private static string Friendly(string type, string raw, string userSid)
    {
        if (raw.StartsWith(@"\REGISTRY\MACHINE", StringComparison.OrdinalIgnoreCase)) return "HKLM" + raw[17..];
        if (raw.StartsWith(@"\REGISTRY\USER\", StringComparison.OrdinalIgnoreCase))
        {
            var rest = raw[15..];
            if (userSid.Length > 0 && rest.StartsWith(userSid + "_Classes", StringComparison.OrdinalIgnoreCase)) return @"HKCU\Software\Classes" + rest[(userSid.Length + 8)..];
            if (userSid.Length > 0 && rest.StartsWith(userSid, StringComparison.OrdinalIgnoreCase)) return "HKCU" + rest[userSid.Length..];
            return @"HKU\" + rest;
        }

        if (raw.StartsWith(@"\BaseNamedObjects\", StringComparison.OrdinalIgnoreCase)) return @"Global\" + raw[18..];
        var local = raw.IndexOf(@"\BaseNamedObjects\", StringComparison.OrdinalIgnoreCase);
        if (raw.StartsWith(@"\Sessions\", StringComparison.OrdinalIgnoreCase) && local > 0) return @"Local\" + raw[(local + 18)..];
        return raw;
    }

    private static string FilePath(string raw, Dictionary<string, string> devices)
    {
        if (raw.StartsWith(@"\Device\NamedPipe\", StringComparison.OrdinalIgnoreCase)) return @"\\.\pipe\" + raw[18..];
        if (raw.Equals(@"\Device\Afd", StringComparison.OrdinalIgnoreCase) || raw.StartsWith(@"\Device\Afd\", StringComparison.OrdinalIgnoreCase)) return @"\Device\Afd (a socket)";
        foreach (var (device, drive) in devices)
        {
            if (raw.StartsWith(device, StringComparison.OrdinalIgnoreCase) && (raw.Length == device.Length || raw[device.Length] == '\\')) return drive + raw[device.Length..];
        }

        return raw;
    }

    /// <summary>
    /// "MyApp.exe(1234)" for a running process. An ended one is named without its id, so that a leak of handles to
    /// child processes that have ended shows as one line with a count ("MyChild.exe, ended  x400").
    /// </summary>
    private static string ProcessName(nint handle, Dictionary<int, string> processes)
    {
        var pid = GetProcessId(handle);
        if (pid == 0) return "(which process: not readable)";
        if (Win32.HasEnded(handle, out _)) return $"{EndedImageName(handle) ?? "?"}, ended";
        return $"{(processes.TryGetValue(pid, out var name) ? name : Path.GetFileName(Win32.GetProcessImagePath(handle) ?? "?"))}({pid})";
    }

    /// <summary>
    /// The file name of an ended process. QueryFullProcessImageName fails once a process has ended (error 31);
    /// ProcessImageFileName still answers, with the kernel's path, of which the file name is all that is needed.
    /// </summary>
    private static string? EndedImageName(nint process)
    {
        var buffer = stackalloc byte[1024];
        if (Win32.NtQueryInformationProcess(process, 27, buffer, 1024, out _) < 0) return null; // ProcessImageFileName: a UNICODE_STRING
        var length = *(ushort*)buffer;
        var text = *(char**)(buffer + 8);
        return text == null || length == 0 ? null : Path.GetFileName(new string(text, 0, length / 2));
    }

    /// <summary>A thread can end with 259 too, which is also what Windows says of one that still runs: that one is asked about directly.</summary>
    private static bool ThreadEnded(nint thread)
    {
        if (!GetExitCodeThread(thread, out var code)) return false;
        if (code != Win32.STILL_ACTIVE) return true;
        var terminated = 0u;
        return NtQueryInformationThread(thread, 20, &terminated, 4, out _) >= 0 && terminated != 0; // ThreadIsTerminated
    }

    private static string ThreadName(nint handle, Dictionary<int, string> processes)
    {
        var pid = GetProcessIdOfThread(handle);
        var tid = GetThreadId(handle);
        if (tid == 0) return "(which thread: not readable)";
        var ended = ThreadEnded(handle);
        var owner = pid != 0 && processes.TryGetValue(pid, out var name) ? $"{name}({pid})" : pid != 0 ? $"pid {pid}" : "?";
        return ended ? $"a thread of {owner} that has ended" : $"thread of {owner}";
    }

    // ------------------------------------------------------------------ file names, with a time limit

    private sealed class Query
    {
        public nint Handle;
        public string? Name;
        public readonly ManualResetEventSlim Done = new();
    }

    private static BlockingCollection<Query>? _queue;
    private static int _stuck; // query threads that are still waiting inside a name query

    private static readonly object QueryGate = new(); // commands run at the same time, and one queue serves them all

    private static string? FileName(nint handle, Dictionary<string, string> devices, out bool blocked, out bool asked)
    {
        lock (QueryGate) return FileNameNow(handle, devices, out blocked, out asked);
    }

    private static string? FileNameNow(nint handle, Dictionary<string, string> devices, out bool blocked, out bool asked)
    {
        (blocked, asked) = (false, true);
        if (Volatile.Read(ref _stuck) >= 8)
        {
            // Eight queries are still waiting; do not leave more threads behind.
            (blocked, asked) = (true, false);
            Win32.CloseHandle(handle);
            return null;
        }

        var queue = _queue;
        if (queue == null)
        {
            queue = _queue = new BlockingCollection<Query>();
            var q = queue;
            new Thread(() =>
            {
                foreach (var item in q.GetConsumingEnumerable())
                {
                    item.Name = ObjectName(item.Handle);
                    item.Done.Set();
                }
            }) { IsBackground = true, Name = "handle names" }.Start();
        }

        var query = new Query { Handle = handle };
        queue.Add(query);
        if (!query.Done.Wait(500))
        {
            // That thread now waits inside the query; it closes the copy if it ever comes back. The next query gets a new thread.
            blocked = true;
            Interlocked.Increment(ref _stuck);
            var stuck = queue;
            _queue = null;
            stuck.CompleteAdding();
            new Thread(() =>
            {
                query.Done.Wait();
                Win32.CloseHandle(query.Handle);
                Interlocked.Decrement(ref _stuck);
            }) { IsBackground = true }.Start();
            return null;
        }

        return query.Name is { } raw ? FilePath(raw, devices) : null;
    }

    [LibraryImport("kernel32.dll")]
    private static partial nint GetCurrentProcess();

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DuplicateHandle(nint sourceProcess, nint sourceHandle, nint targetProcess, out nint targetHandle, uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint options);

    [LibraryImport("ntdll.dll")]
    private static partial int NtQueryObject(nint handle, int infoClass, void* buffer, uint length, out uint returnLength);

    [LibraryImport("ntdll.dll")]
    private static partial int NtQueryInformationThread(nint thread, int infoClass, void* buffer, uint length, out uint returnLength);

    [LibraryImport("kernel32.dll")]
    private static partial int GetProcessId(nint process);

    [LibraryImport("kernel32.dll")]
    private static partial int GetThreadId(nint thread);

    [LibraryImport("kernel32.dll")]
    private static partial int GetProcessIdOfThread(nint thread);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetExitCodeThread(nint thread, out uint code);
}
