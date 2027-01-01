using System.Runtime.InteropServices;

namespace AgentProbe.Native;

internal sealed class ThreadEntry
{
    public int Tid { get; init; }
    public long KernelTime { get; init; }
    public long UserTime { get; init; }
    public long CreateTime { get; init; }
    public long StartAddress { get; init; }
    public int Priority { get; init; }
    public uint ContextSwitches { get; init; }
    public int State { get; init; }
    public int WaitReason { get; init; }
}

internal sealed class ProcessEntry
{
    public int Pid { get; init; }
    public int ParentPid { get; init; }
    public string Name { get; init; } = "";
    public int Threads { get; init; }
    public int Handles { get; init; }
    public int SessionId { get; init; }
    public long CreateTime { get; init; }
    public long KernelTime { get; init; }
    public long UserTime { get; init; }
    public long WorkingSet { get; init; }
    public long PeakWorkingSet { get; init; }
    public long PrivateBytes { get; init; }
    public long PeakPrivateBytes { get; init; }
    public long VirtualSize { get; init; }
    public long PagedPool { get; init; }
    public long NonPagedPool { get; init; }
    public long ReadBytes { get; init; }
    public long WriteBytes { get; init; }
    public long OtherBytes { get; init; }
    public uint PageFaults { get; init; }
    public uint HardFaults { get; init; }
    public List<ThreadEntry>? ThreadList { get; init; }

    public long CpuTime => KernelTime + UserTime;

    public DateTime? StartTimeUtc => CreateTime > 0 ? DateTime.FromFileTimeUtc(CreateTime) : null;
}

/// <summary>
/// One NtQuerySystemInformation(SystemProcessInformation) call returns every process with memory, handle,
/// thread and CPU counters without opening a single process handle, so it also sees protected processes.
/// </summary>
internal static unsafe class ProcessSnapshot
{
    private const int SystemProcessInformation = 5;
    private const int StatusInfoLengthMismatch = unchecked((int)0xC0000004);

    public static List<ProcessEntry> Take(bool includeThreads = false)
    {
        var size = 1u << 20;
        while (true)
        {
            var buffer = (byte*)NativeMemory.Alloc(size);
            try
            {
                var status = Win32.NtQuerySystemInformation(SystemProcessInformation, buffer, size, out var needed);
                if (status == StatusInfoLengthMismatch)
                {
                    size = Math.Max(size * 2, needed + (64u << 10));
                    continue;
                }

                if (status < 0) throw new InvalidOperationException($"NtQuerySystemInformation failed: 0x{status:X8}");
                return Parse(buffer, includeThreads);
            }
            finally
            {
                NativeMemory.Free(buffer);
            }
        }
    }

    /// <summary>
    /// The processes that <paramref name="pid"/> started, and what those started, as far as parent ids lead: one whose
    /// own parent has ended meanwhile cannot be found this way. Only those created at or after
    /// <paramref name="since"/>: a pid is used again, and an older process with that parent id is somebody else's child.
    /// </summary>
    /// <param name="until">When the pid belongs to another process by now, the creation time of that one: what is younger is its child.</param>
    public static List<ProcessEntry> Descendants(List<ProcessEntry> all, int pid, long since, long until = long.MaxValue)
    {
        var found = new List<ProcessEntry>();
        var parents = new Queue<(int pid, long since, long until)>([(pid, since, until)]);
        while (parents.TryDequeue(out var parent))
        {
            foreach (var p in all.Where(p => p.ParentPid == parent.pid && p.Pid != parent.pid && p.CreateTime >= parent.since && p.CreateTime < parent.until))
            {
                found.Add(p);
                parents.Enqueue((p.Pid, p.CreateTime, long.MaxValue));
            }
        }

        return found;
    }

    private static List<ProcessEntry> Parse(byte* p, bool includeThreads)
    {
        var list = new List<ProcessEntry>(400);
        while (true)
        {
            var next = *(uint*)p;
            var threads = (int)*(uint*)(p + 4);
            var nameLen = *(ushort*)(p + 56);
            var namePtr = *(char**)(p + 64);
            var pid = (int)*(long*)(p + 80);
            var name = namePtr != null ? new string(namePtr, 0, nameLen / 2) : (pid == 0 ? "Idle" : "?");

            List<ThreadEntry>? threadList = null;
            if (includeThreads)
            {
                threadList = new List<ThreadEntry>(threads);
                var t = p + 256;
                for (var i = 0; i < threads; i++, t += 80)
                {
                    threadList.Add(new ThreadEntry
                    {
                        KernelTime = *(long*)t,
                        UserTime = *(long*)(t + 8),
                        CreateTime = *(long*)(t + 16),
                        StartAddress = *(long*)(t + 32),
                        Tid = (int)*(long*)(t + 48),
                        Priority = *(int*)(t + 56),
                        ContextSwitches = *(uint*)(t + 64),
                        State = *(int*)(t + 68),
                        WaitReason = *(int*)(t + 72),
                    });
                }
            }

            list.Add(new ProcessEntry
            {
                Pid = pid,
                Name = name,
                Threads = threads,
                HardFaults = *(uint*)(p + 16),
                CreateTime = *(long*)(p + 32),
                UserTime = *(long*)(p + 40),
                KernelTime = *(long*)(p + 48),
                ParentPid = (int)*(long*)(p + 88),
                Handles = (int)*(uint*)(p + 96),
                SessionId = (int)*(uint*)(p + 100),
                VirtualSize = *(long*)(p + 120),
                PageFaults = *(uint*)(p + 128),
                PeakWorkingSet = *(long*)(p + 136),
                WorkingSet = *(long*)(p + 144),
                PagedPool = *(long*)(p + 160),
                NonPagedPool = *(long*)(p + 176),
                PrivateBytes = *(long*)(p + 184),
                PeakPrivateBytes = *(long*)(p + 192),
                ReadBytes = *(long*)(p + 232),
                WriteBytes = *(long*)(p + 240),
                OtherBytes = *(long*)(p + 248),
                ThreadList = threadList,
            });

            if (next == 0) break;
            p += next;
        }

        return list;
    }

    public static string ThreadStateName(int state) => state switch
    {
        0 => "init",
        1 => "ready",
        2 => "running",
        3 => "standby",
        4 => "terminated",
        5 => "wait",
        6 => "transition",
        7 => "deferred",
        _ => state.ToString(),
    };

    public static string WaitReasonName(int reason) => reason >= 0 && reason < WaitReasons.Length ? WaitReasons[reason] : reason.ToString();

    // KWAIT_REASON in declaration order (Windows 10/11); the index is the value the kernel reports.
    private static readonly string[] WaitReasons =
    [
        "Executive", "FreePage", "PageIn", "PoolAllocation", "DelayExecution", "Suspended", "UserRequest",
        "WrExecutive", "WrFreePage", "WrPageIn", "WrPoolAllocation", "WrDelayExecution", "WrSuspended", "WrUserRequest",
        "WrEventPair", "WrQueue", "WrLpcReceive", "WrLpcReply", "WrVirtualMemory", "WrPageOut", "WrRendezvous",
        "WrKeyedEvent", "WrTerminated", "WrProcessInSwap", "WrCpuRateControl", "WrCalloutStack", "WrKernel",
        "WrResource", "WrPushLock", "WrMutex", "WrQuantumEnd", "WrDispatchInt", "WrPreempted", "WrYieldExecution",
        "WrFastMutex", "WrGuardedMutex", "WrRundown", "WrAlertByThreadId", "WrDeferredPreempt", "WrPhysicalFault",
        "WrIoRing", "WrMdlCache", "WrRcu",
    ];
}

/// <summary>Per-process details that need a process handle (path, command line, user, integrity, GUI objects).</summary>
internal static unsafe partial class ProcessDetails
{
    public static nint Open(int pid, bool vmRead = false)
    {
        var access = Win32.PROCESS_QUERY_LIMITED_INFORMATION | (vmRead ? Win32.PROCESS_QUERY_INFORMATION | Win32.PROCESS_VM_READ : 0);
        return Win32.OpenProcess(access, false, pid);
    }

    public static string? CommandLine(nint h)
    {
        const int ProcessCommandLineInformation = 60;
        Win32.NtQueryInformationProcess(h, ProcessCommandLineInformation, null, 0, out var needed);
        if (needed == 0) return null;
        var buf = (byte*)NativeMemory.Alloc(needed);
        try
        {
            if (Win32.NtQueryInformationProcess(h, ProcessCommandLineInformation, buf, needed, out _) < 0) return null;
            var len = *(ushort*)buf;
            var str = *(char**)(buf + 8);
            return str == null ? null : new string(str, 0, len / 2);
        }
        finally
        {
            NativeMemory.Free(buf);
        }
    }

    public static (string? user, string? integrity, bool? elevated) TokenInfo(nint h)
    {
        if (!Win32.OpenProcessToken(h, 0x0008, out var token)) return (null, null, null); // TOKEN_QUERY
        try
        {
            string? user = null, integrity = null;
            bool? elevated = null;
            var buf = stackalloc byte[512];
            if (Win32.GetTokenInformation(token, 1, buf, 512, out _)) user = SidToName(*(nint*)buf); // TokenUser
            if (Win32.GetTokenInformation(token, 25, buf, 512, out _)) // TokenIntegrityLevel
            {
                var sid = (byte*)*(nint*)buf;
                var count = sid[1];
                var rid = *(uint*)(sid + 8 + (4 * (count - 1)));
                integrity = rid switch
                {
                    < 0x1000 => "untrusted",
                    < 0x2000 => "low",
                    < 0x3000 => "medium",
                    < 0x4000 => "high",
                    _ => "system",
                };
                elevated = rid >= 0x3000; // high or system integrity = running with administrator rights
            }

            return (user, integrity, elevated);
        }
        finally
        {
            Win32.CloseHandle(token);
        }
    }

    private static string? SidToName(nint sid)
    {
        var name = stackalloc char[256];
        var domain = stackalloc char[256];
        uint nl = 256, dl = 256;
        if (!Win32.LookupAccountSid(null, sid, name, ref nl, domain, ref dl, out _)) return null;
        var n = new string(name, 0, (int)nl);
        var d = new string(domain, 0, (int)dl);
        return d.Length > 0 && !d.Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase) ? $"{d}\\{n}" : n;
    }

    public static string? Architecture(nint h)
    {
        if (!Win32.IsWow64Process2(h, out var pm, out var nm)) return null;
        var m = pm == 0 ? nm : pm;
        return m switch
        {
            0x014c => "x86",
            0x8664 => "x64",
            0xAA64 => "arm64",
            0x01c4 => "arm",
            _ => $"0x{m:X}",
        };
    }

    public static (uint gdi, uint user) GuiObjects(nint h) => (Win32.GetGuiResources(h, 0), Win32.GetGuiResources(h, 1));

    /// <summary>
    /// UAC file and registry virtualization: on for a 32-bit program without a manifest that runs without
    /// administrator rights. Its writes to Program Files and HKLM then land in the user's VirtualStore, where
    /// nobody else sees them. Null when the token cannot be read.
    /// </summary>
    public static bool? Virtualized(nint h)
    {
        if (!Win32.OpenProcessToken(h, 0x0008, out var token)) return null; // TOKEN_QUERY
        try
        {
            uint on = 0;
            return Win32.GetTokenInformation(token, 24, &on, 4, out _) ? on != 0 : null; // TokenVirtualizationEnabled
        }
        finally
        {
            Win32.CloseHandle(token);
        }
    }

    /// <summary>How the process handles display scaling, as Windows sees it; null when it cannot be asked.</summary>
    public static string? DpiAwareness(nint h)
    {
        try
        {
            var context = GetDpiAwarenessContextForProcess(h);
            if (context == 0) return null;
            if (AreDpiAwarenessContextsEqual(context, -4) != 0) return "per-monitor v2 (scales itself on every monitor)";
            if (AreDpiAwarenessContextsEqual(context, -5) != 0) return "unaware, GDI scaled (Windows enlarges it; text stays sharp, images blur)";
            var dpi = GetSystemDpiForProcess(h);
            return GetAwarenessFromDpiAwarenessContext(context) switch
            {
                0 => "unaware (Windows enlarges its windows as bitmaps: blurry above 100%; it sees 96 DPI and scaled coordinates)",
                1 => $"system aware at {dpi} DPI ({dpi * 100 / 96}%): Windows enlarges it as a bitmap on a monitor with another scale",
                2 => "per-monitor v1 (scales itself; its dialogs and child windows may not)",
                _ => null,
            };
        }
        catch (EntryPointNotFoundException)
        {
            return null; // Windows 10 before 1803
        }
    }

    /// <summary>
    /// The environment block the process has now (its PEB's process parameters), as NAME=value strings. Null when
    /// it cannot be read (another user's or a protected process). A 32-bit process on 64-bit Windows has two: the
    /// one its own code reads and changes hangs on its 32-bit PEB, and that is the one read. Only when that fails
    /// is the 64-bit one given, with <paramref name="nativeSide"/> set: it is what the process was started with,
    /// before WOW64 gave it a ProgramFiles, CommonProgramFiles and PROCESSOR_ARCHITECTURE of its own.
    /// </summary>
    public static List<string>? EnvironmentOf(nint h, out bool nativeSide)
    {
        nativeSide = false;
        nint peb32 = 0;
        const int ProcessWow64Information = 26; // the address of the 32-bit PEB; 0 for a 64-bit process
        if (Win32.NtQueryInformationProcess(h, ProcessWow64Information, &peb32, (uint)sizeof(nint), out _) >= 0 && peb32 != 0)
        {
            // The 32-bit structures: PEB.ProcessParameters at 0x10; in those, Environment at 0x48 and EnvironmentSize at 0x290.
            uint parameters32 = 0, block32 = 0, size32 = 0;
            if (ReadProcessMemory(h, peb32 + 0x10, &parameters32, 4, out _) && parameters32 != 0 &&
                ReadProcessMemory(h, (nint)parameters32 + 0x48, &block32, 4, out _) && block32 != 0)
            {
                ReadProcessMemory(h, (nint)parameters32 + 0x290, &size32, 4, out _);
                if (ReadBlock(h, (nint)block32, size32) is { } own) return own;
            }

            nativeSide = true;
        }

        var info = stackalloc nint[6]; // PROCESS_BASIC_INFORMATION
        if (Win32.NtQueryInformationProcess(h, 0, info, (uint)(6 * sizeof(nint)), out _) < 0 || info[1] == 0) return null;
        nint parameters = 0, block = 0;
        nuint size = 0;
        if (!ReadProcessMemory(h, info[1] + 0x20, &parameters, (nuint)sizeof(nint), out _) || parameters == 0) return null; // PEB.ProcessParameters
        if (!ReadProcessMemory(h, parameters + 0x80, &block, (nuint)sizeof(nint), out _) || block == 0) return null;      // .Environment
        ReadProcessMemory(h, parameters + 0x3F0, &size, (nuint)sizeof(nuint), out _);                                    // .EnvironmentSize
        return ReadBlock(h, block, size);
    }

    private static List<string>? ReadBlock(nint h, nint block, nuint size)
    {
        if (size == 0 || size > 1 << 22) size = 1 << 16;
        var buffer = (char*)NativeMemory.Alloc(size + 4);
        try
        {
            if (!ReadProcessMemory(h, block, buffer, size, out var read) || read < 4) return null;
            var chars = (int)(read / 2);
            var list = new List<string>();
            var start = 0;
            for (var i = 0; i < chars; i++)
            {
                if (buffer[i] != '\0') continue;
                if (i == start) break; // the empty string that ends the block
                list.Add(new string(buffer, start, i - start));
                start = i + 1;
            }

            return list;
        }
        finally
        {
            NativeMemory.Free(buffer);
        }
    }

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ReadProcessMemory(nint process, nint address, void* buffer, nuint size, out nuint read);

    [LibraryImport("user32.dll")]
    private static partial nint GetDpiAwarenessContextForProcess(nint process);

    [LibraryImport("user32.dll")]
    private static partial int AreDpiAwarenessContextsEqual(nint a, nint b);

    [LibraryImport("user32.dll")]
    private static partial int GetAwarenessFromDpiAwarenessContext(nint context);

    [LibraryImport("user32.dll")]
    private static partial uint GetSystemDpiForProcess(nint process);

    /// <summary>
    /// The modules of a process, each with the file it is: the file Windows has mapped at that address, not the path
    /// the loader was given. For a 32-bit process the loader says C:\Windows\System32 where the file is the one in
    /// SysWOW64, and a version or a PDB read from that path would be the 64-bit DLL's. Where Windows names no mapped
    /// file, or it is on no drive letter (a network share), the loader's path stays.
    /// </summary>
    /// <param name="loaderPaths">Gets the loader's path of each module whose file has another path: what the program itself calls it.</param>
    public static List<(nint baseAddr, uint size, string path)> Modules(nint h, Dictionary<nint, string>? loaderPaths = null)
    {
        var result = new List<(nint, uint, string)>();
        var mods = new nint[1024];
        var count = 0;
        for (var attempt = 0; attempt < 4; attempt++)
        {
            fixed (nint* pm = mods)
            {
                if (!Win32.EnumProcessModulesEx(h, pm, (uint)(mods.Length * sizeof(nint)), out var needed, 3)) return result; // LIST_MODULES_ALL
                count = (int)(needed / sizeof(nint));
            }

            if (count <= mods.Length) break;
            mods = new nint[count + 64]; // more than fit: again, with room for what is loaded meanwhile
        }

        count = Math.Min(count, mods.Length);
        var devices = Tools.AccessTracer.DeviceMap();
        var name = stackalloc char[1024];
        for (var i = 0; i < count; i++)
        {
            var len = Win32.GetModuleFileNameEx(h, mods[i], name, 1024);
            var path = len > 0 ? new string(name, 0, (int)len) : "?";
            len = GetMappedFileName(h, mods[i], name, 1024);
            if (len > 0 && DrivePath(new string(name, 0, (int)len), devices) is { } mapped && !mapped.Equals(path, StringComparison.OrdinalIgnoreCase))
            {
                if (path != "?") loaderPaths?.TryAdd(mods[i], path);
                path = mapped;
            }

            Win32.GetModuleInformation(h, mods[i], out var info, (uint)sizeof(MODULEINFO));
            result.Add((mods[i], info.SizeOfImage, path));
        }

        return result;
    }

    /// <summary>\Device\HarddiskVolume3\Windows\x.dll as C:\Windows\x.dll; null when no drive letter stands for that device.</summary>
    private static string? DrivePath(string devicePath, Dictionary<string, string> devices)
    {
        foreach (var (device, drive) in devices)
        {
            if (devicePath.Length > device.Length && devicePath[device.Length] == '\\' && devicePath.StartsWith(device, StringComparison.OrdinalIgnoreCase)) return drive + devicePath[device.Length..];
        }

        return null;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "K32GetMappedFileNameW")]
    internal static partial uint GetMappedFileName(nint process, nint address, char* name, uint size);

    public static string ExitCodeName(uint code) => code switch
    {
        0 => "0",
        0xC0000005 => "0xC0000005 access violation",
        0xC00000FD => "0xC00000FD stack overflow",
        0xC0000409 => "0xC0000409 stack buffer overrun / fail-fast",
        0xC0000374 => "0xC0000374 heap corruption",
        0xC0000135 => "0xC0000135 DLL not found",
        0xC0000139 => "0xC0000139 entry point not found",
        0xC000007B => "0xC000007B bad image (x86/x64 mismatch?)",
        0xC0000142 => "0xC0000142 DLL init failed",
        0xC0000094 => "0xC0000094 integer divide by zero",
        0xC000001D => "0xC000001D illegal instruction",
        0xC0000096 => "0xC0000096 privileged instruction",
        0xC0000006 => "0xC0000006 in-page error",
        0xC0000017 => "0xC0000017 no memory",
        0xE0434352 => "0xE0434352 .NET unhandled exception",
        0x80000003 => "0x80000003 breakpoint",
        0xC000013A => "0xC000013A Ctrl+C",
        0x40010004 => "0x40010004 killed (debugger/terminate)",
        0xCFFFFFFF => "0xCFFFFFFF hung app terminated",
        _ when HostErrorName(code) is { } host => $"0x{code:X8} .NET host: {host}",
        _ when code > 0x7FFFFFFF => $"0x{code:X8}",
        _ => code.ToString(),
    };

    /// <summary>True for an exit code that has a name worth printing: a crash code, or an error of the .NET host.</summary>
    public static bool IsFailureCode(uint code) => code >= 0xC0000000 || HostErrorName(code) != null;

    /// <summary>
    /// What the .NET host (apphost, hostfxr, hostpolicy) returns when an app does not get as far as its own code:
    /// the StatusCode values of dotnet/runtime's error_codes.h. Where a name changed between versions, both are given.
    /// </summary>
    public static string? HostErrorName(uint code) => code switch
    {
        0x80008081 => "InvalidArgFailure (bad arguments, or the host did not take the exe for an app: `deps <exe> --run`)",
        0x80008082 => "CoreHostLibLoadFailure (hostfxr or hostpolicy could not be loaded)",
        0x80008083 => "CoreHostLibMissingFailure (hostfxr or hostpolicy not found)",
        0x80008084 => "CoreHostEntryPointFailure (a host library lacks an entry point: mixed versions?)",
        0x80008085 => "CurrentHostFindFailure (the host could not find its own path)",
        0x80008087 => "CoreClrResolveFailure (coreclr.dll not found)",
        0x80008088 => "CoreClrBindFailure (coreclr.dll lacks an entry point)",
        0x80008089 => "CoreClrInitFailure (the runtime failed to start)",
        0x8000808A => "CoreClrExeFailure (the runtime failed to run the app)",
        0x8000808B => "ResolverInitFailure (the app's .deps.json could not be read)",
        0x8000808C => "ResolverResolveFailure (an assembly the .deps.json lists was not found, or two conflict)",
        0x8000808D => "LibHostCurExeFindFailure",
        0x8000808E => "LibHostInitFailure",
        0x80008090 => "LibHostExecModeFailure",
        0x80008091 => "LibHostSdkFindFailure (the host looked for an SDK command: it did not take its argument for an app)",
        0x80008092 => "LibHostInvalidArgs",
        0x80008093 => "InvalidConfigFile (.runtimeconfig.json is missing or invalid)",
        0x80008094 => "AppArgNotRunnable",
        0x80008095 => "AppHostExeNotBoundFailure (the exe is an app host that was never bound to an app DLL)",
        0x80008096 => "FrameworkMissingFailure (the .NET runtime the app asks for is not installed)",
        0x80008097 => "HostApiFailed",
        0x80008098 => "HostApiBufferTooSmall",
        0x80008099 => "LibHostUnknownCommand",
        0x8000809A => "AppPathFindFailure (the app's DLL is not next to the exe)",
        0x8000809B => "SdkResolveFailure",
        0x8000809C => "FrameworkCompatFailure (the app's frameworks ask for incompatible versions)",
        0x8000809D => "FrameworkCompatRetry",
        0x8000809F => "BundleExtractionFailure (a single-file app could not be unpacked)",
        0x800080A0 => "BundleExtractionIOError (a single-file app could not be unpacked: disk error)",
        0x800080A1 => "LibHostDuplicateProperty (.runtimeconfig.json sets a property the host sets itself)",
        0x800080A2 => "HostApiUnsupportedVersion",
        0x800080A3 => "HostInvalidState",
        0x800080A4 => "HostPropertyNotFound",
        0x800080A5 => "HostIncompatibleConfig",
        0x800080A6 => "HostApiUnsupportedScenario",
        0x800080A7 => "HostFeatureDisabled",
        _ => null,
    };
}
