using System.Runtime.InteropServices;
using AgentProbe.Tools;

namespace AgentProbe.Target;

/// <summary>
/// The session on the developer PC itself (<c>-t local</c>), for an app that is tested right there. It is a sharing
/// process like the one on another PC (jobs, captures, undo at the end, a window and the banner), started by the
/// background process when a command needs one. It connects to 127.0.0.1 only and proves itself with this user's own
/// developer PC key, so nobody else can be it, and nobody has to approve what the user started on their own PC.
/// </summary>
internal static partial class LocalSession
{
    /// <summary>What -t calls it, and what the background process registers it under.</summary>
    public const string Name = "local";

    /// <summary>Without agentprobe's background process for this long, the session ends and puts back what it changed.</summary>
    public static readonly TimeSpan GiveUpAfter = TimeSpan.FromMinutes(5);

    public static string MutexName => $"Local\\{AppInfo.Name}-local{AppInfo.Instance}";

    public static string ShareMutexName => $"Local\\{AppInfo.Name}-share{AppInfo.Instance}";

    /// <summary>Is this process that session? A PC can be shared with another one at the same time: what both keep under one name of this PC gets <see cref="Suffix"/>.</summary>
    public static bool IsThisProcess { get; set; }

    public static string Suffix => IsThisProcess ? "-local" : "";

    /// <summary>In a sharing process: does the other kind of session (shared, or -t local) run on this PC right now?</summary>
    public static bool OtherKindRuns => MutexExists(IsThisProcess ? ShareMutexName : MutexName);

    public static bool IsName(string? target) => string.Equals(target, Name, StringComparison.OrdinalIgnoreCase);

    public static bool Exists() => MutexExists(MutexName);

    public static bool MutexExists(string name)
    {
        try
        {
            if (!Mutex.TryOpenExisting(name, out var there)) return false;
            there.Dispose();
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return true; // it is there, with other rights
        }
    }

    /// <summary>
    /// Does this command go to the session? One that keeps something between calls always; any other only while a
    /// session runs (its history, crash notes and followed logs then cover it), else it runs by itself.
    /// </summary>
    public static bool Takes(Tool tool, string[] args) => tool.Name != "pull" && (KeepsState(tool, args) || Exists());

    private static bool KeepsState(Tool tool, string[] args) =>
        tool.Name is "watch" or "dbg" or "trace" or "start" or "jobs" or "logs" or "history" or "result" or "crashdumps" or "wpr" or "freeze" or "limit" or "hold" or "follow" or "record" or "report" or "hangs" or "blackbox" or "changes" or "fill" or "learn" or "keep" or "end"
        || (tool.Name == "read" && args.Contains("--new"))
        || (tool.Name is "envsnap" or "heap" && (Given(args, "--save") || Given(args, "--diff")))
        || (tool.Name is "ui" or "screenshot" && args.Contains("--diff"))
        || (tool.Name != "http" && tool.IsLoudForm(args)) // what it changes is put back at the end; a request to a server leaves nothing here
        || (tool.Name == "firewall" && (args.Contains("--auto") || args.Any(x => x.ToLowerInvariant() is "allow" or "block" or "unblock")))
        || (tool.Name == "clip" && tool.Verb(args) is "set" or "clear")
        || (tool.Name == "kill" && args.Length > 0 && !args[0].StartsWith('-'));

    private static bool Given(string[] args, string option) => args.Any(x => x.Equals(option, StringComparison.OrdinalIgnoreCase) || x.StartsWith(option + "=", StringComparison.OrdinalIgnoreCase));

    /// <summary>Commands about a session there is: without one they have nothing to say, and starting one would not change that.</summary>
    public static bool NeedsOneRunning(string? tool) => tool is "jobs" or "logs" or "history" or "result" or "report" or "end";

    /// <summary>What is not done on the developer PC, whoever asks; null when the command may run.</summary>
    public static string? Refusal(string? tool, string[] args) => tool switch
    {
        "reboot" => "reboot is not available for -t local: it would restart the PC you are working on. Nothing was done.",
        "selfupdate" => "selfupdate is not available for -t local: `agentprobe update` updates this PC.",
        "elevate" => "elevate is not available for -t local: a session on this PC has the rights of agentprobe's background process. For administrator rights the user runs `agentprobe stop` (which ends the session), then agentprobe from an administrator terminal.",
        "end" when args.Any(a => a.TrimStart('-').StartsWith("remove-exe", StringComparison.OrdinalIgnoreCase)) => "end --remove-exe is not available for -t local: it would delete this PC's own agentprobe. `end` ends the session. Nothing was done.",
        _ => null,
    };

    /// <summary>Starts the session's process with its window in the taskbar, without taking the focus from anybody. Returns why it could not, or null.</summary>
    public static unsafe string? Start()
    {
        var line = $"\"{AppInfo.ExePath}\" share --local\0".ToCharArray(); // CreateProcess may write into it
        var info = new STARTUPINFOW { cb = (uint)sizeof(STARTUPINFOW), dwFlags = 1, wShowWindow = 7 }; // STARTF_USESHOWWINDOW, SW_SHOWMINNOACTIVE
        PROCESS_INFORMATION process;
        fixed (char* exe = AppInfo.ExePath)
        fixed (char* command = line)
        fixed (char* folder = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile))
        {
            if (CreateProcessW(exe, command, 0, 0, 0, 0x10, 0, folder, &info, &process) == 0) // CREATE_NEW_CONSOLE
                return new System.ComponentModel.Win32Exception(Marshal.GetLastPInvokeError()).Message;
        }

        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return null;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct STARTUPINFOW
    {
        public uint cb;
        public nint lpReserved;
        public nint lpDesktop;
        public nint lpTitle;
        public uint dwX;
        public uint dwY;
        public uint dwXSize;
        public uint dwYSize;
        public uint dwXCountChars;
        public uint dwYCountChars;
        public uint dwFillAttribute;
        public uint dwFlags;
        public ushort wShowWindow;
        public ushort cbReserved2;
        public nint lpReserved2;
        public nint hStdInput;
        public nint hStdOutput;
        public nint hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public nint hProcess;
        public nint hThread;
        public uint dwProcessId;
        public uint dwThreadId;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static unsafe partial int CreateProcessW(char* application, char* commandLine, nint processAttributes, nint threadAttributes, int inheritHandles, uint flags, nint environment, char* folder, STARTUPINFOW* startup, PROCESS_INFORMATION* process);

    [LibraryImport("kernel32.dll")]
    private static partial int CloseHandle(nint handle);
}
