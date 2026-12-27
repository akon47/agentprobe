using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace AgentProbe.Native;

/// <summary>
/// Starts a program with the rights the person at the PC starts it with, from an agentprobe that runs as
/// administrator. A program an elevated agentprobe starts in the usual way is elevated too, and that is another
/// environment: what other products put into every ordinary process (an overlay, a hook, an input method) stays
/// out of an elevated one, so a fault that needs them does not show in the copy under test.
/// <para>
/// The rights are those of the desktop shell (explorer.exe): its token is what the Start menu and a double click
/// give a program. Self-contained (its own declarations) so that it can be tried on its own.
/// </para>
/// </summary>
internal static unsafe partial class UnelevatedStart
{
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint TokenDuplicate = 0x0002;

    // TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID
    private const uint PrimaryTokenAccess = 0x0001 | 0x0002 | 0x0008 | 0x0080 | 0x0100;
    private const int SecurityImpersonation = 2;
    private const int TokenPrimary = 1;
    private const uint CreateSuspended = 0x0004;
    private const uint CreateUnicodeEnvironment = 0x0400;
    private const int ErrorPrivilegeNotHeld = 1314;

    /// <summary>Whether this session has a desktop shell whose rights can be taken (none in a service session or on a PC without Explorer).</summary>
    public static bool HasShell => GetShellWindow() != 0;

    /// <summary>
    /// Starts <paramref name="exe"/> with the shell's token. The program's output is not captured.
    /// </summary>
    /// <param name="exe">Full path of the program.</param>
    /// <param name="arguments">Its arguments as one command-line string (already quoted), or empty.</param>
    /// <param name="cwd">The folder it starts in.</param>
    /// <param name="environment">Variables to set for it (--env), on top of the environment of the person it runs as.</param>
    /// <param name="beforeRun">
    /// Called with the pid while the program is still suspended: the place to open it, so that even a program that
    /// ends at once is not gone before somebody holds it. When it throws, the program is ended and nothing was started.
    /// </param>
    /// <returns>The pid.</returns>
    /// <exception cref="InvalidOperationException">There is no shell to take the rights from, or this process may not start programs with another token.</exception>
    /// <exception cref="Win32Exception">Windows refused a step; the message says which.</exception>
    public static int Start(string exe, string arguments, string cwd, IEnumerable<KeyValuePair<string, string>> environment, Action<int>? beforeRun = null)
    {
        var shell = GetShellWindow();
        if (shell == 0)
            throw new InvalidOperationException("there is no desktop shell (explorer.exe) in this session to take the person's rights from");
        if (GetWindowThreadProcessId(shell, out var shellPid) == 0 || shellPid == 0)
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "the process of the desktop shell could not be found");

        nint shellProcess = 0, shellToken = 0, token = 0;
        try
        {
            shellProcess = OpenProcess(ProcessQueryLimitedInformation, false, shellPid);
            if (shellProcess == 0) throw Failed("the desktop shell's process could not be opened");
            if (!OpenProcessToken(shellProcess, TokenDuplicate, out shellToken)) throw Failed("the desktop shell's token could not be opened");
            if (!DuplicateTokenEx(shellToken, PrimaryTokenAccess, 0, SecurityImpersonation, TokenPrimary, out token))
                throw Failed("the desktop shell's token could not be copied");

            // CreateProcess may write to the command line, so it gets a buffer of its own.
            var commandLine = (Quote(exe) + (arguments.Length > 0 ? " " + arguments : "") + "\0").ToCharArray();

            // The environment of the account the program runs as, not agentprobe's own: that is another account's
            // (its profile, its %APPDATA%, its %TEMP%) when agentprobe was elevated with an administrator's password.
            var all = PersonEnvironment(token);
            foreach (var (name, value) in environment) all[name] = value;
            var block = EnvironmentBlock(all).ToCharArray();
            var desktop = "winsta0\\default\0".ToCharArray();
            fixed (char* pCommandLine = commandLine, pBlock = block, pDesktop = desktop)
            {
                var startup = new StartupInfo { Size = (uint)sizeof(StartupInfo), Desktop = (nint)pDesktop };
                if (!CreateProcessWithTokenW(token, 0, exe, pCommandLine, CreateUnicodeEnvironment | CreateSuspended, pBlock, cwd, &startup, out var created))
                {
                    var error = Marshal.GetLastPInvokeError();
                    if (error == ErrorPrivilegeNotHeld)
                        throw new InvalidOperationException("this process may not start a program with another token (it does not run as administrator)");
                    throw new Win32Exception(error, $"the program could not be started with the person's rights: {new Win32Exception(error).Message}");
                }

                try
                {
                    beforeRun?.Invoke(created.ProcessId);
                    _ = ResumeThread(created.Thread);
                    return created.ProcessId;
                }
                catch
                {
                    TerminateProcess(created.Process, 1);
                    throw;
                }
                finally
                {
                    CloseHandle(created.Thread);
                    CloseHandle(created.Process);
                }
            }
        }
        finally
        {
            if (token != 0) CloseHandle(token);
            if (shellToken != 0) CloseHandle(shellToken);
            if (shellProcess != 0) CloseHandle(shellProcess);
        }
    }

    /// <summary>
    /// The environment Windows gives the programs of the account a token is of, as at its logon: its profile folders,
    /// its PATH, its own variables. Nothing of the process that asks is in it.
    /// </summary>
    internal static Dictionary<string, string> PersonEnvironment(nint token)
    {
        if (!CreateEnvironmentBlock(out var block, token, false)) throw Failed("the environment of the person at the PC could not be read");
        try
        {
            var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (var p = (char*)block; *p != '\0';)
            {
                var entry = new string(p);
                p += entry.Length + 1;
                var eq = entry.IndexOf('=', 1); // from the second character: "=C:=C:\folder" is a name that begins with the sign
                if (eq > 0) result[entry[..eq]] = entry[(eq + 1)..];
            }

            return result;
        }
        finally
        {
            DestroyEnvironmentBlock(block);
        }
    }

    /// <summary>An environment block as CreateProcess wants it: NAME=value entries sorted by name, each ended by a zero, and one more zero.</summary>
    internal static string EnvironmentBlock(IEnumerable<KeyValuePair<string, string>> environment)
    {
        var sb = new StringBuilder();
        foreach (var (name, value) in environment.OrderBy(e => e.Key, StringComparer.OrdinalIgnoreCase))
        {
            if (name.Length == 0) continue;
            sb.Append(name).Append('=').Append(value).Append('\0');
        }

        if (sb.Length == 0) sb.Append('\0');
        return sb.Append('\0').ToString();
    }

    private static string Quote(string path) => path.Contains('"') ? path : "\"" + path + "\"";

    private static Win32Exception Failed(string what)
    {
        var error = Marshal.GetLastPInvokeError();
        return new Win32Exception(error, $"{what}: {new Win32Exception(error).Message}");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo
    {
        public uint Size;
        public nint Reserved;
        public nint Desktop;
        public nint Title;
        public uint X;
        public uint Y;
        public uint XSize;
        public uint YSize;
        public uint XCountChars;
        public uint YCountChars;
        public uint FillAttribute;
        public uint Flags;
        public ushort ShowWindow;
        public ushort Reserved2Size;
        public nint Reserved2;
        public nint StdInput;
        public nint StdOutput;
        public nint StdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public nint Process;
        public nint Thread;
        public int ProcessId;
        public int ThreadId;
    }

    [LibraryImport("user32.dll")]
    private static partial nint GetShellWindow();

    [LibraryImport("user32.dll", SetLastError = true)]
    private static partial uint GetWindowThreadProcessId(nint window, out int processId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, int processId);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint handle);

    [LibraryImport("kernel32.dll")]
    private static partial uint ResumeThread(nint thread);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool TerminateProcess(nint process, uint exitCode);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(nint process, uint access, out nint token);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DuplicateTokenEx(nint token, uint access, nint attributes, int impersonationLevel, int tokenType, out nint duplicate);

    [LibraryImport("userenv.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateEnvironmentBlock(out nint environment, nint token, [MarshalAs(UnmanagedType.Bool)] bool inherit);

    [LibraryImport("userenv.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyEnvironmentBlock(nint environment);

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateProcessWithTokenW(
        nint token,
        uint logonFlags,
        string application,
        char* commandLine,
        uint creationFlags,
        char* environment,
        string currentDirectory,
        StartupInfo* startupInfo,
        out ProcessInformation processInformation);
}
