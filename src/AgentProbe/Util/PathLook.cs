using System.Runtime.InteropServices;

namespace AgentProbe.Util;

/// <summary>
/// What is at a path, with "there is nothing" kept apart from "it could not be looked at" (no access, a drive that is
/// away): File.Exists and Directory.Exists answer false to both.
/// </summary>
internal static partial class PathLook
{
    /// <summary>The attributes of what is there (of a link itself, not of what it leads to), or null: <paramref name="cannot"/> then says why it could not be looked at, or is null when there is nothing.</summary>
    public static FileAttributes? At(string path, out string? cannot)
    {
        cannot = null;
        try
        {
            return File.GetAttributes(path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            cannot = Why(ex, path);
            return null;
        }
    }

    /// <summary>Windows' reason without the path, which the caller's line names already.</summary>
    public static string Why(Exception ex, string path) => ex.Message.Replace($" '{path}'", "").TrimEnd('.');

    /// <summary>For a path that File.Exists and Directory.Exists said no to: "X does not exist.", or what is really known.</summary>
    public static string NotThere(string path)
    {
        var name = Path.GetFileName(path);
        if (name.IndexOfAny(['*', '?']) >= 0) return $"{path} is a pattern; this takes a name. `ls \"{Path.GetDirectoryName(path)}\" --glob \"{name}\"` lists the files it matches.";
        At(path, out var cannot);
        return cannot == null ? $"{path} does not exist." : $"{path} cannot be looked at, so whether it exists is not known: {cannot}.";
    }

    /// <summary>
    /// Null when it was seen that there is nothing at the path: the nearest folder above that exists was read, and the
    /// name is not in it. Otherwise why that is not known (a drive that is away, a link that leads nowhere, no access).
    /// </summary>
    public static string? WhyNotSureAbsent(string path)
    {
        if (At(path, out var cannot) != null) return "it is there";
        if (cannot != null) return cannot;
        for (var below = path; ;)
        {
            var above = Path.GetDirectoryName(below);
            if (string.IsNullOrEmpty(above)) return $"{Path.GetPathRoot(path)} is not there now";
            var at = At(above, out cannot);
            if (cannot != null) return $"{above}: {cannot}";
            if (at == null)
            {
                below = above;
                continue;
            }

            if ((at & FileAttributes.Directory) == 0) return null; // a file: nothing can be below it
            try
            {
                var only = new EnumerationOptions { IgnoreInaccessible = false, AttributesToSkip = 0, MatchType = MatchType.Simple };
                return Directory.EnumerateFileSystemEntries(above, Path.GetFileName(below), only).Any() ? "it turned up just now" : null;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return $"{above} cannot be read: {Why(ex, above)}";
            }
        }
    }

    /// <summary>
    /// Where a path leads once every link in it is followed, with the volume by its own name and not by its letter;
    /// what does not exist yet is added as it is written. Null when Windows does not say.
    /// </summary>
    public static string? Real(string path)
    {
        var rest = "";
        for (var at = path; ;)
        {
            var handle = Open(at);
            if (handle != -1)
            {
                try
                {
                    var real = FinalPath(handle);
                    return real == null ? null : rest.Length == 0 ? real.TrimEnd('\\') : real.TrimEnd('\\') + "\\" + rest;
                }
                finally
                {
                    CloseHandle(handle);
                }
            }

            if (Marshal.GetLastPInvokeError() is not (2 or 3) || Path.GetDirectoryName(at) is not { Length: > 0 } above) return null;
            rest = rest.Length == 0 ? Path.GetFileName(at) : Path.GetFileName(at) + "\\" + rest;
            at = above;
        }
    }

    /// <summary>What tells a folder or file from another one that has its name now; null when it is not there or Windows does not say.</summary>
    public static (uint volume, ulong index)? Id(string path)
    {
        var handle = Open(path);
        if (handle == -1) return null;
        try
        {
            return Id(handle);
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    /// <summary>The same of a file that is open.</summary>
    public static (uint volume, ulong index)? Id(Microsoft.Win32.SafeHandles.SafeFileHandle handle) => Id(handle.DangerousGetHandle());

    private static unsafe (uint volume, ulong index)? Id(nint handle)
    {
        var info = stackalloc uint[13]; // BY_HANDLE_FILE_INFORMATION
        return GetFileInformationByHandle(handle, info) == 0 ? null : (info[7], ((ulong)info[11] << 32) | info[12]);
    }

    // No access is asked for, so a file that a program has open alone can be asked about too.
    private static nint Open(string path) => CreateFileW(path, 0, 7, 0, 3, 0x02000000, 0); // OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS (folders)

    private static unsafe string? FinalPath(nint handle)
    {
        var buffer = new char[32768];
        fixed (char* p = buffer)
        {
            foreach (var form in new uint[] { 1, 0 }) // VOLUME_NAME_GUID; VOLUME_NAME_DOS for a network share
            {
                var n = GetFinalPathNameByHandleW(handle, p, (uint)buffer.Length, form);
                if (n > 0 && n < buffer.Length) return new string(p, 0, (int)n);
            }
        }

        return null;
    }

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial nint CreateFileW(string name, uint access, uint share, nint security, uint disposition, uint flags, nint template);

    [LibraryImport("kernel32.dll")]
    private static unsafe partial uint GetFinalPathNameByHandleW(nint handle, char* path, uint size, uint flags);

    [LibraryImport("kernel32.dll")]
    private static unsafe partial int GetFileInformationByHandle(nint handle, uint* info);

    [LibraryImport("kernel32.dll")]
    private static partial int CloseHandle(nint handle);
}
