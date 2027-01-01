using System.Diagnostics;
using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Target;

/// <summary>
/// The session workspaces in %TEMP%\agentprobe. A session removes its own when it ends; one whose process was killed
/// (or whose PC lost power) could not. Each workspace has a marker file beside it that its session holds open, so
/// that a later start can tell a folder nobody uses from one in use, and remove only the first kind.
/// </summary>
internal static partial class WorkFolders
{
    private static string Root => Path.Combine(Path.GetTempPath(), AppInfo.Name);

    /// <summary>A session waits up to a day for its PC to come back from a reboot: its folder has no owner meanwhile.</summary>
    private static readonly TimeSpan Unused = TimeSpan.FromHours(48);

    /// <summary>A file that could not be delivered is in there, and somebody may still want it.</summary>
    private static readonly TimeSpan UnusedWithFiles = TimeSpan.FromDays(14);

    public static string Create()
    {
        var dir = Path.Combine(Root, "work-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(dir);
        return dir;
    }

    /// <summary>A folder made here (a one-off `-t local` command works in the folder it was typed in).</summary>
    public static bool IsOurs(string dir) => Path.GetFileName(dir.TrimEnd('\\')).StartsWith("work-", StringComparison.Ordinal) && string.Equals(Path.GetDirectoryName(dir.TrimEnd('\\')), Root, StringComparison.OrdinalIgnoreCase);

    private static string MarkerOf(string dir) => dir.TrimEnd('\\') + ".inuse";

    /// <summary>Says that this process uses the folder, for as long as the returned file is open. Null when that cannot be said.</summary>
    public static FileStream? Hold(string dir)
    {
        if (!Path.GetFileName(dir.TrimEnd('\\')).StartsWith("work-", StringComparison.Ordinal)) return null; // not one of ours (-t local works in the current folder)
        for (var i = 0; i < 20; i++)
        {
            try
            {
                var marker = new FileStream(MarkerOf(dir), FileMode.Create, FileAccess.Write, FileShare.Read);
                marker.WriteByte((byte)'\n'); // its time says when the folder was last taken into use
                marker.Flush();
                return marker;
            }
            catch (IOException)
            {
                Thread.Sleep(100); // the instance this one takes over from is still closing
            }
            catch (UnauthorizedAccessException)
            {
                return null;
            }
        }

        return null;
    }

    /// <summary>The session goes on in another process, perhaps only after a reboot: the folder counts as used from now.</summary>
    public static void LeaveFor(string dir)
    {
        try
        {
            File.SetLastWriteTimeUtc(MarkerOf(dir), DateTime.UtcNow);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // the marker keeps the time it had
        }
    }

    /// <summary>
    /// Called now and then by the session that holds the marker: the marker's time is "last in use", and without
    /// this it stays the time the session began, however long the session runs.
    /// </summary>
    public static void StillInUse(FileStream marker)
    {
        try
        {
            File.SetLastWriteTimeUtc(marker.SafeFileHandle, DateTime.UtcNow);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            // the marker keeps the time it had
        }
    }

    /// <summary>
    /// Deletes a session's own folder at its end. Null when it is gone, else why it is not. A read-only file in it
    /// (a pushed build often has some) is no reason: the attribute is cleared first, as for a leftover folder.
    /// </summary>
    /// <param name="patient">Programs of the session were stopped a moment ago: they let go of their files a little later.</param>
    public static string? Remove(string dir, bool patient)
    {
        string? why = null;
        for (var attempt = 0; attempt < (patient ? 10 : 1); attempt++)
        {
            if (attempt > 0) Thread.Sleep(200);
            try
            {
                if (!Directory.Exists(dir)) return null;
                foreach (var entry in new DirectoryInfo(dir).EnumerateFileSystemInfos("*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint }))
                    if (entry.Attributes.HasFlag(FileAttributes.ReadOnly)) entry.Attributes &= ~FileAttributes.ReadOnly;
                Directory.Delete(dir, true);
                return null;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                why = ex.Message.TrimEnd('.');
            }
        }

        return why;
    }

    public static void Release(string dir, FileStream? marker)
    {
        marker?.Dispose();
        if (marker == null || Directory.Exists(dir)) return; // what could not be deleted keeps its marker, for the next start
        try
        {
            File.Delete(MarkerOf(dir));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // an empty file stays
        }
    }

    /// <summary>Removes the folders that sessions which did not end properly left behind. Returns what to say about it, or null.</summary>
    public static string? RemoveLeftovers(string? mine)
    {
        try
        {
            if (!Directory.Exists(Root)) return null;
            foreach (var gone in Directory.GetDirectories(Root, "gone-*")) DeleteLeft(gone); // of a removal that was cut off or met an open file

            var folders = Directory.GetDirectories(Root, "work-*").Where(d => !d.Equals(mine, StringComparison.OrdinalIgnoreCase) && IsOld(d)).ToList();
            if (folders.Count == 0) return null;
            var running = RunningPrograms();

            // Older versions left no marker: such a folder is only taken when no other agentprobe runs at all.
            var others = running.Any(p => p.pid != Environment.ProcessId && IsAgentprobe(p.path));
            var (count, bytes) = (0, 0L);
            foreach (var dir in folders)
            {
                if (!File.Exists(MarkerOf(dir)) && others) continue;
                if (running.Any(p => p.path.StartsWith(dir + "\\", StringComparison.OrdinalIgnoreCase))) continue; // a program that was started from it still runs
                if (!Take(dir, out var size)) continue;
                count++;
                bytes += size;
            }

            return count == 0 ? null : $"removed {count} workspace folder{(count == 1 ? "" : "s")} ({Format.Bytes(bytes)}) that earlier agentprobe sessions left in {Root} because they were cut off";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>
    /// Files on their way from or to a PC lie in %TEMP% until they have arrived; the ones of a process that was killed
    /// meanwhile stay there, and can be large. None takes days, so what is that old is nobody's.
    /// </summary>
    public static void RemoveOldTransfers()
    {
        try
        {
            foreach (var file in new DirectoryInfo(Path.GetTempPath()).EnumerateFiles(AppInfo.Name + "-*"))
            {
                // Exactly the names agentprobe gives: <name>-<what>-<32 hex digits>.<type>, and a dump without the <what>.
                if (!Transfer().IsMatch(file.Name) || DateTime.UtcNow - file.LastWriteTimeUtc < (file.Extension == ".dmp" ? UnusedWithFiles : Unused)) continue;
                try
                {
                    file.Delete();
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // in use after all
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // another time
        }
    }

    [System.Text.RegularExpressions.GeneratedRegex(@"^agentprobe-((up|pull|push|record|mcp|thumb|shot|ocr)-)?[0-9a-f]{32}\.(tmp|zip|dmp|png)$")]
    private static partial System.Text.RegularExpressions.Regex Transfer();

    /// <summary>What another agentprobe may be deleting at this moment is tried too: both then delete the same.</summary>
    private static void DeleteLeft(string gone)
    {
        try
        {
            foreach (var f in new DirectoryInfo(gone).EnumerateFiles("*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint }))
                if (f.IsReadOnly) f.IsReadOnly = false;
            Directory.Delete(gone, true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // still in use: the next start tries again
        }
    }

    private static bool IsOld(string dir)
    {
        var used = Directory.GetCreationTimeUtc(dir);
        var marker = MarkerOf(dir);
        if (File.Exists(marker))
        {
            try
            {
                using (new FileStream(marker, FileMode.Open, FileAccess.Write, FileShare.None))
                {
                    // nobody holds it
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return false;
            }

            var held = File.GetLastWriteTimeUtc(marker);
            if (held > used) used = held;
        }

        // "kept": the settings as they were, of a session that was killed before it could put them back.
        var wanted = new[] { "undelivered", "kept" }.Select(f => Path.Combine(dir, f)).Any(f => Directory.Exists(f) && Directory.EnumerateFileSystemEntries(f).Any());
        var limit = wanted ? UnusedWithFiles : Unused;
        return DateTime.UtcNow - used > limit;
    }

    /// <summary>
    /// Deletes a folder nobody uses. It is renamed first: that fails as a whole when anything in it is open, where
    /// deleting would have taken half of it by then.
    /// </summary>
    private static bool Take(string dir, out long size)
    {
        size = 0;
        var gone = Path.Combine(Root, "gone-" + Guid.NewGuid().ToString("N")[..8]);
        try
        {
            Directory.Move(dir, gone);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }

        try
        {
            size = new DirectoryInfo(gone).EnumerateFiles("*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint }).Sum(f => f.Length);
            foreach (var f in new DirectoryInfo(gone).EnumerateFiles("*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint }))
                if (f.IsReadOnly) f.IsReadOnly = false;
            Directory.Delete(gone, true);
            File.Delete(MarkerOf(dir));
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static List<(int pid, string path)> RunningPrograms()
    {
        var list = new List<(int, string)>();
        foreach (var p in ProcessSnapshot.Take())
        {
            var h = Win32.OpenProcess(Win32.PROCESS_QUERY_LIMITED_INFORMATION, false, p.Pid);
            if (h == 0) continue;
            if (Win32.GetProcessImagePath(h) is { } path) list.Add((p.Pid, path));
            Win32.CloseHandle(h);
        }

        return list;
    }

    private static bool IsAgentprobe(string path)
    {
        if (Path.GetFileName(path).Contains(AppInfo.Name, StringComparison.OrdinalIgnoreCase)) return true;
        try
        {
            return FileVersionInfo.GetVersionInfo(path).ProductName?.Equals(AppInfo.Name, StringComparison.OrdinalIgnoreCase) == true;
        }
        catch (Exception ex) when (ex is IOException or ArgumentException)
        {
            return false;
        }
    }
}
