using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Compression;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Tools;

internal static partial class FileTools
{
    private static readonly ConcurrentDictionary<string, LogMark> ReadCursors = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Where a log was read up to, with what tells the same file from another one that has its name now (a log that
    /// was rotated and has grown past the old offset since): the time the file was made and the bytes just before the
    /// offset. The time alone does not do: Windows gives a file made under a name that was deleted a moment ago the
    /// old file's time.
    /// </summary>
    internal sealed record LogMark(long Offset, DateTime CreatedUtc, byte[] Before)
    {
        public static LogMark At(FileStream fs, long offset)
        {
            var before = new byte[(int)Math.Min(offset, 64)];
            fs.Position = offset - before.Length;
            var read = fs.ReadAtLeast(before, before.Length, throwOnEndOfStream: false);
            return new LogMark(offset, File.GetCreationTimeUtc(fs.SafeFileHandle), before[..read]);
        }

        /// <summary>True while the file holds, up to the offset, what it held when the mark was made.</summary>
        public bool Holds(FileStream fs)
        {
            if (fs.Length < Offset || File.GetCreationTimeUtc(fs.SafeFileHandle) != CreatedUtc) return false;
            var now = new byte[Before.Length];
            fs.Position = Offset - now.Length;
            return fs.ReadAtLeast(now, now.Length, throwOnEndOfStream: false) == now.Length && now.AsSpan().SequenceEqual(Before);
        }
    }

    public static IEnumerable<Tool> Tools =>
    [
        new("push", "Files", "Copy a file or folder from the developer PC to the target",
            """
            push <local-path> [remote-path]
              A folder is sent zipped and unpacked. When it is there already, only the files whose content differs are
              sent (compared by SHA-256), so pushing a build again after a small change is quick; files that are only
              on the target are left alone, and their number is said. A relative remote path lands in the session workspace
              (the default folder of `exec`), which is deleted when the session ends.
              A file goes INTO remote-path, under its own name, when remote-path is an existing folder, ends
              in \, or has no extension while the file has one (push .\pub\Probe.exe probe -> probe\Probe.exe);
              otherwise remote-path is the file's new name. The answer says where it went.
              A PowerShell script (.ps1, .psm1, .psd1) that is UTF-8 with non-ASCII text and no byte-order mark gets
              one: Windows PowerShell 5.1 reads it in the ANSI code page otherwise (Korean paths in it break).
            """, (ctx, _) => Task.FromResult(ctx.Fail("push runs from the developer PC: agentprobe push <local> [remote]"))),
        new("pull", "Files", "Copy a file or folder from the target to the developer PC",
            """
            pull <remote-path> [local-path]
              Like `copy`: into local-path\<name> when local-path is an existing folder (default: the current
              folder), otherwise local-path itself becomes the copy. Folders travel zipped.
              A file that is there already under that name is REPLACED, and a folder is merged into the one that is
              there (files of the same name replaced, others left). Only when the path you gave has no name of its
              own (it ends in a variable, a drive or ..) is nothing replaced: the copy is then "name (2).ext".
              The answer says where it went.
              Files of a folder that are open in a program are copied as they are at that moment. One that cannot
              be read at all is named in the answer (exit code 1): the copy is then the folder without it. So is a link
              to another folder (a junction): it is not followed.
            """, PullAsync),
        new("ls", "Files", "List a folder compactly (size, modified, name)",
            """
            ls [path] [-r] [--glob *.log] [--since 2h] [--sort name|size|time] [--top 200]
              A date of another year is shown with its year. A folder that cannot be read is an error; with -r,
              the first line says how many of the folders below could not be read, and which are links to
              another folder (these are not followed).
            """, LsAsync) { Quiet = true },
        new("read", "Files", "Read a text file, or just the part you need",
            """
            read <file> [--tail N] [--head N] [--lines 100-180] [--grep REGEX] [--between 12:02 12:05 | --since 12:02] [--new] [--no-fold]
              --lines  100-180: those lines, counted from 1; 100- from line 100 to the end; 100 that one line.
              --new    only complete lines appended since the last `read --new` of this file (first call: last 40 lines).
                       Ideal for following a log between test steps without re-reading it. When another file has
                       taken its name since (a log that was rotated), that file is read from its first line, and
                       the answer says so.
              --grep   matching lines with line numbers; the WHOLE file is searched whatever its size.
                       Without --head/--tail the last 300 matches are shown and the total is stated.
              A line of more than 1 MB is searched in pieces of 1 MB, and only the ones that match are shown.
              --between FROM TO   the log lines of a time span: from FROM up to, not including, TO (HH:MM or
                       HH:MM:SS, 24-hour; a span may cross midnight). A line's time is the first HH:MM[:SS] that
                       starts within its first 48 characters ("1:05:03 PM" and "오후 1:05:03" are 13:05:03); a line without one
                       (a stack trace) belongs to the line before it. It is the time of day only: in a log of several
                       days, every day's span is shown. Combines with --grep and --lines, not with --new.
              --since  the log lines from a time of day on (--since 12:02 or 12:02:30), by the same rule as
                       --between; --since 10m counts back from the target's clock (less than a day).
              Log lines (ones that start with a time of day) that come four or more in a row and differ only in
              their numbers (the same error every second) are printed as the first one and a line that says how
              many followed and gives the last; --no-fold prints them all. Other lines are never folded.
              Encoding is detected per line (UTF-8, UTF-16, ANSI). Big files without a filter return their last 200 lines.
              Each call leaves one line in the activity log on the target: the file and what was asked of it.
            """, ReadAsync) { Quiet = true },
        new("stat", "Files", "Facts about a file: version, x86/x64, .NET or native, SHA-256, blocked-from-internet flag",
            """
            stat <file> [more files...] [--strings REGEX [--min 5] [--max 40]]
            stat <folder> --hashes      the SHA-256 of every file in it (what `push` compares)
              A folder: how many files it holds and their size, hidden ones too, and how many folders below it
              could not be read. A date of another year is shown with its year.
              For a shortcut (.lnk) also what it starts: the target, its arguments and the "Start in" folder
              (`start --lnk <shortcut>` starts exactly that).
              --strings  the text inside the file that matches: runs of ASCII/UTF-8 and of UTF-16 text, and for a
                         .NET assembly the string literals of its code (#US, the messages it can log). "Can this
                         deployed build write that log line?" Each text once, with its offset; the first 256 MB.
            """, StatAsync) { Quiet = true },
        new("locks", "Files", "Which processes keep a file open (why it cannot be deleted/replaced), or a named mutex/event",
            """
            locks <file> [more files...]
            locks --object <name>
              --object: which processes have a named kernel object open: a mutex, event, semaphore, section or
              job ("Local\MyApp.SingleInstance", "Global\X", or the bare name for both). "The app says it is
              already running" is a single-instance mutex that another process still has open. Only processes
              agentprobe may open are looked at; the answer says how many could not be.
            """, LocksAsync) { Quiet = true },
    ];

    private static async Task<int> PullAsync(ToolContext ctx, string[] args)
    {
        if (args.Length == 0) return ctx.Fail("pull: which remote path?");
        var path = ctx.Runtime.ResolvePath(args[0]);
        if (Directory.Exists(path))
        {
            var zip = Path.Combine(Path.GetTempPath(), $"{AppInfo.Name}-pull-{Guid.NewGuid():N}.zip");
            try
            {
                List<string> left;
                var links = new List<string>();
                try
                {
                    left = ZipFolder(path, zip, links, ctx.Ct);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    return ctx.Fail($"pull: {path} could not be zipped: {ex.Message} Nothing was copied.");
                }

                ctx.Runtime.Audit.Write($"pull folder {path}");
                await ctx.SendFile(Path.GetFileName(path.TrimEnd('\\')), zip, true, true);
                if (left.Count + links.Count == 0) return 0;

                // A copy that lacks a file is said to: nobody looks for a file they do not know is missing.
                static string Some(List<string> list) => string.Join(", ", list.Take(8)) + (list.Count > 8 ? $" and {list.Count - 8} more" : "");
                if (left.Count > 0) ctx.Err.WriteLine($"pull: NOT in the copy, {left.Count} could not be read: {Some(left)}");
                if (links.Count > 0) ctx.Err.WriteLine($"pull: NOT in the copy, {links.Count} {(links.Count == 1 ? "is a link" : "are links")} to another folder, not followed: {Some(links.Select(l => Path.GetRelativePath(path, l)).ToList())}");
                return 1;
            }
            finally
            {
                // Sent, it is deleted already; this is for every other way out (it was left in %TEMP%).
                try
                {
                    File.Delete(zip);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // held open for a moment: the temp folder's clean-up takes it
                }
            }
        }

        if (!File.Exists(path)) return ctx.Fail($"pull: {PathLook.NotThere(path)}");
        ctx.Runtime.Audit.Write($"pull {path}");
        await ctx.SendFile(Path.GetFileName(path), path, false, false);
        return 0;
    }

    /// <summary>
    /// Zips a folder as ZipFile.CreateFromDirectory does, except that a file a program has open for writing is read
    /// all the same (that call opens each file without sharing, so one open log file failed the whole pull). Returns
    /// what is not in the zip, or not whole, each with why; the links to other folders are in <paramref name="links"/>.
    /// </summary>
    private static List<string> ZipFolder(string folder, string zip, List<string> links, CancellationToken ct)
    {
        var left = new List<string>();
        var unreadable = new List<string>();
        var buffer = new byte[1 << 16];
        using var archive = ZipFile.Open(zip, ZipArchiveMode.Create);
        foreach (var e in Walk(folder, true, unreadable, links))
        {
            ct.ThrowIfCancellationRequested();
            if (links.Count > 0 && links[^1] == e.FullName) continue;
            var name = Path.GetRelativePath(folder, e.FullName).Replace('\\', '/');
            if (e is DirectoryInfo)
            {
                archive.CreateEntry(name + "/"); // so that a folder without files arrives too
                continue;
            }

            FileStream source;
            try
            {
                source = new FileStream(e.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                left.Add($"{name} ({ex.Message.Replace($" '{e.FullName}'", "").TrimEnd('.')})"); // without the path again
                continue;
            }

            using (source)
            {
                var entry = archive.CreateEntry(name, CompressionLevel.Fastest);
                var written = e.LastWriteTime;
                entry.LastWriteTime = written.Year is < 1980 or > 2107 ? new DateTime(1980, 1, 1) : written; // all a zip can hold
                using var target = entry.Open();
                long copied = 0;
                while (true)
                {
                    int n;
                    try
                    {
                        n = source.Read(buffer, 0, buffer.Length);
                    }
                    catch (IOException ex)
                    {
                        // A part of the file its program has locked: what was read so far is in the zip already.
                        left.Add($"{name} (only its first {Format.Bytes(copied)}: {ex.Message.TrimEnd('.')})");
                        break;
                    }

                    if (n == 0) break;
                    target.Write(buffer, 0, n);
                    copied += n;
                }
            }
        }

        left.AddRange(unreadable.Select(d => Path.GetRelativePath(folder, d).Replace('\\', '/') + "/ (the folder could not be read)"));
        return left;
    }

    /// <summary>
    /// What a folder holds, and with <paramref name="recursive"/> everything below it. A folder below that cannot be
    /// read is added to <paramref name="unreadable"/> and passed over; the top folder itself throws. (Enumerating with
    /// IgnoreInaccessible made a folder this account may not list look like an empty one.) A link to another folder is
    /// added to <paramref name="links"/> and not entered: one that leads to a folder above it has no end.
    /// </summary>
    internal static IEnumerable<FileSystemInfo> Walk(string top, bool recursive, List<string> unreadable, List<string>? links = null)
    {
        var options = new EnumerationOptions { IgnoreInaccessible = false, AttributesToSkip = 0 };
        var pending = new Stack<DirectoryInfo>();
        pending.Push(new DirectoryInfo(top));
        var isTop = true;
        while (pending.Count > 0)
        {
            var dir = pending.Pop();
            List<FileSystemInfo> entries;
            try
            {
                entries = dir.EnumerateFileSystemInfos("*", options).ToList();
            }
            catch (Exception ex) when (!isTop && ex is UnauthorizedAccessException or IOException)
            {
                unreadable.Add(dir.FullName);
                continue;
            }

            isTop = false;
            foreach (var e in entries)
            {
                var link = recursive && e is DirectoryInfo && IsLink(e);
                if (link) links?.Add(e.FullName);
                yield return e;
                if (recursive && !link && e is DirectoryInfo sub) pending.Push(sub);
            }
        }
    }

    /// <summary>A junction or symbolic link. Not every reparse point is one: a folder OneDrive keeps is an ordinary folder.</summary>
    private static bool IsLink(FileSystemInfo e)
    {
        if ((e.Attributes & FileAttributes.ReparsePoint) == 0) return false;
        try
        {
            return e.LinkTarget != null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    private const int MostFresh = 20_000;

    /// <summary>
    /// A file's size and time as the file has them now. In the folder's listing they lag behind for as long as a program
    /// has the file open: the log that is being written looked empty and hours old.
    /// </summary>
    internal static (long size, DateTime writtenUtc) Fresh(FileInfo listed)
    {
        try
        {
            var now = new FileInfo(listed.FullName);
            return (now.Length, now.LastWriteTimeUtc);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (listed.Length, listed.LastWriteTimeUtc); // gone meanwhile, or not to be asked
        }
    }

    private static string StaleAfter(int files) => files <= MostFresh ? "" : $"; after the first {MostFresh} files, one that a program has open may be shown with an old size and time";

    private static string NotFollowed(string top, List<string> links) => links.Count == 0 ? ""
        : $"; {links.Count} link{(links.Count == 1 ? "" : "s")} to another folder not followed: {string.Join(", ", links.Take(3).Select(d => Path.GetRelativePath(top, d) + "\\"))}{(links.Count > 3 ? ", …" : "")}";

    /// <summary>"; 2 folders could not be read: a\, b\": the folders <see cref="Walk"/> had to pass over, for the line that gives the totals.</summary>
    private static string Unread(string top, List<string> unreadable) => unreadable.Count == 0 ? ""
        : $"; {unreadable.Count} folder{(unreadable.Count == 1 ? "" : "s")} below could NOT be read: {string.Join(", ", unreadable.Take(3).Select(d => Path.GetRelativePath(top, d) + "\\"))}{(unreadable.Count > 3 ? ", …" : "")}";

    private static Task<int> LsAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "r", "recursive");
        var path = ctx.Runtime.ResolvePath(a.Positionals.Count > 0 ? a.Positionals[0] : ".");
        if (File.Exists(path))
        {
            var fi = new FileInfo(path);
            ctx.Out.WriteLine($"{Format.Bytes(fi.Length)}  {Format.Dated(fi.LastWriteTimeUtc)}  {fi.FullName}");
            return Task.FromResult(0);
        }

        if (!Directory.Exists(path)) return Task.FromResult(ctx.Fail($"ls: {PathLook.NotThere(path)}"));
        var recursive = a.Flag("r") || a.Flag("recursive");
        var top = a.GetInt("top", 200);
        var since = EventTools.Since(a) is { } d ? DateTime.UtcNow - d : (DateTime?)null;
        var glob = a.Get("glob") ?? "*";
        if (glob.IndexOfAny(['\\', '/']) >= 0)
        {
            // --glob logs\*.log: the names are looked for in that folder, which is then the one the answer names.
            path = ctx.Runtime.ResolvePath(Path.Combine(path, Path.GetDirectoryName(glob) ?? ""));
            glob = Path.GetFileName(glob);
            if (!Directory.Exists(path)) return Task.FromResult(ctx.Fail($"ls: {PathLook.NotThere(path)}"));
        }

        var sort = (a.Get("sort") ?? (since != null ? "time" : "name")).ToLowerInvariant();
        if (sort is not ("name" or "size" or "time")) throw new UsageException($"--sort takes name, size or time; '{a.Get("sort")}' is none of them. Nothing was listed.");
        var (unreadable, links) = (new List<string>(), new List<string>());
        var files = 0;
        var entries = Walk(path, recursive, unreadable, links)
            .Where(e => System.IO.Enumeration.FileSystemName.MatchesSimpleExpression(glob, e.Name, ignoreCase: true))
            .Select(e =>
            {
                if (e is not FileInfo f) return (info: e, size: -1L, written: e.LastWriteTimeUtc);
                var (size, written) = ++files <= MostFresh ? Fresh(f) : (f.Length, f.LastWriteTimeUtc);
                return (info: e, size, written);
            })
            .Where(e => since == null || e.written >= since);
        entries = sort switch
        {
            "size" => entries.OrderByDescending(e => e.size),
            "time" => entries.OrderByDescending(e => e.written),
            _ => entries.OrderBy(e => e.size >= 0).ThenBy(e => e.info.FullName, StringComparer.OrdinalIgnoreCase),
        };

        var t = new Table(">SIZE", "MODIFIED", "NAME");
        var total = 0;
        long bytes = 0;
        try
        {
            foreach (var (info, size, written) in entries)
            {
                total++;
                if (size > 0) bytes += size;
                if (total > top) continue;
                var name = recursive ? Path.GetRelativePath(path, info.FullName) : info.Name;
                t.Add(size < 0 ? "<dir>" : Format.Bytes(size), Format.Dated(written), size < 0 ? name + "\\" : name);
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            // Not "0 entries": a folder that may not be listed is not an empty one.
            return Task.FromResult(ctx.Fail($"ls: {path} cannot be read: {ex.Message.Replace($" '{path}'", "")}"));
        }

        ctx.Out.WriteLine($"{path}  ({total} entries, {Format.Bytes(bytes)}{Unread(path, unreadable)}{NotFollowed(path, links)}{StaleAfter(files)})");
        if (total > 0) ctx.Out.Write(t.ToString());
        if (total > top) ctx.Out.WriteLine($"… {total - top} more (use --top, --glob or --since)");
        return Task.FromResult(0);
    }

    private static Task<int> ReadAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "new", "no-fold");
        TimeSpan betweenFrom = default, betweenTo = default;
        var between = a.Has("between");
        if (between)
        {
            // --between 12:02 12:05 (the second time arrives as a plain word, before or after the file's name),
            // or 12:02-12:05 / 12:02..12:05 in one.
            var parts = (a.Get("between") ?? "").Split(["..", "-"], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
            var second = parts.Count == 1 ? a.Positionals.FindIndex(x => TimeOfDay(x) != null) : -1;
            if (second >= 0)
            {
                parts.Add(a.Positionals[second]);
                a.Positionals.RemoveAt(second);
            }

            if (parts.Count != 2 || TimeOfDay(parts[0]) is not { } t0 || TimeOfDay(parts[1]) is not { } t1)
                return Task.FromResult(ctx.Fail("read: --between wants two times of day: --between 12:02 12:05   (HH:MM or HH:MM:SS)"));
            (betweenFrom, betweenTo) = (t0, t1);
            if (a.Flag("new")) return Task.FromResult(ctx.Fail("read: --between goes through the whole file and does not combine with --new (which reads only what was appended)."));
        }

        // --since 07:40[:10]: the lines from that time of day on. --since 10m: from that long ago by the target's clock.
        var sinceNote = "";
        if (a.Get("since") is { } sinceText)
        {
            if (between) return Task.FromResult(ctx.Fail("read: --since and --between both say where to start: give one of them."));
            if (a.Flag("new")) return Task.FromResult(ctx.Fail("read: --since goes through the whole file and does not combine with --new (which reads only what was appended)."));
            if (TimeOfDay(sinceText) is { } from)
            {
                // A time of day only: the lines of every day from that time on (a log line has no date).
                (betweenFrom, betweenTo) = (from, TimeSpan.FromDays(1));
                if (from > DateTime.Now.TimeOfDay + TimeSpan.FromMinutes(1))
                    sinceNote = $"--since {sinceText} is later than the target's clock ({DateTime.Now:HH:mm:ss}): these are lines of an earlier day, and the ones after midnight are not among them. --since 30m counts back from now";
            }
            else if (ArgParser.ParseDuration(sinceText) is { } ago && !sinceText.Contains(':'))
            {
                if (ago >= TimeSpan.FromDays(1) || ago <= TimeSpan.Zero)
                    return Task.FromResult(ctx.Fail($"read: --since {sinceText}: a log line has only a time of day to go by, so --since reaches back less than a day (use --lines, --tail or --between for more)."));
                var now = DateTime.Now.TimeOfDay;
                var back = now - ago;

                // Up to now (and a minute): later times of day are an earlier day's lines in a log of several days.
                var until = now + TimeSpan.FromMinutes(1);
                if (until >= TimeSpan.FromDays(1)) until -= TimeSpan.FromDays(1);
                (betweenFrom, betweenTo) = back >= TimeSpan.Zero ? (back, until) : (back + TimeSpan.FromDays(1), until); // across midnight: from yesterday's evening to now
                sinceNote = $"--since {sinceText}: lines from {betweenFrom:hh\\:mm\\:ss} up to now by the target's clock (a log written in another time zone, UTC for one, is off by that much)";
                if (ago + TimeSpan.FromMinutes(1) >= TimeSpan.FromDays(1))
                {
                    (betweenFrom, betweenTo) = (TimeSpan.Zero, TimeSpan.FromDays(1)); // with that minute it is the whole day
                    sinceNote = $"--since {sinceText}: that is every time of day, so these are all lines";
                }
            }
            else
            {
                return Task.FromResult(ctx.Fail($"read: --since wants a time of day (07:40 or 07:40:10) or a length of time back from now (10m, 2h); '{sinceText}' is neither. Nothing was read."));
            }

            between = true;
        }

        if (a.Positionals.Count == 0) return Task.FromResult(ctx.Fail("read: which file?"));
        var path = ctx.Runtime.ResolvePath(a.Positionals[0]);
        if (!File.Exists(path)) return Task.FromResult(ctx.Fail(Directory.Exists(path) ? $"read: {path} is a folder; `ls` lists it, `read` takes a file in it." : $"read: {PathLook.NotThere(path)}"));

        System.Text.RegularExpressions.Regex? grep = null;
        if (a.Get("grep") is { } pattern)
        {
            try
            {
                grep = new System.Text.RegularExpressions.Regex(pattern, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            }
            catch (ArgumentException ex)
            {
                return Task.FromResult(ctx.Fail("read: bad --grep pattern: " + ex.Message));
            }
        }

        int? head = a.Has("head") ? EventTools.AtLeastOne(a, "head", 50) : null;
        int? tail = a.Has("tail") ? EventTools.AtLeastOne(a, "tail", 50) : null;
        long rangeFrom = 0, rangeTo = long.MaxValue;
        var hasRange = false;
        var range = a.Get("lines");
        if (range != null)
        {
            // 100-180, 100- (from there to the end) or 100 (that one line). Anything else is refused: "98-" read as
            // line 98 alone looked like an answer to what was asked.
            var m = System.Text.RegularExpressions.Regex.Match(range.Trim(), "^([0-9]+)(-([0-9]*))?$");
            var open = m.Groups[2].Success && m.Groups[3].Length == 0;
            if (!m.Success || !long.TryParse(m.Groups[1].Value, out rangeFrom) || rangeFrom < 1 || (m.Groups[3].Length > 0 && (!long.TryParse(m.Groups[3].Value, out rangeTo) || rangeTo < rangeFrom)))
                return Task.FromResult(ctx.Fail($"read: --lines wants 100-180, 100- (from line 100 to the end) or 100 (that one line), counted from 1; '{range}' is none of them. Nothing was read."));
            if (open) rangeTo = long.MaxValue;
            else if (!m.Groups[2].Success) rangeTo = rangeFrom;
            hasRange = true;
        }

        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16);

        // A file's content leaves the PC: the person there finds that in the activity log, as with `pull`. The file
        // and what was asked of it, in one line; the command itself is not logged (read is a quiet tool).
        var asked = string.Join(' ', args.Where(x => !ReferenceEquals(x, a.Positionals[0])));
        ctx.Runtime.Audit.Write($"read {path}{(asked.Length > 0 ? " " + Format.Clip(asked, 80) : "")}");
        var length = fs.Length;
        var utf16 = DetectUtf16(fs);
        var isNew = a.Flag("new");
        var note = "";
        var anew = ""; // --new: another file has the name now
        long start = 0;
        var dropFirst = false; // a read that starts in the middle of the file starts in the middle of a line
        var firstNew = false;
        var lastPart = false; // no filter, big file: only its end is read

        if (isNew)
        {
            if (!ReadCursors.TryGetValue(path, out var mark))
            {
                start = Math.Max(0, length - (64 * 1024));
                dropFirst = start > 0;
                tail = 40;
                firstNew = true;
            }
            else if (mark.Holds(fs))
            {
                start = mark.Offset;
            }
            else
            {
                // Shorter than it was, or not the bytes it held before the place it was read up to: a log that was
                // rotated or written anew. All that this one holds is new, however far it has grown since.
                anew = "[the file was replaced or cut short since the last `read --new`: it was read from its first line again]";
            }
        }
        else if (grep == null && !between && head == null && tail == null && !hasRange && length > 2 * 1024 * 1024)
        {
            start = length - (512 * 1024);
            dropFirst = true;
            tail = 200;
            lastPart = true;
        }
        else if (tail != null && grep == null && !between && !hasRange && head == null && length > 8 * 1024 * 1024)
        {
            // Only the end is wanted: do not read gigabytes to reach it.
            start = StartOfLast(fs, length, tail.Value, utf16);
        }

        if (utf16 != null && start % 2 != 0) start--;

        // With --grep, --between, --lines or --head the file is scanned from its first byte to its last, whatever
        // its size: "no matches" must mean there are none.
        var numbered = (grep != null || between || hasRange) && start == 0;
        var inSpan = false; // --between: the last line that had a time was inside the span
        long timed = 0;
        TimeSpan? firstTime = null, lastTime = null;
        const int maxShown = 5000;
        var window = new Queue<(long no, string text, bool joins)>(); // joins: goes on where the entry before it ends
        var windowSize = tail ?? (head == null ? (grep != null ? 300 : maxShown) : int.MaxValue);
        var listed = new List<(long no, string text, bool joins)>();
        long lineNo = 0, matched = 0, consumed = start, lastMatch = 0, windowLines = 0;
        var goesOn = false;                              // the piece before was cut out of a line of more than 1 MB: this one is the same line
        var (carried, shownBefore) = ("", false);        // the end of that piece, and whether it is shown
        var inPieces = new SortedSet<long>();
        foreach (var (part, end, complete, more) in Pieces(fs, start, utf16))
        {
            var same = goesOn;
            goesOn = more;
            if (dropFirst)
            {
                dropFirst = more;
                consumed = end;
                continue;
            }

            if (isNew && !complete) break; // still being written: it is returned whole by the next call
            if (!same)
            {
                if (head != null && tail == null && matched >= head) break;
                lineNo++;
                (carried, shownBefore) = ("", false);
            }

            if (hasRange && lineNo > rangeTo) break;
            consumed = end;
            var text = part;
            if (between && !same && TimeIn(text) is { } at)
            {
                inSpan = betweenFrom <= betweenTo ? at >= betweenFrom && at < betweenTo : at >= betweenFrom || at < betweenTo;
                if (!hasRange || lineNo >= rangeFrom)
                {
                    timed++;
                    firstTime ??= at;
                    lastTime = at;
                }
            }

            if (hasRange && lineNo < rangeFrom) continue;
            if (between && !inSpan) continue;

            var match = grep == null || grep.IsMatch(text);
            if (!match && carried.Length > 0)
            {
                // What is looked for may lie across the cut.
                var across = grep!.Matches(carried + text).FirstOrDefault(m => m.Index + m.Length > carried.Length);
                if (across != null)
                {
                    match = true;
                    if (!shownBefore && across.Index < carried.Length) text = carried[across.Index..] + text;
                }
            }

            var joins = same && shownBefore;
            if (grep != null && more) carried = part[^Math.Min(part.Length, 4096)..];
            if (grep != null && (same || more)) inPieces.Add(lineNo);
            shownBefore = match;
            if (!match) continue;
            var another = lastMatch != lineNo;
            lastMatch = lineNo;
            if (another) matched++;
            if (head != null && tail == null)
            {
                listed.Add((lineNo, text, joins));
            }
            else
            {
                window.Enqueue((lineNo, text, joins));
                if (another) windowLines++;
                for (; windowLines > windowSize; windowLines--)
                {
                    var oldest = window.Peek().no;
                    while (window.Count > 0 && window.Peek().no == oldest) window.Dequeue();
                }
            }
        }

        if (isNew) ReadCursors[path] = LogMark.At(fs, consumed);
        IEnumerable<(long no, string text, bool joins)> result = head != null && tail == null ? listed : window;
        if (head != null && tail != null) result = window.GroupBy(l => l.no).Take(head.Value).SelectMany(l => l);

        // The pieces of a long line are one line again.
        var shown = new List<(long no, string text)>();
        foreach (var run in result.Aggregate(new List<(long no, List<string> parts)>(), (list, l) =>
                 {
                     if (l.joins && list.Count > 0) list[^1].parts.Add(l.text);
                     else list.Add((l.no, [l.text]));
                     return list;
                 })) shown.Add((run.no, run.parts.Count == 1 ? run.parts[0] : string.Concat(run.parts)));
        var shownLines = shown.Select(l => l.no).Distinct().Count();
        static string Lined(long n) => $"{n} line{(n == 1 ? "" : "s")}";
        if (firstNew)
        {
            note = lineNo == 0 && start > 0 ? "[first read: the file ends in one line of more than 64K, which is not shown; later --new calls return only appended lines]"
                : grep != null ? $"[first read: {matched} of the last {Lined(lineNo)} match; later --new calls return only appended lines]"
                : "[first read: showing the end; later --new calls return only appended lines]";
        }
        else if (lastPart)
        {
            note = $"[file is {Format.Bytes(length)}; {(shownLines > 0 ? $"showing its last {Lined(shownLines)}" : "it ends in one line of more than 512K, which is not shown")}. Use --grep/--lines/--head/--tail to look elsewhere, or `pull` it]";
        }

        if (tail == null && head == null && matched > shownLines)
            note = grep != null ? $"[{matched} matches; showing the last {shownLines}. Narrow the pattern or use --head/--tail]" : $"[{matched} lines; showing the last {shownLines}. Use --lines/--head/--tail]";
        if (between && shown.Count == 0)
        {
            static string Clock(TimeSpan t) => t.ToString(@"hh\:mm\:ss", System.Globalization.CultureInfo.InvariantCulture);
            var where = !hasRange ? "of this file" : rangeTo == long.MaxValue ? $"from line {rangeFrom} on" : $"of lines {rangeFrom}-{rangeTo}";
            note = timed == 0
                ? $"[no line {where} has a time of day (HH:MM or HH:MM:SS) within its first 48 characters: {(sinceNote.Length > 0 || a.Has("since") ? "--since" : "--between")} has nothing to go by]"
                : $"[no {(grep != null ? "matching " : "")}line from {Clock(betweenFrom)}{(betweenTo >= TimeSpan.FromDays(1) ? " on" : $" up to {Clock(betweenTo)}")}; the {timed} lines {where} that have a time run from {Clock(firstTime!.Value)} to {Clock(lastTime!.Value)}]";
        }

        // Lines the file does not have: said with how many it has, not as "[empty]". (With --lines the file was read
        // from its first line, so the count is the file's own.)
        if (hasRange && !isNew && lineNo < rangeFrom)
            note = $"[the file has {lineNo} line{(lineNo == 1 ? "" : "s")}: --lines {range} is past its end]";

        // What the filter passed over counts as read, and the next --new does not bring it: "[no new lines]" was untrue.
        if (isNew && !firstNew && lineNo > matched && grep != null)
            note += $"{(note.Length > 0 ? " " : "")}[{matched} of {lineNo} new {(lineNo == 1 ? "line matches" : "lines match")}; {(lineNo - matched == 1 ? "the other counts" : "the others count")} as read]";
        var cut = shown.Select(l => l.no).Distinct().Where(inPieces.Contains).ToList();
        if (cut.Count > 0) note += $"{(note.Length > 0 ? " " : "")}[of line {string.Join(", ", cut.Take(5))}{(cut.Count > 5 ? $" and {cut.Count - 5} more" : "")}, longer than 1M, only the pieces of 1M that match are shown]";
        if (sinceNote.Length > 0 && shown.Count > 0) note = note.Length > 0 ? note + " [" + sinceNote + "]" : "[" + sinceNote + "]";
        if (anew.Length > 0) note = note.Length > 0 ? anew + " " + note : anew;

        var sb = new StringBuilder();
        var printed = shown.Select(l => (numbered ? $"{l.no}: {l.text}" : l.text, l.text)).ToList();
        foreach (var line in a.Flag("no-fold") ? printed.Select(l => l.Item1) : LineFold.Similar(printed, text => TimeIn(text) != null)) sb.Append(line).Append('\n');
        ctx.Out.Write(sb.ToString());
        if (note.Length > 0) ctx.Out.WriteLine(note);
        else if (shown.Count == 0) ctx.Out.WriteLine(isNew ? "[no new lines]" : grep != null ? "[no matches]" : "[empty]");
        return Task.FromResult(0);
    }

    /// <summary>"12:02", "12:02:30" or "12:02:30.250" as a time of day, or null.</summary>
    private static TimeSpan? TimeOfDay(string text)
    {
        var m = System.Text.RegularExpressions.Regex.Match(text.Trim(), @"^([0-9]{1,2}):([0-9]{2})(?::([0-9]{2})(?:[.,:]([0-9]{1,3}))?)?$");
        return m.Success ? TimeFrom(m, null) : null;
    }

    /// <param name="afternoon">A 12-hour clock's half of the day (PM), or null for a 24-hour time.</param>
    private static TimeSpan? TimeFrom(System.Text.RegularExpressions.Match m, bool? afternoon)
    {
        int h = int.Parse(m.Groups[1].Value), min = int.Parse(m.Groups[2].Value), sec = m.Groups[3].Success ? int.Parse(m.Groups[3].Value) : 0;
        if (afternoon is { } pm)
        {
            // A 12-hour clock: 12 AM is midnight, 1 PM is 13. Some programs write the half of the day next to a 24-hour
            // time ("오후 13:05"): that hour is right as it is.
            if (h <= 12) h = (h % 12) + (pm ? 12 : 0);
        }

        if (h > 23 || min > 59 || sec > 59) return null;
        var ms = m.Groups[4].Success ? int.Parse(m.Groups[4].Value.PadRight(3, '0')) : 0;
        return new TimeSpan(0, h, min, sec, ms);
    }

    /// <summary>The time of day a log line starts with: the first HH:MM[:SS[.fff]] within its first 48 characters, or null.</summary>
    private static TimeSpan? TimeIn(string line)
    {
        var m = LineTime().Match(line.Length > 80 ? line[..80] : line); // the time has to START within the first 48 characters
        if (!m.Success || m.Groups[1].Index >= 48) return null;

        // The half of the day stands after the time ("1:05:03 PM") or, as Korean Windows writes it, before ("오후 1:05:03").
        var half = m.Groups["before"].Success ? m.Groups["before"].Value : m.Groups["after"].Success ? m.Groups["after"].Value : null;
        return TimeFrom(m, half == null ? null : half == "오후" || half[0] is 'P' or 'p');
    }

    // A colon stands before the time in a web server's access log ([31/Dec/2026:12:02:03 +0900]), and before the
    // milliseconds in some others (12:02:03:456).
    [System.Text.RegularExpressions.GeneratedRegex(@"(?:(?<before>오전|오후|(?<![A-Za-z])[AaPp][Mm]) ?)?(?:(?<![0-9:.])|(?<=/[0-9]{4}:))([0-9]{1,2}):([0-9]{2})(?::([0-9]{2})(?:(?:[.,]|:(?=[0-9]{3}(?![0-9])))([0-9]{1,3}))?)?(?![0-9:])(?: ?(?<after>[AaPp][Mm]\b|오전|오후))?")]
    private static partial System.Text.RegularExpressions.Regex LineTime();

    /// <summary>UTF-16 (with a BOM, or recognisable by its zero bytes), or null for byte-oriented text (UTF-8 / ANSI).</summary>
    internal static Encoding? DetectUtf16(FileStream fs)
    {
        var probe = new byte[4096];
        fs.Position = 0;
        var n = fs.Read(probe, 0, probe.Length);
        if (n >= 2 && probe[0] == 0xFF && probe[1] == 0xFE) return Encoding.Unicode;
        if (n >= 2 && probe[0] == 0xFE && probe[1] == 0xFF) return Encoding.BigEndianUnicode;
        if (n < 8) return null;
        int oddZeros = 0, evenZeros = 0;
        for (var i = 0; i + 1 < n; i += 2)
        {
            if (probe[i] == 0) evenZeros++;
            if (probe[i + 1] == 0) oddZeros++;
        }

        if (oddZeros > n / 8 && evenZeros < n / 64) return Encoding.Unicode;
        if (evenZeros > n / 8 && oddZeros < n / 64) return Encoding.BigEndianUnicode;
        return null;
    }

    /// <summary>Where the last lines of a file start, found from its end so that gigabytes need not be read to reach them.</summary>
    private static long StartOfLast(FileStream fs, long length, int lines, Encoding? utf16)
    {
        var buffer = new byte[1 << 16];
        long found = 0;
        for (var end = length - (utf16 != null ? length % 2 : 0); end > 0;)
        {
            var from = Math.Max(0, end - buffer.Length);
            fs.Position = from;
            var read = fs.ReadAtLeast(buffer, (int)(end - from), throwOnEndOfStream: false);
            for (var i = (int)Math.Min(read, end - from) - 1; i >= 0; i--)
            {
                var newline = utf16 == null ? buffer[i] == (byte)'\n'
                    : i % 2 == 0 && i + 1 < read && (utf16 == Encoding.Unicode ? buffer[i] == 0x0A && buffer[i + 1] == 0 : buffer[i] == 0 && buffer[i + 1] == 0x0A);
                if (newline && ++found > lines) return from + i + (utf16 == null ? 1 : 2); // one more than asked for: the last line has its own at its end
            }

            end = from;
        }

        return 0;
    }

    /// <summary>
    /// Lines of a text file from a byte offset, with the offset just past each line and whether it is complete: it
    /// ended in a newline, or it is a piece of a line of more than 1 MB. Only the last one can be incomplete.
    /// </summary>
    internal static IEnumerable<(string text, long end, bool complete)> Lines(FileStream fs, long start, Encoding? utf16) => Pieces(fs, start, utf16).Select(p => (p.text, p.end, p.complete));

    /// <summary>
    /// As <see cref="Lines"/>, with whether the next one goes on with the same line (one of more than 1 MB is handed out
    /// in pieces). Each line is decoded on its own (strict UTF-8, else the ANSI code page) and a piece is cut between two
    /// characters, so a multi-byte character is never cut and a file that mixes encodings still reads correctly.
    /// </summary>
    internal static IEnumerable<(string text, long end, bool complete, bool more)> Pieces(FileStream fs, long start, Encoding? utf16)
    {
        const int maxLine = 1 << 20; // a "line" longer than 1 MB is binary data or a minified blob: hand it out in pieces

        // May the piece end before this character? In the ANSI code pages of East Asia a byte below 0x30 is never a part
        // of a character, so such a place is waited for a little; after that, any place that does not cut UTF-8.
        bool MayCut(byte b0, byte b1, int length)
        {
            if (utf16 != null)
            {
                var unit16 = utf16 == Encoding.Unicode ? b0 | (b1 << 8) : (b0 << 8) | b1;
                return unit16 is not ('\n' or '\r' or (>= 0xDC00 and <= 0xDFFF));
            }

            return b0 is not ((byte)'\n' or (byte)'\r') && (length < maxLine + 4096 ? b0 < 0x30 : (b0 & 0xC0) != 0x80);
        }

        var strict = new UTF8Encoding(false, true);
        Encoding? ansi = null;
        var unit = utf16 != null ? 2 : 1;
        var buffer = new byte[1 << 16];
        var line = new List<byte>(256);
        fs.Position = start;
        var position = start;
        var first = start == 0;

        string Decode(List<byte> bytes)
        {
            var span = System.Runtime.InteropServices.CollectionsMarshal.AsSpan(bytes);
            string s;
            if (utf16 != null)
            {
                s = utf16.GetString(span);
            }
            else
            {
                try
                {
                    s = strict.GetString(span);
                }
                catch (DecoderFallbackException)
                {
                    if (ansi == null)
                    {
                        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
                        ansi = Encoding.GetEncoding((int)Native.Win32.GetACP());
                    }

                    s = ansi.GetString(span);
                }
            }

            if (first)
            {
                first = false;
                s = s.TrimStart('\uFEFF');
            }

            return s.TrimEnd('\r', '\n');
        }

        int read;
        while ((read = fs.Read(buffer, 0, buffer.Length - (buffer.Length % unit))) > 0)
        {
            for (var i = 0; i + unit <= read; i += unit)
            {
                if (line.Count >= maxLine && MayCut(buffer[i], unit == 2 ? buffer[i + 1] : (byte)0, line.Count))
                {
                    // Whole as far as a reader goes that waits for lines to be complete (`read --new`, `follow`): held
                    // back as "still being written", it was never got past.
                    yield return (Decode(line), position, true, true);
                    line.Clear();
                }

                line.Add(buffer[i]);
                if (unit == 2) line.Add(buffer[i + 1]);
                position += unit;
                var newline = unit == 1
                    ? buffer[i] == (byte)'\n'
                    : (utf16 == Encoding.Unicode ? buffer[i] == 0x0A && buffer[i + 1] == 0 : buffer[i] == 0 && buffer[i + 1] == 0x0A);
                if (newline)
                {
                    yield return (Decode(line), position, true, false);
                    line.Clear();
                }
            }
        }

        if (line.Count > 0) yield return (Decode(line), position, false, false);
    }

    private static Task<int> StatAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "hashes");
        if (a.Positionals.Count == 0) return Task.FromResult(ctx.Fail("stat: which file?"));
        if (new[] { "strings", "min", "max" }.FirstOrDefault(o => a.Has(o) && (a.Flag("hashes") || !a.Has("strings"))) is { } unused)
            return Task.FromResult(ctx.Fail($"stat: --{unused} {(unused == "strings" ? "does not go with --hashes" : a.Flag("hashes") ? "goes with --strings, not with --hashes" : "goes with --strings REGEX")}. Nothing was read."));
        if (a.Flag("hashes"))
        {
            var folder = ctx.Runtime.ResolvePath(a.Positionals[0]);
            if (!Directory.Exists(folder)) return Task.FromResult(ctx.Fail($"stat --hashes: {folder} is not a folder on the target."));
            var unread = new List<string>();
            var hashes = FolderHashes.Of(folder, ctx.Ct, unread);
            ctx.Out.WriteLine(FolderHashes.Header);
            foreach (var (file, hash) in hashes) ctx.Out.WriteLine($"{hash} {file}");
            ctx.Out.WriteLine("end"); // a list that was cut short is not taken for the whole one
            if (unread.Count > 0) ctx.Err.WriteLine($"stat --hashes: NOT in the list, {unread.Count} could not be read: {string.Join(", ", unread.Take(8))}{(unread.Count > 8 ? $" and {unread.Count - 8} more" : "")}"); // exit 0 all the same: `push` reads the list
            return Task.FromResult(0);
        }

        System.Text.RegularExpressions.Regex? strings = null;
        if (a.Get("strings") is { } pattern)
        {
            try
            {
                strings = new System.Text.RegularExpressions.Regex(pattern, System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);
            }
            catch (ArgumentException ex)
            {
                return Task.FromResult(ctx.Fail("stat: bad --strings pattern: " + ex.Message));
            }
        }

        var rc = 0;
        foreach (var arg in a.Positionals)
        {
            var path = ctx.Runtime.ResolvePath(arg);
            if (Directory.Exists(path))
            {
                var (unreadable, links) = (new List<string>(), new List<string>());
                try
                {
                    var files = Walk(path, true, unreadable, links).OfType<FileInfo>().Select((f, i) => i < MostFresh ? Fresh(f).size : f.Length).ToList();
                    ctx.Out.WriteLine($"{path}  folder, {files.Count} files, {Format.Bytes(files.Sum())}{Unread(path, unreadable)}{NotFollowed(path, links)}{StaleAfter(files.Count)}");
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
                {
                    // Not "0 files": a folder that may not be listed is not an empty one.
                    ctx.Err.WriteLine($"stat: {path} is a folder that cannot be read: {ex.Message.Replace($" '{path}'", "")}");
                    rc = 1;
                }

                continue;
            }

            if (!File.Exists(path))
            {
                ctx.Err.WriteLine($"stat: {PathLook.NotThere(path)}");
                rc = 1;
                continue;
            }

            var fi = new FileInfo(path);
            ctx.Out.WriteLine(path);
            ctx.Out.WriteLine($"  size      {fi.Length} ({Format.Bytes(fi.Length)})");
            ctx.Out.WriteLine($"  modified  {Format.Dated(fi.LastWriteTimeUtc)}   created {Format.Dated(fi.CreationTimeUtc)}   attrs {fi.Attributes}");
            var vi = FileVersionInfo.GetVersionInfo(path);
            if (FileVersions.WithText(vi) is { Length: > 0 } version)
                ctx.Out.WriteLine($"  version   file {version}  product {FileVersions.Product(vi)}  \"{Format.Clip(vi.FileDescription, 60)}\"  {Format.Clip(vi.CompanyName, 40)}");
            if (DescribePe(path) is { } pe) ctx.Out.WriteLine($"  image     {pe}");
            if (path.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
            {
                // What the shortcut starts, as Explorer would: the three things that decide how the app comes up.
                if (Native.ShellLink.Read(path, out var why) is not { } link)
                {
                    ctx.Out.WriteLine($"  shortcut  (cannot be read: {why})");
                }
                else if (link.Target.Length == 0)
                {
                    ctx.Out.WriteLine("  shortcut  does not point to a file (a Store app, a web link or a shell folder)");
                }
                else if (link.Advertised)
                {
                    ctx.Out.WriteLine($"  shortcut  made by Windows Installer: the link holds no program path (Windows works it out when the shortcut is used), only its icon file {link.Target}");
                    ctx.Out.WriteLine($"            arguments {(link.Arguments.Length > 0 ? link.Arguments : "(none)")}");
                }
                else
                {
                    ctx.Out.WriteLine($"  shortcut  target    {link.Target}{(File.Exists(link.Target) || Directory.Exists(link.Target) ? "" : "   (DOES NOT EXIST)")}");
                    ctx.Out.WriteLine($"            arguments {(link.Arguments.Length > 0 ? link.Arguments : "(none)")}");
                    ctx.Out.WriteLine("            start in  " + (link.WorkingDirectory.Length == 0 ? "(none named)"
                        : link.WorkingDirectory + (Directory.Exists(link.WorkingDirectory) ? "" : "   (DOES NOT EXIST)")));
                }
            }

            try
            {
                using var s = fi.OpenRead();
                ctx.Out.WriteLine($"  sha256    {Convert.ToHexString(SHA256.HashData(s)).ToLowerInvariant()}");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                ctx.Out.WriteLine($"  sha256    (unreadable: {ex.Message})");
            }

            // Mark of the Web: files that came from the internet/another PC can be blocked by SmartScreen or load with reduced trust.
            try
            {
                var zone = File.ReadAllText(path + ":Zone.Identifier");
                var id = zone.Split('\n').FirstOrDefault(l => l.StartsWith("ZoneId=", StringComparison.Ordinal))?.Trim();
                ctx.Out.WriteLine(id is "ZoneId=3" or "ZoneId=4" ? $"  blocked   yes, marked as downloaded ({id}). Unblock-File removes it."
                    : $"  zone      {id switch { "ZoneId=0" => "this PC", "ZoneId=1" => "the intranet", "ZoneId=2" => "a trusted site", _ => "unknown" }} ({id ?? "a Zone.Identifier without a ZoneId"}): not marked as downloaded from the internet");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
            {
                // no mark
            }

            if (strings != null)
            {
                // The file's text leaves the PC, as with `read`.
                ctx.Runtime.Audit.Write($"stat {path} --strings {Format.Clip(strings.ToString(), 80)}");
                WriteStrings(ctx, path, strings, Math.Max(2, a.GetInt("min", 5)), Math.Max(1, a.GetInt("max", 40)));
            }
        }

        return Task.FromResult(rc);
    }

    private static void WriteStrings(ToolContext ctx, string path, System.Text.RegularExpressions.Regex re, int min, int max)
    {
        BinaryStrings.Result found;
        try
        {
            found = BinaryStrings.Find(path, re, min);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ctx.Out.WriteLine($"  strings   (cannot be read: {ex.Message})");
            return;
        }

        var kinds = found.Matches.GroupBy(m => m.Kind).Select(g => $"{g.Count()} {(g.Key == "#US" ? ".NET string literals" : g.Key)}");
        ctx.Out.WriteLine($"  strings   {found.Matches.Count} different texts match /{re}/" + (found.Matches.Count > 0 ? $" ({string.Join(", ", kinds)})" : "") +
                          $", among {found.Total} strings of {min}+ characters" + (found.Literals > 0 ? $" ({found.Literals} string literals in its .NET code)" : "") +
                          (found.SearchedBytes is { } cut ? $"; only the first {Format.Bytes(cut)} of the file were searched" : ""));
        foreach (var m in found.Matches.Take(max))
        {
            var (from, text) = (0, m.Text);
            if (text.Length > 200)
            {
                // A run can be a whole JSON document: the match, with what stands around it.
                var match = re.Match(text);
                from = Math.Max(0, match.Index - 40);
                if (from > 0 && char.IsLowSurrogate(text[from])) from--;
                var to = Math.Min(text.Length, Math.Max(match.Index + Math.Min(match.Length, 120) + 40, from + 200));
                text = (from > 0 ? "…" : "") + text[from..to] + (to < text.Length ? "…" : "");
            }

            var offset = m.Offset + (m.Kind is "ascii" or "utf8" ? Encoding.UTF8.GetByteCount(m.Text.AsSpan(0, from)) : from * 2);
            ctx.Out.WriteLine($"    0x{offset:X8}  {m.Kind,-5}  \"{Format.Clip(text, 220)}\"");
        }

        if (found.Matches.Count > max) ctx.Out.WriteLine($"    … {found.Matches.Count - max} more (--max {found.Matches.Count}, or a narrower pattern)");
    }

    /// <summary>"x64 native GUI" / "x86 .NET (AnyCPU, 32-bit preferred)" etc., or null when the file is not a PE image.</summary>
    public static string? DescribePe(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var pe = new PEReader(fs);
            var h = pe.PEHeaders;
            if (h.PEHeader == null) return null;
            var machine = h.CoffHeader.Machine switch
            {
                Machine.I386 => "x86",
                Machine.Amd64 => "x64",
                Machine.Arm64 => "arm64",
                Machine.Arm or Machine.ArmThumb2 => "arm",
                var m => m.ToString(),
            };
            var kind = h.IsDll ? "DLL" : h.PEHeader.Subsystem == Subsystem.WindowsCui ? "console EXE" : "GUI EXE";
            if (h.CorHeader is { } cor)
            {
                var flags = cor.Flags;
                var ilOnly = h.CoffHeader.Machine == Machine.I386 && (flags & CorFlags.ILOnly) != 0;

                // "Prefer 32-bit" sets the Requires32Bit bit as well, so it has to be tested first.
                var bitness = ilOnly && (flags & CorFlags.Prefers32Bit) != 0 ? "AnyCPU (32-bit preferred)"
                    : ilOnly && (flags & CorFlags.Requires32Bit) == 0 ? "AnyCPU"
                    : machine;
                return $"{bitness} .NET {kind}";
            }

            return $"{machine} native {kind}";
        }
        catch (Exception ex) when (ex is BadImageFormatException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static Task<int> LocksAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args);
        if (a.Get("object") is { } objectName) return Task.FromResult(ObjectHolders(ctx, objectName));
        if (a.Has("object")) return Task.FromResult(ctx.Fail("locks: --object needs a name, e.g. Local\\MyApp.SingleInstance"));
        if (args.Length == 0) return Task.FromResult(ctx.Fail("locks: which file?"));
        var rc = 0;
        foreach (var arg in args)
        {
            var path = ctx.Runtime.ResolvePath(arg);
            if (!File.Exists(path) && !Directory.Exists(path))
            {
                // Restart Manager takes any path: "not held open" for a mistyped one read as an answer about the file.
                ctx.Err.WriteLine($"locks: {PathLook.NotThere(path)}");
                rc = 1;
                continue;
            }

            if (Directory.Exists(path))
            {
                ctx.Err.WriteLine($"locks: {path} is a folder, about which Windows cannot be asked: name a file in it.");
                rc = 1;
                continue;
            }

            var holders = WhoLocks(path, out var error);
            if (error != null)
            {
                ctx.Out.WriteLine($"{path}: {error}");
                if (!error.EndsWith("hold it", StringComparison.Ordinal)) rc = 1; // not known who has it open
            }
            else if (holders.Count == 0) ctx.Out.WriteLine($"{path}: not held open by any process");
            else ctx.Out.WriteLine($"{path}: held by " + string.Join(", ", holders.Select(h => $"{h.name} (pid {h.pid})")));
        }

        return Task.FromResult(rc);
    }

    private static readonly HashSet<string> NamedObjectTypes = new(StringComparer.Ordinal) { "Mutant", "Event", "Semaphore", "Section", "Job", "Timer" };

    /// <summary>Every process that has a handle to the named object, found by the names of their handles.</summary>
    private static int ObjectHolders(ToolContext ctx, string wanted)
    {
        wanted = wanted.Trim().Trim('"');
        var bare = !wanted.StartsWith(@"Local\", StringComparison.OrdinalIgnoreCase) && !wanted.StartsWith(@"Global\", StringComparison.OrdinalIgnoreCase) && !wanted.StartsWith('\\');
        bool Matches(string name) => name.Equals(wanted, StringComparison.OrdinalIgnoreCase) ||
                                     (bare && name.IndexOf('\\') is var i and > 0 && name[(i + 1)..].Equals(wanted, StringComparison.OrdinalIgnoreCase));

        var names = new HandleNames.Names();
        var all = HandleSnapshot.Handles();
        var found = new List<string>();
        var closed = 0;
        var looked = 0;
        foreach (var (pid, handles) in all.OrderBy(kv => kv.Key))
        {
            if (pid is 0 or 4 || pid == Environment.ProcessId) continue;
            var objects = handles.Where(h => NamedObjectTypes.Contains(h.type)).ToList();
            if (objects.Count == 0) continue;
            var read = HandleNames.Read(pid, NamedObjectTypes.Contains, objects, names);
            if (read == null)
            {
                closed++;
                continue;
            }

            looked++;
            foreach (var ((type, name), count) in read.Counts.Where(kv => Matches(kv.Key.name)))
                found.Add($"{names.Processes.GetValueOrDefault(pid, "?")} (pid {pid}): {type} {name}{(count > 1 ? $" x{count}" : "")}");
        }

        var scope = $"{looked} processes looked at" + (closed > 0 ? $"; {closed} could not be opened (other users' or protected processes{(Environment.IsPrivilegedProcess ? "" : ": run agentprobe elevated on the target to see them")})" : "");
        if (found.Count == 0)
        {
            ctx.Out.WriteLine($"{wanted}: no process that was looked at has it open ({scope})");
            return 1;
        }

        ctx.Out.WriteLine($"{wanted}: open in {found.Count} place{(found.Count == 1 ? "" : "s")} ({scope})");
        foreach (var f in found) ctx.Out.WriteLine("  " + f);
        return 0;
    }

    /// <summary>"MyApp.exe (pid 12), Other.exe (pid 34)": who has the file open, or "" when nobody is found.</summary>
    internal static string WhoHolds(string path) => string.Join(", ", WhoLocks(path, out _).Select(h => $"{h.name} (pid {h.pid})"));

    /// <summary>Restart Manager answers "who has this file open" without touching other processes' handles.</summary>
    private static unsafe List<(int pid, string name)> WhoLocks(string path, out string? error)
    {
        var result = new List<(int, string)>();
        error = null;
        var key = stackalloc char[40];
        if (RmStartSession(out var session, 0, key) != 0)
        {
            error = "Restart Manager unavailable";
            return result;
        }

        try
        {
            fixed (char* p = path)
            {
                var files = stackalloc char*[1];
                files[0] = p;
                if (RmRegisterResources(session, 1, files, 0, 0, 0, 0) != 0)
                {
                    error = "cannot query (does the file exist?)";
                    return result;
                }
            }

            const int infoSize = 668;
            uint count = 32;
            var buffer = new byte[infoSize * count];
            fixed (byte* b = buffer)
            {
                var rc = RmGetList(session, out _, ref count, b, out _);
                if (rc != 0)
                {
                    error = rc == 234 ? "more than 32 processes hold it" : $"who has it open is not known (Restart Manager error {rc})";
                    return result;
                }

                for (var i = 0; i < count; i++)
                {
                    var entry = b + (i * infoSize);
                    result.Add((*(int*)entry, new string((char*)(entry + 12))));
                }
            }
        }
        finally
        {
            RmEndSession(session);
        }

        return result;
    }

    [LibraryImport("rstrtmgr.dll")]
    private static unsafe partial int RmStartSession(out uint session, int flags, char* key);

    [LibraryImport("rstrtmgr.dll")]
    private static unsafe partial int RmRegisterResources(uint session, uint fileCount, char** files, uint appCount, nint apps, uint serviceCount, nint services);

    [LibraryImport("rstrtmgr.dll")]
    private static unsafe partial int RmGetList(uint session, out uint needed, ref uint count, byte* infos, out uint rebootReasons);

    [LibraryImport("rstrtmgr.dll")]
    private static partial int RmEndSession(uint session);
}
