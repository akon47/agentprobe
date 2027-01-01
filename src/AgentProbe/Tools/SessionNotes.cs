using System.Text.RegularExpressions;
using AgentProbe.Native;
using AgentProbe.Target;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>
/// What an agent would otherwise have to ask after every step, added to the answer of whatever it ran next (as
/// <see cref="CrashNotes"/> does for crashes): the lines an app wrote to a log it was told to follow, and a window
/// that stopped responding, with what its thread waits for.
/// </summary>
internal static class SessionNotes
{
    public static IEnumerable<Tool> Tools =>
    [
        new("follow", "Logs", "Follow a log file: its new lines that matter are added to the answer of your next command",
            """
            follow <file-or-pattern> [--grep REGEX]     from now on (default --grep: error|exception|fail|fatal)
            follow                                      what is followed, and how much each has reported
            follow --off [file-or-pattern]
              After this, every command's answer ends with the lines the file gained since the previous command that
              match --grep (the first 3 and the last, with how many there were): no `read --new` after every step,
              and an error the app logged while you did something else is not missed. Lines that differ only in
              their numbers count as one. A pattern (C:\\App\\Logs\\*.log) follows the files it matches, also ones
              made later (a log that starts a new file every day). Only what is written after `follow` is reported.
              Of more than 200 files that match, the 200 written last are looked at (the answer says how many are
              not). A log that was rotated meanwhile is reported from its first line.
            """, FollowAsync) { Quiet = true },
    ];

    public sealed class Followed
    {
        public required string Spec;
        public required Regex Pattern;
        public required string PatternText;
        public readonly Dictionary<string, FileTools.LogMark> Cursors = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// How long each file was at `follow` that has no cursor yet: the ones of a pattern that are not among the
        /// newest, and one that could not be opened. Written to again, such a file is reported from there on, not
        /// from its first line as if it were new.
        /// </summary>
        public readonly Dictionary<string, long> Older = new(StringComparer.OrdinalIgnoreCase);
        public DateTime SinceUtc = DateTime.UtcNow;
        public long Reported, Seen;
    }

    private static Task<int> FollowAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "off");
        var followed = ctx.Runtime.Followed;
        if (a.Flag("off"))
        {
            lock (followed)
            {
                var spec = a.Positionals.Count > 0 ? ctx.Runtime.ResolvePath(a.Positionals[0]) : null;
                var removed = followed.RemoveAll(f => spec == null || f.Spec.Equals(spec, StringComparison.OrdinalIgnoreCase));
                if (removed == 0) return Task.FromResult(ctx.Fail(spec == null ? "follow --off: nothing is followed." : $"follow --off: {spec} is not followed."));
                ctx.Out.WriteLine($"no longer following {removed} log{(removed == 1 ? "" : "s")}");
            }

            return Task.FromResult(0);
        }

        if (a.Positionals.Count == 0)
        {
            lock (followed)
            {
                if (followed.Count == 0)
                {
                    ctx.Out.WriteLine("nothing is followed. `follow <file> [--grep REGEX]` adds a log's new matching lines to the answers that come after.");
                    return Task.FromResult(0);
                }

                var t = new Table("SINCE", ">NEW LINES", ">REPORTED", "MATCHING", "FILE");
                foreach (var f in followed) t.Add(Format.Time(f.SinceUtc), f.Seen, f.Reported, "/" + Format.Clip(f.PatternText, 40) + "/", f.Spec);
                ctx.Out.Write(t.ToString());
            }

            return Task.FromResult(0);
        }

        var path = ctx.Runtime.ResolvePath(a.Positionals[0]);
        var patternText = a.Get("grep") ?? "error|exception|fail|fatal";
        Regex pattern;
        try
        {
            pattern = new Regex(patternText, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
        }
        catch (ArgumentException ex)
        {
            return Task.FromResult(ctx.Fail("follow: bad --grep pattern: " + ex.Message));
        }

        var wild = Path.GetFileName(path).IndexOfAny(['*', '?']) >= 0;
        var folder = Path.GetDirectoryName(path) ?? "";
        if (!wild && Directory.Exists(path)) return Task.FromResult(ctx.Fail($"follow: {path} is a folder; name a file in it or a pattern such as {Path.Combine(path, "*.log")}."));
        if (!Directory.Exists(folder)) return Task.FromResult(ctx.Fail($"follow: the folder {folder} does not exist on the target."));
        var entry = new Followed { Spec = path, Pattern = pattern, PatternText = patternText };

        // What is there now is the past: only what is written from here on is reported.
        var (existing, more) = Files(entry);
        foreach (var info in existing)
        {
            try
            {
                using var fs = new FileStream(info.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                entry.Cursors[info.FullName] = FileTools.LogMark.At(fs, fs.Length);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Not to be opened now (a program holds it alone): its length is known all the same. Or it went away in
                // between: then it has nothing to report either.
                if (info.Exists) entry.Older[info.FullName] = info.Length;
            }
        }

        // Opened for its length: the one in the folder's listing lags behind while a program holds the file open.
        foreach (var info in more)
        {
            using var fs = TryOpen(info.FullName);
            entry.Older[info.FullName] = fs?.Length ?? info.Length;
        }

        lock (followed)
        {
            followed.RemoveAll(f => f.Spec.Equals(path, StringComparison.OrdinalIgnoreCase));
            followed.Add(entry);
        }

        ctx.Runtime.Audit.Write($"follow {path} --grep {Format.Clip(patternText, 80)}"); // its lines leave the PC, as with `read`
        ctx.Out.WriteLine($"following {path}" + (wild ? $" ({existing.Count} file{(existing.Count == 1 ? "" : "s")} now{(more.Count > 0 ? $", the ones written last; {more.Count} more, written longer ago, are NOT followed unless they are written to again" : "")}; ones made later are followed too)" : existing.Count == 0 ? " (it does not exist yet: it is followed from its first line once it does)" : "") +
                          $": lines written from now on that match /{patternText}/ are added to the answers of your next commands. `follow --off` stops it.");
        return Task.FromResult(0);
    }

    private const int MostFiles = 200;

    /// <summary>
    /// The files a followed name or pattern stands for now. Of a pattern's, the ones written last are looked at after
    /// each command (in a folder of date-named logs those are the ones that grow) and the others are returned apart.
    /// </summary>
    private static (List<FileInfo> files, List<FileInfo> more) Files(Followed f)
    {
        try
        {
            var name = Path.GetFileName(f.Spec);
            if (name.IndexOfAny(['*', '?']) < 0) return (File.Exists(f.Spec) ? [new FileInfo(f.Spec)] : [], []);
            var all = new DirectoryInfo(Path.GetDirectoryName(f.Spec)!).EnumerateFiles(name).OrderByDescending(i => i.LastWriteTimeUtc).ToList();
            return (all.Take(MostFiles).ToList(), all.Skip(MostFiles).ToList());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return ([], []);
        }
    }

    /// <summary>After a command: what the followed logs gained, and windows that stopped responding.</summary>
    /// <param name="hangsShown">The command itself was about windows or stacks: a hang is remembered as said, not said again.</param>
    public static void Report(TargetRuntime runtime, TextWriter notes, bool hangsShown = false)
    {
        try
        {
            Logs(runtime, notes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or RegexMatchTimeoutException)
        {
            // a courtesy: it must never fail the command it follows
        }

        try
        {
            Hangs(runtime, hangsShown ? TextWriter.Null : notes);
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException)
        {
            // as above
        }
    }

    private static void Logs(TargetRuntime runtime, TextWriter notes)
    {
        List<Followed> followed;
        lock (runtime.Followed) followed = [.. runtime.Followed];
        foreach (var f in followed)
        {
            foreach (var file in Files(f).files.Select(i => i.FullName))
            {
                using var fs = TryOpen(file);
                if (fs == null) continue; // held by a program alone, or gone: next time, and the other files now
                var length = fs.Length;
                long start = 0;   // a file made since `follow`: from its first line
                var anew = false; // cut short, or another file that has the name now (a rotated log): from its first line too
                if (f.Cursors.TryGetValue(file, out var mark))
                {
                    if (!mark.Holds(fs)) anew = true;
                    else if (mark.Offset == length) continue;
                    else start = mark.Offset;
                }
                else if (f.Older.TryGetValue(file, out var was))
                {
                    if (was > length) anew = true;
                    else start = was;
                }

                var utf16 = FileTools.DetectUtf16(fs);
                if (utf16 != null && start % 2 != 0) start--;
                var matches = new List<string>();
                long lines = 0, consumed = start;
                foreach (var (text, end, complete) in FileTools.Lines(fs, start, utf16))
                {
                    if (!complete) break; // still being written: next time, whole
                    consumed = end;
                    lines++;
                    if (text.Length > 0 && f.Pattern.IsMatch(text.Length > 4000 ? text[..4000] : text)) matches.Add(text);
                    if (lines > 200_000) break; // a flood: the rest is looked at next time
                }

                f.Cursors[file] = FileTools.LogMark.At(fs, consumed);
                f.Older.Remove(file);
                f.Seen += lines;
                if (matches.Count == 0) continue;
                f.Reported += matches.Count;

                // The same line over and over (differing in its numbers) is one line with a count.
                var folded = LineFold.Text(string.Join('\n', matches)).Split('\n', StringSplitOptions.RemoveEmptyEntries);
                var shown = folded.Length <= 4 ? folded : [.. folded.Take(3), $"… {folded.Length - 4} more …", folded[^1]];
                notes.WriteLine($"[{Path.GetFileName(file)} gained {lines} line{(lines == 1 ? "" : "s")} since the last command, {matches.Count} matching /{Format.Clip(f.PatternText, 40)}/" +
                              (anew ? " (the file was started anew)" : "") + $". `read \"{file}\" --tail {Math.Min(lines, 200)}` has them all]");
                foreach (var line in shown) notes.WriteLine("  " + Format.Clip(line, 300));
            }
        }
    }

    private static FileStream? TryOpen(string file)
    {
        try
        {
            return new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static void Hangs(TargetRuntime runtime, TextWriter notes)
    {
        // A process this session froze does not answer because it was told not to run: that is not news.
        HashSet<int> frozen;
        lock (runtime.Controls.Gate) frozen = runtime.Controls.FrozenProcesses.Values.Select(f => f.Pid).ToHashSet();
        var hung = UiTools.EnumerateWindows().Where(w => w.Visible && w.Hung && w.Title.Length > 0 && w.Pid != Environment.ProcessId && w.Class != "Ghost" && !frozen.Contains(w.Pid)).ToList(); // "Ghost": the stand-in Windows shows for a hung window
        lock (runtime.HungReported)
        {
            runtime.HungReported.RemoveWhere(h => hung.All(w => w.Hwnd != h)); // it answered again: a later hang is news again
            hung = hung.Where(w => runtime.HungReported.Add(w.Hwnd)).ToList();
        }

        foreach (var group in hung.GroupBy(w => w.Pid).Take(3))
        {
            var w = group.First();
            var name = ProcessSnapshot.Take().FirstOrDefault(p => p.Pid == w.Pid)?.Name ?? "?";
            var why = notes == TextWriter.Null ? "" : InspectTools.WhyBlocked(runtime, w.Pid, (int)Win32.GetWindowThreadProcessId(w.Hwnd, out _));
            notes.WriteLine($"[{name} (pid {w.Pid}) window \"{Format.Clip(w.Title, 50)}\" is NOT RESPONDING. {why} {(runtime.HangWatch?.Open(w.Pid) is { } caught ? $"Caught: `hangs show {caught.No}`" : $"`stacks {w.Pid}` has every thread")}]");
        }
    }
}
