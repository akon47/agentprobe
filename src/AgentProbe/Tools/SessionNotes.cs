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
            """, FollowAsync) { Quiet = true },
    ];

    public sealed class Followed
    {
        public required string Spec;
        public required Regex Pattern;
        public required string PatternText;
        public readonly Dictionary<string, long> Cursors = new(StringComparer.OrdinalIgnoreCase);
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
        var existing = Files(entry);
        foreach (var file in existing)
        {
            try
            {
                entry.Cursors[file] = new FileInfo(file).Length;
            }
            catch (IOException)
            {
                // it went away in between: then it has nothing to report either
            }
        }

        lock (followed)
        {
            followed.RemoveAll(f => f.Spec.Equals(path, StringComparison.OrdinalIgnoreCase));
            followed.Add(entry);
        }

        ctx.Out.WriteLine($"following {path}" + (wild ? $" ({existing.Count} file{(existing.Count == 1 ? "" : "s")} now; ones made later are followed too)" : existing.Count == 0 ? " (it does not exist yet: it is followed from its first line once it does)" : "") +
                          $": lines written from now on that match /{patternText}/ are added to the answers of your next commands. `follow --off` stops it.");
        return Task.FromResult(0);
    }

    private static List<string> Files(Followed f)
    {
        try
        {
            var name = Path.GetFileName(f.Spec);
            if (name.IndexOfAny(['*', '?']) < 0) return File.Exists(f.Spec) ? [f.Spec] : [];
            return Directory.EnumerateFiles(Path.GetDirectoryName(f.Spec)!, name).Take(200).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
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
            foreach (var file in Files(f))
            {
                long length;
                using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16);
                length = fs.Length;
                var known = f.Cursors.TryGetValue(file, out var cursor);
                if (known && cursor == length) continue;
                var start = known && cursor <= length ? cursor : 0; // a new file, or one that was truncated: from its first line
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

                f.Cursors[file] = consumed;
                f.Seen += lines;
                if (matches.Count == 0) continue;
                f.Reported += matches.Count;

                // The same line over and over (differing in its numbers) is one line with a count.
                var folded = LineFold.Text(string.Join('\n', matches)).Split('\n', StringSplitOptions.RemoveEmptyEntries);
                var shown = folded.Length <= 4 ? folded : [.. folded.Take(3), $"… {folded.Length - 4} more …", folded[^1]];
                notes.WriteLine($"[{Path.GetFileName(file)} gained {lines} line{(lines == 1 ? "" : "s")} since the last command, {matches.Count} matching /{Format.Clip(f.PatternText, 40)}/" +
                              (known && cursor > length ? " (the file was started anew)" : "") + $". `read \"{file}\" --tail {Math.Min(lines, 200)}` has them all]");
                foreach (var line in shown) notes.WriteLine("  " + Format.Clip(line, 300));
            }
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
