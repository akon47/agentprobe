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
              not). A log that was rotated is read to its end under its new name in the same folder and the new one
              from its first line; when its end cannot be found any more, the answer says so.
            """, FollowAsync) { Quiet = true },
    ];

    public sealed class Followed
    {
        public required string Spec;
        public required Regex Pattern;
        public required string PatternText;
        public readonly object Gate = new(); // two commands can end at the same time

        /// <summary>
        /// Where each file was last read up to. Of the ones of a pattern that are not among the newest, and of one that
        /// could not be opened, how long it was: written to again, such a file is reported from there on, not from its
        /// first line as if it were new.
        /// </summary>
        public readonly List<Place> Places = [];
        public readonly HashSet<string> Anew = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>The files that lines were looked for in.</summary>
        public List<string> ReadFrom()
        {
            lock (Gate) return [.. Places.Where(p => p.Mark != null).Select(p => p.Path)];
        }

        /// <summary>What cannot be read now, and why.</summary>
        public readonly Dictionary<string, string> Unread = new(StringComparer.OrdinalIgnoreCase);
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
                foreach (var f in followed)
                {
                    lock (f.Gate)
                        t.Add(Format.Time(f.SinceUtc), f.Seen, f.Reported, "/" + Format.Clip(f.PatternText, 40) + "/", f.Spec + (f.Unread.Count == 0 ? "" : $"  (cannot be read now: {string.Join(", ", f.Unread.Take(3).Select(u => $"{u.Key}: {u.Value}"))}{(f.Unread.Count > 3 ? $" and {f.Unread.Count - 3} more" : "")})"));
                }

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
        if (!Directory.Exists(folder)) return Task.FromResult(ctx.Fail($"follow: the folder {PathLook.NotThere(folder)}"));
        var entry = new Followed { Spec = path, Pattern = pattern, PatternText = patternText };

        // What is there now is the past: only what is written from here on is reported.
        var (existing, more, cannot) = Files(entry);
        if (cannot != null) return Task.FromResult(ctx.Fail($"follow: {(wild ? $"the folder {folder}" : path)} cannot be read: {cannot}. Nothing is followed."));
        var (closed, held) = (new List<string>(), new List<string>());
        foreach (var info in existing)
        {
            TryOpen(info.FullName, out var why, out var denied)?.Dispose();
            if (why != null)
            {
                if (denied && !wild) return Task.FromResult(ctx.Fail($"follow: {info.FullName} cannot be read: {why}. Nothing is followed."));
                (denied ? closed : held).Add(info.Name);
                entry.Unread[info.FullName] = why;
            }

            entry.Places.Add(PlaceAtEnd(info, measureOnly: false));
        }

        foreach (var info in more) entry.Places.Add(PlaceAtEnd(info, measureOnly: true));

        lock (followed)
        {
            followed.RemoveAll(f => f.Spec.Equals(path, StringComparison.OrdinalIgnoreCase));
            followed.Add(entry);
        }

        ctx.Runtime.Audit.Write($"follow {path} --grep {Format.Clip(patternText, 80)}"); // its lines leave the PC, as with `read`
        ctx.Out.WriteLine($"following {path}" + (wild ? $" ({existing.Count} file{(existing.Count == 1 ? "" : "s")} now{(more.Count > 0 ? $", the ones written last; {more.Count} more, written longer ago, are NOT followed unless they are written to again" : "")}; ones made later are followed too)" : existing.Count == 0 ? " (it does not exist yet: it is followed from its first line once it does)" : "") +
                          $": lines written from now on that match /{patternText}/ are added to the answers of your next commands. `follow --off` stops it." +
                          (closed.Count > 0 ? $" {closed.Count} of them cannot be read (no access), so NOT followed: {string.Join(", ", closed.Take(5))}{(closed.Count > 5 ? ", …" : "")}." : "") +
                          (held.Count > 0 ? $" Another program holds {(held.Count == 1 ? held[0] : $"{held.Count} of them")} open and lets nobody read: what is written is added once it lets go." : ""));
        return Task.FromResult(0);
    }

    private const int MostFiles = 200;

    /// <summary>
    /// The files a followed name or pattern stands for now. Of a pattern's, the ones written last are looked at after
    /// each command (in a folder of date-named logs those are the ones that grow) and the others are returned apart.
    /// </summary>
    /// <remarks><c>cannot</c>: why that could not be seen.</remarks>
    private static (List<FileInfo> files, List<FileInfo> more, string? cannot) Files(Followed f)
    {
        try
        {
            var name = Path.GetFileName(f.Spec);
            if (name.IndexOfAny(['*', '?']) < 0) return PathLook.At(f.Spec, out var cannot) is { } there && (there & FileAttributes.Directory) == 0 ? ([new FileInfo(f.Spec)], [], null) : ([], [], cannot);
            var all = new DirectoryInfo(Path.GetDirectoryName(f.Spec)!).EnumerateFiles(name).OrderByDescending(i => i.LastWriteTimeUtc).ToList();
            return (all.Take(MostFiles).ToList(), all.Skip(MostFiles).ToList(), null);
        }
        catch (DirectoryNotFoundException)
        {
            return ([], [], null); // nothing there now
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return ([], [], PathLook.Why(ex, Path.GetDirectoryName(f.Spec)!));
        }
    }

    /// <summary>After a command: what the followed logs gained, and windows that stopped responding.</summary>
    /// <param name="tool">The command that ran, and <paramref name="said"/> what it printed: a hang it told of is not said again.</param>
    public static void Report(TargetRuntime runtime, TextWriter notes, string tool, Func<string> said)
    {
        while (runtime.Notes.TryDequeue(out var note)) notes.WriteLine($"[{note}]");
        try
        {
            Logs(runtime, notes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // a courtesy: it must never fail the command it follows
        }

        try
        {
            // Only what was really printed counts: `stacks B` or a `windows` that was refused said nothing about A.
            Hangs(runtime, notes, pid => Regex.IsMatch(said(), tool is "stacks" or "freeze" ? $@"(?<!\d){pid}(?!\d)" : $@"(?m)(?<!\d){pid}(?!\d).*NOT RESPONDING"));
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException)
        {
            // as above
        }
    }

    /// <summary>How far a followed file has been read. The file is known by its id, so that a log that is renamed (rotated) is still the same one.</summary>
    public sealed class Place
    {
        public required string Path;
        public (uint volume, ulong index)? Id;
        public long Offset;
        public bool Gone; // neither under its name nor under another one when it was last looked for

        /// <summary>What the file held there; null for one that was only measured (one of a pattern's older files, one that could not be opened).</summary>
        public FileTools.LogMark? Mark;

        /// <summary>The file still is the one that was read up to here, only longer.</summary>
        public bool Holds(FileStream fs) => Mark?.Holds(fs) ?? fs.Length >= Offset;

        public void SetTo(FileStream fs, long offset) => (Offset, Mark) = (offset, FileTools.LogMark.At(fs, offset));
    }

    private static (uint volume, ulong index)? IdOf(FileStream fs) => PathLook.Id(fs.SafeFileHandle) is { index: > 0 } id ? id : null; // 0: a file system without ids

    /// <summary>What the followed logs gained since the last look, in a few lines. One command at a time: each new line is told once.</summary>
    private static void Logs(TargetRuntime runtime, TextWriter notes)
    {
        List<Followed> followed;
        lock (runtime.Followed) followed = [.. runtime.Followed];
        foreach (var f in followed)
        {
            lock (f.Gate)
            {
                try
                {
                    Gained(f, notes);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // a file went away or broke off while it was read: the next time, and the other logs now
                }
            }
        }
    }

    private static void Gained(Followed f, TextWriter notes)
    {
        var (files, more, cannot) = Files(f);
        Cannot(f, f.Spec, cannot, true, notes);
        if (cannot != null) return;
        var open = new List<(FileStream fs, string path, Place? place)>();
        try
        {
            foreach (var path in files.Select(i => i.FullName))
            {
                var fs = TryOpen(path, out var why, out var denied);
                Cannot(f, path, why, denied, notes);
                if (fs == null) continue; // held by a program alone, or gone: next time, and the other files now
                var id = IdOf(fs);
                var place = (id != null ? f.Places.Find(p => p.Id == id) : null)
                            ?? f.Places.Find(p => p.Path.Equals(path, StringComparison.OrdinalIgnoreCase) && (p.Id == null || id == null || (p.Offset > 0 && p.Mark?.Holds(fs) == true)));
                open.Add((fs, path, place));
            }

            // Files that are not under their name any more: a rotated log whose new name the pattern does not match. It
            // is read to its end, and given up once another file has its old name.
            var names = files.Concat(more).Select(i => i.FullName).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var unseen = new HashSet<string>(StringComparer.OrdinalIgnoreCase); // names whose earlier file could not be read to its end
            foreach (var place in f.Places.Where(p => open.All(o => o.place != p)).ToList())
            {
                var taken = names.Contains(place.Path);
                if (taken && open.All(o => !o.path.Equals(place.Path, StringComparison.OrdinalIgnoreCase))) continue; // one of the older ones, or it cannot be opened now
                if (!place.Gone && Moved(place, open) is { } moved)
                {
                    using (moved.fs) Read(f, moved.fs, moved.path, place, $"{Path.GetFileName(place.Path)}, now ", "", notes);
                }
                else
                {
                    place.Gone = true;
                    if (taken) unseen.Add(place.Path);
                }

                if (!taken) continue;
                f.Places.Remove(place);
                f.Anew.Add(place.Path);
            }

            // Started anew (emptied, and perhaps copied away first): the copy has the lines that were not looked at yet.
            foreach (var (fs, path, place) in open.Where(o => o.place != null && !o.place.Holds(o.fs)).ToList())
            {
                var at = open.FindIndex(o => o.place == null && IsCopy(o.fs, place!));
                if (at >= 0)
                {
                    var copy = open[at];
                    var known = new Place { Path = copy.path, Id = IdOf(copy.fs), Offset = place!.Offset };
                    f.Places.Add(known);
                    open[at] = (copy.fs, copy.path, known);
                }
                else if (Moved(place!, open) is { } copied)
                {
                    using (copied.fs) Read(f, copied.fs, copied.path, new Place { Path = copied.path, Offset = place!.Offset }, $"{Path.GetFileName(path)}, copied to ", "", notes);
                }
                else
                {
                    unseen.Add(path);
                }

                (place!.Offset, place.Mark) = (0, null);
                f.Anew.Add(path);
            }

            foreach (var (fs, path, known) in open)
            {
                var place = known;
                if (place == null) f.Places.Add(place = new Place { Path = path, Id = IdOf(fs) }); // made since `follow`: from its first line
                (place.Path, place.Gone) = (path, false);
                var anew = f.Anew.Remove(path) || unseen.Contains(path);
                Read(f, fs, path, place, "", !anew ? "" : unseen.Contains(path) ? "the file was started anew: whatever was written before that, after the last command, was NOT seen" : "the file was started anew", notes);
            }
        }
        finally
        {
            foreach (var o in open) o.fs.Dispose();
        }
    }

    /// <summary>
    /// The file that was read up to this place, or a copy of it, under another name in the same folder; null when there
    /// is none. Looked for only when a log was rotated, among the files with its name in theirs that were written last.
    /// </summary>
    private static (FileStream fs, string path)? Moved(Place place, List<(FileStream fs, string path, Place? place)> open)
    {
        try
        {
            var stem = Path.GetFileNameWithoutExtension(place.Path);
            foreach (var info in new DirectoryInfo(Path.GetDirectoryName(place.Path)!).EnumerateFiles("*" + stem + "*").OrderByDescending(i => i.LastWriteTimeUtc).Take(50))
            {
                if (open.Any(o => o.path.Equals(info.FullName, StringComparison.OrdinalIgnoreCase))) continue;
                var fs = TryOpen(info.FullName, out _, out _);
                if (fs == null) continue;
                if ((place.Id != null && IdOf(fs) == place.Id && place.Holds(fs)) || IsCopy(fs, place)) return (fs, info.FullName);
                fs.Dispose();
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            // not found then
        }

        return null;
    }

    private static bool IsCopy(FileStream fs, Place place) =>
        place.Offset > 0 && place.Mark is { } mark && fs.Length >= place.Offset && FileTools.LogMark.At(fs, place.Offset).Before.AsSpan().SequenceEqual(mark.Before);

    private const int MostLines = 200_000;

    /// <summary>Reads a file on from its place, and says what it gained that matches, and what of it was not looked at.</summary>
    private static void Read(Followed f, FileStream fs, string path, Place place, string was, string anew, TextWriter notes)
    {
        if (anew.Length == 0 && place.Mark != null && fs.Length == place.Offset) return;
        var utf16 = FileTools.DetectUtf16(fs);
        var start = place.Offset;
        if (utf16 != null && start % 2 != 0) start--;
        var matches = new List<string>();
        long lines = 0, consumed = start, first = 0, unchecked_ = 0;
        var (slow, unfinished, flood) = (0, false, false);
        if (fs.Length > start)
        {
            foreach (var (text, end, complete) in FileTools.Lines(fs, start, utf16))
            {
                if (!complete)
                {
                    unfinished = true; // still being written: next time, whole
                    break;
                }

                if (lines == MostLines)
                {
                    flood = true; // the rest is looked at next time
                    break;
                }

                consumed = end;
                lines++;
                if (text.Length == 0) continue;
                try
                {
                    if (slow >= 20) unchecked_++; // every one of them costs a tenth of a second
                    else if (f.Pattern.IsMatch(text))
                    {
                        if (matches.Count == 0) first = lines;
                        matches.Add(text);
                    }
                }
                catch (RegexMatchTimeoutException)
                {
                    slow++;
                    unchecked_++;
                }
            }
        }

        place.SetTo(fs, consumed);
        f.Seen += lines;
        f.Reported += matches.Count;
        var left = new List<string>();
        if (anew.Length > 0) left.Add(anew);
        if (unchecked_ > 0) left.Add($"{unchecked_} of the lines could NOT be checked: the pattern takes too long on them");
        if (flood) left.Add($"only the first {MostLines} new lines were looked at, the rest comes with the next command");
        if (matches.Count == 0 && unchecked_ == 0 && !flood && !anew.Contains("NOT", StringComparison.Ordinal)) return;

        // The same line over and over (differing in its numbers) is one line with a count.
        var folded = LineFold.Text(string.Join('\n', matches)).Split('\n', StringSplitOptions.RemoveEmptyEntries);
        var shown = folded.Length <= 4 ? folded : [.. folded.Take(3), $"… {folded.Length - 4} more …", folded[^1]];
        var tail = (lines <= 200 ? lines : lines - first + 1) + (unfinished ? 1 : 0);
        var all = matches.Count == 0 ? ""
            : !flood && tail <= 201 ? $" `read \"{path}\" --tail {tail}` has them all"
            : f.PatternText.Contains('"') ? $" `read \"{path}\" --grep` with the same pattern has them all, after any older ones"
            : $" `read \"{path}\" --grep \"{f.PatternText}\"` has them all, after any older ones";
        notes.WriteLine($"[{was}{Path.GetFileName(path)} gained {lines} line{(lines == 1 ? "" : "s")} since the last command, {(matches.Count == 0 ? "none" : matches.Count)} matching /{Format.Clip(f.PatternText, 40)}/" +
                        (left.Count > 0 ? $" ({string.Join("; ", left)})" : "") + $".{all}]");
        foreach (var line in shown) notes.WriteLine("  " + Format.Clip(line, 300));
    }

    /// <summary>Notes why a file (or the folder) cannot be read now. No access is said, once: it would otherwise look like a log without errors. One that a program holds alone for a moment is only listed by `follow`.</summary>
    private static void Cannot(Followed f, string path, string? why, bool denied, TextWriter notes)
    {
        if (why == null)
        {
            f.Unread.Remove(path);
            return;
        }

        if ((!f.Unread.TryGetValue(path, out var before) || before != why) && denied) notes.WriteLine($"[{path}, which is followed, cannot be read now ({why}): what is written to it is NOT seen until it can]");
        f.Unread[path] = why;
    }

    private static FileStream? TryOpen(string file, out string? why, out bool denied)
    {
        (why, denied) = (null, false);
        try
        {
            return new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return null; // gone in between
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            (why, denied) = (PathLook.Why(ex, file), ex is UnauthorizedAccessException);
            return null;
        }
    }

    /// <summary>Before `keep` puts files back: what the followed ones among them gained is told now, it is gone afterwards.</summary>
    public static void BeforeRestore(TargetRuntime runtime, string path, TextWriter notes)
    {
        lock (runtime.Followed)
            if (!runtime.Followed.Any(f => Under(f.Spec, path) || Under(path, f.Spec))) return;
        Logs(runtime, notes);
    }

    /// <summary>After it: a log that `keep` wrote back has nothing new in it, whatever it held in between.</summary>
    public static void AfterRestore(TargetRuntime runtime, string path)
    {
        List<Followed> followed;
        lock (runtime.Followed) followed = [.. runtime.Followed];
        foreach (var f in followed.Where(f => Under(f.Spec, path) || Under(path, f.Spec)))
        {
            lock (f.Gate)
            {
                var (files, more, _) = Files(f);
                f.Places.RemoveAll(p => Under(p.Path, path));
                foreach (var info in files.Concat(more).Where(i => Under(i.FullName, path))) f.Places.Add(PlaceAtEnd(info, measureOnly: false));
            }
        }
    }

    private static bool Under(string path, string folder) => path.Equals(folder, StringComparison.OrdinalIgnoreCase) || path.StartsWith(folder.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);

    private static Place PlaceAtEnd(FileInfo info, bool measureOnly)
    {
        // Opened for its length: the one in the folder's listing lags behind while a program holds the file open.
        using var fs = TryOpen(info.FullName, out _, out _);
        var place = new Place { Path = info.FullName, Id = fs != null ? IdOf(fs) : PathLook.Id(info.FullName), Offset = fs?.Length ?? (info.Exists ? info.Length : 0) };
        if (fs != null && !measureOnly) place.SetTo(fs, place.Offset);
        return place;
    }

    /// <param name="shown">Has the command itself told of this process's window that does not respond? Then it is remembered as said.</param>
    private static void Hangs(TargetRuntime runtime, TextWriter notes, Func<int, bool> shown)
    {
        // A process this session froze does not answer because it was told not to run: that is not news.
        HashSet<int> frozen;
        lock (runtime.Controls.Gate) frozen = runtime.Controls.FrozenProcesses.Values.Select(f => f.Pid).ToHashSet();
        var hung = UiTools.EnumerateWindows().Where(w => w.Visible && w.Hung && w.Title.Length > 0 && w.Pid != Environment.ProcessId && w.Class != "Ghost" && !frozen.Contains(w.Pid)).ToList(); // "Ghost": the stand-in Windows shows for a hung window
        lock (runtime.HungReported)
        {
            runtime.HungReported.RemoveWhere(h => hung.All(w => w.Hwnd != h)); // it answered again: a later hang is news again
            hung = hung.Where(w => runtime.HungReported.Add(w.Hwnd)).ToList();

            // It may also answer and hang again between two commands. A window counts as hung only 5 s after it last
            // answered, so a look every 2 s does not miss that.
            if (runtime.HungReported.Count > 0) runtime.HungWatch ??= new Timer(_ => StillHung(runtime), null, 2000, 2000);
        }

        var groups = hung.Where(w => !shown(w.Pid)).GroupBy(w => w.Pid).ToList();
        foreach (var group in groups.Take(3))
        {
            var w = group.First();
            var name = ProcessSnapshot.Take().FirstOrDefault(p => p.Pid == w.Pid)?.Name ?? "?";
            var why = InspectTools.WhyBlocked(runtime, w.Pid, (int)Win32.GetWindowThreadProcessId(w.Hwnd, out _));
            notes.WriteLine($"[{name} (pid {w.Pid}) window \"{Format.Clip(w.Title, 50)}\" is NOT RESPONDING. {why} {(runtime.HangWatch?.Open(w.Pid) is { } caught ? $"Caught: `hangs show {caught.No}`" : $"`stacks {w.Pid}` has every thread")}]");
        }

        if (groups.Count > 3) notes.WriteLine($"[{groups.Count - 3} more program{(groups.Count == 4 ? " has a window that is" : "s have windows that are")} NOT RESPONDING: `windows` lists them]");
    }

    private static void StillHung(TargetRuntime runtime)
    {
        lock (runtime.HungReported)
        {
            runtime.HungReported.RemoveWhere(h => !Win32.IsHungAppWindow(h));
            if (runtime.HungReported.Count > 0) return;
            runtime.HungWatch?.Dispose();
            runtime.HungWatch = null;
        }
    }
}
