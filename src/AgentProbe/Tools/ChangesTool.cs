using AgentProbe.Target;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>
/// "What did the installer, the first start, this button write?": every file created, changed, renamed or deleted in
/// some folders while something was done. `ls --since` lists what has a new date; this also sees what was deleted,
/// what came and went again, and a file that was written with its old date.
/// </summary>
internal sealed class FolderChanges : IDisposable
{
    internal sealed class Entry
    {
        public string Path = "";
        public string? From;       // renamed from
        public bool Created, Deleted;
        public int Writes;
        public DateTime First, Last;
    }

    private readonly List<FileSystemWatcher> _watchers = [];
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, long> _before = new(StringComparer.OrdinalIgnoreCase); // size of each file at the start
    private readonly HashSet<string> _foldersBefore = new(StringComparer.OrdinalIgnoreCase); // the folders that were there at the start

    public FolderChanges(List<string> folders)
    {
        Folders = folders;
        foreach (var folder in folders)
        {
            var w = new FileSystemWatcher(folder)
            {
                IncludeSubdirectories = true,
                InternalBufferSize = 64 * 1024,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size,
            };
            w.Created += (_, e) => Note(e.FullPath, x => { x.Created |= !x.Deleted; x.Deleted = false; });
            w.Changed += (_, e) => Note(e.FullPath, x => x.Writes++, filesOnly: true);
            w.Deleted += (_, e) => Note(e.FullPath, x => x.Deleted = true);
            w.Renamed += (_, e) => Rename(e.OldFullPath, e.FullPath);
            w.Error += (_, _) => Lost = true; // more happened at once than its buffer holds
            w.EnableRaisingEvents = true;
            _watchers.Add(w);
        }

        // After the watchers are on, so that nothing falls between; a file that changes meanwhile is listed anyway.
        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = 0 };
        foreach (var folder in folders)
        {
            foreach (var e in new DirectoryInfo(folder).EnumerateFileSystemInfos("*", options))
            {
                if (_before.Count + _foldersBefore.Count >= 300_000)
                {
                    SizesPartial = true;
                    return;
                }

                // Folders too: one that is deleted was there before, and is not one that "was made and deleted again".
                if (e is FileInfo f) _before.TryAdd(f.FullName, f.Length);
                else _foldersBefore.Add(e.FullName);
            }
        }
    }

    public List<string> Folders { get; }

    public DateTime SinceUtc { get; } = DateTime.UtcNow;

    public bool Lost { get; private set; }

    public bool SizesPartial { get; }

    public long? SizeBefore(string path) => _before.TryGetValue(path, out var size) ? size : null;

    /// <summary>Was this a folder that was there at the start?</summary>
    public bool FolderBefore(string path) => _foldersBefore.Contains(path);

    public List<Entry> Entries()
    {
        lock (_entries) return _entries.Values.Select(e => new Entry { Path = e.Path, From = e.From, Created = e.Created, Deleted = e.Deleted, Writes = e.Writes, First = e.First, Last = e.Last }).ToList();
    }

    public void Forget()
    {
        lock (_entries)
        {
            // From here on "before" is what they are now.
            foreach (var path in _entries.Keys.Concat(_entries.Values.Where(e => e.From != null).Select(e => e.From!)))
            {
                var info = new FileInfo(path);
                if (info.Exists) _before[path] = info.Length;
                else _before.Remove(path);
                if (Directory.Exists(path)) _foldersBefore.Add(path);
                else _foldersBefore.Remove(path);
            }

            _entries.Clear();
        }

        Lost = false;
    }

    private void Note(string path, Action<Entry> change, bool filesOnly = false)
    {
        if (filesOnly && Directory.Exists(path)) return; // a folder "changes" whenever something in it does
        lock (_entries)
        {
            if (!_entries.TryGetValue(path, out var e)) _entries[path] = e = new Entry { Path = path, First = DateTime.UtcNow };
            e.Last = DateTime.UtcNow;
            change(e);
        }
    }

    private void Rename(string from, string to)
    {
        lock (_entries)
        {
            _entries.Remove(from, out var old);
            _entries.TryGetValue(to, out var there);
            _entries[to] = new Entry
            {
                // Written to a temporary name and renamed over the real one is how careful programs save: the file changed.
                Path = to, From = old is { Created: true } ? null : old?.From ?? from, Created = old is { Created: true } && there is not { Deleted: true } && !_before.ContainsKey(to),
                Writes = (old?.Writes ?? 0) + (_before.ContainsKey(to) ? 1 : 0), First = old?.First ?? DateTime.UtcNow, Last = DateTime.UtcNow,
            };
        }
    }

    public void Dispose()
    {
        foreach (var w in _watchers) w.Dispose();
    }
}

internal static class ChangesTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("changes", "Files", "Which files were created, changed, renamed or deleted in a folder while something was done",
            """
            changes on <folder> [more folders...]
            changes [--grep TEXT] [--top 60] [--all]      what changed so far, and the sizes before and now
            changes clear                                 forget what changed so far (before the next step)
            changes off
              Watches the folders and everything below them. One line per file with what came of it in the end: + new,
              ~ changed, > renamed, - deleted; files that were made and deleted again in between are counted (--all
              lists them). Which program did it is not known: `trace` shows the files a program fails to open, `locks`
              who has one open.
              %APPDATA% and the like may be used: changes on "%LOCALAPPDATA%\MyApp" "%PROGRAMDATA%\MyApp"
            """, (ctx, args) => Task.FromResult(Run(ctx, args))) { Quiet = true, LoudVerbs = ["on", "off"], Flags = ChangesFlags },
    ];

    private static string[] ChangesFlags => ["all"];

    private static int Run(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, ChangesFlags);
        var changes = ctx.Runtime.FolderChanges;
        var sub = a.Positionals.FirstOrDefault()?.ToLowerInvariant();
        if (sub is null or "off" or "clear" && changes == null) return ctx.Fail("changes: not on. `changes on <folder>` first, then do the thing.");
        switch (sub)
        {
            case "on":
            {
                var folders = a.Positionals.Skip(1).Select(f => ctx.Runtime.ResolvePath(Environment.ExpandEnvironmentVariables(f))).Select(f => f.Length > 3 ? f.TrimEnd('\\') : f).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                if (folders.Count == 0) return ctx.Fail("changes on: which folder?");
                if (folders.FirstOrDefault(f => !Directory.Exists(f)) is { } missing) return ctx.Fail($"changes on: {missing} is not a folder on the target. To see whether a program makes it, watch the folder above.");
                FolderChanges fresh;
                try
                {
                    fresh = new FolderChanges(folders);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
                {
                    return ctx.Fail($"changes on: cannot watch that: {ex.Message}");
                }

                changes?.Dispose();
                ctx.Runtime.FolderChanges = fresh;
                ctx.Runtime.Audit.Write($"watching for changed files in {string.Join(", ", folders)}");
                ctx.Out.WriteLine($"watching {string.Join(", ", folders)}. Do the thing, then `changes`.");
                return 0;
            }

            case null or "off":
            {
                Print(ctx, a, changes!);
                if (sub == null) return 0;
                changes!.Dispose();
                ctx.Runtime.FolderChanges = null;
                return 0;
            }

            case "clear":
                changes!.Forget();
                ctx.Out.WriteLine("forgotten; what changes from now on is listed");
                return 0;
            default:
                return ctx.Fail($"changes: unknown subcommand '{sub}'. Use on, clear, off, or nothing for the list.");
        }
    }

    private static void Print(ToolContext ctx, ArgParser a, FolderChanges changes)
    {
        var grep = a.Get("grep");
        var all = changes.Entries().Where(e => grep == null || e.Path.Contains(grep, StringComparison.OrdinalIgnoreCase)).ToList();
        // Made and deleted again in between: gone now, and neither it nor what it was renamed from was there at the
        // start. A folder that was there, or a file that was renamed first and deleted then, is a deletion.
        bool Passing(FolderChanges.Entry e) => e.Deleted && e.From == null && changes.SizeBefore(e.Path) == null && !changes.FolderBefore(e.Path) && !changes.SizesPartial && !Directory.Exists(e.Path);
        var passing = all.Where(Passing).ToList();
        var listed = a.Flag("all") ? all : all.Except(passing).ToList();
        string Kind(FolderChanges.Entry e) => Passing(e) ? "x" : e.Deleted ? "-" : e.Created ? "+" : e.From != null && changes.SizeBefore(e.Path) == null ? ">" : "~"; // renamed over a file that was there: that file changed
        ctx.Out.WriteLine($"in {Format.Duration(DateTime.UtcNow - changes.SinceUtc)}: {listed.Count(e => Kind(e) == "+")} new, {listed.Count(e => Kind(e) == "~")} changed, {listed.Count(e => Kind(e) == ">")} renamed, {listed.Count(e => Kind(e) == "-")} deleted{(grep != null ? $" (only paths with '{grep}')" : "")}" +
                          (passing.Count > 0 ? $"; {passing.Count} made and deleted again{(a.Flag("all") ? " (x)" : " (--all)")}" : ""));
        if (changes.Lost) ctx.Out.WriteLine("INCOMPLETE: so much changed at once that Windows dropped some of it; files may be missing below. Watch a smaller folder, or use `envsnap --dir`.");
        var top = Math.Clamp(a.GetInt("top", 60), 1, 2000);
        var root = changes.Folders.Count == 1 ? changes.Folders[0] : null; // said once
        if (root != null && listed.Count > 0) ctx.Out.WriteLine($"below {root}:");
        string Short(string path) => root != null && path.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase) ? path[(root.Length + 1)..] : path;
        foreach (var e in listed.OrderBy(e => e.First).Take(top))
        {
            var info = new FileInfo(e.Path);
            var before = changes.SizeBefore(e.Path) ?? (e.Deleted && e.From != null ? changes.SizeBefore(e.From) : null); // deleted under its new name: the size it had under the old one
            var size = Directory.Exists(e.Path) || (e.Deleted && changes.FolderBefore(e.From ?? e.Path)) ? "(folder)"
                : e.Deleted || !info.Exists ? before is { } was ? Format.Bytes(was) + " before" : ""
                : before is { } b && b != info.Length ? $"{Format.Bytes(b)} -> {Format.Bytes(info.Length)}" : Format.Bytes(info.Length);
            ctx.Out.WriteLine($"{Kind(e)} {e.Last.ToLocalTime():HH:mm:ss}  {size,-18}  {Short(e.Path)}{(e.From != null ? $"  (was {Short(e.From)})" : "")}");
        }

        if (listed.Count > top) ctx.Out.WriteLine($"... and {listed.Count - top} more (--top, --grep)");
    }
}
