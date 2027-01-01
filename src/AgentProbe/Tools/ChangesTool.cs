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
        public bool Exists, Folder; // now
    }

    private readonly List<FileSystemWatcher> _watchers = [];
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, long> _before = new(StringComparer.OrdinalIgnoreCase); // size of each file at the start
    private readonly HashSet<string> _foldersBefore = new(StringComparer.OrdinalIgnoreCase); // the folders that were there at the start
    private readonly List<(uint volume, ulong index)?> _ids; // which folder each watched name stood for: a watcher stays with the folder, not with the name
    private readonly HashSet<string> _dead = new(StringComparer.OrdinalIgnoreCase);

    public FolderChanges(List<string> folders)
    {
        Folders = folders;
        _ids = folders.Select(PathLook.Id).ToList();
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
            w.Error += (_, e) =>
            {
                if (e.GetException() is InternalBufferOverflowException) Lost = true; // more happened at once than its buffer holds
                else lock (_entries) _dead.Add(folder); // the folder itself went away
            };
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

    /// <summary>What was noted, with what is there now: a file can go without a word when the folder it is in is moved away.</summary>
    public List<Entry> Entries()
    {
        List<Entry> list;
        lock (_entries) list = _entries.Values.Select(e => new Entry { Path = e.Path, From = e.From, Created = e.Created, Deleted = e.Deleted, Writes = e.Writes, First = e.First, Last = e.Last }).ToList();
        foreach (var e in list)
        {
            var at = PathLook.At(e.Path, out var cannot);
            e.Exists = at != null || (cannot != null && !e.Deleted);
            e.Folder = at is { } a && (a & FileAttributes.Directory) != 0;
        }

        // A folder that was moved in comes with all that is in it, and only the folder itself is announced.
        var known = list.Select(e => e.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var made = list.Where(e => e is { Created: true, Folder: true }).ToList();
        var tops = made.Select(e => e.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var top in made.Where(e => !tops.Contains(Path.GetDirectoryName(e.Path) ?? "")))
        {
            try
            {
                foreach (var f in new DirectoryInfo(top.Path).EnumerateFileSystemInfos("*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint }))
                    if (known.Add(f.FullName)) list.Add(new Entry { Path = f.FullName, Created = true, Exists = true, Folder = f is DirectoryInfo, First = top.First, Last = top.Last });
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // gone again
            }
        }

        return list;
    }

    /// <summary>The watched folders that are gone, or whose name another folder has now: what is in it is not seen.</summary>
    public List<string> NotWatched()
    {
        lock (_entries) return Folders.Where((f, i) => _dead.Contains(f) || PathLook.Id(f) is var id && (id == null ? !Directory.Exists(f) : _ids[i] != null && id != _ids[i])).ToList();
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
            Move(from, to, always: true);

            // A folder: what was noted below its old name is below the new one now.
            if (File.Exists(to)) return;
            foreach (var path in _entries.Keys.Where(p => p.StartsWith(from + "\\", StringComparison.OrdinalIgnoreCase)).ToList())
                if (!_entries[path].Deleted) Move(path, to + path[from.Length..], always: false);
        }
    }

    private void Move(string from, string to, bool always)
    {
        _entries.Remove(from, out var old);
        var origin = old is { Created: true } ? null : old?.From ?? from;
        if (origin == to)
        {
            origin = null; // renamed, and back again
            if (old is { Writes: 0 } && !_entries.ContainsKey(to)) return;
        }

        _entries[to] = new Entry { Path = to, From = origin, Created = old is { Created: true }, Writes = old?.Writes ?? 0, First = old?.First ?? DateTime.UtcNow, Last = always || old == null ? DateTime.UtcNow : old.Last };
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
            {
                // Watched anew: "before" is what is there now, also when another folder has the name by now.
                if (changes!.Folders.FirstOrDefault(f => !Directory.Exists(f)) is { } away) return ctx.Fail($"changes clear: {away} is not there now, so it cannot be watched on. Nothing was forgotten. `changes on` with the folder above it sees it come back.");
                FolderChanges again;
                try
                {
                    again = new FolderChanges(changes.Folders);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
                {
                    return ctx.Fail($"changes clear: cannot watch on: {ex.Message} Nothing was forgotten.");
                }

                changes.Dispose();
                ctx.Runtime.FolderChanges = again;
                ctx.Out.WriteLine("forgotten; what changes from now on is listed");
                return 0;
            }

            default:
                return ctx.Fail($"changes: unknown subcommand '{sub}'. Use on, clear, off, or nothing for the list.");
        }
    }

    private static void Print(ToolContext ctx, ArgParser a, FolderChanges changes)
    {
        var grep = a.Get("grep");
        var all = changes.Entries().Where(e => grep == null || e.Path.Contains(grep, StringComparison.OrdinalIgnoreCase)).ToList();
        // By what is there now and what was there at the start; how it came about only tells a renamed file.
        bool Before(string path) => changes.SizeBefore(path) != null || changes.FolderBefore(path);

        // Made and deleted again in between: gone now, and neither it nor what it was renamed from was there at the
        // start. A folder that was there, or a file that was renamed first and deleted then, is a deletion.
        bool Passing(FolderChanges.Entry e) => !e.Exists && e.From == null && !Before(e.Path) && !changes.SizesPartial;
        var passing = all.Where(Passing).ToList();
        var listed = a.Flag("all") ? all : all.Except(passing).ToList();
        string Kind(FolderChanges.Entry e) => Passing(e) ? "x" : !e.Exists ? "-"
            : Before(e.Path) && !e.Path.Equals(e.From, StringComparison.OrdinalIgnoreCase) ? "~" // also one that was renamed away and written anew, or renamed over: that file changed
            : e.From != null ? ">" : e.Created ? "+" : "~";
        ctx.Out.WriteLine($"in {Format.Duration(DateTime.UtcNow - changes.SinceUtc)}: {listed.Count(e => Kind(e) == "+")} new, {listed.Count(e => Kind(e) == "~")} changed, {listed.Count(e => Kind(e) == ">")} renamed, {listed.Count(e => Kind(e) == "-")} deleted{(grep != null ? $" (only paths with '{grep}')" : "")}" +
                          (passing.Count > 0 ? $"; {passing.Count} made and deleted again{(a.Flag("all") ? " (x)" : " (--all)")}" : ""));
        if (changes.NotWatched() is { Count: > 0 } lost) ctx.Out.WriteLine($"INCOMPLETE: {string.Join(", ", lost)} was deleted or renamed meanwhile and is NOT watched any more; what came into a new folder of that name is not listed below. `changes on` or `changes clear` watches the new one.");
        if (changes.Lost) ctx.Out.WriteLine("INCOMPLETE: so much changed at once that Windows dropped some of it; files may be missing below. Watch a smaller folder, or use `envsnap --dir`.");
        var top = Math.Clamp(a.GetInt("top", 60), 1, 2000);
        var root = changes.Folders.Count == 1 ? changes.Folders[0] : null; // said once
        if (root != null && listed.Count > 0) ctx.Out.WriteLine($"below {root}:");
        string Short(string path) => root != null && path.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase) ? path[(root.Length + 1)..] : path;
        foreach (var e in listed.OrderBy(e => e.First).Take(top))
        {
            var info = new FileInfo(e.Path);
            var before = changes.SizeBefore(e.Path) ?? (!e.Exists && e.From != null ? changes.SizeBefore(e.From) : null); // deleted under its new name: the size it had under the old one
            var size = e.Folder || (!e.Exists && changes.FolderBefore(e.From ?? e.Path)) ? "(folder)"
                : !info.Exists ? before is { } was ? Format.Bytes(was) + " before" : ""
                : before is { } b && b != info.Length ? $"{Format.Bytes(b)} -> {Format.Bytes(info.Length)}" : Format.Bytes(info.Length);
            ctx.Out.WriteLine($"{Kind(e)} {e.Last.ToLocalTime():HH:mm:ss}  {size,-18}  {Short(e.Path)}{(e.From != null ? $"  (was {Short(e.From)})" : "")}");
        }

        if (listed.Count > top) ctx.Out.WriteLine($"... and {listed.Count - top} more (--top, --grep)");
    }
}
