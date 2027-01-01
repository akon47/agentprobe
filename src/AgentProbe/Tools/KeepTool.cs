using System.Diagnostics;
using System.Security;
using AgentProbe.Target;
using AgentProbe.Util;
using Microsoft.Win32;

namespace AgentProbe.Tools;

/// <summary>
/// `keep`: files, folders and registry keys as they are now, to be put back at the end of the session (or on request).
/// A test that changes an app's settings otherwise begins with a script that copies them away and ends, when nobody
/// forgets, with one that copies them back.
/// </summary>
internal static partial class KeepTools
{
    private static string[] KeepFlags => ["restore", "forget"];

    public static IEnumerable<Tool> Tools =>
    [
        new("keep", "Files", "Remember an app's settings (files, folders, registry keys) and put them back after the test",
            """
            keep <path | registry key> [more...]    remember them as they are now
            keep                                    what is remembered, and what has changed since
            keep --restore [N]                      put back now what changed (all, or number N), and go on remembering
            keep --forget [N]                       leave them as they are now
              Example: keep "%APPDATA%\MyApp" "HKCU\Software\MyApp", then test, then nothing: the end of the session puts
              back everything that changed, after the background jobs were stopped. Close the program before a restore of
              your own: it may hold its files open, or write its settings again when it ends.
              "As it was" includes what did not exist: a file or value made since is DELETED at the restore, also one the
              person at that PC made in a kept folder. Hence no folder that holds other things: a drive, a user profile,
              the Windows and Program Files folders and a hive's top keys are refused, as is more than 1 GB or 20,000 files,
              and a folder that holds the session workspace (the copies are kept there).
              What cannot be looked at (a drive that is away, no access) is refused, not taken for missing. Links and files
              that are only in the cloud are neither followed nor touched: one made since stays, and is named (exit 1), as is
              everything else that could not be put back. File permissions are not put back, nor the date of a file that was
              written again with the same content.
              A reboot or an update of agentprobe puts them back first; keep them again afterwards if needed. If agentprobe
              is killed, nothing is put back: the copies stay in its folder in %TEMP%\agentprobe for two weeks.
            """, (ctx, args) => Task.FromResult(Keep(ctx, args))) { Flags = KeepFlags },
    ];

    private abstract class Item(string name)
    {
        public string Name { get; } = name;

        public DateTime SinceUtc { get; } = DateTime.UtcNow;

        public Action Undo = () => { };

        /// <summary>What it holds, in a few words.</summary>
        public abstract string What { get; }

        /// <summary>"changed settings.json", "new cache.db", "gone x": how it is now against how it was.</summary>
        /// <param name="quick">A file with the size and time it had is not read.</param>
        public abstract List<string> Differences(bool quick = false);

        /// <summary>Puts it back; returns what could not be. <paramref name="again"/>: it may work in a moment.</summary>
        protected abstract List<string> Write(out bool again);

        /// <summary>The copy on disk (a folder, or a .reg file), if there is one.</summary>
        public string? Copy { get; init; }

        public bool HasCopy => Copy != null && (File.Exists(Copy) || Directory.Exists(Copy));

        /// <summary>It had a copy when it was remembered. Gone since (something cleaned up %TEMP%), it cannot be put back.</summary>
        public bool HadCopy { get; set; }

        /// <summary>Tried for some seconds: a program that was just ended lets go of its files a moment later.</summary>
        /// <param name="until">Not longer than until then, and once in any case.</param>
        public List<string> Restore(DateTime? until = null)
        {
            for (var i = 0; ; i++)
            {
                List<string> left;
                var again = true;
                try
                {
                    left = Write(out again);
                    if (left.Count == 0) left = Differences(quick: true); // "put back" is what was seen, not what was tried: a program may write it again
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    left = [ex.Message]; // also for one nobody thought of: the other settings, and the copy, still have their turn
                }

                if (left.Count == 0 || !again || i == 10 || DateTime.UtcNow > until) return left;
                Thread.Sleep(300);
            }
        }

        /// <summary>The end of a session that could not put it back: the copy must not go with the workspace. Says where it is.</summary>
        public string Rescue()
        {
            if (!HasCopy) return "";
            try
            {
                var to = Path.Combine(Path.GetTempPath(), AppInfo.Name, $"kept-{DateTime.Now:yyyyMMdd-HHmmss}-{Path.GetFileName(Copy)}");
                Directory.CreateDirectory(Path.GetDirectoryName(to)!);
                Directory.Move(Copy!, to);
                return $"The copy of how it was is in {to}";
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return "";
            }
        }
    }

    private const string ExistsNow = "it exists now";

    private static readonly List<Item> Items = [];

    private static int Keep(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, KeepFlags);
        if (a.Has("restore") || a.Has("forget"))
        {
            if (a.Has("restore") && a.Has("forget")) return ctx.Fail("keep: --restore or --forget, not both.");
            return PutBack(ctx, a, a.Has("restore"));
        }

        if (a.Positionals.Count == 0) return List(ctx);

        // Everything is looked at before anything is remembered: no half-kept set.
        var fresh = new List<Item>();
        foreach (var p in a.Positionals)
        {
            var spec = Environment.ExpandEnvironmentVariables(p.Trim('"'));
            var (item, error) = IsRegistry(spec) ? KeptKey.Take(ctx.Runtime, spec) : KeptPath.Take(ctx.Runtime, ctx.Runtime.ResolvePath(spec), ctx.Ct);
            if (item == null) return ctx.Fail($"keep: {error} Nothing was remembered.");
            lock (Items)
            {
                if (Items.Concat(fresh).FirstOrDefault(i => Overlap(i.Name, item.Name)) is { } there)
                    return ctx.Fail($"keep: {item.Name} overlaps with {there.Name}, which is {(fresh.Contains(there) ? "in the same command" : "remembered already")}. Nothing was remembered.");
            }

            fresh.Add(item);
        }

        foreach (var item in fresh)
        {
            item.Undo = () =>
            {
                lock (Items) Items.Remove(item);
                var left = item.Restore(ctx.Runtime.EndsUtc?.AddSeconds(-1.5));
                if (left.Count > 0) throw new IOException($"{Some(left)}. {item.Rescue()}");
            };
            item.HadCopy = item.HasCopy;
            lock (Items) Items.Add(item);
            ctx.Runtime.AddUndo("settings " + item.Name, item.Undo, afterJobs: true, atOnce: () =>
            {
                if (item.Restore(until: DateTime.MinValue).Count > 0) return false;
                lock (Items) Items.Remove(item);
                return true;
            });
            ctx.Out.WriteLine($"{item.Name}: {item.What}, remembered");
        }

        ctx.Out.WriteLine("They are put back at the end of the session; `keep` says what has changed, `keep --restore` puts it back now.");
        return 0;
    }

    private static bool Overlap(string x, string y) => (x + "\\").StartsWith(y + "\\", StringComparison.OrdinalIgnoreCase) || (y + "\\").StartsWith(x + "\\", StringComparison.OrdinalIgnoreCase);

    private static bool IsRegistry(string spec) => spec.Split('\\', '/')[0].ToUpperInvariant().TrimEnd(':') is "HKCU" or "HKLM" or "HKU" or "HKCR" or "HKEY_CURRENT_USER" or "HKEY_LOCAL_MACHINE" or "HKEY_USERS" or "HKEY_CLASSES_ROOT";

    private static string Some(List<string> list) => string.Join(", ", list.Take(8)) + (list.Count > 8 ? $" and {list.Count - 8} more" : "");

    [System.Runtime.InteropServices.LibraryImport("advapi32.dll", StringMarshalling = System.Runtime.InteropServices.StringMarshalling.Utf16)]
    private static unsafe partial int RegQueryValueExW(nint key, string name, nint reserved, out uint type, byte* data, ref uint size);

    [System.Runtime.InteropServices.LibraryImport("advapi32.dll", StringMarshalling = System.Runtime.InteropServices.StringMarshalling.Utf16)]
    private static unsafe partial int RegSetValueExW(nint key, string name, uint reserved, uint type, byte* data, uint size);

    private static int List(ToolContext ctx)
    {
        List<Item> items;
        lock (Items) items = [.. Items];
        if (items.Count == 0)
        {
            ctx.Out.WriteLine("nothing is remembered. `keep <path or registry key>` remembers it as it is now.");
            return 0;
        }

        for (var i = 0; i < items.Count; i++)
        {
            var d = items[i].Differences();
            ctx.Out.WriteLine($"{i + 1}  {items[i].Name}  ({items[i].What}, {Format.Time(items[i].SinceUtc)}): {(d.Count == 0 ? "as it was" : Some(d))}" +
                              (items[i].HadCopy && !items[i].HasCopy ? $"  ! the copy of how it was is gone ({items[i].Copy} was deleted, not by agentprobe): what has changed can NOT be put back" : ""));
        }

        return 0;
    }

    private static int PutBack(ToolContext ctx, ArgParser a, bool restore)
    {
        List<Item> items;
        lock (Items) items = [.. Items];
        if (items.Count == 0) return ctx.Fail("keep: nothing is remembered.");
        // The number comes as a word of its own (--restore 2) or in the option (--restore=2), which was read as "all".
        var which = a.Positionals.ToList();
        if (a.Get(restore ? "restore" : "forget") is { } inOption) which.Insert(0, inOption);
        if (which.Count > 0)
        {
            if (which.Count > 1 || !int.TryParse(which[0], out var n) || n < 1 || n > items.Count) return ctx.Fail($"keep: which one? A number from 1 to {items.Count}, as `keep` lists them. Nothing was changed.");
            items = [items[n - 1]];
        }

        var code = 0;
        foreach (var item in items)
        {
            if (!restore)
            {
                lock (Items) Items.Remove(item);
                ctx.Runtime.RemoveUndo(item.Undo);
                ctx.Out.WriteLine($"{item.Name}: stays as it is now");
                ctx.Runtime.Audit.Write($"settings {item.Name}: kept as they are now, not put back");
                continue;
            }

            var changed = item.Differences();
            SessionNotes.BeforeRestore(ctx.Runtime, item.Name, ctx.Out);
            var left = item.Restore();
            SessionNotes.AfterRestore(ctx.Runtime, item.Name);
            if (left.Count > 0)
            {
                code = 1;
                ctx.Err.WriteLine($"{item.Name}: could NOT be put back completely: {Some(left)}");
            }
            else
            {
                ctx.Out.WriteLine($"{item.Name}: {(changed.Count == 0 ? "nothing had changed" : changed is [ExistsNow] ? "put back (deleted: it did not exist)" : $"put back ({Some(changed)})")}");
            }

            ctx.Runtime.Audit.Write($"settings {item.Name}: {(left.Count > 0 ? "could not be put back completely" : "put back")}");
        }

        return code;
    }

    // ------------------------------------------------------------------ files

    private sealed class KeptPath : Item
    {
        private const long MaxBytes = 1L << 30;
        private const int MaxFiles = 20_000;
        private const FileAttributes Told = FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System; // a change of these is a difference
        private const FileAttributes Settable = Told | FileAttributes.Archive | FileAttributes.NotContentIndexed;

        private sealed record Kept(long Size, DateTime Written, FileAttributes Attributes);

        /// <summary>What a folder holds, by relative path. A link, or a file that is only in the cloud, is listed and not entered.</summary>
        private sealed class Listing
        {
            public readonly Dictionary<string, Kept> Files = new(StringComparer.OrdinalIgnoreCase);
            public readonly HashSet<string> Folders = new(StringComparer.OrdinalIgnoreCase);
            public readonly HashSet<string> Links = new(StringComparer.OrdinalIgnoreCase);
            public readonly Dictionary<string, string> Unread = new(StringComparer.OrdinalIgnoreCase); // folder ("" for the top one) and why
        }

        /// <summary>How it is now against how it was. What is Stuck is never put back: it is named instead.</summary>
        private sealed record Comparison(Listing Now, List<(string name, string how)> Changed, List<string> Gone, List<string> Added, List<string> GoneFolders, List<string> AddedFolders, List<string> Stuck);

        private readonly bool _folder, _existed;
        private readonly string? _real; // where the path led when it was remembered
        private Listing _was = new();
        private long _bytes;

        private KeptPath(string path, string copy, bool folder, bool existed) : base(path) => (Copy, _folder, _existed, _real) = (copy, folder, existed, PathLook.Real(path));

        public override string What => !_existed ? "does not exist" : _folder ? $"{_was.Files.Count} file{(_was.Files.Count == 1 ? "" : "s")}, {Format.Bytes(_bytes)}{(_was.Links.Count is var links and > 0 ? $"; NOT {links} link{(links == 1 ? "" : "s")} or cloud-only files in it" : "")}" : Format.Bytes(_bytes);

        public static (Item? item, string error) Take(TargetRuntime runtime, string path, CancellationToken ct)
        {
            path = path.TrimEnd('\\');
            if (Refused(path) is { } why) return (null, $"{path} {why}.");

            // The copy is made in the session workspace. Kept as a part of what it is a copy of, it would count as
            // "made since" at the restore and be deleted first, with nothing left to put the changed files back from.
            var copies = Path.Combine(runtime.WorkDir, "kept");
            if (Overlap(path, copies))
                return (null, $"{path} is, or holds, the folder of agentprobe's session workspace where these copies are kept ({copies}): name the app's own folder, or another folder of the workspace.");

            // Remembered as missing, it would be deleted at the restore: "not there" has to be seen, not concluded from
            // not being able to look (a network folder that is away for a moment, no access).
            var there = PathLook.At(path, out var cannot);
            if (there == null && (cannot ?? PathLook.WhyNotSureAbsent(path)) is { } unsure) return (null, $"{path}: whether it exists cannot be seen now ({unsure}).");
            var folder = there is { } attributes && (attributes & FileAttributes.Directory) != 0;
            var item = new KeptPath(path, Path.Combine(runtime.WorkDir, "kept", Guid.NewGuid().ToString("N")[..8]), folder, there != null);
            try
            {
                if (there == null) return (item, "");
                if ((there & FileAttributes.ReparsePoint) != 0) return (null, folder ? $"{path} is a link: name the folder it leads to." : $"{path} is a link, or a file that is only in the cloud.");
                item._was = folder ? Look(path, MaxFiles) : One(path);
                item._bytes = item._was.Files.Values.Sum(f => f.Size);
                if (item._was.Files.Count > MaxFiles) return (null, $"{path} has more than {MaxFiles} files: name the part that holds the settings.");
                if (item._bytes > MaxBytes) return (null, $"{path} is {Format.Bytes(item._bytes)}, more than {Format.Bytes(MaxBytes)}: name the part that holds the settings.");
                if (new DriveInfo(Path.GetPathRoot(item.Copy!)!).AvailableFreeSpace < item._bytes + (200L << 20)) return (null, $"there is not enough free space in %TEMP% for a copy of {path} ({Format.Bytes(item._bytes)}).");
                Directory.CreateDirectory(item.Copy!);
                foreach (var (name, file) in item._was.Files.ToList())
                {
                    ct.ThrowIfCancellationRequested();
                    item._was.Files[name] = file with { Size = CopyShared(item.Of(name), item.CopyOf(name)) };
                }

                File.WriteAllText(Path.Combine(item.Copy!, "_from.txt"), path + "\r\n");
                return (item, "");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return (null, $"{path} cannot be copied: {ex.Message}");
            }
        }

        private static string? Refused(string path)
        {
            var root = Path.GetPathRoot(path) ?? "";
            if (path.Length <= root.TrimEnd('\\').Length) return "is a drive: name the folder that holds the settings";
            var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (Overlap(path, windows)) return "is a part of Windows, or holds it";
            foreach (var f in new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.CommonApplicationData, Environment.SpecialFolder.ApplicationData,
                         Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolder.UserProfile, Environment.SpecialFolder.MyDocuments, Environment.SpecialFolder.DesktopDirectory })
            {
                var special = Environment.GetFolderPath(f);
                if (special.Length > 0 && (special + "\\").StartsWith(path + "\\", StringComparison.OrdinalIgnoreCase)) return "holds much more than one app's settings: name the app's own folder in it";
            }

            var downloads = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
            if (path.Equals(downloads, StringComparison.OrdinalIgnoreCase)) return "holds much more than one app's settings";
            return null;
        }

        private string Of(string name) => _folder || !_existed ? Path.Combine(Name, name) : Name;

        private string CopyOf(string name) => Path.Combine(Copy!, "data", name);

        /// <param name="most">At the start: stop after this many files, and fail on a folder that cannot be read. Null: everything there is, and what cannot be read is listed.</param>
        private static Listing Look(string root, int? most = null)
        {
            var list = new Listing();
            var pending = new Stack<string>();
            pending.Push("");
            while (pending.Count > 0 && !(list.Files.Count > most))
            {
                var at = pending.Pop();
                List<FileSystemInfo> entries;
                try
                {
                    entries = new DirectoryInfo(Path.Combine(root, at)).EnumerateFileSystemInfos("*", new EnumerationOptions { IgnoreInaccessible = false, AttributesToSkip = 0 }).ToList();
                }
                catch (Exception ex) when (most == null && ex is IOException or UnauthorizedAccessException)
                {
                    list.Unread[at] = PathLook.Why(ex, Path.Combine(root, at));
                    continue;
                }

                foreach (var e in entries)
                {
                    var name = at.Length == 0 ? e.Name : at + "\\" + e.Name;
                    if ((e.Attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        list.Links.Add(name);
                    }
                    else if (e is FileInfo f)
                    {
                        var (size, written) = FileTools.Fresh(f);
                        list.Files[name] = new Kept(size, written, f.Attributes);
                    }
                    else
                    {
                        list.Folders.Add(name);
                        pending.Push(name);
                    }
                }
            }

            return list;
        }

        private static Listing One(string path)
        {
            var list = new Listing();
            var one = new FileInfo(path);
            if (one.Exists) list.Files[one.Name] = new Kept(one.Length, one.LastWriteTimeUtc, one.Attributes);
            return list;
        }

        private static long CopyShared(string from, string to)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(to)!);
            using var source = new FileStream(from, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var target = new FileStream(to, FileMode.Create, FileAccess.Write);
            source.CopyTo(target);
            return target.Length;
        }

        /// <summary>How a file differs from its copy ("changed", "attributes of", "cannot read"), or null.</summary>
        /// <param name="quick">Take the same size and time for the same content.</param>
        private string? Change(string name, Kept now, bool quick)
        {
            var was = _was.Files[name];
            if (was.Size != now.Size) return "changed";
            if (!quick || was.Written != now.Written)
            {
                // By content: a program can write a file and keep its date, and one written again with the same content is as it was.
                try
                {
                    using var x = new FileStream(Of(name), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1);
                    using var y = File.OpenRead(CopyOf(name));
                    var (a, b) = (new byte[1 << 16], new byte[1 << 16]);
                    while (true)
                    {
                        var n = x.ReadAtLeast(a, a.Length, throwOnEndOfStream: false);
                        if (n != y.ReadAtLeast(b, b.Length, throwOnEndOfStream: false) || !a.AsSpan(0, n).SequenceEqual(b.AsSpan(0, n))) return "changed";
                        if (n == 0) break;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    return "cannot read";
                }
            }

            return ((was.Attributes ^ now.Attributes) & Told) != 0 ? "attributes of" : null;
        }

        /// <summary>Why nothing may be done at the path now, or null. A link is never followed: what it leads to was not remembered.</summary>
        private string? Elsewhere(out bool forGood)
        {
            forGood = false;
            var at = PathLook.At(Name, out var cannot);
            if (cannot != null) return $"it cannot be looked at now: {cannot}";
            forGood = true;
            if (at is { } x && (x & FileAttributes.ReparsePoint) != 0) return "it is a link (or a file that is only in the cloud) now: neither it nor what it leads to was touched";
            if (at is { } y && _existed && _folder != ((y & FileAttributes.Directory) != 0)) return $"it is a {(_folder ? "file" : "folder")} now, which was left as it is";
            var real = PathLook.Real(Name);
            if (string.Equals(real, _real, StringComparison.OrdinalIgnoreCase)) return null;
            forGood = real != null;
            return real == null ? "it cannot be looked at now" : "a link above it leads to another place now: nothing there was touched";
        }

        private Comparison Compare(bool quick)
        {
            var now = _folder || !_existed ? PathLook.At(Name, out _) == null ? new Listing() : Look(Name) : One(Name);
            var stuck = new List<string>();
            foreach (var l in now.Links.Where(l => !_was.Links.Contains(l)))
                stuck.Add($"{l} is a link (or a file that is only in the cloud) {(_was.Files.ContainsKey(l) || _was.Folders.Contains(l) ? "now" : "made since")}: left as it is");
            foreach (var (folder, why) in now.Unread) stuck.Add($"{(folder.Length == 0 ? "the folder" : folder + "\\")} cannot be read now: {why}");

            // Not to be touched, with all that is below: there is no copy of it.
            var off = new HashSet<string>(now.Links.Concat(_was.Links).Concat(now.Unread.Keys), StringComparer.OrdinalIgnoreCase);
            bool Free(string name)
            {
                if (off.Count == 0) return true;
                if (off.Contains("")) return false;
                for (var n = name; n.Length > 0; n = Path.GetDirectoryName(n) ?? "")
                    if (off.Contains(n)) return false;
                return true;
            }

            foreach (var l in _was.Links.Where(l => !now.Links.Contains(l)))
            {
                if (now.Files.ContainsKey(l) || now.Folders.Contains(l)) stuck.Add($"{l} was a link or a file that was only in the cloud, of which there is no copy: left as it is");
                else if (!now.Unread.Keys.Concat(now.Links).Any(u => u.Length == 0 || l.StartsWith(u + "\\", StringComparison.OrdinalIgnoreCase))) stuck.Add($"{l}, a link (or a file that was only in the cloud), is gone");
            }

            var changed = new List<(string, string)>();
            foreach (var name in _was.Files.Keys.Where(Free))
                if (now.Files.TryGetValue(name, out var file) && Change(name, file, quick) is { } how) changed.Add((name, how));
            return new Comparison(now, changed, _was.Files.Keys.Where(f => !now.Files.ContainsKey(f) && Free(f)).ToList(), now.Files.Keys.Where(f => !_was.Files.ContainsKey(f) && Free(f)).ToList(),
                _was.Folders.Where(f => !now.Folders.Contains(f) && Free(f)).ToList(), now.Folders.Where(f => !_was.Folders.Contains(f) && Free(f)).ToList(), stuck);
        }

        public override List<string> Differences(bool quick = false)
        {
            if (Elsewhere(out _) is { } why) return [why];
            if (!_existed) return PathLook.At(Name, out _) != null ? [ExistsNow] : [];
            try
            {
                var c = Compare(quick);
                return [.. c.Changed.Select(f => $"{f.how} {f.name}"), .. c.Added.Select(f => "new " + f), .. c.Gone.Concat(c.GoneFolders.Select(f => f + "\\")).Select(f => "gone " + f),
                    .. c.AddedFolders.Where(d => !c.Added.Any(f => f.StartsWith(d + "\\", StringComparison.OrdinalIgnoreCase))).Select(f => $"new {f}\\"), .. c.Stuck];
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return ["it cannot be read now: " + ex.Message];
            }
        }

        protected override List<string> Write(out bool again)
        {
            var left = new List<string>();
            void Try(string name, Action action)
            {
                try
                {
                    action();
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    left.Add($"{name} ({ex.Message.TrimEnd('.')})");
                }
            }

            if (Elsewhere(out var forGood) is { } why)
            {
                again = !forGood;
                return [why];
            }

            again = true;
            if (!_existed)
            {
                // It was not there. What turned up is removed: all of it, since the app made it.
                if (PathLook.At(Name, out _) is not { } it) return left;
                if ((it & FileAttributes.Directory) == 0)
                {
                    Try(Name, () => Delete(Name));
                    return left;
                }
            }

            try
            {
                var c = Compare(quick: true);
                if (_folder) Try(Name, () => Directory.CreateDirectory(Name));
                foreach (var f in c.Added) Try(f, () => Delete(Place(f)));
                var holdsStuck = new HashSet<string>(StringComparer.OrdinalIgnoreCase); // such a folder is not empty
                foreach (var s in c.Now.Links.Concat(c.Now.Unread.Keys))
                    for (var d = s; d.Length > 0; d = Path.GetDirectoryName(d) ?? "") holdsStuck.Add(d);
                foreach (var d in c.AddedFolders.Where(d => !holdsStuck.Contains(d)).OrderByDescending(d => d.Length)) Try(d, () => DeleteFolder(Place(d)));
                foreach (var d in c.GoneFolders.OrderBy(d => d.Length)) Try(d, () => Directory.CreateDirectory(Place(d)));
                foreach (var f in c.Gone) Try(f, () => PutBack(f, seen: false));
                foreach (var (f, how) in c.Changed) Try(f, () => PutBack(f, seen: true, attributesOnly: how == "attributes of"));

                // The files with the size and time they had are read last: that can take a while, and the others are back by then.
                var handled = c.Changed.Select(f => f.name).ToHashSet(StringComparer.OrdinalIgnoreCase);
                foreach (var (f, now) in c.Now.Files.Where(f => _was.Files.TryGetValue(f.Key, out var was) && was.Written == f.Value.Written && !handled.Contains(f.Key)))
                    if (Change(f, now, quick: false) is { } how) Try(f, () => PutBack(f, seen: true, attributesOnly: how == "attributes of"));
                if (!_existed && c.Stuck.Count == 0 && left.Count == 0) Try(Name, () => DeleteFolder(Name));
                again = left.Count > 0; // what is stuck stays so
                left.AddRange(c.Stuck);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                left.Add(ex.Message);
            }

            return left;
        }

        /// <summary>The full path of something in the kept folder, after one more look that no folder on the way to it is a link by now.</summary>
        private string Place(string name)
        {
            var path = Of(name);
            if (_real == null) return path;
            var parent = _folder || !_existed ? Path.GetDirectoryName(name) is { Length: > 0 } d ? _real + "\\" + d : _real : _real[.._real.LastIndexOf('\\')];
            if (!string.Equals(PathLook.Real(Path.GetDirectoryName(path)!), parent, StringComparison.OrdinalIgnoreCase)) throw new IOException("a folder on the way to it is a link now");
            return path;
        }

        /// <param name="seen">It was there a moment ago. When it was not, a file that has come since is not written over.</param>
        private void PutBack(string name, bool seen, bool attributesOnly = false)
        {
            var to = Place(name);
            if (!attributesOnly)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(to)!);
                var now = seen ? File.GetAttributes(to) : FileAttributes.Normal;
                if ((now & Told) != 0) File.SetAttributes(to, FileAttributes.Normal);
                try
                {
                    File.Copy(CopyOf(name), to, overwrite: seen);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    if ((now & Told) != 0) File.SetAttributes(to, now & Settable);
                    throw;
                }

                File.SetLastWriteTimeUtc(to, _was.Files[name].Written);
            }

            File.SetAttributes(to, _was.Files[name].Attributes & Settable);
        }

        private static void Delete(string file)
        {
            File.SetAttributes(file, FileAttributes.Normal);
            File.Delete(file);
        }

        private static void DeleteFolder(string folder)
        {
            if ((File.GetAttributes(folder) & FileAttributes.ReadOnly) != 0) File.SetAttributes(folder, FileAttributes.Directory);
            Directory.Delete(folder);
        }
    }

    // ------------------------------------------------------------------ registry

    private sealed class KeptKey : Item
    {
        private const int MaxValues = 20_000;

        private sealed class Node
        {
            public readonly Dictionary<string, Raw> Values = new(StringComparer.OrdinalIgnoreCase);
            public readonly Dictionary<string, Node> Keys = new(StringComparer.OrdinalIgnoreCase);
        }

        private readonly RegistryHive _hive;
        private readonly string _sub;
        private readonly Node? _was;
        private readonly int _count;

        private KeptKey(string name, RegistryHive hive, string sub, Node? was, int count, string? copy) : base(name) => (_hive, _sub, _was, _count, Copy) = (hive, sub, was, count, copy);

        public override string What => _was == null ? "does not exist" : $"{_count} value{(_count == 1 ? "" : "s")}";

        public static (Item? item, string error) Take(TargetRuntime runtime, string spec)
        {
            // As `reg` reads it: a / in a path written with \ belongs to a key's name (...\MIME\text/html), unless only
            // the key with \ in its place is there.
            spec = spec.TrimEnd('\\');
            if (spec.Contains('/') && (Hive(spec) is not { } asWritten || (!Exists(asWritten, spec) && Exists(asWritten, spec.Replace('/', '\\'))))) spec = spec.Replace('/', '\\').TrimEnd('\\');
            var parts = spec.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            var hive = Hive(spec) ?? RegistryHive.ClassesRoot;
            if (hive == RegistryHive.ClassesRoot) return (null, "HKCR is a view of two other places: name the key under HKCU\\Software\\Classes or HKLM\\SOFTWARE\\Classes.");
            var name = (hive == RegistryHive.CurrentUser ? "HKCU" : hive == RegistryHive.LocalMachine ? "HKLM" : "HKU") + "\\" + string.Join('\\', parts[1..]);
            var depth = parts.Length - (hive == RegistryHive.Users ? 1 : 0);
            if (depth < 3 || (depth == 3 && parts[^1].ToUpperInvariant() is "MICROSOFT" or "WOW6432NODE" or "CLASSES" or "POLICIES" or "CURRENTCONTROLSET") || (depth == 4 && parts[^2].Equals("Microsoft", StringComparison.OrdinalIgnoreCase) && parts[^1].StartsWith("Windows", StringComparison.OrdinalIgnoreCase)))
                return (null, $"{name} holds much more than one app's settings: name the app's own key, for example HKCU\\Software\\MyApp.");
            var sub = string.Join('\\', parts[1..]);
            try
            {
                using var root = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);

                // Whether it can be put back is asked now, not at the end of the session.
                var above = sub;
                while (above.Length > 0)
                {
                    using var writable = root.OpenSubKey(above, writable: true);
                    if (writable != null) break;
                    above = above.Contains('\\') ? above[..above.LastIndexOf('\\')] : "";
                }

                using var key = root.OpenSubKey(sub);
                if (key == null) return (new KeptKey(name, hive, sub, null, 0, null), "");
                var count = 0;
                var node = Read(key, ref count);
                if (count > MaxValues) return (null, $"{name} has more than {MaxValues} values: name the part that holds the settings.");

                // A copy a person can double-click, for the case that this process is killed.
                var folder = Path.Combine(runtime.WorkDir, "kept");
                Directory.CreateDirectory(folder);
                var file = Path.Combine(folder, Guid.NewGuid().ToString("N")[..8] + ".reg");
                using var p = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "reg.exe"), $"export \"{name}\" \"{file}\" /y /reg:64") { UseShellExecute = false, CreateNoWindow = true });
                p?.WaitForExit(15000);
                return (new KeptKey(name, hive, sub, node, count, File.Exists(file) ? file : null), "");
            }
            catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException)
            {
                return (null, $"{name} cannot be written by agentprobe on the target, so it could not be put back{(Environment.IsPrivilegedProcess ? "" : " (that needs an elevated target)")}.");
            }
            catch (IOException ex)
            {
                return (null, $"{name} cannot be read: {ex.Message}");
            }
        }

        private static RegistryHive? Hive(string spec) => spec.Split('\\')[0].ToUpperInvariant().TrimEnd(':') switch
        {
            "HKCU" or "HKEY_CURRENT_USER" => RegistryHive.CurrentUser,
            "HKLM" or "HKEY_LOCAL_MACHINE" => RegistryHive.LocalMachine,
            "HKU" or "HKEY_USERS" => RegistryHive.Users,
            "HKCR" or "HKEY_CLASSES_ROOT" => RegistryHive.ClassesRoot,
            _ => null, // written with / throughout
        };

        private static bool Exists(RegistryHive hive, string spec)
        {
            try
            {
                using var root = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
                using var key = root.OpenSubKey(string.Join('\\', spec.Split('\\', StringSplitOptions.RemoveEmptyEntries)[1..]));
                return key != null;
            }
            catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
            {
                return true; // it is there, and may not be read
            }
        }

        /// <summary>
        /// A value as its type number and its bytes. .NET's registry classes do not read every type (a resource list, a
        /// link, a program's own type number), and would not write every value back as it was: a REG_DWORD that is not
        /// four bytes long is refused, REG_NONE with data becomes REG_BINARY.
        /// </summary>
        private sealed record Raw(uint Type, byte[] Data)
        {
            public bool Same(Raw other) => Type == other.Type && Data.AsSpan().SequenceEqual(other.Data);
        }

        private static unsafe Raw RawValue(RegistryKey key, string name)
        {
            var handle = key.Handle.DangerousGetHandle();
            uint size = 0;
            var rc = RegQueryValueExW(handle, name, 0, out var type, null, ref size);
            var data = new byte[size];
            if (rc == 0 && size > 0)
            {
                fixed (byte* p = data) rc = RegQueryValueExW(handle, name, 0, out type, p, ref size);
            }

            if (rc != 0) throw new IOException($"the value {(name.Length > 0 ? name : "(default)")} could not be read (error {rc})");
            return new Raw(type, data[..(int)size]);
        }

        private static unsafe void WriteRaw(RegistryKey key, string name, Raw raw)
        {
            int rc;
            fixed (byte* p = raw.Data) rc = RegSetValueExW(key.Handle.DangerousGetHandle(), name, 0, raw.Type, p, (uint)raw.Data.Length);
            if (rc != 0) throw new IOException($"the value {(name.Length > 0 ? name : "(default)")} could not be written (error {rc})");
        }

        private static Node Read(RegistryKey key, ref int count)
        {
            var node = new Node();
            foreach (var v in key.GetValueNames())
            {
                count++;
                node.Values[v] = RawValue(key, v);
            }

            foreach (var s in key.GetSubKeyNames())
            {
                if (count > MaxValues) break;
                using var sub = key.OpenSubKey(s) ?? throw new IOException($"{s} went away while it was read");
                node.Keys[s] = Read(sub, ref count);
            }

            return node;
        }

        private Node? Now()
        {
            using var root = RegistryKey.OpenBaseKey(_hive, RegistryView.Registry64);
            using var key = root.OpenSubKey(_sub);
            var count = 0;
            return key == null ? null : Read(key, ref count);
        }

        private static void Compare(Node was, Node now, string at, List<string> to)
        {
            static string V(string at, string name) => at + (name.Length > 0 ? name : "(default)");
            foreach (var (name, v) in was.Values)
            {
                if (!now.Values.TryGetValue(name, out var n)) to.Add("gone " + V(at, name));
                else if (!n.Same(v)) to.Add("changed " + V(at, name));
            }

            to.AddRange(now.Values.Keys.Where(k => !was.Values.ContainsKey(k)).Select(k => "new " + V(at, k)));
            foreach (var (name, k) in was.Keys)
            {
                if (now.Keys.TryGetValue(name, out var n)) Compare(k, n, at + name + "\\", to);
                else to.Add($"gone {at}{name}\\");
            }

            to.AddRange(now.Keys.Keys.Where(k => !was.Keys.ContainsKey(k)).Select(k => $"new {at}{k}\\"));
        }

        public override List<string> Differences(bool quick = false)
        {
            try
            {
                var now = Now();
                if (_was == null) return now == null ? [] : [ExistsNow];
                if (now == null) return ["it is gone"];
                var list = new List<string>();
                Compare(_was, now, "", list);
                return list;
            }
            catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
            {
                return ["it cannot be read now: " + ex.Message];
            }
        }

        protected override List<string> Write(out bool again)
        {
            again = true;
            var left = new List<string>();
            try
            {
                using var root = RegistryKey.OpenBaseKey(_hive, RegistryView.Registry64);
                if (_was == null)
                {
                    root.DeleteSubKeyTree(_sub, false);
                    return left;
                }

                using var key = root.CreateSubKey(_sub, true);
                Put(_was, key, "", left);
            }
            catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
            {
                left.Add(ex.Message);
            }

            return left;
        }

        private static void Put(Node was, RegistryKey key, string at, List<string> left)
        {
            // One at a time: what cannot be written does not keep the rest from being put back.
            void Try(string name, Action action)
            {
                try
                {
                    action();
                }
                catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
                {
                    left.Add($"{at}{name} ({ex.Message.TrimEnd('.')})");
                }
            }

            var there = key.GetValueNames().ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var v in there.Where(v => !was.Values.ContainsKey(v))) Try(v, () => key.DeleteValue(v, false));
            foreach (var (name, v) in was.Values)
            {
                Try(name, () =>
                {
                    if (!there.Contains(name) || !RawValue(key, name).Same(v)) WriteRaw(key, name, v);
                });
            }

            foreach (var s in key.GetSubKeyNames().Where(s => !was.Keys.ContainsKey(s))) Try(s + "\\", () => key.DeleteSubKeyTree(s, false));
            foreach (var (name, node) in was.Keys)
            {
                try
                {
                    using var sub = key.CreateSubKey(name, true);
                    Put(node, sub, at + name + "\\", left);
                }
                catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
                {
                    left.Add($"{at}{name}\\ ({ex.Message.TrimEnd('.')})");
                }
            }
        }
    }
}
