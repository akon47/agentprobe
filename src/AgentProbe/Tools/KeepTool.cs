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
              File permissions, and links to other folders, are not followed or put back.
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
        public abstract List<string> Differences();

        /// <summary>Puts it back; returns what could not be.</summary>
        protected abstract List<string> Write();

        /// <summary>The copy on disk (a folder, or a .reg file), if there is one.</summary>
        public string? Copy { get; init; }

        /// <summary>Tried for some seconds: a program that was just ended lets go of its files a moment later.</summary>
        public List<string> Restore()
        {
            for (var i = 0; ; i++)
            {
                var left = Write();
                if (left.Count == 0 || i == 10) return left;
                Thread.Sleep(300);
            }
        }

        /// <summary>The end of a session that could not put it back: the copy must not go with the workspace. Says where it is.</summary>
        public string Rescue()
        {
            if (Copy == null || !(File.Exists(Copy) || Directory.Exists(Copy))) return "";
            try
            {
                var to = Path.Combine(Path.GetTempPath(), AppInfo.Name, $"kept-{DateTime.Now:yyyyMMdd-HHmmss}-{Path.GetFileName(Copy)}");
                Directory.CreateDirectory(Path.GetDirectoryName(to)!);
                Directory.Move(Copy, to);
                return $"The copy of how it was is in {to}";
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return "";
            }
        }
    }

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
                var left = item.Restore();
                if (left.Count > 0) throw new IOException($"{Some(left)}. {item.Rescue()}");
            };
            lock (Items) Items.Add(item);
            ctx.Runtime.AddUndo("settings " + item.Name, item.Undo, afterJobs: true);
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
            ctx.Out.WriteLine($"{i + 1}  {items[i].Name}  ({items[i].What}, {Format.Time(items[i].SinceUtc)}): {(d.Count == 0 ? "as it was" : Some(d))}");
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
            var left = item.Restore();
            if (left.Count > 0)
            {
                code = 1;
                ctx.Err.WriteLine($"{item.Name}: could NOT be put back completely: {Some(left)}");
            }
            else
            {
                ctx.Out.WriteLine($"{item.Name}: {(changed.Count == 0 ? "nothing had changed" : $"put back ({Some(changed)})")}");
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

        private readonly bool _folder, _existed;
        private readonly Dictionary<string, (long size, DateTime written, FileAttributes attributes)> _files = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _folders = new(StringComparer.OrdinalIgnoreCase);
        private long _bytes;
        private int _links; // links, junctions and files that are only in the cloud: neither copied nor touched

        private KeptPath(string path, string copy, bool folder, bool existed) : base(path) => (Copy, _folder, _existed) = (copy, folder, existed);

        public override string What => !_existed ? "does not exist" : _folder ? $"{_files.Count} file{(_files.Count == 1 ? "" : "s")}, {Format.Bytes(_bytes)}{(_links > 0 ? $"; NOT {_links} link{(_links == 1 ? "" : "s")} or cloud-only files in it" : "")}" : Format.Bytes(_bytes);

        public static (Item? item, string error) Take(TargetRuntime runtime, string path, CancellationToken ct)
        {
            path = path.TrimEnd('\\');
            if (Refused(path) is { } why) return (null, $"{path} {why}.");

            // The copy is made in the session workspace. Kept as a part of what it is a copy of, it would count as
            // "made since" at the restore and be deleted first, with nothing left to put the changed files back from.
            var copies = Path.Combine(runtime.WorkDir, "kept");
            if (Overlap(path, copies))
                return (null, $"{path} is, or holds, the folder of agentprobe's session workspace where these copies are kept ({copies}): name the app's own folder, or another folder of the workspace.");
            var folder = Directory.Exists(path);
            var item = new KeptPath(path, Path.Combine(runtime.WorkDir, "kept", Guid.NewGuid().ToString("N")[..8]), folder, folder || File.Exists(path));
            try
            {
                if (!item._existed) return (item, "");
                if (folder)
                {
                    if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return (null, $"{path} is a link: name the folder it leads to.");
                    var walk = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = false, AttributesToSkip = FileAttributes.None };
                    var entries = new System.IO.Enumeration.FileSystemEnumerable<bool>(path, (ref System.IO.Enumeration.FileSystemEntry e) => true, walk)
                    {
                        ShouldIncludePredicate = (ref System.IO.Enumeration.FileSystemEntry e) => (e.Attributes & FileAttributes.ReparsePoint) != 0,
                        ShouldRecursePredicate = (ref System.IO.Enumeration.FileSystemEntry e) => (e.Attributes & FileAttributes.ReparsePoint) == 0,
                    };
                    item._links = entries.Take(MaxFiles).Count();
                }
                else if (File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
                {
                    return (null, $"{path} is a link, or a file that is only in the cloud.");
                }

                item.Scan(item._files, item._folders);
                item._bytes = item._files.Values.Sum(f => f.size);
                if (item._files.Count > MaxFiles) return (null, $"{path} has more than {MaxFiles} files: name the part that holds the settings.");
                if (item._bytes > MaxBytes) return (null, $"{path} is {Format.Bytes(item._bytes)}, more than {Format.Bytes(MaxBytes)}: name the part that holds the settings.");
                if (new DriveInfo(Path.GetPathRoot(item.Copy!)!).AvailableFreeSpace < item._bytes + (200L << 20)) return (null, $"there is not enough free space in %TEMP% for a copy of {path} ({Format.Bytes(item._bytes)}).");
                Directory.CreateDirectory(item.Copy!);
                foreach (var name in item._files.Keys)
                {
                    ct.ThrowIfCancellationRequested();
                    CopyShared(item.Of(name), item.CopyOf(name));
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

        private string Of(string name) => _folder ? Path.Combine(Name, name) : Name;

        private string CopyOf(string name) => Path.Combine(Copy!, "data", name);

        private void Scan(Dictionary<string, (long, DateTime, FileAttributes)> files, HashSet<string> folders)
        {
            if (!_folder)
            {
                var one = new FileInfo(Name);
                if (one.Exists) files[one.Name] = (one.Length, one.LastWriteTimeUtc, one.Attributes);
                return;
            }

            if (!Directory.Exists(Name)) return;
            foreach (var e in new DirectoryInfo(Name).EnumerateFileSystemInfos("*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = false, AttributesToSkip = FileAttributes.ReparsePoint }))
            {
                var name = Path.GetRelativePath(Name, e.FullName);
                if (e is FileInfo f) files[name] = (f.Length, f.LastWriteTimeUtc, f.Attributes);
                else folders.Add(name);
                if (files.Count > MaxFiles + 1) return;
            }
        }

        private static void CopyShared(string from, string to)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(to)!);
            using var source = new FileStream(from, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var target = new FileStream(to, FileMode.Create, FileAccess.Write);
            source.CopyTo(target);
        }

        private bool Same(string name, (long size, DateTime written, FileAttributes attributes) now)
        {
            var was = _files[name];
            if (was.size != now.size) return false;
            if (was.written == now.written) return true;

            // Written again: with the same content it is as it was.
            try
            {
                using var x = new FileStream(Of(name), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var y = File.OpenRead(CopyOf(name));
                return System.Security.Cryptography.SHA256.HashData(x).AsSpan().SequenceEqual(System.Security.Cryptography.SHA256.HashData(y));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }

        private (List<string> changed, List<string> gone, List<string> added, List<string> addedFolders, List<string> goneFolders) Compare()
        {
            var (files, folders) = (new Dictionary<string, (long, DateTime, FileAttributes)>(StringComparer.OrdinalIgnoreCase), new HashSet<string>(StringComparer.OrdinalIgnoreCase));
            Scan(files, folders);
            return (_files.Keys.Where(f => files.ContainsKey(f) && !Same(f, files[f])).ToList(), _files.Keys.Where(f => !files.ContainsKey(f)).ToList(), files.Keys.Where(f => !_files.ContainsKey(f)).ToList(),
                folders.Where(f => !_folders.Contains(f)).ToList(), _folders.Where(f => !folders.Contains(f)).ToList());
        }

        public override List<string> Differences()
        {
            if (!_existed) return File.Exists(Name) || Directory.Exists(Name) ? ["it exists now"] : [];
            try
            {
                var c = Compare();
                return [.. c.changed.Select(f => "changed " + f), .. c.added.Select(f => "new " + f), .. c.gone.Concat(c.goneFolders.Select(f => f + "\\")).Select(f => "gone " + f),
                    .. c.addedFolders.Where(d => !c.added.Any(f => f.StartsWith(d + "\\", StringComparison.OrdinalIgnoreCase))).Select(f => $"new {f}\\")];
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return ["it cannot be read now: " + ex.Message];
            }
        }

        protected override List<string> Write()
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

            if (!_existed)
            {
                // It was not there. A folder that turned up is removed only with what it holds now being the app's: all of it.
                if (File.Exists(Name)) Try(Name, () => Delete(Name));
                else if (Directory.Exists(Name) && (File.GetAttributes(Name) & FileAttributes.ReparsePoint) == 0) Try(Name, () => Directory.Delete(Name, true));
                return left;
            }

            try
            {
                var c = Compare();
                if (_folder) Try(Name, () => Directory.CreateDirectory(Name));
                foreach (var f in c.added) Try(f, () => Delete(Of(f)));
                foreach (var d in c.addedFolders.OrderByDescending(d => d.Length)) Try(d, () => Directory.Delete(Of(d)));
                foreach (var d in c.goneFolders.OrderBy(d => d.Length)) Try(d, () => Directory.CreateDirectory(Of(d)));
                foreach (var f in c.changed.Concat(c.gone))
                {
                    Try(f, () =>
                    {
                        var to = Of(f);
                        Directory.CreateDirectory(Path.GetDirectoryName(to)!);
                        if (File.Exists(to)) File.SetAttributes(to, FileAttributes.Normal);
                        File.Copy(CopyOf(f), to, overwrite: true);
                        File.SetLastWriteTimeUtc(to, _files[f].written);
                        File.SetAttributes(to, _files[f].attributes & (FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System | FileAttributes.Archive | FileAttributes.NotContentIndexed));
                    });
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                left.Add(ex.Message);
            }

            return left;
        }

        private static void Delete(string file)
        {
            File.SetAttributes(file, FileAttributes.Normal);
            File.Delete(file);
        }
    }

    // ------------------------------------------------------------------ registry

    private sealed class KeptKey : Item
    {
        private const int MaxValues = 20_000;

        private sealed class Node
        {
            public readonly Dictionary<string, (object value, RegistryValueKind kind)> Values = new(StringComparer.OrdinalIgnoreCase);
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
            spec = spec.Replace('/', '\\').TrimEnd('\\');
            var parts = spec.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            var hive = parts[0].ToUpperInvariant().TrimEnd(':') switch
            {
                "HKCU" or "HKEY_CURRENT_USER" => RegistryHive.CurrentUser,
                "HKLM" or "HKEY_LOCAL_MACHINE" => RegistryHive.LocalMachine,
                "HKU" or "HKEY_USERS" => RegistryHive.Users,
                _ => RegistryHive.ClassesRoot,
            };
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

        /// <summary>
        /// A value as its type number and its bytes: for the types .NET's registry classes do not read (a resource
        /// list, a link, a program's own type number: they come back as nothing) or would not write back as they were
        /// (REG_NONE with data would become REG_BINARY).
        /// </summary>
        private sealed record Raw(uint Type, byte[] Data);

        private static (object value, RegistryValueKind kind) ReadValue(RegistryKey key, string name)
        {
            var kind = key.GetValueKind(name);
            if (kind is not (RegistryValueKind.Unknown or RegistryValueKind.None) && key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is { } value) return (value, kind);
            return (RawValue(key, name), RegistryValueKind.Unknown);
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
                node.Values[v] = ReadValue(key, v);
            }

            foreach (var s in key.GetSubKeyNames())
            {
                if (count > MaxValues) break;
                using var sub = key.OpenSubKey(s) ?? throw new IOException($"{s} went away while it was read");
                node.Keys[s] = Read(sub, ref count);
            }

            return node;
        }

        private static bool Equal(object x, object y) => (x, y) switch
        {
            (byte[] a, byte[] b) => a.AsSpan().SequenceEqual(b),
            (string[] a, string[] b) => a.AsSpan().SequenceEqual(b),
            (Raw a, Raw b) => a.Type == b.Type && a.Data.AsSpan().SequenceEqual(b.Data),
            _ => Equals(x, y),
        };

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
                else if (n.kind != v.kind || !Equal(n.value, v.value)) to.Add("changed " + V(at, name));
            }

            to.AddRange(now.Values.Keys.Where(k => !was.Values.ContainsKey(k)).Select(k => "new " + V(at, k)));
            foreach (var (name, k) in was.Keys)
            {
                if (now.Keys.TryGetValue(name, out var n)) Compare(k, n, at + name + "\\", to);
                else to.Add($"gone {at}{name}\\");
            }

            to.AddRange(now.Keys.Keys.Where(k => !was.Keys.ContainsKey(k)).Select(k => $"new {at}{k}\\"));
        }

        public override List<string> Differences()
        {
            try
            {
                var now = Now();
                if (_was == null) return now == null ? [] : ["it exists now"];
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

        protected override List<string> Write()
        {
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
            var there = key.GetValueNames().ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var v in there.Where(v => !was.Values.ContainsKey(v))) key.DeleteValue(v, false);
            foreach (var (name, v) in was.Values)
            {
                if (there.Contains(name) && ReadValue(key, name) is var now && now.kind == v.kind && Equal(now.value, v.value)) continue;
                if (v.value is Raw raw) WriteRaw(key, name, raw);
                else key.SetValue(name, v.value, v.kind);
            }

            foreach (var s in key.GetSubKeyNames().Where(s => !was.Keys.ContainsKey(s))) key.DeleteSubKeyTree(s, false);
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
