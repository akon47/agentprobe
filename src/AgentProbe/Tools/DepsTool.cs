using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Text;
using System.Text.RegularExpressions;
using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>
/// "Why does it not start on that PC": walks the import tables like Dependencies/Dependency Walker and reports only
/// what is wrong: missing DLLs, x86/x64 mismatches, functions a DLL does not export, a missing .NET runtime.
/// DLLs are searched the way the loader would for THAT image's bitness (SysWOW64 for 32-bit apps).
/// </summary>
internal static partial class DepsTool
{
    public static IEnumerable<Tool> Tools =>
    [
        new("deps", "Files", "Check an EXE/DLL's dependencies: missing DLLs, x86/x64 mismatch, missing exports, .NET runtime",
            """
            deps <file> [--tree] [--deep]
            deps <exe> --run [--cwd DIR] [--wait 6s] [--env NAME=VALUE]... [--name JOB] [-- arguments for the program]
              Prints problems only (plus a one-line summary). --tree prints the whole tree, --deep also walks into
              Windows system DLLs. Typical findings: a VC++ runtime that is not installed (0xC0000135), an x64 DLL
              next to an x86 app (0xC000007B), an API this Windows build lacks (0xC0000139), no matching .NET runtime.
              A .NET app is also looked at the way its host (apphost/hostfxr) sees it: the app's DLL, its
              .runtimeconfig.json and .deps.json, the files the .deps.json lists, the runtime it asks for. An app
              that fails there shows no window and writes no log; most such failures, not all, are in `crashes`.
              The runtime is looked for where the host looks: the folder DOTNET_ROOT (DOTNET_ROOT_X64, ...) names,
              else the registered install location, else Program Files\dotnet, and as far forward as rollForward
              (or DOTNET_ROLL_FORWARD) lets it go. NO RUNTIME names the folder and goes by the environment of a
              program started on the PC (the user's and the PC's variables); when agentprobe's own environment
              leads elsewhere, what a program that agentprobe starts would find is said too.
              A Visual C++ 2005/2008 runtime (msvcr90.dll, ...) is looked for in WinSxS and in a Microsoft.VC90.CRT
              folder next to the program; it counts as found only when a manifest names that assembly.
              --run answers "what does the .NET host do with it?" by starting the app once with the host's own
              tracing switched on (COREHOST_TRACE) and reading the trace: the mode the host took, the runtime it
              chose, what it wrote when it gave up, the exit code. No administrator rights are needed. The app is
              started for real, as a job, in --cwd (default: its own folder, as a double-click does); when the
              host succeeds the app keeps running as that job (`kill <job>`). --wait is how long to wait for the
              host's verdict (1s to 5m).
            """, DepsAsync) { Quiet = true, LoudWhen = args => ArgParser.Parse(args, DepsFlags).Has("run"), Flags = DepsFlags },
    ];

    private sealed class Image
    {
        public string Path = "";
        public Machine Machine;
        public bool Managed;
        public bool Arm64X;
        public string Description = "";
        public List<(string dll, List<string> functions)> Imports = [];
        public List<string> DelayImports = [];
        public HashSet<string>? Exports;
        public string? CutShort; // the file ends before its own sections do
    }

    /// <param name="why">Null, or why there is no image: a file that cannot be opened is not one that is no program.</param>
    private static Image? Load(string path, bool wantExports, out string? why)
    {
        why = null;
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var pe = new PEReader(fs);
            var h = pe.PEHeaders;
            if (h.PEHeader == null)
            {
                why = "not a valid image";
                return null;
            }

            // Of a section only what the file has to hold of it: the padding behind it may be left out.
            var needed = h.SectionHeaders.Select(s => s.SizeOfRawData == 0 ? 0L : (uint)s.PointerToRawData + (long)Math.Min((uint)s.SizeOfRawData, s.VirtualSize == 0 ? uint.MaxValue : (uint)s.VirtualSize)).DefaultIfEmpty(0).Max();
            if (needed > fs.Length)
            {
                return new Image
                {
                    Path = path, Machine = h.CoffHeader.Machine, Exports = wantExports ? [] : null,
                    CutShort = $"it is cut short: {fs.Length} bytes are there, and its own headers say {needed} at least (an unfinished copy or download?)",
                };
            }

            var image = new Image { Path = path, Machine = h.CoffHeader.Machine, Managed = h.CorHeader != null, Description = FileTools.DescribePe(path) ?? "" };
            var is64 = h.PEHeader.Magic == PEMagic.PE32Plus;

            // ARM64X: ARM64 in the header and x64 (ARM64EC) code in the same file, which its load configuration
            // shows by pointing to the description of that code (CHPEMetadataPointer, at 0xC8 of the 64-bit form).
            var loadConfig = h.PEHeader.LoadConfigTableDirectory;
            if (image.Machine == Machine.Arm64 && loadConfig.Size > 0 && loadConfig.RelativeVirtualAddress > 0)
            {
                var r = pe.GetSectionData(loadConfig.RelativeVirtualAddress).GetReader();
                if (r.RemainingBytes >= 0xD0 && r.ReadUInt32() >= 0xD0)
                {
                    r.Offset = 0xC8;
                    image.Arm64X = r.ReadUInt64() != 0;
                }
            }

            var imports = h.PEHeader.ImportTableDirectory;
            if (imports.Size > 0 && imports.RelativeVirtualAddress > 0)
            {
                var r = pe.GetSectionData(imports.RelativeVirtualAddress).GetReader();
                while (r.RemainingBytes >= 20)
                {
                    var originalThunk = r.ReadInt32();
                    r.ReadInt32();
                    r.ReadInt32();
                    var nameRva = r.ReadInt32();
                    var firstThunk = r.ReadInt32();
                    if (nameRva == 0 && firstThunk == 0) break;
                    var functions = new List<string>();
                    var thunkRva = originalThunk != 0 ? originalThunk : firstThunk;
                    if (thunkRva != 0)
                    {
                        var t = pe.GetSectionData(thunkRva).GetReader();
                        while (t.RemainingBytes >= (is64 ? 8 : 4) && functions.Count < 20000)
                        {
                            var value = is64 ? t.ReadUInt64() : t.ReadUInt32();
                            if (value == 0) break;
                            var byOrdinal = (value & (is64 ? 0x8000000000000000UL : 0x80000000UL)) != 0;
                            if (!byOrdinal) functions.Add(ReadString(pe, (int)(value & 0x7FFFFFFF) + 2));
                        }
                    }

                    image.Imports.Add((ReadString(pe, nameRva), functions));
                }
            }

            var delay = h.PEHeader.DelayImportTableDirectory;
            if (delay.Size > 0 && delay.RelativeVirtualAddress > 0)
            {
                var r = pe.GetSectionData(delay.RelativeVirtualAddress).GetReader();
                while (r.RemainingBytes >= 32)
                {
                    var attributes = r.ReadUInt32();
                    var nameRva = r.ReadUInt32();
                    r.ReadBytes(24);
                    if (nameRva == 0) break;
                    if ((attributes & 1) == 0) nameRva -= (uint)h.PEHeader.ImageBase; // old format stores virtual addresses
                    var name = ReadString(pe, (int)nameRva);
                    if (name.Length > 0) image.DelayImports.Add(name);
                }
            }

            if (wantExports)
            {
                image.Exports = new HashSet<string>(StringComparer.Ordinal);
                var exports = h.PEHeader.ExportTableDirectory;
                if (exports.Size > 0 && exports.RelativeVirtualAddress > 0)
                {
                    var r = pe.GetSectionData(exports.RelativeVirtualAddress).GetReader();
                    r.ReadBytes(24);
                    var nameCount = r.ReadInt32();
                    r.ReadInt32();
                    var namesRva = r.ReadInt32();
                    if (namesRva != 0)
                    {
                        var n = pe.GetSectionData(namesRva).GetReader();
                        for (var i = 0; i < nameCount && n.RemainingBytes >= 4; i++) image.Exports.Add(ReadString(pe, n.ReadInt32()));
                    }
                }
            }

            return image;
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException)
        {
            why = "not a valid image";
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            why = $"it cannot be read: {(ex is UnauthorizedAccessException ? "access denied" : ex.HResult == unchecked((int)0x80070020) ? "another program has it open for itself alone" : ex.Message.ReplaceLineEndings(" "))}";
            return null;
        }
    }

    private static string ReadString(PEReader pe, int rva)
    {
        if (rva <= 0) return "";
        try
        {
            var r = pe.GetSectionData(rva).GetReader();
            var sb = new StringBuilder();
            while (r.RemainingBytes > 0 && sb.Length < 512)
            {
                var b = r.ReadByte();
                if (b == 0) break;
                sb.Append((char)b);
            }

            return sb.ToString();
        }
        catch (BadImageFormatException)
        {
            return "";
        }
    }

    private static bool SideBySide(string dll)
        => Regex.IsMatch(dll, @"^(comctl32|gdiplus|msvc[rpm](80|90)|mfc(80|90)u?|atl(80|90))\.dll$", RegexOptions.IgnoreCase);

    /// <summary>
    /// The Visual C++ 2005/2008 runtimes are in no folder the loader searches: Windows takes them from WinSxS, or
    /// from a Microsoft.VC90.CRT folder next to the program, when a manifest names that assembly. Says where such a
    /// copy of the DLL is (null: nowhere), in how many versions, and the assembly's name.
    /// </summary>
    private static (string? where, int versions, string assembly) SideBySideCopy(string dll, Image root, string windir)
    {
        var m = Regex.Match(dll, @"^(msvc[rpm]|mfc|atl)(80|90)", RegexOptions.IgnoreCase);
        if (!m.Success) return (null, 0, "");
        var assembly = $"Microsoft.VC{m.Groups[2].Value}.{m.Groups[1].Value.ToLowerInvariant() switch { "mfc" => "MFC", "atl" => "ATL", _ => "CRT" }}";
        var beside = Path.Combine(Path.GetDirectoryName(root.Path)!, assembly);
        if (File.Exists(Path.Combine(beside, dll))) return (beside, 1, assembly);
        var arch = root.Machine == Machine.I386 ? "x86" : root.Machine == Machine.Amd64 ? "amd64" : null;
        if (arch == null) return (null, 0, assembly);
        try
        {
            // amd64_microsoft.vc90.crt_<key token>_<version>_none_<hash>
            var found = Directory.EnumerateDirectories(Path.Combine(windir, "WinSxS"), $"{arch}_{assembly}_*")
                .Where(d => File.Exists(Path.Combine(d, dll)))
                .OrderBy(d => System.Version.TryParse(Path.GetFileName(d).Split('_') is { Length: > 3 } parts ? parts[3] : "", out var v) ? v : new Version())
                .ToList();
            return (found.LastOrDefault(), found.Count, assembly);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (null, 0, assembly);
        }
    }

    /// <summary>
    /// Is the assembly named in the file, where a manifest built into it would be, or in the manifest file next
    /// to it? Null when that could not be looked at.
    /// </summary>
    private static bool? NamesAssembly(string file, string assembly)
    {
        try
        {
            foreach (var candidate in new[] { file + ".manifest", file })
            {
                if (!File.Exists(candidate)) continue;
                using var fs = new FileStream(candidate, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                if (fs.Length > 64 * 1024 * 1024) return null;
                var bytes = new byte[fs.Length];
                fs.ReadExactly(bytes);
                if (bytes.AsSpan().IndexOf(Encoding.ASCII.GetBytes(assembly)) >= 0 || bytes.AsSpan().IndexOf(Encoding.Unicode.GetBytes(assembly)) >= 0) return true;
            }

            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static string? Hint(string dll, Machine machine)
    {
        var arch = machine == Machine.I386 ? "x86" : machine == Machine.Arm64 ? "arm64" : "x64";
        var n = dll.ToLowerInvariant();
        if (Regex.IsMatch(n, @"^(vcruntime140|msvcp140|concrt140|vccorlib140|vcomp140|mfc140)")) return $"install the Microsoft Visual C++ 2015-2022 Redistributable ({arch})";
        if (Regex.IsMatch(n, @"^(msvcr120|msvcp120|mfc120)")) return $"install the Visual C++ 2013 Redistributable ({arch})";
        if (Regex.IsMatch(n, @"^(msvcr110|msvcp110|mfc110)")) return $"install the Visual C++ 2012 Redistributable ({arch})";
        if (Regex.IsMatch(n, @"^(msvcr100|msvcp100|mfc100)")) return $"install the Visual C++ 2010 Redistributable ({arch})";
        if (Regex.IsMatch(n, @"^(msvcr90|msvcp90|msvcr80|msvcp80|mfc90|mfc80)")) return $"Visual C++ 2005/2008 runtime ({arch}); normally loaded from WinSxS through the app manifest";
        if (Regex.IsMatch(n, @"^(d3dx9_|d3dx10_|d3dx11_|d3dcompiler_4[0-3]|xinput1_[1-3]|xaudio2_[0-7])")) return "install the legacy DirectX End-User Runtime (June 2010)";
        if (n.StartsWith("ucrtbase", StringComparison.Ordinal)) return "Universal C Runtime missing (Windows update KB2999226 on old systems)";
        if (n is "mscoree.dll") return ".NET Framework is not installed";
        return null;
    }

    private static string[] DepsFlags => ["tree", "deep", "run"];

    private static Task<int> DepsAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, DepsFlags);
        if (a.Positionals.Count == 0) return Task.FromResult(ctx.Fail("deps: which file?"));
        var path = ctx.Runtime.ResolvePath(a.Positionals[0]);
        if (!File.Exists(path)) return Task.FromResult(ctx.Fail($"deps: {path} does not exist."));
        var root = Load(path, false, out var notRead);
        if (root == null) return Task.FromResult(ctx.Fail(notRead == "not a valid image" ? $"deps: {path} is not a Windows executable image." : $"deps: {path}: {notRead}. Nothing was checked."));
        if (root.CutShort != null)
        {
            ctx.Out.WriteLine($"{path}\nCUT SHORT   {root.CutShort}. Windows does not start it; nothing else was checked.\n1 problem(s)");
            return Task.FromResult(1);
        }

        if (a.Flag("run")) return RunWithHostTraceAsync(ctx, a, path);

        var o = ctx.Out;
        o.WriteLine($"{path}  ({root.Description})");
        var problems = new List<string>();
        var tree = new StringBuilder();

        // A framework-dependent .NET app starts through a small native host (MyApp.exe) next to MyApp.runtimeconfig.json.
        string? notChecked = null; // said in the "ok" line: what could not be looked at
        if (ReadBundle(path) is { } bundle) notChecked = CheckBundle(path, bundle, root, problems, o);
        else if (root.Managed || File.Exists(Path.ChangeExtension(path, ".runtimeconfig.json"))) CheckDotnet(path, root, problems, o);
        else if (HostIsBoundTo(path, Path.GetFileNameWithoutExtension(path) + ".dll") && IsLooseAppHost(path) && !File.Exists(Path.Combine(Path.GetDirectoryName(path)!, "hostpolicy.dll"))) // with a runtime of its own next to it nothing is claimed
            problems.Add($"NO CONFIG   {Path.GetFileNameWithoutExtension(path)}.runtimeconfig.json is not next to the exe: it is only the .NET host for {Path.GetFileNameWithoutExtension(path)}.dll and does not start without it (copied without the rest of its folder?)");

        // Loader search order for this image's bitness. This tool is a 64-bit process, so System32 is the real one.
        var windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var is32 = root.Machine == Machine.I386;
        var systemDir = Path.Combine(windir, is32 && Environment.Is64BitOperatingSystem ? "SysWOW64" : "System32");
        var searchDirs = new List<string> { Path.GetDirectoryName(path)!, systemDir, windir };
        searchDirs.AddRange((Environment.GetEnvironmentVariable("PATH") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(p => !(is32 && p.StartsWith(Path.Combine(windir, "System32"), StringComparison.OrdinalIgnoreCase)))); // 32-bit apps see SysWOW64 there

        var cache = new Dictionary<string, Image?>(StringComparer.OrdinalIgnoreCase);
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var deep = a.Flag("deep");
        int resolved = 0, apiSets = 0;
        var notes = new List<string>(); // said, not counted as problems
        var arm64X = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Windows on ARM64 gives an x64 program its system DLLs as ARM64X files, and loads their x64 side.
        // The export list read here is the ARM64 side's, so it is not compared for them. This rule is
        // written from the file format; it has not been tried on a PC with Windows on ARM64.
        bool FitsHybrid(Image dep) => dep.Arm64X && root.Machine == Machine.Amd64 && System.Runtime.InteropServices.RuntimeInformation.OSArchitecture == System.Runtime.InteropServices.Architecture.Arm64;
        bool FitsArch(Image dep) => dep.Machine == root.Machine || FitsHybrid(dep) || (dep.Managed && dep.Machine == Machine.I386);
        var knownDlls = KnownDlls();
        var broken = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); // a file that is no usable image: why

        // As the loader does it: one of the DLLs Windows keeps loaded comes from its own folder, whatever lies next to
        // the program. Else the first folder that has it, but a sound DLL for the other bitness is passed over (tried
        // with Windows 11). A file that is no sound DLL at all is not: it stops the search, and the program.
        string? Resolve(string dll, out List<string> passed)
        {
            passed = [];
            if (knownDlls.Contains(dll) && File.Exists(Path.Combine(systemDir, dll))) return Path.Combine(systemDir, dll);
            foreach (var dir in searchDirs)
            {
                string candidate;
                try
                {
                    candidate = Path.GetFullPath(Path.Combine(dir, dll));
                }
                catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
                {
                    continue; // an entry of PATH that is no folder
                }

                if (!File.Exists(candidate)) continue;
                if (!cache.TryGetValue(candidate, out var dep))
                {
                    cache[candidate] = dep = Load(candidate, true, out var why);
                    if (why != null) broken[candidate] = why;
                }

                if (dep == null || dep.CutShort != null || FitsArch(dep)) return candidate;
                if (!passed.Contains(candidate, StringComparer.OrdinalIgnoreCase)) passed.Add(candidate);
            }

            return null;
        }

        static string Arch(Image image) => image.Description.Split(' ')[0];

        void Walk(Image image, string chain, int depth)
        {
            foreach (var (dll, functions) in image.Imports)
            {
                var indent = new string(' ', (depth + 1) * 2);
                if (dll.StartsWith("api-ms-", StringComparison.OrdinalIgnoreCase) || dll.StartsWith("ext-ms-", StringComparison.OrdinalIgnoreCase))
                {
                    apiSets++;
                    continue; // API sets are resolved by Windows itself, not by a file on disk
                }

                var found = Resolve(dll, out var passed);
                if (found == null && passed.Count > 0)
                {
                    // Only for the other bitness: what it lacks or needs says nothing about this program.
                    var wrong = cache[passed[0]]!;
                    problems.Add($"WRONG ARCH  {string.Join(" and ", passed)} {(passed.Count == 1 ? "is" : "are")} {(wrong.Arm64X && root.Machine == Machine.Amd64 ? "ARM64X (ARM64 and x64 code in one file, which only Windows on ARM64 loads into an x64 program)" : Arch(wrong))} but {Path.GetFileName(root.Path)} is {Arch(root)}, and no {dll} that fits was found (fails with 0xC000007B)  needed by {chain}");
                    tree.Append(indent).Append(dll).Append("  ").Append(passed[0]).Append("  WRONG ARCH\n");
                    continue;
                }

                if (found == null)
                {
                    var hint = Hint(dll, root.Machine);
                    var (copy, versions, assembly) = SideBySide(dll) ? SideBySideCopy(dll, root, windir) : (null, 0, "");
                    if (copy != null)
                    {
                        // Only a manifest makes Windows look there: the one of the DLL that needs it, else the program's.
                        var named = NamesAssembly(image.Path, assembly);
                        var holder = Path.GetFileName(image.Path);
                        if (named != true && image != root && NamesAssembly(root.Path, assembly) is var byRoot && byRoot != false) (named, holder) = (byRoot, Path.GetFileName(root.Path));
                        var inWinSxS = versions == 1 ? "" : $", the newest of {versions} versions there";
                        if (named != false)
                        {
                            resolved++;
                            notes.Add($"side by side: {dll} is in {copy}{inWinSxS}, where Windows takes it from through a manifest that names {assembly}" +
                                      (named == true ? $" ({holder} has one; that the version it asks for is served by that copy was not checked)" : $" (whether {holder} has one could not be looked at)"));
                            tree.Append(indent).Append(dll).Append("  ").Append(copy).Append("  (side by side)\n");
                            continue;
                        }

                        hint = $"it is in {copy}{inWinSxS}, but Windows takes it from there only through a manifest that names {assembly}, and none was found in {Path.GetFileName(image.Path)}" +
                               (image == root ? "" : $" or {Path.GetFileName(root.Path)}") + " (looked for the name in the file and in a .manifest file next to it)";
                    }
                    else if (assembly.Length > 0)
                    {
                        hint += $"; no {assembly} with {dll} was found in {Path.Combine(windir, "WinSxS")} or next to the program";
                    }

                    problems.Add($"MISSING     {dll}  needed by {chain}{(hint != null ? $"\n            -> {hint}" : "")}");
                    tree.Append(indent).Append(dll).Append("  MISSING\n");
                    continue;
                }

                resolved++;
                if (!cache.TryGetValue(found, out var dep))
                {
                    cache[found] = dep = Load(found, true, out var why); // one of Windows' own (see Resolve)
                    if (why != null) broken[found] = why;
                }

                var system = found.StartsWith(windir, StringComparison.OrdinalIgnoreCase);
                tree.Append(indent).Append(dll).Append("  ").Append(found).Append('\n');
                if (passed.Count > 0) notes.Add($"passed over: {string.Join(" and ", passed)} {(passed.Count == 1 ? "is" : "are")} {Arch(cache[passed[0]]!)}, so Windows goes on looking and takes {found}");
                if (dep == null || dep.CutShort != null)
                {
                    problems.Add($"UNREADABLE  {found}  needed by {chain} ({dep?.CutShort ?? broken.GetValueOrDefault(found, "not a valid image")})");
                    continue;
                }

                var fitsHybrid = FitsHybrid(dep);
                if (fitsHybrid) arm64X.Add(found);

                // Common controls, GDI+ and the VC++ 2005/2008 runtimes are picked from WinSxS by the app's manifest,
                // not from the folder searched here, so their export lists cannot be judged from this copy.
                if (dep.Exports is { Count: 0 } && functions.Any(f => f.Length > 0) && !SideBySide(dll) && !fitsHybrid)
                {
                    problems.Add($"NO EXPORT   {found} exports nothing at all, and {functions.Count} function{(functions.Count == 1 ? " is" : "s are")} taken from it: it is another file of that name ({(dep.Managed ? "a .NET assembly" : "a DLL of resources only?")}; 0xC000007B)  needed by {chain}");
                }
                else if (dep.Exports is { Count: > 0 } && !SideBySide(dll) && !fitsHybrid)
                {
                    var missing = functions.Where(f => f.Length > 0 && !dep.Exports.Contains(f)).ToList();
                    if (missing.Count > 0)
                        problems.Add($"NO EXPORT   {dll} lacks {string.Join(", ", missing.Take(6))}{(missing.Count > 6 ? $" (+{missing.Count - 6} more)" : "")}  needed by {chain}\n" +
                                     $"            -> {(system ? "this Windows build does not provide it (app needs a newer Windows?)" : "a different version of that DLL is being picked up")} (0xC0000139)");
                }

                if (visited.Add(found) && depth < 12 && (!system || deep)) Walk(dep, $"{dll} <- {chain}", depth + 1);
            }
        }

        Walk(root, Path.GetFileName(path), 0);

        var optionalMissing = root.DelayImports.Where(d => !d.StartsWith("api-ms-", StringComparison.OrdinalIgnoreCase) && !d.StartsWith("ext-ms-", StringComparison.OrdinalIgnoreCase) && Resolve(d, out _) == null).ToList();

        if (a.Flag("tree"))
        {
            o.WriteLine(Path.GetFileName(path));
            o.Write(tree.ToString());
        }

        foreach (var p in problems.Distinct()) o.WriteLine(p);
        foreach (var n in notes.Distinct()) o.WriteLine(n);
        if (arm64X.Count > 0) o.WriteLine($"{arm64X.Count} of the DLLs are ARM64X files (ARM64 and x64 code in one file): taken as fitting this x64 program, as Windows on ARM64 loads their x64 side; the functions that side exports were not compared");
        if (optionalMissing.Count > 0) o.WriteLine($"delay-loaded, missing (fails only when that feature is used): {string.Join(", ", optionalMissing)}");
        o.WriteLine(problems.Count == 0
            ? $"ok: {resolved} imports resolved{(apiSets > 0 ? $", {apiSets} API-set imports left to Windows" : "")}; searched {Path.GetDirectoryName(path)}, {systemDir}, PATH{(notChecked != null ? $". NOT checked: {notChecked}" : "")}"
            : $"{problems.Distinct().Count()} problem(s). DLLs searched in: app folder, {systemDir}, {windir}, PATH{(notChecked != null ? $". NOT checked: {notChecked}" : "")}");
        if (root.Imports.Count == 0 && !root.Managed) o.WriteLine("(no import table: packed/protected executable, or a resource-only DLL)");
        return Task.FromResult(problems.Count == 0 ? 0 : 1);
    }

    /// <summary>The DLLs Windows keeps loaded and gives every program from there, by file name.</summary>
    private static HashSet<string> KnownDlls()
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs");
            foreach (var value in key?.GetValueNames() ?? [])
                if (key!.GetValue(value) is string name && name.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)) names.Add(name);
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            // then they are looked for like the others
        }

        return names;
    }

    // ------------------------------------------------------------------ .NET apps packed into one file

    /// <param name="Config">The .runtimeconfig.json in it, or null when it has none or the place it names is not in the file.</param>
    private sealed record Bundle(uint Major, byte[]? Config);

    /// <summary>
    /// The header of a .NET app packed into its exe (PublishSingleFile): where it is stands right before the mark every
    /// app host has in it. Null for anything else, also for an app host whose app lies next to it.
    /// </summary>
    private static Bundle? ReadBundle(string exe)
    {
        uint major = 0;
        var packed = false;
        try
        {
            using var fs = new FileStream(exe, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var head = new byte[Math.Min(fs.Length, 64 << 20)]; // the host itself, which is first in the file
            fs.ReadExactly(head);
            var at = head.AsSpan().IndexOf(BundleMark);
            var offset = at < 8 ? 0 : BitConverter.ToInt64(head, at - 8);
            if (offset <= 0 || offset >= fs.Length) return null;
            packed = true;
            fs.Position = offset;
            using var r = new BinaryReader(fs, Encoding.UTF8);
            major = r.ReadUInt32();
            _ = r.ReadUInt32(); // minor
            _ = r.ReadInt32();  // files
            _ = r.ReadString(); // the bundle's id
            if (major < 2) return new Bundle(major, null); // .NET Core 3: the header does not say where the configuration is
            _ = r.ReadInt64();  // .deps.json: offset, size
            _ = r.ReadInt64();
            var (configAt, size) = (r.ReadInt64(), r.ReadInt64());
            if (configAt <= 0 || size is <= 0 or > 1 << 20 || configAt + size > fs.Length) return new Bundle(major, null);
            var config = new byte[size];
            fs.Position = configAt;
            fs.ReadExactly(config);
            return new Bundle(major, config);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException or ArgumentException)
        {
            return packed ? new Bundle(major, null) : null;
        }
    }

    /// <summary>A packed app needs the runtime it was built for as any other does. Returns what could not be checked, or null.</summary>
    private static string? CheckBundle(string path, Bundle bundle, Image root, List<string> problems, TextWriter o)
    {
        if (bundle.Config == null)
        {
            o.WriteLine(".NET app packed into one file; the configuration in it could not be read");
            return "which .NET runtime it needs and whether that is installed (`deps <exe> --run` starts it and tells)";
        }

        var source = $"the .runtimeconfig.json in {Path.GetFileName(path)}";
        try
        {
            using var doc = HostJson(bundle.Config);
            var wanted = WantedFrameworks(doc.RootElement, out var options);
            if (wanted.Count == 0) o.WriteLine(".NET app packed into one file, self-contained (brings its own runtime)");
            else
            {
                o.WriteLine(".NET app packed into one file, framework-dependent");
                CheckRuntimes(wanted, options, root, problems, o);
            }
        }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or InvalidDataException)
        {
            problems.Add($"BAD CONFIG  {source}: {Format.Clip(ex.Message, 160)}: the .NET host does not start the app with it");
        }

        return null;
    }

    /// <summary>Managed apps fail before any DLL import matters: check that the runtime they ask for exists.</summary>
    private static void CheckDotnet(string path, Image root, List<string> problems, TextWriter o)
    {
        var config = Path.ChangeExtension(path, ".runtimeconfig.json");
        if (!File.Exists(config))
        {
            try
            {
                using var fs = File.OpenRead(path);
                using var pe = new PEReader(fs);
                var md = pe.GetMetadataReader();
                var targets = md.AssemblyReferences.Select(h => md.GetAssemblyReference(h)).Select(r => $"{md.GetString(r.Name)} {r.Version}").Where(n => n.StartsWith("mscorlib", StringComparison.Ordinal) || n.StartsWith("System.Runtime ", StringComparison.Ordinal) || n.StartsWith("netstandard", StringComparison.Ordinal)).ToList();
                o.WriteLine($".NET assembly, metadata {md.MetadataVersion}, references {string.Join(", ", targets)}" + (targets.Any(t => t.StartsWith("mscorlib", StringComparison.Ordinal)) ? " (.NET Framework app)" : " (no runtimeconfig.json next to it: a library, or a framework-dependent app missing its config)"));
            }
            catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException or IOException)
            {
                // metadata unreadable: nothing more to say
            }

            return;
        }

        var appDir = Path.GetDirectoryName(path)!;
        var appName = Path.GetFileNameWithoutExtension(path);
        try
        {
            using var doc = HostJson(File.ReadAllBytes(config));
            var wanted = WantedFrameworks(doc.RootElement, out var options);

            // The app's own DLL. The exe is a small native host with the DLL's name written into it; only when
            // that name is found there is its absence called a problem.
            var appDll = Path.Combine(appDir, appName + ".dll");
            var appDllMissing = !File.Exists(appDll) && HostIsBoundTo(path, appName + ".dll");
            if (appDllMissing)
                problems.Add($"NO APP DLL  {appName}.dll is not next to {appName}.exe: the exe is only the .NET host for that DLL, and ends with 0x8000809A without it");

            // A runtime of its own in the folder (hostfxr + coreclr): the host uses that one, whatever else is installed.
            var ownHost = Path.Combine(appDir, "hostfxr.dll");
            var ownRuntime = File.Exists(ownHost) && File.Exists(Path.Combine(appDir, "coreclr.dll"));
            var hostVersion = File.Exists(ownHost) ? System.Diagnostics.FileVersionInfo.GetVersionInfo(ownHost).ProductVersion?.Split('+', ' ')[0] : null;
            var depsFile = Path.Combine(appDir, appName + ".deps.json");
            var hasDeps = File.Exists(depsFile);
            var depsNote = hasDeps ? ListedFiles(depsFile, appDir, appName, problems, appDllMissing ? appName + ".dll" : null) : $"no {appName}.deps.json";

            if (ownRuntime && !hasDeps && !appDllMissing)
            {
                // fx_muxer.cpp, detect_operating_mode: with coreclr next to the host and no <app>.deps.json there, an
                // <app>.runtimeconfig.json in the CURRENT folder makes the host run in "split/FX" mode, in which
                // the exe is not an app. Reproduced with the .NET 8 and 10 hosts; the same code is in the 9 host.
                // The .NET 11 host no longer does this: it was seen to start such an app from its own folder.
                var major = int.TryParse(hostVersion?.Split('.')[0], out var m) ? m : 0;
                var known = major is >= 8 and <= 10 ? "" : $" (seen with the .NET 8, 9 and 10 hosts; this folder has host {hostVersion ?? "of unknown version"}: `deps <exe> --run` shows what it does)";
                if (major >= 11)
                    depsNote += $" (the .NET {major} host starts the app without it; hosts up to .NET 10 do not, from the app's own folder)";
                else problems.Add($"HOST TRAP   {appName}.deps.json is missing while the folder has its own runtime (coreclr.dll) and {appName}.runtimeconfig.json{known}.\n" +
                             $"            The .NET host then starts the app only when the working folder is NOT the app's folder. Started from its own\n" +
                             $"            folder (a double-click, a shortcut that starts in that folder, `start --exe` without --cwd) it ends with\n" +
                             $"            0x80008081: no window, no log, nothing in the event log.\n" +
                             $"            -> put {appName}.deps.json from the build's publish output next to the exe");
            }

            if (wanted.Count == 0)
            {
                o.WriteLine($".NET app, self-contained (brings its own runtime{(hostVersion != null ? ", host " + hostVersion : "")}); {depsNote}");
                if (!ownRuntime)
                {
                    var missing = new[] { "hostfxr.dll", "hostpolicy.dll", "coreclr.dll" }.Where(f => !File.Exists(Path.Combine(appDir, f))).ToList();
                    problems.Add($"NO RUNTIME  {appName}.runtimeconfig.json names no framework, so the app has to bring its own runtime, but {string.Join(", ", missing)} {(missing.Count == 1 ? "is" : "are")} not in {appDir}");
                }

                return;
            }

            o.WriteLine($".NET app, framework-dependent; {depsNote}" + (ownRuntime ? $"; the folder also has hostfxr.dll and coreclr.dll of its own (host {hostVersion})" : ""));
            CheckRuntimes(wanted, options, root, problems, o);
        }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or InvalidDataException)
        {
            o.WriteLine($".NET app; {Path.GetFileName(config)} cannot be used");
            problems.Add($"BAD CONFIG  {Path.GetFileName(config)}: {Format.Clip(ex.Message, 160)}: the .NET host does not start the app with it");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            problems.Add($"UNREADABLE  {Path.GetFileName(config)} could not be read, so which .NET runtime the app needs is not known: {Format.Clip(ex.Message, 160)}");
        }
    }

    /// <summary>The frameworks a .runtimeconfig.json asks for; none when the app brings its own.</summary>
    /// <exception cref="InvalidDataException">It is JSON, but not of the shape the .NET host takes: it was seen to end or crash with each of these.</exception>
    private static List<(string name, string version)> WantedFrameworks(System.Text.Json.JsonElement config, out System.Text.Json.JsonElement options)
    {
        options = default;
        if (config.ValueKind != System.Text.Json.JsonValueKind.Object) throw new InvalidDataException("it is not a JSON object");
        if (!config.TryGetProperty("runtimeOptions", out options)) return [];
        if (options.ValueKind != System.Text.Json.JsonValueKind.Object) throw new InvalidDataException("runtimeOptions is not an object");
        var wanted = new List<(string, string)>();
        static (string, string) One(System.Text.Json.JsonElement f)
        {
            if (f.ValueKind != System.Text.Json.JsonValueKind.Object) throw new InvalidDataException("a framework in it is not an object");
            string Text(string what) => f.TryGetProperty(what, out var v) && v.ValueKind == System.Text.Json.JsonValueKind.String && v.GetString() is { Length: > 0 } text ? text
                : throw new InvalidDataException($"a framework in it has no {what} (a text is expected there)");
            return (Text("name"), Text("version"));
        }

        if (options.TryGetProperty("framework", out var single)) wanted.Add(One(single));
        if (options.TryGetProperty("frameworks", out var many))
        {
            if (many.ValueKind != System.Text.Json.JsonValueKind.Array) throw new InvalidDataException("frameworks is not a list");
            foreach (var f in many.EnumerateArray()) wanted.Add(One(f));
        }

        return wanted;
    }

    /// <summary>Is each framework the app asks for where the .NET host looks for it, in a version it takes?</summary>
    private static void CheckRuntimes(List<(string name, string version)> wanted, System.Text.Json.JsonElement options, Image root, List<string> problems, TextWriter o)
    {
        var is32 = root.Description.StartsWith("x86", StringComparison.Ordinal) || root.Description.Contains("32-bit preferred", StringComparison.Ordinal);
        var arch = is32 ? "x86" : root.Machine == Machine.Arm64 ? "arm64" : "x64";

        // Where the host looks, and how far it rolls forward, depends on the environment the program starts
        // in (DOTNET_ROOT, DOTNET_ROLL_FORWARD). A program started on this PC (Start menu, Explorer, a
        // shortcut) gets the user's and the PC's variables, and that decides whether there is a problem. One
        // that agentprobe starts gets agentprobe's own, which a shell may have changed: said when it differs.
        var configured = ConfiguredRollForward(options);
        var here = HostView.Of(arch, is32, configured, n => Environment.GetEnvironmentVariable(n, EnvironmentVariableTarget.User) is { Length: > 0 } user ? user : Environment.GetEnvironmentVariable(n, EnvironmentVariableTarget.Machine), "the user's or the PC's environment");
        var own = HostView.Of(arch, is32, configured, Environment.GetEnvironmentVariable, "agentprobe's own environment");
        var differs = !own.Root.Equals(here.Root, StringComparison.OrdinalIgnoreCase) || own.Roll != here.Roll;
        foreach (var (name, version) in wanted)
        {
            var installed = here.Installed(name);
            var kind = name.Contains("WindowsDesktop", StringComparison.Ordinal) ? "Desktop " : name.Contains("AspNetCore", StringComparison.Ordinal) ? "ASP.NET Core " : "";
            o.WriteLine($".NET app needs {name} {version} ({arch}{(here.Roll != "minor" ? ", rollForward " + here.RollName : "")}); in {here.Root} ({here.Why}): {(installed.Count > 0 ? string.Join(", ", installed) : "none")}");
            var fits = installed.Any(v => Fits(v, version, here.Roll));
            var ownInstalled = differs ? own.Installed(name) : installed;
            var ownFits = differs ? ownInstalled.Where(v => Fits(v, version, own.Roll)).ToList() : [];
            if (!fits)
            {
                problems.Add($"NO RUNTIME  {Wanted(name, version, here.Roll)} ({arch}) was not found in {Path.Combine(here.Root, "shared", name)}, where the .NET host looks for a program started on this PC ({here.Why})\n" +
                             $"            -> install the .NET {version.Split('.')[0]} {kind}Runtime ({arch})" +
                             (!differs ? "" : ownFits.Count > 0
                                 ? $"\n            -> a program that agentprobe starts (start, exec, deps --run) finds {string.Join(", ", ownFits)} in {own.Root} ({own.Why}); one started from the Start menu or Explorer does not"
                                 : $"\n            -> nor in {own.Root}, where it looks for a program that agentprobe starts ({own.Why})"));
            }
            else if (differs && ownFits.Count == 0)
            {
                // Not a problem of the app on this PC, but of starting it from here: said, not counted.
                o.WriteLine($"! a program that agentprobe starts (start, exec, deps --run) gets {own.Why}: the .NET host then looks in {own.Root} only, where {Wanted(name, version, own.Roll)} was not found ({(ownInstalled.Count > 0 ? "there: " + string.Join(", ", ownInstalled) : "none there")}), and ends with 0x80008096");
            }
        }
    }

    /// <summary>
    /// A JSON file as the .NET host reads it, so that one is only called unreadable when the host would say so too: UTF-8
    /// with or without its mark and nothing else, comments allowed, and only the first value: what follows is not looked at.
    /// </summary>
    /// <exception cref="System.Text.Json.JsonException">The host cannot read it.</exception>
    private static System.Text.Json.JsonDocument HostJson(byte[] file)
    {
        ReadOnlySpan<byte> text = file;
        if (text.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xFE]) || text.StartsWith((ReadOnlySpan<byte>)[0xFE, 0xFF]))
            throw new System.Text.Json.JsonException("it is UTF-16, and only UTF-8 is read (Windows PowerShell's Out-File and > write UTF-16)");
        if (text.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF])) text = text[3..];
        var reader = new System.Text.Json.Utf8JsonReader(text, new System.Text.Json.JsonReaderOptions { CommentHandling = System.Text.Json.JsonCommentHandling.Skip });
        try
        {
            return System.Text.Json.JsonDocument.ParseValue(ref reader);
        }
        catch (System.Text.Json.JsonException ex)
        {
            throw new System.Text.Json.JsonException($"not valid JSON ({ex.Message})");
        }
    }

    /// <summary>
    /// What the .NET host of a framework-dependent app goes by in one environment: the folder it takes for the .NET
    /// installation, why that one, and how far it may roll forward from the version asked for (in lower case).
    /// </summary>
    private sealed record HostView(string Root, string Why, string Roll)
    {
        public string RollName => Roll switch { "latestpatch" => "LatestPatch", "latestminor" => "LatestMinor", "latestmajor" => "LatestMajor", "major" => "Major", "disable" => "Disable", "minor" => "Minor", _ => Roll };

        /// <param name="configured">rollForward of the app's runtimeconfig, when it has one.</param>
        /// <param name="env">The variables of the environment looked at; <paramref name="whose"/> names it in the answer.</param>
        public static HostView Of(string arch, bool is32, string? configured, Func<string, string?> env, string whose)
        {
            var roll = (env("DOTNET_ROLL_FORWARD") is { Length: > 0 } set ? set : configured ?? "Minor").ToLowerInvariant(); // the variable goes before the file

            // dotnet/runtime, get_dotnet_root_from_env: the first of these variables that names a folder which exists,
            // and then nowhere else. Without one (fxr_resolver.cpp): the registered install location, else the default folder.
            var names = new List<string> { "DOTNET_ROOT_" + arch.ToUpperInvariant() };
            if (is32 && Environment.Is64BitOperatingSystem) names.Add("DOTNET_ROOT(x86)");
            names.Add("DOTNET_ROOT");
            foreach (var name in names)
                if (env(name) is { Length: > 0 } value && Directory.Exists(value)) return new(Path.GetFullPath(value).TrimEnd('\\'), $"{name} in {whose}", roll);

            var none = $"no {string.Join(" or ", names)} in {whose}";
            try
            {
                using var machine = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry32);
                using var key = machine.OpenSubKey($@"SOFTWARE\dotnet\Setup\InstalledVersions\{arch}");
                if (key?.GetValue("InstallLocation") is string { Length: > 0 } registered) return new(registered.TrimEnd('\\'), $"the registered install location; {none}", roll);
            }
            catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
            {
                // then the default folder, as for the host
            }

            // x86 has its folder under Program Files (x86), and x64 on Windows on ARM64 under dotnet\x64.
            var programFiles = Environment.GetEnvironmentVariable(is32 ? "ProgramFiles(x86)" : "ProgramFiles") ?? @"C:\Program Files";
            var emulated = arch == "x64" && System.Runtime.InteropServices.RuntimeInformation.OSArchitecture == System.Runtime.InteropServices.Architecture.Arm64;
            return new(Path.Combine(programFiles, "dotnet") + (emulated ? @"\x64" : ""), $"the default folder; {none}, and no registered install location", roll);
        }

        /// <summary>The versions of a framework in this installation.</summary>
        public List<string> Installed(string framework)
        {
            try
            {
                var dir = Path.Combine(Root, "shared", framework);
                return Directory.Exists(dir) ? Directory.GetDirectories(dir).Select(d => Path.GetFileName(d)).ToList() : [];
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return [];
            }
        }
    }

    /// <summary>rollForward of a runtimeconfig, or what its older rollForwardOnNoCandidateFx stands for; null when it has neither.</summary>
    private static string? ConfiguredRollForward(System.Text.Json.JsonElement options)
    {
        if (options.ValueKind != System.Text.Json.JsonValueKind.Object) return null;
        if (options.TryGetProperty("rollForward", out var roll) && roll.ValueKind == System.Text.Json.JsonValueKind.String) return roll.GetString();
        if (options.TryGetProperty("rollForwardOnNoCandidateFx", out var old) && old.ValueKind == System.Text.Json.JsonValueKind.Number && old.TryGetInt32(out var n))
            return n switch { 0 => "LatestPatch", 2 => "Major", _ => "Minor" };
        return null;
    }

    /// <summary>
    /// May the host take an installed version for the one asked for? A pre-release is taken when nothing released
    /// fits, so any version that fits counts.
    /// </summary>
    private static bool Fits(string have, string need, string roll)
    {
        if (!TryVersion(have, out var h, out var hPre) || !TryVersion(need, out var n, out var nPre)) return false;
        var order = h.CompareTo(n) is var c and not 0 ? c : ComparePrerelease(hPre, nPre);
        if (order < 0) return false;
        return roll switch
        {
            "disable" => order == 0,
            "latestpatch" => h.Major == n.Major && h.Minor == n.Minor,
            "major" or "latestmajor" => true,
            _ => h.Major == n.Major, // Minor, which is the default, and LatestMinor
        };
    }

    private static bool TryVersion(string text, out Version version, out string prerelease)
    {
        text = text.Split('+')[0];
        var dash = text.IndexOf('-');
        prerelease = dash < 0 ? "" : text[(dash + 1)..];
        return System.Version.TryParse(dash < 0 ? text : text[..dash], out version!);
    }

    /// <summary>10.0.0 comes after 10.0.0-rc.2, which comes after 10.0.0-rc.1 and 10.0.0-preview.7.</summary>
    private static int ComparePrerelease(string a, string b)
    {
        if (a.Length == 0 || b.Length == 0) return Math.Sign(b.Length.CompareTo(a.Length));
        var (x, y) = (a.Split('.'), b.Split('.'));
        for (var i = 0; i < Math.Min(x.Length, y.Length); i++)
        {
            var xNumber = int.TryParse(x[i], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var p);
            var yNumber = int.TryParse(y[i], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var q);
            var c = xNumber && yNumber ? p.CompareTo(q) : xNumber != yNumber ? (xNumber ? -1 : 1) : string.CompareOrdinal(x[i], y[i]);
            if (c != 0) return Math.Sign(c);
        }

        return x.Length.CompareTo(y.Length);
    }

    /// <summary>What the host accepts for a framework it is asked for, in words.</summary>
    private static string Wanted(string name, string version, string roll)
    {
        var parts = version.Split('.');
        return roll switch
        {
            "disable" => $"{name} {version} exactly (rollForward Disable)",
            "latestpatch" => $"{name} {parts[0]}.{(parts.Length > 1 ? parts[1] : "0")}.x >= {version} (rollForward LatestPatch)",
            "major" or "latestmajor" => $"{name} {version} or any newer version (rollForward {(roll == "major" ? "Major" : "LatestMajor")})",
            _ => $"{name} {parts[0]}.x >= {version}",
        };
    }

    /// <summary>
    /// A .NET app host whose app is not packed into it. Every host has the same 32-byte mark in it, and right before
    /// that where the packed files begin: 0 in one that has none.
    /// </summary>
    private static bool IsLooseAppHost(string exe)
    {
        try
        {
            var bytes = File.ReadAllBytes(exe);
            var at = bytes.AsSpan().IndexOf(BundleMark);
            return at >= 8 && BitConverter.ToInt64(bytes, at - 8) == 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static ReadOnlySpan<byte> BundleMark =>
    [
        0x8B, 0x12, 0x02, 0xB9, 0x6A, 0x61, 0x20, 0x38, 0x72, 0x7B, 0x93, 0x02, 0x14, 0xD7, 0xA0, 0x32,
        0x13, 0xF5, 0xB9, 0xE6, 0xEF, 0xAE, 0x33, 0x18, 0xEE, 0x3B, 0x2D, 0xCE, 0x24, 0xB3, 0x6A, 0xAE,
    ];

    /// <summary>True when the exe is a .NET app host that has <paramref name="dllName"/> written into it as the DLL to run.</summary>
    private static bool HostIsBoundTo(string exe, string dllName)
    {
        try
        {
            using var fs = new FileStream(exe, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length > 64 * 1024 * 1024) return false; // an app host is small; nothing is claimed about anything else
            var bytes = new byte[fs.Length];
            fs.ReadExactly(bytes);
            var needle = new byte[Encoding.UTF8.GetByteCount(dllName) + 1]; // the name and the zero that ends it
            Encoding.UTF8.GetBytes(dllName, needle);
            return bytes.AsSpan().IndexOf(needle) >= 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>
    /// The assemblies and native libraries the app's .deps.json lists as part of the app, checked against the
    /// folder. The host looks for each by its file name in the app's folder; one that is not there does not stop
    /// the .NET 8 host in its default setup (checked), the app fails later, when it first needs that file.
    /// Returns the half sentence for the summary line.
    /// </summary>
    /// <param name="alreadyReported">A file whose absence has been reported on its own (the app's DLL), not to be listed again.</param>
    private static string ListedFiles(string depsFile, string dir, string name, List<string> problems, string? alreadyReported)
    {
        var file = Path.GetFileName(depsFile);
        try
        {
            using var doc = HostJson(File.ReadAllBytes(depsFile));
            var rootElement = doc.RootElement;
            if (!rootElement.TryGetProperty("runtimeTarget", out var rt) || !rt.TryGetProperty("name", out var targetName) ||
                !rootElement.TryGetProperty("targets", out var targets) || !targets.TryGetProperty(targetName.GetString() ?? "", out var target))
                return $"{file} has no runtime target (not checked)";

            // A build output (not a published app) may take package files from the NuGet cache instead of the folder.
            var buildOutput = File.Exists(Path.Combine(dir, name + ".runtimeconfig.dev.json"));
            int listed = 0, missing = 0;
            var examples = new List<string>();
            foreach (var library in target.EnumerateObject())
            {
                foreach (var section in new[] { "runtime", "native" })
                {
                    if (!library.Value.TryGetProperty(section, out var assets) || assets.ValueKind != System.Text.Json.JsonValueKind.Object) continue;
                    foreach (var asset in assets.EnumerateObject())
                    {
                        var leaf = Path.GetFileName(asset.Name.Replace('/', '\\'));
                        if (leaf.Length == 0 || leaf == "_._") continue; // a placeholder for "nothing"
                        listed++;
                        if (leaf.Equals(alreadyReported, StringComparison.OrdinalIgnoreCase)) continue;
                        if (File.Exists(Path.Combine(dir, leaf)) || File.Exists(Path.Combine(dir, asset.Name.Replace('/', '\\')))) continue;
                        missing++;
                        if (examples.Count < 8) examples.Add($"{leaf} ({library.Name})");
                    }
                }
            }

            var files = listed == 1 ? "1 file" : $"{listed} files";
            if (missing == 0) return alreadyReported == null ? $"{file} lists {files}, all in the folder" : $"{file} lists {files}, the others all in the folder";
            if (buildOutput) return $"{file} lists {files}, {missing} not in the folder (a build output: those may come from the NuGet cache)";
            problems.Add($"MISSING     {missing} of the {listed} files that {file} lists {(missing == 1 ? "is" : "are")} not in the app's folder: {string.Join(", ", examples)}{(missing > examples.Count ? $" (+{missing - examples.Count} more)" : "")}\n" +
                         "            -> the .NET 8 host starts the app all the same (checked), and the app fails when it first needs one of them (FileNotFoundException,\n" +
                         "               or a silent exit). Other host versions, or a PC with extra probing paths, may refuse to start it instead (0x8000808C).");
            return $"{file} lists {files}, {missing} MISSING";
        }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            if (ex is System.Text.Json.JsonException)
                problems.Add($"BAD DEPS    {file}: {Format.Clip(ex.Message, 160)}: the .NET host cannot read it either");
            return $"{file} could not be read ({Format.Clip(ex.Message, 80)})";
        }
    }

    /// <summary>
    /// <c>deps --run</c>: start the program once with the .NET host's tracing on and report what the host decided.
    /// The trace is the host's own account (apphost, hostfxr, hostpolicy), written to a file in the workspace.
    /// </summary>
    private static async Task<int> RunWithHostTraceAsync(ToolContext ctx, ArgParser a, string path)
    {
        if (!path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return ctx.Fail($"deps --run: {path} is not a program (.exe).");
        var cwd = a.Get("cwd") is { } c ? ctx.Runtime.ResolvePath(c) : Path.GetDirectoryName(path)!;
        if (!Directory.Exists(cwd)) return ctx.Fail($"deps --run: the folder {cwd} does not exist on the target.");
        var wait = a.GetDuration("wait") ?? TimeSpan.FromSeconds(6);
        wait = TimeSpan.FromSeconds(Math.Clamp(wait.TotalSeconds, 1, 300));
        var env = ExecTools.ParseEnv(ctx, "deps --run", a);
        if (env == null) return 2;

        var trace = Path.Combine(ctx.Runtime.WorkDir, $"hosttrace-{DateTime.Now:HHmmss}-{Guid.NewGuid().ToString("N")[..6]}.log");
        env.Add(("COREHOST_TRACE", "1"));
        env.Add(("COREHOST_TRACEFILE", trace));
        env.Add(("DOTNET_DISABLE_GUI_ERRORS", "1")); // the host writes its error instead of showing a dialog nobody can answer
        Job job;
        try
        {
            job = ctx.Runtime.Jobs.StartExe(path, [.. a.Positionals.Skip(1)], cwd, a.Get("name") ?? "hosttrace", env);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            return ctx.Fail($"deps --run: cannot start {path}: {ex.Message}");
        }

        ctx.Runtime.Audit.Write($"deps --run: started {job.Command} in {cwd} with .NET host tracing (job {job.Id}, pid {job.Pid})");
        var o = ctx.Out;
        var given = a.Positionals.Skip(1).ToList();
        o.WriteLine($"{path} started with .NET host tracing, cwd={cwd}  (job {job.Id}, pid {job.Pid})" +
                    (given.Count > 0 ? "  args: " + Format.Clip(string.Join(' ', given.Select(JobManager.QuoteArgument)), 200) : ""));

        // Until the process ends, the host hands over to the runtime ("Launch host:" in its trace), or time is up.
        var sw = System.Diagnostics.Stopwatch.StartNew();
        string[] lines = [];
        var launched = false;
        while (true)
        {
            var exited = job.Process.HasExited;
            lines = ReadTrace(trace);
            launched = lines.Any(l => l.StartsWith("Launch host:", StringComparison.Ordinal));
            if (exited || launched || sw.Elapsed >= wait) break;
            await Task.Delay(200, ctx.Ct);
        }

        // A moment more: an app that dies right after the hand-over should be reported as dead, not as running.
        if (launched && !job.Process.HasExited) await Task.WhenAny(job.Exited, Task.Delay(1200, ctx.Ct));
        var ended = job.Process.HasExited;
        var took = sw.Elapsed;
        if (ended) lines = ReadTrace(trace);

        string? Version(string component) => lines.Select(l => Regex.Match(l, @"^--- Invoked " + component + @"\w* \[version: ([^ \]]+)")).FirstOrDefault(x => x.Success)?.Groups[1].Value;
        if (lines.Length == 0)
        {
            o.WriteLine(File.Exists(trace)
                ? $"host     a host trace file was started but nothing could be read from it within {Format.Duration(took)}: nothing is said about the host"
                : $"host     no host trace was written within {Format.Duration(took)}: no .NET host that writes one ran in this process (so: a native, .NET Framework or NativeAOT program, or a host older than .NET Core 3). Nothing is said about a host.");
        }
        else
        {
            var versions = new[] { ("apphost", Version("apphost")), ("hostfxr", Version("hostfxr")), ("hostpolicy", Version("hostpolicy")) }.Where(v => v.Item2 != null).Select(v => $"{v.Item1} {v.Item2}");
            o.WriteLine("host     " + string.Join(", ", versions));
            var mode = lines.Select(l => Regex.Match(l, @"^--- Executing in (.+?) mode")).FirstOrDefault(x => x.Success)?.Groups[1].Value;
            if (mode != null)
            {
                o.WriteLine("mode     " + mode switch
                {
                    "a native executable" => "app (the host runs the DLL this exe belongs to)",
                    "split/FX" => "split/FX: NOT how an app runs. The host took its own exe for the `dotnet` command, which it does when the folder has a runtime " +
                                  "of its own, no <app>.deps.json, and the working folder holds <app>.runtimeconfig.json (see `deps <exe>`)",
                    "muxer" => "muxer (the `dotnet` command: its first argument is the app or the SDK command to run)",
                    _ => mode,
                });
            }

            var kind = lines.Select(l => Regex.Match(l, @"^Executing as an? (self-contained|framework-dependent) app")).FirstOrDefault(x => x.Success)?.Groups[1].Value;
            var coreclr = lines.Select(l => Regex.Match(l, @"^CoreCLR path = '([^']+)'")).FirstOrDefault(x => x.Success)?.Groups[1].Value;
            if (kind != null || coreclr != null) o.WriteLine("app      " + string.Join(", ", new[] { kind, coreclr != null ? "runtime " + coreclr : null }.Where(x => x != null)));
        }

        var code = ended ? ProcessDetails.ExitCodeName((uint)job.Process.ExitCode) : "";
        var failed = false;
        if (launched && !ended)
        {
            o.WriteLine($"result   the host started the runtime and the app is running (job {job.Id}, pid {job.Pid}): `kill {job.Id}` closes it. What happens from here is the app's own start-up, not the host's.");
        }
        else if (launched)
        {
            o.WriteLine($"result   the host started the runtime; the app ended after {Format.Duration(took)} with exit {code}. That is the app's own doing, not the host's: `crashes`, `events`, `logs {job.Id}`.");
        }
        else if (ended)
        {
            // The trace file is shared with whatever the program starts, and only the "run an app" path writes
            // the hand-over line: its absence alone does not mean the host failed. The host's own exit codes do.
            failed = (uint)job.Process.ExitCode is >= 0x80008081 and <= 0x800080FF;
            o.WriteLine(failed
                ? $"result   the host gave up before it started the runtime: exit {code} after {Format.Duration(took)}"
                : lines.Length > 0
                    ? $"result   the program ended after {Format.Duration(took)} with exit {code}. The trace has no hand-over to the runtime for it, and the exit code is not one of the host's: " +
                      "a launcher that started the real app and left, or a program that hosts .NET in its own way"
                    : $"result   the program ended after {Format.Duration(took)} with exit {code}");
        }
        else
        {
            o.WriteLine(lines.Length > 0
                ? $"result   after {Format.Duration(took)} the trace shows no hand-over to the runtime, and the program is still running (job {job.Id}, pid {job.Pid}): " +
                  $"a host that is stuck, or a program that hosts .NET in its own way. The last lines of the trace show where it is; `kill {job.Id}` closes it"
                : $"result   the program is running (job {job.Id}, pid {job.Pid}): `kill {job.Id}` closes it");
        }

        if (ended && !launched)
        {
            // What it wrote (the host explains itself on stderr), else where the trace stops.
            await Task.Delay(300, ctx.Ct); // the last of its output
            var written = job.Read(true).Replace("\r", "").Split('\n').Where(l => l.Trim().Length > 0).ToList();
            if (written.Count > 0)
            {
                o.WriteLine("it wrote:");
                foreach (var l in written.Take(25)) o.WriteLine("  " + Format.Clip(l, 240));
                if (written.Count > 25) o.WriteLine($"  ... {written.Count - 25} more lines: `logs {job.Id} --all`");
            }
        }

        if (lines.Length > 0 && !launched)
        {
            o.WriteLine("the host trace ends with:");
            foreach (var l in lines.TakeLast(6)) o.WriteLine("  " + Format.Clip(l, 240));
        }

        if (lines.Length > 0) o.WriteLine($"host trace: {trace} ({lines.Length} lines; `read` it with --grep for more)");
        if (!ended) o.WriteLine("Host tracing stays on for that process and for what it starts.");
        SystemPrompts.Warn(ctx.Out);
        return failed ? 1 : 0;
    }

    /// <summary>The host's trace file so far (it is still being written), or nothing when there is none.</summary>
    private static string[] ReadTrace(string file)
    {
        try
        {
            using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var bytes = new byte[Math.Min(fs.Length, 32 * 1024 * 1024)];
            fs.ReadExactly(bytes);
            string text;
            try
            {
                text = new UTF8Encoding(false, true).GetString(bytes);
            }
            catch (DecoderFallbackException)
            {
                Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
                text = Encoding.GetEncoding((int)Win32.GetACP()).GetString(bytes);
            }

            return text.Replace("\r", "").Split('\n', StringSplitOptions.RemoveEmptyEntries);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return [];
        }
    }
}
