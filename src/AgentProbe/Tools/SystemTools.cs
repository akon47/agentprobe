using System.Globalization;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using AgentProbe.Native;
using AgentProbe.Util;
using Microsoft.Win32;

namespace AgentProbe.Tools;

/// <summary>The machine as a whole: what it is, how loaded it is, and a first-look health summary.</summary>
internal static partial class SystemTools
{
    /// <summary>Less than 5% or 2 GB free, whichever is more; on a small volume less than a fifth, or an empty one would be "almost full".</summary>
    private static bool AlmostFull(DriveInfo d) => d.AvailableFreeSpace < Math.Max(Math.Min(2L << 30, d.TotalSize / 5), d.TotalSize / 20);

    public static IEnumerable<Tool> Tools =>
    [
        new("triage", "System", "START HERE: one-screen health summary (load, hung windows, recent crashes and errors, low disk)",
            """
            triage [process-name]
              Answers "what is wrong with this PC right now?" in about 30 lines, so you know which tool to use next.
              With a process name it also summarizes that process.
            """, TriageAsync) { Quiet = true },
        new("sys", "System", "What this PC is: OS build, hardware, locale, displays, network, installed runtimes",
            """
            sys [--hw]
              --hw adds the parts, for a question about the hardware (a part to replace, a slot, a disk): each
              memory slot with what is in it (size, type, speed, maker, part number), each physical disk with its
              model, bus (NVMe, SATA, USB) and size and the drive letters on it. Board, BIOS and each card's VRAM
              are in `sys` itself. From the firmware's table (SMBIOS) and the disks themselves, as the board
              maker filled them in.
              The net lines give each adapter's addresses, gateway and DNS servers; a gateway or DNS server that did
              not answer within 3s (ARP for the gateway; for a server a DNS query, sent again after 1s) is marked
              (no answer), a server that answered after more than 1s (slow: 1.4s). triage asks the same way.
            """, SysAsync) { Quiet = true },
        new("mem", "System", "Memory: physical, commit, kernel pools, standby lists, biggest consumers (RAMMap-style)",
            """
            mem [--top 12]
            mem --pool [--interval 30s] [--top 15] [--grep TAG]
              Commit near its limit means allocations start failing even with free RAM. Rising nonpaged pool is a driver leak.
              Standby/modified page lists need agentprobe to run elevated on the target.
              --pool: kernel pool by tag, as poolmon shows it: bytes and outstanding allocations per four-letter tag,
              with the running driver files that contain that tag (the likely owner). With --interval: which tag
              grew. A driver that leaks is a tag that keeps growing; `drivers` then gives its version and date.
            """, MemAsync) { Quiet = true },
        new("reg", "System", "Read a registry key compactly",
            """
            reg <key> [--depth 1] [--grep REGEX]
              e.g. reg HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full
              Use --view 32 for the 32-bit (WOW6432Node) view (64 is the default).
              --grep looks through whole values, also where a long one is cut in the output.
              HKLM/SOFTWARE/MyApp works too; a / in a path written with \ belongs to a key's name (...\MIME\text/html).
            """, RegAsync) { Quiet = true },
        new("svc", "System", "Windows services: state, start type, process",
            """
            svc [filter] [--running | --stopped]
              One line per service: name, state, start type (auto, auto(delayed), manual, disabled, boot), pid and display
              name. The filter is a part of the name or the display name. It only looks: start or stop one with
              `exec` (Start-Service, Stop-Service; needs administrator rights).
            """, SvcAsync) { Quiet = true },
        new("envsnap", "System", "Machine fingerprint as key=value lines; diff two PCs, or one PC before/after",
            """
            envsnap [--dir FOLDER] [--reg KEY] [--save NAME | --diff NAME] [--grep REGEX]
              OS, locale, hardware, drivers, runtimes, environment variables, PATH, installed programs, services.
              --dir adds every file of a folder (size + version), --reg adds a registry subtree.
              --save NAME remembers the snapshot on the target; --diff NAME prints only what changed since
              (run it before and after an installer or an update of the app; give the same --dir and --reg both times).
              A saved snapshot is kept in agentprobe's memory there: it is gone after a reboot, `end`, `elevate` or an
              update of agentprobe. To compare across a reboot, write the output of `envsnap --full` to a file on the
              developer PC before and after, and compare the files. A --dir or --reg that does not exist is
              an error; with --save and --diff it is said, and counts as empty (what an installer is about to make).
              A long value is cut and ends with [sha256 ...], which differs when what was cut differs.
              To compare two PCs use: agentprobe compare <target-a> <target-b|local>
            """, EnvSnapAsync) { Quiet = true },
    ];

    // ------------------------------------------------------------------ shared facts

    public static (string product, string build, string displayVersion) OsInfo()
    {
        using var os = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        var build = os?.GetValue("CurrentBuild") as string ?? "?";
        var product = (os?.GetValue("ProductName") as string ?? "Windows").Replace("Microsoft ", "");
        if (int.TryParse(build, out var b) && b >= 22000) product = product.Replace("Windows 10", "Windows 11");
        return (product, $"{build}.{os?.GetValue("UBR")}", os?.GetValue("DisplayVersion") as string ?? "");
    }

    public static unsafe MEMORYSTATUSEX Memory()
    {
        var m = default(MEMORYSTATUSEX);
        m.dwLength = (uint)sizeof(MEMORYSTATUSEX);
        Win32.GlobalMemoryStatusEx(ref m);
        return m;
    }

    public static unsafe PERFORMANCE_INFORMATION Performance()
    {
        Win32.GetPerformanceInfo(out var pi, (uint)sizeof(PERFORMANCE_INFORMATION));
        return pi;
    }

    /// <summary>"utc+09:00" / "utc-05:00", sign included.</summary>
    private static string UtcOffset()
    {
        var offset = TimeZoneInfo.Local.GetUtcOffset(DateTime.Now);
        return $"utc{(offset < TimeSpan.Zero ? "-" : "+")}{Math.Abs(offset.Hours):00}:{Math.Abs(offset.Minutes):00}";
    }

    public static TimeSpan Uptime() => TimeSpan.FromMilliseconds(Win32.GetTickCount64());

    public static bool PendingReboot()
    {
        using var cbs = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending");
        using var wu = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired");
        using var sm = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager");
        return cbs != null || wu != null || sm?.GetValue("PendingFileRenameOperations") is string[] { Length: > 0 };
    }

    private static List<(string name, string version)> DotnetRuntimes()
    {
        var result = new List<(string, string)>();
        foreach (var root in new[] { Environment.GetEnvironmentVariable("ProgramFiles"), Environment.GetEnvironmentVariable("ProgramFiles(x86)") })
        {
            if (root == null) continue;
            var shared = Path.Combine(root, "dotnet", "shared");
            if (!Directory.Exists(shared)) continue;
            var x86 = root.Contains("(x86)", StringComparison.Ordinal) ? " x86" : "";
            foreach (var fw in Directory.GetDirectories(shared))
                foreach (var v in Directory.GetDirectories(fw))
                    result.Add((Path.GetFileName(fw).Replace("Microsoft.", "") + x86, Path.GetFileName(v)));
        }

        return result;
    }

    /// <summary>8.0.6, 8.0.11, 9.0.2 -> 8.0.11, 9.0.2 (only the newest patch of each major can be chosen by an app).</summary>
    private static IEnumerable<string> LatestPerMajor(IEnumerable<string> versions)
        => versions.Select(v => (text: v, parsed: Version.TryParse(v.Split('-')[0], out var p) ? p : new Version(0, 0)))
            .GroupBy(v => v.parsed.Major).OrderBy(g => g.Key).Select(g => g.OrderByDescending(v => v.parsed).First().text);

    private static string NetFramework()
    {
        using var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full");
        if (k?.GetValue("Release") is not int release) return "not installed";
        var name = release switch
        {
            >= 533320 => "4.8.1",
            >= 528040 => "4.8",
            >= 461808 => "4.7.2",
            >= 461308 => "4.7.1",
            >= 460798 => "4.7",
            >= 394802 => "4.6.2",
            _ => "4.x",
        };
        return $"{name} (release {release})";
    }

    private static List<string> VcRedists()
    {
        var list = new List<string>();
        foreach (var (arch, view) in new[] { ("x64", RegistryView.Registry64), ("x86", RegistryView.Registry32) })
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var k = hklm.OpenSubKey($@"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\{arch}");
            if (k?.GetValue("Installed") is 1) list.Add($"{arch} {k.GetValue("Version") as string ?? "?"}".Replace(" v", " "));
        }

        return list;
    }

    /// <summary>
    /// "VC++ 2015-2022 runtime not installed", unless its DLLs are in the system folder all the same: something other
    /// than its installer put them there (Windows itself, a driver, an app's setup), and programs do load them.
    /// </summary>
    private static string VcRedistText(List<string> installed)
    {
        if (installed.Count > 0) return string.Join("; ", installed);
        var found = new List<string>();
        foreach (var (arch, folder) in new[] { ("x64", Environment.SpecialFolder.System), ("x86", Environment.SpecialFolder.SystemX86) })
        {
            var dlls = new[] { "msvcp140.dll", "vcruntime140.dll", "vcruntime140_1.dll" }.Where(d => arch == "x64" || d != "vcruntime140_1.dll").ToList(); // the last is x64 only
            var folderPath = Environment.GetFolderPath(folder);
            var there = dlls.Where(d => File.Exists(Path.Combine(folderPath, d))).ToList();
            if (there.Count == 0) continue;
            var version = System.Diagnostics.FileVersionInfo.GetVersionInfo(Path.Combine(folderPath, there[0]));
            var missing = dlls.Except(there).ToList();
            found.Add($"{arch} {there[0]} {version.FileMajorPart}.{version.FileMinorPart}.{version.FileBuildPart}{(missing.Count > 0 ? $" but no {string.Join(", ", missing)}" : "")} in {folderPath}");
        }

        return found.Count == 0 ? "VC++ 2015-2022 runtime NOT installed"
            : $"VC++ 2015-2022 runtime not installed as a package, but its DLLs are there: {string.Join("; ", found)} (an app built with a newer one may need the package)";
    }

    /// <summary>
    /// The graphics cards that are there now. The registry also keeps the driver entry of every card that was ever
    /// in the PC, so an entry counts only when a present device uses it.
    /// </summary>
    /// <param name="unchecked">Set when the present devices could not be listed: then cards that are gone may be among them.</param>
    private static List<(string name, string driver, string date)> Gpus(out string? @unchecked)
    {
        const string displayClass = "{4d36e968-e325-11ce-bfc1-08002be10318}";
        var list = new List<(string, string, string)>();
        var present = DeviceTools.Devices(false, out var error, displayClass).Select(d => d.DriverKey).ToHashSet(StringComparer.OrdinalIgnoreCase);
        @unchecked = error;
        using var cls = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Class\" + displayClass);
        if (cls == null) return list;
        foreach (var sub in cls.GetSubKeyNames().Where(n => n.Length == 4 && n.All(char.IsDigit)))
        {
            if (error == null && !present.Contains($@"{displayClass}\{sub}")) continue;
            try
            {
                using var k = cls.OpenSubKey(sub);
                if (k?.GetValue("DriverDesc") is string desc) list.Add((desc, k.GetValue("DriverVersion") as string ?? "?", k.GetValue("DriverDate") as string ?? ""));
            }
            catch (System.Security.SecurityException)
            {
                // protected subkey
            }
        }

        return list;
    }

    /// <summary>The displays, numbered as `screenshot --display N`, each with the monitor behind it and how it is connected.</summary>
    private static List<string> Displays()
    {
        var paths = DisplayInfo.ActivePaths(out _);
        return DisplayInfo.GdiDisplays().Select(d =>
        {
            var p = paths.FirstOrDefault(x => x.GdiName.Equals(d.Name, StringComparison.OrdinalIgnoreCase));
            var hz = p is { RefreshHz: > 0 } ? $" {Math.Round(p.RefreshHz).ToString(CultureInfo.InvariantCulture)}Hz" : "";
            var monitor = p == null ? "" : p.NoMonitor ? $" (no monitor identified behind it: no EDID, {p.Connection})"
                : $" ({(p.Monitor.Length > 0 ? p.Monitor : "monitor " + p.PnpId)} via {p.Connection})";
            return $"{d.Rect.Width}x{d.Rect.Height}@{d.ScalePercent}%{hz}{(d.Primary ? " primary" : "")} at {d.Rect.Left},{d.Rect.Top}{monitor}";
        }).ToList();
    }

    /// <summary>Each adapter that is up: its addresses, gateway and DNS servers, with the ones that did not answer marked.</summary>
    private static List<string> Networks(NetReach.Report reach)
    {
        static string Mark(NetReach.Probe p) => p.Answers switch { true => p.Slow ? $"{p.Address} (slow: {p.How})" : p.Address, false => $"{p.Address} (no answer)", null => $"{p.Address} ({p.How})" };
        return reach.Adapters.Select(a => $"{a.Name}: {a.Addresses}" + (a.Gateway != null ? " gw " + Mark(a.Gateway) : "") + (a.Dns.Count > 0 ? " dns " + string.Join(",", a.Dns.Select(Mark)) : "")).ToList();
    }

    /// <summary>
    /// The network in one line for `triage`: each adapter with a gateway and whether it and the DNS servers answer, a
    /// lookup of a well-known name, and what Windows concludes. <paramref name="finding"/> is set when something is wrong.
    /// </summary>
    internal static string NetLine(NetReach.Report reach, out string? finding)
    {
        finding = null;
        if (reach.Adapters.Count == 0)
        {
            finding = "no network adapter with an IPv4 address is connected: an app that needs a server (a license check, a sign-in, an update) waits or fails";
            return "net      ! no network adapter with an IPv4 address is connected" + (reach.WindowsSays != null ? $"; Windows: {reach.WindowsSays}" : "");
        }

        static string Said(NetReach.Probe p, string what) => p.Answers switch { true => p.Slow ? $"{what} {p.Address} answers slowly ({p.How})" : $"{what} {p.Address} answers", false => $"{what} {p.Address} does NOT answer ({p.How})", null => $"{what} {p.Address} ({p.How})" };
        var routed = reach.Adapters.Where(a => a.Gateway != null).ToList();
        var parts = (routed.Count > 0 ? routed : reach.Adapters).Take(3).Select(a =>
            $"{a.Name} {a.Addresses}" + (a.Gateway != null ? ", " + Said(a.Gateway, "gw") : ", no gateway") + string.Concat(a.Dns.Select(d => ", " + Said(d, "dns")))).ToList();
        if (reach.Adapters.Count > parts.Count) parts.Add($"+{reach.Adapters.Count - parts.Count} more adapters (`sys`)");
        if (reach.Lookup != null) parts.Add(reach.Lookup);
        if (reach.WindowsSays != null) parts.Add("Windows: " + reach.WindowsSays);
        var noGateway = routed.Count == 0;
        var gatewaySilent = !noGateway && routed.All(a => a.Gateway!.Answers == false);
        var windowsOnline = reach.WindowsSays is { } w && w.StartsWith("internet", StringComparison.Ordinal);
        var bad = noGateway || gatewaySilent || reach.LookupOk == false || (reach.WindowsSays != null && !windowsOnline);

        // A finding only when Windows does not report internet access itself: a gateway that ignores ARP or a DNS
        // that does not know that one name is worth the line, not a conclusion.
        if (bad && !windowsOnline)
        {
            finding = (noGateway ? "no adapter has a default gateway: this PC reaches its local network at most"
                          : gatewaySilent ? "the default gateway does not answer"
                          : reach.LookupOk == false ? $"{NetReach.ProbeName} does not resolve"
                          : "Windows reports no internet access") +
                      " (the net line): an app that needs a server (a license check, a sign-in, an update) waits or fails, often at a dialog. `net check <host:port>` tests the app's own server";
        }

        return "net      " + (bad ? "! " : "") + string.Join("; ", parts);
    }

    private static async Task<int> SysAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "hw");
        var reach = await NetReach.CheckAsync(lookup: false, ctx.Ct);
        var code = Sys(ctx, reach);
        if (a.Flag("hw")) Hardware(ctx.Out);
        return code;
    }

    // ------------------------------------------------------------------ sys

    private static int Sys(ToolContext ctx, NetReach.Report reach)
    {
        var o = ctx.Out;
        var (product, build, display) = OsInfo();
        var m = Memory();
        using var cpu = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0");
        using var bios = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS");
        var start = BootHistory.CurrentStart();
        o.WriteLine($"host     {Environment.MachineName}  user {Environment.UserDomainName}\\{Environment.UserName}  agentprobe runs {(Environment.IsPrivilegedProcess ? "elevated (administrator)" : "as standard user")}");
        o.WriteLine($"os       {product} {display} build {build} {RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant()}  {BootHistory.UptimeText(start)}{(PendingReboot() ? "  ! reboot pending" : "")}");
        var startKind = start?.kind;
        var wake = BootHistory.WakeUpType();
        if (startKind != null || wake != null)
            o.WriteLine($"boot     {startKind ?? "kind of start not in the log"}; started by: {wake ?? "not reported"} (the firmware's SMBIOS wake-up type, for this start only)");
        o.WriteLine($"machine  {bios?.GetValue("SystemManufacturer")} {bios?.GetValue("SystemProductName")}  {Board(bios)}");
        o.WriteLine($"cpu      {(cpu?.GetValue("ProcessorNameString") as string)?.Trim()}  {Environment.ProcessorCount} logical");
        o.WriteLine($"ram      {Format.Bytes((long)m.ullTotalPhys)} total, {Format.Bytes((long)m.ullAvailPhys)} available ({m.dwMemoryLoad}% used)");
        var ci = Lang.PcCulture;
        o.WriteLine($"locale   {ci.Name}  ui {CultureInfo.CurrentUICulture.Name}  ansi cp{Win32.GetACP()} oem cp{Win32.GetOEMCP()}  tz {TimeZoneInfo.Local.Id} ({UtcOffset()})  now {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
        foreach (var d in DriveInfo.GetDrives())
        {
            try
            {
                if (!d.IsReady) continue;
                var low = d.DriveType == DriveType.Fixed && AlmostFull(d) ? "  ! low" : "";
                o.WriteLine($"disk     {d.Name} {Format.Bytes(d.AvailableFreeSpace)} free of {Format.Bytes(d.TotalSize)} {d.DriveFormat} {d.DriveType.ToString().ToLowerInvariant()}{low}");
            }
            catch (IOException)
            {
                // drive vanished
            }
        }

        var adapters = DisplayInfo.GraphicsAdapters().Values.ToList();
        var gpus = Gpus(out var gpuError);
        if (gpuError != null) o.WriteLine($"gpu      ! {gpuError}: cards that are no longer in the PC may be among these");
        foreach (var (name, driver, date) in gpus)
        {
            var vram = adapters.FirstOrDefault(x => x.name.Equals(name.Trim(), StringComparison.OrdinalIgnoreCase)).vram;
            o.WriteLine($"gpu      {name}{(vram > 0 ? $"  {Format.Bytes(vram)} VRAM" : "")}  driver {driver} ({date})");
        }
        var displays = Displays();
        var headless = DisplayInfo.HeadlessNote(DisplayInfo.PresentMonitors());
        o.WriteLine($"display  {(displays.Count == 0 ? "none" : string.Join("; ", displays))}{(DisplayInfo.RemoteSession ? "  (Remote Desktop session: the client's displays)" : "")}" +
                    (headless != null ? $"  ! {headless} (`display` says more)" : ""));
        foreach (var n in Networks(reach)) o.WriteLine($"net      {n}");
        var runtimes = DotnetRuntimes();
        o.WriteLine("dotnet   " + (runtimes.Count == 0 ? "no .NET (Core) runtime installed" : string.Join("; ", runtimes.GroupBy(r => r.name).Select(g => $"{g.Key} {string.Join(",", LatestPerMajor(g.Select(r => r.version)))}"))));
        o.WriteLine($"netfx    .NET Framework {NetFramework()}");
        var vc = VcRedists();
        o.WriteLine("vcredist " + VcRedistText(vc));
        using var fs = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\FileSystem");
        using var pol = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
        o.WriteLine($"flags    long paths {(fs?.GetValue("LongPathsEnabled") is 1 ? "on" : "off")}  UAC {(pol?.GetValue("EnableLUA") is 0 ? "OFF" : "on")}  session {(Environment.UserInteractive ? "interactive" : "non-interactive")}");
        return 0;
    }

    /// <summary>
    /// The board and the BIOS as Windows read them from the firmware: "board MPG Z890 CARBON WIFI (MS-7E17) by
    /// Micro-Star ... bios 1.A40 of 2025-03-14". The machine's model name is often only the board's code.
    /// </summary>
    private static string Board(RegistryKey? bios)
    {
        string Value(string name) => (bios?.GetValue(name) as string)?.Trim() is { Length: > 0 } v && !v.Equals("To be filled by O.E.M.", StringComparison.OrdinalIgnoreCase) && !v.Equals("Default string", StringComparison.OrdinalIgnoreCase) ? v : "";
        var product = Value("BaseBoardProduct");
        var maker = Value("BaseBoardManufacturer");
        var version = Value("BaseBoardVersion");
        var date = Value("BIOSReleaseDate");
        if (DateTime.TryParseExact(date, "MM/dd/yyyy", CultureInfo.InvariantCulture, DateTimeStyles.None, out var d)) date = d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        var board = product.Length > 0 ? $"board {product}{(version.Length > 0 ? $" {version}" : "")}{(maker.Length > 0 ? $" by {maker}" : "")}  " : "";
        return $"{board}bios {Value("BIOSVersion")}{(date.Length > 0 ? $" of {date}" : "")}";
    }

    /// <summary>`sys --hw`: the memory slots and what is in them, and the physical disks.</summary>
    private static void Hardware(TextWriter o)
    {
        var table = Native.Smbios.Read();
        var slots = table.Where(s => s.Type == 17).ToList(); // Memory Device
        if (slots.Count == 0)
        {
            o.WriteLine("memory   the firmware's table (SMBIOS) lists no memory slots");
        }
        else
        {
            // Size: 0 no module, 0xFFFF unknown, 0x7FFF the extended size in MB; bit 15 means KB instead of MB.
            static long Size(Native.Smbios.Structure s)
            {
                var w = s.Word(0x0C);
                if (w == 0) return 0;
                if (w == 0xFFFF) return -1;
                if (w == 0x7FFF && s.Data.Length >= 0x20) return (long)(s.Dword(0x1C) & 0x7FFFFFFF) << 20;
                return (w & 0x8000) != 0 ? (long)(w & 0x7FFF) << 10 : (long)w << 20;
            }

            static string Kind(byte t) => t switch
            {
                0x12 => "DDR", 0x13 => "DDR2", 0x18 => "DDR3", 0x1A => "DDR4", 0x1B => "LPDDR", 0x1C => "LPDDR2", 0x1D => "LPDDR3", 0x1E => "LPDDR4", 0x22 => "DDR5", 0x23 => "LPDDR5",
                _ => "",
            };

            // A speed of 0xFFFF means the extended field (SMBIOS 3.3) holds it.
            static int Speed(Native.Smbios.Structure s, int at, int extended) => s.Data.Length < at + 2 ? 0 : s.Word(at) == 0xFFFF && s.Data.Length >= extended + 4 ? (int)s.Dword(extended) : s.Word(at);
            var used = slots.Where(s => Size(s) != 0).ToList();
            var known = used.Where(s => Size(s) > 0).Sum(Size);
            var kinds = used.Select(s => Kind(s.Byte(0x12))).Where(k => k.Length > 0).Distinct().ToList();
            o.WriteLine($"memory   {used.Count} of {slots.Count} slots hold a module, {Format.Bytes(known)} in all{(used.Any(s => Size(s) < 0) ? " (and one of unknown size)" : "")}{(kinds.Count > 0 ? ", " + string.Join("/", kinds) : "")} (the firmware's table; Windows sees {Format.Bytes((long)Memory().ullTotalPhys)})");
            foreach (var s in slots.Take(16))
            {
                var locator = s.Text(0x10);
                var bank = s.Text(0x11);
                var place = (locator.Length > 0 ? locator : "slot") + (bank.Length > 0 && !locator.Contains(bank, StringComparison.OrdinalIgnoreCase) ? $" ({bank})" : "");
                var size = Size(s);
                if (size == 0)
                {
                    o.WriteLine($"  {place}: empty");
                    continue;
                }

                var rated = Speed(s, 0x15, 0x54);
                var runs = Speed(s, 0x20, 0x58);
                var parts = new List<string> { size > 0 ? Format.Bytes(size) : "size unknown", Kind(s.Byte(0x12)) };
                if (rated > 0) parts.Add($"{rated} MT/s{(runs > 0 && runs != rated ? $", runs at {runs}" : "")}");
                else if (runs > 0) parts.Add($"runs at {runs} MT/s");
                parts.Add(s.Text(0x17)); // the maker
                parts.Add(s.Text(0x1A)); // its part number
                o.WriteLine($"  {place}: {string.Join(' ', parts.Where(p => p.Length > 0))}");
            }

            if (slots.Count > 16) o.WriteLine($"  … {slots.Count - 16} more slots");
        }

        var disks = SensorTools.PhysicalDisks();
        if (disks.Count == 0) o.WriteLine("disk     no physical disk could be asked (\\\\.\\PhysicalDriveN)");
        foreach (var (number, model, size, volumes) in disks)
            o.WriteLine($"disk     PhysicalDrive{number} {model}{(size > 0 ? $" {Format.Bytes(size)}" : "")}{(volumes.Count > 0 ? $": {string.Join(" ", volumes)}" : "")}");
    }

    // ------------------------------------------------------------------ mem

    private static unsafe Task<int> MemAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "pool");
        if (a.Flag("pool")) return PoolAsync(ctx, a);
        EventTools.Refuse(a, "that belongs to `mem --pool`.", "interval", "grep");
        var top = EventTools.AtLeastOne(a, "top", 12);
        var o = ctx.Out;
        var m = Memory();
        Win32.GetPerformanceInfo(out var pi, (uint)sizeof(PERFORMANCE_INFORMATION));
        long page = (long)pi.PageSize;
        long commit = (long)pi.CommitTotal * page, limit = (long)pi.CommitLimit * page;
        var commitPct = limit > 0 ? 100.0 * commit / limit : 0;
        o.WriteLine($"physical  {Format.Bytes((long)m.ullTotalPhys)} total  {Format.Bytes((long)m.ullAvailPhys)} available  {m.dwMemoryLoad}% in use{(m.dwMemoryLoad >= 90 ? "  ! memory pressure" : "")}");
        o.WriteLine($"commit    {Format.Bytes(commit)} of {Format.Bytes(limit)} limit ({Format.Pct(commitPct)}%)  peak {Format.Bytes((long)pi.CommitPeak * page)}{(commitPct >= 90 ? "  ! near the commit limit: allocations will start failing" : "")}");
        o.WriteLine($"kernel    paged pool {Format.Bytes((long)pi.KernelPaged * page)}  nonpaged pool {Format.Bytes((long)pi.KernelNonpaged * page)}  file cache {Format.Bytes((long)pi.SystemCache * page)}");
        o.WriteLine($"objects   {pi.ProcessCount} processes  {pi.ThreadCount} threads  {pi.HandleCount} handles");
        var atoms = Atoms();
        o.WriteLine($"atoms     global {atoms.global} of {AtomCapacity}  user {atoms.user} of {AtomCapacity} (window classes, window messages, clipboard formats)" + AtomWarning(atoms));

        // Page lists (what RAMMap shows) need SeProfileSingleProcessPrivilege, i.e. an elevated agentprobe.
        if (Win32.EnablePrivilege("SeProfileSingleProcessPrivilege"))
        {
            var lists = stackalloc long[22];
            if (Win32.NtQuerySystemInformation(80, lists, 176, out _) >= 0)
            {
                long standby = 0;
                for (var i = 5; i < 13; i++) standby += lists[i];
                o.WriteLine($"pages     zeroed {Format.Bytes(lists[0] * page)}  free {Format.Bytes(lists[1] * page)}  standby {Format.Bytes(standby * page)}  modified {Format.Bytes((lists[2] + lists[3]) * page)}  bad {Format.Bytes(lists[4] * page)}");
            }
        }
        else
        {
            o.WriteLine("pages     (standby/modified lists need agentprobe elevated on the target)");
        }

        var all = ProcessSnapshot.Take().Where(p => p.Pid != 0).ToList();
        o.WriteLine();
        var programs = all.GroupBy(p => p.Name, StringComparer.OrdinalIgnoreCase).OrderByDescending(g => g.Sum(p => p.PrivateBytes)).ToList();
        o.WriteLine($"by program (private bytes, instances summed{(programs.Count > top ? $"; the first {top} of {programs.Count}, --top" : "")}):");
        var t = new Table("NAME", ">COUNT", ">PRIVATE", ">WORKING SET", ">HANDLES");
        foreach (var g in programs.Take(top))
            t.Add(g.Key, g.Count(), Format.Bytes(g.Sum(p => p.PrivateBytes)), Format.Bytes(g.Sum(p => p.WorkingSet)), g.Sum(p => p.Handles));
        o.Write(t.ToString());
        o.WriteLine($"all processes: private {Format.Bytes(all.Sum(p => p.PrivateBytes))}  working set {Format.Bytes(all.Sum(p => p.WorkingSet))}");
        return Task.FromResult(0);
    }

    // ------------------------------------------------------------------ atoms

    /// <summary>String atoms each table can hold (0xC000 to 0xFFFF).</summary>
    private const int AtomCapacity = 0x4000;

    /// <summary>
    /// How full the two atom tables of this desktop's window station are: the global one (GlobalAddAtom, DDE) and
    /// the user one, which holds the names of registered window classes, window messages and clipboard formats.
    /// A full table makes RegisterClass / RegisterWindowMessage fail: windows that do not open, odd "not enough
    /// storage" errors. The most frequent names (digits folded) point at the program that keeps adding them.
    /// </summary>
    internal static unsafe (int global, int user, List<(string pattern, int count)> top) Atoms()
    {
        int global = 0, user = 0;
        var patterns = new Dictionary<string, int>(StringComparer.Ordinal);
        var name = stackalloc char[256];
        for (var atom = 0xC000; atom <= 0xFFFF; atom++)
        {
            if (GlobalGetAtomNameW((ushort)atom, name, 256) > 0) global++;
            var length = GetClipboardFormatNameW((uint)atom, name, 256);
            if (length <= 0) continue;
            user++;
            var pattern = AtomDigits().Replace(new string(name, 0, length), "#");
            patterns[pattern] = patterns.GetValueOrDefault(pattern) + 1;
        }

        return (global, user, patterns.OrderByDescending(kv => kv.Value).Take(3).Select(kv => (kv.Key, kv.Value)).ToList());
    }

    /// <summary>Empty unless a table is 75% full or more; then what fails and which names fill it.</summary>
    private static string AtomWarning((int global, int user, List<(string pattern, int count)> top) atoms)
    {
        var parts = new List<string>();
        if (atoms.user >= AtomCapacity * 3 / 4) parts.Add($"the user atom table is {100 * atoms.user / AtomCapacity}% full: registering a window class, window message or clipboard format will fail. Most frequent names: " + string.Join(", ", atoms.top.Select(t => $"{t.pattern} x{t.count}")));
        if (atoms.global >= AtomCapacity * 3 / 4) parts.Add($"the global atom table is {100 * atoms.global / AtomCapacity}% full: GlobalAddAtom (DDE, some frameworks) will fail");
        return parts.Count > 0 ? "  ! " + string.Join("; ", parts) : "";
    }

    [System.Text.RegularExpressions.GeneratedRegex(@"[0-9A-Fa-f]{8,}|\d+")]
    private static partial System.Text.RegularExpressions.Regex AtomDigits();

    [LibraryImport("kernel32.dll")]
    private static unsafe partial uint GlobalGetAtomNameW(ushort atom, char* buffer, int size);

    [LibraryImport("user32.dll")]
    private static unsafe partial int GetClipboardFormatNameW(uint format, char* buffer, int size);

    private static async Task<int> PoolAsync(ToolContext ctx, ArgParser a)
    {
        var before = default(Dictionary<string, PoolTags.Tag>);
        var interval = a.GetDuration("interval");
        string? problem;
        if (interval != null)
        {
            before = PoolTags.Read(out problem);
            if (before == null) return ctx.Fail($"mem --pool: {problem}.");
            await Task.Delay(interval.Value, ctx.Ct);
        }

        var now = PoolTags.Read(out problem);
        if (now == null) return ctx.Fail($"mem --pool: {problem}.");
        var pi = Performance();
        var page = (long)pi.PageSize;
        var grep = a.Get("grep");
        long Change(PoolTags.Tag t) => before == null ? 0 : t.NonPaged + t.Paged - (before.TryGetValue(t.Name, out var b) ? b.NonPaged + b.Paged : 0);
        var rows = now.Values.Where(t => grep == null || t.Name.Contains(grep, StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(t => before != null ? Change(t) : t.NonPaged + t.Paged).ToList();
        var top = EventTools.AtLeastOne(a, "top", 15);
        var shown = rows.Take(top).ToList();

        ctx.Out.WriteLine($"kernel pool: nonpaged {Format.Bytes(now.Values.Sum(t => t.NonPaged))} and paged {Format.Bytes(now.Values.Sum(t => t.Paged))} in {now.Count} tags " +
                          $"(Windows counts nonpaged {Format.Bytes((long)pi.KernelNonpaged * page)}, paged {Format.Bytes((long)pi.KernelPaged * page)}: allocations of a page or more are counted there too)" +
                          (before != null ? $"; change over {Format.Duration(interval!.Value)} in CHANGE" : ""));
        if (shown.Count == 0)
        {
            ctx.Out.WriteLine("[no tag matches]");
            return 0;
        }

        var files = DeviceTools.RunningDriverFiles();
        var owners = PoolTags.FindInFiles(shown.Select(t => t.Name), files, TimeSpan.FromSeconds(6), out var searched);
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string Owner(string tag)
        {
            if (!PoolTags.Searchable(tag)) return "(too short a tag to search for)";
            if (!owners.TryGetValue(tag, out var list) || list.Count == 0) return searched < files.Count ? "?" : "-";
            return string.Join(" ", list.Take(3)) + (list.Count > 3 ? $" +{list.Count - 3}" : "");
        }

        var t = before != null ? new Table("TAG", ">NONPAGED", ">PAGED", ">CHANGE", ">ALLOCATIONS", ">CHANGE ", "IN DRIVER FILES") : new Table("TAG", ">NONPAGED", ">PAGED", ">ALLOCATIONS", "IN DRIVER FILES");
        foreach (var tag in shown)
        {
            var outstanding = tag.NonPagedOutstanding + tag.PagedOutstanding;
            if (before != null)
            {
                var old = before.TryGetValue(tag.Name, out var b) ? b.NonPagedOutstanding + b.PagedOutstanding : 0;
                t.Add(tag.Name, Format.Bytes(tag.NonPaged), Format.Bytes(tag.Paged), Change(tag) is var c and not 0 ? Format.SignedBytes(c) : "", outstanding, outstanding - old is var d and not 0 ? d.ToString("+0;-0") : "", Owner(tag.Name));
            }
            else
            {
                t.Add(tag.Name, Format.Bytes(tag.NonPaged), Format.Bytes(tag.Paged), outstanding, Owner(tag.Name));
            }
        }

        ctx.Out.Write(t.ToString());
        if (rows.Count > top) ctx.Out.WriteLine($"… {rows.Count - top} more tags (--top, --grep)");
        ctx.Out.WriteLine($"IN DRIVER FILES = the running drivers whose file contains the tag's four bytes: the likely owner, not proof (a common word can occur anywhere; Windows' own tags show ntoskrnl.exe). " +
                          (searched < files.Count ? $"Only {searched} of {files.Count} driver files were searched (time limit): ? = not found in those." : $"All {files.Count} running driver files were searched: - = in none of them (a driver loaded without a service, or a tag built at run time)."));
        return 0;
    }

    // ------------------------------------------------------------------ triage

    private static async Task<int> TriageAsync(ToolContext ctx, string[] args)
    {
        var o = ctx.Out;
        var (product, build, display) = OsInfo();
        var before = ProcessSnapshot.Take().ToDictionary(p => (p.Pid, p.CreateTime));
        Win32.GetSystemTimes(out var idle0, out var k0, out var u0);
        var sampling = System.Diagnostics.Stopwatch.StartNew();
        var reachTask = NetReach.CheckAsync(lookup: true, ctx.Ct); // while the CPU is sampled; asked as `sys` asks
        await Task.Delay(700, ctx.Ct);
        var procs = ProcessSnapshot.Take();
        var sampled = sampling.Elapsed; // the real interval: on a loaded PC it is longer than the delay asked for
        Win32.GetSystemTimes(out var idle1, out var k1, out var u1);
        var total = (k1 - k0) + (u1 - u0);
        var cpu = total > 0 ? 100.0 * (total - (idle1 - idle0)) / total : 0;
        var m = Memory();
        var pi = Performance();
        var commitPct = pi.CommitLimit > 0 ? 100.0 * pi.CommitTotal / pi.CommitLimit : 0;
        var findings = new List<string>();

        o.WriteLine($"{Environment.MachineName}  {product} {display} ({build})  {BootHistory.UptimeText(BootHistory.CurrentStart())}  user {Environment.UserName}{(Environment.IsPrivilegedProcess ? " (elevated)" : "")}");
        o.WriteLine($"load     cpu {Format.Pct(cpu)}% of {Environment.ProcessorCount} cores   ram {m.dwMemoryLoad}% ({Format.Bytes((long)m.ullAvailPhys)} free)   commit {Format.Pct(commitPct)}%");
        if (cpu > 85) findings.Add("CPU is saturated: `top` shows who, `threads <pid>` shows which thread");
        if (m.dwMemoryLoad >= 90) findings.Add("RAM is nearly full: `mem`");
        if (commitPct >= 90) findings.Add("commit charge near its limit (allocations will fail): `mem`");

        var capacity = sampled.Ticks * (double)Environment.ProcessorCount;
        var hot = procs.Where(p => p.Pid != 0).Select(p => (p, pct: before.TryGetValue((p.Pid, p.CreateTime), out var b) ? 100.0 * (p.CpuTime - b.CpuTime) / capacity : 0))
            .OrderByDescending(x => x.pct).Take(3).Where(x => x.pct >= 1).ToList();
        if (hot.Count > 0) o.WriteLine("cpu top  " + string.Join("  ", hot.Select(x => $"{x.p.Name}({x.p.Pid}) {Format.Pct(x.pct)}%")));
        o.WriteLine("mem top  " + string.Join("  ", procs.OrderByDescending(p => p.PrivateBytes).Take(4).Select(p => $"{p.Name}({p.Pid}) {Format.Bytes(p.PrivateBytes)}")));
        var leaky = procs.Where(p => p.Handles > 20000 && p.Pid > 4).OrderByDescending(p => p.Handles).ToList();
        if (leaky.Count > 0)
        {
            o.WriteLine("handles  " + string.Join("  ", leaky.Take(3).Select(p => $"{p.Name}({p.Pid}) {p.Handles}")) + (leaky.Count > 3 ? $"  +{leaky.Count - 3} more over 20000" : ""));
            findings.Add("very high handle counts (leak?): `handles <pid> --interval 30s` shows which type grows");
        }

        foreach (var d in DriveInfo.GetDrives())
        {
            try
            {
                if (d.IsReady && d.DriveType == DriveType.Fixed && AlmostFull(d))
                {
                    o.WriteLine($"disk     {d.Name} only {Format.Bytes(d.AvailableFreeSpace)} free of {Format.Bytes(d.TotalSize)}");
                    findings.Add($"drive {d.Name} is almost full");
                }
            }
            catch (IOException)
            {
                // ignore
            }
        }

        var hung = UiTools.EnumerateWindows().Where(w => w.Visible && w.Hung && w.Title.Length > 0).ToList();
        foreach (var w in hung.Take(5))
        {
            var name = procs.FirstOrDefault(p => p.Pid == w.Pid)?.Name ?? "?";
            o.WriteLine($"hung     {name}({w.Pid}) \"{Format.Clip(w.Title, 60)}\" is NOT RESPONDING");
        }

        if (hung.Count > 5) o.WriteLine($"hung     +{hung.Count - 5} more windows that do not respond");
        if (hung.Count > 0) findings.Add("a window is not responding: `threads <pid>` (busy vs blocked), then `dump <pid>`");

        var prompts = SystemPrompts.Find();
        foreach (var p in prompts) o.WriteLine($"prompt   a system dialog is waiting for the person at this PC: {p.Describe()}");
        var secure = SystemPrompts.SecureDesktopShowing();
        if (secure) o.WriteLine("prompt   the secure desktop is showing (a UAC prompt, the lock screen or Ctrl+Alt+Del)");
        if (prompts.Count > 0 || secure) findings.Add("a system dialog is waiting on the screen (firewall, UAC, credentials, a file picker): the person at the PC has to answer it before what caused it continues. " + SystemPrompts.Effect);
        var atoms = Atoms();
        if (AtomWarning(atoms) is { Length: > 0 } atomWarning)
        {
            o.WriteLine("atoms   " + atomWarning.TrimStart(' ', '!'));
            findings.Add("an atom table is nearly full: a program keeps registering window classes, messages or clipboard formats under new names. Find it by the names above; ending it frees its window classes (a registered message or clipboard format stays until the user logs off)");
        }

        var pendingReboot = PendingReboot();
        if (pendingReboot) o.WriteLine("reboot   a restart is pending (updates/installers)");

        // Resets, power losses and blue screens leave no application crash: they show only in the System log.
        if (BootHistory.TriageLine(out var resetFinding) is { } resets)
        {
            o.WriteLine(resets);
            if (resetFinding != null) findings.Add(resetFinding);
        }

        var crashes = EventTools.Crashes(TimeSpan.FromHours(24), 5, null, out var moreCrashes, out var crashProblem);
        if (crashes.Count > 0)
        {
            o.WriteLine($"crashes  in the last 24h (newest first{(moreCrashes ? "; only the newest 5, there are more: `crashes --since 1d`" : "")}):");
            foreach (var c in crashes) o.WriteLine("  " + c);
            findings.Add("recent crashes: `crashes` for details and dump files, `events --level error` for context");
        }

        if (!moreCrashes && EventTools.Reach(DateTime.UtcNow.AddHours(-24), ["Application"]) is { } crashReach) o.WriteLine($"crashes  {(crashes.Count > 0 ? "! " : "none seen in the last 24h; ! ")}{crashReach}");

        // A log that could not be read is an error, never "nothing found".
        if (crashProblem != null) o.WriteLine($"crashes  ? the Application log was not read to the end ({crashProblem}): there may be {(crashes.Count > 0 ? "more" : "crashes that are not listed")}");
        var errors = EventTools.ErrorSummary(TimeSpan.FromHours(1), out var cutErrors, out var unreadLogs);
        if (errors.Count > 0)
        {
            o.WriteLine($"errors   last hour by source: {string.Join(", ", errors.Take(6).Select(e => $"{e.provider} x{e.count}"))}" +
                        (errors.Count > 6 ? $", +{errors.Count - 6} more sources" : "") + (cutErrors.Length > 0 ? $" ({cutErrors})" : ""));
        }

        foreach (var log in unreadLogs) o.WriteLine($"errors   ? could not read {log}");
        if (crashProblem != null || unreadLogs.Count > 0) findings.Add("an event log could not be read (to the end): what is above about crashes and errors is incomplete");

        // Can it reach the network and the internet? An unattended app that cannot is often found waiting at a dialog.
        o.WriteLine(NetLine(await reachTask, out var netFinding));
        if (netFinding != null) findings.Insert(0, netFinding);

        if (args.Length > 0)
        {
            var matches = ProcessTools.Find(procs, args[0]);
            o.WriteLine();
            if (matches.Count == 0)
            {
                // No process to look at: the next step is to start it and read what comes back, so say where it is.
                o.WriteLine($"process  '{args[0]}' is NOT running");
                var installs = AppLocator.Find(args[0], out var searchCut);
                foreach (var i in installs)
                {
                    o.WriteLine($"  {(i.Exact ? "found " : "maybe ")} {i.Exe}  ({i.Source})" + (i.Shortcut != null
                        ? $"\n         started by {i.Shortcut}" + (string.IsNullOrEmpty(i.StartIn) ? "" : $", in {i.StartIn}")
                        : ""));
                }

                if (installs.Count > 0)
                {
                    var first = installs[0];
                    findings.Add($"'{args[0]}' is not running. " + (first.Exact ? "Start it" : $"If {Path.GetFileName(first.Exe)} above is the app (it was found by a name that only contains '{args[0]}'), start it") +
                                 " and read its exit code: " +
                                 (first.Shortcut != null ? $"`start --lnk \"{first.Shortcut}\"` (as the person at the PC does), or " : "") +
                                 $"`start --exe \"{first.Exe}\"`. If it ends at once: `deps \"{first.Exe}\"`, then `crashes` and `events`" +
                                 (searchCut != null ? $". ({searchCut})" : ""));
                }
                else
                {
                    findings.Add($"'{args[0]}' is not running, and " + (searchCut != null
                                     ? $"the search for where it is installed did not get far ({searchCut}): "
                                     : "nothing by that name was found in App Paths, the installed programs or the desktop and Start menu shortcuts: ") +
                                 "give its path to `start --exe <path>` (read the exit code) and `deps <path>`");
                }
            }

            foreach (var p in matches.OrderByDescending(p => p.PrivateBytes).Take(5))
            {
                var h = ProcessDetails.Open(p.Pid);
                var gui = h != 0 ? ProcessDetails.GuiObjects(h) : (0u, 0u);
                if (h != 0) Win32.CloseHandle(h);
                o.WriteLine($"process  {p.Name}({p.Pid}) up {(p.StartTimeUtc is { } s ? Format.Duration(DateTime.UtcNow - s) : "?")}  private {Format.Bytes(p.PrivateBytes)} (peak {Format.Bytes(p.PeakPrivateBytes)})  handles {p.Handles}  gdi {(h != 0 ? gui.Item1 : "?")}  user {(h != 0 ? gui.Item2 : "?")}  threads {p.Threads}");
            }

            if (matches.Count > 5) o.WriteLine($"process  +{matches.Count - 5} more that match '{args[0]}', with less memory: `ps {args[0]}`");

            // What is in the app's process that is not the app's: said once per set, with the processes that have it.
            foreach (var set in matches.OrderByDescending(p => p.PrivateBytes).Take(5)
                         .Select(p => (p.Pid, From: ProcessTools.ModulesFromElsewhere(p.Pid)))
                         .Where(x => x.From.Count > 0)
                         .GroupBy(x => string.Join('|', x.From.SelectMany(f => f.Names.Select(n => f.Folder + '\\' + n))), StringComparer.OrdinalIgnoreCase))
            {
                var from = set.First().From;
                var count = from.Sum(f => f.Names.Count);
                var shown = from.Take(3).Select(f => $"{f.Folder}: {string.Join(", ", f.Names.Take(4))}{(f.Names.Count > 4 ? $" +{f.Names.Count - 4} more" : "")}").ToList();
                var first = set.First().Pid;
                o.WriteLine($"foreign  {count} DLL{(count == 1 ? "" : "s")} in {string.Join(", ", set.Select(x => x.Pid))} from outside its folder, Windows and .NET: {string.Join("; ", shown)}" +
                            (from.Count > 3 ? $"; and {from.Count - 3} more folder{(from.Count == 4 ? "" : "s")}" : "") +
                            $" (another product's, or a plug-in of the app: `modules {first}`; against a copy that works: `modules {first} --diff <its pid>`)");
            }

            if (matches.Count > 0 && AppWindows(o, matches) is { } waiting) findings.Insert(0, waiting);
        }

        // The weakest lead goes last: with anything else found it is rarely the cause.
        if (pendingReboot) findings.Add("pending reboot can explain odd installer/driver behavior");
        o.WriteLine();
        o.WriteLine(findings.Count == 0 ? "no obvious system-level problem. Next: `proc <name>`, `events`, `crashes`, or start a `watch`." : "next:\n  - " + string.Join("\n  - ", findings));
        return 0;
    }

    /// <summary>
    /// `triage <app>`: the windows the app shows and what they say. A dialog that waits for an answer is the most
    /// common reason an unattended app does nothing. Returns a finding when the app shows only a dialog or small
    /// window, or its main window is disabled under a dialog.
    /// </summary>
    private static string? AppWindows(TextWriter o, List<ProcessEntry> processes)
    {
        var pids = processes.Select(p => p.Pid).ToHashSet();
        var foreground = Win32.GetForegroundWindow();
        var windows = UiTools.EnumerateWindows().Where(w => pids.Contains(w.Pid) && w.Visible && w.Rect.Width > 1 &&
                                                            ((w.Title.Length > 0 && !UiTools.Cloaked(w.Hwnd)) || UiTools.Shown(w, foreground) || UiTools.IsPopup(w))).ToList();
        var name = processes[0].Name;
        if (windows.Count == 0)
        {
            o.WriteLine($"windows  {name} shows no window");
            return null;
        }

        var (screenW, screenH) = (Win32.GetSystemMetrics(0), Win32.GetSystemMetrics(1)); // the primary display
        var read = 0;
        foreach (var w in windows.Take(5))
        {
            var state = new List<string>();
            if (w.Hwnd == foreground) state.Add("in front");
            if (w.Minimized) state.Add("minimized");
            if (w.Hung) state.Add("NOT RESPONDING");
            if (w.Disabled) state.Add("disabled: a dialog of it is open");
            if (w.CaptureAffinity != 0) state.Add("no-capture");
            o.WriteLine($"window   0x{(long)w.Hwnd:X} {(w.Title.Length > 0 ? $"\"{Format.Clip(w.Title, 60)}\"" : $"[{Format.Clip(w.Class, 50)}]")}" +
                        (w.Minimized ? "" : $" {w.Rect.Width}x{w.Rect.Height}") + (state.Count > 0 ? " (" + string.Join(", ", state) + ")" : ""));
            if (w.Hung || w.Minimized || w.Disabled || read >= 2) continue;
            read++;
            var lines = UiaTools.Brief(w.Hwnd, 6, out var more);
            if (lines == null)
            {
                o.WriteLine("           (what it says could not be read in time)");
                continue;
            }

            foreach (var line in lines) o.WriteLine("           " + Format.Clip(line, 120));
            if (more != 0) o.WriteLine($"           … {(more > 0 ? $"{more} more controls" : "more controls")}: ui 0x{(long)w.Hwnd:X}");
        }

        if (windows.Count > 5) o.WriteLine($"         … {windows.Count - 5} more windows, not listed: windows {Path.GetFileNameWithoutExtension(name)}");
        var listed = windows.Take(5).ToList();
        string Where(WindowInfo w) => listed.Contains(w) ? "above" : "not listed above";

        // Only a dialog, or the main window disabled under one: it is waiting for someone.
        var small = windows.Where(w => !w.Minimized).ToList();
        var dialog = windows.FirstOrDefault(w => w.Class == "#32770" || (Win32.GetWindow(w.Hwnd, 4) is var owner && owner != 0 && windows.Any(x => x.Hwnd == owner && x.Disabled)));
        if (dialog != null)
            return $"{name} shows a dialog (window 0x{(long)dialog.Hwnd:X}, {Where(dialog)}): it may be waiting for an answer and doing nothing else. `ui 0x{(long)dialog.Hwnd:X}` reads it, `ui click <button> --window 0x{(long)dialog.Hwnd:X}` answers it";
        if (small.Count > 0 && small.All(w => w.Rect.Width < screenW * 0.6 && w.Rect.Height < screenH * 0.6))
        {
            var w = small.OrderByDescending(x => (long)x.Rect.Width * x.Rect.Height).First();
            return $"{name} shows {(small.Count == 1 ? $"only a {w.Rect.Width}x{w.Rect.Height} window" : $"only small windows, the largest {w.Rect.Width}x{w.Rect.Height}")} (0x{(long)w.Hwnd:X}, {Where(w)}): a login, a question or a splash screen that waits for an answer stops an unattended app. `ui 0x{(long)w.Hwnd:X}` reads it";
        }

        return null;
    }

    // ------------------------------------------------------------------ reg

    /// <summary>
    /// Opens "HKLM\SOFTWARE\MyApp". Only \ separates keys, a key's name may hold a / (text/html). For people who write
    /// HKLM/SOFTWARE/MyApp, a / is read as \ when there is no key of the name as it was written.
    /// </summary>
    /// <returns>The key (null when neither is there) and its path as it was opened.</returns>
    private static (RegistryKey? key, string path) OpenKey(string spec, RegistryView view)
    {
        spec = spec.Trim('\\');
        var (key, path) = OpenExact(spec, view);
        if (key != null || !spec.Contains('/')) return (key, path);
        var (other, converted) = OpenExact(spec.Replace('/', '\\').Trim('\\'), view);
        return other != null ? (other, converted) : (null, spec);
    }

    private static (RegistryKey? key, string path) OpenExact(string spec, RegistryView view)
    {
        var i = spec.IndexOf('\\');
        var hiveName = (i < 0 ? spec : spec[..i]).ToUpperInvariant().TrimEnd(':');
        var sub = i < 0 ? "" : spec[(i + 1)..];
        var hive = hiveName switch
        {
            "HKLM" or "HKEY_LOCAL_MACHINE" => RegistryHive.LocalMachine,
            "HKCU" or "HKEY_CURRENT_USER" => RegistryHive.CurrentUser,
            "HKCR" or "HKEY_CLASSES_ROOT" => RegistryHive.ClassesRoot,
            "HKU" or "HKEY_USERS" => RegistryHive.Users,
            _ => (RegistryHive)0,
        };
        if (hive == 0) return (null, spec);
        var root = RegistryKey.OpenBaseKey(hive, view);
        return (sub.Length == 0 ? root : root.OpenSubKey(sub), spec);
    }

    /// <summary>A value as text. <paramref name="whole"/>: nothing left out, to search or compare it; else long binary data is cut.</summary>
    private static string RegValue(RegistryKey key, string name, bool whole)
    {
        if (key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is { } v) return RegValue(v, whole);

        // .NET reads only the usual types and gives nothing for the others: not the same as an empty value.
        var (type, data) = RawValue(key, name);
        var kind = type switch { 6 => "REG_LINK", 8 => "REG_RESOURCE_LIST", 9 => "REG_FULL_RESOURCE_DESCRIPTOR", 10 => "REG_RESOURCE_REQUIREMENTS_LIST", _ => $"type {type}" };
        return data == null ? "(could not be read)" : data.Length == 0 ? $"({kind}, empty)" : $"({kind}) {RegValue(data, whole)}";
    }

    private static unsafe (uint type, byte[]? data) RawValue(RegistryKey key, string name)
    {
        uint size = 0;
        if (RegQueryValueExW(key.Handle.DangerousGetHandle(), name, 0, out var type, null, ref size) != 0) return (type, null);
        var data = new byte[size];
        fixed (byte* p = data)
            if (size > 0 && RegQueryValueExW(key.Handle.DangerousGetHandle(), name, 0, out type, p, ref size) != 0) return (type, null);
        return (type, data[..(int)Math.Min(size, (uint)data.Length)]);
    }

    [System.Runtime.InteropServices.LibraryImport("advapi32.dll", StringMarshalling = System.Runtime.InteropServices.StringMarshalling.Utf16)]
    private static unsafe partial int RegQueryValueExW(nint key, string name, nint reserved, out uint type, byte* data, ref uint size);

    private static string RegValue(object v, bool whole) => v switch
    {
        string[] arr => string.Join(" | ", arr),
        byte[] b => whole || b.Length <= 32 ? Convert.ToHexString(b) : $"{Convert.ToHexString(b, 0, 32)}… ({b.Length} bytes)",
        int i => $"{(uint)i} (0x{(uint)i:X})", // REG_DWORD is unsigned
        long l => $"{(ulong)l} (0x{(ulong)l:X})", // and so is REG_QWORD
        _ => Convert.ToString(v, CultureInfo.InvariantCulture) ?? "",
    };

    private static Task<int> RegAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args);
        if (a.Positionals.Count == 0) return Task.FromResult(ctx.Fail("reg: which key? e.g. reg HKCU\\Software\\MyApp"));
        var view = a.Get("view") switch
        {
            null or "64" => RegistryView.Registry64,
            "32" => RegistryView.Registry32,
            var other => throw new UsageException($"--view wants 32 or 64; '{other}' is not one. Nothing was done."),
        };
        var re = EventTools.Pattern(a); // a pattern that cannot be read is refused, not answered with nothing
        var (key, path) = OpenKey(string.Join(' ', a.Positionals), view);
        if (key == null) return Task.FromResult(ctx.Fail($"reg: {path} does not exist (or the hive name is unknown){(path.Contains('/') ? "; tried with / as a part of a key's name and as a separator" : "")}."));
        using var opened = key;
        var lines = new RegLines(re);
        DumpKey(key, path, a.GetInt("depth", 1), lines, 0);
        ctx.Out.Write(lines.Text.Length > 0 ? lines.Text.ToString() : $"no match in {lines.Count} lines (--depth goes further down)\n");
        return Task.FromResult(0);
    }

    /// <summary>The lines of `reg`. --grep looks at each as it is in the registry, not as it was cut for the output.</summary>
    private sealed class RegLines(System.Text.RegularExpressions.Regex? re)
    {
        public StringBuilder Text { get; } = new();

        public int Count { get; private set; }

        public void Add(string start, string shown, string whole, int most)
        {
            Count++;
            var line = start + Format.Clip(shown, most);
            if (re != null && !re.IsMatch(line))
            {
                whole = start + Format.Clip(whole, int.MaxValue); // on one line, as it is printed
                if (re.Match(whole) is not { Success: true } m) return;
                var from = Math.Max(0, m.Index - 20);
                line += $" [matches further on: …{whole.Substring(from, Math.Min(whole.Length - from, Math.Min(m.Length, 100) + 40))}…]";
            }

            Text.Append(line).Append('\n');
        }

        public void Add(string line) => Add(line, "", "", 0);
    }

    private static void DumpKey(RegistryKey key, string path, int depth, RegLines lines, int level)
    {
        var pad = new string(' ', level * 2);
        lines.Add($"{pad}[{(level == 0 ? path : path[(path.LastIndexOf('\\') + 1)..])}]");
        foreach (var name in key.GetValueNames().OrderBy(n => n, StringComparer.OrdinalIgnoreCase))
            lines.Add($"{pad}  {(name.Length == 0 ? "(default)" : name)} = ", RegValue(key, name, whole: false), RegValue(key, name, whole: true), 400);
        var subs = key.GetSubKeyNames();
        if (depth <= 0)
        {
            if (subs.Length > 0) lines.Add($"{pad}  ({subs.Length} subkeys: ", Format.Clip(string.Join(", ", subs), 300) + ")", string.Join(", ", subs) + ")", int.MaxValue);
            return;
        }

        foreach (var s in subs.OrderBy(n => n, StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                using var sub = key.OpenSubKey(s);
                if (sub != null) DumpKey(sub, path + "\\" + s, depth - 1, lines, level + 1);
            }
            catch (System.Security.SecurityException)
            {
                lines.Add($"{pad}  [{s}] (access denied)");
            }
        }
    }

    // ------------------------------------------------------------------ svc

    /// <param name="type">SERVICE_WIN32 (0x30) by default; SERVICE_DRIVER (0x0B) for kernel and file system drivers.</param>
    /// <param name="state">1 running, 2 stopped, 3 both.</param>
    internal static unsafe List<(string name, string display, uint state, uint pid)> Services(uint type = 0x30, uint state = 3)
    {
        var list = new List<(string, string, uint, uint)>();
        var scm = Win32.OpenSCManager(null, null, 0x0004); // ENUMERATE_SERVICE
        if (scm == 0) return list;
        try
        {
            uint resume = 0;
            Win32.EnumServicesStatusEx(scm, 0, type, state, null, 0, out var needed, out _, ref resume, null);
            var buffer = new byte[needed + 4096];
            fixed (byte* b = buffer)
            {
                if (!Win32.EnumServicesStatusEx(scm, 0, type, state, b, (uint)buffer.Length, out _, out var count, ref resume, null)) return list;
                for (var i = 0; i < count; i++)
                {
                    var e = b + (i * 56); // ENUM_SERVICE_STATUS_PROCESSW on x64
                    list.Add((new string(*(char**)e), new string(*(char**)(e + 8)), *(uint*)(e + 20), *(uint*)(e + 44)));
                }
            }
        }
        finally
        {
            Win32.CloseServiceHandle(scm);
        }

        return list;
    }

    private static string StartType(string service)
    {
        using var k = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{service}");
        return (k?.GetValue("Start") as int?) switch
        {
            2 => k!.GetValue("DelayedAutostart") is 1 ? "auto(delayed)" : "auto",
            3 => "manual",
            4 => "disabled",
            0 or 1 => "boot",
            _ => "?",
        };
    }

    private static string ServiceState(uint s) => s switch
    {
        1 => "stopped",
        2 => "starting",
        3 => "stopping",
        4 => "running",
        7 => "paused",
        _ => "pending",
    };

    private static Task<int> SvcAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "running", "stopped");
        if (a.Flag("running")) EventTools.Refuse(a, "no service is running and stopped at once; without either all are listed.", "stopped");
        var t =new Table("SERVICE", "STATE", "START", ">PID", "DISPLAY NAME");
        var total = 0;
        foreach (var (name, display, state, pid) in Services().OrderBy(s => s.name, StringComparer.OrdinalIgnoreCase))
        {
            total++;
            if (a.Flag("running") && state != 4) continue;
            if (a.Flag("stopped") && state != 1) continue;
            if (a.Positionals.Count > 0 && !name.Contains(a.Positionals[0], StringComparison.OrdinalIgnoreCase) && !display.Contains(a.Positionals[0], StringComparison.OrdinalIgnoreCase)) continue;
            t.Add(name, ServiceState(state), StartType(name), pid == 0 ? "" : pid.ToString(), Format.Clip(display, 60));
        }

        if (total == 0) return Task.FromResult(ctx.Fail("svc: the service manager listed no service (it could not be asked)."));
        ctx.Out.WriteLine($"{t.Count} of {total} services");
        ctx.Out.Write(t.ToString());
        return Task.FromResult(0);
    }

    // ------------------------------------------------------------------ envsnap

    private static readonly Dictionary<string, SortedDictionary<string, string>> Saved = new(StringComparer.OrdinalIgnoreCase);

    private const int MostFiles = 20000;
    private const int MostFacts = 60000;
    private const int MostRegDepth = 8;

    /// <param name="missing">The folder or key that does not exist, one sentence each.</param>
    /// <param name="cut">What was left out of the snapshot, one phrase each.</param>
    private static SortedDictionary<string, string> Snapshot(string? dir, string? regKey, out List<string> missing, out List<string> cut)
    {
        missing = [];
        cut = [];
        var s = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var (product, build, display) = OsInfo();
        s["os/product"] = $"{product} {display}";
        s["os/build"] = build;
        s["os/arch"] = RuntimeInformation.OSArchitecture.ToString();
        s["locale/culture"] = Lang.PcCulture.Name;
        s["locale/ui"] = CultureInfo.CurrentUICulture.Name;
        s["locale/codepages"] = $"ansi {Win32.GetACP()} oem {Win32.GetOEMCP()}";
        s["locale/timezone"] = TimeZoneInfo.Local.Id;
        using (var cpu = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0"))
            s["hw/cpu"] = $"{(cpu?.GetValue("ProcessorNameString") as string)?.Trim()} x{Environment.ProcessorCount}";
        s["hw/ram"] = Format.Bytes((long)Memory().ullTotalPhys);
        var gi = 0;
        foreach (var (name, driver, date) in Gpus(out _)) s[$"hw/gpu{gi++}"] = $"{name} driver {driver} ({date})";
        var di = 0;
        foreach (var d in Displays()) s[$"display/{di++}"] = d;
        foreach (var g in DotnetRuntimes().GroupBy(r => r.name)) s[$"dotnet/{g.Key}"] = string.Join(",", g.Select(r => r.version));
        s["dotnet/framework"] = NetFramework();
        s["vcredist"] = VcRedistText(VcRedists());
        s["flags/pending-reboot"] = PendingReboot() ? "yes" : "no";
        s["flags/elevated"] = Environment.IsPrivilegedProcess ? "yes" : "no";
        using (var fs = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\FileSystem"))
            s["flags/long-paths"] = fs?.GetValue("LongPathsEnabled") is 1 ? "on" : "off";

        foreach (var (scope, target) in new[] { ("machine", EnvironmentVariableTarget.Machine), ("user", EnvironmentVariableTarget.User) })
        {
            foreach (System.Collections.DictionaryEntry e in Environment.GetEnvironmentVariables(target))
            {
                var name = (string)e.Key;
                var value = (string?)e.Value ?? "";
                if (name.Equals("PATH", StringComparison.OrdinalIgnoreCase))
                {
                    var n = 0;
                    foreach (var part in value.Split(';', StringSplitOptions.RemoveEmptyEntries)) s[$"path/{scope}/{n++:00}"] = part;
                }
                else
                {
                    s[$"env/{scope}/{name}"] = Kept(value, value, 300);
                }
            }
        }

        foreach (var (hive, view, tag) in new[] { (RegistryHive.LocalMachine, RegistryView.Registry64, ""), (RegistryHive.LocalMachine, RegistryView.Registry32, " (x86)"), (RegistryHive.CurrentUser, RegistryView.Default, " (user)") })
        {
            using var root = RegistryKey.OpenBaseKey(hive, view);
            using var uninstall = root.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
            if (uninstall == null) continue;
            foreach (var sub in uninstall.GetSubKeyNames())
            {
                using var k = uninstall.OpenSubKey(sub);
                if (k?.GetValue("DisplayName") is not string name || k.GetValue("SystemComponent") is 1) continue;
                var program = $"program/{name}{tag}";
                var version = k.GetValue("DisplayVersion") as string ?? "?";
                s[program] = s.TryGetValue(program, out var others) ? string.Join(", ", others.Split(", ").Append(version).Order(StringComparer.Ordinal)) : version; // two of one name are both there
            }
        }

        foreach (var (name, _, state, _) in Services()) s[$"service/{name}"] = $"{ServiceState(state)}, {StartType(name)}";
        foreach (var (hive, tag) in new[] { (Registry.LocalMachine, "machine"), (Registry.CurrentUser, "user") })
        {
            using var run = hive.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run");
            if (run == null) continue;
            foreach (var v in run.GetValueNames()) s[$"autorun/{tag}/{v}"] = Fact(run, v, 200);
        }

        if (dir != null && !Directory.Exists(dir)) missing.Add(File.Exists(dir) ? $"--dir {dir} is a file, not a folder" : $"--dir {dir} does not exist on the target");
        else if (dir != null)
        {
            var files = 0;
            foreach (var f in Directory.EnumerateFiles(dir, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = 0 })) // hidden ones too
            {
                if (++files > MostFiles)
                {
                    cut.Add($"only the first {MostFiles} files of {dir}");
                    break;
                }

                var fi = new FileInfo(f);
                var version = "";
                if (fi.Extension.ToLowerInvariant() is ".dll" or ".exe" or ".sys" or ".ocx")
                {
                    try
                    {
                        version = " v" + FileVersions.Of(f);
                    }
                    catch (FileNotFoundException)
                    {
                        // raced with deletion
                    }
                }

                s[$"file/{Path.GetRelativePath(dir, f)}"] = $"{fi.Length} bytes{version}";
            }
        }

        if (regKey != null)
        {
            var (key, path) = OpenKey(regKey, RegistryView.Registry64);
            if (key == null)
            {
                missing.Add($"--reg {path} does not exist on the target (or the hive name is unknown)");
            }
            else
            {
                int deeper = 0, denied = 0;
                using (key) SnapKey(key, "reg/" + path, s, 0, ref deeper, ref denied);
                if (s.Count > MostFacts) cut.Add($"the registry only up to {MostFacts} facts in all");
                else if (deeper > 0) cut.Add($"no registry keys more than {MostRegDepth} levels down ({deeper} left out, with what is below them)");
                if (denied > 0) cut.Add($"{denied} registry keys could not be read (access denied)");
            }
        }

        return s;
    }

    private const string CutMark = " [sha256 ";

    /// <summary>A value of a snapshot: whole, or cut with a hash of all of it, so that two that differ only in what was cut are not the same.</summary>
    private static string Kept(string shown, string whole, int most)
    {
        var clipped = Format.Clip(shown, most);
        return clipped == whole ? whole : clipped + CutMark + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(whole)), 0, 6) + "]";
    }

    /// <summary>A registry value as it is stored: %NAME% is not filled in, and a type that would be filled in is said.</summary>
    private static string Fact(RegistryKey key, string name, int most)
        => Kept(RegValue(key, name, whole: false), RegValue(key, name, whole: true), most) + (key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string && key.GetValueKind(name) == RegistryValueKind.ExpandString ? " (REG_EXPAND_SZ)" : "");

    /// <summary>What --grep did not find, or could not look at, in a snapshot's lines: null when there is nothing to say.</summary>
    private static string? NotFound(string text, string found, string? grep)
    {
        if (grep == null) return null;
        static List<string> Lines(string t) => t.Split('\n', StringSplitOptions.RemoveEmptyEntries).ToList();
        var all = Lines(text);
        var cut = all.Count(l => l.Contains(CutMark, StringComparison.Ordinal)) - Lines(found).Count(l => l.Contains(CutMark, StringComparison.Ordinal));
        var unseen = cut > 0 ? $"{cut} long value{(cut == 1 ? " was" : "s were")} searched only as far as a snapshot keeps them" : "";
        return found.Length == 0 ? $"--grep: no match in {all.Count} lines{(cut > 0 ? "; " + unseen : "")}" : cut > 0 ? $"--grep: {unseen}" : null;
    }

    private static void SnapKey(RegistryKey key, string path, SortedDictionary<string, string> s, int depth, ref int deeper, ref int denied)
    {
        if (depth > MostRegDepth) deeper++;
        if (depth > MostRegDepth || s.Count > MostFacts) return;
        foreach (var name in key.GetValueNames()) s[$"{path}\\{(name.Length == 0 ? "(default)" : name)}"] = Fact(key, name, 300);
        foreach (var sub in key.GetSubKeyNames())
        {
            try
            {
                using var k = key.OpenSubKey(sub);
                if (k != null) SnapKey(k, path + "\\" + sub, s, depth + 1, ref deeper, ref denied);
            }
            catch (System.Security.SecurityException)
            {
                denied++;
            }
        }
    }

    /// <summary>Lines describing how <paramref name="b"/> differs from <paramref name="a"/>.</summary>
    public static List<string> Diff(IDictionary<string, string> a, IDictionary<string, string> b, string nameA, string nameB)
    {
        var lines = new List<string>();
        foreach (var key in a.Keys.Union(b.Keys, StringComparer.OrdinalIgnoreCase).OrderBy(k => k, StringComparer.OrdinalIgnoreCase))
        {
            var hasA = a.TryGetValue(key, out var va);
            var hasB = b.TryGetValue(key, out var vb);
            if (hasA && hasB && va == vb) continue;
            if (hasA && hasB) lines.Add($"~ {key}: {nameA}={va} | {nameB}={vb}");
            else if (hasA) lines.Add($"- {key}: only {nameA} ({va})");
            else lines.Add($"+ {key}: only {nameB} ({vb})");
        }

        return lines;
    }

    private static Task<int> EnvSnapAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args);
        var dir = a.Get("dir") is { } d ? ctx.Runtime.ResolvePath(d) : null;
        if (a.Has("save")) EventTools.Refuse(a, "--save keeps the whole snapshot; look at it with --diff.", "diff", "grep");
        foreach (var option in new[] { "save", "diff" })
            if (a.Has(option) && string.IsNullOrWhiteSpace(a.Get(option))) return Task.FromResult(ctx.Fail($"envsnap --{option}: under which name? Nothing was done."));
        _ = EventTools.Pattern(a);
        var snap = Snapshot(dir, a.Get("reg"), out var missing, out var cut);
        var left = cut.Count > 0 ? $"; ! incomplete: {string.Join(", ", cut)}" : "";
        if (missing.Count > 0)
        {
            // Before an installer ran or after an uninstaller there is no folder: right for --save and --diff, when it is said.
            // `compare` (--allow-missing) gets it as a fact: what only one of the PCs lacks is a difference like any other.
            if (a.Flag("allow-missing")) foreach (var m in missing) snap["missing/" + m] = "yes";
            else if (!a.Has("save") && !a.Has("diff")) return Task.FromResult(ctx.Fail($"envsnap: {string.Join("; ", missing)}. No snapshot was made."));
            else ctx.Out.WriteLine($"! {string.Join("; ", missing)}: it counts as empty in this snapshot");
        }

        if (a.Get("save") is { } saveName)
        {
            lock (Saved) Saved[saveName] = snap;
            ctx.Out.WriteLine($"saved snapshot '{saveName}' ({snap.Count} facts{left}). Later: envsnap --diff {saveName}{(dir != null ? $" --dir \"{dir}\"" : "")}{(a.Get("reg") is { } r ? $" --reg \"{r}\"" : "")}");
            return Task.FromResult(0);
        }

        if (a.Get("diff") is { } diffName)
        {
            SortedDictionary<string, string>? old;
            lock (Saved) Saved.TryGetValue(diffName, out old);
            if (old == null) return Task.FromResult(ctx.Fail($"envsnap: no saved snapshot '{diffName}' (snapshots do not survive a reboot of the target)."));
            var lines = Diff(old, snap, "before", "now");
            ctx.Out.WriteLine(lines.Count == 0 ? $"no differences{left}" : $"{lines.Count} differences since '{diffName}'{left}:");
            var changed = string.Join('\n', lines) + (lines.Count > 0 ? "\n" : "");
            var matching = TextFilter.Apply(changed, a.Get("grep"), null, null, ctx.Err);
            ctx.Out.Write(matching);
            if (lines.Count > 0 && NotFound(changed, matching, a.Get("grep")) is { } not) ctx.Out.WriteLine(not);
            return Task.FromResult(0);
        }

        var sb = new StringBuilder();
        if (cut.Count > 0) ctx.Err.WriteLine($"! this snapshot is incomplete: {string.Join(", ", cut)}"); // not on stdout, which holds facts only (`compare` reads them)

        // For `compare`: a name can hold a = (a file, a registry value), so there a tab ends it, and the first line says so.
        var tabs = a.Has("tabs");
        if (tabs) sb.Append("#tabs\n");
        foreach (var (k, v) in snap) sb.Append(tabs ? k.Replace('\t', ' ') : k).Append(tabs ? '\t' : '=').Append(v).Append('\n');
        var facts = TextFilter.Apply(sb.ToString(), a.Get("grep"), null, null, ctx.Err);
        ctx.Out.Write(facts);
        if (!tabs && NotFound(sb.ToString(), facts, a.Get("grep")) is { } missed) ctx.Err.WriteLine(missed); // not a fact: not on stdout
        return Task.FromResult(0);
    }
}
