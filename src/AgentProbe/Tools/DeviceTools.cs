using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using AgentProbe.Util;
using Microsoft.Win32;

namespace AgentProbe.Tools;

/// <summary>A Plug and Play device as the configuration manager reports it (what Device Manager shows).</summary>
internal sealed class Device
{
    public string Id { get; init; } = "";

    public string Name { get; set; } = "";

    public string Class { get; set; } = "";

    public string Manufacturer { get; set; } = "";

    public uint Status { get; set; }

    public uint Problem { get; set; }

    public string Service { get; set; } = "";

    public string DriverVersion { get; set; } = "";

    public DateTime? DriverDate { get; set; }

    public string DriverProvider { get; set; } = "";

    public string DriverInf { get; set; } = "";

    /// <summary>"{class guid}\0000": the registry entry of its driver, below Control\Class.</summary>
    public string DriverKey { get; set; } = "";

    public string Location { get; set; } = "";

    public string[] LocationPaths { get; set; } = [];

    public string Parent { get; set; } = "";

    public string[] HardwareIds { get; set; } = [];

    public DateTime? Installed { get; set; }

    public DateTime? FirstInstalled { get; set; }

    public DateTime? LastArrival { get; set; }

    public DateTime? LastRemoval { get; set; }

    public uint? LinkSpeed { get; set; }

    public uint? LinkWidth { get; set; }

    public uint? MaxLinkSpeed { get; set; }

    public uint? MaxLinkWidth { get; set; }

    /// <summary>DEVPKEY_PciDevice_DeviceType: 2 an endpoint, 3 a legacy endpoint, 8 a root port, 9 and 10 switch ports...</summary>
    public uint? PciType { get; set; }

    /// <summary>False for a device Windows remembers but that is not plugged in or not found now (a "phantom").</summary>
    public bool Present { get; set; } = true;

    public bool Started => (Status & 0x8) != 0; // DN_STARTED

    public bool HasProblem => (Status & 0x400) != 0 && Problem != 0; // DN_HAS_PROBLEM
}

/// <summary>Kernel drivers and Plug and Play devices: what a broken card, a missing driver or a 2016 driver looks like.</summary>
internal static unsafe partial class DeviceTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("drivers", "System", "Kernel drivers that are running, with version, company and date (default: not from Microsoft)",
            """
            drivers [--all] [--grep REGEX]
              The kernel and file system drivers whose service is running, with the file's version, company and
              modified date, the INF date of the devices that use it, and its path. Without --all only drivers whose
              company is not Microsoft (by the version info of the file), and how many were left out.
            """, DriversAsync) { Quiet = true },
        new("devices", "System", "Plug and Play devices: problem codes, driver, PCIe link speed, when they came and went",
            """
            devices [--grep REGEX] [--class NAME] [--long] [--all] [--history] [--max N]
            devices --pcie
            devices off <name|instance id> [--for 10s]      devices on <name|instance id>
              Without options: the devices that have a problem (Device Manager's yellow mark), with its code
              explained, and how many devices are present.
              --max    lines shown (default 60; 10 with --long)
              --grep   devices whose name, instance id, hardware id, class, driver or service matches (VEN_10EE, capture)
              --long   per device also: hardware ids, location paths, parent, the PCIe link (now and the most it can
                       do), the driver's INF, when it was installed, first installed, last arrived and last removed,
                       and its events in Kernel-PnP/Configuration
              --all    every present device, one line each
              --history  also the devices Windows remembers that are NOT present now (unplugged, or not found at
                       the last start), marked "not present" with when each last arrived and was removed: what
                       was plugged in before (a monitor, a USB dongle, a capture card). With --grep or --class.
              off      what Device Manager's "Disable" does (administrator rights): for an app, nearly the device being
                       unplugged, but Windows asks programs first, and one that will not let go of the device stops
                       it. It comes back after --for, with `devices on`, at the end of the session, and with a
                       restart of the PC. Not for parts of the PC itself, a built-in disk, the network this session runs over, or (for more
                       than a minute) a keyboard, mouse or display.
              --pcie   the PCI Express tree: each root port (where a slot, a socket or a chip of the board connects;
                       with the board's own name for it, such as PC00.PEG1) with what is
                       connected below it and each link now and the most the device can do.
              A link below what the device can do is explained where it can be: a root port that shares its
              lanes with another one in use (when the widths add up to that), or a card that lowers its speed while idle. Windows does not
              report what a root port itself can give, so a narrower link with nothing sharing the lanes is
              said to be either a slot wired for less (the board's manual) or a link that trained narrower.
            """, DevicesAsync) { Quiet = true, LoudVerbs = ["on", "off"], Flags = DevicesFlags },
    ];

    // ------------------------------------------------------------------ devices

    [StructLayout(LayoutKind.Sequential)]
    private struct DevPropKey
    {
        public Guid Fmtid;
        public uint Pid;

        public DevPropKey(string guid, uint pid)
        {
            Fmtid = Guid.Parse(guid);
            Pid = pid;
        }
    }

    private const string General = "a45c254e-df1c-4efd-8020-67d146a850e0";
    private const string Node = "4340a6c5-93fa-4706-972c-7b648008a5a7";
    private const string DriverKeys = "a8b865dd-2e3d-4094-ad97-e593a70c75d6";
    private const string Dates = "83da6326-97a6-4088-9453-a1923f573b29";
    private const string Pci = "3ab22e31-8264-4b4e-9af5-a8d2d8e33e62";

    /// <summary>Every device that is present now.</summary>
    public static List<Device> Present(out string? error) => Devices(false, out error);

    /// <summary>
    /// Every device that is present now and, with <paramref name="withGone"/>, also the ones Windows remembers that
    /// are not present (<see cref="Device.Present"/> false). <paramref name="classGuid"/> ("{...}") keeps one class.
    /// </summary>
    public static List<Device> Devices(bool withGone, out string? error, string? classGuid = null)
    {
        error = null;
        var list = new List<Device>();
        var flags = (withGone ? 0u : 0x100u) | (classGuid != null ? 0x200u : 0u); // CM_GETIDLIST_FILTER_PRESENT, CM_GETIDLIST_FILTER_CLASS
        char[] buffer;
        fixed (char* filter = classGuid)
        {
            if (CM_Get_Device_ID_List_Size(out var length, filter, flags) != 0 || (length == 0 && classGuid == null))
            {
                error = "the device list could not be read";
                return list;
            }

            buffer = new char[length + 1024];
            fixed (char* b = buffer)
            {
                var cr = CM_Get_Device_ID_List(filter, b, (uint)buffer.Length, flags);
                if (cr != 0)
                {
                    error = $"the device list could not be read (CONFIGRET 0x{cr:X})";
                    return list;
                }
            }
        }

        foreach (var id in new string(buffer).Split('\0', StringSplitOptions.RemoveEmptyEntries))
        {
            uint node;
            var present = true;
            fixed (char* p = id)
            {
                if (CM_Locate_DevNode(out node, p, 0) != 0)
                {
                    // Not present: Windows still knows it, and its properties can be read as a phantom.
                    if (!withGone || CM_Locate_DevNode(out node, p, 1) != 0) continue; // CM_LOCATE_DEVNODE_PHANTOM
                    present = false;
                }
            }

            var d = new Device { Id = id, Present = present };
            if (present && CM_Get_DevNode_Status(out var status, out var problem, node, 0) == 0)
            {
                d.Status = status;
                d.Problem = problem;
            }

            d.Name = Text(node, General, 14) is { Length: > 0 } friendly ? friendly : Text(node, General, 2);
            d.Class = Text(node, General, 9);
            d.Manufacturer = Text(node, General, 13);
            d.Service = Text(node, General, 6);
            d.Location = Text(node, General, 15);
            d.LocationPaths = Strings(node, General, 37);
            d.HardwareIds = Strings(node, General, 3);
            d.Parent = Text(node, Node, 8);
            d.DriverVersion = Text(node, DriverKeys, 3);
            d.DriverDate = Time(node, DriverKeys, 2);
            d.DriverInf = Text(node, DriverKeys, 5);
            d.DriverKey = Text(node, General, 11);
            d.DriverProvider = Text(node, DriverKeys, 9);
            d.Installed = Time(node, Dates, 100);
            d.FirstInstalled = Time(node, Dates, 101);
            d.LastArrival = Time(node, Dates, 102);
            d.LastRemoval = Time(node, Dates, 103);
            d.LinkSpeed = Number(node, Pci, 9);
            d.LinkWidth = Number(node, Pci, 10);
            d.MaxLinkSpeed = Number(node, Pci, 11);
            d.MaxLinkWidth = Number(node, Pci, 12);
            d.PciType = Number(node, Pci, 1);
            list.Add(d);
        }

        return list;
    }

    private static byte[]? Property(uint node, string guid, uint pid, out uint type)
    {
        var key = new DevPropKey(guid, pid);
        uint size = 0;
        type = 0;
        var cr = CM_Get_DevNode_Property(node, &key, out type, null, ref size, 0);
        if (cr != 0x1A || size == 0) return null; // CR_BUFFER_SMALL is the answer that says how big
        var buffer = new byte[size];
        fixed (byte* b = buffer) cr = CM_Get_DevNode_Property(node, &key, out type, b, ref size, 0);
        return cr == 0 ? buffer : null;
    }

    private static string Text(uint node, string guid, uint pid)
    {
        var b = Property(node, guid, pid, out var type);
        return b == null || type != 0x12 ? "" : Encoding.Unicode.GetString(b).TrimEnd('\0'); // DEVPROP_TYPE_STRING
    }

    private static string[] Strings(uint node, string guid, uint pid)
    {
        var b = Property(node, guid, pid, out var type);
        return b == null || type != 0x2012 ? [] : Encoding.Unicode.GetString(b).Split('\0', StringSplitOptions.RemoveEmptyEntries); // DEVPROP_TYPE_STRING_LIST
    }

    private static DateTime? Time(uint node, string guid, uint pid)
    {
        var b = Property(node, guid, pid, out var type);
        return b == null || type != 0x10 || b.Length < 8 ? null : DateTime.FromFileTimeUtc(BitConverter.ToInt64(b, 0)); // DEVPROP_TYPE_FILETIME
    }

    private static uint? Number(uint node, string guid, uint pid)
    {
        var b = Property(node, guid, pid, out var type);
        return b == null || type != 7 || b.Length < 4 ? null : BitConverter.ToUInt32(b, 0); // DEVPROP_TYPE_UINT32
    }

    /// <summary>What Device Manager says for a problem code (CM_PROB_*).</summary>
    public static string ProblemText(uint code) => code switch
    {
        1 => "not configured correctly",
        3 => "the driver may be corrupted, or the system is low on memory",
        10 => "the device cannot start",
        12 => "not enough free resources for it",
        14 => "needs a restart to work",
        18 => "its drivers need to be reinstalled",
        19 => "its configuration in the registry is damaged",
        21 => "Windows is removing it",
        22 => "disabled",
        24 => "not present, not working properly, or not all its drivers are installed",
        28 => "no driver is installed for it",
        29 => "disabled by the firmware",
        31 => "Windows cannot load its drivers",
        32 => "its driver's service is disabled",
        37 => "its driver failed to initialize (DriverEntry)",
        38 => "the previous instance of its driver is still loaded",
        39 => "its driver is corrupted or missing",
        40 => "its driver's service key in the registry is damaged",
        41 => "its driver loaded but found no hardware",
        43 => "its driver reported that the device failed",
        45 => "not connected now",
        47 => "prepared for safe removal",
        48 => "its driver is blocked because it is known to cause problems",
        49 => "the system registry is too large",
        50 => "Windows cannot apply all its properties",
        51 => "waiting for another device to start",
        52 => "its driver's signature cannot be verified",
        53 => "reserved by the kernel debugger",
        54 => "it is being reset",
        _ => "problem code " + code,
    };

    private static string Gen(uint? speed) => speed switch
    {
        null => "?",
        >= 1 and <= 6 => $"Gen{speed}",
        _ => $"speed code {speed}",
    };

    /// <param name="all">The present devices, to look at the port above it; without them the link is only compared with the device's own maximum.</param>
    private static string? Link(Device d, IReadOnlyList<Device>? all = null)
    {
        if (d.LinkSpeed == null && d.LinkWidth == null) return null;
        var now = $"PCIe {Gen(d.LinkSpeed)} x{d.LinkWidth?.ToString(CultureInfo.InvariantCulture) ?? "?"}";
        if (d.MaxLinkSpeed == null && d.MaxLinkWidth == null) return now;
        var max = $"{Gen(d.MaxLinkSpeed)} x{d.MaxLinkWidth?.ToString(CultureInfo.InvariantCulture) ?? "?"}";
        var narrower = d.LinkWidth < d.MaxLinkWidth;
        var slower = d.LinkSpeed < d.MaxLinkSpeed;
        if (!narrower && !slower) return $"{now}, the most the device can do";
        var text = $"{now}, below the {max} the device can do";
        if (all == null) return text;

        // Why, as far as Windows shows it. It gives no link capability for a root port, so what the slot can give is
        // not known; another root port of the same controller in use means the controller split its lanes.
        var reasons = new List<string>();
        if (narrower)
        {
            var port = all.FirstOrDefault(x => x.Id.Equals(d.Parent, StringComparison.OrdinalIgnoreCase));
            var sharing = port is { PciType: 8 } ? Siblings(port, all).Where(s => Below(s, all).Count > 0).ToList() : [];
            var others = string.Join(", ", sharing.Select(s => $"{PciPath(s)} ({Format.Clip(Below(s, all)[0].Name, 40)} below it, x{Width(s)?.ToString(CultureInfo.InvariantCulture) ?? "?"})"));
            var unexplained = $"a slot wired or shared for x{d.LinkWidth} (the board's manual says), or a link that trained narrower (reseat the card, check a riser)";
            reasons.Add(sharing.Count > 0 && d.LinkWidth == LeftBy(d.MaxLinkWidth, sharing.Select(Width))
                ? $"its root port {PciPath(port!)} shares its controller's lanes with {others}: split between them, x{d.LinkWidth} is what is left of the x{d.MaxLinkWidth} for this device, so this is most likely normal"
                : sharing.Count > 0 && d.MaxLinkWidth < 16 // the controller may have more lanes than this device can use, and Windows does not say how many
                    ? $"its root port {PciPath(port!)} shares its controller's lanes with {others}: a split between them may be why, but how many lanes the controller has is not reported. Else {unexplained}"
                : sharing.Count > 0
                    ? $"its root port {PciPath(port!)} is on the same controller as {others}, but sharing lanes with that does not account for x{d.LinkWidth}: {unexplained}"
                    : $"Windows does not say what the slot gives{(port is { PciType: 8 } ? "; no other root port shares its lanes" : "")}: {unexplained}");

            uint? Width(Device s) => Below(s, all).Max(x => x.LinkWidth);
        }

        if (slower)
            reasons.Add(d.Class.Equals("Display", StringComparison.OrdinalIgnoreCase)
                ? $"a graphics card lowers its link speed while idle and raises it under load: {Gen(d.LinkSpeed)} at rest is normal"
                : $"the slot or the chipset may give no more than {Gen(d.LinkSpeed)}, or the link trained slower: what the port gives is not reported");
        return text + "; " + string.Join("; ", reasons);
    }

    /// <summary>
    /// The widest link a device can have when <paramref name="full"/> lanes are split with others that use so many:
    /// x16 beside an x8 or an x4 leaves x8 (links are x1, x2, x4, x8, x16). Null when it does not add up or a width is not known.
    /// </summary>
    private static uint? LeftBy(uint? full, IEnumerable<uint?> others)
    {
        uint used = 0;
        foreach (var width in others)
        {
            if (width is not > 0) return null;
            used += width.Value;
        }

        return full is { } lanes && lanes > used ? System.Numerics.BitOperations.RoundUpToPowerOf2(lanes - used + 1) / 2 : null;
    }

    /// <summary>"PCI(0100)": a PCI device's place on its bus, from its location path (bus device and function).</summary>
    private static string PciPath(Device d) => d.LocationPaths.FirstOrDefault(p => p.StartsWith("PCIROOT", StringComparison.OrdinalIgnoreCase)) is { } p ? p[(p.LastIndexOf('#') + 1)..] : d.Location;

    /// <summary>"PC00.PEG1": the firmware's (ACPI) name of a device's place, which often says the processor's lanes (PC00) from the chipset's.</summary>
    private static string AcpiPath(Device d) => d.LocationPaths.FirstOrDefault(p => p.StartsWith("ACPI(", StringComparison.OrdinalIgnoreCase)) is { } p
        ? string.Join('.', p.Split('#').Select(x => x.Replace("ACPI(", "").TrimEnd(')')).Where(x => x != "_SB_"))
        : "";

    /// <summary>The other present root ports that are functions of the same PCI device as <paramref name="port"/>: one controller, whose lanes they share.</summary>
    private static List<Device> Siblings(Device port, IReadOnlyList<Device> all)
    {
        var mine = port.LocationPaths.FirstOrDefault(p => p.StartsWith("PCIROOT", StringComparison.OrdinalIgnoreCase));
        if (mine == null || mine.Length < 6 || !mine.EndsWith(')')) return [];
        var device = mine[..^3]; // "PCIROOT(0)#PCI(01" of "PCIROOT(0)#PCI(0100)": the same device, any function
        return all.Where(x => x != port && x.Present && x.PciType == 8 && x.LocationPaths.Any(p => p.Length == mine.Length && p.StartsWith(device, StringComparison.OrdinalIgnoreCase))).ToList();
    }

    /// <summary>The PCI devices right below a device (a root port's: what is in its slot).</summary>
    private static List<Device> Below(Device parent, IReadOnlyList<Device> all) => all.Where(x => x.Present && x.Id.StartsWith(@"PCI\", StringComparison.OrdinalIgnoreCase) && x.Parent.Equals(parent.Id, StringComparison.OrdinalIgnoreCase)).ToList();

    /// <summary>`devices --pcie`: each root port, what is connected below it, and each link.</summary>
    private static void PcieTree(TextWriter o, List<Device> present)
    {
        var ports = present.Where(d => d.PciType == 8).OrderBy(PciPath, StringComparer.OrdinalIgnoreCase).ToList();
        if (ports.Count == 0)
        {
            o.WriteLine("no PCI Express root port is present (or Windows did not say which devices are root ports)");
            return;
        }

        var empty = new List<Device>();
        var used = ports.Where(p => Below(p, present).Count > 0).ToList();
        o.WriteLine($"{ports.Count} PCI Express root ports, {used.Count} with something connected. LINK is now, against the most the device can do; Windows does not report what a root port itself can give.");
        foreach (var port in ports)
        {
            var below = Below(port, present);
            if (below.Count == 0)
            {
                empty.Add(port);
                continue;
            }

            var acpi = AcpiPath(port);
            o.WriteLine($"{PciPath(port)}{(acpi.Length > 0 ? $" {acpi}" : "")}  {port.Name}");
            Tree(port, below, 1);
        }

        if (empty.Count > 0) o.WriteLine($"nothing connected below {empty.Count}: {string.Join(", ", empty.Select(p => PciPath(p) + (AcpiPath(p) is { Length: > 0 } a ? " " + a : "")))} (an empty slot or socket, or a port the board does not use)");

        void Tree(Device parent, List<Device> children, int depth)
        {
            string? above = null; // the link of the function before: the functions of one card (graphics and its audio) share it
            foreach (var c in children.OrderBy(PciPath, StringComparer.OrdinalIgnoreCase))
            {
                var link = c.PciType is 9 or 10 ? "" : Link(c, present) ?? "no link reported";
                if (link.Length > 0 && link == above) link = "the same link";
                else above = link;
                o.WriteLine($"{new string(' ', depth * 2)}{c.Name} [{c.Class}]{(c.HasProblem ? $" PROBLEM {c.Problem}" : "")}  {(c.PciType is 9 or 10 ? "(a PCIe switch port)" : link)}");
                if (depth < 6) Tree(c, Below(c, present), depth + 1);
            }
        }
    }

    private static string State(Device d) => !d.Present ? $"not present (last arrived {When(d.LastArrival)}, last removed {When(d.LastRemoval)})" : d.HasProblem ? $"PROBLEM {d.Problem}: {ProblemText(d.Problem)}" : d.Started ? "ok" : "not started";

    internal static string When(DateTime? t) => t is { } v ? v.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) : "not recorded";

    private static string Day(DateTime? t) => t is { } v ? v.ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : "?";

    /// <summary>
    /// A driver's date. The INF gives a day, not a moment; Windows keeps it as midnight UTC, so it is never moved to
    /// local time (west of UTC that was the day before).
    /// </summary>
    private static string DriverDay(DateTime? t) => t is { } v ? v.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : "?";

    private static string DriverText(Device d)
    {
        if (d.DriverVersion.Length == 0 && d.Service.Length == 0) return "no driver";
        var parts = new List<string>();
        if (d.Service.Length > 0) parts.Add(d.Service);
        if (d.DriverProvider.Length > 0) parts.Add(d.DriverProvider);
        if (d.DriverVersion.Length > 0) parts.Add(d.DriverVersion);
        if (d.DriverDate != null) parts.Add(DriverDay(d.DriverDate));
        return "driver " + string.Join(" ", parts);
    }

    private static string[] DevicesFlags => ["long", "all", "history", "pcie"];

    private static Task<int> DevicesAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, DevicesFlags);
        if (a.Positionals.Count > 0)
        {
            EventTools.Refuse(a, "that is for the list; `devices on` and `devices off` take a name or an instance id, and off takes --for.", "grep", "class", "long", "all", "history", "pcie", "max");
            var word = a.Positionals[0].ToLowerInvariant();
            return Task.FromResult(word is "on" or "off"
                ? Switch(ctx, word == "on", string.Join(' ', a.Positionals.Skip(1)), a.GetDuration("for"))
                : ctx.Fail($"devices: unknown subcommand '{a.Positionals[0]}'. To look for devices: --grep {a.Positionals[0]}."));
        }

        EventTools.Refuse(a, "that belongs to `devices off`.", "for");
        var max = EventTools.AtLeastOne(a, "max", a.Flag("long") ? 10 : 60);
        var re = EventTools.Pattern(a);
        if (a.Flag("pcie"))
        {
            EventTools.Refuse(a, "`devices --pcie` is always the whole tree; without --pcie, `devices --grep NAME --long` has the link of one device.", "grep", "class", "long", "all", "history", "max");
            var present = Devices(false, out var listError);
            if (listError != null) return Task.FromResult(ctx.Fail("devices: " + listError));
            PcieTree(ctx.Out, present);
            return Task.FromResult(0);
        }

        var history = a.Flag("history");
        if (history && !a.Has("grep") && !a.Has("class"))
            return Task.FromResult(ctx.Fail("devices --history: say which devices with --grep or --class (Windows remembers hundreds that are not present), e.g. devices --history --class Monitor"));
        var known = Devices(history, out var error);
        if (error != null) return Task.FromResult(ctx.Fail("devices: " + error));
        var devices = known.Where(d => d.Present).ToList();
        var cls = a.Get("class");
        var picked = known.Where(d => cls == null || d.Class.Equals(cls, StringComparison.OrdinalIgnoreCase))
            .Where(d => re == null || re.IsMatch(d.Name) || re.IsMatch(d.Id) || re.IsMatch(d.Class) || re.IsMatch(d.Service) || re.IsMatch(d.DriverProvider) || d.HardwareIds.Any(h => re.IsMatch(h)))
            .ToList();
        var filtered = re != null || cls != null;
        if (!filtered && !a.Flag("all")) picked = picked.Where(d => d.HasProblem).ToList();

        var o = ctx.Out;
        var problems = devices.Count(d => d.HasProblem);
        var gone = picked.Count(d => !d.Present);
        o.WriteLine($"{devices.Count} devices present, {problems} with a problem" +
                    (filtered ? $"; {picked.Count} match" + (history ? $" ({picked.Count - gone} present, {gone} not present)" : "") : !a.Flag("all") && problems > 0 ? ":" : ""));
        if (picked.Count == 0)
        {
            if (filtered) o.WriteLine(history ? "no device matches, present or remembered" : "no present device matches (a device that is unplugged or disabled in the firmware is not present; --history also searches the ones Windows remembers)");
            return Task.FromResult(0);
        }

        foreach (var d in picked.OrderBy(d => d.HasProblem ? 0 : d.Present ? 1 : 2).ThenByDescending(d => d.Present ? DateTime.MinValue : d.LastRemoval ?? d.LastArrival ?? DateTime.MinValue).ThenBy(d => d.Class, StringComparer.OrdinalIgnoreCase).ThenBy(d => d.Name, StringComparer.OrdinalIgnoreCase).Take(max))
        {
            if (a.Flag("long"))
            {
                Long(o, d, devices);
                continue;
            }

            var link = Link(d, devices);
            o.WriteLine($"{d.Name}  [{d.Class}]  {State(d)}  {DriverText(d)}" + (link != null && d.Present ? $"  {link}" : ""));
            if (filtered || d.HasProblem) o.WriteLine($"  {d.Id}" + (d.Location.Length > 0 ? $"  at {d.Location}" : ""));
        }

        if (picked.Count > max) o.WriteLine($"… {picked.Count - max} more (--max {picked.Count}, or narrow with --grep / --class)");
        return Task.FromResult(0);
    }

    private static void Long(TextWriter o, Device d, IReadOnlyList<Device> present)
    {
        o.WriteLine($"{d.Name}  [{d.Class}]  {State(d)}");
        o.WriteLine($"  id        {d.Id}");
        if (d.HardwareIds.Length > 0) o.WriteLine($"  hardware  {Format.Clip(string.Join("; ", d.HardwareIds), 300)}");
        if (d.Location.Length > 0 || d.LocationPaths.Length > 0) o.WriteLine($"  location  {d.Location}{(d.LocationPaths.Length > 0 ? $"; paths {string.Join(", ", d.LocationPaths)}" : "")}");
        if (d.Parent.Length > 0) o.WriteLine($"  parent    {d.Parent}");
        if (d.Present && Link(d, present) is { } link) o.WriteLine($"  link      {link}");
        o.WriteLine($"  driver    {(d.Service.Length > 0 ? $"service {d.Service}, " : "")}{(d.DriverProvider.Length > 0 ? d.DriverProvider + " " : "")}{(d.DriverVersion.Length > 0 ? d.DriverVersion : "no driver installed")}" +
                    (d.DriverDate != null ? $" dated {DriverDay(d.DriverDate)}" : "") + (d.DriverInf.Length > 0 ? $", {d.DriverInf}" : "") + (d.Manufacturer.Length > 0 ? $"; made by {d.Manufacturer}" : ""));
        o.WriteLine($"  dates     installed {Day(d.Installed)}, first installed {Day(d.FirstInstalled)}, last arrived {(d.LastArrival is { } la ? Format.Dated(la) : "?")}, last removed {(d.LastRemoval is { } lr ? Format.Dated(lr) : "never recorded")}");

        // Its own events: configured, started, removed, problems while starting.
        var id = d.Id.Replace("'", "");
        var events = EventTools.Query("Microsoft-Windows-Kernel-PnP/Configuration", $"*[EventData[Data[@Name='DeviceInstanceId']='{id}']]", 200, out var err);
        if (err != null)
        {
            o.WriteLine($"  pnp log   could not be read: {err}");
            return;
        }

        o.WriteLine("  pnp log   " + (events.Count == 0 ? "no events for it in Kernel-PnP/Configuration"
            : string.Join("; ", events.GroupBy(e => e.Id).OrderByDescending(g => g.Max(e => e.TimeUtc))
                .Select(g => $"#{g.Key} x{g.Count()} (last {Format.Dated(g.Max(e => e.TimeUtc))}: {Format.Clip(g.First().Message, 80)})")) + (events.Count >= 200 ? " (the newest 200 events)" : "")));
    }

    // ------------------------------------------------------------------ drivers

    private static Task<int> DriversAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "all");
        var re = EventTools.Pattern(a);
        var running = SystemTools.Services(0x0B, 1); // SERVICE_DRIVER, SERVICE_ACTIVE
        if (running.Count == 0) return Task.FromResult(ctx.Fail("drivers: the service manager listed no running driver (it could not be asked)."));
        var devices = Present(out _);
        var byService = devices.Where(d => d.Service.Length > 0).GroupBy(d => d.Service, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

        var rows = new List<(string name, string version, string modified, string company, string inf, string path, bool microsoft)>();
        foreach (var (name, display, _, _) in running)
        {
            var path = ImagePath(name);
            string version = "", company = "", modified = "?";
            if (path != null && File.Exists(path))
            {
                var vi = FileVersionInfo.GetVersionInfo(path);
                // The numbers, not the text: drivers write "10, 12, 0, 1" or "2024, 6" there.
                version = vi.FileMajorPart + vi.FileMinorPart + vi.FileBuildPart + vi.FilePrivatePart > 0
                    ? $"{vi.FileMajorPart}.{vi.FileMinorPart}.{vi.FileBuildPart}.{vi.FilePrivatePart}"
                    : vi.FileVersion?.Split(' ')[0] ?? "";
                company = vi.CompanyName?.Trim() ?? "";
                modified = File.GetLastWriteTime(path).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            }

            var inf = byService.TryGetValue(name, out var used) && used.FirstOrDefault(d => d.DriverDate != null) is { } dev ? DriverDay(dev.DriverDate) + (used.Count > 1 ? $" ({used.Count} devices)" : "") : "";
            var microsoft = company.Contains("Microsoft", StringComparison.OrdinalIgnoreCase);
            var row = (name, version.Length > 0 ? version : "-", modified, company.Length > 0 ? company : "(no version info)", inf.Length > 0 ? inf : "-", path != null && File.Exists(path) ? path : $"{path ?? "?"} (file not found)", microsoft);
            if (re != null && !re.IsMatch(name) && !re.IsMatch(display) && !re.IsMatch(company) && !re.IsMatch(path ?? "")) continue;
            rows.Add(row);
        }

        var shown = a.Flag("all") || re != null ? rows : rows.Where(r => !r.microsoft).ToList();
        var o = ctx.Out;
        o.WriteLine($"{running.Count} kernel drivers running as services" + (a.Flag("all") || re != null ? $"; {shown.Count} shown" : $"; {shown.Count} not from Microsoft (by the company in the file's version info), {rows.Count - shown.Count} from Microsoft left out (--all)"));
        if (shown.Count == 0) return Task.FromResult(0);
        var t = new Table("NAME", "VERSION", "MODIFIED", "INF DATE", "COMPANY", "PATH");
        foreach (var r in shown.OrderBy(r => r.microsoft).ThenBy(r => r.name, StringComparer.OrdinalIgnoreCase)) t.Add(r.name, r.version, r.modified, r.inf, Format.Clip(r.company, 32), r.path);
        o.Write(t.ToString());
        o.WriteLine("(MODIFIED: the file's date; INF DATE: the driver date of the devices that use it, what Device Manager shows. Drivers loaded without a service of their own are not listed.)");
        return Task.FromResult(0);
    }

    /// <summary>
    /// The files of the kernel drivers that run now (as services), plus the kernel and the window manager's drivers,
    /// which have no service entry. Files that do not exist are left out.
    /// </summary>
    internal static List<string> RunningDriverFiles()
    {
        var system = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var files = new List<string> { Path.Combine(system, "ntoskrnl.exe"), Path.Combine(system, "win32kbase.sys"), Path.Combine(system, "win32kfull.sys"), Path.Combine(system, "win32k.sys") };
        foreach (var (name, _, _, _) in SystemTools.Services(0x0B, 1))
            if (ImagePath(name) is { } path) files.Add(path);
        return files.Where(File.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>A driver service's file, as the service entry names it.</summary>
    private static string? ImagePath(string service)
    {
        using var k = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{service}");
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var raw = (k?.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string)?.Trim().Trim('"');
        if (string.IsNullOrEmpty(raw)) return Path.Combine(windows, "System32", "drivers", service + ".sys");
        raw = Environment.ExpandEnvironmentVariables(raw);
        if (raw.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) return Path.Combine(windows, raw[12..]);
        if (raw.StartsWith(@"\??\", StringComparison.Ordinal)) return raw[4..];
        if (!Path.IsPathRooted(raw)) return Path.Combine(windows, raw);
        return raw;
    }

    [LibraryImport("cfgmgr32.dll", EntryPoint = "CM_Get_Device_ID_List_SizeW")]
    private static partial uint CM_Get_Device_ID_List_Size(out uint length, char* filter, uint flags);

    [LibraryImport("cfgmgr32.dll", EntryPoint = "CM_Get_Device_ID_ListW")]
    private static partial uint CM_Get_Device_ID_List(char* filter, char* buffer, uint length, uint flags);

    [LibraryImport("cfgmgr32.dll", EntryPoint = "CM_Locate_DevNodeW")]
    private static partial uint CM_Locate_DevNode(out uint node, char* id, uint flags);

    [LibraryImport("cfgmgr32.dll")]
    private static partial uint CM_Get_DevNode_Status(out uint status, out uint problem, uint node, uint flags);

    [LibraryImport("cfgmgr32.dll", EntryPoint = "CM_Get_DevNode_PropertyW")]
    private static partial uint CM_Get_DevNode_Property(uint node, DevPropKey* key, out uint type, byte* buffer, ref uint size, uint flags);
}
