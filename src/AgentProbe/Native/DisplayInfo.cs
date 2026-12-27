using System.Diagnostics;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace AgentProbe.Native;

#pragma warning disable SA1300, SA1310, IDE1006 // Win32 names

/// <summary>One display of the desktop as GDI numbers it (\\.\DISPLAY1), in the order `screenshot --display N` uses.</summary>
internal sealed record GdiDisplay(int Number, string Name, RECT Rect, bool Primary, int ScalePercent);

/// <summary>
/// What drives one display, from the active paths of QueryDisplayConfig: the monitor behind it (its EDID name, or
/// none), how it is connected, and its refresh rate and HDR state.
/// </summary>
internal sealed record DisplayPath(string GdiName, string Monitor, bool NameFromEdid, string PnpId, string MonitorDevice, int OutputTechnology, double RefreshHz, string Hdr, long Adapter = 0, uint SourceId = 0)
{
    /// <summary>True when nothing identifies a monitor behind this output: no EDID and no monitor device.</summary>
    public bool NoMonitor => MonitorDevice.Length == 0 && PnpId.Length == 0 && !NameFromEdid;

    public string Connection => DisplayInfo.ConnectionName(OutputTechnology);
}

/// <summary>
/// Displays and monitors: which displays the desktop has, which monitor (if any) is behind each, whether the PC is
/// headless (no monitor at all), and whether a screen capture through desktop duplication gets frames.
/// </summary>
internal static unsafe partial class DisplayInfo
{
    private const string MonitorClass = "{4d36e96e-e325-11ce-bfc1-08002be10318}";

    // ------------------------------------------------------------------ GDI displays

    public static List<GdiDisplay> GdiDisplays()
    {
        var list = new List<(string name, RECT rect, bool primary, int scale)>();
        var handle = GCHandle.Alloc(list);
        Win32.EnumDisplayMonitors(0, 0, &GdiProc, GCHandle.ToIntPtr(handle));
        handle.Free();
        return list.OrderByDescending(m => m.primary).ThenBy(m => m.rect.Left)
            .Select((m, i) => new GdiDisplay(i + 1, m.name, m.rect, m.primary, m.scale)).ToList();
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int GdiProc(nint monitor, nint hdc, RECT* rect, nint data)
    {
        var list = (List<(string, RECT, bool, int)>)GCHandle.FromIntPtr(data).Target!;
        var info = default(MONITORINFOEX);
        info.cbSize = (uint)sizeof(MONITORINFOEX);
        var ok = Win32.GetMonitorInfo(monitor, &info);
        var scale = Win32.GetDpiForMonitor(monitor, 0, out var dpi, out _) == 0 ? (int)(dpi * 100 / 96) : 100;
        list.Add((ok ? new string(info.szDevice) : "?", *rect, ok && (info.dwFlags & 1) != 0, scale));
        return 1;
    }

    // ------------------------------------------------------------------ active paths (QueryDisplayConfig)

    /// <summary>The active display paths, or an empty list and <paramref name="error"/> when Windows would not say.</summary>
    public static List<DisplayPath> ActivePaths(out string? error)
    {
        error = null;
        var result = new List<DisplayPath>();
        const uint QDC_ONLY_ACTIVE_PATHS = 2;
        int rc = 0;
        byte[] paths = [], modes = [];
        uint pathCount = 0, modeCount = 0;
        for (var attempt = 0; attempt < 3; attempt++)
        {
            rc = GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, out pathCount, out modeCount);
            if (rc != 0) break;
            paths = new byte[Math.Max(1, pathCount) * PathSize];
            modes = new byte[Math.Max(1, modeCount) * 64];
            fixed (byte* p = paths)
            fixed (byte* m = modes)
            {
                rc = QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, ref pathCount, p, ref modeCount, m, 0);
            }

            if (rc != 122) break; // ERROR_INSUFFICIENT_BUFFER: the configuration changed in between; ask again
        }

        if (rc != 0)
        {
            error = $"QueryDisplayConfig failed (error {rc})";
            return result;
        }

        var source = stackalloc byte[84];
        var target = stackalloc byte[420];
        var color = stackalloc byte[32];
        for (var i = 0; i < pathCount; i++)
        {
            fixed (byte* p = &paths[i * PathSize])
            {
                var sourceAdapter = *(long*)p;
                var sourceId = *(uint*)(p + 8);
                var targetAdapter = *(long*)(p + 20);
                var targetId = *(uint*)(p + 28);
                var tech = *(int*)(p + 36);
                var num = *(uint*)(p + 48);
                var den = *(uint*)(p + 52);

                // \\.\DISPLAY1: the name GDI (and EnumDisplayMonitors) gives the same display.
                Header(source, 1, 84, sourceAdapter, sourceId);
                var gdi = DisplayConfigGetDeviceInfo(source) == 0 ? new string((char*)(source + 20)) : "";

                Header(target, 2, 420, targetAdapter, targetId);
                string name = "", device = "";
                var fromEdid = false;
                if (DisplayConfigGetDeviceInfo(target) == 0)
                {
                    var flags = *(uint*)(target + 20);
                    fromEdid = (flags & 1) != 0;
                    tech = *(int*)(target + 24);
                    name = new string((char*)(target + 36)).Trim();
                    device = new string((char*)(target + 164)).Trim();
                }

                Header(color, 9, 32, targetAdapter, targetId);
                var hdr = "";
                if (DisplayConfigGetDeviceInfo(color) == 0)
                {
                    var value = *(uint*)(color + 20);
                    // "Advanced color" is also on for Windows' automatic color management of an SDR picture (4: wide color enforced).
                    hdr = (value & 6) == 6 ? "HDR off (automatic color management is on)" : (value & 2) != 0 ? "HDR on" : (value & 1) != 0 ? "HDR off (the display can do it)" : "no HDR";
                }

                result.Add(new DisplayPath(gdi, name, fromEdid, PnpIdOf(device), device, tech, den == 0 ? 0 : (double)num / den, hdr, sourceAdapter, sourceId));
            }
        }

        return result;
    }

    private const int PathSize = 72; // DISPLAYCONFIG_PATH_INFO on x64

    private static void Header(byte* b, int type, int size, long adapter, uint id)
    {
        new Span<byte>(b, size).Clear();
        *(int*)b = type;
        *(int*)(b + 4) = size;
        *(long*)(b + 8) = adapter;
        *(uint*)(b + 16) = id;
    }

    /// <summary>The monitor's PnP id (manufacturer and product, as in its EDID) from its device path: \\?\DISPLAY#GSM5B7F#... gives GSM5B7F.</summary>
    private static string PnpIdOf(string devicePath)
    {
        var parts = devicePath.Split('#');
        return parts.Length >= 2 && parts[0].EndsWith("DISPLAY", StringComparison.OrdinalIgnoreCase) ? parts[1] : "";
    }

    public static string ConnectionName(int tech) => tech switch
    {
        -1 => "an unnamed connection",
        0 => "VGA",
        1 => "S-Video",
        2 => "composite video",
        3 => "component video",
        4 => "DVI",
        5 => "HDMI",
        6 => "LVDS (built-in panel)",
        8 => "D-Jpn",
        9 => "SDI",
        10 => "DisplayPort",
        11 => "embedded DisplayPort (built-in panel)",
        12 => "UDI",
        13 => "embedded UDI (built-in panel)",
        14 => "an SDTV dongle",
        15 => "Miracast (wireless)",
        16 => "an indirect display (USB or network)",
        17 => "a virtual display driver (indirect)",
        18 => "DisplayPort over USB-C",
        int.MinValue => "the built-in panel",
        _ => $"output technology {tech}",
    };

    // ------------------------------------------------------------------ monitors and the PC as a whole

    /// <summary>How many monitor devices (Device Manager's "Monitors") are present, or -1 when the list could not be read.</summary>
    public static int PresentMonitors()
    {
        const uint flags = 0x200 | 0x100; // CM_GETIDLIST_FILTER_CLASS | CM_GETIDLIST_FILTER_PRESENT
        fixed (char* filter = MonitorClass)
        {
            if (CM_Get_Device_ID_List_Size(out var length, filter, flags) != 0) return -1;
            var buffer = new char[length + 64];
            fixed (char* b = buffer)
            {
                if (CM_Get_Device_ID_List(filter, b, (uint)buffer.Length, flags) != 0) return -1;
            }

            return new string(buffer).Split('\0', StringSplitOptions.RemoveEmptyEntries).Length;
        }
    }

    /// <summary>True in a Remote Desktop session: its displays are the client's, and the PC's own monitors do not matter.</summary>
    public static bool RemoteSession => Win32.GetSystemMetrics(0x1000) != 0; // SM_REMOTESESSION

    /// <summary>
    /// Display configurations Windows keeps for a simulated display (GraphicsDrivers\Connectivity\SIMULATED_*): what
    /// it uses when a graphics adapter has no monitor. Their presence says one was used at some time, not that it is now.
    /// </summary>
    public static int SimulatedConfigurations()
    {
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\GraphicsDrivers\Connectivity");
            return k?.GetSubKeyNames().Count(n => n.StartsWith("SIMULATED_", StringComparison.OrdinalIgnoreCase)) ?? 0;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            return 0;
        }
    }

    /// <summary>
    /// One line on whether a monitor is there at all, or null when there is nothing to say (a monitor is present, or
    /// this is a Remote Desktop session).
    /// </summary>
    public static string? HeadlessNote(int presentMonitors)
    {
        if (RemoteSession || presentMonitors != 0) return null;
        if (presentMonitors < 0) return null;
        var simulated = SimulatedConfigurations();
        return "NO MONITOR: no monitor device is present (Device Manager > Monitors is empty), so this desktop is drawn for no screen" +
               (simulated > 0 ? "; Windows keeps a simulated display for this case (GraphicsDrivers\\Connectivity has SIMULATED_ entries)" : "");
    }

    /// <summary>The graphics adapter (its name) that drives a GDI display such as \\.\DISPLAY1.</summary>
    public static string AdapterOf(string gdiName)
    {
        var dd = stackalloc byte[840];
        for (uint i = 0; i < 32; i++)
        {
            new Span<byte>(dd, 840).Clear();
            *(uint*)dd = 840;
            if (!EnumDisplayDevicesW(null, i, dd, 0)) break;
            if (new string((char*)(dd + 4)).Equals(gdiName, StringComparison.OrdinalIgnoreCase)) return new string((char*)(dd + 68)).Trim();
        }

        return "";
    }

    /// <summary>True while the shell reports a Direct3D app in exclusive full screen (QUNS_RUNNING_D3D_FULL_SCREEN).</summary>
    public static bool ExclusiveFullScreen => SHQueryUserNotificationState(out var state) == 0 && state == 3;

    /// <summary>What the shell says about the foreground app (SHQueryUserNotificationState), or null for an ordinary state.</summary>
    public static string? ForegroundState()
    {
        if (SHQueryUserNotificationState(out var state) != 0) return null;
        return state switch
        {
            2 => "a full-screen app is running (or presentation settings are on)",
            3 => "a Direct3D app runs in EXCLUSIVE full screen",
            4 => "presentation mode is on",
            7 => "a Windows Store app is in front",
            _ => null,
        };
    }

    // ------------------------------------------------------------------ desktop duplication

    /// <summary>
    /// Whether the screen can be captured the way screen sharing and recording tools do (DXGI desktop duplication):
    /// opens the duplication of one display and waits up to <paramref name="timeoutMs"/> for a frame. The first
    /// frame normally comes at once, whatever is on the screen. No picture is kept or sent.
    /// </summary>
    public static string DuplicationCheck(string gdiName, int timeoutMs)
    {
        var dup = OpenDuplication(gdiName, out var problem);
        if (dup == 0) return problem;
        try
        {
            var info = stackalloc byte[64];
            nint resource = 0;
            var watch = Stopwatch.StartNew();
            var hr = ((delegate* unmanaged[Stdcall]<nint, uint, byte*, nint*, int>)Slot(dup, 8))(dup, (uint)timeoutMs, info, &resource); // AcquireNextFrame
            var ms = watch.ElapsedMilliseconds;
            if (hr == unchecked((int)0x887A0027)) // DXGI_ERROR_WAIT_TIMEOUT
                return $"opens but gave NO FRAME in {Wait(timeoutMs)} (the first frame normally comes at once: a display that is not really shown, as on a PC without a monitor, gives none)";
            if (hr < 0) return $"opens, but taking a frame failed: {Hr(hr)}";
            var masked = *(int*)(info + 24) != 0; // ProtectedContentMaskedOut
            if (resource != 0) Release(resource);
            ((delegate* unmanaged[Stdcall]<nint, int>)Slot(dup, 14))(dup); // ReleaseFrame
            return $"works: first frame after {ms} ms" + (masked ? "; protected content (DRM video) is blacked out in it" : "");
        }
        finally
        {
            Release(dup);
        }
    }

    /// <summary>One picture in which something inside the area changed: when, and how much of the area (0 to 1).</summary>
    public sealed record Frame(double At, double Share, int Accumulated);

    /// <summary>
    /// Waits for the pictures Windows composes for a display and keeps those that changed something inside an area (in
    /// the display's own coordinates). Null with a reason when the display cannot be watched.
    /// </summary>
    public static List<Frame>? Watch(string gdiName, RECT screen, RECT area, TimeSpan length, CancellationToken ct, out string problem)
    {
        var dup = OpenDuplication(gdiName, out problem);
        if (dup == 0) return null;
        try
        {
            var frames = new List<Frame>();
            var info = stackalloc byte[64];
            var rects = new RECT[256];
            var moves = new byte[256 * 24]; // DXGI_OUTDUPL_MOVE_RECT: the point it came from, the rectangle it went to

            // On a display that is turned (portrait), the rectangles are those of the picture before it is turned.
            var about = stackalloc byte[64]; // DXGI_OUTDUPL_DESC: the mode (28 bytes), the rotation
            new Span<byte>(about, 64).Clear();
            ((delegate* unmanaged[Stdcall]<nint, byte*, void>)Slot(dup, 7))(dup, about); // GetDesc
            var rotation = *(int*)(about + 28); // DXGI_MODE_ROTATION: 2 = 90, 3 = 180, 4 = 270 degrees
            var (width, height) = (screen.Width, screen.Height);
            RECT Turned(RECT r) => rotation switch
            {
                2 => new RECT { Left = width - r.Bottom, Top = r.Left, Right = width - r.Top, Bottom = r.Right },
                3 => new RECT { Left = width - r.Right, Top = height - r.Bottom, Right = width - r.Left, Bottom = height - r.Top },
                4 => new RECT { Left = r.Top, Top = height - r.Right, Right = r.Bottom, Bottom = height - r.Left },
                _ => r,
            };
            var size = Math.Max(1.0, (double)(area.Right - area.Left) * (area.Bottom - area.Top));
            var start = Stopwatch.GetTimestamp();
            var first = true;
            while (Stopwatch.GetElapsedTime(start) < length && !ct.IsCancellationRequested)
            {
                nint resource = 0;
                var hr = ((delegate* unmanaged[Stdcall]<nint, uint, byte*, nint*, int>)Slot(dup, 8))(dup, 100, info, &resource);
                if (hr == unchecked((int)0x887A0027)) continue; // nothing changed
                if (hr < 0)
                {
                    problem = $"it could not be watched to the end: {Hr(hr)}";
                    return null;
                }

                var presented = *(long*)info;
                if (presented != 0 && !first) // 0: only the mouse pointer moved. The first picture is the whole screen as it was.
                {
                    double changed = 0;
                    void Add(RECT raw)
                    {
                        var r = Turned(raw);
                        var w = Math.Min(r.Right, area.Right) - Math.Max(r.Left, area.Left);
                        var h = Math.Min(r.Bottom, area.Bottom) - Math.Max(r.Top, area.Top);
                        if (w > 0 && h > 0) changed += (double)w * h;
                    }

                    // More changes than there is room for: the calls below would fail, and the picture would not count.
                    var needed = *(int*)(info + 40); // TotalMetadataBufferSize, both lists together
                    if (needed > rects.Length * sizeof(RECT)) rects = new RECT[(needed / sizeof(RECT)) + 1];
                    if (needed > moves.Length) moves = new byte[needed];
                    uint bytes;
                    fixed (RECT* r = rects)
                        if (((delegate* unmanaged[Stdcall]<nint, uint, RECT*, uint*, int>)Slot(dup, 9))(dup, (uint)(rects.Length * sizeof(RECT)), r, &bytes) >= 0)
                            for (var i = 0; i < bytes / sizeof(RECT); i++) Add(r[i]);
                    fixed (byte* m = moves)
                        if (((delegate* unmanaged[Stdcall]<nint, uint, byte*, uint*, int>)Slot(dup, 10))(dup, (uint)moves.Length, m, &bytes) >= 0)
                            for (var i = 0; i < bytes / 24; i++) Add(*(RECT*)(m + (i * 24) + 8));
                    if (changed > 0) frames.Add(new Frame((presented - start) / (double)Stopwatch.Frequency, Math.Min(1, changed / size), *(int*)(info + 16)));
                }

                first = false;
                if (resource != 0) Release(resource);
                ((delegate* unmanaged[Stdcall]<nint, int>)Slot(dup, 14))(dup);
            }

            return frames;
        }
        finally
        {
            Release(dup);
        }
    }

    /// <summary>IDXGIOutputDuplication for a display, or 0 and why not.</summary>
    private static nint OpenDuplication(string gdiName, out string problem)
    {
        problem = "";
        var iidFactory1 = new Guid("770aae78-f26f-4dba-a829-253c83d1b387");
        var iidOutput1 = new Guid("00cddea8-939b-4b83-a340-a685226666cc");
        nint factory = 0, adapter = 0, output = 0, output1 = 0, device = 0;
        try
        {
            var hr = CreateDXGIFactory1(&iidFactory1, &factory);
            if (hr < 0) return No($"cannot be checked: no DXGI factory ({Hr(hr)})", out problem);
            var desc = stackalloc byte[96];
            for (uint a = 0; adapter == 0 && a < 16; a++)
            {
                nint candidate;
                if (Call(factory, 12, a, &candidate) < 0) break; // IDXGIFactory1::EnumAdapters1
                for (uint o = 0; o < 16; o++)
                {
                    nint outp;
                    if (Call(candidate, 7, o, &outp) < 0) break; // IDXGIAdapter::EnumOutputs
                    if (((delegate* unmanaged[Stdcall]<nint, byte*, int>)Slot(outp, 7))(outp, desc) >= 0 // IDXGIOutput::GetDesc
                        && new string((char*)desc).Equals(gdiName, StringComparison.OrdinalIgnoreCase))
                    {
                        output = outp;
                        adapter = candidate;
                        break;
                    }

                    Release(outp);
                }

                if (adapter == 0) Release(candidate);
            }

            if (output == 0) return No("cannot be checked: no graphics adapter output drives this display (DXGI lists none for it)", out problem);
            hr = ((delegate* unmanaged[Stdcall]<nint, Guid*, nint*, int>)Slot(output, 0))(output, &iidOutput1, &output1);
            if (hr < 0) return No($"cannot be checked: the output has no IDXGIOutput1 ({Hr(hr)})", out problem);
            hr = D3D11CreateDevice(adapter, 0, 0, 0, null, 0, 7, &device, null, null);
            if (hr < 0) return No($"cannot be checked: no Direct3D 11 device on its adapter ({Hr(hr)})", out problem);
            nint dup;
            hr = ((delegate* unmanaged[Stdcall]<nint, nint, nint*, int>)Slot(output1, 22))(output1, device, &dup); // DuplicateOutput
            if (hr < 0) return No("does NOT open: " + Hr(hr), out problem);
            return dup;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return No("cannot be checked: " + ex.Message, out problem);
        }
        finally
        {
            foreach (var p in new[] { device, output1, output, adapter, factory })
                if (p != 0) Release(p);
        }
    }

    private static nint No(string why, out string problem)
    {
        problem = why;
        return 0;
    }

    private static string Wait(int ms) => ms % 1000 == 0 ? $"{ms / 1000} s" : $"{ms} ms";

    /// <summary>
    /// Each graphics adapter DXGI lists: its LUID as the GPU performance counters write it ("0x00000000_0x0000f934"),
    /// its name and its dedicated video memory (the card's own VRAM). Empty when DXGI is not available.
    /// </summary>
    public static Dictionary<string, (string name, long vram)> GraphicsAdapters()
    {
        var result = new Dictionary<string, (string, long)>(StringComparer.OrdinalIgnoreCase);
        var iidFactory1 = new Guid("770aae78-f26f-4dba-a829-253c83d1b387");
        nint factory = 0;
        try
        {
            if (CreateDXGIFactory1(&iidFactory1, &factory) < 0) return result;
            var desc = stackalloc byte[320];
            for (uint a = 0; a < 16; a++)
            {
                nint adapter;
                if (Call(factory, 12, a, &adapter) < 0) break; // IDXGIFactory1::EnumAdapters1
                try
                {
                    new Span<byte>(desc, 320).Clear();
                    if (((delegate* unmanaged[Stdcall]<nint, byte*, int>)Slot(adapter, 10))(adapter, desc) < 0) continue; // IDXGIAdapter1::GetDesc1
                    var flags = *(uint*)(desc + 304);
                    if ((flags & 2) != 0) continue; // DXGI_ADAPTER_FLAG_SOFTWARE: the Basic Render Driver
                    var luid = $"0x{*(int*)(desc + 300):x8}_0x{*(uint*)(desc + 296):x8}"; // HighPart, LowPart
                    result[luid] = (new string((char*)desc).Trim(), (long)*(ulong*)(desc + 272)); // Description, DedicatedVideoMemory
                }
                finally
                {
                    Release(adapter);
                }
            }
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            // no DXGI: nothing to say about the cards
        }
        finally
        {
            if (factory != 0) Release(factory);
        }

        return result;
    }

    private static nint Slot(nint obj, int index) => (*(nint**)obj)[index];

    private static int Call(nint obj, int index, uint arg, nint* result) => ((delegate* unmanaged[Stdcall]<nint, uint, nint*, int>)Slot(obj, index))(obj, arg, result);

    private static void Release(nint obj) => ((delegate* unmanaged[Stdcall]<nint, uint>)Slot(obj, 2))(obj);

    private static string Hr(int hr) => unchecked((uint)hr) switch
    {
        0x80070005 => "access denied (0x80070005: the secure desktop, such as UAC or the lock screen, is showing, or this is not the interactive session)",
        0x887A0004 => "not supported (0x887A0004: this display is driven by another adapter than the one asked, or the driver cannot duplicate it)",
        0x887A0022 => "not available now (0x887A0022: too many other programs capture this display)",
        0x887A0026 => "access lost (0x887A0026: the display mode changed or a full-screen app took over)",
        0x887A0028 => "the session is disconnected (0x887A0028)",
        0x887A0001 => "invalid call (0x887A0001)",
        0x80070057 => "invalid argument (0x80070057)",
        var other => $"0x{other:X8}",
    };

    [LibraryImport("user32.dll")]
    private static partial int GetDisplayConfigBufferSizes(uint flags, out uint pathCount, out uint modeCount);

    [LibraryImport("user32.dll")]
    private static partial int QueryDisplayConfig(uint flags, ref uint pathCount, byte* paths, ref uint modeCount, byte* modes, nint topology);

    [LibraryImport("user32.dll")]
    private static partial int DisplayConfigGetDeviceInfo(byte* packet);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EnumDisplayDevicesW(string? device, uint index, byte* displayDevice, uint flags);

    [LibraryImport("shell32.dll")]
    private static partial int SHQueryUserNotificationState(out int state);

    [LibraryImport("cfgmgr32.dll", EntryPoint = "CM_Get_Device_ID_List_SizeW")]
    private static partial uint CM_Get_Device_ID_List_Size(out uint length, char* filter, uint flags);

    [LibraryImport("cfgmgr32.dll", EntryPoint = "CM_Get_Device_ID_ListW")]
    private static partial uint CM_Get_Device_ID_List(char* filter, char* buffer, uint length, uint flags);

    [LibraryImport("dxgi.dll")]
    private static partial int CreateDXGIFactory1(Guid* iid, nint* factory);

    [LibraryImport("d3d11.dll")]
    private static partial int D3D11CreateDevice(nint adapter, int driverType, nint software, uint flags, int* featureLevels, uint levels, uint sdkVersion, nint* device, int* level, nint* context);
}
