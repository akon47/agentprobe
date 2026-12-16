using System.Runtime.InteropServices;

namespace AgentProbe.Native;

/// <summary>Changes a display's resolution, refresh rate and scale, for the time of a test.</summary>
internal static unsafe partial class DisplaySwitch
{
    internal sealed record Mode(int Width, int Height, int Hz);

    private const int Size = 220; // DEVMODEW

    /// <summary>The modes the display's driver offers for this monitor.</summary>
    public static List<Mode> Modes(string gdiName)
    {
        var list = new List<Mode>();
        var m = stackalloc byte[Size];
        for (var i = 0; ; i++)
        {
            new Span<byte>(m, Size).Clear();
            *(ushort*)(m + 68) = Size;
            if (EnumDisplaySettingsExW(gdiName, i, m, 0) == 0) break;
            list.Add(Read(m));
        }

        return list.Distinct().ToList();
    }

    public static Mode? Current(string gdiName)
    {
        var m = stackalloc byte[Size];
        new Span<byte>(m, Size).Clear();
        *(ushort*)(m + 68) = Size;
        return EnumDisplaySettingsExW(gdiName, -1, m, 0) == 0 ? null : Read(m); // ENUM_CURRENT_SETTINGS
    }

    /// <summary>Sets a mode without writing it to the registry. Returns what Windows answered when it refused, or null.</summary>
    public static string? Set(string gdiName, Mode mode)
    {
        var m = stackalloc byte[Size];
        new Span<byte>(m, Size).Clear();
        *(ushort*)(m + 68) = Size;
        *(uint*)(m + 72) = 0x80000 | 0x100000 | 0x400000; // DM_PELSWIDTH, DM_PELSHEIGHT, DM_DISPLAYFREQUENCY
        *(int*)(m + 172) = mode.Width;
        *(int*)(m + 176) = mode.Height;
        *(int*)(m + 184) = mode.Hz;
        return ChangeDisplaySettingsExW(gdiName, m, 0, 0, 0) switch
        {
            0 => null,
            1 => "Windows wants a restart for this mode",
            -2 => "the display does not support this mode",
            var rc => $"Windows refused this mode (DISP_CHANGE {rc})",
        };
    }

    private static Mode Read(byte* m) => new(*(int*)(m + 172), *(int*)(m + 176), *(int*)(m + 184));

    // ------------------------------------------------------------------ scale

    // What Windows Settings offers, in order. Windows keeps a display's scale as a step away from the one it recommends.
    private static readonly int[] Steps = [100, 125, 150, 175, 200, 225, 250, 300, 350, 400, 450, 500];

    /// <summary>The scales Windows offers for a display and the one it has now (percent), or null when it does not say.</summary>
    public static (int now, List<int> offered)? Scale(DisplayPath path)
    {
        // DisplayConfigGetDeviceInfo types -3 and -4 are not documented: an answer that makes no sense is treated as none.
        var b = stackalloc byte[32];
        Header(b, -3, 32, path);
        if (DisplayConfigGetDeviceInfo(b) != 0) return null;
        var (min, now, max) = (*(int*)(b + 20), *(int*)(b + 24), *(int*)(b + 28));
        var recommended = -min;
        now = Math.Clamp(now, min, max);
        if (recommended < 0 || recommended + max >= Steps.Length || max < 0) return null;
        return (Steps[recommended + now], Steps[..(recommended + max + 1)].ToList());
    }

    public static string? SetScale(DisplayPath path, int percent)
    {
        var b = stackalloc byte[32];
        Header(b, -3, 32, path);
        if (DisplayConfigGetDeviceInfo(b) != 0) return "Windows does not say which scales this display can have";
        var step = Array.IndexOf(Steps, percent) + *(int*)(b + 20); // minus the recommended one's place
        Header(b, -4, 24, path);
        *(int*)(b + 20) = step;
        var rc = DisplayConfigSetDeviceInfo(b);
        return rc == 0 ? null : $"Windows refused this scale (error {rc})";
    }

    private static void Header(byte* b, int type, uint size, DisplayPath path)
    {
        new Span<byte>(b, (int)size).Clear();
        *(int*)b = type;
        *(uint*)(b + 4) = size;
        *(long*)(b + 8) = path.Adapter;
        *(uint*)(b + 16) = path.SourceId;
    }

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int EnumDisplaySettingsExW(string device, int mode, byte* devmode, uint flags);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int ChangeDisplaySettingsExW(string device, byte* devmode, nint hwnd, uint flags, nint param);

    [LibraryImport("user32.dll")]
    private static partial int DisplayConfigGetDeviceInfo(byte* packet);

    [LibraryImport("user32.dll")]
    private static partial int DisplayConfigSetDeviceInfo(byte* packet);
}
