using System.Globalization;
using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>
/// "Is a monitor connected? Why is the screen black?": the displays, the monitor behind each one (or none), whether
/// a screen capture gets frames, and what the window in front does with the screen. One command instead of three
/// PowerShell queries and a P/Invoke script.
/// </summary>
internal static partial class DisplayTools
{
    private const string MonitorClass = "{4d36e96e-e325-11ce-bfc1-08002be10318}";

    public static IEnumerable<Tool> Tools =>
    [
        new("display", "Desktop", "Displays and monitors: which monitor is connected how, no monitor at all, can the screen be captured, full screen",
            """
            display
            display modes [N]                                                  what a display can be set to
            display set [N] [--resolution 1280x720] [--hz 60] [--scale 150] [--for 1m]      display reset
              `set` changes display N (default: the primary one) for a test: does the app fit a small screen, is it
              sharp at 150%? It is put back after --for, with `display reset`, and at the end of the session. If
              agentprobe on the target is killed instead, a resolution stays until the person signs out, and a
              scale until it is changed in Settings.
              Per display (numbered as `screenshot --display N`): resolution, position, scale, refresh rate, HDR,
              the monitor behind it with its name from the EDID and how it is connected (HDMI, DisplayPort, built
              in, USB, a virtual display driver), the graphics adapter, and whether desktop duplication (what
              screen sharing and recording tools use) gives frames: a display that opens but gives none is the
              usual sign of a PC without a monitor. Then: NO MONITOR when no monitor device is present at all,
              the monitors Windows remembers that are not connected now (a dummy plug or capture dongle that was
              there before), Remote Desktop, and the window in front: full screen or not, and whether Windows
              reports an exclusive full-screen Direct3D app. Takes up to a second per display.
            """, (ctx, args) =>
            {
                var a = ArgParser.Parse(args);
                if (a.Positionals.Count > 0 && a.Has("display")) return Task.FromResult(ctx.Fail($"display {a.Positionals[0]}: the display's number comes right after the word, not as --display: display {a.Positionals[0]} {a.Get("display") ?? "1"} ... Nothing was changed."));
                return Task.FromResult(a.Positionals.FirstOrDefault()?.ToLowerInvariant() switch
                {
                    null => args.Length == 0 ? Display(ctx) : ctx.Fail("display: options belong to `display set`, for example: display set 1 --scale 150 --for 1m."),
                    "set" => Set(ctx, a),
                    "reset" => Reset(ctx),
                    "modes" => ListModes(ctx, a),
                    var other => ctx.Fail($"display: unknown subcommand '{other}'. Use set, reset, modes, or nothing for what there is."),
                });
            }) { Quiet = true, LoudVerbs = ["set", "reset"] },
    ];

    private static int Display(ToolContext ctx)
    {
        var o = ctx.Out;
        var displays = DisplayInfo.GdiDisplays();
        var paths = DisplayInfo.ActivePaths(out var pathError);
        var present = DisplayInfo.PresentMonitors();
        if (DisplayInfo.HeadlessNote(present) is { } headless) o.WriteLine("! " + headless + ".");
        if (DisplayInfo.RemoteSession) o.WriteLine("Remote Desktop session: the displays below are the ones the Remote Desktop client gives; the PC's own monitors are not used by this session.");
        if (displays.Count == 0) o.WriteLine("no display at all: Windows lists no display for this desktop (no interactive desktop?)");
        foreach (var d in displays)
        {
            var p = paths.FirstOrDefault(x => x.GdiName.Equals(d.Name, StringComparison.OrdinalIgnoreCase));
            var hz = p is { RefreshHz: > 0 } ? $"  {p.RefreshHz.ToString("0.##", CultureInfo.InvariantCulture)} Hz" : "";
            o.WriteLine($"display {d.Number}  {d.Name}  {d.Rect.Width}x{d.Rect.Height} at {d.Rect.Left},{d.Rect.Top}{(d.Primary ? "  primary" : "")}  scale {d.ScalePercent}%{hz}{(p is { Hdr.Length: > 0 } ? "  " + p.Hdr : "")}");
            o.WriteLine("  monitor   " + (p == null ? (pathError ?? "no active display path names this display") : MonitorText(p)));
            var adapter = DisplayInfo.AdapterOf(d.Name);
            if (adapter.Length > 0) o.WriteLine("  adapter   " + adapter);
            o.WriteLine("  capture   desktop duplication " + DisplayInfo.DuplicationCheck(d.Name, 1000));
        }

        var monitors = DeviceTools.Devices(true, out var monitorError, MonitorClass);
        if (monitorError != null)
        {
            o.WriteLine("monitors  the monitor devices could not be listed: " + monitorError);
        }
        else
        {
            var gone = monitors.Where(m => !m.Present).OrderByDescending(m => m.LastRemoval ?? m.LastArrival ?? DateTime.MinValue).ToList();
            o.WriteLine($"monitors  {present} present in Device Manager; " + (gone.Count == 0
                ? "no other monitor remembered"
                : $"remembered but NOT connected now: {string.Join("; ", gone.Take(6).Select(m => $"{m.Name} ({PnpId(m.Id)}, last arrived {DeviceTools.When(m.LastArrival)}, last removed {DeviceTools.When(m.LastRemoval)})"))}" +
                  (gone.Count > 6 ? $"; {gone.Count - 6} more (`devices --history --class Monitor`)" : "")));
        }

        var processes = ProcessSnapshot.Take();
        var dwm = processes.Where(x => x.Name.Equals("dwm.exe", StringComparison.OrdinalIgnoreCase)).Select(x => x.Pid).ToList();
        o.WriteLine("composer  " + (dwm.Count > 0 ? $"the desktop window manager runs (dwm.exe pid {string.Join(",", dwm)})" : "dwm.exe is NOT running: nothing composes the desktop"));

        var front = Win32.GetForegroundWindow();
        var w = UiTools.EnumerateWindows().FirstOrDefault(x => x.Hwnd == front);
        var shell = DisplayInfo.ForegroundState();
        if (w == null)
        {
            o.WriteLine("front     no window is in front" + (shell != null ? $"; Windows says {shell}" : ""));
        }
        else
        {
            var names = processes.ToDictionary(p => p.Pid, p => p.Name);
            var full = UiTools.FullScreenOn(w, displays);
            o.WriteLine($"front     \"{Format.Clip(w.Title, 60)}\" ({names.GetValueOrDefault(w.Pid, "?")}, pid {w.Pid}): " +
                        (full != null ? $"FULL SCREEN on display {full.Number} (covers it whole, no title bar)" : w.Minimized ? "minimized" : "an ordinary window, not full screen") +
                        (shell != null ? $"; Windows says {shell}" : "") +
                        (full != null ? ". A full-screen game can bypass the desktop composer (independent flip or exclusive mode); a GDI screen copy, as `screenshot` makes, may then show it black or stale" : ""));
        }

        return 0;
    }

    private static string MonitorText(DisplayPath p)
    {
        if (p.NoMonitor) return $"NONE identified: no EDID and no monitor device behind this output ({p.Connection})";
        var name = p.Monitor.Length > 0 ? p.Monitor : "(no name)";
        var source = p.NameFromEdid ? "name from its EDID" : p.Monitor.Length > 0 ? "name not from an EDID" : "no name in its EDID";
        return $"{name} ({(p.PnpId.Length > 0 ? p.PnpId + ", " : "")}{source}) via {p.Connection}";
    }

    /// <summary>DISPLAY\GSM5B7F\5&amp;... gives GSM5B7F: the manufacturer and product code from the monitor's EDID.</summary>
    private static string PnpId(string instanceId)
    {
        var parts = instanceId.Split('\\');
        return parts.Length >= 2 ? parts[1] : instanceId;
    }
}
