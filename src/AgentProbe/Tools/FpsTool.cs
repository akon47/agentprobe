using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>How often a window's picture really changes, and where it stood still: what a person sees as "it stutters".</summary>
internal static partial class FpsTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("fps", "Desktop", "How many pictures a second a window really shows, and where it stood still",
            """
            fps [--window TITLE | --region X,Y,W,H | --display N] [--for 5s]
              Counts the pictures Windows composes for the display in which something inside the window (default: the one
              in front) changed: new pictures a second, the usual time between two, the longest, and each time it
              stood still for more than twice the usual time. No administrator rights, and nothing is sent.
              It is what reaches the screen, not what the program draws: never more than the display's refresh rate,
              and a program that draws the same picture again, or behind another window, adds nothing. Anything that
              changes in the area counts, a blinking cursor too: "each changed N% of it" tells a video from that,
              and --region looks at a part. The window is watched where it is at the start; the answer says so when it moved.
            fps --presents <pid|name|all> [--for 5s]
              The other side: the pictures the program itself hands to Windows (DXGI and Direct3D 9), as it draws them:
              how many a second, how evenly, each long gap, how long it is held in the call, and whether it waits for
              the screen. "The program is slow" and "the program draws well, but it does not get to the screen" are then
              two different answers. Needs an administrator or a member of "Performance Log Users" on the target. Not
              seen: OpenGL, Vulkan and GDI.
            """, (ctx, args) => args.Any(x => x == "--presents" || x.StartsWith("--presents=", StringComparison.Ordinal)) ? PresentsAsync(ctx, args) : Task.FromResult(Fps(ctx, args))) { Quiet = true },
    ];

    private static int Fps(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(ArgParser.JoinNumbers(args, "--region", 4));
        var length = a.GetDuration("for") ?? TimeSpan.FromSeconds(5);
        if (length < TimeSpan.FromSeconds(1) || length > TimeSpan.FromMinutes(10)) return ctx.Fail("fps: --for is from 1s to 10m.");
        if ((a.Has("window") ? 1 : 0) + (a.Has("region") ? 1 : 0) + (a.Has("display") ? 1 : 0) > 1) return ctx.Fail("fps: --window, --region and --display are different areas; give one.");
        if (a.Positionals.Count > 0) return ctx.Fail($"fps: what is '{a.Positionals[0]}'? A window is given with --window TITLE.");
        var displays = DisplayInfo.GdiDisplays();
        if (displays.Count == 0) return ctx.Fail("fps: no display (no interactive desktop?).");
        RECT area;
        string what;
        WindowInfo? window = null;
        if (a.Get("region") is { } text)
        {
            var n = text.Split([',', ' ', 'x'], StringSplitOptions.RemoveEmptyEntries);
            if (n.Length != 4 || !int.TryParse(n[0], out var x) || !int.TryParse(n[1], out var y) || !int.TryParse(n[2], out var w) || !int.TryParse(n[3], out var h) || w <= 0 || h <= 0)
                return ctx.Fail("fps: --region wants X,Y,W,H in screen coordinates, for example --region 160,160,440,375.");
            (area, what) = (new RECT { Left = x, Top = y, Right = x + w, Bottom = y + h }, $"the region {x},{y} {w}x{h}");
        }
        else if (a.Has("display"))
        {
            var n = a.GetInt("display", 1);
            if (n < 1 || n > displays.Count) return ctx.Fail($"fps: display {n} does not exist ({displays.Count} display(s)).");
            (area, what) = (displays[n - 1].Rect, "everything");
        }
        else
        {
            if (a.Get("window") is { } title)
            {
                window = UiTools.FindWindow(title, false, out var choice);
                if (window == null) return ctx.Fail($"fps: no window matches '{title}' (see `windows`)." + UiTools.UntitledHint());
                if (choice != null) ctx.Out.WriteLine(choice);
            }
            else
            {
                var front = Win32.GetForegroundWindow();
                window = UiTools.EnumerateWindows().FirstOrDefault(w => w.Hwnd == front);
                if (window == null) return ctx.Fail("fps: no window is in front: give one with --window TITLE.");
            }

            if (window.Minimized) return ctx.Fail($"fps: \"{window.Title}\" is minimized: nothing of it is on the screen. `focus` it first.");
            (area, what) = (window.Rect, $"\"{Format.Clip(window.Title, 50)}\"");
        }

        // The display most of it is on: pictures are composed for each display by itself.
        static long Shared(RECT a, RECT b) => Math.Max(0, (long)Math.Min(a.Right, b.Right) - Math.Max(a.Left, b.Left)) * Math.Max(0, (long)Math.Min(a.Bottom, b.Bottom) - Math.Max(a.Top, b.Top));
        var d = displays.MaxBy(x => Shared(x.Rect, area))!;
        var on = Shared(d.Rect, area);
        if (on == 0) return ctx.Fail($"fps: {what} is not on any display.");
        var part = on < (long)area.Width * area.Height * 0.98 ? " (only its part on that display)" : "";
        var local = new RECT { Left = Math.Max(0, area.Left - d.Rect.Left), Top = Math.Max(0, area.Top - d.Rect.Top), Right = Math.Min(d.Rect.Width, area.Right - d.Rect.Left), Bottom = Math.Min(d.Rect.Height, area.Bottom - d.Rect.Top) };
        var hz = DisplayInfo.ActivePaths(out _).FirstOrDefault(p => p.GdiName.Equals(d.Name, StringComparison.OrdinalIgnoreCase))?.RefreshHz ?? 0;
        var frames = DisplayInfo.Watch(d.Name, d.Rect, local, length, ctx.Ct, out var problem);
        ctx.Ct.ThrowIfCancellationRequested();
        if (frames == null) return ctx.Fail($"fps: the pictures of display {d.Number} cannot be watched: {problem}");
        if (window != null) part += Changed(window, UiTools.EnumerateWindows().FirstOrDefault(w => w.Hwnd == window.Hwnd));
        var place = $"{what} on display {d.Number}{(hz > 0 ? $" ({hz:0.#} Hz)" : "")}{part}";
        if (window != null && Win32.GetForegroundWindow() != window.Hwnd) ctx.Out.WriteLine("[it is not the window in front: what another window does on top of it counts too]");
        if (frames.Count < 2)
        {
            ctx.Out.WriteLine($"{place}: {(frames.Count == 0 ? "nothing in it changed" : "it changed once")} in {Format.Duration(length)}");
            return 0;
        }

        var seconds = length.TotalSeconds;
        var pictures = frames.Sum(f => Math.Max(1, f.Accumulated));
        var late = frames.Sum(f => Math.Max(0, f.Accumulated - 1));
        var between = frames.Zip(frames.Skip(1), (x, y) => (at: x.At, ms: (y.At - x.At) * 1000)).ToList();
        var usual = Median(between.Select(b => b.ms));
        var longest = between.MaxBy(b => b.ms);
        var still = between.Where(b => b.ms > Math.Max(usual * 2, usual + 10)).ToList();
        ctx.Out.WriteLine($"{place}: {pictures / seconds:0.0} new pictures a second ({pictures} in {Format.Duration(length)}), each changed {Median(frames.Select(f => f.Share)) * 100:0}% of it (median)");
        ctx.Out.WriteLine($"usually {usual:0.0} ms apart; longest {longest.ms:0} ms at {longest.at:0.00}s");
        if (still.Count > 0)
            ctx.Out.WriteLine($"stood still {still.Count} time{(still.Count == 1 ? "" : "s")} for more than twice that: {string.Join(", ", still.OrderByDescending(b => b.ms).Take(10).OrderBy(b => b.at).Select(b => $"{b.ms:0} ms at {b.at:0.00}s"))}{(still.Count > 10 ? " (the 10 longest)" : "")}");
        if (frames[0].At > Math.Max(0.5, usual / 1000 * 3)) ctx.Out.WriteLine($"nothing changed before {frames[0].At:0.00}s");
        if (seconds - frames[^1].At > Math.Max(0.5, usual / 1000 * 3)) ctx.Out.WriteLine($"nothing changed after {frames[^1].At:0.00}s");
        if (late > 0) ctx.Out.WriteLine($"[{late} of them came together with another one, because this PC was busy: that they changed this area is assumed]");
        return 0;
    }

    /// <summary>A window is watched where it was at the start. What became of it, for the line with the number; "" when it stayed.</summary>
    internal static string Changed(WindowInfo before, WindowInfo? after) =>
        after == null ? " ! it was closed while this was measured: the number is not the window's"
        : after.Minimized ? " ! it was minimized while this was measured: the number is not the window's"
        : !after.Visible ? " ! it was hidden while this was measured: the number is not the window's"
        : after.Rect.Left != before.Rect.Left || after.Rect.Top != before.Rect.Top || after.Rect.Right != before.Rect.Right || after.Rect.Bottom != before.Rect.Bottom ? " ! it was moved or resized while this was measured: only the place where it was at first was watched, the number is not the window's"
        : "";

    private static double Median(IEnumerable<double> values)
    {
        var s = values.Order().ToList();
        return s.Count == 0 ? 0 : s.Count % 2 == 1 ? s[s.Count / 2] : (s[(s.Count / 2) - 1] + s[s.Count / 2]) / 2;
    }
}
