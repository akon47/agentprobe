using AgentProbe.Native;
using AgentProbe.Target;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>`display set`: how an app looks at another resolution or scale, put back by itself.</summary>
internal static partial class DisplayTools
{
    private sealed class Changed
    {
        public string Gdi = "";
        public DisplaySwitch.Mode? Mode;
        public int? Scale;
        public Action Undo = () => { };
        public Timer? Timer;
    }

    private static readonly List<Changed> Changes = [];
    private static readonly object OneAtATime = new(); // a display is changed or put back, never both at once; taken before Changes

    private static int Set(ToolContext ctx, ArgParser a)
    {
        lock (OneAtATime) return SetNow(ctx, a);
    }

    private static int SetNow(ToolContext ctx, ArgParser a)
    {
        var displays = DisplayInfo.GdiDisplays();
        if (displays.Count == 0) return ctx.Fail("display set: no display (no interactive desktop?).");
        var n = 0;
        if (a.Positionals.Count > 1 && !int.TryParse(a.Positionals[1], out n)) return ctx.Fail($"display set: '{a.Positionals[1]}' is not a display's number. For example: display set 1 --scale 150.");
        if (n < 0 || n > displays.Count) return ctx.Fail($"display set: display {n} does not exist ({displays.Count} display(s)).");
        var d = n > 0 ? displays[n - 1] : displays.FirstOrDefault(x => x.Primary) ?? displays[0];
        var time = a.GetDuration("for");
        if (time is { } t && (t < TimeSpan.FromSeconds(1) || t > TimeSpan.FromHours(4))) return ctx.Fail("display set: --for is from 1s to 4h.");
        if (!a.Has("resolution") && !a.Has("scale") && !a.Has("hz")) return ctx.Fail("display set: what? --resolution 1280x720, --hz 60, --scale 150.");
        var path = DisplayInfo.ActivePaths(out _).FirstOrDefault(p => p.GdiName.Equals(d.Name, StringComparison.OrdinalIgnoreCase));
        if (DisplaySwitch.Current(d.Name) is not { } before) return ctx.Fail($"display set: Windows does not say what display {d.Number} is set to. Nothing was changed.");

        // Everything is checked before anything is changed.
        var mode = before;
        if (a.Has("resolution") || a.Has("hz"))
        {
            var modes = DisplaySwitch.Modes(d.Name);
            if (a.Get("resolution") is { } text)
            {
                var wh = text.Split('x', 'X', '*');
                if (wh.Length != 2 || !int.TryParse(wh[0], out var w) || !int.TryParse(wh[1], out var h)) return ctx.Fail($"display set: '{text}' is not a resolution: --resolution 1280x720. Nothing was changed.");
                var same = modes.Where(m => m.Width == w && m.Height == h).ToList();
                if (same.Count == 0) return ctx.Fail($"display set: display {d.Number} does not offer {w}x{h}. Nearest to it: {string.Join(", ", modes.Select(m => (m.Width, m.Height)).Distinct().OrderBy(m => Math.Abs(m.Width - w) + Math.Abs(m.Height - h)).Take(4).Select(m => $"{m.Width}x{m.Height}"))} (`display modes` has all). Nothing was changed.");
                mode = same.OrderBy(m => Math.Abs(m.Hz - before.Hz)).First();
            }

            if (a.Has("hz"))
            {
                var hz = a.GetInt("hz", 0);
                var rates = modes.Where(m => m.Width == mode.Width && m.Height == mode.Height).Select(m => m.Hz).Distinct().Order().ToList();
                if (!rates.Contains(hz)) return ctx.Fail($"display set: no {hz} Hz at {mode.Width}x{mode.Height}: it offers {string.Join(", ", rates)}. Nothing was changed.");
                mode = mode with { Hz = hz };
            }
        }

        int? scale = null, scaleBefore = null;
        if (a.Has("scale"))
        {
            scale = a.GetInt("scale", 100);
            if (path == null || DisplaySwitch.Scale(path) is not { } s) return ctx.Fail($"display set: Windows does not say which scales display {d.Number} can have. Nothing was changed.");
            if (mode == before && !s.offered.Contains(scale.Value)) return ctx.Fail($"display set: Windows offers {string.Join(", ", s.offered)} percent for display {d.Number} at this resolution, not {scale}. Nothing was changed.");
            scaleBefore = s.now;
        }

        Changed change;
        bool earlier;
        DisplaySwitch.Mode? earlierMode;
        int? earlierScale;
        var scaleNow = path != null ? DisplaySwitch.Scale(path)?.now : null;
        lock (Changes)
        {
            // A second change keeps what the display had before the first.
            change = Changes.FirstOrDefault(c => c.Gdi == d.Name) ?? new Changed { Gdi = d.Name };
            (earlier, earlierMode, earlierScale) = (Changes.Contains(change), change.Mode, change.Scale);
            if (change.Mode == null && mode != before) change.Mode = before;
            change.Scale ??= scaleBefore;
            if (!Changes.Contains(change))
            {
                Changes.Add(change);
                var runtime = ctx.Runtime;
                change.Undo = () =>
                {
                    if (Back(change, runtime) is { } left) throw new InvalidOperationException(left); // so that the end of the session does not call it put back
                };
                runtime.AddUndo($"display {d.Number} ({d.Name}) settings", change.Undo);
            }
        }

        ctx.Runtime.Audit.Write($"display {d.Number}: {mode.Width}x{mode.Height} {mode.Hz} Hz{(scale != null ? $", scale {scale}%" : "")}{(time is { } x ? $", for {Format.Duration(x)}" : "")}");
        var problem = mode != before ? DisplaySwitch.Set(d.Name, mode) : null;
        if (problem == null && scale != null)
        {
            if (mode != before) Thread.Sleep(1000); // the scales on offer follow the resolution
            path = DisplayInfo.ActivePaths(out _).FirstOrDefault(p => p.GdiName.Equals(d.Name, StringComparison.OrdinalIgnoreCase));
            problem = path == null || DisplaySwitch.Scale(path) is not { } s ? "Windows does not say which scales it can have"
                : !s.offered.Contains(scale.Value) ? $"at {mode.Width}x{mode.Height} Windows offers {string.Join(", ", s.offered)} percent, not {scale}"
                : DisplaySwitch.SetScale(path, scale.Value);
        }

        if (problem != null)
        {
            if (!earlier) return ctx.Fail($"display set: {problem}. {Back(change, ctx.Runtime) ?? "The display is as it was."}");

            // What an earlier command of this session changed stays changed, and its --for goes on.
            if (PutBack(d.Name, before, scaleNow, mode != before) is { } stuck) return ctx.Fail($"display set: {problem}. The display could NOT be put back to what it was before this command: {stuck}. `display reset` puts back what it was before the session");
            lock (Changes) (change.Mode, change.Scale) = (earlierMode, earlierScale);
            return ctx.Fail($"display set: {problem}. The display is as it was before this command, with what this session changed earlier (`display reset` puts that back).");
        }

        change.Timer?.Dispose(); // the time of this command counts now, or none
        change.Timer = null;

        if (time is { } wait)
        {
            var runtime = ctx.Runtime;
            Timer? mine = null;
            mine = change.Timer = new Timer(_ =>
            {
                string? left;
                lock (OneAtATime)
                {
                    if (change.Timer != mine) return; // a later `display set` came first: its time counts
                    left = Back(change, runtime);
                }

                // Nobody reads an answer here: the activity log is the only place that can say it did not work.
                runtime.Audit.Write(left == null ? $"display {d.Number}: back as it was" : $"display {d.Number}: {left}");
            }, null, wait, Timeout.InfiniteTimeSpan);
        }

        Thread.Sleep(500); // what it has now is read back, not assumed
        var now = DisplayInfo.GdiDisplays().FirstOrDefault(y => y.Name == d.Name);
        ctx.Out.WriteLine($"display {d.Number}: {before.Width}x{before.Height} {before.Hz} Hz scale {d.ScalePercent}% -> " +
                          (now == null ? "it is not in Windows' list now" : $"{now.Rect.Width}x{now.Rect.Height} {DisplaySwitch.Current(d.Name)?.Hz} Hz scale {now.ScalePercent}%") +
                          (time != null ? $"; back by itself at {Format.Time(DateTime.UtcNow + time.Value)}" : "; `display reset` or the end of the session puts it back"));
        ctx.Out.WriteLine("Programs that were running may have moved or resized their windows, and one that does not follow a scale change is stretched by Windows until it is started again.");
        return 0;
    }

    private static int Reset(ToolContext ctx)
    {
        List<Changed> all;
        lock (Changes) all = [.. Changes];
        if (all.Count == 0) return ctx.Fail("display reset: this session changed no display.");
        var code = 0;
        foreach (var c in all)
        {
            var problem = Back(c, ctx.Runtime);
            var now = DisplaySwitch.Current(c.Gdi);
            if (problem != null) code = ctx.Fail($"display reset: {c.Gdi}: {problem}");
            else ctx.Out.WriteLine($"{c.Gdi} is as it was{(now != null ? $": {now.Width}x{now.Height} {now.Hz} Hz" : "")}");
        }

        ctx.Runtime.Audit.Write(code == 0 ? "display settings put back" : "display settings NOT all put back");
        return code;
    }

    private static int ListModes(ToolContext ctx, ArgParser a)
    {
        // A display that is not there is an error, as for `display set`: no lines and exit 0 would read as "it offers nothing".
        var displays = DisplayInfo.GdiDisplays();
        var n = 0;
        if (a.Positionals.Count > 1 && !int.TryParse(a.Positionals[1], out n)) return ctx.Fail($"display modes: '{a.Positionals[1]}' is not a display's number. For example: display modes 1.");
        if (a.Positionals.Count > 1 && !displays.Any(d => d.Number == n)) return ctx.Fail($"display modes: display {n} does not exist ({displays.Count} display(s)).");
        if (displays.Count == 0) return ctx.Fail("display modes: no display (no interactive desktop?).");
        foreach (var d in displays)
        {
            if (a.Positionals.Count > 1 && d.Number != n) continue;
            var path = DisplayInfo.ActivePaths(out _).FirstOrDefault(p => p.GdiName.Equals(d.Name, StringComparison.OrdinalIgnoreCase));
            var scales = path != null && DisplaySwitch.Scale(path) is { } s ? $"; scale {string.Join(", ", s.offered)} (now {s.now})" : "; Windows does not say which scales";
            ctx.Out.WriteLine($"display {d.Number}: {Offered(DisplaySwitch.Modes(d.Name))}{scales}");
        }

        return 0;
    }

    /// <summary>"1920x1080, 1280x720 at 60/144 Hz; 720x480 at 60 Hz", the largest first.</summary>
    private static string Offered(List<DisplaySwitch.Mode> modes)
    {
        // Most resolutions come with the same rates: said once, behind the resolutions that have them.
        var groups = modes.GroupBy(m => (m.Width, m.Height)).OrderByDescending(g => (long)g.Key.Width * g.Key.Height)
            .GroupBy(g => string.Join("/", g.Select(m => m.Hz).Distinct().Order()));
        return string.Join("; ", groups.Select(r => $"{string.Join(", ", r.Select(g => $"{g.Key.Width}x{g.Key.Height}"))} at {r.Key} Hz"));
    }

    /// <summary>Puts a display back, once. Returns what did not work, or null.</summary>
    private static string? Back(Changed c, TargetRuntime runtime)
    {
        lock (OneAtATime) return BackNow(c, runtime);
    }

    /// <summary>Gives a display a mode and a scale it had. Returns what did not work, or null.</summary>
    private static string? PutBack(string gdi, DisplaySwitch.Mode? mode, int? scale, bool settle)
    {
        string? problem = null;
        if (mode is { } m && DisplaySwitch.Current(gdi) != m) problem = DisplaySwitch.Set(gdi, m);
        if (scale is { } s)
        {
            if (settle) Thread.Sleep(1000); // the scales on offer follow the resolution
            var path = DisplayInfo.ActivePaths(out _).FirstOrDefault(p => p.GdiName.Equals(gdi, StringComparison.OrdinalIgnoreCase));
            if (path == null) problem ??= "the display is not there any more";
            else if (DisplaySwitch.Scale(path)?.now != s) problem ??= DisplaySwitch.SetScale(path, s);
        }

        return problem;
    }

    private static string? BackNow(Changed c, TargetRuntime runtime)
    {
        lock (Changes)
            if (!Changes.Contains(c)) return null;
        c.Timer?.Dispose();
        var problem = PutBack(c.Gdi, c.Mode, c.Scale, c.Mode != null);

        // What did not work stays on the list: `display reset` and the end of the session try again.
        if (problem != null) return $"it could NOT be put back as it was: {problem}";
        lock (Changes) Changes.Remove(c);
        runtime.RemoveUndo(c.Undo);
        return null;
    }
}
