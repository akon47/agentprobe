using System.Globalization;
using System.IO.Compression;
using System.Text;
using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>
/// What happened on the screen over a stretch of time, as text: when something changed, how much of the picture and
/// where, and which windows came and went. A dialog that flashes up for half a second, a flicker, a repaint that
/// never ends are not in any single screenshot; here they are lines with times, and the pictures at the moments the
/// screen stood still again are kept for when a line needs looking at.
/// </summary>
internal sealed class Recorder : IDisposable
{
    private sealed record Sample(double At, double Share, RECT Box);

    /// <param name="Resized">Not a change that was measured: the picture has another size now, so it could not be compared with the one before.</param>
    private sealed record Burst(double From, double To, int Samples, double MaxShare, RECT Box, int Frame, bool Resized = false);

    private readonly List<Burst> _bursts = [];
    private readonly List<(double at, string text)> _windowEvents = [];
    private readonly List<(double at, string text)> _gaps = []; // where the looks stopped getting a picture, and where they got one again
    private readonly List<(double at, byte[] pixels, int width, int height)> _frames = [];
    private readonly CancellationTokenSource _stop = new();
    private readonly object _gate = new();
    private readonly System.Diagnostics.Stopwatch _clock = System.Diagnostics.Stopwatch.StartNew();
    private readonly Thread _thread;
    private readonly nint _hwnd;
    private readonly RECT _fixedArea;
    private readonly TimeSpan _interval;
    private readonly TimeSpan _limit;
    private byte[]? _previous;
    private int _width, _height, _samples, _framesDropped;
    private int _blind, _blindRun, _compared; // looks without a picture (in all, in a row), and pairs of pictures that were compared
    private double _burstFrom = -1, _burstMax;
    private int _burstSamples;
    private RECT _burstBox;
    private Dictionary<nint, (string title, string process, int w, int h)> _windows;
    private string? _ended;
    private WindowInfo? _self;
    private bool? _drewItself; // the last picture of the window is one it drew itself (else it was cut out of the screen)

    /// <summary>A look at the window had to be cut out of the screen at least once (it did not draw itself).</summary>
    public bool FromScreen { get; private set; }

    public const int MaxFrames = 24;

    public Recorder(string what, nint hwnd, RECT area, double scale, TimeSpan interval, TimeSpan limit)
    {
        What = what;
        _hwnd = hwnd;
        _fixedArea = area;
        Scale = scale;
        _interval = interval;
        _limit = limit;
        _windows = Windows();
        Take();
        _thread = new Thread(Loop) { IsBackground = true, Name = "record" };
        _thread.Start();
    }

    public string What { get; }

    public double Scale { get; }

    public bool Running => _ended == null;

    private static Dictionary<nint, (string title, string process, int w, int h)> Windows()
    {
        var names = ProcessSnapshot.Take().GroupBy(p => p.Pid).ToDictionary(g => g.Key, g => g.First().Name);
        return UiTools.EnumerateWindows()
            .Where(w => w.Visible && !w.Minimized && w.Rect.Width > 1 && w.Pid != Environment.ProcessId && (w.Title.Length > 0 || UiTools.IsPopup(w)) && !UiTools.Cloaked(w.Hwnd))
            .GroupBy(w => w.Hwnd).ToDictionary(g => g.Key, g => (g.First().Title.Length > 0 ? g.First().Title : $"[{g.First().Class}]", names.GetValueOrDefault(g.First().Pid, "?"), g.First().Rect.Width, g.First().Rect.Height));
    }

    private void Loop()
    {
        while (!_stop.Token.WaitHandle.WaitOne(_interval))
        {
            if (_clock.Elapsed > _limit)
            {
                End($"it stopped by itself after {Format.Duration(_limit)}");
                return;
            }

            try
            {
                if (!Take()) return;
            }
            catch (Exception ex) when (ex is InvalidOperationException or IOException)
            {
                // One look lost, and counted as that; the next one usually works.
                lock (_gate)
                {
                    _samples++;
                    Blind(_clock.Elapsed.TotalSeconds, ex.Message);
                }
            }
        }
    }

    /// <summary>One look at the screen. False when there is nothing left to record (the window went).</summary>
    private bool Take()
    {
        var area = _fixedArea;
        if (_hwnd != 0)
        {
            var w = UiTools.EnumerateWindows().FirstOrDefault(x => x.Hwnd == _hwnd);
            if (w == null)
            {
                End("the window went away");
                return false;
            }

            if (w.Minimized || !w.Visible)
            {
                // Nothing to see now; it may come back. A look all the same: what the window does meanwhile is not seen.
                lock (_gate)
                {
                    _samples++;
                    Blind(_clock.Elapsed.TotalSeconds, w.Minimized ? "the window is minimized" : "the window is hidden");
                }

                return true;
            }

            area = w.Rect;
            _self = w;
        }

        var (width, height) = (Math.Max(1, (int)(area.Width * Scale)), Math.Max(1, (int)(area.Height * Scale)));

        // A window is asked to draw itself, as `screenshot --window` does: what lies in front of it on the screen
        // (another program's window, repainting) would otherwise count as its changes. One that does not answer,
        // or that Windows scales, is cut out of the screen instead.
        byte[]? pixels = null;
        var answers = _self is { Hung: false } && UiTools.Answers(_hwnd, 500);
        if (_hwnd != 0 && answers && !UiTools.ScaledByWindows(_hwnd)) pixels = UiTools.CaptureWindows(area, [_self!], width, height, out _);
        var drewItself = pixels != null;
        if (pixels == null)
        {
            if (_hwnd != 0) FromScreen = true;
            pixels = UiTools.Capture(area, width, height, Scale < 1);
        }
        var at = _clock.Elapsed.TotalSeconds;
        var windows = Windows();
        lock (_gate)
        {
            _samples++;
            foreach (var (hwnd, w) in windows.Where(kv => !_windows.ContainsKey(kv.Key)))
                _windowEvents.Add((at, $"+ window \"{Format.Clip(w.title, 60)}\" ({w.process}) {w.w}x{w.h} appeared"));
            foreach (var (hwnd, w) in _windows.Where(kv => !windows.ContainsKey(kv.Key)))
                _windowEvents.Add((at, $"- window \"{Format.Clip(w.title, 60)}\" ({w.process}) went"));
            _windows = windows;
            if (pixels == null)
            {
                Blind(at, "Windows gave none: a locked screen, another desktop, or no memory for it");
                return true;
            }

            if (_blindRun > 0)
            {
                _gaps.Add((at, $"! a picture again, after {_blindRun} look{(_blindRun == 1 ? "" : "s")} without one: a change noted from here on may have happened at any time in between"));
                _blindRun = 0;
            }

            if (_hwnd != 0)
            {
                // Two kinds of picture of the same window are not compared: frame, shadow and what lies in front differ.
                if (_previous != null && _drewItself != drewItself)
                {
                    if (_burstFrom >= 0) CloseBurst(at, _previous);
                    _gaps.Add((at, drewItself ? "! the window draws itself again from here on" : $"! from here on the window is cut out of the screen, with what lies in front of it: it {(answers ? "did not draw itself when asked" : "does not answer (busy, hung or suspended)")}"));
                    _previous = null;
                }

                _drewItself = drewItself;
            }

            if (_previous == null || width != _width || height != _height)
            {
                // The first picture, or the window has another size now: a new start for comparing.
                if (_previous != null) _bursts.Add(new Burst(at, at, 1, 100, new RECT { Right = width, Bottom = height }, Keep(at, pixels, width, height), Resized: true));
                else Keep(at, pixels, width, height);
                (_previous, _width, _height) = (pixels, width, height);
                return true;
            }

            _compared++;

            int minX = width, minY = height, maxX = -1, maxY = -1;
            long changed = 0;
            for (var y = 0; y < height; y++)
            {
                var row = y * width * 4;
                for (var x = 0; x < width; x++)
                {
                    var i = row + (x * 4);
                    if (pixels[i] == _previous[i] && pixels[i + 1] == _previous[i + 1] && pixels[i + 2] == _previous[i + 2]) continue;
                    changed++;
                    if (x < minX) minX = x;
                    if (x > maxX) maxX = x;
                    if (y < minY) minY = y;
                    if (y > maxY) maxY = y;
                }
            }

            _previous = pixels;
            if (changed > 0)
            {
                var box = new RECT { Left = minX, Top = minY, Right = maxX + 1, Bottom = maxY + 1 };
                var share = 100.0 * changed / ((long)width * height);
                if (_burstFrom < 0) (_burstFrom, _burstMax, _burstSamples, _burstBox) = (at, share, 1, box);
                else
                {
                    _burstSamples++;
                    _burstMax = Math.Max(_burstMax, share);
                    _burstBox = new RECT { Left = Math.Min(_burstBox.Left, box.Left), Top = Math.Min(_burstBox.Top, box.Top), Right = Math.Max(_burstBox.Right, box.Right), Bottom = Math.Max(_burstBox.Bottom, box.Bottom) };
                }
            }
            else if (_burstFrom >= 0)
            {
                // It stands still again: this picture is what the change led to.
                CloseBurst(at, pixels);
            }
        }

        return true;
    }

    /// <summary>
    /// A look that got no picture. It is counted and, where a run of them begins, a line of the timeline: a recording
    /// that saw nothing must not read as one in which nothing changed. The caller holds the gate and has counted the look.
    /// </summary>
    private void Blind(double at, string why)
    {
        _blind++;
        if (_blindRun++ == 0) _gaps.Add((at, $"! no picture from here on ({why}): what changes now is not seen"));
    }

    private void CloseBurst(double at, byte[]? settled)
    {
        var frame = settled != null ? Keep(at, settled, _width, _height) : 0;
        _bursts.Add(new Burst(_burstFrom, at, _burstSamples, _burstMax, _burstBox, frame));
        _burstFrom = -1;
    }

    /// <summary>Keeps a picture; returns its number, or 0 when there is no room left for more.</summary>
    private int Keep(double at, byte[] pixels, int width, int height)
    {
        // A caret that blinks makes a "change" twice a second: pictures of those are not worth their memory.
        if (_frames.Count >= MaxFrames)
        {
            _framesDropped++;
            return 0;
        }

        _frames.Add((at, pixels, width, height));
        return _frames.Count;
    }

    private void End(string why)
    {
        lock (_gate)
        {
            if (_ended != null) return;
            if (_burstFrom >= 0) CloseBurst(_clock.Elapsed.TotalSeconds, _previous);
            _ended = why;
            _clock.Stop();
        }
    }

    public void Stop()
    {
        _stop.Cancel();
        _thread.Join(3000);
        End("stopped");
    }

    public void Dispose() => Stop();

    private static string T(double s) => s.ToString("0.0", CultureInfo.InvariantCulture) + "s";

    /// <summary>The timeline as text. Changes of the same small place over and over (a caret, a spinner) are one line.</summary>
    public string Report()
    {
        lock (_gate)
        {
            var sb = new StringBuilder();
            var seconds = _clock.Elapsed.TotalSeconds;
            // Without two pictures to compare, "0 changes" would be a guess.
            var unknown = _compared == 0 && _bursts.Count == 0;

            // A change that has not come to rest yet counts: a video, a redraw that never ends.
            var bursts = new List<Burst>(_bursts);
            var going = _burstFrom >= 0;
            if (going) bursts.Add(new Burst(_burstFrom, seconds, _burstSamples, _burstMax, _burstBox, 0));
            sb.Append($"recorded {What} for {T(seconds)}, a look every {Format.Duration(_interval)} ({(_blind > 0 ? $"{_blind} of {_samples} looks got no picture" : $"{_samples} looks")}{(Scale < 1 ? $", at {Scale.ToString("0.##", CultureInfo.InvariantCulture)}x" : "")}): " +
                      (unknown ? "no two pictures to compare, so whether the picture changed is NOT KNOWN" : $"{bursts.Count} change{(bursts.Count == 1 ? "" : "s")} of the picture{(going ? (bursts.Count == 1 ? ", still going on" : ", the last still going on") : "")}") + $", {_windowEvents.Count} window{(_windowEvents.Count == 1 ? "" : "s")} came or went" +
                      (_ended != null && _ended != "stopped" ? $"; {_ended}" : _ended == null ? "; still recording" : "") + "\n");
            if (FromScreen) sb.Append("The window did not draw itself when asked (or does not answer, or Windows scales it), so it was cut out of the screen: what lay in front of it is in these pictures and counts as change.\n");
            sb.Append($"A change shorter than {Format.Duration(_interval)} between two looks is not seen. Times are from the start of the recording.\n");

            var lines = new List<(double at, string text)>();
            lines.AddRange(_windowEvents.Select(e => (e.at, $"{T(e.at),7}  {e.text}")));
            lines.AddRange(_gaps.Select(e => (e.at, $"{T(e.at),7}  {e.text}")));
            for (var i = 0; i < bursts.Count; i++)
            {
                var b = bursts[i];
                var open = going && i == bursts.Count - 1;
                // The same small place changing again and again: fold the run.
                var j = i;
                while (j + 1 < bursts.Count && b.MaxShare < 1 && bursts[j + 1].MaxShare < 1 && Near(bursts[j + 1].Box, b.Box)) j++;
                var where = $"within {b.Box.Left},{b.Box.Top} {b.Box.Width}x{b.Box.Height} of the picture";
                if (j - i >= 3)
                {
                    lines.Add((b.From, $"{T(b.From),7}  the same small place changes {j - i + 1} times until {T(bursts[j].To)} (under 1% of the picture, {where}): a blinking caret, a clock or a spinner"));
                    i = j;
                    continue;
                }

                // A picture that changed all over is a change like any other (a new page, a theme, a video): only
                // one that could not be compared for its size is "changed its size".
                var share = b.Resized ? "the window changed its size" : $"{(b.MaxShare < 0.1 ? "under 0.1" : Format.Pct(b.MaxShare))}% of the picture";
                var span = b.Samples > 1 ? $"{T(b.From)}-{T(b.To)}" : T(b.From);
                lines.Add((b.From, $"{span,7}  changed{(b.Samples > 2 ? $" over {b.Samples} looks (it kept moving)" : "")}{(open ? ", still going on" : "")}: {share}{(b.Resized ? "" : ", " + where)}" + (b.Frame > 0 ? $"  -> frame {b.Frame}" : "")));
            }

            foreach (var (_, text) in lines.OrderBy(l => l.at).Take(80)) sb.Append(text).Append('\n');
            if (lines.Count > 80) sb.Append($"… {lines.Count - 80} more lines\n");
            if (bursts.Count == 0 && _windowEvents.Count == 0 && !unknown)
                sb.Append(_gaps.Count > 0 ? "nothing changed between the pictures that were compared; what happened at the ! lines is not known\n" : "nothing changed in what was recorded\n");
            if (_framesDropped > 0) sb.Append($"(pictures are kept for the first {MaxFrames} changes; {_framesDropped} later ones have none)\n");
            return sb.ToString();
        }
    }

    private static bool Near(RECT a, RECT b) => Math.Abs(a.Left - b.Left) <= 4 && Math.Abs(a.Top - b.Top) <= 4 && Math.Abs(a.Right - b.Right) <= 4 && Math.Abs(a.Bottom - b.Bottom) <= 4;

    /// <summary>Writes the kept pictures into a new folder and returns it with how many there are.</summary>
    public (string folder, int count) WriteFrames(string parent)
    {
        lock (_gate)
        {
            var folder = Path.Combine(parent, "record-" + DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture));
            Directory.CreateDirectory(folder);
            for (var i = 0; i < _frames.Count; i++)
            {
                var f = _frames[i];
                using var file = File.Create(Path.Combine(folder, $"frame-{i + 1:00}-{f.at.ToString("0.0", CultureInfo.InvariantCulture)}s.png"));
                PngWriter.Write(file, f.pixels, f.width, f.height);
            }

            return (folder, _frames.Count);
        }
    }
}

internal static class RecordTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("record", "Desktop", "What changes on the screen over time, as a timeline: flashes, flicker, windows that come and go",
            """
            record start [--window TITLE | --region X,Y,W,H | --display N] [--interval 250ms] [--for 2m] [--scale S]
            record                       the timeline so far
            record stop [-o FOLDER]      the timeline, and the pictures of the moments it mentions
              Looks at the screen (or one window, where it is on the screen) every --interval and notes when the
              picture changed, how much of it and where, and which windows appeared or went, with their titles: a
              message box that is gone before you can take a screenshot, a flicker, a redraw that never ends.
                  2.3s  + window "Saving..." (MyApp.exe) 300x120 appeared
                  2.3s-2.8s  changed over 3 looks (it kept moving): 12% of the picture, within 100,80 300x120  -> frame 2
                  2.9s  - window "Saving..." (MyApp.exe) went
              Start it, do the thing (or let it run), read the timeline. `record stop` sends the pictures (frame 1
              is the start, a later frame is how it looked when a change had settled; at most 24) to the developer
              PC: look only at the frame a line points to. It stops by itself after --for (default 2m, at most 10m).
              A large area is recorded smaller (the answer says at which scale); --scale sets it (0.1 to 1).
              A look that got no picture (a locked screen, a minimized window) is counted in the first line and
              marked with ! where it begins and ends: what changed meanwhile is not seen. So is a stretch in which the
              window did not answer and had to be cut out of the screen.
            """, RecordAsync),
    ];

    private static readonly object Starting = new();

    private static async Task<int> RecordAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(ArgParser.JoinNumbers(args, "--region", 4));
        var verb = a.Positionals.Count > 0 ? a.Positionals[0].ToLowerInvariant() : "report";
        var recorder = ctx.Runtime.Recorder;
        switch (verb)
        {
            case "start":
            {
                nint hwnd = 0;
                RECT area;
                string what;
                if (a.Has("window") && a.Has("region")) return ctx.Fail("record: --window or --region, not both (a region is in screen coordinates). Nothing is being recorded.");
                if (a.Get("window") is { } title)
                {
                    var w = UiTools.FindWindow(title, false, out var choice);
                    if (w == null) return ctx.Fail($"record: no window matches '{title}' (see `windows`)." + UiTools.UntitledHint());
                    if (choice != null) ctx.Out.WriteLine(choice);
                    if (w.Minimized) return ctx.Fail($"record: \"{w.Title}\" is minimized: there is nothing to see. `focus` it first.");
                    (hwnd, area, what) = (w.Hwnd, w.Rect, $"window \"{Format.Clip(w.Title, 50)}\" (as it draws itself; a dialog it opens is a window of its own, listed when it comes and goes)");
                }
                else if (a.Get("region") is { } regionText)
                {
                    var n = regionText.Split([',', ' ', 'x'], StringSplitOptions.RemoveEmptyEntries);
                    if (n.Length != 4 || !int.TryParse(n[0], out var rx) || !int.TryParse(n[1], out var ry) || !int.TryParse(n[2], out var rw) || !int.TryParse(n[3], out var rh) || rw <= 0 || rh <= 0)
                        return ctx.Fail("record: --region wants X,Y,W,H in screen coordinates, for example --region 160,160,440,375 (four whole numbers; in PowerShell quote them: --region '160,160,440,375').");
                    what = $"the region {rx},{ry} {rw}x{rh}";

                    // What lies outside the screen never changes: recorded, it would read as "nothing happened there".
                    var (sx, sy, sw, sh) = (Win32.GetSystemMetrics(76), Win32.GetSystemMetrics(77), Win32.GetSystemMetrics(78), Win32.GetSystemMetrics(79));
                    area = new RECT { Left = Math.Max(rx, sx), Top = Math.Max(ry, sy), Right = (int)Math.Min((long)rx + rw, sx + sw), Bottom = (int)Math.Min((long)ry + rh, sy + sh) };
                    if (area.Width <= 0 || area.Height <= 0) return ctx.Fail($"record: {what} lies outside the screen, which is at {sx},{sy} {sw}x{sh}. Nothing is recorded.");
                    if (area.Width != rw || area.Height != rh) what += $", of which only {area.Left},{area.Top} {area.Width}x{area.Height} is on the screen and recorded";
                }
                else
                {
                    var monitors = UiTools.Monitors();
                    var n = a.GetInt("display", 0);
                    if (n < 0 || n > monitors.Count) return ctx.Fail($"record: display {n} does not exist ({monitors.Count} display(s)).");
                    var primary = monitors.FindIndex(m => m.primary);
                    var pick = n > 0 ? n - 1 : Math.Max(0, primary);
                    (area, what) = (monitors[pick].rect, n > 0 || monitors.Count == 1 ? $"display {pick + 1}" : $"display {pick + 1} (the primary one of {monitors.Count}; --display N for another)");
                }

                if (area.Width <= 0 || area.Height <= 0) return ctx.Fail("record: nothing to record (no interactive desktop? locked screen?).");
                var interval = a.GetWait("interval") ?? TimeSpan.FromMilliseconds(250);
                if (interval < TimeSpan.FromMilliseconds(50)) interval = TimeSpan.FromMilliseconds(50);
                var limit = a.GetWait("for") ?? TimeSpan.FromMinutes(2);
                if (limit > TimeSpan.FromMinutes(10)) limit = TimeSpan.FromMinutes(10);
                if (interval >= limit) return ctx.Fail($"record: with a look every {Format.Duration(interval)} there is only one in the {Format.Duration(limit)} it records (--for), and nothing to compare it with. Nothing is recorded.");

                // Each look is a picture in memory: a large area is recorded smaller, about 1.5 megapixels at most.
                var scale = a.Has("scale") ? a.GetDouble("scale", 1) : Math.Min(1, Math.Sqrt(1_500_000.0 / ((double)area.Width * area.Height)));
                if (scale is not (>= 0.1 and <= 1)) return ctx.Fail($"record: --scale takes a number from 0.1 to 1 (it only makes the pictures smaller), not '{a.Get("scale")}'. Nothing is recorded.");
                if (!a.Has("scale") && scale > 0.9) scale = 1;
                var ended = false;
                lock (Starting) // two at once: the one that comes second ends the first, and none goes on that nobody can stop
                {
                    ended = ctx.Runtime.Recorder is { Running: true };
                    ctx.Runtime.Recorder?.Dispose();
                    ctx.Runtime.Recorder = new Recorder(what, hwnd, area, scale, interval, limit);
                }

                if (ended) ctx.Out.WriteLine("[a recording was running: it was ended, and its timeline is gone]");
                ctx.Runtime.Audit.Write($"recording what changes on the screen: {what}, for up to {Format.Duration(limit)}");
                ctx.Out.WriteLine($"recording {what}, a look every {Format.Duration(interval)}{(scale < 1 ? $", at {scale.ToString("0.##", CultureInfo.InvariantCulture)}x" : "")}, for up to {Format.Duration(limit)}. Do what you want to see, then `record` (the timeline) or `record stop` (with the pictures).");
                return 0;
            }

            case "report" or "status":
                if (recorder == null) return ctx.Fail("record: nothing is being recorded. Start with: record start [--window TITLE]");
                ctx.Out.Write(recorder.Report());
                return 0;

            case "stop":
            {
                if (recorder == null) return ctx.Fail("record: nothing is being recorded.");
                recorder.Stop();
                ctx.Out.Write(recorder.Report());
                var temp = Path.Combine(Path.GetTempPath(), AppInfo.Name, "record-out-" + Guid.NewGuid().ToString("N")[..8]);
                var (folder, count) = recorder.WriteFrames(temp);
                lock (Starting)
                    if (ctx.Runtime.Recorder == recorder) ctx.Runtime.Recorder = null;
                if (count > 0)
                {
                    var zip = Path.Combine(Path.GetTempPath(), $"{AppInfo.Name}-record-{Guid.NewGuid():N}.zip");
                    ZipFile.CreateFromDirectory(folder, zip, CompressionLevel.Fastest, includeBaseDirectory: true);
                    Directory.Delete(temp, true);
                    ctx.Out.WriteLine($"{count} picture{(count == 1 ? "" : "s")} (frame-NN-<time>.png) in the folder {Path.GetFileName(folder)} on the developer PC (its place is in the `saved:` line)");
                    await ctx.SendFile(Path.GetFileName(folder), zip, true, true);
                }
                else
                {
                    Directory.Delete(temp, true);
                }

                return 0;
            }

            default:
                return ctx.Fail($"record: unknown subcommand '{verb}'. Use start, stop, or nothing for the timeline.");
        }
    }
}
