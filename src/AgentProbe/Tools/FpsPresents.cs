using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>`fps --presents`: how evenly a program itself makes its pictures, whether or not each one reached the screen.</summary>
internal static partial class FpsTools
{
    private static async Task<int> PresentsAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args);
        if (new[] { "window", "region", "display" }.FirstOrDefault(a.Has) is { } other) return ctx.Fail($"fps: --presents is about a program, --{other} about a place on the screen; give one.");
        if (a.Get("presents") is not { Length: > 0 } who) return ctx.Fail("fps: --presents wants a pid or a program's name (or \"all\").");
        var length = a.GetDuration("for") ?? TimeSpan.FromSeconds(5);
        if (length < TimeSpan.FromSeconds(1) || length > TimeSpan.FromMinutes(10)) return ctx.Fail("fps: --for is from 1s to 10m.");
        var all = who.Equals("all", StringComparison.OrdinalIgnoreCase);
        var before = ProcessSnapshot.Take();
        if (!all && ProcessTools.Find(before, who).Count == 0) return ctx.Fail($"fps: no process matches '{who}'.");
        var (presents, lost, problem, from, to) = await PresentTrace.WatchAsync(length, ctx.Ct);
        if (problem != null) return ctx.Fail($"fps --presents: {problem}.");
        var names = before.Concat(ProcessSnapshot.Take()).GroupBy(p => p.Pid).ToDictionary(g => g.Key, g => g.Last().Name);
        var wanted = all ? null : ProcessTools.Find(before.Concat(ProcessSnapshot.Take()).DistinctBy(p => (p.Pid, p.CreateTime)).ToList(), who).Select(p => p.Pid).ToHashSet();
        var chains = presents.Where(p => wanted == null || wanted.Contains(p.Pid)).GroupBy(p => (p.Pid, p.Chain, p.D3D9)).OrderByDescending(g => g.Count()).ToList();
        var lostNote = lost != null ? $"[Windows dropped {lost}: pictures are missing here, and gaps may be longer than they were]" : null;
        if (chains.Count == 0)
        {
            ctx.Out.WriteLine($"{(all ? "no program" : who)} handed over no picture through DXGI or Direct3D 9 in {Format.Duration(length)}{(all ? "" : $" ({presents.Count} from other programs)")}. It drew nothing new, or it draws with GDI, OpenGL or Vulkan, which are not seen here: `fps --window` counts what reaches the screen.");
            if (lostNote != null) ctx.Out.WriteLine(lostNote);
            return 0;
        }

        // What the time between two pictures does not show: it began later, or stopped before the end.
        string Silence(long first, long last, double usual)
        {
            var least = Math.Max(0.5, usual / 1000 * 3);
            var (before, after) = ((first - from) / 1e7, (to - last) / 1e7);
            var parts = new List<string>();
            if (before > least) parts.Add($"none in the first {before:0.0}s");
            if (after > least) parts.Add($"none in the last {after:0.0}s");
            return parts.Count == 0 ? "" : $"; {string.Join(" and ", parts)} of the {(to - from) / 1e7:0.0}s measured";
        }

        foreach (var g in chains.Take(all ? 12 : 6))
        {
            var list = g.OrderBy(p => p.At).ToList();
            var between = list.Zip(list.Skip(1), (x, y) => (at: x.At, ms: (y.At - x.At) / 10_000.0)).ToList();
            var seconds = list.Count > 1 ? (list[^1].At - list[0].At) / 1e7 : 0;
            var who2 = $"{names.GetValueOrDefault(g.Key.Pid, "?")} ({g.Key.Pid}), {(g.Key.D3D9 ? "Direct3D 9" : "DXGI")} swap chain {g.Key.Chain & 0xFFFFFF:X6}";
            if (between.Count < 2)
            {
                ctx.Out.WriteLine($"{who2}: {list.Count} picture{(list.Count == 1 ? "" : "s")} in {Format.Duration(length)}");
                continue;
            }

            var sorted = between.Select(b => b.ms).Order().ToList();
            double At(double share) => sorted[Math.Min(sorted.Count - 1, (int)Math.Ceiling(share * sorted.Count) - 1)];
            var usual = Median(sorted);
            var slow = between.Where(b => b.ms > Math.Max(usual * 2, usual + 10)).ToList();
            ctx.Out.WriteLine($"{who2}: {(list.Count - 1) / seconds:0.0} pictures a second ({list.Count} in {seconds:0.0}s){Silence(list[0].At, list[^1].At, usual)}");
            ctx.Out.WriteLine($"  apart: usually {usual:0.0} ms, 99 of 100 within {At(0.99):0.0} ms, longest {sorted[^1]:0} ms" + (slow.Count == 0 ? "; none took more than twice the usual time" : $"; {slow.Count} took more than twice the usual time: {string.Join(", ", slow.OrderByDescending(b => b.ms).Take(6).OrderBy(b => b.at).Select(b => $"{b.ms:0} ms at {(b.at - list[0].At) / 1e7:0.00}s"))}{(slow.Count > 6 ? " (the 6 longest)" : "")}"));
            var took = list.Where(p => p.Took >= 0).Select(p => p.Took / 10_000.0).ToList();
            var syncs = list.Select(p => p.Sync).Distinct().ToList();
            ctx.Out.WriteLine((took.Count == 0 ? "  in the call itself: not known, the end of no call was seen" : $"  in the call itself: usually {Median(took):0.0} ms, longest {took.Max():0.0} ms{(took.Count < list.Count ? $" (the end of {list.Count - took.Count} calls was not seen)" : "")}") + (syncs is [>= 0] ? syncs[0] == 0 ? "; it does not wait for the screen (sync interval 0)" : $"; it waits for the screen (sync interval {syncs[0]})" : syncs.Count > 1 ? $"; sync interval changes ({string.Join(", ", syncs.Order())})" : ""));
        }

        if (chains.Count > (all ? 12 : 6)) ctx.Out.WriteLine($"… {chains.Count - (all ? 12 : 6)} more swap chains with fewer pictures");
        ctx.Out.WriteLine("[pictures handed to Windows; whether each reached the screen is not measured here: `fps --window`]");
        if (lostNote != null) ctx.Out.WriteLine(lostNote);
        return 0;
    }
}
