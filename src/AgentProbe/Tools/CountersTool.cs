using System.Buffers.Binary;
using System.Globalization;
using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>`counters`: what a .NET process says about itself (garbage collections, thread pool, exceptions, requests), from its own diagnostics port.</summary>
internal static class CounterTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("counters", "Processes", "The counters of a .NET process: heap, garbage collections, thread pool, exceptions, requests",
            """
            counters <pid|name> [--for 5s] [--provider NAME]... [--grep REGEX] [--all]
              What the process itself reports once a second, over that time: the last value with its lowest and highest,
              or for something that is counted, how much a second and how much in all. .NET Core 3 and later (not .NET
              Framework: `watch` and `top` measure those from outside). No administrator rights when it runs as the same user.
              Read as signs: thread-pool queue growing with threads added one a second = the pool is starved (something
              blocks in it: `stacks`); time in GC above some 10% = it allocates too much (`stacks --sample`);
              exceptions thrown all the time = `trace start <name> --exceptions`; heap growing = `heap`.
              Counters that stayed at 0 are named in one line; --all lists them too. --provider adds an EventSource of the
              app's own; the ones of .NET, ASP.NET Core, HttpClient, sockets and DNS are always asked for. Counters made
              only with the newer System.Diagnostics.Metrics are not seen.
            """, CountersAsync) { Quiet = true, Flags = ["all"] },
    ];

    private static readonly string[] Known =
    [
        "System.Runtime", "Microsoft.AspNetCore.Hosting", "Microsoft-AspNetCore-Server-Kestrel", "Microsoft.AspNetCore.Http.Connections",
        "System.Net.Http", "System.Net.Sockets", "System.Net.NameResolution", "System.Net.Security",
    ];

    private sealed record Report(string Name, string Title, bool Counted, double Value, double Seconds, string Unit);

    private sealed class Series
    {
        public required Report Last;
        public double Min = double.MaxValue, Max = double.MinValue, Sum, Seconds;
        public int Count;
    }

    private static async Task<int> CountersAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "all");
        if (a.Positionals.Count != 1) return ctx.Fail("counters: which process? One pid or name.");
        var length = a.GetDuration("for") ?? TimeSpan.FromSeconds(5);
        if (length < TimeSpan.FromSeconds(2) || length > TimeSpan.FromMinutes(10)) return ctx.Fail("counters: --for is from 2s to 10m (the process reports once a second).");
        System.Text.RegularExpressions.Regex? grep = null;
        try
        {
            if (a.Get("grep") is { } g) grep = new(g, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        }
        catch (ArgumentException ex)
        {
            return ctx.Fail("counters: bad --grep pattern: " + ex.Message);
        }

        var matches = ProcessTools.Find(ProcessSnapshot.Take(), a.Positionals[0]);
        if (matches.Count == 0) return ctx.Fail($"counters: no process matches '{a.Positionals[0]}'.");
        var offered = EventPipe.Available();
        var candidates = matches.Where(m => offered.Contains(m.Pid)).ToList();
        if (candidates.Count == 0)
            return ctx.Fail($"counters: {matches[0].Name} ({matches[0].Pid}){(matches.Count > 1 ? $" and {matches.Count - 1} more" : "")} offers no .NET diagnostics port: it is not .NET Core 3 or later (.NET Framework has none), or DOTNET_EnableDiagnostics=0 is set for it.");
        var p = candidates.OrderByDescending(m => m.PrivateBytes).First();
        if (candidates.Count > 1) ctx.Out.WriteLine($"[{candidates.Count} .NET processes match; using the largest, pid {p.Pid}]");

        var seen = new Dictionary<(string provider, string name), Series>();
        var unread = 0;
        string? ended = null;
        var done = new TaskCompletionSource();
        var providers = Known.Concat(a.GetAll("provider")).Distinct(StringComparer.OrdinalIgnoreCase).Select(n => (n, ulong.MaxValue, 5u)).ToList();
        try
        {
            using var session = EventPipe.Start(p.Pid, providers, e =>
            {
                if (Parse(e.Payload) is not { } r)
                {
                    // The other events of these sources (a request began) are not counters. One that names a counter and cannot be read is said.
                    if (e.Payload.Length > 20 && EventPipe.Text(e.Payload, out _) is { Length: > 2 and < 80 } n && Known[0] == e.Provider && n.Contains('-')) Interlocked.Increment(ref unread);
                    return;
                }

                lock (seen)
                {
                    if (!seen.TryGetValue((e.Provider, r.Name), out var s)) seen[(e.Provider, r.Name)] = s = new Series { Last = r };
                    s.Last = r;
                    s.Count++;
                    var v = r.Counted && r.Seconds > 0 ? r.Value / r.Seconds : r.Value;
                    (s.Min, s.Max) = (Math.Min(s.Min, v), Math.Max(s.Max, v));
                    s.Sum += r.Value;
                    s.Seconds += r.Seconds;
                }
            }, why =>
            {
                ended = why;
                done.TrySetResult();
            }, "EventCounterIntervalSec=1");
            await Task.WhenAny(done.Task, Task.Delay(length + TimeSpan.FromMilliseconds(600), ctx.Ct)); // the last report comes a little after its second
            ctx.Ct.ThrowIfCancellationRequested();
            if (!done.Task.IsCompleted) ended = null;
        }
        catch (IOException ex)
        {
            return ctx.Fail($"counters: {p.Name} ({p.Pid}) does not answer on its diagnostics port: {ex.Message.TrimEnd('.')}{(Environment.IsPrivilegedProcess ? "" : " (one that runs as another user or elevated needs an elevated target)")}.");
        }

        List<((string provider, string name) key, Series s)> all;
        lock (seen) all = seen.Select(x => (x.Key, x.Value)).ToList();
        if (ended != null) ctx.Out.WriteLine($"[{ended} before the time was over]");
        if (all.Count == 0)
        {
            ctx.Out.WriteLine($"{p.Name} ({p.Pid}) reported no counter in {Format.Duration(length)}{(unread > 0 ? $" that could be read ({unread} reports in a form agentprobe does not know)" : "")}");
            return 1;
        }

        ctx.Out.WriteLine($"{p.Name} ({p.Pid}), {all.Max(x => x.s.Count)} reports, one a second:");
        var zero = new List<string>();
        var t = new Table("COUNTER", ">LAST", ">LOWEST", ">HIGHEST", ">IN ALL", "WHAT");
        var hidden = 0;
        foreach (var (key, s) in all.OrderBy(x => x.key.provider == Known[0] ? 0 : 1).ThenBy(x => x.key.provider, StringComparer.Ordinal).ThenBy(x => x.key.name, StringComparer.Ordinal))
        {
            var label = key.provider == Known[0] ? key.name : $"{key.provider}/{key.name}";
            if (grep != null && !grep.IsMatch(label) && !grep.IsMatch(s.Last.Title))
            {
                hidden++;
                continue;
            }

            if (!a.Flag("all") && grep == null && s.Min == 0 && s.Max == 0)
            {
                zero.Add(label);
                continue;
            }

            var r = s.Last;
            string N(double v) => r.Unit == "B" ? Format.Bytes((long)v) : v.ToString(Math.Abs(v) is > 0 and < 100 && v != Math.Floor(v) ? "0.##" : "0", CultureInfo.InvariantCulture);
            var last = r.Counted && r.Seconds > 0 ? r.Value / r.Seconds : r.Value;
            t.Add(label, N(last) + (r.Counted ? "/s" : ""), N(s.Min), N(s.Max), r.Counted ? N(s.Sum) : "", r.Title + (r.Unit is not ("" or "B") ? $" ({r.Unit}{(r.Counted ? " per second" : "")})" : ""));
        }

        if (t.Count > 0) ctx.Out.Write(t.ToString());
        if (zero.Count > 0) ctx.Out.WriteLine($"always 0: {string.Join(", ", zero)}");
        if (hidden > 0) ctx.Out.WriteLine($"[{hidden} counters do not match --grep]");
        if (unread > 0) ctx.Out.WriteLine($"[{unread} reports were in a form agentprobe does not know and are missing here]");
        return 0;
    }

    /// <summary>
    /// The payload of an "EventCounters" event: its fields one after the other, in one of two orders, a value that is
    /// measured or one that is counted. The event does not say which: the order is right when it uses up the payload
    /// to the last byte and the field that names the kind of counter agrees. Null: not a counter.
    /// </summary>
    private static Report? Parse(byte[] payload)
    {
        return Read(payload, counted: false) ?? Read(payload, counted: true);

        static Report? Read(ReadOnlySpan<byte> b, bool counted)
        {
            var at = 0;
            var ok = true;

            string Text(ReadOnlySpan<byte> b)
            {
                var end = at;
                while (end + 1 < b.Length && (b[end] != 0 || b[end + 1] != 0)) end += 2;
                if (end + 1 >= b.Length)
                {
                    ok = false;
                    return "";
                }

                var s = System.Text.Encoding.Unicode.GetString(b[at..end]);
                at = end + 2;
                return s;
            }

            double Double(ReadOnlySpan<byte> b)
            {
                if (at + 8 > b.Length) ok = false;
                if (!ok) return 0;
                at += 8;
                return BinaryPrimitives.ReadDoubleLittleEndian(b[(at - 8)..]);
            }

            int Int(ReadOnlySpan<byte> b)
            {
                if (at + 4 > b.Length) ok = false;
                if (!ok) return 0;
                at += 4;
                return BinaryPrimitives.ReadInt32LittleEndian(b[(at - 4)..]);
            }

            var name = Text(b);
            var title = Text(b);
            double value, seconds;
            string kind, unit;
            if (counted)
            {
                Text(b); // the time scale it asks to be shown in
                value = Double(b);
                seconds = BitConverter.Int32BitsToSingle(Int(b));
                Text(b); // metadata
                Text(b); // series
                kind = Text(b);
                unit = Text(b);
            }
            else
            {
                value = Double(b); // the mean of what was measured in the interval
                Double(b);
                Int(b);
                Double(b);
                Double(b);
                seconds = BitConverter.Int32BitsToSingle(Int(b));
                Text(b); // series
                kind = Text(b);
                Text(b); // metadata
                unit = Text(b);
            }

            return ok && at == b.Length && kind == (counted ? "Sum" : "Mean") && name.Length > 0 ? new Report(name, title.Length > 0 ? title : name, counted, value, seconds, unit) : null;
        }
    }
}
