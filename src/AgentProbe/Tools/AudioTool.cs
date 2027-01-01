using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>"Does it make a sound?" for somebody who cannot hear the PC, and whether the sound stops in between.</summary>
internal static class AudioTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("audio", "Desktop", "Is sound playing, from which program, and does it drop out",
            """
            audio [--for 3s]               the sound devices and the programs with a stream open, each with its level
            audio <name|pid> [--for 3s]    one program: exit 0 when it made a sound in that time, 1 when it did not
              The level of each device and program from the Windows volume mixer: the loudest moment (0 dB is full
              scale; -60 dB and below counts as silence). For a playback device also each silence of 10 ms or more
              between sounds, with when it began: a stutter, an interrupted stream. That is measured on the samples
              sent to the device (nothing is recorded), so it is about all programs together: let only the one in
              question play. Speech and music have pauses of their own; a steady test tone has none.
              Whether the speaker is on cannot be seen; a muted or turned down device or program is said. A program
              that plays past the mixer (exclusive mode, ASIO) has no level here. A recording device shows a level
              only while a program records from it. A device that goes away meanwhile is said; one that appears is not looked at.
            """, (ctx, args) => Task.FromResult(Audio(ctx, args))) { Quiet = true },
    ];

    private sealed class Heard
    {
        public float Peak;
        public bool WasActive;
        public double LostAt = -1;

        public bool Sounded => Peak > 0.001f; // -60 dB
    }

    private static int Audio(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args);
        var length = a.GetDuration("for") ?? TimeSpan.FromSeconds(3);
        if (length < TimeSpan.FromMilliseconds(200) || length > TimeSpan.FromMinutes(10)) return ctx.Fail("audio: --for is from 200ms to 10m.");
        var processes = ProcessSnapshot.Take();
        HashSet<int>? wanted = null;
        if (a.Positionals.Count > 0)
        {
            wanted = ProcessTools.Find(processes, a.Positionals[0]).Select(p => p.Pid).ToHashSet();
            if (wanted.Count == 0) return ctx.Fail($"audio: no process matches '{a.Positionals[0]}'.");
        }

        using var audio = AudioMeters.Open(out var error);
        if (audio == null) return ctx.Fail("audio: " + error);
        if (!audio.Endpoints.Any(e => !e.Capture)) ctx.Out.WriteLine("NO playback device is active: nothing can be heard on this PC" + (audio.Endpoints.Count > 0 ? " (recording devices only)" : ""));
        if (audio.Endpoints.Count == 0) return 1;

        var devices = audio.Endpoints.ToDictionary(e => e, _ => new Heard());
        var streams = audio.Endpoints.SelectMany(e => e.Streams).ToDictionary(s => s, _ => new Heard());
        var samples = audio.Endpoints.Where(e => !e.Capture).ToDictionary(e => e, audio.Listen);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var start = System.Diagnostics.Stopwatch.GetTimestamp() / (double)System.Diagnostics.Stopwatch.Frequency;
        double longest = 0, before = 0, looked = 0;
        while (sw.Elapsed < length && !ctx.Ct.IsCancellationRequested)
        {
            var t = sw.Elapsed.TotalSeconds;
            longest = Math.Max(longest, t - before);
            before = t;
            if (t - looked > 0.25)
            {
                // A program that begins to play while this listens.
                looked = t;
                foreach (var s in audio.Endpoints.SelectMany(audio.LookForStreams)) streams[s] = new Heard();
            }

            foreach (var (e, h) in devices)
            {
                h.Peak = Math.Max(h.Peak, e.Peak());
                if (e.Lost && h.LostAt < 0) h.LostAt = t;
            }

            foreach (var (s, h) in streams)
            {
                s.Refresh();
                h.WasActive |= s.Active;
                h.Peak = Math.Max(h.Peak, s.Peak());
            }

            foreach (var l in samples.Values) l?.Read(start);
            Thread.Sleep(5);
        }

        foreach (var l in samples.Values) l?.Stop();
        static string Db(float peak) => peak <= 0.001f ? "silent" : $"{20 * Math.Log10(peak):0} dB";
        static string Volume(float v, bool muted) => muted ? "MUTED" : $"volume {v * 100:0}%";
        var names = processes.ToDictionary(p => p.Pid, p => p.Name);
        foreach (var p in ProcessSnapshot.Take()) names[p.Pid] = p.Name;
        if (wanted != null) foreach (var p in ProcessTools.Find(ProcessSnapshot.Take(), a.Positionals[0])) wanted.Add(p.Pid); // started meanwhile
        var said = false;
        var sounded = false;
        foreach (var (e, h) in devices.OrderBy(d => d.Key.Capture).ThenByDescending(d => d.Key.Default))
        {
            var shown = e.Streams.Where(s => wanted == null ? streams[s].WasActive || streams[s].Sounded : wanted.Contains(s.Pid)).ToList();
            if (wanted != null && shown.Count == 0) continue;
            ctx.Out.WriteLine($"{(e.Capture ? "record" : "play"),-6} {e.Name}{(e.Default ? " (default)" : "")}  {Volume(e.Volume, e.Muted)}  {Db(h.Peak)}{(h.Sounded ? Breaks(samples.GetValueOrDefault(e)) : "")}{(h.LostAt >= 0 ? $"; ! the device stopped answering at {h.LostAt:0.0}s (unplugged, or its settings changed): what came after that is not known" : "")}");
            foreach (var s in shown)
            {
                var m = streams[s];
                said = true;
                sounded |= m.Sounded && !e.Capture;
                ctx.Out.WriteLine($"  {(s.SystemSounds ? "Windows' own sounds" : $"{names.GetValueOrDefault(s.Pid, "?")} ({s.Pid})")}  {Volume(s.Volume, s.Muted)}  {Db(m.Peak)}{(m.WasActive ? "" : ", its stream is stopped")}");
            }
        }

        if (wanted != null && !said) ctx.Out.WriteLine($"{a.Positionals[0]} has no stream open on any sound device: it plays nothing through Windows' mixer");
        else if (wanted == null && !streams.Values.Any(h => h.Sounded))
            ctx.Out.WriteLine(devices.Any(d => !d.Key.Capture && d.Value.Sounded) ? "a device played a sound, but which program it was from was not seen" : $"no program {(devices.Values.Any(h => h.LostAt >= 0) ? "was heard" : "made a sound")} in {Format.Duration(length)}");
        if (devices.Values.Any(h => h.LostAt >= 0)) ctx.Out.WriteLine("[a device went away while this listened: the sound may have moved to another one, which was not looked at. Run `audio` again]");
        if (longest > 0.8) ctx.Out.WriteLine($"[the target stood still for {longest:0.0}s while measuring: samples were lost, and silences of that time may not be real]");
        return wanted == null || sounded ? 0 : 1;
    }

    /// <summary>When the device played, and the silences in between.</summary>
    private static string Breaks(AudioLoopback? l)
    {
        if (l == null) return "; its samples could not be read: whether it broke off in between is not known";
        if (l.FirstSound < 0) return "";
        var span = $"from {Math.Max(0, l.FirstSound):0.0}s to {l.LastSound:0.0}s";
        return l.Gaps.Count == 0 ? $"; {span} without a break"
            : $"; {span} with {l.Gaps.Count} silence{(l.Gaps.Count == 1 ? "" : "s")} in between: {string.Join(", ", l.Gaps.Take(10).Select(g => $"{g.length * 1000:0} ms at {g.at:0.00}s"))}{(l.Gaps.Count > 10 ? $", ... ({l.Gaps.Sum(g => g.length):0.0}s in all)" : "")}";
    }
}
