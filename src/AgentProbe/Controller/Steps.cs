using System.Diagnostics;
using System.Text;
using AgentProbe.Tools;
using AgentProbe.Util;

namespace AgentProbe.Controller;

/// <summary>
/// <c>agentprobe run steps.txt</c>: a list of agentprobe commands, run one after the other until one fails.
/// <para>
/// Every command an agent runs is a turn of its own, and each turn carries the whole conversation again. A test
/// that is "push the build, start it, wait for the window, press three buttons, check the status line" is eight
/// turns when typed one by one and one turn as a step file; run again after the next fix it is one more. So the
/// answer is short when all went well (one line, plus the output of the steps marked <c>show</c>), and when a
/// step fails it is that step's output with what is on the target's screen at that moment.
/// </para>
/// </summary>
internal static partial class Steps
{
    public const string Usage = """
        run <steps-file | ->  [--no-evidence]
        run <steps-file | ->  --repeat 200 | --for 2h  [--keep-going] [--watch MyApp]
        run <steps-file | ->  --on PC1,PC2[,...]  [any of the above]
          Runs the agentprobe commands in a file (or from stdin with -), one per line, in order, and stops at the
          first that fails (exit code not 0). Lines are what you would type after `agentprobe`:
              push .\bin\Release app
              start --replace MyApp.exe --exe app\MyApp.exe
              wait --window "MyApp" --timeout 30s
              ui click "Open"
              expect --ui "#status" --has Loaded
              show ui get "#result"
          Blank lines and lines starting with # are skipped. In front of a command:
              show   print this step's output (the others print nothing when they succeed)
              try    a failure of this step does not stop the run (it is counted and named at the end)
          `sleep 500ms` pauses. -t before or after `run` names the target for every step; a step's own -t wins.
          All well: one line ("ok: 6 steps in 8.2s") after the output of the `show` steps; notes agentprobe itself
          adds in [brackets] (a crash on the target, a system dialog) are kept. A failed step: its number, command
          and output, then the target's `windows` and a screenshot's path as evidence (--no-evidence leaves those
          out), and how many steps were not run. The exit code is the failed step's.
          Every line is checked before the first runs: a line that is not a command means nothing is run.
          --repeat N, --for TIME (or both: whichever ends first) run the whole list again and again, for a bug that
          comes once in a hundred times. It stops at the first round that fails, with that round's number and the
          evidence of that moment; --keep-going goes on and counts (a round that fails ends at its failed step). Only
          that round's `show` output is printed, or the last round's when all went well. The answer gives how long a
          round took, and each step that got slower from the first rounds to the last. {n} in a step is the round's
          number. --on runs the list on several PCs at the same time and compares them: one line for each PC with how
          it ended, how long it took and the step that failed, then what the failed ones said, and the `show` steps
          that answered differently. The exit code is 0 when all passed. --watch MyApp adds `watch`'s report of that program over all rounds: its memory and handles per
          minute, and whether it leaks. --on takes 2 to 16 PCs, and no step may name a target itself. --keep-going
          still stops when the PC is gone (exit 3, 75) or paused (5), and says so. Ctrl+C ends --repeat and --for after the
          round that is running, with the report; a second one ends it at once. --watch is refused while a `watch` runs there.
          Quotes: 'text' or "text"; inside them a doubled quote is one ('it''s'), and \" is refused: '{"a": 1}'.
        """;

    // One at a time in a process: a run borrows the console's writers to collect what each step prints.
    private static readonly SemaphoreSlim Gate = new(1, 1);

    private sealed record Step(int No, string Text, string[] Argv, bool Show, bool Try);

    public static async Task<int> RunAsync(string[] args, string? target, TextWriter output)
    {
        if (args.Contains("--help") || args.Contains("-h"))
        {
            output.WriteLine(Usage.TrimEnd());
            return 0;
        }

        var a = ArgParser.Parse(args, "no-evidence", "keep-going");
        var evidence = !a.Flag("no-evidence");
        var files = args.Contains("-") ? ["-"] : a.Positionals;
        string? unknown = null;
        for (var i = 0; i < args.Length && unknown == null; i++)
        {
            if (args[i] is "--repeat" or "--for" or "--watch" or "--on")
            {
                // Its value, whatever it begins with. Without one, --repeat would be "again and again without end".
                if (++i >= args.Length) throw new UsageException($"{args[i - 1]} needs a value after it. Nothing was run.");
            }
            else if (args[i].Length > 1 && args[i][0] == '-' && args[i].Split('=')[0] is not ("--no-evidence" or "--repeat" or "--for" or "--keep-going" or "--watch" or "--on")) unknown = args[i];
        }

        if (files.Count != 1 || unknown != null)
        {
            Console.Error.WriteLine((unknown != null ? $"run: unknown option '{unknown}'. Nothing was run. " : "") + "usage: agentprobe run <steps-file | -> [--repeat N | --for TIME]   (see `agentprobe run --help`)");
            return 2;
        }

        Rounds? rounds = null;
        if (a.Has("repeat") || a.Has("for"))
        {
            var count = a.GetInt("repeat", int.MaxValue);
            if (count < 1) throw new UsageException("--repeat wants a number of rounds from 1. Nothing was run.");
            rounds = new Rounds(count, a.GetDuration("for"), a.Flag("keep-going"), a.Get("watch"));
        }
        else if (a.Flag("keep-going") || a.Has("watch"))
        {
            throw new UsageException("--keep-going and --watch go with --repeat or --for. Nothing was run.");
        }

        string text;
        if (files[0] == "-")
        {
            // By its bytes, like a script: what is piped in is UTF-8 more often than it is in the console's code page.
            if (Console.IsInputRedirected || Cli.StdinTaken)
            {
                if (Cli.ReadStdin("run") is not { } piped) return 2;
                text = piped;
            }
            else
            {
                text = await Console.In.ReadToEndAsync(); // typed
            }
        }
        else if (!File.Exists(files[0]))
        {
            Console.Error.WriteLine($"run: steps file not found: {files[0]}");
            return 2;
        }
        else
        {
            text = Cli.DecodeScript(await File.ReadAllBytesAsync(files[0]), Cli.AnsiEncoding());
        }

        if (a.Has("on")) return await OnSeveralAsync(text, a.Get("on") ?? "", args, output);
        return await RunTextAsync(text, target, output, evidence, rounds);
    }

    /// <summary>
    /// The same steps on several PCs at once. Each runs in a process of its own (a run borrows the console of its
    /// process), and their answers are put side by side.
    /// </summary>
    private static async Task<int> OnSeveralAsync(string text, string on, string[] args, TextWriter output)
    {
        var targets = on.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (targets.Count < 2) throw new UsageException("--on wants the names of two or more PCs: --on LAB-PC01,LAB-PC02 (`list` has them). Nothing was run.");
        if (targets.Count > 16) throw new UsageException("--on: at most 16 PCs at a time. Nothing was run.");

        // A line that is no command, or one with a target of its own, is found before any PC does anything.
        var steps = new List<Step>();
        var lineNo = 0;
        foreach (var raw in text.Replace("\r\n", "\n").Split('\n'))
        {
            lineNo++;
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#') continue;
            var (step, error) = Parse(line, steps.Count + 1);
            if (step == null || TargetOf(step.Argv) != null)
            {
                output.WriteLine($"run: line {lineNo}: {(step == null ? error : "names a target of its own (-t), which does not go with --on.")} Nothing was run.");
                return 2;
            }

            steps.Add(step);
        }

        // The runs end with this process, however it ends: nobody would get what they say. Ctrl+C does not reach them
        // (each has a console of its own): with --repeat and --for the first one is passed on, and ends them after their
        // round, with their reports.
        using var together = new ChildGroup();
        var stopName = $"Local\\{AppInfo.Name}-run-{Guid.NewGuid():N}";
        using var stopAfterRound = new EventWaitHandle(false, EventResetMode.ManualReset, stopName);
        var again = args.Any(x => x.Split('=')[0] is "--repeat" or "--for");
        var pressed = false;
        ConsoleCancelEventHandler onStop = (_, e) =>
        {
            if (pressed || !again) return;
            (e.Cancel, pressed) = (true, true);
            stopAfterRound.Set();
        };
        Console.CancelKeyPress += onStop;
        try
        {
            var rest = new List<string>();
            for (var i = 0; i < args.Length; i++)
            {
                if (args[i] == "--on") i++;
                else if (!args[i].StartsWith("--on=", StringComparison.Ordinal) && args[i].StartsWith("--", StringComparison.Ordinal))
                {
                    rest.Add(args[i]);
                    if (args[i] is "--repeat" or "--for" or "--watch" && i + 1 < args.Length) rest.Add(args[++i]);
                }
            }

            var runs = await Task.WhenAll(targets.Select(t => OnOneAsync(t, text, rest, together, stopName)));
            var table = new Table("PC", "RESULT", ">TOOK", "SUMMARY");
            foreach (var r in runs) table.Add(r.target, r.code == 0 ? "ok" : $"FAILED ({r.code})", Format.Duration(r.took), Format.Clip(Summary(r.text, r.code), 130));
            output.Write(table.ToString());

            // What agentprobe added to a step on a PC that passed (a crash that Windows logged meanwhile): a PC that
            // failed has its whole answer below, a PC that passed only has these lines.
            foreach (var r in runs.Where(r => r.code == 0))
                foreach (var note in r.text.Split('\n').Where(l => NoteLine().IsMatch(l)))
                    output.WriteLine($"[{r.target}] {note}");
            var failed = runs.Where(r => r.code != 0).ToList();
            foreach (var r in failed) output.WriteLine($"=== {r.target}\n{r.text.TrimEnd()}");

            // What the steps marked `show` said, where the PCs that passed do not agree.
            var asked = steps.Where(s => s.Show).ToList();
            var shown = runs.Where(r => r.code == 0).Select(r => (r.target, steps: Shown(r.text, asked))).ToList();
            if (shown.Count > 0)
            {
                for (var n = 0; n < asked.Count; n++)
                {
                    if (shown.Select(s => s.steps[n].step).FirstOrDefault(x => x != null) is not { } step) continue; // it failed everywhere, and was allowed to (try)
                    var answers = shown.Select(s => (s.target, text: s.steps[n].answer ?? "(nothing: it failed)")).GroupBy(x => x.text).ToList();
                    if (answers.Count == 1) output.WriteLine($"> {step}\n{(shown.Count > 1 ? $"[the same on {shown.Count} PCs]\n" : "")}{answers[0].Key}");
                    else
                    {
                        output.WriteLine($"> {step}   DIFFERENT:");
                        foreach (var g in answers) output.WriteLine($"[{string.Join(", ", g.Select(x => x.target))}]\n{g.Key}");
                    }
                }
            }

            // What a run says after its "ok": how long the rounds took, and the report of --watch.
            foreach (var g in runs.Where(r => r.code == 0).Select(r => (r.target, text: AfterOk(r.text))).Where(r => r.text.Length > 0).GroupBy(r => r.text))
                output.WriteLine($"[{string.Join(", ", g.Select(x => x.target))}]\n{g.Key}");

            output.WriteLine(failed.Count == 0 ? $"ok on all {runs.Length} PCs" : $"{runs.Length - failed.Count} of {runs.Length} PCs passed");
            return failed.Count == 0 ? 0 : failed[0].code;
        }
        finally
        {
            Console.CancelKeyPress -= onStop;
        }
    }

    private const string StopVariable = "AGENTPROBE_RUN_STOP"; // names the event that tells a run of --on to end after its round

    private static async Task<(string target, int code, TimeSpan took, string text)> OnOneAsync(string target, string steps, List<string> options, ChildGroup together, string stopName)
    {
        var start = new ProcessStartInfo(AppInfo.ExePath)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false), StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var word in new[] { "-t", target, "run", "-" }.Concat(options)) start.ArgumentList.Add(word);
        start.Environment[StopVariable] = stopName;
        var sw = Stopwatch.StartNew();
        using var p = Process.Start(start) ?? throw new InvalidOperationException("the run could not be started");
        together.Add(p); // before it has its steps: it does nothing until they have all come
        var reading = Task.WhenAll(p.StandardOutput.ReadToEndAsync(), p.StandardError.ReadToEndAsync());
        try
        {
            await p.StandardInput.WriteAsync(steps);
            p.StandardInput.Close();
        }
        catch (IOException)
        {
            // it has ended already: what it said tells why
        }

        var texts = await reading;
        await p.WaitForExitAsync();
        return (target, p.ExitCode, sw.Elapsed, (texts[0] + texts[1]).Replace("\r\n", "\n"));
    }

    /// <summary>Processes that end when this object, or this process, does. What they start themselves (agentprobe's background process) is not in it and stays.</summary>
    private sealed partial class ChildGroup : IDisposable
    {
        private readonly nint _job = CreateJobObjectW(0, 0);

        public unsafe ChildGroup()
        {
            var info = stackalloc byte[144]; // JOBOBJECT_EXTENDED_LIMIT_INFORMATION
            new Span<byte>(info, 144).Clear();
            *(uint*)(info + 16) = 0x2000 | 0x1000; // LimitFlags: KILL_ON_JOB_CLOSE, SILENT_BREAKAWAY_OK
            SetInformationJobObject(_job, 9, info, 144); // JobObjectExtendedLimitInformation
        }

        public void Add(Process p) => AssignProcessToJobObject(_job, p.Handle);

        public void Dispose() => CloseHandle(_job);

        [System.Runtime.InteropServices.LibraryImport("kernel32.dll")]
        private static partial nint CreateJobObjectW(nint attributes, nint name);

        [System.Runtime.InteropServices.LibraryImport("kernel32.dll")]
        private static unsafe partial int SetInformationJobObject(nint job, int infoClass, void* info, uint length);

        [System.Runtime.InteropServices.LibraryImport("kernel32.dll")]
        private static partial int AssignProcessToJobObject(nint job, nint process);

        [System.Runtime.InteropServices.LibraryImport("kernel32.dll")]
        private static partial int CloseHandle(nint handle);
    }

    /// <summary>The one line that says how a run ended.</summary>
    private static string Summary(string text, int code)
    {
        var lines = text.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        return (code == 0 ? lines.LastOrDefault(l => l.StartsWith("ok: ", StringComparison.Ordinal)) : lines.FirstOrDefault(l => l.Contains(" FAILED ", StringComparison.Ordinal))) ?? lines.FirstOrDefault() ?? "no answer";
    }

    /// <summary>
    /// The answers of the `show` steps in a run's output, in the order of the steps: the step as it was run ({n} filled
    /// in) and what it said, or nulls for one that is not there. A step's output can look like anything, so a line ends
    /// an answer only when it is the next step's own line or the run's last "ok".
    /// </summary>
    private static (string? step, string? answer)[] Shown(string text, List<Step> asked)
    {
        var result = new (string? step, string? answer)[asked.Count];
        var headers = asked.Select(s => new System.Text.RegularExpressions.Regex("^" + System.Text.RegularExpressions.Regex.Escape(s.Text).Replace("\\{n}", "[0-9]+", StringComparison.Ordinal) + "$")).ToList();
        var lines = text.TrimEnd('\n').Split('\n').ToList();
        var end = lines.FindLastIndex(l => OkLine().IsMatch(l));
        var at = -1;
        foreach (var l in lines.Take(end < 0 ? lines.Count : end))
        {
            var next = l.StartsWith("> ", StringComparison.Ordinal) ? headers.FindIndex(at + 1, h => h.IsMatch(l[2..])) : -1;
            if (next >= 0) result[at = next] = (l[2..], null);
            else if (at >= 0 && !NoteLine().IsMatch(l)) result[at].answer = result[at].answer is { } before ? before + "\n" + l : l;
        }

        for (var i = 0; i < result.Length; i++)
            if (result[i].step != null) result[i].answer ??= "";
        return result;
    }

    private static string AfterOk(string text)
    {
        var lines = text.TrimEnd('\n').Split('\n').ToList();
        var end = lines.FindLastIndex(l => OkLine().IsMatch(l));
        return end < 0 ? "" : string.Join('\n', lines.Skip(end + 1).Where(l => !NoteLine().IsMatch(l))); // notes are printed above
    }

    [System.Text.RegularExpressions.GeneratedRegex(@"^ok: \d+ (step|round)s? ")]
    private static partial System.Text.RegularExpressions.Regex OkLine();

    public static async Task<int> RunTextAsync(string text, string? target, TextWriter output, bool evidence = true, Rounds? rounds = null)
    {
        var steps = new List<Step>();
        var lineNo = 0;
        foreach (var raw in text.Replace("\r\n", "\n").Split('\n'))
        {
            lineNo++;
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#') continue;
            var (step, error) = Parse(line, steps.Count + 1);
            if (step == null)
            {
                output.WriteLine($"run: line {lineNo}: {error} Nothing was run.");
                return 2;
            }

            steps.Add(step);
        }

        if (steps.Count == 0)
        {
            output.WriteLine("run: no steps (the file has only blank lines and comments). Nothing was run.");
            return 2;
        }

        await Gate.WaitAsync(Cli.CallCancelled.Value);
        try
        {
            return rounds == null ? await RunStepsAsync(steps, target, output, evidence) : await RepeatAsync(steps, target, output, evidence, rounds);
        }
        finally
        {
            Gate.Release();
        }
    }

    internal sealed record Rounds(int Count, TimeSpan? For, bool KeepGoing, string? Watch);

    /// <summary>The whole list again and again, until a round fails, the rounds are done or the time is up.</summary>
    private static async Task<int> RepeatAsync(List<Step> steps, string? target, TextWriter output, bool evidence, Rounds rounds)
    {
        if (rounds.Watch != null)
        {
            var (code, all, _) = await RunOneAsync(["watch", "start", rounds.Watch, "--if-none"], target);
            if (code != 0)
            {
                output.WriteLine($"run --watch: {all.TrimEnd()} Nothing was run.");
                return code;
            }
        }

        var total = Stopwatch.StartNew();
        var times = new List<double[]>(); // per good round: seconds of each step
        var failed = new List<(int round, int step, int code, string text)>();
        var noted = new List<(int round, int step, string note)>(); // what agentprobe added to a step that went well
        var failedAfter = TimeSpan.Zero;
        var lastGood = 0;
        var (done, firstFailure, last) = (0, "", "");
        var result = 0;
        var gone = false;
        var stop = false;
        using var told = Environment.GetEnvironmentVariable(StopVariable) is { Length: > 0 } stopName && EventWaitHandle.TryOpenExisting(stopName, out var there) ? there : null; // a run of --on
        ConsoleCancelEventHandler onStop = (_, e) => (e.Cancel, stop) = (!stop, true); // the first Ctrl+C ends after this round, with the report
        Console.CancelKeyPress += onStop;
        try
        {
            for (var n = 1; n <= rounds.Count && !stop && (rounds.For is not { } time || total.Elapsed < time || n == 1); n++)
            {
                var number = n.ToString(System.Globalization.CultureInfo.InvariantCulture);
                var round = steps.Select(s => s with { Argv = [.. s.Argv.Select(w => w.Replace("{n}", number, StringComparison.Ordinal))], Text = s.Text.Replace("{n}", number, StringComparison.Ordinal) }).ToList();
                var text = new StringWriter { NewLine = "\n" };
                var took = new double[steps.Count];
                var at = 0;
                var code = await RunStepsAsync(round, target, text, evidence && failed.Count == 0, (step, seconds) => (took[step - 1], at) = (seconds, step), (step, note) => noted.Add((n, step, note)));
                done = n;
                if (told?.WaitOne(0) == true) stop = true;
                if (code == 0)
                {
                    times.Add(took);
                    (last, lastGood) = (text.ToString(), n);
                    continue;
                }

                failed.Add((n, at, code, round[at - 1].Text));
                if (failed.Count == 1) (firstFailure, result, failedAfter) = (text.ToString(), code, total.Elapsed);
                if (!rounds.KeepGoing) break;
                if (gone = await GoneAsync(round[at - 1].Argv, target, code)) break; // not a failure of the test
            }
        }
        finally
        {
            Console.CancelKeyPress -= onStop;
        }

        if (failed.Count > 0)
        {
            output.WriteLine($"round {failed[0].round} FAILED after {Format.Duration(failedAfter)}:");
            output.Write(firstFailure);
        }
        else
        {
            // What `show` printed in the last round, without its own "ok" line.
            output.Write(string.Join('\n', last.TrimEnd('\n').Split('\n').SkipLast(1)) is { Length: > 0 } shown ? shown + "\n" : "");
        }

        output.WriteLine(failed.Count == 0
            ? $"ok: {done} round{(done == 1 ? "" : "s")} of {steps.Count} steps in {Format.Duration(total.Elapsed)}{(stop ? " (stopped with Ctrl+C)" : "")}"
            : $"{done - failed.Count} of {done} rounds passed, {failed.Count} failed{(gone ? $" (stopped there: the PC cannot be reached or is paused, exit {failed[^1].code})" : rounds.KeepGoing ? stop ? " (stopped with Ctrl+C)" : "" : " (stopped there; --keep-going counts how often)")}");
        if (failed.Count > 1)
            foreach (var g in failed.GroupBy(f => (f.step, f.code)).OrderByDescending(g => g.Count()).Take(6))
                output.WriteLine($"  step {g.Key.step} (exit {g.Key.code}) x{g.Count()}, rounds {string.Join(", ", g.Take(8).Select(f => f.round))}{(g.Count() > 8 ? ", ..." : "")}: {Format.Clip(g.First().text, 80)}");

        // What agentprobe added in the rounds whose output is not printed above (a crash that Windows logged in
        // round 3 of 200 is the thing such a run is for).
        var shownRound = failed.Count > 0 ? failed[0].round : lastGood;
        var earlier = noted.Where(x => x.round != shownRound).GroupBy(x => x.note).ToList();
        foreach (var g in earlier.Take(12))
        {
            var where = g.Select(x => x.round).Distinct().ToList();
            output.WriteLine($"round {string.Join(", ", where.Take(8))}{(where.Count > 8 ? ", ..." : "")} step {g.First().step}: {g.Key}");
        }

        if (earlier.Count > 12) output.WriteLine($"({earlier.Count - 12} more notes of other rounds are not shown)");
        Slower(output, steps, times);
        if (rounds.Watch != null)
        {
            var (_, report, _) = await RunOneAsync(["watch", "stop"], target);
            output.WriteLine(report.TrimEnd());
        }

        return result;
    }

    /// <summary>How long a round took, and the steps that took longer in the last rounds than in the first ones.</summary>
    private static void Slower(TextWriter output, List<Step> steps, List<double[]> times)
    {
        if (times.Count < 2) return;
        static double Median(IEnumerable<double> v) => v.Order().ToList() is var s && s.Count % 2 == 1 ? s[s.Count / 2] : (s[(s.Count / 2) - 1] + s[s.Count / 2]) / 2;
        static string Sec(double s) => Format.Duration(TimeSpan.FromSeconds(s));
        var sums = times.Select(t => t.Sum()).ToList();
        output.WriteLine($"a round took {Sec(Median(sums))} (median; {Sec(sums.Min())} to {Sec(sums.Max())})");
        if (times.Count < 9) return; // too few to compare a first third with a last one
        var third = times.Count / 3;
        for (var i = 0; i < steps.Count; i++)
        {
            var (first, final) = (Median(times.Take(third).Select(t => t[i])), Median(times.TakeLast(third).Select(t => t[i])));
            if (final > first * 1.5 && final - first > 0.2) output.WriteLine($"  slower over time: step {i + 1} took {Sec(first)} in the first {third} rounds and {Sec(final)} in the last {third}: {Format.Clip(steps[i].Text, 80)}");
        }
    }

    /// <param name="noted">Called for each note agentprobe added to a step that went well (see <see cref="NoteStart"/>).</param>
    private static async Task<int> RunStepsAsync(List<Step> steps, string? target, TextWriter output, bool evidence, Action<int, double>? took = null, Action<int, string>? noted = null)
    {
        var total = Stopwatch.StartNew();
        var allowed = new List<string>();
        foreach (var step in steps)
        {
            var sw = Stopwatch.StartNew();
            var (code, all, notes) = await RunOneAsync(step.Argv, target);
            took?.Invoke(step.No, sw.Elapsed.TotalSeconds);
            if (code == 0)
            {
                foreach (var note in notes) noted?.Invoke(step.No, note);
                if (step.Show)
                {
                    output.WriteLine($"> {step.Text}");
                    if (all.Length > 0) output.WriteLine(all.TrimEnd('\n'));
                }
                else
                {
                    foreach (var note in notes) output.WriteLine($"step {step.No} ({Format.Clip(step.Text, 50)}): {note}");
                }

                continue;
            }

            if (step.Try)
            {
                allowed.Add($"step {step.No} exit {code}");

                // Its own output is not printed, but what the target added about something else (a crash) is said once only.
                foreach (var note in notes.Where(l => NoteStart().IsMatch(l)))
                {
                    noted?.Invoke(step.No, note);
                    output.WriteLine($"step {step.No} ({Format.Clip(step.Text, 50)}): {note}");
                }

                continue;
            }

            output.WriteLine($"step {step.No} of {steps.Count} FAILED (exit {code}): {step.Text}");
            if (all.Length > 0) output.WriteLine(all.TrimEnd('\n'));

            // What the target shows at this moment, while it still shows it. Not when the target could not be
            // reached or its person said "not now": there is nothing to look at, or nothing may be run.
            if (evidence && !await GoneAsync(step.Argv, target, code))
            {
                var (wCode, windows, _) = await RunOneAsync(["windows"], TargetOf(step.Argv) ?? target);
                if (wCode == 0) output.WriteLine("--- windows on the target now\n" + windows.TrimEnd('\n'));
                var (sCode, shot, _) = await RunOneAsync(["screenshot", "--scale", "0.5"], TargetOf(step.Argv) ?? target);
                var saved = shot.Split('\n').FirstOrDefault(l => l.StartsWith("saved: ", StringComparison.Ordinal));
                if (sCode == 0 && saved != null) output.WriteLine("--- screenshot of the target now: " + saved[7..].Trim() + "  (look at it only if the lines above do not explain the failure)");
            }

            var left = steps.Count - step.No;
            if (left > 0) output.WriteLine($"{left} step{(left == 1 ? " was" : "s were")} not run ({step.No + 1}{(left > 1 ? "-" + steps.Count : "")}).");
            return code;
        }

        output.WriteLine($"ok: {steps.Count} step{(steps.Count == 1 ? "" : "s")} in {Format.Duration(total.Elapsed)}" +
                         (allowed.Count > 0 ? $"; failed but allowed to (try): {string.Join(", ", allowed)}" : ""));
        return 0;
    }

    /// <summary>
    /// Did the step end because the PC is gone (3, 75) or paused (5)? A program that was run there can end with the same
    /// numbers: then the PC is asked.
    /// </summary>
    private static async Task<bool> GoneAsync(string[] argv, string? target, int code)
    {
        if (code is not (3 or 5 or 75)) return false;
        return CommandOf(argv) is not ("exec" or "result") || (await RunOneAsync(["windows"], TargetOf(argv) ?? target)).code is 3 or 5 or 75;
    }

    /// <summary>
    /// The target a step names for itself, or null: -t where the command line reads it (see Cli.ExtractGlobals), which
    /// is before the command and after it up to a lone --, for exec and start only up to the command text.
    /// </summary>
    private static string? TargetOf(string[] argv)
    {
        string? found = null;
        var command = -1;
        for (var i = 0; i < argv.Length; i++)
        {
            var w = argv[i];
            if (w.StartsWith("--target=", StringComparison.Ordinal) && command >= 0) found = w[9..];
            else if (w is "-t" or "--target")
            {
                if (i + 1 < argv.Length) found = argv[++i];
            }
            else if (command < 0)
            {
                if (w is "-o" or "--out") i++;
                else if (w != "--full") command = i;
            }
            else if (w == "--") break;
            else if (argv[command].ToLowerInvariant() is "exec" or "start" && w is not ("--full" or "-o" or "--out") && !w.StartsWith("-o=", StringComparison.Ordinal) && !w.StartsWith("--out=", StringComparison.Ordinal))
            {
                var words = CommandLine.ExecOption(argv[command].ToLowerInvariant(), w);
                if (words == 0) break; // the command text, or -f, --exe and --lnk with what belongs to them
                i += words - 1;
            }
            else if (w is "-o" or "--out") i++;
        }

        return found;
    }

    /// <summary>The first word of a command line that is not -t, -o, --full or a value of those: the command's name.</summary>
    internal static string CommandOf(string[] argv)
    {
        for (var i = 0; i < argv.Length; i++)
        {
            if (argv[i] is "-t" or "--target" or "-o" or "--out") i++;
            else if (argv[i] != "--full") return argv[i].ToLowerInvariant();
        }

        return "";
    }

    /// <summary>
    /// One command line as it is typed after `agentprobe`, run as the command line runs it, with what it prints
    /// returned. The MCP door: a command given there is read by the same code as one typed in a shell (-t after the
    /// command, a quoted command for exec, pull's local path, compare, name), not by a second reader that knows less.
    /// </summary>
    public static async Task<(int code, string text, string command)> RunLineAsync(string line, string? target)
    {
        var (step, error) = Parse(line.Trim(), 1);
        if (step == null) return (2, error + " Nothing was run.\n", "");
        var (code, all, _) = await RunOneAsync(step.Argv, target);
        return (code, all, CommandOf(step.Argv));
    }

    /// <summary>Runs one command as the command line would, with what it prints collected instead of shown.</summary>
    private static async Task<(int code, string all, List<string> notes)> RunOneAsync(string[] argv, string? target)
    {
        if (argv.Length > 0 && argv[0] == "sleep")
        {
            await Task.Delay(ArgParser.ParseDuration(argv.Length > 1 ? argv[1] : "1s") ?? TimeSpan.FromSeconds(1), Cli.CallCancelled.Value);
            return (0, "", []);
        }

        // (list and compare are about no one PC: they do not take the target of the run.)
        if (target != null && TargetOf(argv) == null && CommandOf(argv) is not ("list" or "targets" or "compare")) argv = ["-t", target, .. argv];
        var all = new StringBuilder();
        var errors = new StringBuilder();
        var outWriter = new CallbackWriter(s =>
        {
            lock (all) all.Append(s);
        });
        var errWriter = new CallbackWriter(s =>
        {
            lock (all)
            {
                all.Append(s);
                errors.Append(s);
            }
        });
        int code;
        try
        {
            // Only what this call prints is collected: another call in this process (MCP serves several at a time) keeps its own.
            using (ConsoleCapture.Begin(outWriter, errWriter)) code = await Cli.DispatchAsync(argv);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !Cli.CallCancelled.Value.IsCancellationRequested)
        {
            // Whatever it was, it is this step that failed: `try`, the evidence and the steps left over go by that.
            all.Append(ex.Message).Append('\n');
            code = 1;
        }

        // What agentprobe itself adds to a command's answer is in [brackets]: a crash that was logged meanwhile, a log
        // line that was followed, a window that stopped responding, a system dialog that is waiting (on stdout), and
        // warnings (on stderr). Those are worth a line even when the step succeeded.
        static bool Bracketed(string l) => l.StartsWith('[') && l.EndsWith(']');
        var notes = all.ToString().Split('\n').Select(l => l.TrimEnd())
            .Where(l => Bracketed(l) && NoteStart().IsMatch(l)).Concat(errors.ToString().Split('\n').Select(l => l.TrimEnd()).Where(Bracketed)).Distinct().ToList();
        return (code, all.ToString(), notes);
    }

    /// <summary>The notes the target adds to any command's answer on stdout (see TargetSession: CrashNotes, SessionNotes, SystemPrompts).</summary>
    [System.Text.RegularExpressions.GeneratedRegex(@"^\[(blackbox kept |device ""|Windows logged (this|(at least )?\d+ crashes and hangs) on the target|.*, which is followed, cannot be read now |the session workspace .* had been deleted|\S.* gained \d+ lines? since the last command|.* NOT RESPONDING(\.|: `windows`)|a system dialog is waiting|disabled right now|the target shows its secure desktop)")]
    private static partial System.Text.RegularExpressions.Regex NoteStart();

    internal static bool IsNote(string line) => line.StartsWith('[') && line.EndsWith(']') && NoteStart().IsMatch(line);

    /// <summary>A line of a run's answer that carries such a note: of a step, or of a round of --repeat.</summary>
    [System.Text.RegularExpressions.GeneratedRegex(@"^(step \d+ \(.*\)|round [\d, .]+ step \d+): \[.*\]\s*$")]
    private static partial System.Text.RegularExpressions.Regex NoteLine();

    private static (Step? step, string error) Parse(string line, int no)
    {
        var (show, attempt) = (false, false);
        while (true)
        {
            if (line.StartsWith("show ", StringComparison.OrdinalIgnoreCase)) (show, line) = (true, line[5..].TrimStart());
            else if (line.StartsWith("try ", StringComparison.OrdinalIgnoreCase)) (attempt, line) = (true, line[4..].TrimStart());
            else break;
        }

        var tokens = CommandLine.Tokenize(line);
        if (tokens.Count > 1 && tokens[0].text.Equals(AppInfo.Name, StringComparison.OrdinalIgnoreCase)) tokens.RemoveAt(0);
        if (tokens.Count == 0) return (null, "no command after show/try.");
        static (Step?, string) Wrong(string name, string why) => (null, $"{name}: {why}");

        // The command word, after any -t/--full/-o in front of it.
        var at = 0;
        while (at < tokens.Count && tokens[at].text is "-t" or "--target" or "-o" or "--out" or "--full") at += tokens[at].text == "--full" ? 1 : 2;
        if (at >= tokens.Count) return (null, $"'{line}' names no command.");
        var name = tokens[at].text.ToLowerInvariant();
        if (name == "sleep")
        {
            if (tokens.Count != at + 2 || ArgParser.ParseDuration(tokens[at + 1].text) is not { } pause) return (null, "sleep wants a time: sleep 500ms.");
            if (pause > TimeSpan.FromDays(24)) return (null, "sleep: at most 24d.");
            return (new Step(no, line, ["sleep", tokens[at + 1].text], show, attempt), "");
        }

        if (name is not ("push" or "compare" or "list" or "targets" or "name") && ToolRegistry.Find(name) == null)
            return (null, $"'{name}' is not a command that can be a step (the commands that run on a target, push, compare, list, name and sleep are).");

        var words = tokens.Select(t => t.text).ToList();
        if (name is "exec" or "start")
        {
            // Options first; then the command text, which must reach the target's shell as written. A command
            // given as one quoted word ('Get-Process | Select -First 5', the way it is typed in a shell) is that
            // word; anything else is the rest of the line, quotes included.
            var i = at + 1;
            var whole = false; // -f, --exe, --lnk: what follows are plain arguments
            while (i < tokens.Count)
            {
                var w = tokens[i].text;
                if (w is "-f" or "--file" or "--exe" or "--lnk" or "-")
                {
                    whole = true;
                    break;
                }

                if (CommandLine.ExecOption(name, line, tokens[i]) is > 0 and var taken) i += taken;
                else if (w == "--full" || w.StartsWith("--target=", StringComparison.Ordinal) || w.StartsWith("--out=", StringComparison.Ordinal) || w.StartsWith("-o=", StringComparison.Ordinal)) i++;
                else if (w is "-t" or "--target" or "-o" or "--out") i += 2;
                else break;
            }

            if (!whole)
            {
                if (i >= tokens.Count) return (null, $"{name}: no command given.");
                if (CommandLine.Unreadable(tokens.Take(i)) is { } option) return Wrong(name, option);
                if (CommandLine.CommandText(line[tokens[i].start..], out var why) is not { } text) return Wrong(name, why);
                return (new Step(no, line, [.. words.Take(i), text], show, attempt), "");
            }
        }

        if (CommandLine.Unreadable(tokens) is { } unreadable) return Wrong(name, unreadable);

        return (new Step(no, line, [.. words], show, attempt), "");
    }
}
