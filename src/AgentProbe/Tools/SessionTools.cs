using System.Diagnostics;
using AgentProbe.Util;

namespace AgentProbe.Tools;

internal static class SessionTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("history", "Session", "What was run on this target, and where it stopped",
            """
            history [--last 20] [--by-size]
            history --as-steps [--all] [--last N]
              One line per command: run number, start time, duration, how much it wrote, exit code, command.
              --as-steps: the commands of this session that DID something (ran, pushed, started, clicked, typed,
              waited, checked) and succeeded, as lines for `agentprobe run`: what you found out by trying becomes
              a test you can run again (`history --as-steps > steps.txt`, then `run steps.txt`). Looks in between
              (ps, ui, windows ...) and failed commands are left out and counted in a # line; --all keeps the looks.
              OUT is the characters of text the command produced on the target: about 4 of them make a token
              in English output, fewer in Korean (an estimate either way). It is where an agent's context goes:
              --by-size puts the biggest first. Output that is cut on the developer PC (long output is, to its
              head and tail) cost less than OUT says; pictures (screenshot) are not text and are not counted.
              After a reboot, an update of agentprobe on that PC or `elevate`, the earlier commands are still listed
              ("before reboot" / "cut off by reboot", "before the update", "before elevate"); their output is not kept.
              "running" = still going; "orphaned" = it finished (or is still running) after the connection dropped,
              so its result was never delivered. Fetch that result with `result <#>`.
              Use this first after a reconnect to see how far the previous work got.
            """, HistoryAsync) { Quiet = true },
        new("report", "Session", "The session as a page a person can read: what was run, what passed and failed, with the output",
            """
            report [-o report.html]
              Writes an HTML file on the developer PC: the PC that was tested, every command of the session (the last
              300; what is missing before them is said) in order with its time, how long it took and how it ended, the checks (expect, wait) marked passed
              or FAILED, and each command's output to unfold. A picture comparison (expect --looks-like) is
              decided on the developer PC: the page shows its screenshot command, not its verdict. One file, nothing loaded from elsewhere: evidence of
              what an agent tested, to attach to a ticket or to read afterwards. Its path is printed.
            """, ReportAsync) { Quiet = true },
        new("result", "Session", "Output and exit code of an earlier run (e.g. one cut off by a disconnect)",
            """
            result <run#> [--tail N] [--grep REGEX] [--wait 5m]
              --wait waits for a run that is still going (one cut off by a disconnect) to end, that long at most.
              The exit code is that run's; 124 when it is still going after --wait, 1 when a restart cut it off.
            """, ResultAsync) { Quiet = true },
        new("reboot", "Session", "Reboot the target and come back automatically",
            """
            reboot [--wait] [--timeout 10m] [--delay 5]
              Registers a one-shot autostart, reboots, and reconnects when the same user logs on again.
              --wait blocks until the target is back (or the timeout passes) and reports how long it took.
              --delay is the seconds until Windows restarts, from 3 to 600.
              Unattended PCs need Windows auto-logon, otherwise someone has to log on after the reboot.
              Background jobs do not survive a reboot; the session workspace and trust do.
              What this session changed (keep, crashdumps, a firewall rule, display ...) is put back before the reboot,
              and captures (watch, trace, blackbox) end: the answer names them, turn them on again afterwards.
            """, RebootAsync),
        new("selfupdate", "Session", "Replace agentprobe on the target with a pushed exe and resume (run by `-t <name> update`)",
            """
            selfupdate <pushed-exe> [--force]
              Not normally called by hand: `agentprobe -t <name> update` pushes this PC's exe and runs this.
              The target restarts agentprobe from the new exe in a new window. Approval and the workspace carry over;
              settings that tools changed are reverted; commands and background jobs that are running are no longer
              followed, which is why --force is needed while there are any.
            """, SelfUpdateAsync),
        new("elevate", "Session", "Ask the person at the target to let the session go on with administrator rights",
            """
            elevate [--why "to read the driver's log"] [--timeout 2m] [--force]
              A box on the target says who asks and why; when the person there agrees, Windows asks them too (UAC), and
              agentprobe goes on there with administrator rights: same approval, workspace and run numbers. Windows'
              question can only be answered at that PC. What this session changed is put back first, and captures (watch, trace, blackbox ...)
              end. Commands and jobs that are running are no longer followed, so --force is needed while there are any.
              Exit 5: refused. Exit 124: nobody answered. Only for an account that is an administrator there.
            """, ElevateAsync),
        new("end", "Session", "End the session: stop jobs, delete the workspace, close agentprobe on the target",
            """
            end [--remove-exe]
              Commands that still run are stopped too, and counted in the answer. Settings this session changed (keep,
              display, limit, freeze, a firewall rule ...) are put back; the answer names them, and what could not be
              stopped, deleted or put back. What was changed with `exec` is not known and stays. agentprobe closes
              there: a new session needs a person at that PC to share it again.
              --remove-exe also deletes agentprobe.exe from the target. The activity log stays: it belongs to that PC's owner.
            """, EndAsync) { Flags = ["remove-exe"] },
    ];

    private static Task<int> HistoryAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "as-steps", "all", "by-size");
        if (a.Flag("as-steps")) return Task.FromResult(AsSteps(ctx, a));
        var runs = ctx.Runtime.History().Where(r => r.Tool is not ("history" or "result")).TakeLast(a.GetInt("last", 20)).ToList();
        if (a.Has("by-size")) runs = [.. runs.OrderByDescending(r => r.OutputChars)];
        static string Size(long chars) => chars < 1000 ? chars.ToString(System.Globalization.CultureInfo.InvariantCulture) : chars < 1_000_000 ? (chars / 1000.0).ToString(chars < 10_000 ? "0.#" : "0", System.Globalization.CultureInfo.InvariantCulture) + "K" : (chars / 1_000_000.0).ToString("0.#", System.Globalization.CultureInfo.InvariantCulture) + "M";
        if (runs.Count == 0)
        {
            ctx.Out.WriteLine("nothing has been run in this session yet");
            return Task.FromResult(0);
        }

        var t = new Table(">#", "START", ">TOOK", ">OUT", "RESULT", "COMMAND");
        foreach (var r in runs)
        {
            var result = r.ExitCode is { } code
                ? (r.Orphaned ? $"orphaned exit {code}" : $"exit {code}")
                : r.BeforeReboot ? (r.Restart == "elevate" ? (r.Tool.StartsWith("elevate", StringComparison.Ordinal) ? "elevated" : "no longer followed after elevate")
                    : r.Restart == "update" ? (r.Tool.StartsWith("selfupdate", StringComparison.Ordinal) ? "updated" : "no longer followed after the update")
                    : r.Tool.StartsWith("reboot", StringComparison.Ordinal) ? "rebooted" : "cut off by reboot") : "running";
            if (r.BeforeReboot && r.ExitCode != null) result += r.Restart switch { "update" => " (before the update)", "elevate" => " (before elevate)", _ => " (before reboot)" };
            t.Add(r.No, r.StartUtc.ToLocalTime().ToString("HH:mm:ss"), Format.Duration((r.EndUtc ?? DateTime.UtcNow) - r.StartUtc), r.BeforeReboot ? "-" : Size(r.OutputChars), result, Format.Clip(r.CommandLine, 110));
        }

        ctx.Out.Write(t.ToString());
        var counted = runs.Where(r => !r.BeforeReboot).ToList();
        if (counted.Count > 0)
            ctx.Out.WriteLine($"OUT: {Size(counted.Sum(r => r.OutputChars))} characters of output in these {counted.Count} commands (about 4 per token for English text: an estimate)");
        var jobs = ctx.Runtime.Jobs.List().Count(j => j.ExitCode == null);
        if (jobs > 0) ctx.Out.WriteLine($"{jobs} background job(s) still running (see `jobs`)");
        return Task.FromResult(0);
    }

    /// <summary>One word of a step line: quoted when it has to be, null when the line syntax cannot hold it.</summary>
    private static string? StepWord(string word)
    {
        if (word.Length > 0 && !word.Any(c => char.IsWhiteSpace(c) || c is '"' or '\'')) return word;
        if (word.Contains('\n') || word.Contains('\r')) return null;
        return word.Contains('"') ? InQuotes(word) : $"\"{word}\"";
    }

    /// <summary>In single quotes, as PowerShell and a step line read them: a single quote inside is written twice.</summary>
    private static string InQuotes(string text) => $"'{text.Replace("'", "''")}'";

    /// <summary>The session's commands that acted, as a step file for <c>agentprobe run</c>.</summary>
    private static int AsSteps(ToolContext ctx, ArgParser a)
    {
        var all = ctx.Runtime.History().Where(r => r.Tool is not ("history" or "result" or "end" or "selfupdate" or "reboot")).ToList();
        if (a.Has("last")) all = all.TakeLast(a.GetInt("last", 20)).ToList();
        var lines = new List<string>();
        int looks = 0, failed = 0, running = 0, unwritable = 0, steps = 0;
        foreach (var r in all)
        {
            if (r.BeforeReboot)
            {
                // Carried over a restart as text only: the words are not known apart any more.
                lines.Add($"# before {(r.Restart switch { "update" => "the update", "elevate" => "elevate", _ => "the reboot" })}, as it was typed (check its quoting): {r.CommandLine}");
                continue;
            }

            var tool = ToolRegistry.Find(r.Tool);
            bool acts;
            try
            {
                acts = tool != null && (ToolPolicy.Acts(tool, r.Args) || r.Tool is "wait" or "expect" or "push");
            }
            catch (UsageException)
            {
                acts = true; // its arguments were refused then too: a failed command, counted as one below
            }

            if (!acts && !a.Flag("all"))
            {
                looks++;
                continue;
            }

            if (r.ExitCode == null)
            {
                running++;
                continue;
            }

            if (r.ExitCode != 0)
            {
                failed++;
                continue;
            }

            string? line;
            var script = Array.IndexOf(r.Args, "--as-file");
            if (r.Tool is "exec" or "start" && script >= 0 && !r.Args.Take(script).Any(x => x is "--exe" or "--lnk" or "--")) // else it is an argument of the program
            {
                // exec -f, start -f: the script came from a file on the developer PC, whose path this PC never saw.
                var rest = r.Args.Skip(script + 1).SkipWhile(x => x == "--script").Skip(1).SkipWhile(x => x == "--").Select(StepWord).ToList(); // --as-file --script <text> -- <its arguments>
                var before = r.Args.Take(script).Where(x => x != "--script").Select(StepWord).ToList();
                line = rest.Concat(before).Any(w => w == null) ? null : $"{r.Tool} {string.Join(' ', before.Concat(["-f", $"SCRIPT-OF-RUN-{r.No}.ps1"]).Concat(rest.Count > 0 ? ["--"] : []).Concat(rest))}".Replace("  ", " ");
                if (line != null) lines.Add($"# run #{r.No} sent a script file: put its path in place of SCRIPT-OF-RUN-{r.No}.ps1 (`result {r.No}` has what it printed)");
            }
            else if (r.Tool is "exec" or "start" && r.Args.Length > 0 && !(r.Tool == "start" && r.Args.Any(x => x is "--exe" or "--lnk")))
            {
                // The command text is the rest of the line, taken as it stands.
                var options = r.Args.Take(r.Args.Length - 1).Where(x => x != "--script").Select(StepWord).ToList();
                // One that begins with a quote or a dash would be read as a quoted command or an option: in quotes of its own.
                var text = r.Args[^1];
                if (text.Length > 0 && (text[0] is '\'' or '"' or '-' || text != text.Trim())) text = InQuotes(text);
                line = options.Any(w => w == null) || text.Contains('\n') || text.Contains('\r') ? null : string.Join(' ', new[] { r.Tool }.Concat(options!).Append(text));
            }
            else
            {
                // start --exe <path> -- <the app's arguments>: in a step line the arguments follow the path directly.
                var marker = r.Tool == "start" ? Array.FindIndex(r.Args, x => x is "--exe" or "--lnk") + 2 : -1;
                var words = r.Args.Where((x, i) => !(x == "--" && i == marker)).Select(StepWord).ToList();
                line = words.Any(w => w == null) ? null : string.Join(' ', new[] { r.Tool }.Concat(words!));
            }

            if (line == null)
            {
                unwritable++;
                lines.Add($"# run #{r.No} ({r.Tool}) cannot be written as one step line (it has a line break): send it as a script with `exec -f`");
                continue;
            }

            steps++;
            lines.Add(line);
        }

        var left = new List<string>();
        if (looks > 0) left.Add($"{looks} that only looked (--all keeps them)");
        if (failed > 0) left.Add($"{failed} that failed");
        if (running > 0) left.Add($"{running} still running");
        if (ctx.Runtime.RunsGoneUpTo is > 0 and var gone && !a.Has("last")) left.Add($"runs #1 to #{gone}, which are not kept any more");
        ctx.Out.WriteLine($"# {steps} steps from this session, for `agentprobe run`" + (left.Count > 0 ? "; left out: " + string.Join(", ", left) : "") +
                          (unwritable > 0 ? $"; {unwritable} could not be written as a line (see below)" : ""));
        foreach (var line in lines) ctx.Out.WriteLine(line);
        return 0;
    }

    /// <summary>The session's runs in a form the developer PC turns into a page (it knows the reader's language).</summary>
    private static Task<int> ReportAsync(ToolContext ctx, string[] args)
    {
        static string B64(string s) => Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(s));
        var (product, build, display) = SystemTools.OsInfo();
        ctx.Out.WriteLine(string.Join('\t', "#target", B64(Environment.MachineName), B64(ctx.Runtime.Label ?? ""), B64(Environment.UserName), B64($"{product} {display} ({build})"), AppInfo.Version,
            ctx.Runtime.ReadOnly ? "1" : "0", Environment.IsPrivilegedProcess ? "1" : "0", ctx.Runtime.StartedUtc.Ticks, ctx.Runtime.RunsGoneUpTo));
        foreach (var r in ctx.Runtime.History().Where(r => r.Tool is not ("history" or "result" or "report")))
        {
            var output = r.BeforeReboot ? "" : r.Output();
            const int keep = 12000;
            // A very long output is kept by its end only (what `result` returns): then the page must not claim a beginning.
            var endOnly = r.OutputChars > output.Length + 16;
            var cut = endOnly ? "2" : output.Length > keep ? "1" : "0";
            if (endOnly && output.Length > keep) output = Format.Tail(output, keep);
            else if (output.Length > keep) output = Format.Head(output, keep / 3) + "\n…\n" + Format.Tail(output, keep * 2 / 3);
            var state = r.BeforeReboot ? (r.Restart switch { "update" => "before-update", "elevate" => "before-elevate", _ => "before-reboot" }) : r.Orphaned ? "orphaned" : "";
            ctx.Out.WriteLine(string.Join('\t', "#run", r.No, r.StartUtc.Ticks, r.EndUtc?.Ticks.ToString() ?? "", r.ExitCode?.ToString() ?? "", state, B64(r.CommandLine), B64(output), r.OutputChars, cut));
        }

        return Task.FromResult(0);
    }

    private static async Task<int> ResultAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args);
        if (a.Positionals.Count == 0 || !int.TryParse(a.Positionals[0].TrimStart('#'), out var no)) return ctx.Fail("result: which run number? (see `history`)");
        var run = ctx.Runtime.FindRun(no);
        if (run == null) return ctx.Fail($"result: no run #{no} in this session (history keeps the last 300, and of those from before a reboot or an update 60).");

        if (run.BeforeReboot)
        {
            ctx.Out.WriteLine(run.Restart == "update"
                ? $"[run #{run.No} ran before agentprobe was updated on that PC: {(run.ExitCode is { } u ? $"exit {u}" : "it was still running then, and is not followed any more")}. Its output was not kept across the update.]"
                : run.Restart == "elevate"
                ? $"[run #{run.No} ran before agentprobe was started again with administrator rights: {(run.ExitCode is { } e ? $"exit {e}" : run.Tool.StartsWith("elevate", StringComparison.Ordinal) ? "it is what did that" : "it was still running then, and is not followed any more")}. Its output was not kept.]"
                : $"[run #{run.No} ran before the reboot: {(run.ExitCode is { } c ? $"exit {c}" : "it was cut off by the reboot")}. Its output was not kept across the reboot.]");
            return run.ExitCode ?? 1; // not 0: nobody knows that it succeeded
        }

        if (a.GetDuration("wait") is { } wait)
        {
            var until = DateTime.UtcNow + wait;
            while (run.ExitCode == null && DateTime.UtcNow < until) await Task.Delay(250, ctx.Ct);
        }

        var text = TextFilter.Apply(run.Output(), a.Get("grep"), null, a.Has("tail") ? a.GetInt("tail", 50) : null, ctx.Err);
        ctx.Out.Write(text);
        if (text.Length > 0 && !text.EndsWith('\n')) ctx.Out.WriteLine();
        var state = run.ExitCode is { } code ? $"exit {code} after {Format.Duration(run.EndUtc!.Value - run.StartUtc)}" : $"still running ({Format.Duration(DateTime.UtcNow - run.StartUtc)})";
        ctx.Out.WriteLine($"[run #{run.No}: {state}{(run.OutputChars > 256 * 1024 ? "; only the end of its output is kept, at least the last 192K" : "")}]");
        return run.ExitCode ?? (a.Has("wait") ? 124 : 0);
    }


    private static Task<int> RebootAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "wait");
        if (ctx.Runtime.PrepareReboot == null) return Task.FromResult(ctx.Fail("reboot: not available here."));
        var delay = Math.Clamp(a.GetInt("delay", 5), 3, 600);
        lock (ctx.Runtime.RestartGate) // one at a time: the second of two sees what the first one did
        {
            if (ctx.Runtime.Elevating) return Task.FromResult(ctx.Fail("reboot: the person at the target is being asked for administrator rights right now (`elevate`). Nothing was changed: ask again when that is answered."));

            // Asked again while one is on its way: registering again would be harmless, but shutdown.exe then fails
            // (a shutdown is already scheduled), and taking that for "no reboot" would remove the resume entry of a
            // PC that does reboot.
            if (ctx.Runtime.RebootPending)
            {
                var due = ctx.Runtime.RebootDeadlineUtc is { } until ? until.AddSeconds(-RebootGraceSeconds) - DateTime.UtcNow : TimeSpan.Zero;
                return Task.FromResult(ctx.Fail("reboot: a reboot asked for in this session is already scheduled on the target (" +
                    (due > TimeSpan.Zero ? $"due in about {Format.Duration(due)}" : $"it was due {Format.Duration(-due)} ago and has not happened (cancelled or blocked there?); {RebootGraceSeconds / 60} minutes after its time it is given up and can be asked for again") +
                    "); the session resumes after it. Nothing was changed."));
            }

            // Before the resume step is registered: from then on a deadline of an earlier, abandoned reboot would count for this one.
            ctx.Runtime.RebootDeadlineUtc = DateTime.UtcNow.AddSeconds(delay + RebootGraceSeconds);
            string how;
            List<string> reverted;
            try
            {
                (how, reverted) = ctx.Runtime.PrepareReboot();
            }
            catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
            {
                Target.Resume.Unregister(); // it can fail halfway, with the state file (approval and key) already written
                return Task.FromResult(ctx.Fail("reboot: could not register the resume step: " + ex.Message));
            }

            var putBack = reverted.Count > 0 ? string.Join(", ", reverted) : null;
            using var p = Process.Start(new ProcessStartInfo(AppInfo.WindowsProgram("shutdown.exe"), $"/r /t {delay} /c \"agentprobe: reboot requested by the debugging session\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
            });
            if (!p!.WaitForExit(10000) || p.ExitCode != 0)
            {
                // Only what this call registered is taken back (an earlier reboot of this session was answered above).
                ctx.Runtime.RebootPending = false;
                Target.Resume.Unregister();
                var why = !p.HasExited ? "shutdown.exe did not answer within 10 s, so whether the PC reboots is not known"
                    : p.ExitCode == 1190 ? "shutdown.exe failed with exit code 1190: a shutdown is already scheduled there, and not by this command"
                    : $"shutdown.exe failed with exit code {p.ExitCode}";
                return Task.FromResult(ctx.Fail($"reboot: {why}. The resume step was removed again: this session does not come back by itself after a reboot." +
                                                (putBack != null ? $" Already put back for the reboot, and still so: {putBack} (turn on again if needed)." : "")));
            }

            ctx.Runtime.Audit.Write($"reboot requested; resume via {how}");
            ctx.Out.WriteLine($"rebooting in {delay}s; resume registered as a {how}" + (putBack != null ? $"; reverted before the reboot: {putBack} (turn on again afterwards if needed)" : ""));
            return Task.FromResult(0);
        }
    }

    /// <summary>How long after its time a requested reboot is still expected, before the session stops counting on it.</summary>
    private const int RebootGraceSeconds = 180;

    private static async Task<int> SelfUpdateAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "force");
        if (ctx.Runtime.UpdateTo == null) return ctx.Fail("selfupdate: not available here (only inside a shared session).");
        if (a.Positionals.Count == 0) return ctx.Fail("selfupdate: which exe? This is normally run by `agentprobe -t <name> update`.");
        var path = ctx.Runtime.ResolvePath(a.Positionals[0]);
        if (!File.Exists(path)) return ctx.Fail($"selfupdate: {path} does not exist on the target.");
        var version = await Controller.Updater.ReportedVersionAsync(path, ctx.Ct);
        if (version == null) return ctx.Fail($"selfupdate: {path} does not run as agentprobe on this PC. Nothing was changed.");

        // Whatever runs in this session is tied to this process and cannot move to the new one.
        var jobs = ctx.Runtime.Jobs.List().Count(j => j.ExitCode == null);
        var runs = ctx.Runtime.History().Count(r => r.ExitCode == null && !r.BeforeReboot && r.Tool != "selfupdate");
        if ((jobs > 0 || runs > 0) && !a.Flag("force"))
        {
            ctx.Err.WriteLine($"selfupdate: {runs} command(s) and {jobs} background job(s) are running in this session. After the restart they are no longer followed " +
                              "(they keep running, but their output and exit codes are lost). Wait for them or stop them, or pass --force. Nothing was changed.");
            return 4; // held back: --force goes ahead
        }

        try
        {
            var how = ctx.Runtime.UpdateTo(path, version);
            ctx.Out.WriteLine(how + (jobs > 0 || runs > 0 ? $" NO LONGER FOLLOWED: {runs} command(s) and {jobs} background job(s) that were running; they run on, without their output or exit codes." : ""));
            return 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return ctx.Fail("selfupdate: " + ex.Message);
        }
    }

    private static Task<int> ElevateAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "force");
        if (Environment.IsPrivilegedProcess)
        {
            ctx.Out.WriteLine("agentprobe has administrator rights on the target already");
            return Task.FromResult(0);
        }

        if (ctx.Runtime.Elevate == null) return Task.FromResult(ctx.Fail("elevate: not available here (only inside a shared session)."));
        if (!CanElevate()) return Task.FromResult(ctx.Fail($"elevate: {Environment.UserName} is not an administrator on the target (or Windows' account control is off there). Somebody has to start agentprobe there from an administrator's account. Nothing was changed."));
        var wait = a.GetDuration("timeout") ?? TimeSpan.FromMinutes(2);
        if (wait < TimeSpan.FromSeconds(1) || wait > TimeSpan.FromMinutes(30)) return Task.FromResult(ctx.Fail("elevate: --timeout is from 1s to 30m."));
        var jobs = ctx.Runtime.Jobs.List().Count(j => j.ExitCode == null);
        var runs = ctx.Runtime.History().Count(r => r.ExitCode == null && !r.BeforeReboot && r.Tool != "elevate");
        if ((jobs > 0 || runs > 0) && !a.Flag("force"))
        {
            ctx.Err.WriteLine($"elevate: {runs} command(s) and {jobs} background job(s) are running in this session; they run on, but are no longer followed afterwards. Wait for them or stop them, or pass --force. Nothing was changed.");
            return Task.FromResult(4);
        }

        return Task.Run(() =>
        {
            var (code, text) = ctx.Runtime.Elevate(wait, a.Get("why"), ctx.Ct);
            (code == 0 ? ctx.Out : ctx.Err).WriteLine("elevate: " + text);
            return code;
        });
    }

    /// <summary>An administrator's account whose programs run with the rights taken away (the usual state with account control on).</summary>
    private static unsafe bool CanElevate()
    {
        using var me = System.Security.Principal.WindowsIdentity.GetCurrent();
        int type;
        return Native.Win32.GetTokenInformation(me.Token, 18, &type, 4, out _) && type == 3; // TokenElevationType, TokenElevationTypeLimited
    }

    private static Task<int> EndAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "remove-exe");
        if (ctx.Runtime.RequestEnd == null) return Task.FromResult(ctx.Fail("end: not available here."));
        var remove = a.Flag("remove-exe");
        ctx.Runtime.Audit.Write("session ended by the developer PC" + (remove ? " (removing the exe)" : ""));

        // The work is done before the answer is written, so that the answer says what became of it: a setting that
        // could not be put back, a workspace a running program still holds. (The host does it once more when it
        // closes, for what a command that came in between has left.)
        var workDir = ctx.Runtime.HasWorkDir ? ctx.Runtime.WorkDir : null;
        var done = ctx.Runtime.Cleanup();
        ctx.Out.WriteLine("session ended: " + (done.Commands > 0 ? $"{done.Commands} running command{(done.Commands == 1 ? "" : "s")} stopped, " : "") +
                          (done.CommandsLeft.Count > 0 ? $"{string.Join(", ", done.CommandsLeft)} did NOT stop, " : "") + (done.JobsLeft.Count == 0 ? "jobs stopped" : $"jobs stopped, except {string.Join(", ", done.JobsLeft)}, which could NOT be stopped") +
                          (!done.HadWorkDir ? ""
                              : done.WorkDirLeft == null ? ", workspace removed"
                              : $", workspace NOT removed ({done.WorkDirLeft}): {workDir} is tried once more as agentprobe closes there, and if it stays, an agentprobe started on that PC later removes it once it was unused for days") +
                          (remove ? ", the exe is deleted a few seconds after agentprobe has closed there (tried once; not confirmed to this PC)" : "") +
                          (done.PutBack.Count > 0 ? "; put back: " + string.Join(", ", done.PutBack) : "") + (done.NotPutBack.Count > 0 ? "; could NOT be put back: " + string.Join(", ", done.NotPutBack) : "") + $". Activity log kept on the target: {ctx.Runtime.Audit.FilePath}");

        // What the session cannot take back: firewall rules Windows made for programs that ran from the workspace.
        if (workDir != null && FirewallTools.Leftovers(ctx.Runtime, workDir) is { Count: > 0 } rules)
        {
            var asked = rules.Count(r => r.Asked);
            ctx.Out.WriteLine($"{rules.Count} Windows Firewall rule{(rules.Count == 1 ? "" : "s")} for programs of this session's workspace stay on that PC ({string.Join(", ", rules.Select(r => Path.GetFileName(r.Program)).Distinct(StringComparer.OrdinalIgnoreCase).Take(5))})" +
                              (asked > 0 ? $"; Windows made {(asked == rules.Count ? "them" : $"{asked} of them")} when it asked about those programs" : "") +
                              ". Removing them needs administrator rights: `firewall cleanup` in a later session on an elevated target.");
        }
        _ = Task.Run(async () =>
        {
            await Task.Delay(400); // let this reply get out first
            ctx.Runtime.RequestEnd(remove);
        });
        return Task.FromResult(0);
    }
}
