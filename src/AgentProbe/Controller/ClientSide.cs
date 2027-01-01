using System.Globalization;
using System.Text;
using AgentProbe.Native;
using AgentProbe.Tools;
using AgentProbe.Transport;
using AgentProbe.Util;

namespace AgentProbe.Controller;

/// <summary>
/// The parts of a command that happen on the developer PC, because what they need is here and not on the target:
/// a baseline picture to compare a screenshot with (a file of the test, kept with the test). The command line and
/// the MCP door both come through here, so a step file and an agent's tool call behave the same.
/// </summary>
internal static class ClientSide
{
    /// <summary>Runs the command if part of it belongs here; null when it is an ordinary command for the target.</summary>
    public static async Task<(int code, string text)?> TryRunAsync(string? target, Tool tool, string[] args, string? outPath)
    {
        if (tool.Name == "report") return await ReportAsync(target, outPath);
        if (tool.Name == "expect" && args.Any(x => x == "--looks-like" || x.StartsWith("--looks-like=", StringComparison.Ordinal))) return await LooksLikeAsync(target, args);
        if (tool.Name == "stacks")
        {
            var folders = SymbolFolders(args, out var rest);
            var microsoft = rest.Contains("--ms-symbols");
            if (folders.Count > 0 || microsoft) return await SymbolizeAsync(target, rest.Where(x => x != "--ms-symbols").ToArray(), folders, microsoft);
        }

        return null;
    }

    /// <summary>
    /// Is part of this command done by the command line on this PC? The dashboard's console hands commands on as they
    /// are: it refuses these, whose answer would be half of one.
    /// </summary>
    public static bool NeedsTerminal(Tool tool, string[] args)
    {
        bool Has(params string[] options) => args.TakeWhile(x => x != "--script").Any(x => options.Contains(x.Split('=', 2)[0]));
        return tool.Name switch
        {
            "report" => true,
            "expect" => Has("--looks-like"),
            "stacks" => Has("--symbols", "--ms-symbols"),
            _ => false,
        };
    }

    /// <summary>Runs a tool on the target and returns what it wrote; files it sends land at <paramref name="localPath"/>.</summary>
    /// <param name="by">See <see cref="Msg.By"/>; null: this process's own.</param>
    internal static async Task<(int code, string text)> RemoteAsync(string? target, string tool, string[] args, string localPath, string[]? by = null)
    {
        var text = new StringWriter();
        if (Target.LocalSession.IsName(target) && !Target.LocalSession.Takes(ToolRegistry.Find(tool)!, args))
            return (await LocalRunner.RunAsync(ToolRegistry.Find(tool)!, args, text, text, localPath, by: by), text.ToString());
        var code = await Cli.DaemonAsync(new PipeMsg { Op = "run", Target = target, Tool = tool, Args = args, LocalPath = localPath, By = by }, tool, true, text);
        return (code, text.ToString());
    }

    // ------------------------------------------------------------------ report

    private static string Text64(string s)
    {
        try
        {
            return Encoding.UTF8.GetString(Convert.FromBase64String(s));
        }
        catch (FormatException)
        {
            return "";
        }
    }

    /// <summary>The session as one HTML file on this PC, in this PC's language: what was run and how it ended.</summary>
    private static async Task<(int code, string text)> ReportAsync(string? target, string? outPath)
    {
        var (code, text) = await RemoteAsync(target, "report", [], Environment.CurrentDirectory);
        if (code != 0) return (code, text);
        string[]? head = null;
        var runs = new List<string[]>();
        var pcs = 0;
        var others = new StringBuilder(); // what was added to the answer about something else (a crash): it is said once only
        foreach (var line in text.Split('\n'))
        {
            var p = line.TrimEnd('\r').Split('\t');
            if (p[0] == "#target" && p.Length >= 9) (head, pcs) = (p, pcs + 1);
            else if (p[0] == "#run" && p.Length >= 10) runs.Add(p);
            else if (line.Trim().Length > 0) others.Append(line.TrimEnd()).Append('\n');
        }

        if (pcs > 1) return (2, $"report: '{target}' names {pcs} PCs, and a report is about one: run it once for each (-t <name> report). No report was written.\n");
        if (head == null) return (1, "report: the target did not describe the session (an older agentprobe there? `agentprobe -t <name> update`).\n");
        static string H(string s) => System.Net.WebUtility.HtmlEncode(s);
        static DateTime Local(string ticks) => new DateTime(long.Parse(ticks, CultureInfo.InvariantCulture), DateTimeKind.Utc).ToLocalTime();
        var name = Text64(head[2]).Length > 0 ? $"{Text64(head[2])} ({Text64(head[1])})" : Text64(head[1]);
        int failed = 0, passed = 0, checks = 0;
        var rows = new StringBuilder();
        foreach (var r in runs)
        {
            var command = Text64(r[6]);
            var output = Text64(r[7]);
            var tool = command.Split(' ')[0];
            var isCheck = tool is "expect" or "wait";
            var exit = r[4];
            var ended = r[3].Length > 0;
            var took = ended ? Format.Duration(Local(r[3]) - Local(r[2])) : "";
            string state, css;
            if (r[5].StartsWith("before-", StringComparison.Ordinal)) (state, css) = ((r[5] switch { "before-update" => Lang.T("before the update", "업데이트 전"), "before-elevate" => Lang.T("before it went on with administrator rights", "관리자 권한으로 바꾸기 전"), _ => Lang.T("before the reboot", "재부팅 전") }) + (exit.Length > 0 ? $", exit {exit}" : ""), "old");
            else if (!ended) (state, css) = (Lang.T("still running", "실행 중"), "run");
            else if (exit == "0") (state, css) = (isCheck ? Lang.T("passed", "통과") : "exit 0", isCheck ? "pass" : "ok");
            else if (tool is "exec" or "start") (state, css) = ($"exit {exit}", "warn"); // the program's own exit code, not agentprobe's verdict
            else (state, css) = (isCheck ? Lang.T("FAILED", "실패") + $" (exit {exit})" : $"exit {exit}", "fail");
            if (r[5] == "orphaned") state += Lang.T(", finished while disconnected", ", 연결이 끊긴 동안 끝남");
            if (isCheck && ended)
            {
                checks++;
                if (exit == "0") passed++;
                else failed++;
            }

            rows.Append($"<tr class=\"{css}\"><td class=\"n\">{H(r[1])}</td><td>{Local(r[2]):HH:mm:ss}</td><td class=\"n\">{H(took)}</td><td class=\"s\">{H(state)}</td><td><details><summary><code>{H(command.Length > 240 ? Format.Head(command, 240) + "…" : command)}</code></summary>" +
                        (command.Length > 240 ? $"<pre>{H(command)}</pre>" : "") +
                        $"<pre>{(output.Length > 0 ? H(output) : H(Lang.T("(no output)", "(출력 없음)")))}</pre>" +
                        (r[9] == "1" ? $"<p class=\"note\">{H(Lang.T($"The output was {r[8]} characters; its beginning and end are shown.", $"출력은 {r[8]}자였고, 앞부분과 끝부분만 실었습니다."))}</p>" : "") +
                        (r[9] == "2" ? $"<p class=\"note\">{H(Lang.T($"The output was {r[8]} characters; only its end is shown (the target keeps the end of a very long output).", $"출력은 {r[8]}자였고, 끝부분만 실었습니다 (대상 PC는 아주 긴 출력의 끝부분만 보관합니다)."))}</p>" : "") +
                        "</details></td></tr>\n");
        }

        var first = runs.Count > 0 ? Local(runs[0][2]) : Local(head[8]);
        var last = runs.Count > 0 ? Local(runs[^1][3].Length > 0 ? runs[^1][3] : runs[^1][2]) : first;
        var title = Lang.T($"agentprobe session report: {name}", $"agentprobe 세션 보고서: {name}");

        // The target keeps the last 300 runs, and 60 over a restart. (An older one does not say how many are gone: then
        // the first number does, as far as it can.)
        var gone = head.Length > 9 && int.TryParse(head[9], out var upTo) ? upTo : runs.Count > 0 && int.TryParse(runs[0][1], out var firstNo) ? firstNo - 1 : 0;
        var summary = Lang.T(
            $"{runs.Count} commands from {first:yyyy-MM-dd HH:mm:ss} to {last:HH:mm:ss}. Checks (expect, wait): {passed} passed, {failed} failed.",
            $"명령 {runs.Count}개, {first:yyyy-MM-dd HH:mm:ss}부터 {last:HH:mm:ss}까지. 검사(expect, wait): 통과 {passed}개, 실패 {failed}개.") +
            (gone > 0 ? Lang.T(
                $" NOT the whole session: #1 to #{gone} are not in this report and not counted (the target does not keep them any more).",
                $" 세션 전체가 아닙니다: #1~#{gone}은(는) 이 보고서에 없고 세지도 않았습니다 (대상 PC에 더 남아 있지 않습니다).") : "");
        var facts = Lang.T(
            $"Tested PC: {name}, {Text64(head[4])}, user {Text64(head[3])} ({(head[7] == "1" ? "administrator" : "standard user rights")}{(head[6] == "1" ? ", shared read-only" : "")}), agentprobe {head[5]}. Developer PC: {Environment.MachineName}.",
            $"테스트한 PC: {name}, {Text64(head[4])}, 사용자 {Text64(head[3])} ({(head[7] == "1" ? "관리자 권한" : "일반 사용자 권한")}{(head[6] == "1" ? ", 읽기 전용 공유" : "")}), agentprobe {head[5]}. 개발 PC: {Environment.MachineName}.");
        var legend = Lang.T(
            "Each line is one command in the order it was run; click it for its output. For exec and start the exit code is the program's own. The activity log on the target PC has these commands too, except the ones that only looked (ps, windows ...).",
            "한 줄이 명령 하나이고 실행한 순서대로입니다. 줄을 누르면 출력이 펼쳐집니다. exec와 start의 종료 코드는 실행한 프로그램의 것입니다. 보기만 한 명령(ps, windows 등)을 뺀 나머지는 테스트한 PC의 활동 로그에도 남아 있습니다.");
        var html = $$"""
            <!doctype html>
            <html lang="{{(Lang.Korean ? "ko" : "en")}}"><head><meta charset="utf-8"><title>{{H(title)}}</title>
            <style>
            :root { color-scheme: light dark; --line: #8884; --fail: #c62828; --pass: #2e7d32; --warn: #b26a00; --dim: #777; }
            body { font: 14px/1.5 system-ui, "Segoe UI", "Malgun Gothic", sans-serif; margin: 24px auto; max-width: 1100px; padding: 0 16px; }
            h1 { font-size: 20px; margin: 0 0 8px; } p { margin: 4px 0; } .note { color: var(--dim); font-size: 12px; }
            .sum { font-weight: 600; margin: 12px 0; } .sum.bad { color: var(--fail); }
            table { border-collapse: collapse; width: 100%; margin-top: 16px; } td { border-top: 1px solid var(--line); padding: 4px 8px; vertical-align: top; }
            td.n { text-align: right; color: var(--dim); white-space: nowrap; } td.s { white-space: nowrap; }
            tr.fail td.s { color: var(--fail); font-weight: 600; } tr.pass td.s { color: var(--pass); font-weight: 600; } tr.warn td.s { color: var(--warn); } tr.old td, tr.run td.s { color: var(--dim); }
            code, pre { font: 12px/1.45 Consolas, "Cascadia Mono", monospace; } pre { white-space: pre-wrap; word-break: break-word; margin: 6px 0; padding: 8px; background: #8881; border-radius: 4px; max-height: 420px; overflow: auto; }
            summary { cursor: pointer; } summary code { word-break: break-word; }
            </style></head><body>
            <h1>{{H(title)}}</h1>
            <p>{{H(facts)}}</p>
            <p class="sum{{(failed > 0 ? " bad" : "")}}">{{H(summary)}}</p>
            <p class="note">{{H(legend)}}</p>
            <table>
            {{rows}}</table>
            </body></html>
            """;

        string path;
        if (outPath != null)
        {
            path = Path.GetFullPath(outPath);
            if (Directory.Exists(path)) path = Path.Combine(path, $"agentprobe-report-{DateTime.Now:yyyyMMdd-HHmmss}.html");
        }
        else
        {
            var folder = Path.Combine(Path.GetTempPath(), AppInfo.Name, "reports");
            Directory.CreateDirectory(folder);
            path = Path.Combine(folder, $"agentprobe-report-{DateTime.Now:yyyyMMdd-HHmmss}-{Environment.ProcessId}.html");
        }

        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            await File.WriteAllTextAsync(path, html, new UTF8Encoding(true));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (1, $"report: could not write {path}: {ex.Message}\n");
        }

        return (0, $"saved: {path}\n{runs.Count} commands of the session on {name}; checks (expect, wait): {passed} passed, {failed} failed." +
                   (gone > 0 ? $" NOT the whole session: #1 to #{gone} are not in it and not counted (the target does not keep them any more)." : "") +
                   $" Open the file in a browser; -o names another place.\n{others}");
    }

    // ------------------------------------------------------------------ stacks with this PC's PDBs

    /// <summary>The folders with this PC's build output: <c>--symbols DIR</c> (may repeat) and AGENTPROBE_SYMBOLS (;-separated).</summary>
    private static List<string> SymbolFolders(string[] args, out string[] rest)
    {
        var folders = new List<string>();
        var kept = new List<string>();
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == "--symbols" && i + 1 < args.Length) folders.Add(args[++i]);
            else if (args[i].StartsWith("--symbols=", StringComparison.Ordinal)) folders.Add(args[i][10..]);
            else kept.Add(args[i]);
        }

        if (folders.Count == 0 && Environment.GetEnvironmentVariable("AGENTPROBE_SYMBOLS") is { Length: > 0 } env)
            folders.AddRange(env.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        rest = [.. kept];
        return folders.Select(Path.GetFullPath).ToList();
    }

    /// <summary>Names the frames inside Windows' own files from Microsoft's PDBs (`--ms-symbols`); returns the line that says how that went.</summary>
    private static async Task<string> NameWindowsAsync(List<string> lines, LocalSymbols symbols)
    {
        var known = lines.RemoveAll(l => l.TrimEnd() == "#pdbs") > 0;
        if (!known) return "ms-symbols: the agentprobe on the target is older and does not say which build its Windows files are (`update` brings it to this one)\n";
        var files = lines.Where(l => l.StartsWith("#pdb|", StringComparison.Ordinal)).Select(l => l.TrimEnd().Split('|')).Where(p => p.Length == 6).ToList();
        lines.RemoveAll(l => l.StartsWith("#pdb|", StringComparison.Ordinal));
        var twice = Twice(files);
        files.RemoveAll(f => twice.Contains(f[1]));

        // Only what is printed: the PDBs of everything a big program has loaded are most of a gigabyte.
        var printed = lines.Select(l => l.IndexOf("\t#", StringComparison.Ordinal) is >= 0 and var i ? l[(i + 2)..].Split('|')[0] : null).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
        files.RemoveAll(f => !printed.Contains(f[1]));
        var got = await MsSymbols.GetAsync(files.Where(f => MsSymbols.Sane(f[3], f[4])).Select(f => (f[3], f[4])));
        var named = new List<string>();
        var not = new List<string>();
        foreach (var f in files)
        {
            var (path, problem, _) = got.GetValueOrDefault((f[3], f[4]), (null, "its PDB has an unusual name", 0));
            if (path != null) problem = uint.TryParse(f[5], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var size) ? symbols.LoadPdb("\t" + f[1], path, size) : "its size is not known";
            if (problem == null) named.Add(f[2]);
            else not.Add($"{f[2]} ({problem})");
        }

        not.AddRange(twice.Where(printed.Contains).Select(t => $"{t} ({OneName})"));

        for (var i = 0; i < lines.Count; i++)
        {
            var mark = lines[i].IndexOf("\t#", StringComparison.Ordinal);
            if (mark < 0) continue;
            var parts = lines[i][(mark + 2)..].TrimEnd().Split('|');
            var before = lines[i][..mark];
            lines[i] = before;
            if (parts.Length == 2 && ulong.TryParse(parts[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var offset) && symbols.Resolve("\t" + parts[0], offset) is { } name)
                lines[i] = before[..(before.Length - before.TrimStart().Length)] + parts[0] + "!" + name;
        }

        if (named.Count > 0 && lines.Count > 0) lines[0] = lines[0].Replace("No PDBs found: names come from export tables only, so internal functions show as module+offset.", "Names of Windows' functions come from Microsoft's PDBs.", StringComparison.Ordinal);
        var fetched = got.Values.Sum(g => g.fetched);
        return $"ms-symbols: {(named.Count > 0 ? $"named from Microsoft's PDBs: {string.Join(", ", named)}" : "nothing was named")}{(fetched > 0 ? $" ({Util.Format.Bytes(fetched)} fetched, kept for the next time)" : "")}{(not.Count > 0 ? $"; not: {string.Join(", ", not)}" : "")}\n";
    }

    private const string OneName = "two different files there have this name without its extension, and the older agentprobe on the target does not say which one a frame is in";

    /// <summary>Names an older target gave to more than one module: what one's PDB says would be put to frames of the other.</summary>
    private static List<string> Twice(List<string[]> modules) => modules.GroupBy(m => m[1], StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1).Select(g => g.Key).ToList();

    /// <summary>
    /// `stacks` with names from the PDBs on this PC: the target sends the frames of the app's own modules as
    /// module+offset and says which build each module is; a file of exactly that build under the given folders
    /// names them, with source file and line. Other modules stay as they were, and the answer says which and why.
    /// </summary>
    private static async Task<(int code, string text)> SymbolizeAsync(string? target, string[] args, List<string> folders, bool microsoft)
    {
        var missing = folders.Where(f => !Directory.Exists(f)).ToList();
        if (missing.Count > 0) return (2, $"stacks --symbols: {string.Join(", ", missing)} is not a folder on this PC (it is the developer PC's build output, where the PDBs are).\n");
        var (code, text) = await RemoteAsync(target, "stacks", [.. args, .. folders.Count > 0 ? ["--rva"] : Array.Empty<string>(), .. microsoft ? ["--pdbs"] : Array.Empty<string>()], Environment.CurrentDirectory);

        // Several PCs: each answer is read with the modules in it. Another PC can run another build of the same file.
        var groups = text.Split('\n').ToList();
        var starts = Enumerable.Range(0, groups.Count).Where(i => OutputLimiter.GroupHeader().IsMatch(groups[i])).ToList();
        if (starts.Count == 0) return (code, code == 0 ? await NamedAsync(text, folders, microsoft) : text);
        var all = new StringBuilder();
        for (var g = 0; g < starts.Count; g++)
        {
            var end = g + 1 < starts.Count ? starts[g + 1] : groups.Count;
            var answer = string.Join('\n', groups.Take(new Range(starts[g] + 1, end)));
            all.Append(groups[starts[g]]).Append('\n');
            all.Append(groups[starts[g]].Contains("(exit 0)", StringComparison.Ordinal) ? await NamedAsync(answer, folders, microsoft) : answer.TrimEnd() + "\n");
        }

        return (code, all.ToString());
    }

    /// <summary>One PC's stacks with the names this PC's PDBs give, and the line that says how that went.</summary>
    private static async Task<string> NamedAsync(string text, List<string> folders, bool microsoft)
    {
        var lines = text.Split('\n').ToList();
        var modules = lines.Where(l => l.StartsWith("#module|", StringComparison.Ordinal)).Select(l => l.TrimEnd().Split('|')).Where(p => p.Length == 5).ToList();
        lines.RemoveAll(l => l.StartsWith("#module|", StringComparison.Ordinal));
        using var symbols = new LocalSymbols();
        var notes = new List<string>();
        var windows = microsoft ? await NameWindowsAsync(lines, symbols) : "";
        var twice = Twice(modules);
        notes.AddRange(twice.Select(t => $"{t}: not named, {OneName}"));
        foreach (var m in modules.Where(m => !twice.Contains(m[1], StringComparer.OrdinalIgnoreCase)))
        {
            var (name, file) = (m[1], m[2]);
            if (!uint.TryParse(m[3], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var stamp) || !uint.TryParse(m[4], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var size)) continue;
            if (file.Length == 0 || file.IndexOfAny(['\\', '/', ':', '*', '?']) >= 0) continue; // the other PC's word for it becomes a search here: a file name, nothing else
            const int levels = 8, most = 40;
            var candidates = folders.SelectMany(f => Directory.EnumerateFiles(f, file, new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, MaxRecursionDepth = levels })).Take(most + 1).ToList();
            if (candidates.Count == 0)
            {
                notes.Add($"{file}: not found under the symbol folder{(folders.Count == 1 ? "" : "s")} (searched {levels} levels down)");
                continue;
            }

            string? problem = null;
            var loaded = candidates.Take(most).Any(c => (problem = symbols.Load(name, c, stamp, size)) == null);
            notes.Add(loaded ? $"{file}: named from this PC's PDB" : $"{file}: {problem} ({(candidates.Count > most ? $"only the first {most} files of that name were looked at, the last: {candidates[most - 1]}" : candidates[^1])})");
        }

        // "   module+0x1A2B" at the start of a frame line: the form the target used for the app's own modules.
        var frame = new System.Text.RegularExpressions.Regex(@"^(\s+)([^\s!\[][^!\[]*)\+0x([0-9A-F]+)\s*$"); // (a module's name may have a space or a + in it)
        for (var i = 0; i < lines.Count; i++)
        {
            var hit = frame.Match(lines[i].TrimEnd('\r'));
            if (!hit.Success || !ulong.TryParse(hit.Groups[3].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var offset)) continue;
            if (symbols.Resolve(hit.Groups[2].Value, offset) is { } named) lines[i] = $"{hit.Groups[1].Value}{hit.Groups[2].Value}!{named}";
        }

        var result = string.Join('\n', lines).TrimEnd() + "\n" + windows;
        if (folders.Count == 0) return result;

        // .NET methods come from the runtime, by name only: that they have no line is not the fault of the folder.
        var net = lines.Count > 0 && lines[0].Contains("frames without '!' are .NET methods", StringComparison.Ordinal);
        if (net) notes.Insert(0, "the .NET methods have their names from the runtime, and no source lines: --symbols reads the PDBs of native modules only");
        result += notes.Count == 0
            ? "symbols: no thread was in a module of the app itself (outside the Windows folder), so there was nothing to name from this PC's PDBs\n"
            : "symbols: " + string.Join("; ", notes) + "\n";
        return result;
    }

    // ------------------------------------------------------------------ expect --looks-like

    public const string LooksLikeUsage = """
        expect --looks-like <baseline.png> [what to take a picture of] [--tolerance 8] [--allow 0.5] [--update]
          A visual check without a picture in your context: takes the screenshot and compares it, pixel by pixel,
          with a PNG on THIS PC (a `screenshot -o baseline.png` you saved when it looked right, kept with the test).
          What to take a picture of is said as for `screenshot`: --window TITLE, --control NAME, --region X,Y,W,H,
          --display N, --scale. One line comes back: it looks like the baseline (exit 0), or how much differs and
          where, with the path of a picture of just that part (exit 1).
          --tolerance N   a pixel counts as different when a color channel is off by more than N of 255 (default 8:
                          font smoothing is not a difference; 0 = exactly equal)
          --allow P       up to P percent of the pixels may differ (default 0), for a clock or a cursor in the picture
          --update        (re)write the baseline from what is on the screen now, instead of comparing
          Other conditions (--ui, --file ...) do not go with it: give them an `expect` of their own. One PC at a time.
          The picture has to be the same size as the baseline: a window that was resized, or a PC with another
          display scale, is reported as a different size, not compared.
        """;

    /// <summary>Deletes a picture that is not needed any more. One that another program has open (a virus scanner looks at new files) stays: that says nothing about the comparison.</summary>
    private static void Forget(string file)
    {
        try
        {
            File.Delete(file);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // it stays in the temp folder
        }
    }

    private static async Task<(int code, string text)> LooksLikeAsync(string? target, string[] args)
    {
        args = ArgParser.JoinNumbers(args, "--region", 4);
        var a = ArgParser.Parse(args, "update", "raise");
        if (a.Get("looks-like") is not { Length: > 0 } baselineArg) return (2, "expect --looks-like: which baseline file? (a PNG on this PC)\n");
        var baseline = Path.GetFullPath(baselineArg);
        var tolerance = Math.Clamp(a.GetInt("tolerance", 8), 0, 255);
        var allow = Math.Clamp(a.GetDouble("allow", 0), 0, 100);

        // Everything else says what to take a picture of, and goes to `screenshot` as it is.
        var shotArgs = new List<string>();
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] is "--looks-like" or "--tolerance" or "--allow") i++;
            else if (args[i] != "--update" && !args[i].StartsWith("--looks-like=", StringComparison.Ordinal) && !args[i].StartsWith("--tolerance=", StringComparison.Ordinal) && !args[i].StartsWith("--allow=", StringComparison.Ordinal)) shotArgs.Add(args[i]);
        }

        // A condition that `screenshot` does not know would be dropped there, and the picture alone would say "ok".
        var takes = Cli.OptionsOf(ToolRegistry.Find("screenshot")!, unlisted: false);
        if (shotArgs.TakeWhile(x => x != "--").FirstOrDefault(x => ArgParser.IsOption(x) && !takes.Contains(x.Split('=', 2)[0])) is { } other && other != "--thumb")
            return (2, $"expect --looks-like: {other.Split('=', 2)[0]} does not go with it: it compares a picture and looks at nothing else. Give that an `expect` of its own. Nothing was checked.\n");
        if (shotArgs.Any(x => x is "--diff" or "--stats" or "--thumb")) return (2, "expect --looks-like: --diff, --stats and --thumb do not go with it (it compares the whole picture with the baseline).\n");
        if (!a.Flag("update") && !File.Exists(baseline))
            return (2, $"expect --looks-like: {baseline} does not exist on this PC. Make it when the screen looks right: the same command with --update (or `screenshot ... -o \"{baseline}\"`).\n");

        var folder = Path.Combine(Path.GetTempPath(), AppInfo.Name, "screenshots");
        Directory.CreateDirectory(folder);
        var stamp = $"{DateTime.Now:yyyyMMdd-HHmmss-fff}-{Environment.ProcessId}";
        var shot = Path.Combine(folder, $"looks-{stamp}.png");
        var (code, text) = await RemoteAsync(target, "screenshot", [.. shotArgs], shot, ToolContext.ForComparisonOnly); // the agent's own latest screenshot stays what its click coordinates refer to
        if (code == 0 && !File.Exists(shot) && Directory.GetFiles(folder, $"*-looks-{stamp}.png") is { Length: > 0 } several)
        {
            // Several PCs: each sent its picture, under its own name.
            foreach (var one in several) Forget(one);
            return (2, $"expect --looks-like: '{target}' names several PCs, and a baseline is compared with one: run it once for each. Nothing was compared.\n");
        }

        if (code != 0 || !File.Exists(shot)) return (code != 0 ? code : 1, text.Length > 0 ? text : "expect --looks-like: no screenshot came back.\n");
        var notes = string.Concat(text.Split('\n').Where(l => l.StartsWith('[') || l.Contains("no-capture", StringComparison.Ordinal) || l.Contains("is covered", StringComparison.Ordinal)).Select(l => l.TrimEnd() + "\n"));

        if (a.Flag("update"))
        {
            Directory.CreateDirectory(Path.GetDirectoryName(baseline)!);
            File.Copy(shot, baseline, true);
            Forget(shot);
            var size = PngReader.Read(baseline, out _);
            return (0, $"baseline written: {baseline}{(size is { } s ? $" ({s.width}x{s.height})" : "")}\n{notes}");
        }

        if (PngReader.Read(baseline, out var whyNot) is not { } want) return (2, $"expect --looks-like: {baseline} cannot be compared: {whyNot}.\n");
        if (PngReader.Read(shot, out var whyShot) is not { } now) return (1, $"expect --looks-like: the screenshot could not be read back: {whyShot}.\n");
        if (want.width != now.width || want.height != now.height)
        {
            return (1, $"DIFFERENT SIZE: the picture is {now.width}x{now.height}, the baseline {Path.GetFileName(baseline)} is {want.width}x{want.height} (the window was resized, or the display scale differs): not compared.\n" +
                       $"now: {shot}\n{notes}");
        }

        int minX = now.width, minY = now.height, maxX = -1, maxY = -1;
        long differ = 0;
        for (var y = 0; y < now.height; y++)
        {
            var row = y * now.width * 3;
            for (var x = 0; x < now.width; x++)
            {
                var i = row + (x * 3);
                if (Math.Abs(now.rgb[i] - want.rgb[i]) <= tolerance && Math.Abs(now.rgb[i + 1] - want.rgb[i + 1]) <= tolerance && Math.Abs(now.rgb[i + 2] - want.rgb[i + 2]) <= tolerance) continue;
                differ++;
                if (x < minX) minX = x;
                if (x > maxX) maxX = x;
                if (y < minY) minY = y;
                if (y > maxY) maxY = y;
            }
        }

        long pixels = (long)now.width * now.height;
        var share = 100.0 * differ / pixels;
        string Pct(double v) => v == 0 ? "0" : v < 0.01 ? "under 0.01" : v.ToString(v < 1 ? "0.##" : "0.#", CultureInfo.InvariantCulture);
        var rule = $"a color channel may be off by {tolerance} of 255" + (allow > 0 ? $", {Pct(allow)}% of the pixels may differ" : "");
        if (share <= allow)
        {
            Forget(shot);
            return (0, $"looks like {Path.GetFileName(baseline)}: {now.width}x{now.height} pixels, {(differ == 0 ? "none differ" : $"{Pct(share)}% differ")} ({rule})\n{notes}");
        }

        // The part that differs, as it is now, as a picture of its own: small enough to look at.
        var (bx, by) = (Math.Max(0, minX - 8), Math.Max(0, minY - 8));
        var (bw, bh) = (Math.Min(now.width, maxX + 9) - bx, Math.Min(now.height, maxY + 9) - by);
        var part = Path.Combine(folder, $"looks-{stamp}-differs.png");
        var bgra = new byte[bw * bh * 4];
        for (var y = 0; y < bh; y++)
        {
            for (var x = 0; x < bw; x++)
            {
                var s = (((by + y) * now.width) + bx + x) * 3;
                var d = ((y * bw) + x) * 4;
                (bgra[d], bgra[d + 1], bgra[d + 2], bgra[d + 3]) = (now.rgb[s + 2], now.rgb[s + 1], now.rgb[s], 255);
            }
        }

        using (var file = File.Create(part)) PngWriter.Write(file, bgra, bw, bh);
        return (1, $"DIFFERS from {Path.GetFileName(baseline)}: {Pct(share)}% of the {now.width}x{now.height} pixels differ ({rule}), all within {bx},{by} {bw}x{bh} of the picture.\n" +
                   $"that part as it is now: {part}\nthe whole picture now: {shot}\n{notes}");
    }
}
