using AgentProbe.Tools;
using AgentProbe.Transport;
using AgentProbe.Util;

namespace AgentProbe.Controller;

/// <summary>
/// "It works on my machine": fingerprints two PCs with <c>envsnap</c> and prints only the differences.
/// Either side may be <c>local</c> (the developer PC), so "the PC where it fails" vs "the PC where it works" is one command.
/// </summary>
internal static class Compare
{
    public const string Usage = """
        compare <target-a> [target-b|local] [--dir FOLDER] [--reg KEY] [--grep REGEX]
          Differences in OS build, locale, drivers, runtimes, environment, PATH, installed programs and services.
          --dir also compares every file (size + version) under that folder on both PCs, e.g. the app's install folder.
          --reg also compares the values under that registry key. --grep keeps the differences that match, and says of how many.
          A PC that could not be looked at whole (too many files, a registry tree too deep) is named in the first line.
          The exit code is 0 whatever differs; when a PC cannot be looked at, it is that PC's (3 no such PC, 5 paused, 75 lost).
          With one target, it is compared against this PC. Each side is one PC.
        """;

    public static async Task<int> RunAsync(string[] args)
    {
        var a = ArgParser.Parse(args);
        if (a.Positionals.Count is < 1 or > 2)
        {
            Console.Error.WriteLine("usage: agentprobe " + Usage.TrimEnd());
            return 2;
        }

        var nameA = a.Positionals[0];
        var nameB = a.Positionals.Count == 2 ? a.Positionals[1] : "local";

        // Each side is one PC: the facts of several PCs would be laid over each other and compared as if they were one PC's.
        if (new[] { nameA, nameB }.FirstOrDefault(n => n.Contains(',') || n.Contains('*') || n.Equals("all", StringComparison.OrdinalIgnoreCase)) is { } several)
        {
            Console.Error.WriteLine($"compare: '{several}' names several PCs; each side is one PC. Nothing was compared. (`agentprobe list` has the names.)");
            return 2;
        }

        var pattern = EventTools.Pattern(a); // one that cannot be read is refused before two PCs are looked at
        var snapArgs = new List<string>();
        if (a.Get("dir") is { } dir) snapArgs.AddRange(["--dir", dir]);
        if (a.Get("reg") is { } reg) snapArgs.AddRange(["--reg", reg]);
        snapArgs.Add("--allow-missing"); // a folder or key that only one PC has is a difference, not the end of the comparison

        var snaps = await Task.WhenAll(SnapAsync(nameA, snapArgs), SnapAsync(nameB, snapArgs));
        var problems = snaps.Select(s => s.code).Where(c => c != 0).ToList();
        if (problems.Count > 0) return problems.FirstOrDefault(c => c is 5 or 75, problems[0]); // ask the person, or try again: that comes before the rest
        var results = snaps.Select(s => s.facts).ToList();
        var nowhere = results[0]!.Keys.Where(k => k.StartsWith("missing/", StringComparison.Ordinal) && results[1]!.ContainsKey(k)).Select(k => k["missing/".Length..]).ToList();
        if (nowhere.Count > 0)
        {
            Console.Error.WriteLine($"compare: on both PCs: {string.Join("; ", nowhere)}. Nothing was compared.");
            return 2;
        }

        var lines = SystemTools.Diff(results[0]!, results[1]!, nameA, nameB);
        var all = lines.Count;
        if (pattern != null) lines = lines.Where(l => pattern.IsMatch(l)).ToList();

        // What the snapshot left out is part of the count: "0 differences" of half a registry tree is no answer.
        var partly = new[] { (name: nameA, snaps[0].notes), (name: nameB, snaps[1].notes) }
            .SelectMany(s => s.notes.Where(n => n.StartsWith(Partly, StringComparison.Ordinal)).Select(n => $"{s.name}: {n[Partly.Length..]}")).ToList();

        // Group by the section before the first '/', biggest sections last so the important small ones are read first.
        Console.WriteLine($"{(pattern != null ? $"{lines.Count} of {all}" : lines.Count)} differences between {nameA} ({results[0].Count} facts) and {nameB} ({results[1].Count} facts)" +
                          (pattern != null ? $" match /{a.Get("grep")}/" : "") + (partly.Count > 0 ? $"   ! INCOMPLETE, there may be more: {string.Join("; ", partly)}" : "") +
                          $"   ~ differs   - only {nameA}   + only {nameB}");
        foreach (var g in lines.GroupBy(l => l[2..].Split('/', ':')[0]).OrderBy(g => g.Count()))
        {
            Console.WriteLine($"[{g.Key}] {g.Count()}");
            foreach (var l in g.Take(60)) Console.WriteLine("  " + l);
            if (g.Count() > 60) Console.WriteLine($"  … {g.Count() - 60} more (narrow with --grep \"^. {g.Key}/\")");
        }

        // What came with an answer and is no fact (a key that is new, a crash on an older agentprobe): it is said once only.
        foreach (var (name, notes) in new[] { (nameA, snaps[0].notes), (nameB, snaps[1].notes) })
            foreach (var note in notes.Where(n => !n.StartsWith(Partly, StringComparison.Ordinal))) Console.WriteLine($"{name}: {note}");
        return 0;
    }

    private const string Partly = "! this snapshot is incomplete: ";

    /// <summary>The facts of one PC, and the lines of its answer that are none; the code is not 0 when it could not be looked at (which has been said).</summary>
    private static async Task<(int code, Dictionary<string, string> facts, List<string> notes)> SnapAsync(string target, List<string> snapArgs)
    {
        string[] args = ["--tabs=1", .. snapArgs]; // an older target ignores it, and sends name=value as it always did
        var (text, errors) = (new StringWriter { NewLine = "\n" }, new StringWriter { NewLine = "\n" });
        var code = target.Equals("local", StringComparison.OrdinalIgnoreCase)
            ? await LocalRunner.RunAsync(ToolRegistry.Find("envsnap")!, args, text, errors, null)
            : await Cli.DaemonAsync(new PipeMsg { Op = "run", Target = target, Tool = "envsnap", Args = args }, "envsnap", true, text, captureErrors: errors);
        var facts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (code != 0)
        {
            Console.Error.Write(text.ToString() + errors);
            Console.Error.WriteLine($"compare: could not snapshot {target}.");
            return (code, facts, []);
        }

        var lines = text.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.TrimEnd('\r')).ToList();
        var notes = errors.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.TrimEnd()).ToList();
        var separator = lines.Remove("#tabs") ? '\t' : '=';
        foreach (var line in lines)
        {
            if (line.IndexOf(separator) is > 0 and var i) facts[line[..i]] = line[(i + 1)..];
            else if (line.Trim().Length > 0) notes.Add(line);
        }

        return (0, facts, notes);
    }
}
