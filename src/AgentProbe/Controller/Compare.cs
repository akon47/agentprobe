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
          --reg also compares the values under that registry key. --grep keeps the differences that match.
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

        var results = await Task.WhenAll(SnapAsync(nameA, [.. snapArgs]), SnapAsync(nameB, [.. snapArgs]));
        if (results.Any(r => r == null)) return 3;
        var nowhere = results[0]!.Keys.Where(k => k.StartsWith("missing/", StringComparison.Ordinal) && results[1]!.ContainsKey(k)).Select(k => k["missing/".Length..]).ToList();
        if (nowhere.Count > 0)
        {
            Console.Error.WriteLine($"compare: on both PCs: {string.Join("; ", nowhere)}. Nothing was compared.");
            return 2;
        }

        var lines = SystemTools.Diff(results[0]!, results[1]!, nameA, nameB);
        if (pattern != null) lines = lines.Where(l => pattern.IsMatch(l)).ToList();

        // Group by the section before the first '/', biggest sections last so the important small ones are read first.
        Console.WriteLine($"{lines.Count} differences between {nameA} ({results[0]!.Count} facts) and {nameB} ({results[1]!.Count} facts)   ~ differs   - only {nameA}   + only {nameB}");
        foreach (var g in lines.GroupBy(l => l[2..].Split('/', ':')[0]).OrderBy(g => g.Count()))
        {
            Console.WriteLine($"[{g.Key}] {g.Count()}");
            foreach (var l in g.Take(60)) Console.WriteLine("  " + l);
            if (g.Count() > 60) Console.WriteLine($"  … {g.Count() - 60} more (narrow with --grep \"^. {g.Key}/\")");
        }

        return 0;
    }

    private static async Task<Dictionary<string, string>?> SnapAsync(string target, string[] args)
    {
        var sw = new StringWriter();
        int code;
        if (target.Equals("local", StringComparison.OrdinalIgnoreCase))
        {
            code = await LocalRunner.RunAsync(ToolRegistry.Find("envsnap")!, args, sw, Console.Error, null);
        }
        else
        {
            code = await Cli.DaemonAsync(new PipeMsg { Op = "run", Target = target, Tool = "envsnap", Args = args }, "envsnap", true, sw);
        }

        if (code != 0)
        {
            Console.Error.Write(sw.ToString());
            Console.Error.WriteLine($"compare: could not snapshot {target}.");
            return null;
        }

        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in sw.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var i = line.IndexOf('=');
            if (i > 0) d[line[..i]] = line[(i + 1)..].TrimEnd('\r');
        }

        return d;
    }
}
