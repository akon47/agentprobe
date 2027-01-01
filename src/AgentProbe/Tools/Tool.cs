using System.Text;
using AgentProbe.Target;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>A command that runs on the target PC and answers with compact text.</summary>
internal sealed record Tool(string Name, string Group, string Summary, string Usage, Func<ToolContext, string[], Task<int>> Run)
{
    /// <summary>Chatty read-only tools are not written to the on-screen activity log one by one.</summary>
    public bool Quiet { get; init; }

    /// <summary>
    /// The tool's options that take no value. The handler and everything that has to know what a call means (the
    /// read-only policy, the activity log) read the arguments with this one list: when each had its own idea of
    /// what is an option's value, `ui --window X click Y` was a look for one and a click for the other.
    /// </summary>
    public string[] Flags { get; init; } = [];

    /// <summary>The arguments as the tool itself reads them.</summary>
    public ArgParser Parse(string[] args) => ArgParser.Parse(args, Flags);

    /// <summary>The first word that is neither an option nor an option's value (`on` in `devices --for 10s on`), in lower case; "" when there is none.</summary>
    public string Verb(string[] args) => Parse(args).Positionals.FirstOrDefault()?.ToLowerInvariant() ?? "";

    /// <summary>For a quiet tool with subcommands: the ones that change something, which are logged and counted like any other command.</summary>
    public string[] LoudVerbs { get; init; } = [];

    /// <summary>
    /// For a quiet tool that has one form which does change the PC (<c>deps --run</c> starts a program): true
    /// for the arguments of that form, which is then logged and counted like any other command.
    /// </summary>
    public Func<string[], bool>? LoudWhen { get; init; }

    /// <summary>May this call stay out of the activity log's command lines?</summary>
    public bool IsQuiet(string[] args) => Quiet && !IsLoudForm(args);

    /// <summary>Is this the form of a quiet tool that changes the PC?</summary>
    public bool IsLoudForm(string[] args) => LoudWhen?.Invoke(args) == true || (LoudVerbs.Length > 0 && LoudVerbs.Contains(Verb(args)));
}

/// <summary>Everything a tool needs: where to write, when to stop, and the per-run state of this target.</summary>
internal sealed class ToolContext
{
    public required TextWriter Out { get; init; }

    public required TextWriter Err { get; init; }

    public required CancellationToken Ct { get; init; }

    public required TargetRuntime Runtime { get; init; }

    /// <summary>Sends a file back to the developer PC (name hint, local path, is-zip, delete-after).</summary>
    public required Func<string, string, bool, bool, Task> SendFile { get; init; }

    /// <summary>The programs on the developer PC the command came from (<see cref="Transport.Msg.By"/>); empty when that is not known.</summary>
    public string[] By { get; init; } = [];

    /// <summary>In place of <see cref="By"/>: a screenshot that nobody gets to see as theirs (`expect --looks-like`, `bundle`), so it is not the one that click coordinates and --diff refer to.</summary>
    public static readonly string[] ForComparisonOnly = ["comparison"];

    public bool ForComparison => By.SequenceEqual(ForComparisonOnly);

    public int Fail(string message)
    {
        Err.WriteLine(message);
        return 2;
    }
}

/// <summary>All tools, in help order.</summary>
internal static class ToolRegistry
{
    private static readonly Lazy<List<Tool>> AllTools = new(() =>
    [
        .. ExecTools.Tools,
        .. ControlTools.Tools,
        .. ClipTools.Tools,
        .. FileTools.Tools,
        .. KeepTools.Tools,
        .. ProcessTools.Tools,
        .. CounterTools.Tools,
        .. SystemTools.Tools,
        .. DeviceTools.Tools,
        .. SensorTools.Tools,
        .. NetTools.Tools,
        .. HttpTools.Tools,
        .. FirewallTools.Tools,
        .. EventTools.Tools,
        .. SessionNotes.Tools,
        .. BootHistory.Tools,
        .. DebugOutputTools.Tools,
        .. DepsTool.Tools,
        .. DumpTool.Tools,
        .. HeapTools.Tools,
        .. InspectTools.Tools,
        .. AccessTraceTools.Tools,
        .. TraceTools.Tools,
        .. UiTools.Tools,
        .. DisplayTools.Tools,
        .. UiaTools.Tools,
        .. RecordTools.Tools,
        .. WatchTools.Tools,
        .. HangTools.Tools,
        .. BlackboxTools.Tools,
        .. ChangesTools.Tools,
        .. AudioTools.Tools,
        .. FpsTools.Tools,
        .. BundleTools.Tools,
        .. FillTools.Tools,
        .. LearnTools.Tools,
        .. WaitTool.Tools,
        .. SessionTools.Tools,
    ]);

    public static IReadOnlyList<Tool> All => AllTools.Value;

    public static Tool? Find(string name) => All.FirstOrDefault(t => t.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

    public static string HelpList()
    {
        var sb = new StringBuilder();
        foreach (var g in All.GroupBy(t => t.Group))
        {
            sb.Append(g.Key).Append(":\n");
            foreach (var t in g) sb.Append("  ").Append(t.Name.PadRight(11)).Append(t.Summary).Append('\n');
        }

        return sb.ToString();
    }
}

/// <summary>Text writer that forwards to a callback; used for a tool's stdout and stderr.</summary>
internal sealed class CallbackWriter : TextWriter
{
    private readonly Action<string> write;

    public CallbackWriter(Action<string> write)
    {
        this.write = write;
        NewLine = "\n"; // the property also updates the string WriteLine uses; the CoreNewLine field alone does not
    }

    public override Encoding Encoding => Encoding.UTF8;

    public override void Write(char value) => write(value.ToString());

    public override void Write(string? value)
    {
        if (!string.IsNullOrEmpty(value)) write(value);
    }

    public override void Write(char[] buffer, int index, int count)
    {
        if (count > 0) write(new string(buffer, index, count));
    }
}
