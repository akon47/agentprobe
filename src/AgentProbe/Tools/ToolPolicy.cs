namespace AgentProbe.Tools;

/// <summary>
/// Does this call change the PC, or only look at it? One place decides, for two uses: a PC shared read-only refuses
/// every call that acts, and <c>history --as-steps</c> keeps the calls that act (the looks in between are not part
/// of a test). A command this list does not know counts as acting unless it is one of the quiet, read-only tools,
/// so a new tool is refused on a read-only PC until somebody has thought about it.
/// </summary>
internal static class ToolPolicy
{
    /// <summary>Loud tools that only observe: they copy or record, and change nothing an app or a person would notice.</summary>
    private static readonly HashSet<string> Observes = new(StringComparer.OrdinalIgnoreCase)
    {
        "dump", "pull", "heap", "wait", "expect", "result", "end", "trace", "screenshot", "record", "hangs", "blackbox", "changes", "bundle", "learn",
    };

    /// <summary>True when the call starts, stops, writes, changes a setting or sends input on the target.</summary>
    public static bool Acts(Tool tool, string[] args)
    {
        // Read exactly as the tool will read it: options may stand in front of the verb (`ui --window X click Y`), and
        // their values are not verbs.
        var a = tool.Parse(args);
        var first = tool.Verb(args);
        switch (tool.Name)
        {
            case "ui":
                return first is "click" or "rclick" or "dblclick" or "tap" or "dtap" or "set";
            case "screenshot":
                return a.Has("raise"); // brings a window to the front
            case "display" or "devices" or "deps":
                return tool.IsLoudForm(args); // set and reset, on and off, --run (starts the program)
            case "firewall":
                return first is "allow" or "block" or "unblock" or "dismiss" or "cleanup";
            case "crashdumps":
                return first is "on" or "off" || a.Has("no-autoreboot");
            case "wpr":
                return first is "start" or "stop" or "cancel"; // starts a system-wide recording
            case "http":
                return HttpTools.Acts(a); // GET and HEAD look; other methods change what the service holds
            case "keep":
                return args.Length > 0; // alone it lists
            case "clip":
                return first is "set" or "clear";
            case "end":
                return a.Flag("remove-exe"); // ending a session is the developer PC's to do; deleting a file of that PC, and its key, is a change
        }

        if (Observes.Contains(tool.Name)) return false;
        return !tool.Quiet;
    }

    /// <summary>Why a PC shared read-only does not run this call, or null when it may.</summary>
    public static string? ReadOnlyRefusal(Tool tool, string[] args) => Acts(tool, args)
        ? $"this PC is shared read-only: `{tool.Name}{(args.Length > 0 ? " " + Util.Format.Clip(string.Join(' ', args.Where(x => x is not ("--script" or "--as-file")).Take(2)), 60) : "")}` would change it (start, stop, write or send input), so it was not run. " +
          "Looking is allowed: triage, ps, proc, stacks, handles, events, crashes, read, ls, windows, ui (without an action), screenshot, dump, trace. " +
          "For more, the person there starts agentprobe again without --read-only." +
          (tool.Name == "end" ? " `end` without --remove-exe ends the session." : "")
        : null;
}
