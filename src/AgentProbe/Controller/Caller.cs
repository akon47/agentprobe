using AgentProbe.Native;

namespace AgentProbe.Controller;

/// <summary>Who runs this command line: two agents on one developer PC can use the same target, each with a "latest screenshot" of its own.</summary>
internal static class Caller
{
    // A shell is a new process for each command of an agent: it says nothing about who asks.
    private static readonly HashSet<string> Shells = new(StringComparer.OrdinalIgnoreCase) { "cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe", "sh.exe", "zsh.exe", "conhost.exe", AppInfo.Name + ".exe" };

    /// <summary>The programs this process was started from that still run, outermost first, each as "pid@start time".</summary>
    public static string[] Programs()
    {
        var all = ProcessSnapshot.Take().GroupBy(p => p.Pid).ToDictionary(g => g.Key, g => g.First());
        var chain = new List<string>();
        var at = all.GetValueOrDefault(Environment.ProcessId);
        for (var i = 0; i < 40 && at != null; i++)
        {
            // One that started after its child is not its parent: that one has ended, and its number was given out again.
            if (!all.TryGetValue(at.ParentPid, out var parent) || parent.Pid == at.Pid || parent.CreateTime > at.CreateTime) break;
            if (!Shells.Contains(parent.Name)) chain.Insert(0, $"{parent.Pid}@{parent.CreateTime}");
            at = parent;
        }

        return [.. chain];
    }
}
