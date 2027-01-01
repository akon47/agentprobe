using System.Diagnostics;
using System.Text;
using AgentProbe.Util;
using Microsoft.Win32;

namespace AgentProbe.Tools;

/// <summary>
/// Heavier captures for problems a snapshot cannot explain: automatic dumps at the moment of a crash, and
/// Windows Performance Recorder traces (CPU sampling, disk/file/registry I/O, heap) for analysis on the developer PC.
/// Both change machine state, so both register an undo that runs when the session ends.
/// </summary>
internal static class TraceTools
{
    private const string LocalDumpsKey = @"SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps";

    /// <summary>The folders crash dumps may be in: Windows' own default, the one set for all apps, and each app's own (LocalDumps).</summary>
    internal static List<string> DumpFolders()
    {
        var folders = new List<string> { Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CrashDumps") };
        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = hklm.OpenSubKey(LocalDumpsKey);
            void Add(RegistryKey? of)
            {
                if (of?.GetValue("DumpFolder") is string { Length: > 0 } folder) folders.Add(Environment.ExpandEnvironmentVariables(folder).TrimEnd('\\'));
            }

            Add(key);
            foreach (var app in key?.GetSubKeyNames() ?? [])
            {
                using var own = key!.OpenSubKey(app);
                Add(own);
            }
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            // the default folder is looked in all the same
        }

        return folders.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>The dumps in those folders, newest first; a folder that cannot be read is named.</summary>
    internal static List<FileInfo> Dumps(List<string> folders, List<string> unreadable)
    {
        var dumps = new List<FileInfo>();
        foreach (var folder in folders.Where(Directory.Exists))
        {
            try
            {
                dumps.AddRange(new DirectoryInfo(folder).GetFiles("*.dmp"));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                unreadable.Add(folder);
            }
        }

        return dumps.OrderByDescending(f => f.LastWriteTimeUtc).ToList();
    }

    private static readonly Dictionary<string, string> WprProfiles = new(StringComparer.OrdinalIgnoreCase)
    {
        ["general"] = "GeneralProfile", ["cpu"] = "CPU", ["disk"] = "DiskIO", ["file"] = "FileIO", ["registry"] = "Registry",
        ["heap"] = "Heap", ["memory"] = "VirtualAllocation", ["pool"] = "Pool", ["handle"] = "Handle", ["network"] = "Networking",
        ["dotnet"] = "DotNET", ["gpu"] = "GPU", ["power"] = "Power", ["video"] = "Video", ["audio"] = "Audio", ["minifilter"] = "Minifilter",
    };

    public static IEnumerable<Tool> Tools =>
    [
        new("crashdumps", "Capture", "Make Windows save a dump automatically whenever an app crashes",
            """
            crashdumps on [app.exe] [--full] [--folder DIR]     enable (for one app, or all apps)
            crashdumps off [app.exe]                             undo what this session set (for that app only)
            crashdumps                                           status + dumps collected so far
              Windows knows an app here by its file name alone: of a path only the name is used.
              Uses Windows Error Reporting "LocalDumps". Turn it on, reproduce the crash, then `pull` the .dmp.
              This is how to catch a crash that happens at startup or too fast for `dump`.
              Put back when the session ends, or, after a reset, when agentprobe next starts there as administrator.
            crashdumps --no-autoreboot                           (also together with `crashdumps on ...`)
              For the PC as a whole: after a blue screen the PC stays on it instead of restarting (CrashControl
              AutoReboot=0), so the person there can read the stop code. A reset that then leaves no blue screen
              behind was not a bugcheck. Windows may read this only when it starts. If the PC resets before the
              session ends, agentprobe puts it back the next time it starts there.
              Needs agentprobe elevated on the target. Reverted automatically when the session ends.
            """, CrashDumpsAsync) { Flags = CrashDumpsFlags },
        new("wpr", "Capture", "Record a Windows Performance Recorder trace (CPU, disk, file, registry, heap...) and fetch the .etl",
            """
            wpr start [cpu] [disk] [file] [registry] [heap] [memory] [network] [dotnet] [gpu] [general] ...
            wpr stop [-o trace.etl]        stop and bring the trace to the developer PC
            wpr status | wpr cancel
              Default profile: general. Open the .etl in Windows Performance Analyzer (WPA) or PerfView.
              `file` + `registry` give Process Monitor-style activity; `cpu` shows where time goes; `heap`/`memory`
              show who allocates. Traces grow fast (hundreds of MB per minute): start right before the repro, stop right after.
              Needs agentprobe elevated on the target. A recording left running is cancelled when the session ends.
            """, WprAsync),
    ];

    // ------------------------------------------------------------------ crashdumps

    /// <summary>One thing this session set, with an undo of its own: each app's dumps, all apps' dumps, AutoReboot.</summary>
    private sealed class Setting
    {
        /// <summary>The program's file name, "" for all apps, null for AutoReboot.</summary>
        public string? App;
        public string What = "";
        public Action Undo = () => { };

        /// <summary>The values under the key before the first change (absent ones are not in it), and as this session last set them.</summary>
        public Dictionary<string, (object value, RegistryValueKind kind)> Before = [];
        public Dictionary<string, object> Set = [];
        public bool KeyCreated;
    }

    private static readonly List<Setting> Settings = []; // also the lock for everything below
    private static bool _rootCreated; // the LocalDumps key itself is this session's: it goes with the last setting in it

    /// <summary>
    /// Takes one setting back: a value that is still as this session set it gets what it was before; one that somebody
    /// has changed since is theirs and stays. Throws when Windows does not allow it; the setting then stays on the list.
    /// </summary>
    private static void RevertDumps(Setting s, Target.TargetRuntime runtime)
    {
        lock (Settings)
        {
            if (!Settings.Contains(s)) return;
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            var path = DumpsKeyOf(s.App!);
            using (var key = hklm.OpenSubKey(path, writable: true))
            {
                foreach (var (name, set) in key != null ? s.Set : [])
                {
                    if (!set.Equals(key!.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames))) continue;
                    if (s.Before.TryGetValue(name, out var old)) key.SetValue(name, old.value, old.kind);
                    else key.DeleteValue(name, false);
                }
            }

            if (s.KeyCreated && s.App!.Length > 0) DeleteIfEmpty(hklm, path);
            if (_rootCreated && DeleteIfEmpty(hklm, LocalDumpsKey)) _rootCreated = false;
            Settings.Remove(s);
            SaveDumpsNote();
        }

        runtime.RemoveUndo(s.Undo);
    }

    private static string DumpsKeyOf(string app) => app.Length > 0 ? $@"{LocalDumpsKey}\{app}" : LocalDumpsKey;

    /// <summary>Deletes a key that holds nothing any more; false when something is (still) in it.</summary>
    private static bool DeleteIfEmpty(RegistryKey hklm, string path)
    {
        using (var key = hklm.OpenSubKey(path))
            if (key != null && (key.SubKeyCount > 0 || key.ValueCount > 0)) return false;
        hklm.DeleteSubKey(path, false);
        return true;
    }

    private static string[] CrashDumpsFlags => ["full", "no-autoreboot"];

    private static Task<int> CrashDumpsAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, CrashDumpsFlags);
        var verb = a.Positionals.Count > 0 ? a.Positionals[0].ToLowerInvariant() : null;
        var sub = verb ?? (a.Flag("no-autoreboot") ? "no-autoreboot" : "status");
        if (verb is not (null or "on" or "off" or "status")) return Task.FromResult(ctx.Fail("crashdumps: use on, off, --no-autoreboot, or nothing for status."));
        if (sub != "on") EventTools.Refuse(a, "that belongs to `crashdumps on [app.exe]`.", "full", "folder");
        if (sub is "off" or "status") EventTools.Refuse(a, "that goes alone or with `crashdumps on`; `crashdumps off` puts it back.", "no-autoreboot");
        if (a.Positionals.Count > (sub is "on" or "off" ? 2 : 1)) return Task.FromResult(ctx.Fail($"crashdumps {sub}: one app at a time (a name with spaces in quotes); '{a.Positionals[^1]}' is one too many. Nothing was changed."));

        // Windows looks an app up by its file name: under a whole path it would never find the setting.
        var app = "";
        if (a.Positionals.Count > 1)
        {
            app = Path.GetFileName(a.Positionals[1].Trim().Trim('"'));
            if (app.Length == 0) return Task.FromResult(ctx.Fail($"crashdumps {sub}: '{a.Positionals[1]}' names no program file. Nothing was changed."));
            if (!app.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) app += ".exe";
        }

        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);

        if (sub == "status")
        {
            using (var cc = hklm.OpenSubKey(CrashControlKey))
            {
                if (cc?.GetValue("AutoReboot") is 0)
                    ctx.Out.WriteLine($"after a blue screen: the PC stays on it (AutoReboot=0{(File.Exists(AutoRebootNote) ? ", set by agentprobe" : "")})");
            }

            using var key = hklm.OpenSubKey(LocalDumpsKey);
            if (key == null) ctx.Out.WriteLine("automatic crash dumps: off (Windows default)");
            else
            {
                var apps = key.GetSubKeyNames();
                var global = key.GetValue("DumpType") != null;
                string mine;
                lock (Settings) mine = Settings.Count(s => s.App != null) is var made and > 0 ? $" ({made} setting(s) made by this session)" : "";
                ctx.Out.WriteLine($"automatic crash dumps: {(global ? "on for all apps" : apps.Length > 0 ? $"on for {apps.Length} app(s): {Format.Clip(string.Join(", ", apps), 160)}" : "key present, no settings")}{mine}");
            }

            var (folders, unreadable) = (DumpFolders(), new List<string>());
            var dumps = Dumps(folders, unreadable);
            foreach (var f in dumps.Take(10))
                ctx.Out.WriteLine($"  {Format.Time(f.LastWriteTimeUtc)}  {Format.Bytes(f.Length)}  {f.FullName}");
            if (dumps.Count > 10) ctx.Out.WriteLine($"  … {dumps.Count - 10} older dumps in {string.Join(", ", dumps.Skip(10).Select(f => f.DirectoryName).Distinct(StringComparer.OrdinalIgnoreCase))}");
            foreach (var folder in unreadable) ctx.Out.WriteLine($"  ! {folder} could not be read: dumps there are not listed");

            return Task.FromResult(0);
        }

        if (!Environment.IsPrivilegedProcess) return Task.FromResult(ctx.Fail("crashdumps: needs agentprobe elevated on the target (it writes under HKLM). Ask the person there to start it with Run as administrator."));

        if (sub == "off")
        {
            // Only what THIS session set is reverted: other software (GPU drivers, streaming tools...) keeps its own entries here.
            List<Setting> todo;
            lock (Settings) todo = Settings.Where(s => app.Length == 0 || app.Equals(s.App, StringComparison.OrdinalIgnoreCase)).Reverse().ToList();
            if (todo.Count == 0)
            {
                ctx.Out.WriteLine($"this session did not turn anything on{(app.Length > 0 ? $" for {app}" : "")}; existing crash dump settings (from other software) were left untouched");
                return Task.FromResult(0);
            }

            var failed = 0;
            foreach (var s in todo)
            {
                try
                {
                    s.Undo();
                    ctx.Runtime.Audit.Write("reverted: " + s.What);
                    ctx.Out.WriteLine("reverted: " + s.What);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or InvalidOperationException)
                {
                    failed++;
                    ctx.Runtime.Audit.Write($"could not revert {s.What}: {ex.Message}");
                    ctx.Err.WriteLine($"NOT reverted: {s.What}: {ex.Message} (tried again when the session ends)");
                }
            }

            return Task.FromResult(failed > 0 ? 1 : 0);
        }

        // Two sessions that change the same settings would each put back what the other one had set.
        if (Target.LocalSession.OtherKindRuns)
            return Task.FromResult(ctx.Fail($"crashdumps: {(Target.LocalSession.IsThisProcess ? "this PC is also shared with a developer PC (agentprobe's other window)" : "a session of the PC's own user (-t local) runs on that PC too")}, and these settings can only be put back reliably by one of them. End the other one first. Nothing was changed."));

        if (sub == "no-autoreboot") return Task.FromResult(NoAutoReboot(ctx, hklm));

        var dumpFolder = a.Get("folder") ?? @"%LOCALAPPDATA%\CrashDumps";
        var forWhat = app.Length > 0 ? app : "all apps";
        bool rootMade;
        lock (Settings)
        {
            // The same app a second time: what was there before the first time is what the undo restores.
            var setting = Settings.FirstOrDefault(s => app.Equals(s.App, StringComparison.OrdinalIgnoreCase));
            using (var root = hklm.OpenSubKey(LocalDumpsKey)) _rootCreated |= root == null;
            rootMade = _rootCreated;
            if (setting == null)
            {
                setting = new Setting { App = app, What = $"automatic crash dumps ({forWhat})" };
                using var before = hklm.OpenSubKey(DumpsKeyOf(app));
                setting.KeyCreated = before == null;
                foreach (var name in new[] { "DumpFolder", "DumpType", "DumpCount" })
                    if (before?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is { } v) setting.Before[name] = (v, before.GetValueKind(name));
                var (mine, runtime) = (setting, ctx.Runtime);
                setting.Undo = () => RevertDumps(mine, runtime);
                Settings.Add(setting);
            }

            // Registered before the first value is written: a write that fails half way is put back too.
            ctx.Runtime.RemoveUndo(setting.Undo);
            ctx.Runtime.AddUndo(setting.What, setting.Undo);
            (setting.Set["DumpFolder"], setting.Set["DumpType"], setting.Set["DumpCount"]) = (dumpFolder, a.Flag("full") ? 2 : 1, 10);
            SaveDumpsNote(); // before the first value too: a PC that resets now is put back at the next start
            using var key = hklm.CreateSubKey(DumpsKeyOf(app));
            foreach (var (name, value) in setting.Set) key.SetValue(name, value, value is int ? RegistryValueKind.DWord : RegistryValueKind.ExpandString);
        }

        ctx.Runtime.Audit.Write($"automatic crash dumps turned on ({forWhat})");
        ctx.Out.WriteLine($"automatic crash dumps: on for {forWhat} ({(a.Flag("full") ? "full" : "mini")} dumps, up to 10) -> {Environment.ExpandEnvironmentVariables(dumpFolder)}");
        ctx.Out.WriteLine("reproduce the crash, then: agentprobe crashdumps   (lists them)   and   agentprobe pull <dump path>");
        if (app.Length > 0 && rootMade) ctx.Out.WriteLine("note: while this is on, Windows also keeps default mini dumps for other apps that crash (the setting's own behaviour).");
        return Task.FromResult(a.Flag("no-autoreboot") ? NoAutoReboot(ctx, hklm) : 0);
    }

    /// <summary>
    /// Written while crash dump settings here are this session's doing: what they are and what they were. A reset ends
    /// the session without its undo, and the next agentprobe that starts on this PC puts them back from here.
    /// </summary>
    private static string DumpsNote => Path.Combine(AppInfo.StateDir, "localdumps-restore.txt");

    /// <summary>Under the lock on <see cref="Settings"/>. "app|name|key made", then "value|name|as set|kind before|value before" for each.</summary>
    private static void SaveDumpsNote()
    {
        var mine = Settings.Where(s => s.App != null).ToList();
        if (mine.Count == 0)
        {
            File.Delete(DumpsNote);
            return;
        }

        var lines = new List<string> { $"root|{_rootCreated}" };
        foreach (var s in mine)
        {
            lines.Add($"app|{s.App}|{s.KeyCreated}");
            foreach (var (name, set) in s.Set)
            {
                if (!s.Before.TryGetValue(name, out var old)) lines.Add($"value|{name}|{set}|absent|");
                else if (old.kind is RegistryValueKind.DWord or RegistryValueKind.String or RegistryValueKind.ExpandString) lines.Add($"value|{name}|{set}|{old.kind}|{old.value}");
            }
        }

        Directory.CreateDirectory(AppInfo.StateDir);
        File.WriteAllLines(DumpsNote, lines);
    }

    /// <summary>Crash dump settings an earlier session made and could not take back: back now, or at the end when this start continues that session.</summary>
    private static void TakeOverDumps(Target.TargetRuntime runtime, bool resumed)
    {
        if (!File.Exists(DumpsNote)) return;
        if (!Environment.IsPrivilegedProcess)
        {
            runtime.Audit.Write("an earlier session left automatic crash dumps turned on: start agentprobe as administrator once to put the settings back");
            return;
        }

        var found = new List<Setting>();
        lock (Settings)
        {
            foreach (var p in File.ReadAllLines(DumpsNote).Select(l => l.Split('|')))
            {
                if (p is ["root", var root]) _rootCreated = root == "True";
                else if (p is ["app", var app, var made])
                {
                    var s = new Setting { App = app, KeyCreated = made == "True", What = $"automatic crash dumps ({(app.Length > 0 ? app : "all apps")})" };
                    s.Undo = () => RevertDumps(s, runtime);
                    found.Add(s);
                }
                else if (p is ["value", var name, var set, var kind, var was] && found.Count > 0)
                {
                    static object Typed(string text, bool number) => number && int.TryParse(text, out var v) ? v : text;
                    found[^1].Set[name] = Typed(set, name != "DumpFolder");
                    if (Enum.TryParse<RegistryValueKind>(kind, out var before)) found[^1].Before[name] = (Typed(was, before == RegistryValueKind.DWord), before);
                }
            }

            Settings.RemoveAll(s => s.App != null);
            Settings.AddRange(found);
        }

        foreach (var s in found) runtime.AddUndo(s.What, s.Undo); // also when it is put back now: if that fails, the end tries again
        if (resumed) return;
        foreach (var s in found)
        {
            try
            {
                s.Undo();
                runtime.Audit.Write($"reverted: {s.What}, set by an earlier session that ended with a reset");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or InvalidOperationException)
            {
                runtime.Audit.Write($"could not put back {s.What} of an earlier session: {ex.Message}");
            }
        }
    }

    // ------------------------------------------------------------------ crashdumps --no-autoreboot

    private const string CrashControlKey = @"SYSTEM\CurrentControlSet\Control\CrashControl";

    /// <summary>
    /// Written while AutoReboot=0 is this agentprobe's doing: the value to put back. A reset ends the session without
    /// its undo, so the next agentprobe that starts on this PC puts the value back from here.
    /// </summary>
    private static string AutoRebootNote => Path.Combine(AppInfo.StateDir, "autoreboot-restore.txt");

    private static int NoAutoReboot(ToolContext ctx, RegistryKey hklm)
    {
        using var cc = hklm.OpenSubKey(CrashControlKey, writable: true);
        if (cc == null) return ctx.Fail($@"crashdumps: HKLM\{CrashControlKey} is missing on this PC.");
        var before = cc.GetValue("AutoReboot");
        if (before is 0)
        {
            ctx.Out.WriteLine("after a blue screen this PC already stays on it (AutoReboot=0): nothing changed");
            return 0;
        }

        Directory.CreateDirectory(AppInfo.StateDir);
        File.WriteAllText(AutoRebootNote, before is int v ? v.ToString(System.Globalization.CultureInfo.InvariantCulture) : "absent");
        cc.SetValue("AutoReboot", 0, RegistryValueKind.DWord);
        RegisterAutoRebootUndo(ctx.Runtime);
        ctx.Runtime.Audit.Write("after a blue screen this PC now stays on it instead of restarting (AutoReboot=0) until the session ends");
        ctx.Out.WriteLine($"after a blue screen this PC now stays on it instead of restarting (CrashControl AutoReboot=0, was {before ?? "not set (1)"}): the person there can read the stop code.");
        ctx.Out.WriteLine("Windows may read this only when it starts, so it is certain from the next start on. A hard reset or a power loss restarts the PC all the same:");
        ctx.Out.WriteLine("a reset that leaves no blue screen behind while this applies was not a bugcheck. Put back when the session ends, or, after a reset, when agentprobe next starts here.");
        return 0;
    }

    private static void RegisterAutoRebootUndo(Target.TargetRuntime runtime)
    {
        var setting = new Setting { What = "staying on a blue screen (AutoReboot)" };
        setting.Undo = () =>
        {
            lock (Settings)
            {
                if (!Settings.Contains(setting)) return;
                RestoreAutoReboot();
                if (File.Exists(AutoRebootNote)) throw new InvalidOperationException($@"HKLM\{CrashControlKey} could not be opened");
                Settings.Remove(setting);
            }

            runtime.RemoveUndo(setting.Undo);
        };
        lock (Settings)
        {
            Settings.RemoveAll(s => s.App == null); // one an earlier session could not put back: the note still has its value
            Settings.Add(setting);
        }

        runtime.AddUndo(setting.What, setting.Undo);
    }

    /// <summary>Puts AutoReboot back as the note says. True when there was something to put back and it was done.</summary>
    private static bool RestoreAutoReboot()
    {
        if (!File.Exists(AutoRebootNote)) return false;
        var was = File.ReadAllText(AutoRebootNote).Trim();
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var cc = hklm.OpenSubKey(CrashControlKey, writable: true);
        if (cc == null) return false;
        if (cc.GetValue("AutoReboot") is 0) // someone else may have changed it since: then it is theirs
        {
            if (int.TryParse(was, out var v)) cc.SetValue("AutoReboot", v, RegistryValueKind.DWord);
            else cc.DeleteValue("AutoReboot", false);
        }

        File.Delete(AutoRebootNote);
        return true;
    }

    /// <summary>
    /// At the start of sharing: AutoReboot=0 that an earlier session set and could not put back (the PC reset). Put
    /// back now, or, when this start continues that session after a reboot it asked for, put back when it ends.
    /// </summary>
    public static void TakeOverLeftovers(Target.TargetRuntime runtime, bool resumed)
    {
        try
        {
            TakeOverDumps(runtime, resumed);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or InvalidOperationException)
        {
            runtime.Audit.Write("could not put back the crash dump settings of an earlier session: " + ex.Message);
        }

        try
        {
            if (!File.Exists(AutoRebootNote)) return;
            if (!Environment.IsPrivilegedProcess)
            {
                runtime.Audit.Write("an earlier session made this PC stay on a blue screen (AutoReboot=0): start agentprobe as administrator once to put it back");
                return;
            }

            if (resumed) RegisterAutoRebootUndo(runtime);
            else if (RestoreAutoReboot()) runtime.Audit.Write("reverted: staying on a blue screen (AutoReboot), set by an earlier session that ended with a reset");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            runtime.Audit.Write("could not put back AutoReboot that an earlier session set: " + ex.Message);
        }
    }

    // ------------------------------------------------------------------ wpr

    private static (int code, string output) RunWpr(string arguments, int timeoutMs = 120000)
    {
        var psi = new ProcessStartInfo(AppInfo.WindowsProgram("wpr.exe"), arguments) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        try
        {
            using var p = Process.Start(psi)!;
            var sb = new StringBuilder();
            var pump = Task.WhenAll(
                Shell.PumpAsync(p.StandardOutput.BaseStream, s => { lock (sb) sb.Append(s); }),
                Shell.PumpAsync(p.StandardError.BaseStream, s => { lock (sb) sb.Append(s); }));
            if (!p.WaitForExit(timeoutMs))
            {
                Shell.KillTree(p);
                return (124, "wpr.exe did not finish in time");
            }

            pump.Wait(3000);
            return (p.ExitCode, new Squeezer().Apply(sb.ToString()));
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return (127, "wpr.exe was not found (it ships with Windows 10 and later).");
        }
    }

    private const int WprNothingRuns = unchecked((int)0xC5583000); // "There are no trace profiles running."

    /// <summary>The undo of the recording this session started; null once it was stopped or cancelled: a recording after that is not this session's.</summary>
    private static Action? _wprUndo;

    private static void ForgetWpr(Target.TargetRuntime runtime)
    {
        if (Interlocked.Exchange(ref _wprUndo, null) is { } undo) runtime.RemoveUndo(undo);
    }

    private static async Task<int> WprAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args);
        var sub = a.Positionals.Count > 0 ? a.Positionals[0].ToLowerInvariant() : "status";
        if (sub == "status")
        {
            var (code, text) = RunWpr("-status");
            ctx.Out.Write(text);
            return code;
        }

        if (!Environment.IsPrivilegedProcess) return ctx.Fail("wpr: needs agentprobe elevated on the target. Ask the person there to start it with Run as administrator.");

        switch (sub)
        {
            case "start":
            {
                var names = a.Positionals.Skip(1).DefaultIfEmpty("general").ToList();
                var profiles = new List<string>();
                foreach (var n in names)
                {
                    if (!WprProfiles.TryGetValue(n, out var profile)) return ctx.Fail($"wpr: unknown profile '{n}'. Known: {string.Join(", ", WprProfiles.Keys)}");
                    profiles.Add(profile);
                }

                var (code, text) = RunWpr(string.Join(' ', profiles.Select(p => "-start " + p)) + " -filemode");
                ctx.Out.Write(text);
                if (code != 0) return ctx.Fail($"wpr: could not start (exit {code}). Is another recording running? Try `wpr cancel`.");
                ForgetWpr(ctx.Runtime); // of one that somebody else has ended: Windows records one at a time
                var undo = () =>
                {
                    var (rc, said) = RunWpr("-cancel", 30000);
                    if (rc != 0 && rc != WprNothingRuns) throw new InvalidOperationException($"wpr -cancel: {Format.Clip(said.Trim(), 160)} (exit 0x{rc:X})");
                    Interlocked.Exchange(ref _wprUndo, null); // only now: `wpr stop` takes one that failed off the list
                };
                _wprUndo = undo;
                ctx.Runtime.AddUndo("WPR recording", undo);
                ctx.Runtime.Audit.Write("WPR recording started: " + string.Join(", ", profiles));
                ctx.Out.WriteLine($"recording {string.Join(" + ", profiles)}. Reproduce now, then: agentprobe wpr stop");
                return 0;
            }

            case "cancel":
            {
                var ours = _wprUndo != null;
                var (code, text) = RunWpr("-cancel", 30000);
                if (code == WprNothingRuns)
                {
                    ForgetWpr(ctx.Runtime);
                    return ctx.Fail("wpr cancel: no recording is running, so nothing was cancelled.");
                }

                ctx.Out.Write(text);
                if (code != 0) return ctx.Fail($"wpr cancel: failed (exit 0x{code:X}); a recording may still be running (`wpr status`).");
                ForgetWpr(ctx.Runtime);
                ctx.Runtime.Audit.Write($"WPR recording cancelled{(ours ? "" : " (not started by this session)")}");
                ctx.Out.WriteLine($"recording cancelled{(ours ? "" : " (it was not started by this session)")}");
                return 0;
            }

            case "stop":
            {
                var file = Path.Combine(Path.GetTempPath(), $"{AppInfo.Name}-{DateTime.Now:yyyyMMdd-HHmmss}.etl");
                ctx.Out.WriteLine("stopping and merging the trace (this can take a minute)...");
                var (code, text) = RunWpr($"-stop \"{file}\" \"agentprobe\"", 600000);
                if (code is 0 or WprNothingRuns) ForgetWpr(ctx.Runtime); // it has ended: the end of the session must not cancel somebody else's
                if (code != 0 || !File.Exists(file))
                {
                    ctx.Out.Write(text);
                    return ctx.Fail(code == WprNothingRuns ? "wpr stop: no recording is running." : $"wpr: stop failed (exit 0x{code:X}); the recording may still be running (`wpr status`).");
                }

                var size = new FileInfo(file).Length;
                ctx.Runtime.Audit.Write($"WPR recording stopped, {Format.Bytes(size)}");
                ctx.Out.WriteLine($"trace is {Format.Bytes(size)}; open it in Windows Performance Analyzer (WPA) or PerfView");
                await ctx.SendFile(Path.GetFileName(file).Replace(AppInfo.Name + "-", "trace-"), file, false, true);
                try
                {
                    // wpr leaves a folder of generated symbols next to the trace: do not leave it on the target.
                    if (Directory.Exists(file + ".NGENPDB")) Directory.Delete(file + ".NGENPDB", true);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // best effort
                }

                return 0;
            }

            default:
                return ctx.Fail("wpr: use start, stop, status or cancel.");
        }
    }
}
