using System.Globalization;
using System.Text;
using AgentProbe.Tools;
using AgentProbe.Util;

namespace AgentProbe.Target;

/// <summary>One command the developer PC asked for. Kept so work can be picked up after a dropped connection.</summary>
internal sealed class RunRecord
{
    private const int MaxOutput = 256 * 1024;
    private readonly StringBuilder _output = new();

    public int No { get; init; }

    public string Tool { get; init; } = "";

    public string[] Args { get; init; } = [];

    public string Controller { get; init; } = "";

    public DateTime StartUtc { get; init; } = DateTime.UtcNow;

    public DateTime? EndUtc { get; set; }

    public int? ExitCode { get; set; }

    /// <summary>True when the connection dropped while this was running, so the developer PC never saw the end.</summary>
    public bool Orphaned { get; set; }

    /// <summary>
    /// Carried over from before agentprobe restarted on this PC (a reboot, or an update of agentprobe itself): the
    /// command line and result are known, the output is not.
    /// </summary>
    public bool BeforeReboot { get; init; }

    /// <summary>What the restart was: "reboot", "update" or "elevate" (agentprobe went on with administrator rights).</summary>
    public string Restart { get; init; } = "reboot";

    public long OutputChars { get; private set; }

    /// <summary>The command as a person would type it (the CLI's internal --script marker is dropped).</summary>
    public string CommandLine => Tool + (Args.Length > 0 ? " " + string.Join(' ', Args.Where(a => a != "--script")) : "");

    public void Append(string text)
    {
        lock (_output)
        {
            OutputChars += text.Length;
            _output.Append(text);
            if (_output.Length > MaxOutput) _output.Remove(0, _output.Length - (MaxOutput * 3 / 4));
        }
    }

    public string Output()
    {
        lock (_output) return _output.ToString();
    }
}

/// <summary>
/// Append-only activity log on the target PC. It belongs to the person who owns that PC:
/// the remote side can add to it but has no command to read around, edit or delete it.
/// </summary>
internal sealed class AuditLog
{
    private readonly object _gate = new();
    private readonly Lazy<string?> _path = new(Locate);

    /// <summary>Next to the exe when that folder is writable, else in the per-user folder. Created on first use.</summary>
    private static string? Locate()
    {
        foreach (var dir in new[] { Path.GetDirectoryName(AppInfo.ExePath)!, Path.Combine(AppInfo.StateDir, "logs") })
        {
            try
            {
                Directory.CreateDirectory(dir);
                var path = Path.Combine(dir, $"{AppInfo.Name}-activity.log");
                File.AppendAllText(path, "");
                return path;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // exe folder not writable: fall back to the per-user folder
            }
        }

        return null;
    }

    public string? FilePath => _path.Value;

    /// <summary>Raised for every line so the console can mirror it, with the whole text when the line shortened it.</summary>
    public event Action<string, string?>? Line;

    /// <param name="detail">The whole of what <paramref name="message"/> shortens (a command's full text), for the screen.</param>
    public void Write(string message, string? detail = null)
    {
        // One line, whatever is in it: a line break that came with a command would begin a line that looks like one of
        // this log's own, with any time and any text.
        message = string.Concat(message.Select(c => char.IsControl(c) || c is '\u2028' or '\u2029' ? ' ' : c));
        var line = $"{DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)}  {message}";
        lock (_gate)
        {
            if (_path.Value is { } path)
            {
                try
                {
                    for (var attempt = 1; ; attempt++)
                    {
                        try
                        {
                            File.AppendAllText(path, line + Environment.NewLine, Encoding.UTF8);
                            break;
                        }
                        catch (IOException) when (attempt < 10)
                        {
                            Thread.Sleep(10); // another agentprobe of this PC writes its line right now
                        }
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
                {
                    // disk full, locked or read-only: the on-screen log still shows it, and what is being done goes on
                }
            }
        }

        Line?.Invoke(line, detail);
    }
}

/// <summary>State of this target that outlives a single connection: workspace, jobs, captures, history.</summary>
internal sealed class TargetRuntime
{
    private readonly List<RunRecord> _history = [];
    private int _runNo;
    private string? _workDir;
    private FileStream? _workDirMarker; // open for as long as this process uses the workspace
    private Timer? _workDirInUse;

    public TargetRuntime(string? label, string? workDir)
    {
        Label = label;
        _workDir = workDir;
        if (workDir != null) HoldWorkDir(workDir);
        Jobs = new JobManager(this);
    }

    /// <summary>
    /// Says that this process uses the workspace, and goes on saying when: a later start counts a folder's unused
    /// days from its marker's time, and a session that ran for three days before it was cut off has not left its
    /// folder unused for three days.
    /// </summary>
    private void HoldWorkDir(string dir)
    {
        _workDirMarker = WorkFolders.Hold(dir);
        if (_workDirMarker is { } marker) _workDirInUse = new Timer(_ => WorkFolders.StillInUse(marker), null, TimeSpan.FromMinutes(30), TimeSpan.FromMinutes(30));
    }

    private void LetGoOfMarker()
    {
        _workDirInUse?.Dispose();
        _workDirInUse = null;
        _workDirMarker?.Dispose();
    }

    public AuditLog Audit { get; } = new();

    public JobManager Jobs { get; }

    public DebugCapture? DebugCapture { get; set; }

    public Watcher? Watcher { get; set; }

    /// <summary>A recording of what changes on the screen (`record`).</summary>
    public Tools.Recorder? Recorder { get; set; }

    /// <summary>Catches programs that stop responding (`hangs on`).</summary>
    public Tools.HangWatch? HangWatch { get; set; }

    /// <summary>Notes what a person does in a program (`learn on`).</summary>
    public Tools.Learner? Learner { get; set; }

    /// <summary>Sees which files change (`changes on`).</summary>
    public Tools.FolderChanges? FolderChanges { get; set; }

    /// <summary>Keeps the last minutes of the PC (`blackbox on`).</summary>
    public Tools.Blackbox? Blackbox { get; set; }

    public AccessTracer? Tracer { get; set; }

    public string? Label { get; set; }

    public DateTime StartedUtc { get; } = DateTime.UtcNow;

    /// <summary>
    /// Set by the host: registers a one-shot autostart and writes resume state before a reboot. Returns how the
    /// session resumes, and what it had changed on this PC and has put back for the reboot.
    /// </summary>
    public Func<(string how, List<string> reverted)>? PrepareReboot { get; set; }

    /// <summary>
    /// Set by the host: replaces agentprobe's exe with the given one (already checked to run; its version is the
    /// second argument) and restarts sharing from it with the session's approval and workspace. Returns what happens next.
    /// </summary>
    public Func<string, string, string>? UpdateTo { get; set; }

    /// <summary>Asks the person at this PC to let agentprobe go on with administrator rights: whether they did, and what to say.</summary>
    public Func<TimeSpan, string?, CancellationToken, (int code, string text)>? Elevate { get; set; }

    /// <summary>Set by the host: ends sharing (optionally deleting the exe).</summary>
    public Action<bool>? RequestEnd { get; set; }

    public bool RebootPending { get; set; }

    /// <summary>The person here is being asked for administrator rights, or has just allowed them (`elevate`).</summary>
    public bool Elevating { get; set; }

    /// <summary>Held where a reboot or `elevate` begins: both write what the session resumes from, so only one may be under way.</summary>
    public object RestartGate { get; } = new();

    /// <summary>
    /// The person shared this PC with <c>share --read-only</c>: commands that look are run, commands that change
    /// anything (start, stop, write, send input) are refused. See <see cref="Tools.ToolPolicy"/>.
    /// </summary>
    public bool ReadOnly { get; init; }

    /// <summary>This is the session on the developer PC itself (see <see cref="LocalSession"/>).</summary>
    public bool IsLocal { get; init; }

    /// <summary>In such a session: the folder the command that runs now was typed in. Null on another PC, where it means nothing.</summary>
    public AsyncLocal<string?> CallerDir { get; } = new();

    /// <summary>Where relative paths start and commands run: the workspace, or the caller's folder on their own PC.</summary>
    public string BaseDir => CallerDir.Value ?? WorkDir;

    /// <summary>With <see cref="CallerDir"/>: the environment there. A program started for the command gets it, as it would from that terminal.</summary>
    public AsyncLocal<Dictionary<string, string>?> CallerEnv { get; } = new();

    public void UseCallerEnvironment(System.Diagnostics.ProcessStartInfo psi)
    {
        if (CallerEnv.Value is not { Count: > 0 } env) return;
        psi.Environment.Clear();
        foreach (var (name, value) in env) psi.Environment[name] = value;
    }

    /// <summary>
    /// The person at this PC has paused remote commands (the space bar in agentprobe's window; Enter resumes): every new command is refused
    /// until they resume. What is already running goes on.
    /// </summary>
    public volatile bool Paused;

    /// <summary>The commands that run now, with what stops each of them: they end with the session, as its jobs do.</summary>
    public System.Collections.Concurrent.ConcurrentDictionary<RunRecord, CancellationTokenSource> Commands { get; } = new();

    /// <summary>Crashes and hangs Windows logged up to this moment have been reported to the developer PC (see <see cref="Tools.CrashNotes"/>).</summary>
    public DateTime CrashesSeenUtc = DateTime.UtcNow;

    /// <summary>Set while `firewall dismiss --auto` is on: cancelling it stops the watch.</summary>
    public CancellationTokenSource? PromptWatch;

    /// <summary>How many system prompts this session closed (each one can leave firewall rules behind).</summary>
    public int PromptsClosed;

    /// <summary>The names of the firewall rules `firewall allow` made in this session: removed at its end, so never "left over".</summary>
    public HashSet<string> SessionFirewallRules { get; } = [];

    /// <summary>
    /// When this process will be gone: Windows ends one whose window was closed about five seconds later, whatever it is
    /// doing. What is tried again and again until then is given up in time to say so.
    /// </summary>
    public DateTime? EndsUtc { get; set; }

    private readonly List<(string what, Action undo, bool afterJobs, Func<bool>? atOnce)> _undo = [];

    /// <summary>Registers how to revert a change a tool made to this PC; run (newest first) when the session ends.</summary>
    /// <param name="afterJobs">At the end of the session, only after its jobs were stopped: a program that still runs would write its settings again.</param>
    /// <param name="atOnce">The same in one try, true when it worked: every change has this turn before <paramref name="undo"/> goes on trying with one of them.</param>
    public void AddUndo(string what, Action undo, bool afterJobs = false, Func<bool>? atOnce = null)
    {
        lock (_undo) _undo.Add((what, undo, afterJobs, atOnce));
    }

    /// <summary>Changes are registered that are only put back once the session's programs have stopped (`keep`).</summary>
    public bool UndoWaitsForJobs
    {
        get
        {
            lock (_undo) return _undo.Any(u => u.afterJobs);
        }
    }

    /// <summary>Forgets an undo whose change was already reverted another way (`freeze --off`), so the end of the session does not claim it.</summary>
    public void RemoveUndo(Action undo)
    {
        lock (_undo) _undo.RemoveAll(u => u.undo == undo);
    }

    /// <summary>Logs whose new lines are added to the answers of the commands that follow (`follow`).</summary>
    public List<Tools.SessionNotes.Followed> Followed { get; } = [];

    /// <summary>Windows already reported as not responding, so each hang is said once (see <see cref="Tools.SessionNotes"/>).</summary>
    public HashSet<nint> HungReported { get; } = [];

    /// <summary>Looks whether those windows answer again, for as long as there are any.</summary>
    public Timer? HungWatch;

    /// <summary>What the next answer has to say about the session itself (the workspace was deleted from outside).</summary>
    public System.Collections.Concurrent.ConcurrentQueue<string> Notes { get; } = new();

    /// <summary>Processes this session froze or limited (`freeze`, `limit`), with what to put back.</summary>
    public Tools.ProcessControls Controls { get; } = new();

    public bool HasWorkDir => _workDir != null;

    /// <summary>Where a script is written for the time it runs.</summary>
    public string ScriptDir
    {
        get
        {
            if (!OneCommand) return WorkDir;
            var dir = Path.Combine(Path.GetTempPath(), AppInfo.Name, "scripts");
            Directory.CreateDirectory(dir);
            return dir;
        }
    }

    /// <summary>This process runs one command on the developer PC itself: its "workspace" is the folder the user is in, where nothing of agentprobe's own belongs.</summary>
    public bool OneCommand { get; init; }

    /// <summary>
    /// Scratch folder for pushed builds and relative paths. Created on first use and removed when sharing ends,
    /// so a normal session leaves nothing behind. Made again when something else deleted it (a clean-up of %TEMP%).
    /// </summary>
    public string WorkDir
    {
        get
        {
            lock (_workDirGate) // the first commands may come at the same time: all of them get the same folder
            {
                if (_workDir == null)
                {
                    _workDir = WorkFolders.Create();
                    HoldWorkDir(_workDir);
                }
                else if (!_workDirEnded && !Directory.Exists(_workDir) && WorkFolders.IsOurs(_workDir))
                {
                    Directory.CreateDirectory(_workDir);
                    if (_workDirMarker == null) HoldWorkDir(_workDir);
                    Notes.Enqueue($"the session workspace {_workDir} had been deleted, not by agentprobe: it was made again, empty. What was pushed or written there is gone");
                    Audit.Write($"the session workspace had been deleted, not by agentprobe; made again: {_workDir}");
                }

                return _workDir;
            }
        }
    }

    private readonly object _workDirGate = new();
    private bool _workDirEnded; // the session has removed it, or left it to the next instance

    /// <summary>The workspace goes to the next instance (an update, a reboot): this process lets go of it.</summary>
    public void LeaveWorkDir()
    {
        if (_workDir == null) return;
        _workDirEnded = true;
        LetGoOfMarker();
        _workDirMarker = null;
        WorkFolders.LeaveFor(_workDir);
    }

    public string ResolvePath(string path)
    {
        path = Environment.ExpandEnvironmentVariables(path.Trim('"'));
        return Path.GetFullPath(Path.IsPathRooted(path) ? path : Path.Combine(BaseDir, path));
    }

    public RunRecord NewRun(string tool, string[] args, string controller)
    {
        var r = new RunRecord { No = Interlocked.Increment(ref _runNo), Tool = tool, Args = args, Controller = controller };
        lock (_history)
        {
            _history.Add(r);
            if (_history.Count > 300)
            {
                _runsGoneUpTo = _history[0].No;
                _history.RemoveAt(0);
            }
        }

        return r;
    }

    private int _runsGoneUpTo;

    /// <summary>The runs up to this number are not kept any more (0: every run of the session is): an answer about "the session" has to say so.</summary>
    public int RunsGoneUpTo
    {
        get
        {
            lock (_history) return _runsGoneUpTo;
        }
    }

    public List<RunRecord> History()
    {
        lock (_history) return [.. _history];
    }

    /// <summary>The most recent runs as tab-separated lines (number, start, end, exit code or empty, command) for the resume state.</summary>
    public List<string> ExportHistory(int max)
    {
        lock (_history)
        {
            return _history.Where(r => r.Tool is not ("history" or "result")).TakeLast(max)
                .Select(r => string.Join('\t', r.No, r.StartUtc.Ticks, (r.EndUtc ?? DateTime.UtcNow).Ticks, r.ExitCode?.ToString() ?? "", r.BeforeReboot ? r.Restart : "", r.CommandLine.Replace('\t', ' ').Replace('\n', ' ')))
                .ToList();
        }
    }

    /// <summary>Restores runs exported before a restart (see <see cref="RunRecord.Restart"/>); numbering continues after them.</summary>
    public void SeedHistory(IEnumerable<string> lines, string restart = "reboot")
    {
        lock (_history)
        {
            var seeded = 0;
            foreach (var line in lines)
            {
                // number, start, end, exit code, [the restart an older record was already carried over], command.
                // (Lines written by agentprobe 0.2.4 and older have no restart field.)
                var f = line.Split('\t');
                if (f.Length < 5 || !int.TryParse(f[0], out var no) || !long.TryParse(f[1], out var start) || !long.TryParse(f[2], out var end)) continue;
                var carried = f.Length >= 6 && f[4] is "" or "reboot" or "update" or "elevate";
                var earlier = carried && f[4].Length > 0 ? f[4] : null;
                if (seeded++ == 0) _runsGoneUpTo = no - 1; // numbers start at 1: what came before was not carried over
                _history.Add(new RunRecord
                {
                    No = no,
                    Tool = string.Join(' ', f[(carried ? 5 : 4)..]),
                    StartUtc = new DateTime(start, DateTimeKind.Utc),
                    EndUtc = new DateTime(end, DateTimeKind.Utc),
                    ExitCode = int.TryParse(f[3], out var code) ? code : null,
                    BeforeReboot = true,
                    Restart = earlier ?? restart,
                });
                _runNo = Math.Max(_runNo, no);
            }
        }
    }

    /// <summary>The number of the newest run so far.</summary>
    public int LastRunNumber => _runNo;

    /// <summary>Makes the next run number follow <paramref name="number"/> (the session continues after a restart).</summary>
    public void ContinueRunsAfter(int number)
    {
        lock (_history) _runNo = Math.Max(_runNo, number);
    }

    /// <summary>
    /// Stops what tools left running in the background of this process (a watch, a debug-output capture, an access
    /// trace) and returns their names. An ETW session in particular would outlive the process.
    /// </summary>
    public List<string> StopCaptures()
    {
        var stopped = new List<string>();
        foreach (var (name, stop) in new (string, Action)[]
                 {
                     ("watch", () => { var w = Watcher; Watcher = null; w?.Dispose(); if (w != null) stopped.Add("watch"); }),
                     ("hang watch", () => { var h = HangWatch; HangWatch = null; h?.Dispose(); if (h != null) stopped.Add("hang watch"); }),
                     ("learning", () => { var l = Learner; Learner = null; l?.Dispose(); if (l != null) stopped.Add("learning"); }),
                     ("file watch", () => { var f = FolderChanges; FolderChanges = null; f?.Dispose(); if (f != null) stopped.Add("file watch"); }),
                     ("blackbox", () => { var b = Blackbox; Blackbox = null; b?.Dispose(); if (b != null) stopped.Add("blackbox"); }),
                     ("screen recording", () => { var r = Recorder; Recorder = null; r?.Dispose(); if (r != null) stopped.Add("screen recording"); }),
                     ("debug-output capture", () => { var d = DebugCapture; DebugCapture = null; d?.Dispose(); if (d != null) stopped.Add("debug-output capture"); }),
                     ("access trace", () => { var t = Tracer; Tracer = null; t?.Dispose(); if (t != null) stopped.Add("access trace"); }),
                 })
        {
            try
            {
                stop();
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                Audit.Write($"could not stop the {name}: {ex.Message}");
            }
        }

        foreach (var name in stopped) Audit.Write("stopped: " + name);
        return stopped;
    }

    public RunRecord? FindRun(int no)
    {
        lock (_history) return _history.FirstOrDefault(r => r.No == no);
    }

    /// <summary>Stops everything this session started and removes its scratch folder.</summary>
    /// <summary>When a requested reboot should have happened by; after that it is treated as not happening.</summary>
    public DateTime? RebootDeadlineUtc { get; set; }

    /// <summary>Reverts every change tools registered, newest first. Returns what was reverted, and what could not be, said as such.</summary>
    /// <param name="jobsStillRun">Leaves the ones that wait for the jobs to be stopped for a second call.</param>
    public List<string> RunUndo(bool jobsStillRun = false)
    {
        lock (_ending)
        {
            var failed = new List<(string what, Action undo, bool afterJobs, Func<bool>? atOnce)>();
            var done = RunUndoNow(jobsStillRun, failed);
            TryAgainLater(failed);
            return done;
        }
    }

    /// <summary>
    /// What could not be put back stays registered, for the next `end` (or the end after a reboot that did not happen).
    /// Not settings that were remembered: their copy has been set aside for the person by then.
    /// </summary>
    private void TryAgainLater(List<(string what, Action undo, bool afterJobs, Func<bool>? atOnce)> failed)
    {
        failed.Reverse(); // they come newest first
        lock (_undo) _undo.InsertRange(0, failed.Where(f => !f.afterJobs && !_undo.Any(u => u.undo == f.undo)).ToList());
    }

    // One at a time and to its end: the window that is closed while `end` or `reboot` is putting things back waits for
    // that, instead of finding nothing left to do and taking the process away in the middle of it.
    private readonly object _ending = new();

    private List<string> RunUndoNow(bool jobsStillRun, List<(string what, Action undo, bool afterJobs, Func<bool>? atOnce)> failed)
    {
        List<(string what, Action undo, bool afterJobs, Func<bool>? atOnce)> undo;
        lock (_undo)
        {
            undo = _undo.Where(u => !(jobsStillRun && u.afterJobs)).OrderBy(u => !u.afterJobs).ToList(); // those are done last: a lock (`hold`) on a file goes first
            _undo.RemoveAll(u => !(jobsStillRun && u.afterJobs));
        }

        var done = new List<string>();
        var again = new List<(string what, Action undo, bool afterJobs, Func<bool>? atOnce)>();
        foreach (var u in Enumerable.Reverse(undo))
        {
            // Settings have one try each first: one that a program holds is tried again for seconds, and when the
            // window was closed there may not be that much time for the others.
            if (u.atOnce is not { } atOnce) Full(u);
            else if (Try(atOnce)) Reverted(u.what);
            else again.Add(u);
        }

        foreach (var u in again) Full(u);
        return done;

        void Reverted(string what)
        {
            Audit.Write("reverted: " + what);
            done.Add(what);
        }

        void Full((string what, Action undo, bool afterJobs, Func<bool>? atOnce) u)
        {
            try
            {
                u.undo();
                Reverted(u.what);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                Audit.Write($"could not revert {u.what}: {ex.Message}");
                done.Add($"NOT {u.what} ({ex.Message.TrimEnd('.')})");
                failed.Add(u);
            }
        }
    }

    private static bool Try(Func<bool> atOnce)
    {
        try
        {
            return atOnce();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return false; // the full undo says why
        }
    }

    /// <summary>
    /// Stops the commands that still run, except the one that asks for it. Returns how many have stopped and the ones
    /// that did not within three seconds.
    /// </summary>
    public (int stopped, List<string> left) StopCommands()
    {
        var running = Commands.Where(c => c.Key.Tool is not ("end" or "reboot" or "selfupdate" or "elevate")).ToList();
        foreach (var (_, stop) in running)
        {
            try
            {
                _ = stop.CancelAsync(); // not here: what it sets off (a process tree that is ended) takes its time
            }
            catch (ObjectDisposedException)
            {
                // it has ended in this very moment
            }
        }

        var until = DateTime.UtcNow.AddSeconds(EndsUtc != null ? 1 : 3);
        while (running.Any(c => Commands.ContainsKey(c.Key)) && DateTime.UtcNow < until) Thread.Sleep(20);
        var left = running.Where(c => Commands.ContainsKey(c.Key)).Select(c => $"#{c.Key.No} {Format.Clip(c.Key.CommandLine, 60)}").ToList();
        return (running.Count - left.Count, left);
    }

    /// <summary>Ends the commands and jobs that run, before settings are put back that they could write again. Returns what was ended, and what could not be.</summary>
    public List<string> StopWork()
    {
        var (commands, left) = StopCommands();
        var ended = new List<string>();
        if (commands > 0) ended.Add($"{commands} command{(commands == 1 ? "" : "s")}");
        var running = Jobs.List().Where(j => j.ExitCode == null).ToList();
        var alive = Jobs.KillAll(); // it waits for them to end
        ended.AddRange(running.Where(j => !alive.Any(a => a.StartsWith($"{j.Name ?? "job " + j.Id} (", StringComparison.Ordinal))).Select(j => j.Name != null ? "job " + j.Name : "job " + j.Id));
        left.AddRange(alive);
        ended.AddRange(left.Select(l => "NOT " + l + ", which still runs"));
        return ended;
    }

    /// <summary>
    /// Ends the session's work on this PC: stops its commands, jobs and captures, puts back what it changed and removes its
    /// scratch folder. Returns what became of that, for an answer that says what happened and not what was meant
    /// to. A second call does what the first one could not, or what has come since.
    /// </summary>
    public EndOfSession Cleanup()
    {
        lock (_ending) return CleanupNow();
    }

    private EndOfSession CleanupNow()
    {
        var failed = new List<(string what, Action undo, bool afterJobs, Func<bool>? atOnce)>();
        var (commands, commandsLeft) = StopCommands(); // first: one may be changing what is put back next
        var undone = RunUndoNow(jobsStillRun: true, failed);
        var jobsRan = commands > 0;
        string? workDirLeft = null;
        var jobsLeft = new List<string>();

        // Each step on its own: one that fails must not keep the others from running.
        foreach (var step in new Action[]
                 {
                     () =>
                     {
                         var running = Jobs.List().Where(j => j.ExitCode == null).ToList();
                         jobsRan |= running.Count > 0;
                         jobsLeft.AddRange(Jobs.KillAll()); // it waits for them to end
                     },
                     () => undone.AddRange(RunUndoNow(jobsStillRun: false, failed)), // settings that were remembered (`keep`)
                     () => TryAgainLater(failed),
                     () => DebugCapture?.Dispose(),
                     () => Watcher?.Dispose(),
                     () => Recorder?.Dispose(),
                     () => HangWatch?.Dispose(),
                     () => Blackbox?.Dispose(),
                     () => FolderChanges?.Dispose(),
                     () => Learner?.Dispose(),
                     () => Tracer?.Dispose(), // an ETW session left running would outlive this process
                     () =>
                     {
                         // e.g. a pushed program that still runs: the folder stays in %TEMP%, and the answer says so
                         _workDirEnded = true;
                         if (_workDir != null) workDirLeft = WorkFolders.Remove(_workDir, patient: jobsRan);
                     },
                     () =>
                     {
                         _workDirInUse?.Dispose();
                         if (_workDir != null) WorkFolders.Release(_workDir, _workDirMarker);
                     },
                 })
        {
            try
            {
                step();
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // the steps that have something to say about a failure return it
            }
        }

        undone.Reverse(); // oldest first: in the order the changes were made
        const string not = "NOT ";
        return new EndOfSession(
            undone.Where(u => !u.StartsWith(not, StringComparison.Ordinal)).ToList(),
            undone.Where(u => u.StartsWith(not, StringComparison.Ordinal)).Select(u => u[not.Length..]).ToList(),
            jobsLeft,
            commands,
            commandsLeft,
            _workDir != null,
            workDirLeft);
    }
}

/// <summary>What <see cref="TargetRuntime.Cleanup"/> did.</summary>
/// <param name="PutBack">The changes of this session that were reverted.</param>
/// <param name="NotPutBack">The ones that could not be, each with the reason.</param>
/// <param name="JobsLeft">Jobs that were told to stop and of which something still ran two seconds later.</param>
/// <param name="Commands">How many commands still ran and were stopped.</param>
/// <param name="CommandsLeft">Commands that were told to stop and still ran seconds later.</param>
/// <param name="HadWorkDir">The session had made a scratch folder.</param>
/// <param name="WorkDirLeft">Why that folder is still there, or null when it is gone.</param>
internal sealed record EndOfSession(List<string> PutBack, List<string> NotPutBack, List<string> JobsLeft, int Commands, List<string> CommandsLeft, bool HadWorkDir, string? WorkDirLeft);
