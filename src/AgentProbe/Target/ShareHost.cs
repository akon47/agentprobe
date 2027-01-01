using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using AgentProbe.Transport;
using AgentProbe.Util;
using Microsoft.Win32;

namespace AgentProbe.Target;

/// <summary>
/// "Share this PC" mode: what runs when the exe is double-clicked on the PC to be tested.
/// It finds developer PCs on the LAN, asks the person at this PC once, then dials OUT to the approved one,
/// so this PC needs no firewall rule, no account and no installation.
/// </summary>
internal sealed partial class ShareHost
{
    private readonly ConcurrentDictionary<string, ControllerInfo> _seen = new();
    private string? _firstAnswer; // the key of the developer PC that answered first: the one `--yes` takes
    private readonly HashSet<string> _rejected = [];
    private readonly CancellationTokenSource _stop = new();
    private readonly List<string> _extraHosts = [];
    private readonly bool _autoYes;
    private readonly string? _trustPrefix;
    private TargetRuntime _runtime = null!;
    private Identity _identity = null!;
    private bool _keyKept; // the next session on this PC will have the same key
    private string? _trustedFingerprint;
    private bool _minimized;
    private bool _resumePaused;
    private int _minimizedDone;
    private byte[]? _trustedKey;
    private IPEndPoint? _lastEndpoint;
    private string _controllerName = "developer PC";
    private bool _named; // that name came from the PC that proved the approved key, not from an answer on the network
    private string? _callsItself; // what the answer said: for this window's "cannot connect to ..." only
    private int _ended;
    private bool _switchToDeveloper;
    private string _resumedAfter = "reboot"; // or "update", "elevate" (see ResumeState.Reason)
    private (string reason, TimeSpan validFor) _goesOnAs; // what the next instance was told of this session
    private volatile bool _connected; // a developer PC is connected right now
    private int _continueRunsAfter;
    private string? _handingOverTo; // the version a new instance of this exe is taking the session over as
    private string? _langAsked; // --lang, which the instance that resumes this session has to get too
    private int _exitCode;

    /// <summary>Exit code of share mode when the person pressed D: "this is my developer PC".</summary>
    public const int SwitchToDeveloper = 100;

    /// <summary>The person has just picked "share this PC" at the role question, so offering D again would be noise.</summary>
    public static bool RoleChosen { get; set; }

    private ShareHost(ArgParser args)
    {
        _autoYes = args.Flag("yes");
        _minimized = args.Flag("minimized");
        ReadOnlyShare = args.Flag("read-only");
        _trustPrefix = args.Get("trust")?.Replace("-", "").ToUpperInvariant();
        if (args.Get("controller") is { } hosts) _extraHosts.AddRange(hosts.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        _extraHosts.AddRange(args.Positionals);
        Label = args.Get("name");
        _langAsked = args.Get("lang");
        if (_langAsked != null) Lang.Set(_langAsked);
        IsResume = args.Flag("resume");
        LocalSession.IsThisProcess = _local = args.Flag("local");
    }

    private readonly bool _local; // the session on the developer PC itself (see LocalSession)

    private string? Label { get; set; }

    /// <summary><c>share --read-only</c>: the developer PC may look, not change. Said in the window and in the approval question.</summary>
    private static bool ReadOnlyShare { get; set; }

    /// <summary>", read-only" for the line that says with whose rights this PC is shared.</summary>
    private static string ReadOnlyNote => ReadOnlyShare ? Lang.T(", READ-ONLY: it can look, not run or change anything", ", 읽기 전용: 볼 수만 있고 실행하거나 바꿀 수 없음") : "";

    private bool IsResume { get; }

    public static async Task<int> RunAsync(string[] argv)
    {
        var args = ArgParser.Parse(argv, Switches);
        if (OptionWithoutValue(argv)?.TrimStart('-') is not { } bare || !bare.Equals("lang", StringComparison.OrdinalIgnoreCase))
            if (argv is not [.., "--lang"] && args.Get("lang") is { } lang) Lang.Set(lang); // a refusal is in the language asked for too
        if (Refused(argv) is { } refused)
        {
            Console.OutputEncoding = Encoding.UTF8; // read through a pipe, Korean in the console's code page is not text
            Console.WriteLine(refused);
            Program.HoldWindow();
            return 2;
        }

        if (args.Flag("dry-run")) return await new ShareHost(args).DryRunAsync();

        // Started by an instance that has just replaced the exe and is about to leave: let it go first.
        if (int.TryParse(args.Get("after"), out var previous) && previous > 0)
        {
            try
            {
                using var old = Process.GetProcessById(previous);
                old.WaitForExit(20000);
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                // already gone
            }
        }

        return await StartAsync(args);
    }

    /// <summary>Why these words after `share` do not share this PC, or null. The start screen asks before it opens a window for them.</summary>
    internal static string? Refused(string[] argv)
    {
        if (OptionWithoutValue(argv) is { } bare)
        {
            // `share --yes --name --read-only` would be a PC called "--read-only", shared with full control.
            return Lang.T(
                $"share: {bare} needs a value after it. Nothing was shared.",
                $"share: {bare} 뒤에 값이 필요합니다. 공유하지 않았습니다.");
        }

        if (SwitchWithValue(argv) is { } valued)
        {
            // `share --yes --read-only=True` must not become a share with full control because "True" was not read as yes.
            var name = valued[..valued.IndexOf('=')];
            return Lang.T(
                $"share: {name} takes no value: give it as {name}, or leave it out. Nothing was shared.",
                $"share: {name}에는 값을 주지 않습니다. {name}만 적거나 빼세요. 공유하지 않았습니다.");
        }

        var args = ArgParser.Parse(argv, Switches);
        if (UnknownOption(argv) is { } unknown)
        {
            // Not ignored: `share --yes --readonly` would share this PC with full control, and nobody would know.
            var meant = ClosestOption(unknown);
            return Lang.T(
                $"share: there is no option {unknown}{(meant != null ? $" (did you mean --{meant}?)" : "")}. Nothing was shared. The options are: --yes, --trust <key>, --name <name>, --read-only, --minimized, --lang en|ko, --dry-run; a developer PC's address is given without an option.",
                $"share: {unknown} 옵션은 없습니다{(meant != null ? $" (--{meant} 옵션을 뜻하셨나요?)" : "")}. 공유하지 않았습니다. 옵션: --yes, --trust <키>, --name <이름>, --read-only, --minimized, --lang en|ko, --dry-run. 개발 PC의 주소는 옵션 없이 적습니다.");
        }

        if (args.Flag("local") && argv.Length != 1)
        {
            return Lang.T(
                "share: --local is what agentprobe starts the session on this PC with, and takes nothing else. For an app on this PC: agentprobe -t local start --exe <path>. Nothing was shared.",
                "share: --local은 agentprobe가 이 PC의 세션을 시작할 때 쓰는 것이라 다른 옵션과 함께 쓸 수 없습니다. 이 PC의 앱을 테스트하려면: agentprobe -t local start --exe <경로>. 공유하지 않았습니다.");
        }

        if (args.Positionals.FirstOrDefault(Discovery.HasBadPort) is { } badPort)
        {
            return Lang.T(
                $"share: {badPort} does not end in a port (1 to 65535). Nothing was shared.",
                $"share: {badPort}의 포트가 올바르지 않습니다 (1~65535). 공유하지 않았습니다.");
        }

        if (args.Get("trust") is { } trust && trust.Replace("-", "").Length != 16)
        {
            // A shortened key would accept every developer PC whose key merely starts the same way.
            return Lang.T(
                "--trust needs the developer PC's full key, as its start screen (`agentprobe home`) shows it (for example 3F9A-21C4-88D0-B7E1).",
                "--trust에는 개발 PC의 키 전체가 필요합니다. 개발 PC의 시작 화면(`agentprobe home`)에 나옵니다 (예: 3F9A-21C4-88D0-B7E1).");
        }

        return null;
    }

    private static async Task<int> StartAsync(ArgParser args)
    {
        Controller.Updater.CleanupOld();

        // Two instances on one PC would fight over the workspace, the banner and the resume-after-reboot state.
        // (The session on a developer PC itself is apart: such a PC can be shared with another one at the same time.)
        var local = args.Flag("local");
        using var single = new Mutex(true, local ? LocalSession.MutexName : LocalSession.ShareMutexName, out var first);
        if (!first && local) return 1; // started twice in the same moment: the other one is the session
        if (!first)
        {
            Console.WriteLine(Lang.T(
                "agentprobe is already sharing this PC (look for its other window). Close that one first to start again.",
                "agentprobe가 이미 이 PC를 공유하고 있습니다 (다른 agentprobe 창을 확인하세요). 다시 시작하려면 그 창을 먼저 닫으세요."));
            if (!Console.IsInputRedirected)
            {
                Console.WriteLine();
                Console.Write(Lang.T("Press Enter to close.", "Enter를 누르면 닫힙니다."));
                Console.ReadLine();
            }

            return 1;
        }

        var host = new ShareHost(args);
        var code = await host.RunAsync();
        GC.KeepAlive(single);
        return host._switchToDeveloper ? SwitchToDeveloper : code;
    }

    /// <summary>The options of `share` that take no value, and the ones that take one (--resume and --after are what agentprobe gives itself).</summary>
    private static readonly string[] Switches = ["yes", "resume", "dry-run", "minimized", "read-only", "local"];
    private static readonly string[] Valued = ["trust", "controller", "name", "lang", "after"];

    /// <summary>The first option that wants a value and is followed by another option or by nothing; null when there is none.</summary>
    private static string? OptionWithoutValue(string[] argv)
    {
        for (var i = 0; i < argv.Length && argv[i] != "--"; i++)
        {
            if (!argv[i].StartsWith('-') || !Valued.Contains(argv[i].TrimStart('-'), StringComparer.OrdinalIgnoreCase)) continue;
            if (i + 1 == argv.Length || argv[i + 1].StartsWith("--", StringComparison.Ordinal) || IsOwnOption(argv[i + 1])) return argv[i];
            i++;
        }

        return null;
    }

    /// <summary>One of share's options, also with a single dash (which is read as one, and is no name for a PC).</summary>
    private static bool IsOwnOption(string word) => word.StartsWith('-') && Switches.Concat(Valued).Contains(word.TrimStart('-').Split('=')[0], StringComparer.OrdinalIgnoreCase);

    /// <summary>The first option that is on or off and was given a value; null when there is none.</summary>
    private static string? SwitchWithValue(string[] argv) =>
        argv.TakeWhile(a => a != "--").FirstOrDefault(a => a.StartsWith('-') && a.Contains('=') && Switches.Contains(a.TrimStart('-').Split('=')[0], StringComparer.OrdinalIgnoreCase));

    /// <summary>The first option that `share` does not have, read the way <see cref="ArgParser"/> reads the line (which keeps no list of what it was given); null when there is none.</summary>
    private static string? UnknownOption(string[] argv)
    {
        for (var i = 0; i < argv.Length && argv[i] != "--"; i++)
        {
            var a = argv[i];
            if (a.Length < 2 || a[0] != '-' || double.TryParse(a, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out _)) continue;
            var name = a.TrimStart('-');
            var hasValue = name.Contains('=');
            if (hasValue) name = name[..name.IndexOf('=')];
            if (Valued.Contains(name, StringComparer.OrdinalIgnoreCase))
            {
                if (!hasValue) i++; // its value, which may begin with a dash
                continue;
            }

            if (name.ToLowerInvariant() is "help" or "h" or "?") continue; // answered before `share` is reached
            if (!Switches.Contains(name, StringComparer.OrdinalIgnoreCase)) return hasValue ? a[..a.IndexOf('=')] : a; // as it was typed
        }

        return null;
    }

    /// <summary>The option that was probably meant: the same letters without the dashes (readonly), or one or two typing mistakes away.</summary>
    private static string? ClosestOption(string unknown)
    {
        static string Bare(string s) => s.Replace("-", "").Replace("_", "").ToLowerInvariant();
        static int Distance(string a, string b)
        {
            var row = Enumerable.Range(0, b.Length + 1).ToArray(); // edit distance, one row at a time
            for (var i = 1; i <= a.Length; i++)
            {
                var diagonal = row[0];
                row[0] = i;
                for (var j = 1; j <= b.Length; j++)
                {
                    var above = row[j];
                    row[j] = Math.Min(Math.Min(above, row[j - 1]) + 1, diagonal + (a[i - 1] == b[j - 1] ? 0 : 1));
                    diagonal = above;
                }
            }

            return row[b.Length];
        }

        var offered = Switches.Concat(Valued).Where(o => o is not ("resume" or "after" or "controller")).ToList();
        var best = offered.MinBy(o => Distance(Bare(unknown), Bare(o)))!;
        return Distance(Bare(unknown), Bare(best)) <= 2 ? best : null;
    }

    private async Task<int> RunAsync()
    {
        Console.OutputEncoding = Encoding.UTF8;
        string? workDir = null;
        List<string>? resumedHistory = null;
        if (IsResume)
        {
            var state = Resume.Take(out var unreadable);
            if (unreadable != null)
            {
                Console.WriteLine(Lang.T(
                    $"The session from before could not be resumed: its state cannot be read ({unreadable}). It was left as it is. Start agentprobe here to share this PC again.",
                    $"이전 세션을 이어 갈 수 없습니다. 저장된 상태를 읽을 수 없습니다 ({unreadable}). 그대로 두었습니다. 이 PC를 다시 공유하려면 agentprobe를 실행하세요."));
                Program.HoldWindow();
                return 1;
            }

            if (state == null)
            {
                Console.WriteLine(Lang.T("Nothing to resume (the previous session ended or expired).", "이어서 할 세션이 없습니다 (이전 세션이 끝났거나 만료됨)."));
                return 0;
            }

            _identity = Identity.FromPrivateKey(Convert.FromBase64String(state.TargetKey));
            _keyKept = TargetIdentity.IsKept(_identity);
            _trustedKey = Convert.FromBase64String(state.ControllerKey);
            _trustedFingerprint = Identity.FingerprintOf(_trustedKey);
            if (IPAddress.TryParse(state.ControllerHost, out var ip)) _lastEndpoint = new IPEndPoint(ip, state.ControllerPort);
            workDir = Directory.Exists(state.WorkDir) ? state.WorkDir : null;
            if (state.ControllerName.Length > 0) (_controllerName, _named) = (state.ControllerName, true);
            resumedHistory = state.History;
            if (state.Reason.Length > 0) _resumedAfter = state.Reason;
            _continueRunsAfter = state.LastRun;
            _minimized |= state.Minimized;
            ReadOnlyShare |= state.ReadOnly;
            _resumePaused = state.Paused;

            // What `share` was started with and the autostart entry does not repeat: the name this PC gave itself,
            // and the language it was asked to speak. (Given again on this command line, they count.)
            if (Label == null && state.Label.Length > 0) Label = state.Label;
            if (_langAsked == null && state.Lang.Length > 0) Lang.Set(_langAsked = state.Lang);
        }
        else if (_local)
        {
            // This user's own developer PC key, for both ends: only a process of this user can read it. Nothing is
            // looked for on the network, and no other key and no other address is ever accepted.
            _identity = Identity.LoadOrCreate(Path.Combine(AppInfo.StateDir, "controller.key"));
            _trustedKey = _identity.PublicKey;
            _trustedFingerprint = _identity.Fingerprint;
            _lastEndpoint = new IPEndPoint(IPAddress.Loopback, AppInfo.Port);
            (_controllerName, _named) = ("this PC (-t local)", true); // for the log
        }
        else
        {
            _identity = TargetIdentity.Load(out _keyKept);
        }

        try
        {
            Console.Title = _local ? Lang.T("agentprobe - testing on this PC", "agentprobe - 이 PC에서 테스트 중") : Lang.T("agentprobe - sharing this PC", "agentprobe - 이 PC 공유 중");
        }
        catch (IOException)
        {
            // no console window (started hidden)
        }

        _runtime = new TargetRuntime(Label, workDir)
        {
            ReadOnly = ReadOnlyShare,
            IsLocal = _local,
            PrepareReboot = _local ? null : PrepareReboot, // what these leave behind for the next start belongs to a shared PC
            UpdateTo = _local ? null : UpdateTo,
            Elevate = _local ? null : Elevate,
            RequestEnd = removeExe => _ = Task.Run(() => End(removeExe && !_local, askedToEnd: true)),
        };
        _instance = this;

        // Not while the other kind of session runs on this PC: what it has changed is no leftover.
        if (!LocalSession.OtherKindRuns) Tools.TraceTools.TakeOverLeftovers(_runtime, IsResume);
        WatchLogoffAndShutdown();
        ConsoleLog.Start();
        if (resumedHistory != null) _runtime.SeedHistory(resumedHistory, _resumedAfter);
        if (_resumePaused)
        {
            _runtime.Paused = true; // paused before the restart: still paused
            _runtime.Audit.Write("still PAUSED by the person at this PC (from before the restart): Enter in this window resumes");
        }

        WatchPauseKey();
        _runtime.ContinueRunsAfter(_continueRunsAfter); // a run number printed before an update never comes to mean another command
        _runtime.Audit.Line += (line, detail) =>
        {
            // The time of day is enough on screen. The screen keeps every line from the start, for when it is shown.
            TargetScreen.Record(line[11..19], line[21..], detail);
            if (!TargetScreen.Active) ConsoleLog.Write("  " + line[11..]);
        };

        using var close = PosixSignalRegistration.Create(PosixSignal.SIGHUP, _ => End(false, soonGone: true));
        using var ctrlC = PosixSignalRegistration.Create(PosixSignal.SIGINT, _ => End(false));
        using var ctrlBreak = PosixSignalRegistration.Create(PosixSignal.SIGQUIT, _ => End(false)); // Ctrl+Break ends the process too
        using var term = PosixSignalRegistration.Create(PosixSignal.SIGTERM, _ => End(false));
        Badge.SessionEnding = () => End(false, windowsIsEnding: true);

        PrintBanner();
        if (!_local) KeepAwake(true); // a session forgotten on one's own PC must not keep it from sleeping
        _runtime.Audit.Write(_local ? $"session on this PC started by {Environment.UserName} (-t local)" : _resumedAfter == "update" ? $"sharing resumed as agentprobe {AppInfo.Version} after an update"
            : _resumedAfter == "elevate" ? "sharing resumed with administrator rights"
            : IsResume ? "sharing resumed after reboot"
            : $"sharing started by {Environment.UserName}");

        var workDirInUse = _runtime.HasWorkDir ? _runtime.WorkDir : null;
        _ = Task.Run(() =>
        {
            if (WorkFolders.RemoveLeftovers(workDirInUse) is { } removed) _runtime.Audit.Write(removed);
            WorkFolders.RemoveOldTransfers();
        });

        var probing = _local ? Task.CompletedTask : Task.Run(() => Discovery.ProbeAsync(OnControllerSeen, _extraHosts, () => _connected, _stop.Token));
        try
        {
            await ConnectLoopAsync();
        }
        catch (OperationCanceledException)
        {
            // window closed or `end`
        }

        await probing.ContinueWith(_ => { }, TaskScheduler.Default);
        return _exitCode;
    }

    /// <summary>
    /// Once a developer PC is connected the window becomes a screen of its own: who controls this PC and how to
    /// pause, at the top, and the activity log under it (see <see cref="TargetScreen"/>). Before that it is the
    /// plain console, where the questions about which PC to allow are asked.
    /// </summary>
    private void StartScreen()
    {
        if (Interlocked.Exchange(ref _screenTried, 1) != 0) return;
        var name = $"{Environment.MachineName}{(Label != null ? $" \"{Label}\"" : "")}";
        var who = (Environment.IsPrivilegedProcess ? Lang.T("administrator", "관리자 권한") : Lang.T("standard user rights", "일반 사용자 권한")) + ReadOnlyNote;
        TargetScreen.Start(
            () => _local
                ? Lang.T($"agentprobe {AppInfo.Version}  -  testing on this PC ({who})", $"agentprobe {AppInfo.Version}  -  이 PC에서 테스트 중 ({who})")
                : Lang.T($"agentprobe {AppInfo.Version}  -  sharing this PC: {name}, user {Environment.UserName} ({who})", $"agentprobe {AppInfo.Version}  -  이 PC 공유 중: {name}, 사용자 {Environment.UserName} ({who})"),
            _runtime.Audit.FilePath ?? Lang.T("(log file unavailable)", "(로그 파일을 만들 수 없음)"),
            () => new TargetScreen.State(_connected, _runtime.Paused, _controllerName, _local),
            SetPaused,
            () => _ = Task.Run(() => End(false))); // not on the screen's own thread, which ending waits for
    }

    private int _screenTried;

    private void PrintBanner()
    {
        var name = $"{Environment.MachineName}{(Label != null ? $" \"{Label}\"" : "")}";
        var log = _runtime.Audit.FilePath ?? Lang.T("(log file unavailable)", "(로그 파일을 만들 수 없음)");
        if (_local)
        {
            Console.WriteLine(Lang.T($"agentprobe {AppInfo.Version}  -  testing on this PC", $"agentprobe {AppInfo.Version}  -  이 PC에서 테스트 중"));
            Console.WriteLine(Lang.T($"  What `agentprobe -t local ...` does here is listed below and saved to {log}", $"  `agentprobe -t local ...`이 여기서 한 일이 아래에 나오고 여기에 남습니다: {log}"));
            Console.WriteLine(Lang.T("  Close this window to end it: what it started is stopped and what it changed is put back.", "  끝내려면 이 창을 닫으세요. 시작한 프로그램은 멈추고 바꾼 설정은 되돌립니다."));
        }
        else if (Lang.Korean)
        {
            var who = (Environment.IsPrivilegedProcess ? "관리자 권한" : "일반 사용자 권한") + ReadOnlyNote;
            Console.WriteLine($"agentprobe {AppInfo.Version}  -  이 PC 공유 중: {name}, 사용자 {Environment.UserName} ({who})");
            Console.WriteLine($"  원격에서 바꾸거나, 파일을 읽거나, 화면을 본 일이 아래에 나오고 여기에 남습니다: {log}");
            Console.WriteLine("  멈추려면 이 창을 닫으세요. 설치되는 것은 없습니다.");
            Console.WriteLine("  잠깐만 멈추려면 이 창에서 스페이스바를 누르세요: Enter를 누를 때까지 원격 명령을 받지 않습니다.");
        }
        else
        {
            var who = (Environment.IsPrivilegedProcess ? "administrator" : "standard user rights") + ReadOnlyNote;
            Console.WriteLine($"agentprobe {AppInfo.Version}  -  sharing this PC: {name}, user {Environment.UserName} ({who})");
            Console.WriteLine($"  What the remote side changes, reads from files or sees of the screen is listed below and saved to {log}");
            Console.WriteLine("  Close this window to stop. Nothing is installed.");
            Console.WriteLine("  To pause only, press the space bar in this window: remote commands are refused until you press Enter.");
        }

        Console.WriteLine();
    }

    /// <summary>
    /// <c>share --dry-run</c>: where this PC looks for a developer PC and which ones answer, without sharing anything.
    /// It answers "why is it not found?" at the PC to test, and it never connects to what it finds.
    /// </summary>
    private async Task<int> DryRunAsync()
    {
        Console.OutputEncoding = Encoding.UTF8;
        var plan = Discovery.Plan(_extraHosts, AppInfo.Port);
        var broadcast = Lang.T("broadcast", "브로드캐스트");
        var each = Lang.T("each address", "주소마다");
        var none = Lang.T("NOT SEARCHED", "검색 안 함");
        var given = Lang.T("address", "주소");
        static int Cells(string s) => s.Sum(c => c >= 0x1100 ? 2 : 1); // the labels are ASCII or Hangul
        var width = new[] { broadcast, each, none, given }.Max(Cells) + 2;
        string Row(string how, string where, string rest) =>
            $"  {how}{new string(' ', width - Cells(how))}{where,-20}{rest}".TrimEnd();

        Console.WriteLine(Lang.T(
            $"Where this PC looks for a developer PC (UDP port {AppInfo.Port}). This command only looks; nothing is shared.",
            $"이 PC가 개발 PC를 찾는 곳 (UDP 포트 {AppInfo.Port}). 이 명령은 찾기만 하고 아무것도 공유하지 않습니다."));
        Console.WriteLine(Row(broadcast, IPAddress.Broadcast.ToString(), ""));
        foreach (var n in plan.Networks)
        {
            if (n.Broadcast != null && n.CarriesBroadcast) Console.WriteLine(Row(broadcast, n.Broadcast.ToString(), $"{n.Cidr}  {n.Adapter}"));
            if (n.SweptAddresses > 0)
                Console.WriteLine(Row(each, n.Cidr, Lang.T($"{n.SweptAddresses} addresses  {n.Adapter}", $"주소 {n.SweptAddresses}개  {n.Adapter}")));
            if (!n.Searched) Console.WriteLine(Row(none, n.Cidr, $"{n.Adapter}  ({NotSearchedReason(n)})"));
        }

        foreach (var h in plan.Hosts) Console.WriteLine(Row(given, h.ToString(), ""));
        foreach (var h in plan.Unresolved) Console.WriteLine(Row(none, h, Lang.T("(the name does not resolve to an IPv4 address)", "(이름을 IPv4 주소로 찾을 수 없음)")));
        const int seconds = 3;
        var answers = new ConcurrentDictionary<string, ControllerInfo>();
        using (var cts = new CancellationTokenSource(seconds * 1000))
        {
            await Discovery.ProbeAsync(c => answers[$"{c.Fingerprint} {c.Endpoint.Address}"] = c, _extraHosts, () => false, cts.Token);
        }

        Console.WriteLine();
        Console.WriteLine(answers.IsEmpty
            ? Lang.T($"No developer PC answered within {seconds} s.", $"{seconds}초 안에 응답한 개발 PC가 없습니다.")
            : Lang.T($"Developer PCs that answered within {seconds} s:", $"{seconds}초 안에 응답한 개발 PC:"));
        // One developer PC answers from each of its addresses this PC can reach: one line per key.
        foreach (var pc in answers.Values.GroupBy(c => c.Fingerprint).OrderBy(g => g.First().Name, StringComparer.OrdinalIgnoreCase))
        {
            var c = pc.First();
            var at = string.Join(", ", pc.Select(x => x.Endpoint.Address.ToString()).Distinct().Order(StringComparer.Ordinal));
            Console.WriteLine(Lang.T(
                $"  {c.Name}  (user {c.User})  key {c.Fingerprint}  at {at}",
                $"  {c.Name}  (사용자 {c.User})  키 {c.Fingerprint}  주소 {at}"));
        }

        Console.WriteLine(Lang.T(
            "A developer PC anywhere else (behind a router, on a network not searched): agentprobe share <developer-pc-address>",
            "그 밖의 곳에 있는 개발 PC (라우터 너머, 검색하지 않는 네트워크): agentprobe share <개발 PC 주소>"));
        return 0;
    }

    private static string NotSearchedReason(SearchNetwork n) => n.Broadcast == null
        ? Lang.T("the adapter has no subnet to search", "어댑터에 검색할 서브넷이 없음")
        : Lang.T("a VPN adapter carries no broadcast, and there are too many addresses to try one by one", "VPN 어댑터는 브로드캐스트를 전달하지 않고, 하나씩 시도하기에는 주소가 너무 많음");

    private void OnControllerSeen(ControllerInfo info)
    {
        _firstAnswer ??= info.Fingerprint;
        _seen[info.Fingerprint] = info;
    }

    private async Task ConnectLoopAsync()
    {
        var ct = _stop.Token;
        var announcedWaiting = false;
        var wasConnected = false;
        var lastUp = DateTime.UtcNow;
        while (!ct.IsCancellationRequested)
        {
            if (_runtime.Paused) lastUp = DateTime.UtcNow; // the person here has it on hold: that is no waiting
            if (_local && DateTime.UtcNow - lastUp > LocalSession.GiveUpAfter)
            {
                _runtime.Audit.Write($"agentprobe's background process has been gone for {Format.Duration(LocalSession.GiveUpAfter)}: ending the session");
                _ = Task.Run(() => End(false));
                await Task.Delay(Timeout.Infinite, ct);
            }

            if (_trustedFingerprint == null)
            {
                var chosen = await ChooseControllerAsync(ct);
                if (chosen == null) continue;
                _trustedFingerprint = chosen.Fingerprint;
                _lastEndpoint = chosen.Endpoint;
                _callsItself = $"{chosen.Name} ({chosen.User})";
            }

            // The developer PC may have moved (DHCP): prefer where it answered a probe most recently.
            // Its name in that answer is anybody's word, also when the PC at that address proves the approved key (the
            // answer may come from a host that passes the connection on): the banner and the `elevate` question carry
            // the name that PC says itself once it is connected.
            var endpoint = _seen.TryGetValue(_trustedFingerprint, out var live) ? live.Endpoint : _lastEndpoint;
            if (live != null) _callsItself = $"{live.Name} ({live.User})";
            if (endpoint == null)
            {
                await Task.Delay(1000, ct);
                continue;
            }

            try
            {
                using var tcp = new TcpClient { NoDelay = true };
                using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    connectCts.CancelAfter(5000);
                    await tcp.ConnectAsync(endpoint, connectCts.Token);
                }

                // A session with administrator rights serves a background process that has them too, and no other: every
                // program of this user can read the key, and would get those rights through it.
                if (_local && Environment.IsPrivilegedProcess)
                {
                    var elevated = Tools.NetTools.PeerIsElevated((IPEndPoint)tcp.Client.LocalEndPoint!, (IPEndPoint)tcp.Client.RemoteEndPoint!);
                    if (elevated == null) throw new IOException("whose connection this is cannot be told");
                    if (elevated == false)
                    {
                        _runtime.Audit.Write("agentprobe's background process has no administrator rights any more: ending this session, which has them");
                        _ = Task.Run(() => End(false));
                        await Task.Delay(Timeout.Infinite, ct);
                    }
                }

                tcp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
                await using var channel = await HandshakeAsync(tcp.GetStream(), ct);
                _trustedKey = channel.PeerPublicKey;
                _lastEndpoint = endpoint;
                (announcedWaiting, wasConnected) = (false, true);

                _runtime.Audit.Write($"connected to {(_named ? _controllerName : "the approved developer PC")} at {endpoint.Address}  key {channel.PeerFingerprint}");
                ShowBadge();
                var session = new TargetSession(channel, _runtime, () => _controllerName, a => Badge.SetDetail(DateTime.Now.ToString("HH:mm:ss") + "  " + a), Greeted);
                _connected = true;
                StartScreen();
                MinimizeOnce();
                try
                {
                    await session.RunAsync(BuildHello(), ct);
                }
                finally
                {
                    _connected = false;
                    lastUp = DateTime.UtcNow;
                    Badge.Hide();
                }

                if (!ct.IsCancellationRequested) _runtime.Audit.Write("connection lost; reconnecting (running commands and jobs continue)");
            }
            catch (AuthenticationFailedException ex)
            {
                // Someone answered the probe with the approved fingerprint but could not prove the key:
                // forget that address and go back to the last one that did.
                _seen.TryRemove(_trustedFingerprint, out _);
                _runtime.Audit.Write("refused: " + ex.Message);
                await Task.Delay(5000, ct);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // Anything a peer on the network sends before it is authenticated can end up here (bad lengths,
                // garbage keys, a dropped link). None of it may take this process down: keep trying.
                if (ct.IsCancellationRequested) break;
                _seen.TryRemove(_trustedFingerprint, out _);
                if (!announcedWaiting)
                {
                    var why = ex is OperationCanceledException ? Lang.T("it did not answer in time", "제때 응답하지 않음") : ex.GetBaseException().Message.TrimEnd('.');
                    var name = _named ? _controllerName : _callsItself ?? _controllerName;
                    Console.WriteLine(wasConnected
                        ? Lang.T($"  Waiting for {name} to come back... ({why})", $"  {name}이(가) 다시 연결되기를 기다리는 중... ({why})")
                        : Lang.T($"  Cannot connect to {name}: {why}. Trying again...", $"  {name}에 연결할 수 없습니다: {why}. 다시 시도하는 중..."));
                    announcedWaiting = true;
                }
            }

            await Task.Delay(2000, ct);
        }
    }

    /// <summary>The connected PC has said its name (null: an older version, which does not).</summary>
    private void Greeted(Dictionary<string, string>? hello)
    {
        if (_local) return;
        if (hello != null && Discovery.Plain(hello.GetValueOrDefault("name")) is { Length: > 0 } said)
        {
            var name = $"{said} ({Discovery.Plain(hello.GetValueOrDefault("user"))})";
            if (_named && name == _controllerName) return;
            (_controllerName, _named) = (name, true);
            _runtime.Audit.Write($"the developer PC connected now is {name}");
        }
        else if (!_named && _callsItself != null)
        {
            _controllerName = _callsItself + Lang.T(", name not confirmed", ", 확인되지 않은 이름");
            _runtime.Audit.Write($"the developer PC connected now is said to be {_callsItself}: an older agentprobe there, which does not confirm it");
        }
        else
        {
            return;
        }

        ShowBadge();
    }

    private async Task<SecureChannel> HandshakeAsync(NetworkStream stream, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(15000);
        return await SecureChannel.InitiateAsync(
            stream,
            _identity,
            key => _trustedKey != null ? key.AsSpan().SequenceEqual(_trustedKey) : Identity.FingerprintOf(key) == _trustedFingerprint,
            cts.Token);
    }

    /// <summary>Waits for developer PCs to show up and asks the person at this PC which one may take control.</summary>
    private async Task<ControllerInfo?> ChooseControllerAsync(CancellationToken ct)
    {
        Console.WriteLine(Lang.T(
            "Looking for a developer PC...  (agentprobe has to be running there)",
            "개발 PC를 찾는 중...  (개발 PC에서 agentprobe가 켜져 있어야 합니다)"));
        var canAsk = !Console.IsInputRedirected && !IsResume && !RoleChosen;
        if (canAsk)
        {
            Console.WriteLine(Lang.T(
                "Is THIS your developer PC (the one your AI agent runs on)? Press D.",
                "이 PC가 개발 PC(AI 에이전트를 돌리는 PC)인가요? D 키를 누르세요."));
        }

        List<ControllerInfo> candidates;
        var waited = 0;
        while (true)
        {
            candidates = _seen.Values.Where(c => !_rejected.Contains(c.Fingerprint)).OrderBy(c => c.Name).ToList();
            if (candidates.Count > 0) break;
            if (canAsk && Console.KeyAvailable && Console.ReadKey(true).Key == ConsoleKey.D)
            {
                // First run on a developer PC: nothing has been shared yet, so just change roles.
                _switchToDeveloper = true;
                _runtime.Audit.Write("switched to the developer role; this PC was not shared");
                KeepAwake(false);
                _stop.Cancel();
                return null;
            }

            await Task.Delay(500, ct);
            waited += 500;
            if (waited == 20000)
            {
                Console.WriteLine(Lang.T(
                    "  Still looking. Check that both PCs are on the same network or VPN and that the developer PC ran\n" +
                    "  `agentprobe setup` once. Different subnet? Start this as: agentprobe share <developer-pc-address>",
                    "  아직 찾는 중입니다. 두 PC가 같은 네트워크나 VPN에 있는지, 개발 PC에서 `agentprobe setup`을 한 번\n" +
                    "  실행했는지 확인하세요. 서브넷이 다르면: agentprobe share <개발 PC 주소>"));
                foreach (var n in Discovery.Plan(_extraHosts, AppInfo.Port).Networks.Where(n => !n.Searched))
                    Console.WriteLine(Lang.T($"  Not searched: {n.Cidr} ({n.Adapter}): {NotSearchedReason(n)}", $"  검색하지 않음: {n.Cidr} ({n.Adapter}): {NotSearchedReason(n)}"));
            }
        }

        if (_autoYes && _trustPrefix == null && candidates.FirstOrDefault(c => c.Fingerprint == _firstAnswer) is { } first) return first;
        await Task.Delay(1200, ct); // give other developer PCs a moment to answer too
        candidates = _seen.Values.Where(c => !_rejected.Contains(c.Fingerprint)).OrderBy(c => c.Name).ToList();

        var preTrusted = _trustPrefix == null ? null : candidates.FirstOrDefault(c => c.Fingerprint.Replace("-", "").StartsWith(_trustPrefix, StringComparison.Ordinal));
        if (preTrusted != null) return preTrusted;
        if (_trustPrefix != null)
        {
            foreach (var c in candidates)
            {
                _rejected.Add(c.Fingerprint); // not the pinned key: never ask about it
                Console.WriteLine(Lang.T($"  {c.Name} answered with key {c.Fingerprint}, which is not the one given with --trust: it is not allowed.", $"  {c.Name}이(가) 응답했지만 키({c.Fingerprint})가 --trust로 준 키와 달라 허용하지 않습니다."));
            }

            return null;
        }

        if (_autoYes) return candidates[0];

        if (Console.IsInputRedirected)
        {
            Console.WriteLine(Lang.T("Cannot ask for approval without a console. Start with --yes or --trust <key>.", "콘솔이 없어 승인을 물을 수 없습니다. --yes 또는 --trust <키>로 시작하세요."));
            _exitCode = 2; // nothing was shared: whoever started it this way has to hear that
            _stop.Cancel();
            return null;
        }

        // Asked as a clickable menu where the console can show one; as typed text otherwise (below).
        if (AskWithMenu(candidates, ct) is { } answered)
        {
            if (answered.chosen == null) Deny(candidates);
            else Console.WriteLine(Lang.T($"  Allowed: key {answered.chosen.Fingerprint}  {answered.chosen.Name}", $"  허용함: 키 {answered.chosen.Fingerprint}  {answered.chosen.Name}"));
            return answered.chosen;
        }

        Console.WriteLine();
        for (var i = 0; i < candidates.Count; i++)
        {
            // The key first, as in the menu: it is what the person compares, and nothing the PC calls itself stands before it.
            var c = candidates[i];
            Console.WriteLine(Lang.T(
                $"  [{i + 1}] key {c.Fingerprint}  {c.Name}  (user {c.User})  {c.Endpoint.Address}",
                $"  [{i + 1}] 키 {c.Fingerprint}  {c.Name}  (사용자 {c.User})  {c.Endpoint.Address}"));
        }

        Console.WriteLine();
        if (Lang.Korean)
        {
            var rights = Environment.IsPrivilegedProcess ? "관리자 권한" : $"{Environment.UserName}의 권한";
            Console.Write(ReadOnlyShare
                ? (candidates.Count == 1
                    ? $"{candidates[0].Name}이(가) 이 PC를 {rights}으로 들여다보도록 허용할까요? 읽기 전용: 실행하거나 바꿀 수는 없습니다. [Y/n] "
                    : $"어느 PC가 이 PC를 {rights}으로 들여다보도록 허용할까요? 읽기 전용: 실행하거나 바꿀 수는 없습니다. [1-{candidates.Count}, n = 허용 안 함] ")
                : candidates.Count == 1
                ? $"{candidates[0].Name}이(가) 이 PC에서 {rights}으로 명령을 실행하도록 허용할까요? [Y/n] "
                : $"어느 PC가 이 PC에서 {rights}으로 명령을 실행하도록 허용할까요? [1-{candidates.Count}, n = 허용 안 함] ");
        }
        else
        {
            var rights = Environment.IsPrivilegedProcess ? "ADMINISTRATOR rights" : $"the rights of {Environment.UserName}";
            Console.Write(ReadOnlyShare
                ? (candidates.Count == 1
                    ? $"Let {candidates[0].Name} look at this PC with {rights}? Read-only: it cannot run or change anything. [Y/n] "
                    : $"Which one may look at this PC with {rights}? Read-only: it cannot run or change anything. [1-{candidates.Count}, n = none] ")
                : candidates.Count == 1
                ? $"Let {candidates[0].Name} run commands on this PC with {rights}? [Y/n] "
                : $"Which one may run commands on this PC with {rights}? [1-{candidates.Count}, n = none] ");
        }

        var answer = (await Task.Run(Console.ReadLine, ct) ?? "n").Trim().ToLowerInvariant();
        Console.WriteLine();

        ControllerInfo? chosen = null;
        if (candidates.Count == 1 && answer is "" or "y" or "yes") chosen = candidates[0];
        else if (int.TryParse(answer, out var n) && n >= 1 && n <= candidates.Count) chosen = candidates[n - 1];

        if (chosen == null) Deny(candidates);
        return chosen;
    }

    private void Deny(List<ControllerInfo> candidates)
    {
        foreach (var c in candidates) _rejected.Add(c.Fingerprint);
        Console.WriteLine(Lang.T("Not allowed. Still looking for other developer PCs; close this window to quit.", "허용하지 않았습니다. 다른 개발 PC를 계속 찾습니다. 끝내려면 이 창을 닫으세요."));
    }

    /// <summary>
    /// The approval question as a menu: one line per developer PC that answered, and one to allow none.
    /// Returns null when this console cannot show a menu.
    /// </summary>
    private static (ControllerInfo? chosen, bool asked)? AskWithMenu(List<ControllerInfo> candidates, CancellationToken ct)
    {
        var rights = Environment.IsPrivilegedProcess
            ? Lang.T("ADMINISTRATOR rights", "관리자 권한")
            : Lang.T($"the rights of {Environment.UserName}", $"{Environment.UserName}의 권한");
        var question = ReadOnlyShare
            ? Lang.T(
                $"Which developer PC may look at this PC, with {rights}? Read-only: it cannot run or change anything.",
                $"어느 개발 PC가 이 PC를 {rights}으로 들여다보도록 허용할까요? 읽기 전용: 실행하거나 바꿀 수는 없습니다.")
            : Lang.T(
                $"Which developer PC may run commands on this PC, with {rights}?",
                $"어느 개발 PC가 이 PC에서 {rights}으로 명령을 실행하도록 허용할까요?");
        // The key is what the person compares with the developer PC's `agentprobe list`, so it stands in the label,
        // and first: the menu cuts a line that is too long at its end, and what a PC calls itself comes from that
        // PC, unproven. As the grey words at the end, the key was cut off behind a long name that showed another.
        var options = candidates
            .Select(c => new Controller.MenuOption(
                Lang.T($"Allow key {c.Fingerprint}: {c.Name}", $"키 {c.Fingerprint} 허용: {c.Name}"),
                Lang.T($"user {c.User}   {c.Endpoint.Address}", $"사용자 {c.User}   {c.Endpoint.Address}")))
            .Append(new Controller.MenuOption(Lang.T("Allow none", "허용 안 함"), Key: '0'))
            .ToList();
        var title = Lang.T($"agentprobe - sharing this PC ({Environment.MachineName})", $"agentprobe - 이 PC 공유 ({Environment.MachineName})");

        // Nothing is preselected: allowing a PC takes a click on its line or its number, never a stray Enter.
        var picked = Controller.ConsoleMenu.Choose(title, question, options, -1, ct, escape: Lang.T("allow none", "허용 안 함"));
        if (picked == null) return null;
        return (picked >= 0 && picked < candidates.Count ? candidates[picked.Value] : null, true);
    }

    /// <summary>
    /// <c>share --minimized</c>: once a developer PC is connected this window has said what it had to say, and on
    /// a test PC it lies in front of the app under test. It goes to the taskbar, once; the banner on the screen
    /// and the log in the window stay as they are. Only when this process has the console to itself, never the
    /// terminal of someone who started sharing from their shell. (A terminal that puts every new console in a tab
    /// of one window is minimized as a whole: there is no window of our own to tell apart.)
    /// </summary>
    private unsafe void MinimizeOnce()
    {
        if (!_minimized || Interlocked.Exchange(ref _minimizedDone, 1) != 0) return;
        var list = stackalloc uint[4];
        if (GetConsoleProcessList(list, 4) != 1) return; // the console is shared with a shell
        var console = GetConsoleWindow();
        if (console != 0) ShowWindow(console, 6); // SW_MINIMIZE
    }

    /// <summary>
    /// The space bar in this window pauses remote commands and Enter resumes them: the person at the PC can say
    /// "not now" (someone else needs the PC for a moment) without ending the session.
    /// Two keys, not one that toggles: a key held a moment too long, pressed twice, or pressed while the
    /// connection was down and read later can then only pause again, never undo the pause. And keys without a
    /// letter: with a Korean (or other composing) input method on, a letter key starts a composition and does
    /// not arrive until the next key is pressed.
    /// </summary>
    private void WatchPauseKey()
    {
        if (Console.IsInputRedirected) return;
        _ = Task.Run(async () =>
        {
            while (!_stop.IsCancellationRequested)
            {
                try
                {
                    // Only while a developer PC is connected: before that, this window's keys answer its own questions.
                    // The screen reads its keys itself.
                    if (_connected && !TargetScreen.Active && Console.KeyAvailable)
                    {
                        var key = Console.ReadKey(true);
                        if (key.Key == ConsoleKey.Spacebar || key.KeyChar == ' ') SetPaused(true);
                        else if (key.Key == ConsoleKey.Enter) SetPaused(false);
                        continue; // the next key right away: a held key must not be worked off for seconds
                    }
                }
                catch (Exception ex) when (ex is InvalidOperationException or IOException)
                {
                    return; // no keyboard to read
                }

                await Task.Delay(150);
            }
        });
    }

    private void SetPaused(bool paused)
    {
        if (_runtime.Paused == paused) return;
        _runtime.Paused = paused;
        _runtime.Audit.Write(paused
            ? "PAUSED by the person at this PC: remote commands are refused until Enter is pressed here"
            : "resumed by the person at this PC: remote commands are accepted again");
        if (!TargetScreen.Active) // the screen says so at its top
        {
            ConsoleLog.Write(paused
                ? Lang.T("  == PAUSED: remote commands are refused. Press Enter to resume. ==", "  == 일시 멈춤: 원격 명령을 받지 않습니다. 계속하려면 Enter를 누르세요. ==")
                : Lang.T("  == Resumed. ==", "  == 다시 받습니다. =="));
        }

        SaveForNextInstance(); // a pause holds also when it comes after the reboot was asked for
        if (_connected) ShowBadge();
    }

    /// <summary>The banner, as things are now. On one's own PC it says so; it is there all the same.</summary>
    private void ShowBadge()
    {
        var paused = _runtime.Paused;
        Badge.Show(
            _local ? (paused ? Lang.T("agentprobe PAUSED on this PC", "이 PC의 agentprobe 일시 멈춤") : Lang.T("agentprobe is testing on this PC", "agentprobe가 이 PC에서 테스트 중"))
                : paused ? Lang.T($"Remote control PAUSED  -  {_controllerName}", $"원격 제어 일시 멈춤  -  {_controllerName}")
                : Lang.T($"Remote control active  -  {_controllerName}", $"원격 제어 중  -  {_controllerName}"),
            paused ? Lang.T("agentprobe: paused here. Press Enter in its window to resume.", "agentprobe: 여기서 일시 멈춤. 계속하려면 agentprobe 창에서 Enter를 누르세요.")
                : _local ? Lang.T("Started with -t local. Close its window in the taskbar to stop.", "-t local로 시작했습니다. 멈추려면 작업 표시줄의 agentprobe 창을 닫으세요.")
                : Lang.T("agentprobe: this PC is being controlled remotely. Close its window to stop.", "agentprobe: 이 PC가 원격으로 제어되고 있습니다. 멈추려면 agentprobe 창을 닫으세요."));
    }

    private Dictionary<string, string> BuildHello()
    {
        using var os = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        var build = $"{os?.GetValue("CurrentBuild")}.{os?.GetValue("UBR")}";
        var product = (os?.GetValue("ProductName") as string ?? "Windows").Replace("Microsoft ", "");
        if (int.TryParse(os?.GetValue("CurrentBuild") as string, out var b) && b >= 22000) product = product.Replace("Windows 10", "Windows 11");
        return new Dictionary<string, string>
        {
            ["name"] = Environment.MachineName,
            ["label"] = _runtime.Label ?? "",
            ["user"] = Environment.UserName,
            ["admin"] = Environment.IsPrivilegedProcess ? "1" : "0",
            ["ro"] = ReadOnlyShare ? "1" : "0",
            ["os"] = $"{product} {os?.GetValue("DisplayVersion")} ({build})",
            ["arch"] = RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant(),
            ["ver"] = AppInfo.Version,
            ["machine"] = MachineId(),
            ["kept"] = _keyKept ? "1" : "0",
            ["started"] = _runtime.StartedUtc.Ticks.ToString(),
            ["utc"] = DateTime.UtcNow.Ticks.ToString(),
            ["resumed"] = IsResume ? "1" : "0",
            ["addrs"] = string.Join(' ', OwnAddresses()),
        };
    }

    /// <summary>
    /// This PC's IPv4 addresses, for the developer PC's list: a PC with several network adapters is often known to
    /// its user by another address than the one the connection happens to come from.
    /// </summary>
    internal static List<string> OwnAddresses()
    {
        var list = new List<string>();
        try
        {
            foreach (var nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up || nic.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback) continue;
                foreach (var ua in nic.GetIPProperties().UnicastAddresses)
                {
                    var text = ua.Address.ToString();
                    if (ua.Address.AddressFamily == AddressFamily.InterNetwork && !text.StartsWith("169.254.", StringComparison.Ordinal) && !list.Contains(text) && list.Count < 6) list.Add(text);
                }
            }
        }
        catch (System.Net.NetworkInformation.NetworkInformationException)
        {
            // the adapter list is not available: the connection's own address is still known
        }

        return list;
    }

    /// <summary>Stable per-PC-and-user id (a hash, never the raw MachineGuid) so the developer PC can remember a label.</summary>
    private static string MachineId()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
        var guid = key?.GetValue("MachineGuid") as string ?? Environment.MachineName;
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(guid + "|" + Environment.UserName)), 0, 8);
    }

    private readonly object _saving = new();

    /// <summary>A reboot or a new instance is on its way: what has come since that was prepared (a pause, more commands) has to go along.</summary>
    private void SaveForNextInstance()
    {
        lock (_saving)
        {
            if (!_runtime.RebootPending && _handingOverTo == null) return;
            if (!Resume.Update(ResumeStateFor(_goesOnAs.reason, _goesOnAs.validFor))) _runtime.Audit.Write("what the session resumes from could not be written again: it goes on as it was when the restart was asked for" + (_runtime.Paused ? ", NOT paused" : ""));
        }
    }

    /// <summary>
    /// What this session changed or left running in the background cannot be followed by the next instance, so it is put
    /// back and stopped now rather than left behind. Returns what, for the answer.
    /// </summary>
    private List<string> PutBackForNextInstance()
    {
        var waits = _runtime.UndoWaitsForJobs;
        var reverted = _runtime.RunUndo();
        var running = _runtime.Jobs.List().Count(j => j.ExitCode == null) + _runtime.Commands.Keys.Count(r => r.Tool is not ("selfupdate" or "elevate"));
        if (waits && running > 0) reverted.Add($"{running} command{(running == 1 ? "" : "s")} or job{(running == 1 ? "" : "s")} still running: what writes those settings there may write them AGAIN");
        reverted.AddRange(_runtime.StopCaptures());
        return reverted;
    }

    /// <summary>What the next instance needs to carry this session on without asking the person again.</summary>
    private ResumeState ResumeStateFor(string reason, TimeSpan validFor)
    {
        if (_trustedKey == null || _lastEndpoint == null) throw new InvalidOperationException("not connected");
        _goesOnAs = (reason, validFor);
        return new ResumeState
        {
            Reason = reason,
            ControllerKey = Convert.ToBase64String(_trustedKey),
            ControllerHost = _lastEndpoint.Address.ToString(),
            ControllerPort = _lastEndpoint.Port,
            TargetKey = Convert.ToBase64String(_identity.ExportPrivateKey()),
            WorkDir = _runtime.HasWorkDir ? _runtime.WorkDir : "",
            ControllerName = _controllerName,
            // The commands so far, so that `history` still shows where the work stood (their output is not carried).
            History = _runtime.ExportHistory(60),
            LastRun = _runtime.LastRunNumber,
            Minimized = _minimized,
            ReadOnly = ReadOnlyShare,
            Paused = _runtime.Paused,
            Label = Label ?? "",
            Lang = _langAsked ?? "",
            ExpiresUtc = DateTime.UtcNow.Add(validFor),
        };
    }

    /// <summary>
    /// The developer PC sent a newer exe: put it in this exe's place and continue the session from it. The running
    /// file is moved aside (it cannot be overwritten), the new instance starts in its own window and takes over as
    /// soon as this one has left; approval and the workspace go with it.
    /// </summary>
    private string UpdateTo(string newExe, string version)
    {
        // The reboot has written down how the session goes on after it; a handover would overwrite that.
        if (_runtime.RebootPending) throw new InvalidOperationException("a reboot of this PC is scheduled. Nothing was changed: update after it.");
        if (_runtime.Elevating) throw new InvalidOperationException("the person at this PC is being asked for administrator rights right now (`elevate`). Nothing was changed: update when that is answered.");
        var state = ResumeStateFor("update", TimeSpan.FromMinutes(5));
        Controller.Updater.Replace(newExe, AppInfo.ExePath);
        try
        {
            Resume.Register(state, autostart: false);
            var start = new ProcessStartInfo(AppInfo.ExePath) { UseShellExecute = true };
            foreach (var word in new[] { "share", "--resume", "--after", Environment.ProcessId.ToString() }) start.ArgumentList.Add(word);
            if (Label != null) start.ArgumentList.Add("--name=" + Label); // in one word: a name may look like an option

            Process.Start(start)?.Dispose();
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException or UnauthorizedAccessException)
        {
            Resume.Unregister();
            throw new InvalidOperationException($"the exe was replaced with {version}, but the new instance could not be started ({ex.Message}). This session continues on {AppInfo.Version}; the new version is used the next time agentprobe is started here.");
        }

        var reverted = PutBackForNextInstance();
        _handingOverTo = version;
        _runtime.Audit.Write($"updating agentprobe {AppInfo.Version} -> {version} on request of {_controllerName}; the session continues in a new window");
        _ = Task.Run(async () =>
        {
            await Task.Delay(700); // let the answer reach the developer PC first
            End(false);
        });
        return $"agentprobe on this PC is now {version} (was {AppInfo.Version}); restarting from it, the session resumes by itself. Run numbers continue and `history` keeps the commands so far (not their output)." +
               (reverted.Count > 0 ? " Stopped or reverted before the restart: " + string.Join(", ", reverted) + " (turn on again afterwards if needed)." : "");
    }

    /// <summary>
    /// The same exe again, with administrator rights, continuing this session. Only the person at this PC can allow
    /// that: first a box that says who asks and why, then Windows' own question.
    /// </summary>
    private (int code, string text) Elevate(TimeSpan wait, string? why, CancellationToken cancelled)
    {
        // The question can stay open for minutes: a reboot asked for meanwhile would lose its resume step to this one.
        lock (_runtime.RestartGate)
        {
            if (_runtime.RebootPending) return (1, "a reboot of this PC is scheduled. Nobody was asked and nothing was changed: ask again after it.");
            if (_runtime.Elevating) return (1, "the person at the target is being asked already. Nothing was changed.");
            _runtime.Elevating = true;
        }

        var code = -1;
        try
        {
            (code, var text) = ElevateNow(wait, why, cancelled);
            return (code, text);
        }
        finally
        {
            if (code != 0) _runtime.Elevating = false; // allowed: this process is about to end
        }
    }

    private (int code, string text) ElevateNow(TimeSpan wait, string? why, CancellationToken cancelled)
    {
        _runtime.Audit.Write($"{_controllerName} asks for administrator rights{(why != null ? $": {Format.Clip(why, 120)}" : "")}");
        var title = Lang.T("agentprobe: administrator rights?", "agentprobe: 관리자 권한으로 계속할까요?");
        var reason = why != null ? Lang.T($"\n\nReason given: {Format.Clip(why, 300)}", $"\n\n이유: {Format.Clip(why, 300)}") : "";
        var text = Lang.T($"{_controllerName} controls this PC through agentprobe and asks to go on with administrator rights. It could then change settings, drivers and other users' programs.{reason}\n\nOK: Windows asks next whether to allow it; the session then goes on in a new window.\nCancel: everything stays as it is.",
            $"{_controllerName} 쪽에서 agentprobe로 이 PC를 제어하고 있으며, 관리자 권한으로 계속하게 해 달라고 요청했습니다. 허용하면 설정, 드라이버, 다른 사용자의 프로그램까지 바꿀 수 있습니다.{reason}\n\n확인: Windows가 허용할지 다시 묻고, 새 창에서 세션이 이어집니다.\n취소: 지금 그대로 둡니다.");
        var answer = 0;
        var box = new Thread(() => answer = MessageBoxW(0, text, title, 0x1 | 0x30 | 0x100 | 0x40000 | 0x10000)) { IsBackground = true }; // OK/Cancel, warning, Cancel is the default, topmost, to the front
        box.Start();
        var until = DateTime.UtcNow + wait;
        while (!box.Join(200) && DateTime.UtcNow < until && !cancelled.IsCancellationRequested) { }
        if (box.IsAlive)
        {
            var window = FindWindowW("#32770", title);
            if (window != 0) PostMessageW(window, 0x10, 0, 0); // WM_CLOSE: as Cancel
            box.Join(2000);
            if (cancelled.IsCancellationRequested)
            {
                _runtime.Audit.Write("administrator rights: the question was withdrawn (the command was cancelled)");
                return (1, "cancelled: the question at the target was withdrawn. Nothing was changed.");
            }

            return (124, $"nobody answered at the target within {Format.Duration(wait)}. Nothing was changed.");
        }

        if (answer != 1)
        {
            _runtime.Audit.Write("administrator rights: refused by the person at this PC");
            return (5, "the person at the target refused. Nothing was changed.");
        }

        var state = ResumeStateFor("elevate", TimeSpan.FromMinutes(5));
        try
        {
            Resume.Register(state, autostart: false);
            var arguments = $"share --resume --after {Environment.ProcessId}" + (Label != null ? $" \"--name={Label.Replace("\"", "")}\"" : "");
            Process.Start(new ProcessStartInfo(AppInfo.ExePath, arguments) { UseShellExecute = true, Verb = "runas" })?.Dispose(); // returns when Windows' question is answered
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException or UnauthorizedAccessException)
        {
            Resume.Unregister();
            var refused = ex is System.ComponentModel.Win32Exception { NativeErrorCode: 1223 }; // ERROR_CANCELLED
            _runtime.Audit.Write(refused ? "administrator rights: refused in Windows' question" : "administrator rights: " + ex.Message);
            return refused ? (5, "Windows' question was answered with No at the target. Nothing was changed.") : (1, $"Windows did not start it with administrator rights: {ex.Message}. Nothing was changed.");
        }

        var reverted = PutBackForNextInstance();
        _handingOverTo = AppInfo.Version;
        _runtime.Audit.Write($"going on with administrator rights, allowed by the person at this PC; the session continues in a new window");
        _ = Task.Run(async () =>
        {
            await Task.Delay(700); // let the answer reach the developer PC first
            End(false);
        });
        return (0, "allowed: the session goes on with administrator rights in a few seconds (`list` then says admin). Run numbers continue." +
                   (reverted.Count > 0 ? " Stopped or reverted before the restart: " + string.Join(", ", reverted) + " (turn on again if needed)." : ""));
    }

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int MessageBoxW(nint owner, string text, string title, uint type);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint FindWindowW(string cls, string title);

    [LibraryImport("user32.dll")]
    private static partial int PostMessageW(nint window, uint message, nint w, nint l);

    private (string how, List<string> reverted) PrepareReboot()
    {
        var how = Resume.Register(ResumeStateFor("", TimeSpan.FromHours(24)));

        // Settings this session changed (crash-dump capture, a running trace) cannot be tracked across a reboot,
        // so they are reverted now rather than left behind. They can be turned on again afterwards. Where settings were
        // remembered (`keep`) what runs is ended first, as at the end of the session: it would write them again.
        var ended = _runtime.UndoWaitsForJobs ? _runtime.StopWork() : [];
        var reverted = _runtime.RunUndo();
        if (ended.Count > 0) reverted.Add("ended first, as it could have written the settings again: " + string.Join(", ", ended));

        _runtime.RebootPending = true;
        var attempt = Interlocked.Increment(ref _rebootAttempt);
        _ = Task.Run(async () =>
        {
            // If the reboot does not happen (aborted with shutdown /a, or blocked), stop pretending it will:
            // otherwise the autostart entry would stay for a day, and a later `reboot` would be answered with
            // "already scheduled". (One watch per attempt: that of an attempt that failed ends here.)
            while (_runtime.RebootPending && attempt == _rebootAttempt)
            {
                await Task.Delay(5000);
                if (_runtime.RebootDeadlineUtc is { } deadline && DateTime.UtcNow > deadline)
                {
                    string? left;
                    lock (_saving)
                    {
                        _runtime.RebootPending = false;
                        left = Resume.Unregister();
                    }

                    _runtime.Audit.Write("the requested reboot did not happen; the resume entry was " + (left == null ? "removed" : $"NOT removed: {left}"));
                }
            }
        });
        return (how, reverted);
    }

    private int _rebootAttempt;
    private static ShareHost? _instance;

    /// <summary>
    /// Closing the window is not the only way a session ends: logging off or shutting down must clean up too.
    /// .NET's signal API does not report logoff, so the console control handler is registered directly.
    /// (Windows calls it for these two only as long as the process has not loaded user32; from the first connection
    /// on the banner has, and its window is told instead: <see cref="Badge.SessionEnding"/>.)
    /// </summary>
    private static unsafe void WatchLogoffAndShutdown() => SetConsoleCtrlHandler(&OnConsoleControl, 1);

    [UnmanagedCallersOnly(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvStdcall)])]
    private static int OnConsoleControl(uint type)
    {
        if (type is 5 or 6) _instance?.End(false, windowsIsEnding: true); // CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT
        return 0; // let the default handling continue
    }

    [LibraryImport("kernel32.dll")]
    private static partial nint GetConsoleWindow();

    [LibraryImport("kernel32.dll")]
    private static unsafe partial uint GetConsoleProcessList(uint* list, uint count);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ShowWindow(nint hwnd, int command);

    [LibraryImport("kernel32.dll")]
    private static unsafe partial int SetConsoleCtrlHandler(delegate* unmanaged[Stdcall]<uint, int> handler, int add);

    /// <summary>Ends sharing: kill what we started, remove the workspace and any autostart. Runs once.</summary>
    /// <param name="windowsIsEnding">Windows said that it is logging the person off or shutting down.</param>
    /// <param name="soonGone">The window was closed: Windows ends this process about five seconds later, done or not.</param>
    private void End(bool removeExe, bool askedToEnd = false, bool windowsIsEnding = false, bool soonGone = false)
    {
        if (Interlocked.Exchange(ref _ended, 1) != 0) return;
        if (windowsIsEnding || soonGone) _runtime.EndsUtc = DateTime.UtcNow.AddSeconds(5);
        Tools.InspectTools.ResumeAllPaused(ending: true); // a program that is being read just now must not stay suspended
        TargetScreen.Stop();
        Badge.Hide();
        KeepAwake(false);

        // An explicit `end` always wins over a reboot that was requested earlier but has not happened.
        if (askedToEnd) _runtime.RebootPending = false;
        if (_handingOverTo != null && !askedToEnd)
        {
            // A new instance of the updated exe is waiting to carry the session on: leave the workspace and its state to it.
            _runtime.Audit.Write($"restarting as agentprobe {_handingOverTo}");
            SaveForNextInstance();
            PutBackForNextInstance(); // what was changed since the restart was asked for
            _runtime.LeaveWorkDir();
        }
        else if (_runtime.RebootPending && (windowsIsEnding || Native.Win32.GetSystemMetrics(0x2000) != 0)) // SM_SHUTTINGDOWN
        {
            // Windows is going down for the reboot we were asked for: keep the workspace and the resume entry.
            _runtime.Audit.Write("rebooting; will resume after logon");
            SaveForNextInstance();
            if (_runtime.UndoWaitsForJobs) _runtime.StopWork();
            PutBackForNextInstance(); // what was changed since the reboot was asked for
            _runtime.LeaveWorkDir();
        }
        else
        {
            // Also when a reboot was asked for and Windows is not going down: the person closed this window (or
            // pressed Ctrl+C) before it happened, perhaps after cancelling it. Whoever ends sharing by hand must not
            // find it back at the next logon without having been asked.
            string? left = null;
            var pending = _runtime.RebootPending;
            if (!_local) // that of a PC shared with another one at the same time is not ours
            {
                lock (_saving)
                {
                    _runtime.RebootPending = false;
                    left = Resume.Unregister();
                }
            }

            _runtime.Audit.Write((pending ? "sharing stopped before the requested reboot happened" + (left == null ? "; the resume entry was removed, so it does not come back after a reboot" : "") : "sharing stopped") +
                                 (left != null ? $"; NOT removed, so it may come back by itself at the next logon: {left}" : ""));
            _runtime.Cleanup();
            if (removeExe)
            {
                TargetIdentity.Forget();
                ScheduleSelfDelete();
            }
        }

        _stop.Cancel();
        Environment.Exit(0);
    }

    private static void ScheduleSelfDelete()
    {
        // The exe cannot delete itself while running: let cmd do it a moment after we exit.
        Process.Start(new ProcessStartInfo(AppInfo.WindowsProgram("cmd.exe"), $"/d /c ping -n 3 127.0.0.1 >nul & del /f /q \"{AppInfo.ExePath}\"")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
        });
    }

    /// <summary>A test PC that falls asleep mid-session looks like a hang, so keep it awake while sharing.</summary>
    private static void KeepAwake(bool on)
    {
        // Windows keeps the request for the thread that made it, and takes it back only from there: a thread of its own.
        Interlocked.Exchange(ref _awake, null)?.Set();
        if (!on) return;
        var until = _awake = new ManualResetEventSlim();
        new Thread(() =>
        {
            SetThreadExecutionState(0x80000001u); // ES_CONTINUOUS | ES_SYSTEM_REQUIRED
            until.Wait();
            SetThreadExecutionState(0x80000000u);
        }) { IsBackground = true, Name = "keep awake" }.Start();
    }

    private static ManualResetEventSlim? _awake;

    [LibraryImport("kernel32.dll")]
    private static partial uint SetThreadExecutionState(uint flags);
}

/// <summary>
/// The activity log on screen. Writing to a Windows console blocks while someone has text selected in it
/// (QuickEdit), which would freeze whatever command was logging. So lines go through a queue drained by its own
/// task, and QuickEdit is switched off for this window.
/// </summary>
internal static partial class ConsoleLog
{
    private static readonly System.Threading.Channels.Channel<string> Queue =
        System.Threading.Channels.Channel.CreateBounded<string>(new System.Threading.Channels.BoundedChannelOptions(2000)
        {
            FullMode = System.Threading.Channels.BoundedChannelFullMode.DropOldest,
            SingleReader = true,
        });

    private static int _started;

    public static void Start()
    {
        if (Interlocked.Exchange(ref _started, 1) != 0) return;
        var input = GetStdHandle(-10);
        if (GetConsoleMode(input, out var mode)) SetConsoleMode(input, (mode & ~0x0040u) | 0x0080u); // QUICK_EDIT off, EXTENDED_FLAGS on
        _ = Task.Run(async () =>
        {
            await foreach (var line in Queue.Reader.ReadAllAsync())
            {
                try
                {
                    Console.WriteLine(line);
                }
                catch (IOException)
                {
                    // console gone
                }
            }
        });
    }

    public static void Write(string line)
    {
        if (_started == 0) Console.WriteLine(line);
        else Queue.Writer.TryWrite(line);
    }

    [LibraryImport("kernel32.dll")]
    private static partial nint GetStdHandle(int handle);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetConsoleMode(nint handle, out uint mode);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetConsoleMode(nint handle, uint mode);
}
