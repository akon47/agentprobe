using System.Diagnostics;
using System.IO.Pipes;
using System.Reflection;
using System.Text;
using System.Text.Json;
using AgentProbe.Target;
using AgentProbe.Tools;
using AgentProbe.Transport;

namespace AgentProbe.Controller;

/// <summary>The command line an AI agent (or a person) uses on the developer PC.</summary>
internal static partial class Cli
{
    private static readonly string[] ExecLikeTools = ["exec", "start"];
    private static bool _otherRights;

    /// <summary>The words of this process's own command line, with where Windows quoting was found in each (null when not known).</summary>
    private static List<RawWord>? _rawWords;

    public static async Task<int> RunAsync(string[] argv)
    {
        Console.OutputEncoding = new UTF8Encoding(false);
        Console.Out.NewLine = "\n"; // one byte per line break is enough for an agent
        Console.Error.NewLine = "\n";
        _rawWords = RawWords(argv);

        // Double quotes that Windows took as quoting are gone from a word, and the command would answer about another
        // text than was written: `--grep '"level":"error"'` finds nothing. (exec and start say so themselves, for a
        // command text.) Before anything else: a word can have come apart into two.
        if (_rawWords?.FirstOrDefault(w => w.LostQuotes) is { Value: not null } lost && !ExecLikeTools.Contains(Steps.CommandOf(argv)))
        {
            return Fail($"{Steps.CommandOf(argv)}: a word reached agentprobe as `{Util.Format.Clip(lost.Value, 200)}`, with double quotes taken out of it that Windows read as quoting of the command line. Nothing was run. " +
                        "Windows PowerShell 5.1 passes a single-quoted text with double quotes inside like this: write each of those as \\\" ('\\\"level\\\":\\\"error\\\"'), or put the command in a file, where no quoting is lost (`agentprobe run <file>`).");
        }

        return await DispatchAsync(argv);
    }

    /// <summary>
    /// Options a tool takes that its usage text does not list: ones only agentprobe itself sends (the dashboard's
    /// preview), aliases, and switches for looking inside agentprobe. Everything else must be in the usage, or the
    /// command is refused: an option a tool does not know would otherwise be ignored without a word.
    /// </summary>
    private static readonly Dictionary<string, string[]> UnlistedOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        // Also what agentprobe sends by itself: the target refuses what is neither here nor in the usage (UnknownToTarget).
        // A later version must not send a new one to an older target.
        ["envsnap"] = ["tabs", "allow-missing"], // sent by `compare`
        ["screenshot"] = ["thumb"],      // the dashboard's preview
        ["trace"] = ["debug"],           // trace's own counters
        ["stacks"] = ["rva", "pdbs"],    // sent with --symbols and --ms-symbols
        ["watch"] = ["if-none"],         // sent by `run --watch`
        ["ls"] = ["recursive"],          // -r
        ["ps"] = ["name"],               // the name as an option
        ["display"] = ["display"],       // not taken: the tool says where the display's number goes instead
        ["selfupdate"] = ["force"],
    };

    /// <summary>
    /// The options a tool takes, as they are written (--since, -r): the ones in its usage text, and with
    /// <paramref name="unlisted"/> the ones that are not in it.
    /// </summary>
    internal static HashSet<string> OptionsOf(Tool tool, bool unlisted = true)
    {
        var known = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // expect takes the conditions of wait, and for --looks-like what screenshot takes.
        foreach (var t in tool.Name == "expect" ? new[] { tool, ToolRegistry.Find("wait"), ToolRegistry.Find("screenshot") } : [tool])
        {
            if (t == null) continue;

            // What a usage text says about another command (`crashes --system` in the text of boots) is no option
            // of this one: boots --system would be taken, do nothing, and answer as if it had been asked that.
            var own = QuotedCommand().Replace(t.Usage, m => IsOtherCommand(m.Groups[1].Value, t) ? " " : m.Value);
            foreach (System.Text.RegularExpressions.Match m in OptionWord().Matches(own)) known.Add(m.Value);
        }

        if (!unlisted) return known;
        known.Add("--help");
        known.Add("-h");
        if (UnlistedOptions.TryGetValue(tool.Name, out var more)) known.UnionWith(more.Select(o => "--" + o));
        return known;
    }

    [System.Text.RegularExpressions.GeneratedRegex("`([^`]+)`")]
    private static partial System.Text.RegularExpressions.Regex QuotedCommand();

    [System.Text.RegularExpressions.GeneratedRegex(@"(?<![\w-])(--[a-z][a-z0-9-]*|-[a-zA-Z])(?![\w-])")]
    private static partial System.Text.RegularExpressions.Regex OptionWord();

    /// <summary>Is the text in backquotes a command line of another command than <paramref name="tool"/>?</summary>
    private static bool IsOtherCommand(string quoted, Tool tool)
    {
        var words = quoted.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        var i = words.Length > 0 && words[0] == AppInfo.Name ? 1 : 0;
        while (i + 1 < words.Length && words[i] is "-t" or "--target") i += 2;
        if (i >= words.Length) return false;
        return ToolRegistry.Find(words[i]) is { } other ? other != tool : SessionCommands.ContainsKey(words[i]);
    }

    /// <summary>The first option the tool does not take, or null. Not for exec and start, whose command may hold any word, nor type, which types every word.</summary>
    internal static string? UnknownOption(Tool tool, IReadOnlyList<string> args)
    {
        if (ExecLikeTools.Contains(tool.Name) || tool.Name == "type") return null;
        var known = OptionsOf(tool);
        var afterOption = false; // the word before was an option without =value: this word may be its value
        foreach (var a in args)
        {
            // A lone -- ends the options, unless it is the value of the option before it (--grep --), as the parser reads it.
            if (a == "--" && !afterOption) break;

            // -x too: the parser reads every word that begins with a dash and is not a number as an option, so a
            // word like that which the tool does not know would be dropped, and the word after it with it. (One that
            // is no option anywhere, -5% or a Korean word, is a value where a value is wanted.)
            var name = a.Split('=', 2)[0];
            var isOption = Util.ArgParser.IsOption(a) && (!afterOption || char.IsAsciiLetter(a.TrimStart('-').FirstOrDefault()));
            if (isOption && !known.Contains(name)) return a;
            afterOption = isOption && !a.Contains('=') && !TakesNoValue(tool, name);
        }

        return null;
    }

    /// <summary>The same as it is checked on the target, for a command that comes from a developer PC of another version. Of exec and start: the options that come before the command or the program.</summary>
    internal static string? UnknownToTarget(Tool tool, IReadOnlyList<string> args)
    {
        if (!ExecLikeTools.Contains(tool.Name)) return UnknownOption(tool, args);
        var known = OptionsOf(tool);
        for (var i = 0; i < args.Count && args[i] is not ("--script" or "--as-file" or "--exe" or "--lnk" or "--"); i++)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal)) return null; // the command itself
            if (!known.Contains(args[i].Split('=', 2)[0])) return args[i];
            if (args[i] is "--shell" or "--cwd" or "--timeout" or "--name" or "--env" or "--replace" or "--replace-wait") i++; // its value, which may begin with a dash
        }

        return null;
    }

    /// <summary>Is the option one without a value? As far as the tool says so, in its list or in its usage ([--tree], [--running | ...).</summary>
    private static bool TakesNoValue(Tool tool, string option) =>
        tool.Flags.Contains(option.TrimStart('-'), StringComparer.OrdinalIgnoreCase) || tool.Usage.Contains($"[{option}]", StringComparison.OrdinalIgnoreCase) || tool.Usage.Contains($"[{option} |", StringComparison.OrdinalIgnoreCase);

    /// <summary>The options' names in lower case, as everything that looks for one writes it: `stop --If-Idle` passed the check, and then stopped without the condition.</summary>
    private static string[] InLowerCase(string[] args)
    {
        var end = Array.IndexOf(args, "--");
        return [.. args.Select((a, i) => (end < 0 || i < end) && a.Length > 2 && a.StartsWith("--", StringComparison.Ordinal) && char.IsAsciiLetter(a[2])
            ? a.IndexOf('=') is > 0 and var eq ? a[..eq].ToLowerInvariant() + a[eq..] : a.ToLowerInvariant() : a)];
    }

    /// <summary>What is said when a tool is given an option it does not take: with the ones it does take, which saves the look into its help.</summary>
    internal static string UnknownOptionText(Tool tool, string option)
    {
        var takes = OptionsOf(tool, unlisted: false).Order(StringComparer.Ordinal).ToList();
        return $"{tool.Name}: unknown option '{option}'. Nothing was run. " +
               (takes.Count == 0 ? "It takes no options." : $"It takes: {string.Join(' ', takes)}.") +
               $" `agentprobe help {tool.Name}` explains them. (A value that itself starts with a dash is given as --option=value; a text that does goes after a lone --.)";
    }

    /// <summary>A command that is not a tool on a target: the options it takes (null: it reads them itself), whether words without a dash go with it, and its help.</summary>
    private sealed record SessionCommand(string[]? Options, bool Words, Func<string> Usage);

    /// <summary>
    /// For `help &lt;command&gt;`, `&lt;command&gt; --help`, and to refuse what a command does not take: `stop --if-idel`
    /// would otherwise stop without the condition, and `list --help` would list.
    /// </summary>
    private static readonly Dictionary<string, SessionCommand> SessionCommands = MakeSessionCommands();

    private static Dictionary<string, SessionCommand> MakeSessionCommands()
    {
        static Func<string> T(string english, string korean) => () => Util.Lang.P(english, korean).Replace("\r\n", "\n");
        var list = new SessionCommand(["--all"], false, T(
            """
            list [--all]
              The PCs that are connected to this developer PC: the name -t takes, and what each is doing.
              --all   also the PCs that were connected and are not now, with when each was last seen and its last command
            """,
            """
            list [--all]
              이 개발 PC에 연결된 PC들: -t에 쓰는 이름과 각 PC가 지금 하는 일.
              --all   지금은 연결이 끊긴 PC도, 마지막으로 본 때와 마지막 명령과 함께 보여 줍니다
            """));
        return new Dictionary<string, SessionCommand>(StringComparer.OrdinalIgnoreCase)
        {
            ["list"] = list,
            ["targets"] = list,
            ["share"] = new(null, true, T(
                """
                share [address ...] [--name NAME] [--yes | --trust KEY] [--read-only] [--minimized] [--lang en|ko] [--dry-run]
                  On the PC to test: offers this PC to a developer PC and asks once whether that PC may control it. It
                  stays shared until the window is closed; what the session changed is undone then. The developer PC is
                  found on the network by itself; an address is where to look when it is not.
                  --name NAME   the name the developer PC lists this PC under (default: the computer name)
                  --trust KEY   accept exactly the developer PC with this key, without asking (the 16 characters its
                                start screen shows, as 3F9A-21C4-88D0-B7E1)
                  --yes         accept the first developer PC that answers, without asking: only on an isolated network
                  --read-only   it may look, not run or change anything
                  --minimized   the window goes to the taskbar once a developer PC is connected
                  --controller HOST[,HOST] is the same as giving the addresses
                  --dry-run     only shows where it looks and which developer PCs answer; nothing is shared
                """,
                """
                share [주소 ...] [--name 이름] [--yes | --trust 키] [--read-only] [--minimized] [--lang en|ko] [--dry-run]
                  테스트할 PC에서: 이 PC를 개발 PC에 내어 주고, 그 PC가 제어해도 되는지 한 번 묻습니다. 창을 닫을 때까지
                  공유되며, 세션이 바꾼 것은 그때 되돌립니다. 개발 PC는 네트워크에서 스스로 찾고, 찾지 못할 때는
                  주소를 적어 줍니다.
                  --name 이름   개발 PC의 목록에 나올 이 PC의 이름 (기본값: 컴퓨터 이름)
                  --trust 키    이 키의 개발 PC만 묻지 않고 승인합니다 (개발 PC 시작 화면에 나오는 16자,
                                예: 3F9A-21C4-88D0-B7E1)
                  --yes         처음 응답하는 개발 PC를 묻지 않고 승인합니다: 격리된 네트워크에서만 쓰세요
                  --read-only   볼 수만 있고 실행하거나 바꿀 수 없습니다
                  --minimized   개발 PC가 연결되면 창을 작업 표시줄로 내립니다
                  --controller 주소[,주소]는 주소를 그냥 적는 것과 같습니다
                  --dry-run     어디를 찾는지, 어떤 개발 PC가 응답하는지만 보여 줍니다. 공유하지 않습니다
                """)),
            ["dashboard"] = new([], false, T(
                """
                dashboard
                  Opens the dashboard in the browser: the connected PCs with their screens, live, for a person. Prints
                  its address and what to give an AI agent (an instructions line, the MCP command).
                """,
                """
                dashboard
                  브라우저에서 대시보드를 엽니다: 연결된 PC와 그 화면을 실시간으로 봅니다. 대시보드 주소와 AI 에이전트에게
                  줄 문구(안내 한 줄, MCP 명령)도 출력합니다.
                """)),
            ["home"] = new(["--own-window"], false, T(
                """
                home
                  The start screen: the texts to give an AI agent with keys and clicks to copy them, the connected PCs,
                  and a line to type commands in. Also what "Use as developer PC" shows when agentprobe is started
                  without arguments.
                """,
                """
                home
                  시작 화면: AI 에이전트에게 줄 문구(숫자 키나 클릭으로 복사), 연결된 PC, 명령을 입력하는 줄.
                  인수 없이 agentprobe를 실행하고 "개발 PC로 사용"을 고르면 나오는 화면이기도 합니다.
                """)),
            ["name"] = new([], true, T(
                """
                name [-t target] <new-name>
                  Gives a connected PC a name of your own: -t takes it from then on, and that PC keeps it. "" as the
                  name takes it away again. The name of a PC that is not connected can be given to another one that
                  takes its place; the answer says so. A name has no spaces, commas or \ / : * ? " < > | and is not what -t reads
                  as something else (all, local, an address).
                """,
                """
                name [-t 대상] <새 이름>
                  연결된 PC에 이름을 붙입니다. 그 뒤로 -t에 그 이름을 쓰고, 그 PC는 이 이름을 계속 가집니다. 이름으로 ""를
                  주면 붙인 이름을 지웁니다. 연결되어 있지 않은 PC의 이름을 그 자리를 대신하는 다른 PC에 줄 수도 있으며,
                  그러면 결과에서 알려 줍니다. 이름에는 공백, 쉼표, \ / : * ? " < > | 를 쓸 수 없고, -t가 다르게 읽는 것
                  (all, local, 주소)도 이름이 될 수 없습니다.
                """)),
            ["push"] = new([], true, T(
                """
                push [-t target] <local-path> [remote-path]
                  Sends a file or a folder of this PC to the target. Without a remote path it goes into the session's
                  workspace under its own name; a push into a folder that exists merges. The answer says where it went.
                  A file that is there already is replaced and keeps its permissions; of a folder only the files whose
                  content differs are sent, and files that only the target has are left. One file pushed to a name
                  without an extension goes into a folder of that name.
                """,
                """
                push [-t 대상] <로컬 경로> [원격 경로]
                  이 PC의 파일이나 폴더를 대상 PC로 보냅니다. 원격 경로가 없으면 세션 작업 폴더에 같은 이름으로 들어가고,
                  이미 있는 폴더로 보내면 합쳐집니다. 어디에 들어갔는지 답에 나옵니다.
                  이미 있는 파일은 바뀌고 그 파일의 권한은 그대로입니다. 폴더는 내용이 다른 파일만 보내며, 대상에만
                  있는 파일은 그대로 둡니다. 파일 하나를 확장자 없는 이름으로 보내면 그 이름의 폴더에 들어갑니다.
                """)),
            ["setup"] = new(["--remove", "--no-path", "--path-only", "--firewall-only"], false, T(
                $"""
                setup [--remove] [--no-path | --path-only]
                  One-time setup of the developer PC: adds this exe's folder to your PATH, and opens TCP and UDP port
                  {AppInfo.Port} in the firewall for the PCs that connect (asks for administrator rights once).
                  --remove      takes both away again
                  --no-path     the firewall rule only
                  --path-only   the PATH only
                """,
                $"""
                setup [--remove] [--no-path | --path-only]
                  개발 PC 설정(한 번): 이 exe의 폴더를 PATH에 추가하고, 연결해 오는 PC를 위해 방화벽에서 TCP/UDP
                  {AppInfo.Port} 포트를 엽니다 (관리자 권한을 한 번 묻습니다).
                  --remove      둘 다 되돌립니다
                  --no-path     방화벽 규칙만
                  --path-only   PATH만
                """)),
            ["guide"] = new([], true, T(
                """
                guide [topic | all]
                  How an AI agent uses agentprobe (in English): the short core, and the list of topics to read when
                  they are needed (guide ui, guide exec, ...). guide all is everything.
                """,
                """
                guide [주제 | all]
                  AI 에이전트용 사용 안내 (영어): 짧은 핵심과, 필요할 때 읽는 주제 목록 (guide ui, guide exec, ...).
                  guide all은 전부입니다.
                """)),
            ["mcp"] = new([], false, T(
                """
                mcp
                  Runs as an MCP server on stdin and stdout, for agents that are set up through MCP:
                      claude mcp add agentprobe -- "<path>\agentprobe.exe" mcp
                  Its `run` tool takes the same command lines as this command line.
                """,
                """
                mcp
                  표준 입출력으로 MCP 서버로 실행합니다. MCP로 연결하는 에이전트용입니다:
                      claude mcp add agentprobe -- "<경로>\agentprobe.exe" mcp
                  그 `run` 도구는 이 명령줄과 같은 명령을 받습니다.
                """)),
            ["stop"] = new(["--if-idle"], false, T(
                """
                stop [--if-idle]
                  Ends agentprobe's background process on this PC, and the session on this PC (-t local) with it. The
                  next command starts it again.
                  --if-idle   only when nothing needs it: no PC is connected, no other agentprobe command is in
                              progress, and the dashboard was not used in a browser in the last 90 seconds. Closing
                              the start screen's own window does the same.
                """,
                """
                stop [--if-idle]
                  이 PC의 agentprobe 백그라운드 프로세스와 이 PC의 세션(-t local)을 끝냅니다. 다음 명령이 다시
                  시작합니다.
                  --if-idle   필요한 곳이 없을 때만: 연결된 PC가 없고, 실행 중인 다른 agentprobe 명령이 없고, 최근 90초
                              안에 브라우저에서 대시보드를 쓰지 않았을 때. 시작 화면의 창을 닫아도 같습니다.
                """)),
            ["update"] = new(["--check", "--force"], false, T(
                """
                update [--check] [--force]
                  Replaces this PC's agentprobe with the newest release, after verifying its signature, and restarts
                  the background process.
                  --check   only says whether there is a newer version
                  --force   also while commands are running
                update -t <name | all> [--check] [--force]
                  Brings connected PCs to this PC's version. Their session, approval and workspace carry over.
                """,
                """
                update [--check] [--force]
                  이 PC의 agentprobe를 최신 릴리스로 바꾸고(서명을 먼저 확인합니다) 백그라운드 프로세스를 다시 시작합니다.
                  --check   새 버전이 있는지만 알려 줍니다
                  --force   명령이 실행 중이어도 진행합니다
                update -t <이름 | all> [--check] [--force]
                  연결된 PC를 이 PC와 같은 버전으로 올립니다. 세션, 승인, 작업 폴더는 그대로 이어집니다.
                """)),
            ["compare"] = new(["--dir", "--reg", "--grep"], true, () => Compare.Usage.Replace("\r\n", "\n")),
            ["run"] = new(null, true, () => Steps.Usage.Replace("\r\n", "\n")),
            ["version"] = new([], false, T("version\n  Prints the version of this agentprobe.", "version\n  이 agentprobe의 버전을 출력합니다.")),
            ["daemon"] = new(null, true, T(
                """
                daemon
                  The background process of a developer PC: it holds the connections to the shared PCs and serves the
                  commands and the dashboard. Every command starts it when it is not running; run it by hand only to
                  see why it does not start.
                """,
                """
                daemon
                  개발 PC의 백그라운드 프로세스: 공유된 PC와의 연결을 유지하고 명령과 대시보드를 처리합니다. 실행 중이
                  아니면 어떤 명령이든 자동으로 시작합니다. 시작되지 않는 이유를 볼 때만 직접 실행하세요.
                """)),
        };
    }

    /// <summary>What `help &lt;name&gt;` prints, or null when there is no such command.</summary>
    internal static string? HelpFor(string name) =>
        SessionCommands.TryGetValue(name, out var session) ? session.Usage().TrimEnd() // first: `push` is both, and what is typed here is this one
        : ToolRegistry.Find(name) is { } t ? $"{t.Name} - {t.Summary}\n\n{t.Usage.TrimEnd()}"
        : null;

    /// <summary>"Unknown command", with the commands whose names are close to what was typed.</summary>
    internal static string UnknownCommandText(string command)
    {
        // Known, but not here: what starts these looks at the first word only.
        if (command is "share" or "daemon" or "mcp")
        {
            return Util.Lang.P(
                $"{command} has to be the first word after agentprobe, and takes neither -t nor --full: agentprobe {command}. Nothing was run.",
                $"{command}은(는) agentprobe 바로 다음에 써야 하고 -t나 --full을 받지 않습니다: agentprobe {command}. 아무것도 실행하지 않았습니다.");
        }

        static int Distance(string a, string b)
        {
            var d = new int[b.Length + 1];
            for (var j = 0; j <= b.Length; j++) d[j] = j;
            for (var i = 1; i <= a.Length; i++)
            {
                var diagonal = d[0];
                d[0] = i;
                for (var j = 1; j <= b.Length; j++)
                {
                    var above = d[j];
                    d[j] = Math.Min(Math.Min(d[j] + 1, d[j - 1] + 1), diagonal + (char.ToLowerInvariant(a[i - 1]) == char.ToLowerInvariant(b[j - 1]) ? 0 : 1));
                    diagonal = above;
                }
            }

            return d[b.Length];
        }

        var near = ToolRegistry.All.Select(t => t.Name).Concat(SessionCommands.Keys).Append("help").Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(n => (name: n, distance: n.StartsWith(command, StringComparison.OrdinalIgnoreCase) || (n.Length >= 3 && command.StartsWith(n, StringComparison.OrdinalIgnoreCase)) ? 0 : Distance(n, command)))
            .Where(x => command.Length >= 2 && x.distance <= (command.Length <= 4 ? 1 : 2)).OrderBy(x => x.distance).ThenBy(x => x.name, StringComparer.Ordinal).Take(5).Select(x => x.name).ToList();
        return Util.Lang.P(
            $"Unknown command '{command}'.{(near.Count > 0 ? $" Close to it: {string.Join(", ", near)}." : "")} `agentprobe help` lists the commands.",
            $"'{command}' 명령은 없습니다.{(near.Count > 0 ? $" 비슷한 명령: {string.Join(", ", near)}." : "")} `agentprobe help`에 명령 목록이 있습니다.");
    }

    /// <summary>One command line, already split into words. Also what each step of `run` goes through.</summary>
    public static async Task<int> DispatchAsync(string[] argv)
    {
        try
        {
            return await DispatchCoreAsync(argv);
        }
        catch (Exception ex) when (ex is Util.UsageException or System.Text.RegularExpressions.RegexMatchTimeoutException)
        {
            // The command's name: the first word that is not a global option or its value (-t LAB-PC01 reboot ...).
            var name = "agentprobe";
            for (var i = 0; i < argv.Length; i++)
            {
                if (argv[i] is "-t" or "--target" or "-o" or "--out") i++;
                else if (argv[i] != "--full")
                {
                    name = argv[i];
                    break;
                }
            }

            return Fail($"{name}: {(ex is System.Text.RegularExpressions.RegexMatchTimeoutException slow ? Util.Patterns.Unfinished(slow) : ex.Message)}");
        }
    }

    private static async Task<int> DispatchCoreAsync(string[] argv)
    {
        var command = argv[0].ToLowerInvariant();
        var rest = argv[1..];

        // Global options may also come before the command: agentprobe -t LAB1 ps
        string? target = null;
        var full = false;
        string? outPath = null;
        while (command is "-t" or "--target" or "--full" or "-o" or "--out")
        {
            if (command == "--full") full = true;
            else if (rest.Length == 0) return Fail(Util.Lang.P($"{command} needs a value.", $"{command} 뒤에 값이 필요합니다."));
            else
            {
                if (command is "-t" or "--target") target = rest[0];
                else outPath = rest[0];
                rest = rest[1..];
            }

            if (rest.Length == 0) return Fail(Util.Lang.P("No command given. Run `agentprobe help`.", "명령이 없습니다. `agentprobe help`를 실행해 보세요."));
            command = rest[0].ToLowerInvariant();
            rest = rest[1..];
        }

        var args = ExtractGlobals(command, rest, ref target, ref full, ref outPath);
        var askedOut = outPath;

        // -t "$pc" with an empty variable: without a word it would run on whatever PC is there.
        if (target != null && target.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Length == 0)
            throw new Util.UsageException($"-t was given without the name of a PC (\"{target}\"; `agentprobe list` has the names). Nothing was run.");

        // AGENTPROBE_TARGET names the PC for commands that run on one, when -t is not given: a piece of work then
        // keeps its target whatever else connects. (Not for `update`, where -t changes what is updated.)
        var targetFromEnvironment = false;
        if (target == null && (command is "name" or "push" or "run" || ToolRegistry.Find(command) != null) && DefaultTarget() is { } fromEnvironment)
        {
            target = fromEnvironment;
            targetFromEnvironment = true;
        }

        if (SessionCommands.TryGetValue(command, out var session))
        {
            if (session.Options != null || command == "share")
            {
                // Before anything is done: `list --help` is a question, not a request for the list.
                if (args.Any(x => x is "--help" or "-h" or "/?"))
                {
                    Console.WriteLine(session.Usage().TrimEnd());
                    return 0;
                }
            }

            if (session.Options != null)
            {
                if (args.FirstOrDefault(x => x.Length > 1 && x[0] == '-' && !session.Options.Contains(x.Split('=', 2)[0], StringComparer.OrdinalIgnoreCase)) is { } notTaken)
                {
                    var takes = session.Options.Where(o => o != "--own-window" && o != "--firewall-only").ToList();
                    return Fail(Util.Lang.P(
                        $"{command}: unknown option '{notTaken}'. Nothing was done. " + (takes.Count == 0 ? "It takes no options." : $"It takes: {string.Join(' ', takes)}.") + $" (`agentprobe help {command}`; a value that itself starts with a dash is given as --option=value)",
                        $"{command}: 알 수 없는 옵션 '{notTaken}'. 아무것도 하지 않았습니다. " + (takes.Count == 0 ? "이 명령은 옵션을 받지 않습니다." : $"받는 옵션: {string.Join(' ', takes)}.") + $" (`agentprobe help {command}`; -로 시작하는 값은 --옵션=값 으로 적습니다)"));
                }

                args = InLowerCase(args);
                if (command != "compare" && args.FirstOrDefault(x => x.StartsWith("--", StringComparison.Ordinal) && x.Contains('=')) is { } valued)
                {
                    return Fail(Util.Lang.P(
                        $"{command}: {valued.Split('=')[0]} takes no value: give it as it is, or leave it out. Nothing was done.",
                        $"{command}: {valued.Split('=')[0]}에는 값을 주지 않습니다. 그대로 적거나 빼세요. 아무것도 하지 않았습니다."));
                }

                if (!session.Words && args.FirstOrDefault(x => x.Length == 0 || x[0] != '-') is { } extra)
                {
                    return Fail(Util.Lang.P(
                        $"{command}: '{extra}' is a word too many: it takes no arguments. Nothing was done. (`agentprobe help {command}`)",
                        $"{command}: '{extra}'은(는) 남는 단어입니다. 이 명령은 인수를 받지 않습니다. 아무것도 하지 않았습니다. (`agentprobe help {command}`)"));
                }
            }

            // The name of a PC goes with the ones that are about a PC. `-t LAB-PC01 stop` reads as the end of that
            // session, and would end the background process with all of them.
            if (target != null && (command is not ("name" or "push" or "run" or "update") || (command == "run" && !targetFromEnvironment && args.Any(x => x == "--on" || x.StartsWith("--on=", StringComparison.Ordinal)))))
            {
                var (en, ko) = command switch
                {
                    "stop" => ($"it ends agentprobe's background process on THIS PC, with every connection. To end the session with that PC: agentprobe -t {target} end.", $"이 PC의 agentprobe 백그라운드 프로세스와 모든 연결을 끝내는 명령입니다. 그 PC의 세션만 끝내려면: agentprobe -t {target} end"),
                    "compare" => ("name both PCs after it: agentprobe compare <target-a> <target-b>.", "두 PC의 이름을 뒤에 적습니다: agentprobe compare <대상-a> <대상-b>"),
                    "run" => ("--on names the PCs.", "PC는 --on으로 지정합니다."),
                    "mcp" => ("it has to be the first word: agentprobe mcp. Each command it is given there names its PC.", "agentprobe 바로 다음에 써야 합니다: agentprobe mcp. PC는 거기서 받는 명령마다 지정합니다."),
                    _ => ("it is about this PC, or about all of them.", "이 PC나 연결된 모든 PC에 관한 명령입니다."),
                };
                return Fail(Util.Lang.P($"{command}: -t does not go with it: {en} Nothing was done.", $"{command}: -t와 함께 쓰지 않습니다. {ko} 아무것도 하지 않았습니다."));
            }

            // -o is where a file that a command sends back is saved, --full prints a long answer whole: neither means
            // anything for these, and for `run` they belong to the step that sends the file or gives the answer.
            if (outPath != null || (full && command == "run"))
            {
                var misplaced = outPath != null ? "-o" : "--full";
                return Fail(command == "run"
                    ? $"run: {misplaced} does not go with run itself. Nothing was run. Write it in the line of the step it is for (`show --full logs MyApp`, `screenshot -o shot.png`)."
                    : Util.Lang.P($"{command}: -o does not go with it (it says where a file that a command sends back is saved). Nothing was done.",
                        $"{command}: -o는 이 명령과 쓰지 않습니다 (명령이 보내온 파일을 저장할 위치입니다). 아무것도 하지 않았습니다."));
            }
        }

        switch (command)
        {
            case "help" or "--help" or "-h" or "/?":
                return Help(args);
            case "version" or "--version":
                Console.WriteLine(AppInfo.Version);
                return 0;
            case "guide":
            {
                var text = Guide(args.FirstOrDefault(), out var known);
                (known ? Console.Out : Console.Error).Write(text);
                return known ? 0 : 2;
            }
            case "run":
                return await Steps.RunAsync(args, target, Console.Out);
            case "setup":
            {
                var result = Setup.Run(args);
                if (result == 0 && !args.Contains("--remove") && !args.Contains("--firewall-only"))
                {
                    Console.WriteLine();
                    await Home.ShowAsync(openBrowser: false, interactive: false); // what to do next, right here
                }

                return result;
            }
            case "stop":
            {
                if (await TryConnectAsync() is { } p) return await StopAsync(p, args.Contains("--if-idle"));
                if (!Mutex.TryOpenExisting($"Local\\{AppInfo.PipeName}-daemon", out var there) && !_otherRights) return Say(Util.Lang.P("daemon is not running", "백그라운드 프로세스가 실행 중이 아닙니다"));
                there?.Dispose();
                if (!_otherRights && await TryConnectAsync(3000) is { } slow) return await StopAsync(slow, args.Contains("--if-idle"));
                return Fail(_otherRights
                    ? Util.Lang.P(
                        "NOT stopped: agentprobe's background process is running with different rights (started from an administrator terminal, or the other way round). Run `agentprobe stop` from that kind of terminal.",
                        "멈추지 못했습니다: agentprobe의 백그라운드 프로세스가 다른 권한으로 실행 중입니다 (관리자 터미널에서 시작했거나 그 반대). 그쪽 종류의 터미널에서 `agentprobe stop`을 실행하세요.")
                    : Util.Lang.P(
                        "NOT stopped: agentprobe's background process is running but did not answer. Try again.",
                        "멈추지 못했습니다: agentprobe의 백그라운드 프로세스가 실행 중이지만 응답하지 않습니다. 다시 시도하세요."));
            }
            case "update":
            {
                // With -t: bring connected PCs to this PC's version. Without: update this PC from the newest release.
                var remote = string.Equals(target, "local", StringComparison.OrdinalIgnoreCase) ? null : target;
                var request = new PipeMsg { Op = "update", Target = remote, Args = args };
                if (remote != null) return await DaemonAsync(request, "update", true);

                // The background process does it when there is one, because it has to restart itself afterwards.
                if (await TryConnectAsync(1500) is { } running) return await RequestAsync(running, request, "update", true);
                if (Mutex.TryOpenExisting($"Local\\{AppInfo.PipeName}-daemon", out var alive))
                {
                    // It is running but could not be reached: replacing the exe now would leave it serving the old version unnoticed.
                    alive.Dispose();
                    return Fail(_otherRights
                        ? Util.Lang.P(
                            "agentprobe's background process is running with different rights (started from an administrator terminal, or the other way round). Run `agentprobe update` from that kind of terminal.",
                            "agentprobe의 백그라운드 프로세스가 다른 권한으로 실행 중입니다 (관리자 터미널에서 시작했거나 그 반대). 그쪽 종류의 터미널에서 `agentprobe update`를 실행하세요.")
                        : Util.Lang.P(
                            "agentprobe's background process is running but did not answer, so nothing was changed. Try again, or `agentprobe stop` first.",
                            "agentprobe의 백그라운드 프로세스가 실행 중이지만 응답하지 않아 아무것도 바꾸지 않았습니다. 다시 시도하거나 먼저 `agentprobe stop`을 실행하세요."));
                }

                if (args.FirstOrDefault(o => o is not ("--check" or "--force")) is { } unknown)
                    return Fail(Util.Lang.P($"update: unknown option '{unknown}'. It takes --check and --force.", $"update: 알 수 없는 옵션 '{unknown}'. --check와 --force만 받습니다."));
                return await UpdateWithoutDaemonAsync(args.Contains("--check"));
            }
            case "list" or "targets":
                return await DaemonAsync(new PipeMsg { Op = "list", Args = args }, "list", true);
            case "dashboard" or "home":
                return await Home.ShowAsync(openBrowser: command == "dashboard", interactive: command == "home", ownWindow: args.Contains("--own-window"));
            case "name":
                if (args.Length != 1)
                {
                    return Fail(Util.Lang.P(
                        "usage: agentprobe name [-t target] <new-name>   (\"\" takes the name away again; a name is one word)",
                        "사용법: agentprobe name [-t 대상] <새 이름>   (\"\"를 주면 이름을 지웁니다. 이름은 한 단어입니다)"));
                }

                return await DaemonAsync(new PipeMsg { Op = "name", Target = target, Text = args[0] }, "name", true);
            case "compare":
                return await Compare.RunAsync(args);
            case "push":
            {
                if (args.Length is < 1 or > 2)
                {
                    return Fail(Util.Lang.P(
                        "usage: agentprobe push <local-path> [remote-path]   (remote defaults to the session workspace)",
                        "사용법: agentprobe push <로컬 경로> [원격 경로]   (원격 경로가 없으면 세션 작업 폴더)"));
                }

                if (FullLocalPath(args[0], out var notAPath) is not { } local) return Fail($"push: {notAPath} Nothing was sent.");
                var remote = args.Length == 2 ? args[1] : Path.GetFileName(local.TrimEnd('\\', '/'));
                return await DaemonAsync(new PipeMsg { Op = "push", Target = target, LocalPath = local, RemotePath = remote }, "push", full);
            }
        }

        if (ToolRegistry.Find(command) is not { } tool) return Fail(UnknownCommandText(command));

        if (AsksForHelp(tool, args))
        {
            Console.WriteLine(tool.Usage.TrimEnd());
            return 0;
        }

        // An option the tool does not take would be ignored without a word, and the answer would look like one to
        // the question asked (`read --since 07:40` read the whole file). It is refused here instead.
        if (UnknownOption(tool, args) is { } unknownOption) return Fail(UnknownOptionText(tool, unknownOption));
        if (!ExecLikeTools.Contains(tool.Name) && tool.Name != "type") args = InLowerCase(args);

        // Git Bash rewrites an argument that begins with / into a Windows path before this program sees it: /c arrives
        // as C:/, /quiet as C:/Program Files/Git/quiet. Said, not refused: such a path can be meant.
        if (Environment.GetEnvironmentVariable("MSYSTEM") is { Length: > 0 } && Environment.GetEnvironmentVariable("MSYS_NO_PATHCONV") == null
            && args.FirstOrDefault(x => (tool.Name == "start" && x.Length == 3 && char.IsAsciiLetter(x[0]) && x.EndsWith(":/", StringComparison.Ordinal)) || x.Contains("/Program Files/Git/", StringComparison.OrdinalIgnoreCase)) is { } converted)
            Console.Error.WriteLine($"[{tool.Name}: the argument '{converted}' looks like one that Git Bash made out of a word beginning with / (/c, /quiet). If so, write it with two slashes (//c) or set MSYS_NO_PATHCONV=1 for the command]");

        // What happens on this PC (a baseline picture to compare with) rather than on the target.
        if (await ClientSide.TryRunAsync(target, tool, args, outPath) is { } here)
        {
            if (tool.Name == "stacks")
            {
                var limited = new OutputLimiter(tool.Name, full, VisibleControls.Out, VisibleControls.Error); // long like any other answer
                limited.Write(here.text, here.code is not (0 or 1));
                limited.Finish(here.code);
            }
            else
            {
                (here.code is 0 or 1 ? Console.Out : Console.Error).Write(here.text);
            }

            return NothingSaved(here.code, tool.Name == "report" ? null : askedOut);
        }

        var quietOk = false;
        TimeSpan? reattach = null;
        var toolArgs = ExecLikeTools.Contains(tool.Name) ? BuildExecArgs(tool.Name, args, out quietOk, out reattach) : args;
        if (toolArgs == null) return 2;
        if (tool.Name == "http" && Array.FindIndex(toolArgs, x => x is "--json" or "--body" or "--json=-" or "--body=-") is >= 0 and var given && (toolArgs[given].EndsWith("=-", StringComparison.Ordinal) || (given + 1 < toolArgs.Length && toolArgs[given + 1] == "-")))
        {
            if (ReadStdin("http") is not { } sent) return 2;
            var words = toolArgs[given].EndsWith("=-", StringComparison.Ordinal) ? 1 : 2;
            toolArgs = [.. toolArgs[..given], $"{toolArgs[given].Split('=')[0]}={sent}", .. toolArgs[(given + words)..]]; // with =: a text may begin with a dash
        }

        // `pull` takes the local destination as its optional second argument.
        if (tool.Name == "pull" && toolArgs.Length >= 2 && outPath == null)
        {
            askedOut = outPath = toolArgs[1];
            toolArgs = [toolArgs[0], .. toolArgs[2..]];
        }

        // A screenshot nobody gave a place for goes to the temp folder, not into whatever folder the agent
        // happens to work in (a project folder would collect PNGs). Its path is printed.
        if (tool.Name == "record" && outPath == null)
        {
            // The pictures of a recording: a folder of their own in the temp folder, for the same reason.
            outPath = Path.Combine(Path.GetTempPath(), AppInfo.Name, "screenshots");
            Directory.CreateDirectory(outPath);
        }

        if (tool.Name == "screenshot" && outPath == null)
        {
            outPath = Path.Combine(Path.GetTempPath(), AppInfo.Name, "screenshots");
            Directory.CreateDirectory(outPath);

            // One target: a file name of its own, so that two screenshots in the same second (of two PCs, by two
            // agents) are never one file. Several targets: the folder, where each file gets its PC's name.
            if (target == null || !(target.Contains(',') || target.Contains('*') || target.Equals("all", StringComparison.OrdinalIgnoreCase)))
                outPath = Path.Combine(outPath, $"screenshot-{DateTime.Now:yyyyMMdd-HHmmss-fff}-{Environment.ProcessId}.png");
        }

        if (Target.LocalSession.IsName(target))
        {
            if (Target.LocalSession.Refusal(tool.Name, toolArgs) is { } notHere) return Fail(notHere);
            if (!Target.LocalSession.Takes(tool, toolArgs))
            {
                // The same limits as for an answer that comes from a session.
                var limiter = new OutputLimiter(tool.Name, full, VisibleControls.Out, VisibleControls.Error, quietOk);
                var (output, errors) = (new CallbackWriter(s => Limited(s, false)), new CallbackWriter(s => Limited(s, true)));
                void Limited(string text, bool err)
                {
                    lock (limiter) limiter.Write(text, err);
                }

                var sent = false;
                var code = 1;
                try
                {
                    code = await LocalRunner.RunAsync(tool, toolArgs, output, errors, outPath, () => sent = true);
                }
                finally
                {
                    lock (limiter) limiter.Finish(code);
                }

                return sent ? code : NothingSaved(code, askedOut);
            }
        }

        var req = new PipeMsg
        {
            Op = "run",
            Target = target,
            Tool = tool.Name,
            Args = toolArgs,
            LocalPath = Path.GetFullPath(outPath ?? "."),
            ReattachSec = (int)(reattach?.TotalSeconds ?? 0),
        };
        if (tool.Name == "reboot")
        {
            var a = Util.ArgParser.Parse(toolArgs, "wait", "force");
            req.Wait = a.Flag("wait");
            req.TimeoutSec = (int)(a.GetDuration("timeout")?.TotalSeconds ?? 0);
        }

        var saved = false;
        var answered = await DaemonAsync(req, tool.Name, full, quietOk: quietOk, onSaved: () => saved = true);
        if (!saved) NothingSaved(answered, askedOut);
        if (answered == 3 && targetFromEnvironment) Console.Error.WriteLine($"(the target name '{target}' came from the environment variable AGENTPROBE_TARGET)");
        return answered;
    }

    /// <summary>-o with a command that went well and sent no file back: its answer is on the screen and not where it was wanted.</summary>
    private static int NothingSaved(int code, string? askedOut)
    {
        if (code == 0 && askedOut != null) Console.Error.WriteLine($"[-o: this command sent no file back, so nothing was saved as {askedOut}. Its output is above; `> file` keeps that]");
        return code;
    }

    /// <summary>Is this a question about the command (--help, -h)? For exec and start only in front of the command text: after it, it is the program's own.</summary>
    private static bool AsksForHelp(Tool tool, string[] args)
    {
        static bool Help(string word) => word is "--help" or "-h";
        if (tool.Name == "type") return args.Length > 0 && Help(args[0]);
        if (!ExecLikeTools.Contains(tool.Name)) return args.TakeWhile(x => x != "--").Any(Help);
        for (var i = 0; i < args.Length; i++)
        {
            if (Help(args[i])) return true;
            if (CommandLine.ExecOption(tool.Name, args[i]) is var words && words == 0) return false;
            i += words - 1;
        }

        return false;
    }

    /// <summary>AGENTPROBE_TARGET: the target for commands that name none, or null.</summary>
    public static string? DefaultTarget() => Environment.GetEnvironmentVariable("AGENTPROBE_TARGET") is { } t && t.Trim().Length > 0 ? t.Trim() : null;

    /// <summary>Pulls -t/--target, --full and -o/--out out of the arguments (for exec/start only before the command text).</summary>
    private static string[] ExtractGlobals(string command, string[] args, ref string? target, ref bool full, ref string? outPath)
    {
        var result = new List<string>();
        var execLike = ExecLikeTools.Contains(command);
        for (var i = 0; i < args.Length; i++)
        {
            var a = args[i];
            if (execLike && CommandLine.ExecOption(command, a) is > 0 and var words)
            {
                result.AddRange(args[i..Math.Min(i + words, args.Length)]); // an option with its value: what comes after it can still be one of ours
                i += words - 1;
                continue;
            }

            if (execLike && (!a.StartsWith('-') || a is "-" or "--" or "-f" or "--file" or "--exe" or "--lnk"))
            {
                result.AddRange(args[i..]); // the command text (or a script's own arguments) starts here: leave it untouched
                break;
            }

            if (a == "--")
            {
                result.AddRange(args[i..]); // what follows belongs to the tool (the arguments of a program it starts)
                break;
            }

            // Without its value at the end of the line it would go to the tool as an option nobody knows, and the
            // command would run on whatever PC it runs on without -t.
            if (a is "-t" or "--target" or "-o" or "--out" && i + 1 >= args.Length)
                throw new Util.UsageException(a is "-t" or "--target" ? $"{a} needs the name of a PC after it (`agentprobe list` has them). Nothing was run." : $"{a} needs a path on this PC after it. Nothing was run.");
            if (a is "-t" or "--target") target = args[++i];
            else if (a.StartsWith("--target=", StringComparison.Ordinal)) target = a[9..];
            else if (a == "--full")
            {
                full = true;
                if (command is "dump" or "crashdumps" or "hangs" or "clip") result.Add(a); // for those it is the tool's own option too
            }
            else if (a is "-o" or "--out") outPath = args[++i];
            else if (a.StartsWith("-o=", StringComparison.Ordinal) || a.StartsWith("--out=", StringComparison.Ordinal)) outPath = a[(a.IndexOf('=') + 1)..];
            else result.Add(a);
        }

        return [.. result];
    }

    /// <summary>
    /// exec/start: options are only read up to the first word of the command, so
    /// <c>exec Get-Process -Name foo</c> reaches PowerShell intact. -f and - (stdin) are read here, on the developer PC.
    /// </summary>
    /// <param name="reattach">exec --reattach: how long to wait for a dropped connection to come back with the result.</param>
    private static string[]? BuildExecArgs(string tool, string[] args, out bool quietOk, out TimeSpan? reattach)
    {
        quietOk = false;
        reattach = null;
        var options = new List<string>();
        string? script = null;
        var wholeScript = false; // -f or stdin: a script of its own, with its own arguments after it
        var i = 0;
        for (; i < args.Length; i++)
        {
            var a = args[i];
            if (a.Contains('=') && CommandLine.ExecOption(tool, a) == 1)
            {
                args = [.. args[..i], .. a.Split('=', 2), .. args[(i + 1)..]]; // --timeout=5s is --timeout 5s
                a = args[i];
            }

            if (a == "-")
            {
                script = ReadStdin(tool);
                if (script == null) return null;
                wholeScript = true;
                i++;
                break;
            }

            if (!a.StartsWith('-')) break;
            if (a == "--quiet-ok" && tool == "exec")
            {
                quietOk = true; // read here, on the developer PC: it is about what is printed, not about what runs
                continue;
            }

            if (a == "--reattach" && tool == "exec")
            {
                // Read here too: it is about what this PC does when the connection drops, not about what runs there.
                if (i + 1 >= args.Length || Util.ArgParser.ParseDuration(args[i + 1]) is not { } wait || wait < TimeSpan.FromSeconds(1) || wait > TimeSpan.FromDays(1))
                {
                    Console.Error.WriteLine($"exec: --reattach wants a length of time like 5m or 1h (at most 1d){(i + 1 < args.Length ? $"; '{args[i + 1]}' is not one" : "")}. Nothing was run.");
                    return null;
                }

                reattach = wait;
                i++;
                continue;
            }

            if (a is "-f" or "--file")
            {
                if (i + 1 < args.Length && args[i + 1] == "-")
                {
                    // -f - : the script comes from stdin (a here-string piped in: no file, and no quoting to get wrong)
                    i++;
                    script = ReadStdin(tool);
                    if (script == null) return null;
                    wholeScript = true;
                    continue;
                }

                if (++i >= args.Length || !File.Exists(args[i]))
                {
                    Console.Error.WriteLine($"{tool}: script file not found: {(i < args.Length ? args[i] : "(missing)")}");
                    return null;
                }

                script = DecodeScript(File.ReadAllBytes(args[i]), AnsiEncoding());
                wholeScript = true;
                continue;
            }

            if (a == "--exe" && tool == "start")
            {
                // start --exe <path> [args]: the program itself, no shell; everything after the path is for the program.
                if (++i >= args.Length)
                {
                    Console.Error.WriteLine("--exe needs the path of a program on the target.");
                    return null;
                }

                if (RefuseLostQuotes(tool, args[i..])) return null;
                return [.. options, "--exe", args[i], "--", .. args[(i + 1)..]];
            }

            if (a == "--lnk" && tool == "start")
            {
                // start --lnk <shortcut> [more args]: what the shortcut starts; what follows is added to its arguments.
                if (++i >= args.Length)
                {
                    Console.Error.WriteLine("--lnk needs the path of a shortcut (.lnk) on the target.");
                    return null;
                }

                if (RefuseLostQuotes(tool, args[i..])) return null;
                return [.. options, "--lnk", args[i], "--", .. args[(i + 1)..]];
            }

            if (a == "--env" && tool == "start")
            {
                if (i + 1 >= args.Length || !args[i + 1].Contains('='))
                {
                    Console.Error.WriteLine("--env needs NAME=VALUE.");
                    return null;
                }

                options.Add(a);
                options.Add(args[++i]);
                continue;
            }

            if (wholeScript && a == "--") break; // the script's arguments start here

            if ((a is "--dismiss-firewall" or "--measure" or "--unelevated" && tool == "start") || (a == "--no-fold" && tool == "exec"))
            {
                options.Add(a);
                continue;
            }

            if (a is "--shell" or "--cwd" or "--timeout" or "--name" || (tool == "start" && a is "--replace" or "--replace-wait"))
            {
                if (i + 1 >= args.Length)
                {
                    Console.Error.WriteLine($"{a} needs a value.");
                    return null;
                }

                options.Add(a);
                options.Add(args[++i]);
                continue;
            }

            break; // unknown dash-word: part of the command itself
        }

        if (wholeScript)
        {
            if (string.IsNullOrWhiteSpace(script))
            {
                Console.Error.WriteLine($"{tool}: the script is empty.");
                return null;
            }

            // What follows the file name goes to the script as its arguments (a leading -- only separates).
            var rest = args[i..];
            if (RefuseLostQuotes(tool, rest)) return null;
            if (rest.Length > 0 && rest[0] == "--") rest = rest[1..];
            return [.. options, "--as-file", "--script", script!, "--", .. rest];
        }

        // `exec '<command>' --full`: the whole command was given in quotes and an option of agentprobe follows it.
        // Sent along, it becomes part of the command on the target (PowerShell then fails in its own words, or a
        // program gets an argument nobody meant for it). It is refused here, where the answer can say what to do.
        // (Only the options that are hardly anything but agentprobe's: --name, --out or -t after a quoted
        // command are as likely the program's own.)
        if (args.Length - i >= 2 && args[i].Any(char.IsWhiteSpace) &&
            args[(i + 1)..].FirstOrDefault(x => x is "--full" or "--timeout" or "--shell" or "--cwd" or "--target" or "--quiet-ok" or "--reattach" ||
                                                x.StartsWith("--timeout=", StringComparison.Ordinal) || x.StartsWith("--shell=", StringComparison.Ordinal) || x.StartsWith("--cwd=", StringComparison.Ordinal) || x.StartsWith("--target=", StringComparison.Ordinal)) is { } late)
        {
            Console.Error.WriteLine($"{tool}: '{late}' comes after the command, where it would be sent to the target as part of the command. Nothing was run. " +
                                    $"agentprobe's options go before the command: agentprobe {tool} {late} ... '<command>'. (To pass it to the command on purpose, put it inside the quotes.)");
            return null;
        }

        script = string.Join(' ', args[i..]);
        if (string.IsNullOrWhiteSpace(script))
        {
            Console.Error.WriteLine("No command given. Example: agentprobe exec 'Get-Process | Select-Object -First 5'");
            return null;
        }

        // Double quotes inside the command that Windows took as its own quoting are gone from it: the target would
        // run something else than what was written ("C:\My App 4K" becomes three words). Not run, and said why.
        var nonAscii = script.Any(c => c > 127) ? " It has non-ASCII text: in Windows PowerShell 5.1 set $OutputEncoding = [Text.UTF8Encoding]::new($false) before piping it, or it arrives with ? in its place." : "";
        if (LostQuotes(args[i..]))
        {
            Console.Error.WriteLine($"{tool}: the command reached agentprobe with double quotes inside it that Windows took as quoting of the command line, so the target would get them removed:\n" +
                                    $"  {Util.Format.Clip(script, 300)}\n" +
                                    "Nothing was run. Windows PowerShell 5.1 passes a single-quoted argument with double quotes inside like this (PowerShell 7.3 and later do not). " +
                                    $"Send the command as a script instead, where no quoting is lost: pipe it in (@'<newline>...<newline>'@ | agentprobe {tool} -f -) or save it and use `{tool} -f <file>`.{nonAscii}");
            return null;
        }

        // Several words, one of them with a space in it ("C:\My App" given as a word of its own): joined into one
        // command line that word's quotes are gone, and the target would get other words than were written.
        if (args.Length - i > 1 && args[i..].FirstOrDefault(w => w.Any(char.IsWhiteSpace)) is { } spaced)
        {
            Console.Error.WriteLine($"{tool}: the command came as several words, and '{Util.Format.Clip(spaced, 60)}' has a space in it: joined into one command line it loses its quotes, so the target would get:\n" +
                                    $"  {Util.Format.Clip(script, 300)}\n" +
                                    $"Nothing was run. Give the whole command as ONE quoted word, with the quotes it needs inside: agentprobe {tool} 'Get-Item \"C:\\My App\"' " +
                                    $"(from Windows PowerShell 5.1, which drops those inner quotes, pipe it in instead: @'<newline>...<newline>'@ | agentprobe {tool} -f -).{nonAscii}");
            return null;
        }

        options.Add("--script");
        options.Add(script);
        return [.. options];
    }

    /// <summary>The same for the arguments of a program or a script, which go to it word by word: a path with its own quotes ("C:\My App"\x) is right there.</summary>
    private static bool RefuseLostQuotes(string tool, string[] words)
    {
        var raw = _rawWords;
        if (raw == null || words.Length == 0 || raw.Count < words.Length) return false;
        var tail = raw.Skip(raw.Count - words.Length).ToList();
        if (!tail.Select(w => w.Value).SequenceEqual(words) || tail.FirstOrDefault(w => w.LostQuotes) is not { Value: not null } lost) return false;
        Console.Error.WriteLine($"{tool}: an argument reached agentprobe as `{Util.Format.Clip(lost.Value, 200)}`, with double quotes taken out of it that Windows read as quoting of the command line. Nothing was run. " +
                                "Windows PowerShell 5.1 passes a single-quoted text with double quotes inside like this: write each of those as \\\" ('{\\\"a\\\":1}'), or put the command in a file, where no quoting is lost (`agentprobe run <file>`).");
        return true;
    }

    /// <summary>
    /// One word of the command line as Windows split it; whether double quotes in it did more than enclose the whole
    /// word; and whether those look like quotes of the text, and not like ones that were there to hold a word with a
    /// space together (--grep="disk full", "C:\My App"\log.txt).
    /// </summary>
    private readonly record struct RawWord(string Value, bool InnerQuotes, bool LostQuotes);

    [System.Runtime.InteropServices.LibraryImport("kernel32.dll")]
    private static partial nint GetCommandLineW();

    /// <summary>
    /// This process's command line split into words by Windows' rules (as CommandLineToArgvW does), noting for each
    /// word whether quote characters inside it were taken as quoting. Null when the split does not give exactly
    /// <paramref name="argv"/>: then nothing is concluded from it.
    /// </summary>
    private static unsafe List<RawWord>? RawWords(string[] argv)
    {
        string line;
        try
        {
            var p = GetCommandLineW();
            if (p == 0) return null;
            line = new string((char*)p);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return null;
        }

        // The program's own name: up to the closing quote, or to the first space; no other rules apply to it.
        var i = 0;
        if (line.Length > 0 && line[0] == '"')
        {
            var close = line.IndexOf('"', 1);
            i = close < 0 ? line.Length : close + 1;
        }

        while (i < line.Length && line[i] is not (' ' or '\t')) i++;

        var words = new List<RawWord>();
        while (true)
        {
            while (i < line.Length && line[i] is ' ' or '\t') i++;
            if (i >= line.Length) break;
            var sb = new StringBuilder();
            var quoted = false;
            var quotes = new List<(int at, int raw)>(); // where a quote opened or closed: in the value, and in the line
            var start = i;
            while (i < line.Length)
            {
                var c = line[i];
                if (c == '\\')
                {
                    var n = 0;
                    while (i < line.Length && line[i] == '\\')
                    {
                        n++;
                        i++;
                    }

                    if (i < line.Length && line[i] == '"')
                    {
                        sb.Append('\\', n / 2);
                        if (n % 2 == 1)
                        {
                            sb.Append('"'); // an escaped quote is part of the text
                            i++;
                        }
                    }
                    else
                    {
                        sb.Append('\\', n);
                    }

                    continue;
                }

                if (c == '"')
                {
                    if (quoted && i + 1 < line.Length && line[i + 1] == '"')
                    {
                        sb.Append('"'); // "" inside quotes: one quote character
                        i += 2;
                        continue;
                    }

                    quotes.Add((sb.Length, i));
                    quoted = !quoted;
                    i++;
                    continue;
                }

                if (!quoted && c is ' ' or '\t') break;
                sb.Append(c);
                i++;
            }

            var value = sb.ToString();
            var wrapsWhole = quotes.Count == 2 && quotes[0].raw == start && quotes[0].at == 0 && quotes[1].raw == i - 1 && quotes[1].at == value.Length;
            var inner = quotes.Count > 0 && !wrapsWhole;
            var holdsTogether = quotes.Count == 2 && ((quotes[0].at > 0 && value[quotes[0].at - 1] is '=' && value[0] == '-' && quotes[1].at == value.Length) // --option="..."
                                                      || ((quotes[0].at == 0 || value[quotes[0].at - 1] is '\\' or '/') && (quotes[1].at == value.Length || value[quotes[1].at] is '\\' or '/'))); // a part of a path
            words.Add(new RawWord(value, inner, inner && !holdsTogether));
        }

        return words.Count == argv.Length && words.Select(w => w.Value).SequenceEqual(argv) ? words : null;
    }

    /// <summary>
    /// True when the words of an exec/start command are the last words of this process's command line and quote
    /// characters inside one of them were taken as Windows quoting: those quotes are not in the command any more.
    /// </summary>
    private static bool LostQuotes(string[] commandWords)
    {
        var raw = _rawWords;
        if (raw == null || commandWords.Length == 0 || raw.Count < commandWords.Length) return false;
        var tail = raw.Skip(raw.Count - commandWords.Length).ToList();
        if (!tail.Select(w => w.Value).SequenceEqual(commandWords)) return false; // not from this command line (a step of `run`)
        return tail.Any(w => w.InnerQuotes);
    }

    /// <summary>
    /// A script piped into agentprobe (exec - / exec -f -). Read as bytes and decoded by what they are: UTF-8 (with or
    /// without a byte-order mark), UTF-16 with its mark, else the console's code page.
    /// </summary>
    internal static string? ReadStdin(string tool)
    {
        if (StdinTaken)
        {
            Console.Error.WriteLine($"{tool}: '-' reads from stdin, which is not there for a command that comes through MCP. Nothing was run. Give the text in the command itself, or save it in a file ({tool} {(tool == "run" ? "" : "-f ")}<file>).");
            return null;
        }

        if (!Console.IsInputRedirected)
        {
            Console.Error.WriteLine($"{tool}: '-' reads the script from stdin, and nothing is piped in. Example: @'<newline>Get-Process<newline>'@ | agentprobe {tool} -f -");
            return null;
        }

        using var input = Console.OpenStandardInput();
        using var buffer = new MemoryStream();
        input.CopyTo(buffer);
        Encoding console;
        try
        {
            console = Console.InputEncoding;
        }
        catch (IOException)
        {
            console = AnsiEncoding();
        }

        var script = DecodeScript(buffer.ToArray(), console);

        // Windows PowerShell 5.1 pipes text to a program as ASCII unless $OutputEncoding says otherwise: each character
        // it could not send became a ?. A word of Korean then is a run of them (C:\???\x), unlike the single ? of a URL
        // (?id=1) or a C# ?? between spaces; such a run in an all-ASCII script from there is warned about.
        if (script.All(c => c < 128) && LostCharacters().Match(script) is { Success: true } lost && ParentIsWindowsPowerShell())
            Console.Error.WriteLine($"[{tool}: the script came from Windows PowerShell 5.1, which pipes text as ASCII unless $OutputEncoding = [Text.UTF8Encoding]::new($false) is set first: '{Util.Format.Clip(script.Substring(Math.Max(0, lost.Index - 12), Math.Min(script.Length - Math.Max(0, lost.Index - 12), lost.Length + 24)), 40)}' looks like characters it could not send]");
        return script;
    }

    /// <summary>Three or more ?, or two right next to text: what non-ASCII words become when they are sent as ASCII.</summary>
    [System.Text.RegularExpressions.GeneratedRegex(@"\?{3,}|(?<=[^\s?])\?{2,}|\?{2,}(?=[^\s?])")]
    private static partial System.Text.RegularExpressions.Regex LostCharacters();

    private static bool ParentIsWindowsPowerShell()
    {
        try
        {
            var all = Native.ProcessSnapshot.Take();
            var me = all.FirstOrDefault(p => p.Pid == Environment.ProcessId);
            var parent = me == null ? null : all.FirstOrDefault(p => p.Pid == me.ParentPid && p.CreateTime <= me.CreateTime);
            return parent != null && parent.Name.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase);
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    /// <summary>Text of a script by its bytes: a byte-order mark says what it is; without one, valid UTF-8 is UTF-8 and anything else is <paramref name="fallback"/>.</summary>
    internal static string DecodeScript(byte[] bytes, Encoding fallback)
    {
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF) return new UTF8Encoding(false).GetString(bytes, 3, bytes.Length - 3);
        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE) return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
        if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF) return Encoding.BigEndianUnicode.GetString(bytes, 2, bytes.Length - 2);
        try
        {
            return new UTF8Encoding(false, true).GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            return fallback.GetString(bytes);
        }
    }

    /// <summary>The PC's ANSI code page: what Windows PowerShell 5.1 and Notepad of old save a file in without a byte-order mark.</summary>
    internal static Encoding AnsiEncoding()
    {
        try
        {
            Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
            return Encoding.GetEncoding((int)Native.Win32.GetACP());
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
        {
            return Encoding.Latin1;
        }
    }

    // ---------------------------------------------------------------- daemon plumbing

    /// <summary>
    /// `stop`: answers when the background process has gone, not when it says that it is going. The next command would
    /// otherwise still reach the old one and be cut off, and the exe would still be locked.
    /// </summary>
    private static async Task<int> StopAsync(NamedPipeClientStream pipe, bool ifIdle)
    {
        var said = new StringWriter();
        var code = await RequestAsync(pipe, new PipeMsg { Op = ifIdle ? "stop-idle" : "stop" }, "stop", true, said);
        var text = said.ToString();
        var kept = ifIdle && (text.Contains("kept running", StringComparison.Ordinal) || text.Contains("그대로 둡니다", StringComparison.Ordinal));
        if (code == 0 && !kept && !await BackgroundProcessGoneAsync(TimeSpan.FromSeconds(5)))
        {
            return Fail(Util.Lang.P(
                "agentprobe's background process was told to stop but is still running after 5 s.",
                "agentprobe의 백그라운드 프로세스에 종료를 요청했지만 5초가 지나도 실행 중입니다."));
        }

        Console.Write(text);
        return code;
    }

    /// <summary>Has the background process ended? It answers "stopped" a moment before it is gone.</summary>
    internal static async Task<bool> BackgroundProcessGoneAsync(TimeSpan within)
    {
        for (var until = DateTime.UtcNow + within; ; await Task.Delay(50))
        {
            if (!Mutex.TryOpenExisting($"Local\\{AppInfo.PipeName}-daemon", out var running)) return true;
            running.Dispose();
            if (DateTime.UtcNow >= until) return false;
        }
    }

    /// <summary>
    /// Ends the background process unless it is serving a connected PC or an open dashboard (`stop --if-idle`).
    /// Never starts one. Used when the start screen's own window is closed, so that closing it leaves nothing running.
    /// </summary>
    public static async Task StopIfIdleAsync()
    {
        try
        {
            if (await TryConnectAsync() is { } pipe) await RequestAsync(pipe, new PipeMsg { Op = "stop-idle" }, "stop", true, TextWriter.Null);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or System.Text.Json.JsonException)
        {
            // it went away by itself
        }
    }

    /// <summary>`agentprobe update` on a PC where no background process runs (a PC that is only ever shared, for one).</summary>
    private static async Task<int> UpdateWithoutDaemonAsync(bool checkOnly)
    {
        static string L(string english, string korean) => Util.Lang.P(english, korean);
        try
        {
            var latest = await Updater.LatestAsync(CancellationToken.None);
            if (!Updater.IsNewer(latest.Version, AppInfo.Version))
                return Say(L($"agentprobe {AppInfo.Version} is the newest version.", $"agentprobe {AppInfo.Version}이(가) 최신 버전입니다."));
            if (checkOnly)
            {
                return Say(L(
                    $"agentprobe {latest.Version} is available (this PC has {AppInfo.Version}). Install it with: agentprobe update",
                    $"agentprobe {latest.Version}이(가) 나왔습니다 (이 PC는 {AppInfo.Version}). 설치: agentprobe update") + (latest.PageUrl.Length > 0 ? "\n" + latest.PageUrl : ""));
            }

            Console.WriteLine(L($"downloading agentprobe {latest.Version}...", $"agentprobe {latest.Version} 내려받는 중..."));
            await Updater.InstallAsync(latest, AppInfo.ExePath, CancellationToken.None);
            Updater.CleanupOldAfterExit(); // this process still runs from the file that was moved aside
            Console.WriteLine(L(
                $"updated {AppInfo.ExePath} from {AppInfo.Version} to {latest.Version}. The next start uses it.",
                $"{AppInfo.ExePath}을(를) {AppInfo.Version}에서 {latest.Version}(으)로 업데이트했습니다. 다음 실행부터 새 버전입니다."));
            if (Mutex.TryOpenExisting($"Local\\{AppInfo.Name}-share{AppInfo.Instance}", out var sharing))
            {
                sharing.Dispose();
                Console.WriteLine(L(
                    "This PC is being shared right now, by the old version: that session goes on untouched. It uses the new version when sharing is started again.",
                    "이 PC는 지금 이전 버전으로 공유되고 있습니다. 그 세션은 그대로 이어지고, 공유를 다시 시작하면 새 버전을 씁니다."));
            }

            return 0;
        }
        catch (UpdateFailedException ex)
        {
            Console.Error.WriteLine(ex.Changed
                ? L($"The update failed: {ex.Message}", $"업데이트에 실패했습니다: {ex.Message}")
                : L($"The update failed and nothing was changed: {ex.Message}", $"업데이트에 실패했고 아무것도 바뀌지 않았습니다: {ex.Message}"));
            return 1;
        }
        catch (Exception ex) when (ex is HttpRequestException or InvalidDataException or System.Text.Json.JsonException or IOException or TaskCanceledException)
        {
            // Reading the release feed failed: the check itself, before anything was downloaded.
            Console.Error.WriteLine(L(
                $"Could not check for a new version: {(ex is TaskCanceledException ? "no answer in time" : ex.GetBaseException().Message)}",
                $"새 버전을 확인하지 못했습니다: {(ex is TaskCanceledException ? "제때 응답이 없었습니다" : ex.GetBaseException().Message)}"));
            return 1;
        }
    }

    /// <summary>
    /// Cancels what is asked of the background process on behalf of one call. The MCP server sets it for each call it
    /// handles; it flows into everything that call starts (the steps of `run` too). On the command line a call is a
    /// process, and ending the process does the same.
    /// </summary>
    public static readonly AsyncLocal<CancellationToken> CallCancelled = new();

    /// <summary>This process's stdin is the stream of something else (the MCP server's messages): no command may read a script from it.</summary>
    public static bool StdinTaken { get; set; }

    /// <exception cref="OperationCanceledException"><see cref="CallCancelled"/>: the connection is closed, which makes the background process cancel the command on the target.</exception>
    /// <param name="captureErrors">Where errors and warnings go when the output is captured (default: to <paramref name="capture"/>, mixed with it).</param>
    /// <param name="onSaved">Called for each file that came back and was saved.</param>
    /// <param name="start">Start the background process when there is none; otherwise 75 is returned then, without a word.</param>
    public static async Task<int> DaemonAsync(PipeMsg req, string tool, bool full, TextWriter? capture = null, bool quietOk = false, bool start = true, TextWriter? captureErrors = null, Action? onSaved = null)
    {
        var pipe = start ? await ConnectOrStartAsync() : await TryConnectAsync();
        if (pipe == null && !start) return 75;
        if (pipe == null)
        {
            return Fail(_otherRights
                ? Util.Lang.P(
                    "agentprobe's background process is running with different rights (started from an administrator terminal, or the other way round). Run `agentprobe stop` from that kind of terminal, then try again.",
                    "agentprobe의 백그라운드 프로세스가 다른 권한으로 실행 중입니다 (관리자 터미널에서 시작했거나 그 반대). 그쪽 종류의 터미널에서 `agentprobe stop`을 실행한 뒤 다시 시도하세요.")
                : Util.Lang.P(
                    "Could not start the agentprobe background process. Try `agentprobe daemon` to see why.",
                    "agentprobe 백그라운드 프로세스를 시작하지 못했습니다. `agentprobe daemon`을 실행해 이유를 확인하세요."));
        }
        return await RequestAsync(pipe, req, tool, full, capture, quietOk, captureErrors, onSaved);
    }

    private static async Task<int> RequestAsync(NamedPipeClientStream pipe, PipeMsg req, string tool, bool full, TextWriter? capture = null, bool quietOk = false, TextWriter? captureErrors = null, Action? onSaved = null)
    {
        await using var _ = pipe;
        var cancelled = CallCancelled.Value;
        cancelled.ThrowIfCancellationRequested();
        if (req is { Op: "run", By: null, Tool: "screenshot" or "click" or "drag" or "touch" or "scroll" }) req.By = Caller.Programs();
        if (Util.Lang.Korean && Util.Lang.Person) req.Lang = "ko";
        if (req.Op == "run" && (req.Target ?? "").Split(',').Any(part => Target.LocalSession.IsName(part.Trim())))
        {
            // Its programs run as they would from this terminal: this folder, these environment variables.
            req.Cwd = Environment.CurrentDirectory;
            req.Env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (System.Collections.DictionaryEntry variable in Environment.GetEnvironmentVariables()) req.Env[(string)variable.Key] = (string?)variable.Value ?? "";
        }
        var line = JsonSerializer.SerializeToUtf8Bytes(req, JsonCtx.Default.PipeMsg);
        await pipe.WriteAsync(line);
        pipe.WriteByte((byte)'\n');
        await pipe.FlushAsync();

        var several = req.Target is { } to && (to.Contains(',') || to.Contains('*') || to.Equals("all", StringComparison.OrdinalIgnoreCase));
        var limiter = new OutputLimiter(tool, full || capture != null, VisibleControls.Out, VisibleControls.Error, quietOk, several);
        var reader = new StreamReader(pipe, Encoding.UTF8);
        var code = 75;
        var gotExit = false;
        while (await reader.ReadLineAsync(cancelled) is { } l)
        {
            var ev = JsonSerializer.Deserialize(l, JsonCtx.Default.PipeMsg);
            if (ev == null) continue;
            switch (ev.Ev)
            {
                case "out":
                    if (capture != null) capture.Write(ev.Text);
                    else limiter.Write(ev.Text ?? "", false);
                    break;
                case "err":
                    if (capture != null) (captureErrors ?? capture).Write(ev.Text);
                    else limiter.Write(ev.Text ?? "", true);
                    break;
                case "saved":
                    onSaved?.Invoke();
                    if (capture != null) capture.Write($"saved: {ev.Text}\n");
                    else limiter.Write($"saved: {ev.Text}\n", false);
                    break;
                case "exit":
                    code = ev.Code;
                    gotExit = true;
                    break;
            }

            if (gotExit) break;
        }

        limiter.Finish(gotExit ? code : 1);
        if (!gotExit) Console.Error.WriteLine(Util.Lang.P("[agentprobe's background process closed the connection]", "[agentprobe 백그라운드 프로세스가 연결을 끊었습니다]"));
        return code;
    }

    private static async Task<NamedPipeClientStream?> TryConnectAsync(int timeoutMs = 250)
    {
        var pipe = new NamedPipeClientStream(".", AppInfo.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        try
        {
            await pipe.ConnectAsync(timeoutMs);
            return pipe;
        }
        catch (UnauthorizedAccessException)
        {
            // The background process exists but was started with different rights (an administrator terminal vs a normal one).
            _otherRights = true;
            await pipe.DisposeAsync();
            return null;
        }
        catch (Exception ex) when (ex is TimeoutException or IOException)
        {
            await pipe.DisposeAsync();
            return null;
        }
    }

    public static async Task<NamedPipeClientStream?> ConnectOrStartAsync()
    {
        if (await TryConnectAsync() is { } existing) return existing;

        // Not running yet: start it detached (own hidden console, no inherited handles) and wait for its pipe.
        try
        {
            Process.Start(new ProcessStartInfo(AppInfo.ExePath, "daemon") { UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden, WorkingDirectory = Daemon.HomeFolder })?.Dispose();
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return null;
        }

        for (var i = 0; i < 40; i++)
        {
            if (await TryConnectAsync(250) is { } p) return p;
        }

        return null;
    }

    // ---------------------------------------------------------------- help

    private static int Help(string[] args)
    {

        if (args.Length > 0)
        {
            if (HelpFor(args[0]) is { } text)
            {
                Console.WriteLine(text);
                return 0;
            }

            return Fail(UnknownCommandText(args[0]));
        }

        if (Util.Lang.Korean && Util.Lang.Person)
        {
            Console.Write($"""
                agentprobe {AppInfo.Version} - AI 에이전트가 같은 네트워크의 다른 Windows PC를 디버깅하고 테스트하게 합니다

                테스트할 PC    agentprobe.exe를 복사해 더블클릭하고 1을 누릅니다 (또는: agentprobe share). 한 번 승인합니다.
                개발 PC        아래 명령을 실행합니다. 에이전트도 같은 명령을 씁니다. 처음 한 번: agentprobe setup

                세션:
                  list [--all]       연결된 대상 PC (--all: 연결이 끊긴 PC와 그 마지막 명령도 표시)
                  dashboard          같은 내용을 실시간 웹 페이지로 엽니다. AI 에이전트에게 줄 문구도 출력합니다
                  home               시작 화면: 그 문구를 숫자 키나 클릭으로 복사하고, 명령도 입력할 수 있습니다
                  name <새 이름>     대상 PC에 짧은 이름을 붙입니다. 그 뒤로 -t에 그 이름을 씁니다
                  setup [--remove]   개발 PC 설정(한 번): 이 폴더를 PATH에 추가하고 방화벽 포트를 엽니다
                                     (관리자 권한을 한 번 묻습니다)
                  guide [주제]       AI 에이전트용 사용 안내 (영어). 짧은 핵심과, 필요할 때 읽는 주제들 (guide all: 전부)
                  mcp                MCP 서버(stdio)로 실행: claude mcp add agentprobe -- "<경로>\agentprobe.exe" mcp
                  stop [--if-idle]   이 PC의 백그라운드 프로세스 종료 (--if-idle: 연결된 PC, 실행 중인 다른 명령,
                                     최근 90초 안에 쓴 대시보드가 없을 때만)
                  update [--check]   이 PC의 agentprobe를 최신 릴리스로 교체하고(서명 확인) 백그라운드 프로세스를 다시 시작
                                     (--check: 확인만, --force: 명령이 실행 중이어도 진행)
                                     -t <이름> update: 연결된 PC를 이 PC와 같은 버전으로 (세션과 승인은 유지)
                  share              테스트할 PC에서: 이 PC를 개발 PC에 공유 (agentprobe help share)

                대상 지정:  -t <이름>  |  -t a,b  |  -t "LAB-*"  |  -t all  |  -t local (이 PC에 있는 앱: guide local)
                            연결된 대상이 하나면 -t를 생략할 수 있습니다. 여러 대상의 같은 결과는 묶어서 보여 줍니다.
                여러 단계:  run <파일|->       한 줄에 하나씩 적은 명령을 순서대로 실행하고 실패한 곳에서 멈춥니다.
                                               모두 성공하면 한 줄, 실패하면 그 단계와 대상 PC의 화면 상태를 보여 줍니다 (run --help)
                출력:       긴 출력은 앞뒤만 보여 주고 전체를 이 PC의 파일로 저장합니다. --full은 전부 출력합니다.
                            -o <경로>는 받아 온 파일(screenshot, dump, pull)을 저장할 위치입니다.
                            AGENTPROBE_TARGET 환경 변수는 -t를 생략했을 때 쓸 대상 PC입니다.

                아래 명령들의 설명과 출력은 에이전트가 읽는 글이라 영어입니다. 자세히: agentprobe help <명령>
                (위의 세션 명령도: agentprobe help share, agentprobe help stop, ...)

                {ToolRegistry.HelpList()}
                """.Replace("\r\n", "\n"));
            return 0;
        }

        Console.Write($"""
            agentprobe {AppInfo.Version} - let an AI agent debug and test another Windows PC on your network

            ON THE PC TO TEST      copy agentprobe.exe there, double-click it, press 1 (or: agentprobe share). Approve once.
            ON THE DEVELOPER PC    run the commands below; the agent does the same. First time: agentprobe setup

            Session:
              list [--all]       connected targets (--all: also ones that went offline, with their last command)
              dashboard          the same as a live web page, for people; also prints what to give an AI agent
                                 (an instructions line, the MCP command)
              home               the start screen for people: those texts with keys/clicks to copy them, and a
                                 command line (also behind "Use as developer PC" when agentprobe starts without arguments)
              name <new-name>    give a target a short name; -t accepts that name from then on
              setup [--remove]   one-time setup of the developer PC: adds this folder to your PATH and opens the
                                 firewall port (asks for admin once). Until then, call the exe by its full path.
              guide [topic]      how an AI agent should use this tool: the short core, and topics to read when
                                 needed (guide ui, guide exec, ...; guide all is everything)
              mcp                run as an MCP server (stdio), for agents that are set up through MCP:
                                 claude mcp add agentprobe -- "<path>\agentprobe.exe" mcp
              stop [--if-idle]   stop the background process on this PC (--if-idle: only when no PC is connected, no
                                 other command is in progress and the dashboard was not used in the last 90 s;
                                 closing the start screen's own window does the same)
              update [--check]   replace this PC's agentprobe with the newest release (signature verified) and restart
                                 its background process; --check only says whether there is one; --force also while
                                 commands are running. With -t <name>: bring a connected PC to this PC's version;
                                 its session, approval and workspace carry over.
              share              on the PC to test: share it with a developer PC (agentprobe help share)

            Targets:  -t <name>  |  -t a,b  |  -t "LAB-*"  |  -t all  |  -t local (an app on this PC itself: guide local)
                      With one connected target, -t can be omitted. Several targets: identical results are grouped.
            Steps:    run <file|->       several commands in one go, one per line, until one fails: one line when all
                                         went well, the failed step with what the target shows when not (run --help)
            Output:   long output is cut to head+tail and saved to a local file; --full prints everything.
                      -o <path> chooses where files sent back (screenshot, dump, pull) are saved.
                      The environment variable AGENTPROBE_TARGET names the target for commands without -t.

            {ToolRegistry.HelpList()}
            Details: agentprobe help <command>   (the session commands above too: help share, help stop, ...)

            """.Replace("\r\n", "\n"));
        return 0;
    }

    /// <summary>
    /// The guide is one file, cut into a core and topics by marker lines (<c>&lt;!-- topic: name | what it covers --&gt;</c>).
    /// An agent reads the core once and it stays in its context for the whole session: so the core is short, and
    /// what is needed only now and then is a topic, read when it is needed.
    /// No topic: the core and the list of topics. A topic's name: that part. "all": everything.
    /// </summary>
    public static string Guide(string? topic, out bool known)
    {
        known = true;
        using var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("agent-guide.md");
        if (s == null) return "guide not embedded in this build\n";
        var text = new StreamReader(s, Encoding.UTF8).ReadToEnd().Replace("\r\n", "\n");

        var core = new StringBuilder();
        var topics = new List<(string name, string summary, StringBuilder body)>();
        foreach (var line in text.Split('\n'))
        {
            if (line.StartsWith("<!-- topic:", StringComparison.Ordinal) && line.TrimEnd().EndsWith("-->", StringComparison.Ordinal))
            {
                var parts = line.Trim()[11..^3].Split('|', 2);
                topics.Add((parts[0].Trim().ToLowerInvariant(), parts.Length > 1 ? parts[1].Trim() : "", new StringBuilder()));
                continue;
            }

            (topics.Count > 0 ? topics[^1].body : core).Append(line).Append('\n');
        }

        var list = new StringBuilder();
        foreach (var (name, summary, _) in topics) list.Append("  guide ").Append(name.PadRight(11)).Append(summary).Append('\n');
        topic = topic?.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(topic))
        {
            return topics.Count == 0 ? core.ToString()
                : core.ToString().TrimEnd() + "\n\n## More, read when you need it\n\n`agentprobe guide <topic>` (`guide all` is everything at once):\n\n```\n" + list + "```\n";
        }

        if (topic == "all") return core.ToString().TrimEnd() + "\n\n" + string.Join("\n", topics.Select(t => t.body.ToString().Trim() + "\n"));
        foreach (var (name, _, body) in topics)
        {
            if (name == topic) return body.ToString().Trim() + "\n";
        }

        known = false;
        return $"guide: no topic '{topic}'. Topics:\n{list}  guide all      everything\n";
    }

    /// <summary>
    /// A path on this PC in full, or null with the reason. An empty word (a shell variable that was not set) or
    /// characters no path has are an answer to give, not an exception to show.
    /// </summary>
    internal static string? FullLocalPath(string text, out string why)
    {
        why = "";
        if (string.IsNullOrWhiteSpace(text))
        {
            why = "the local path is empty (a variable that is not set in the command line?).";
            return null;
        }

        try
        {
            return Path.GetFullPath(text);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            why = $"'{text}' is not a path on this PC ({ex.Message.TrimEnd('.')}).";
            return null;
        }
    }

    private static int Fail(string message)
    {
        Console.Error.WriteLine(message);
        return 2;
    }

    private static int Say(string message)
    {
        Console.WriteLine(message);
        return 0;
    }
}

/// <summary>
/// Runs a tool on this PC in this process (<c>-t local</c> without a session, see <see cref="Target.LocalSession.Takes"/>):
/// same diagnostics for the developer machine, and one side of `compare`.
/// </summary>
internal static class LocalRunner
{
    private static readonly Lazy<TargetRuntime> Runtime = new(() => new TargetRuntime(null, Environment.CurrentDirectory) { OneCommand = true });

    /// <param name="onSaved">Called for each file the tool gave back and that was saved.</param>
    /// <exception cref="OperationCanceledException"><see cref="Cli.CallCancelled"/>: nobody waits for the answer.</exception>
    public static async Task<int> RunAsync(Tool tool, string[] args, TextWriter output, TextWriter error, string? outPath, Action? onSaved = null, string[]? by = null)
    {
        var cancelled = Cli.CallCancelled.Value;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancelled);
        ConsoleCancelEventHandler onStop = (_, e) =>
        {
            e.Cancel = !cts.IsCancellationRequested; // a second one ends a command that does not listen to the first
            cts.Cancel();
        };
        Console.CancelKeyPress += onStop;

        var ctx = new ToolContext
        {
            Out = output,
            Err = error,
            Ct = cts.Token,
            Runtime = Runtime.Value,
            By = by ?? (tool.Name is "screenshot" or "click" or "drag" or "touch" or "scroll" ? Caller.Programs() : []),
            SendFile = (name, path, zip, delete) =>
            {
                // Where it lands is the same as for a file that comes from another PC (Daemon's Download): in a folder
                // that exists, or a path that ends in a slash, under its own name; else the path is the copy.
                var wanted = string.IsNullOrEmpty(outPath) ? "." : outPath;
                var dest = Path.GetFullPath(wanted);
                if (Directory.Exists(dest) || wanted[^1] is '\\' or '/') dest = Path.Combine(dest, name);
                try
                {
                    if (zip)
                    {
                        Directory.CreateDirectory(dest);
                        System.IO.Compression.ZipFile.ExtractToDirectory(path, dest, true);
                    }
                    else if (!string.Equals(Path.GetFullPath(path), dest, StringComparison.OrdinalIgnoreCase))
                    {
                        Directory.CreateDirectory(Path.GetDirectoryName(dest) ?? dest);
                        File.Copy(path, dest, true);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // What was made for this (a dump took its time) is not thrown away, nor left behind without a word.
                    throw new Util.UsageException($"could not write {dest}: {ex.Message}" + (delete && !zip ? $" The file is kept as {path}." : ""));
                }
                finally
                {
                    if (delete && zip) File.Delete(path);
                }

                if (delete && !zip) File.Delete(path);
                onSaved?.Invoke();
                output.WriteLine($"saved: {dest}");
                return Task.CompletedTask;
            },
        };

        try
        {
            var code = await tool.Run(ctx, args);
            cancelled.ThrowIfCancellationRequested();
            return code;
        }
        catch (OperationCanceledException) when (!cancelled.IsCancellationRequested)
        {
            return 130;
        }
        catch (Util.UsageException ex)
        {
            return Write(error, $"{tool.Name}: {ex.Message}");
        }
        catch (System.Text.RegularExpressions.RegexMatchTimeoutException ex)
        {
            return Write(error, $"{tool.Name}: {Util.Patterns.Unfinished(ex)}");
        }
        finally
        {
            Console.CancelKeyPress -= onStop;
        }
    }

    private static int Write(TextWriter w, string message)
    {
        w.WriteLine(message);
        return 2;
    }
}

/// <summary>
/// One-time setup of the developer PC: put this exe's folder on the user's PATH (so an agent can simply type
/// <c>agentprobe</c>) and open the firewall port targets dial in to. <c>setup --remove</c> undoes both.
/// </summary>
internal static partial class Setup
{
    private const string RuleName = "agentprobe";

    public static int Run(string[] args)
    {
        var remove = args.Contains("--remove");
        if (args.Contains("--firewall-only")) return Firewall(remove); // the elevated child started below

        var code = 0;
        if (!args.Contains("--no-path")) Console.WriteLine(UserPath.Update(Path.GetDirectoryName(AppInfo.ExePath)!, remove));
        if (args.Contains("--path-only")) return 0;

        if (Environment.IsPrivilegedProcess)
        {
            code = Firewall(remove);
        }
        else
        {
            Console.WriteLine(remove
                ? Util.Lang.P("Removing the firewall rule (asking for administrator rights)...", "방화벽 규칙을 지웁니다 (관리자 권한을 묻습니다)...")
                : Util.Lang.P($"Opening TCP/UDP {AppInfo.Port} for incoming target PCs (asking for administrator rights)...", $"연결해 오는 대상 PC를 위해 TCP/UDP {AppInfo.Port} 포트를 엽니다 (관리자 권한을 묻습니다)..."));
            try
            {
                using var p = Process.Start(new ProcessStartInfo(AppInfo.ExePath, "setup --firewall-only" + (remove ? " --remove" : "")) { UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden });
                p?.WaitForExit();
                code = p?.ExitCode ?? 1;
            }
            catch (System.ComponentModel.Win32Exception)
            {
                code = 1; // UAC declined
            }
        }

        if (code != 0 && remove)
        {
            Console.Error.WriteLine(Util.Lang.P(
                "The firewall rule was NOT removed (administrator rights were declined, or Windows did not delete it): if it was there, the port stays open. Run `agentprobe setup --remove` again to remove it.",
                "방화벽 규칙을 지우지 못했습니다 (관리자 권한을 거절했거나 Windows가 지우지 않았습니다). 규칙이 있었다면 포트는 계속 열려 있습니다. 지우려면 `agentprobe setup --remove`를 다시 실행하세요."));
            return 1;
        }

        if (code != 0)
        {
            Console.Error.WriteLine(Util.Lang.P(
                "Firewall not changed (administrator rights were declined, or Windows refused the rule). Targets on the same network may not find this PC;\n" +
                "they can still connect when started as: agentprobe share <address-of-this-pc>, if the port is reachable.",
                "방화벽을 바꾸지 못했습니다 (관리자 권한을 거절했거나 Windows가 규칙을 받지 않았습니다). 같은 네트워크의 대상 PC가 이 PC를 찾지 못할 수 있습니다.\n" +
                "포트에 닿을 수 있다면 대상 PC에서 agentprobe share <이 PC의 주소> 로 시작해 연결할 수 있습니다."));
            return 1;
        }

        Console.WriteLine(remove
            ? Util.Lang.P("Firewall rule removed.", "방화벽 규칙을 지웠습니다.")
            : Util.Lang.P("Firewall rule added. Now run agentprobe.exe on the PC you want to test; it will find this PC by itself.", "방화벽 규칙을 추가했습니다. 이제 테스트할 PC에서 agentprobe.exe를 실행하면 이 PC를 스스로 찾습니다."));
        return 0;
    }

    /// <summary>
    /// Is the rule that <c>setup</c> adds there, for the port this agentprobe listens on? Read from where Windows
    /// keeps its firewall rules, which needs no rights. True when that cannot be read: a setup that may well be
    /// done is not offered again.
    /// </summary>
    public static bool FirewallOpen()
    {
        try
        {
            using var rules = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules");
            if (rules == null) return true;
            return rules.GetValueNames().Select(n => rules.GetValue(n) as string ?? "").Any(v =>
                v.Contains($"|Name={RuleName}|", StringComparison.OrdinalIgnoreCase) && v.Contains("|Active=TRUE|", StringComparison.OrdinalIgnoreCase) &&
                v.Contains("|Dir=In|", StringComparison.OrdinalIgnoreCase) && v.Contains($"|LPort={AppInfo.Port}|", StringComparison.OrdinalIgnoreCase));
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            return true;
        }
    }

    private static int Firewall(bool remove)
    {
        Netsh($"advfirewall firewall delete rule name=\"{RuleName}\"");
        if (remove) return Netsh($"advfirewall firewall show rule name=\"{RuleName}\"") ? 1 : 0; // it answers with a failure when there is none
        var ok = Netsh($"advfirewall firewall add rule name=\"{RuleName}\" dir=in action=allow protocol=TCP localport={AppInfo.Port} profile=any") &
                 Netsh($"advfirewall firewall add rule name=\"{RuleName}\" dir=in action=allow protocol=UDP localport={AppInfo.Port} profile=any");
        return ok ? 0 : 1;
    }

    private static bool Netsh(string arguments)
    {
        using var p = Process.Start(new ProcessStartInfo(AppInfo.WindowsProgram("netsh.exe"), arguments) { UseShellExecute = false, CreateNoWindow = true });
        p!.WaitForExit();
        return p.ExitCode == 0;
    }
}

/// <summary>The current user's PATH (HKCU\Environment). Edited entry by entry; everything else is left exactly as it was.</summary>
internal static partial class UserPath
{
    private static string Normalize(string dir) => Environment.ExpandEnvironmentVariables(dir).Trim().Trim('"').TrimEnd('\\');

    /// <summary>True when <paramref name="dir"/> is on the user or machine PATH as stored in the registry (not this process's copy).</summary>
    public static bool Contains(string dir)
    {
        var wanted = Normalize(dir);
        foreach (var scope in new[] { EnvironmentVariableTarget.User, EnvironmentVariableTarget.Machine })
        {
            var value = Environment.GetEnvironmentVariable("PATH", scope) ?? "";
            if (value.Split(';', StringSplitOptions.RemoveEmptyEntries).Any(e => Normalize(e).Equals(wanted, StringComparison.OrdinalIgnoreCase))) return true;
        }

        return false;
    }

    public static string Update(string dir, bool remove)
    {
        using var key = Microsoft.Win32.Registry.CurrentUser.CreateSubKey("Environment");
        var kind = key.GetValue("Path") != null ? key.GetValueKind("Path") : Microsoft.Win32.RegistryValueKind.ExpandString;
        var current = key.GetValue("Path", "", Microsoft.Win32.RegistryValueOptions.DoNotExpandEnvironmentNames) as string ?? "";
        // Keep every existing entry byte for byte (empty ones included), so adding and later removing restores the exact value.
        var entries = current.Length == 0 ? [] : current.Split(';').ToList();
        var wanted = Normalize(dir);
        var index = entries.FindIndex(e => e.Length > 0 && Normalize(e).Equals(wanted, StringComparison.OrdinalIgnoreCase));

        if (remove)
        {
            if (index < 0) return Util.Lang.P("PATH: this folder was not on your PATH; nothing to remove.", "PATH: 이 폴더는 PATH에 없습니다. 지울 것이 없습니다.");
            entries.RemoveAt(index);
        }
        else
        {
            if (index >= 0 || Contains(dir)) return Util.Lang.P($"PATH: {wanted} is already on your PATH.", $"PATH: {wanted} 폴더는 이미 PATH에 있습니다.");
            if (entries.Count > 0 && entries[^1].Length == 0) entries.Insert(entries.Count - 1, wanted); // value ended with ';'
            else entries.Add(wanted);
        }

        key.SetValue("Path", string.Join(';', entries), kind);
        Broadcast();
        return remove
            ? Util.Lang.P($"PATH: removed {wanted} from your user PATH.", $"PATH: 사용자 PATH에서 {wanted} 폴더를 뺐습니다.")
            : Util.Lang.P($"PATH: added {wanted} to your user PATH. Open a NEW terminal (and restart your agent) so `agentprobe` is found.\n" +
                     "      Keep the exe in this folder, or run setup again after moving it.",
                $"PATH: 사용자 PATH에 {wanted} 폴더를 추가했습니다. `agentprobe`를 찾으려면 터미널을 새로 열고 에이전트도 다시 시작하세요.\n" +
                "      exe는 이 폴더에 두고, 옮기면 setup을 다시 실행하세요.");
    }

    /// <summary>Tells running programs (Explorer, new terminals) that environment variables changed.</summary>
    private static unsafe void Broadcast()
    {
        fixed (char* name = "Environment") SendMessageTimeoutW(0xFFFF, 0x001A, 0, (nint)name, 0x0002, 2000, out _);
    }

    [System.Runtime.InteropServices.LibraryImport("user32.dll")]
    private static partial nint SendMessageTimeoutW(nint hwnd, uint msg, nint wParam, nint lParam, uint flags, uint timeout, out nint result);
}
