using System.Diagnostics;
using System.Text;
using AgentProbe.Target;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>Builds and runs shell commands so their output comes back as clean UTF-8 text with a real exit code.</summary>
internal static class Shell
{
    // UTF-8 output, no progress bars, and the exit code of the last native command instead of a flat 0/1.
    private const string PsPrelude =
        "$ProgressPreference='SilentlyContinue';[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding $false;$OutputEncoding=[Console]::OutputEncoding\n";

    private const string PsSuffix = "\nif (-not $?) { if ($LASTEXITCODE) { exit $LASTEXITCODE } else { exit 1 } }";

    /// <param name="fileArgs">
    /// Not null when <paramref name="command"/> is a whole script file (<c>exec -f</c>): it is then saved and run as a
    /// file with these arguments, so its <c>param(...)</c> block, <c>$PSScriptRoot</c> and line numbers are its own.
    /// </param>
    /// <param name="onTempFile">Told about a script file this call wrote into the workspace, to be deleted when the command has ended.</param>
    public static ProcessStartInfo Build(string shell, string command, string cwd, TargetRuntime runtime, IReadOnlyList<string>? fileArgs = null, Action<string>? onTempFile = null)
    {
        // Before anything is written: a shell that does not exist must not leave a script file in the workspace.
        if (shell.ToLowerInvariant() is not ("cmd" or "powershell" or "ps" or "pwsh" or "ps32" or "powershell32"))
            throw new ArgumentException($"Unknown shell '{shell}'. Use powershell, pwsh, ps32 or cmd.");

        // cmd.exe stops reading at the first line break of a command line: the rest was not run, and nothing said so.
        if (fileArgs == null && shell.Equals("cmd", StringComparison.OrdinalIgnoreCase))
        {
            command = command.Trim('\r', '\n');
            if (command.Contains('\n'))
                throw new ArgumentException("cmd runs only the first line of a command. Send several lines as a script: `--shell cmd -f <file>`, or `-f -` with the text on stdin (a batch file: `@echo off` first, and %%i for %i), or join them with &. Nothing was run.");
        }

        if (fileArgs != null)
        {
            var cmd = shell.Equals("cmd", StringComparison.OrdinalIgnoreCase);
            var file = Path.Combine(runtime.ScriptDir, $"script-{Guid.NewGuid():N}.{(cmd ? "cmd" : "ps1")}");
            onTempFile?.Invoke(file);

            // A PowerShell script ends with the same exit-code rule an inline command gets, so a script whose last
            // step failed does not come back as 0 (it follows the script's own text: the param block stays first and
            // its line numbers stay its own). cmd reads a batch file in the console's OEM code page. A letter that is
            // not in it would become another one (a ? among them, which is a wildcard: `del` then takes other files),
            // so a script with one is UTF-8, and its console is switched to that before it is read.
            var oem = LineDecoder.OemEncoding;
            var utf8 = cmd && oem.GetString(oem.GetBytes(command)) != command;
            if (cmd) File.WriteAllText(file, command, utf8 ? new UTF8Encoding(false) : oem);
            else File.WriteAllText(file, WithExitRule(command), new UTF8Encoding(true));
            command = cmd
                ? (utf8 ? "chcp 65001>nul & " : "") + "\"" + file + "\"" + string.Concat(fileArgs.Select(x => " \"" + x.Replace("\"", "\"\"") + "\""))
                : "& " + PsLiteral(file) + string.Concat(fileArgs.Select(x => " " + PsArgument(x)));
        }

        var psi = new ProcessStartInfo
        {
            WorkingDirectory = cwd,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };

        switch (shell.ToLowerInvariant())
        {
            case "cmd":
                psi.FileName = Environment.GetEnvironmentVariable("ComSpec") ?? AppInfo.WindowsProgram("cmd.exe");
                psi.Arguments = "/d /s /c \"" + command + "\"";
                break;
            case "powershell" or "ps" or "pwsh" or "ps32" or "powershell32":
                // ps32 = the 32-bit Windows PowerShell: sees SysWOW64 and the WOW6432Node registry like a 32-bit app does.
                psi.FileName = shell.ToLowerInvariant() switch
                {
                    "pwsh" => OnPath("pwsh.exe") ?? throw new ArgumentException("pwsh.exe (PowerShell 7) is in no folder of the target's PATH: it is not installed there. --shell powershell is the one of Windows."),
                    "ps32" or "powershell32" => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SysWOW64", "WindowsPowerShell", "v1.0", "powershell.exe"),
                    _ => AppInfo.WindowsProgram("powershell.exe"),
                };
                var script = PsPrelude + command + PsSuffix;
                const string common = "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text ";
                if (script.Length < 6000)
                {
                    psi.Arguments = common + "-EncodedCommand " + Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
                }
                else
                {
                    // Too long for a command line: run it from a script file in the session workspace.
                    var file = Path.Combine(runtime.ScriptDir, $"script-{Guid.NewGuid():N}.ps1");
                    onTempFile?.Invoke(file);
                    File.WriteAllText(file, script, new UTF8Encoding(true));
                    psi.Arguments = common + "-File \"" + file + "\"";
                }

                break;
            default:
                throw new ArgumentException($"Unknown shell '{shell}'. Use powershell, pwsh, ps32 or cmd.");
        }

        runtime.UseCallerEnvironment(psi);
        return psi;
    }

    /// <summary>
    /// A program by the folders of PATH. By its bare name Windows looks beside agentprobe's own exe first, which
    /// often lies in a downloads folder, where anything can have that name.
    /// </summary>
    private static string? OnPath(string file) => (Environment.GetEnvironmentVariable("PATH") ?? "")
        .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(folder => folder.Trim('"'))
        .Where(Path.IsPathFullyQualified).Select(folder => Path.Combine(folder, file)).FirstOrDefault(File.Exists);

    /// <summary>
    /// A script file with the exit-code rule added: after its last line, or, in a script that is made of begin,
    /// process and end blocks, inside the block that runs last, in front of its closing brace (a statement after such
    /// blocks is a parse error, and the script would not run at all). Without a block to put it in (dynamicparam
    /// only), the script stays as it is: its own `exit` still decides.
    /// </summary>
    internal static string WithExitRule(string script)
    {
        var (blocks, runsLast) = NamedBlocks(script);
        if (!blocks) return script.TrimEnd() + "\n" + PsSuffix + "\n";
        return runsLast is { } brace ? script[..brace] + ";" + PsSuffix.Trim() + " " + script[brace..] : script;
    }

    /// <summary>
    /// Whether a PowerShell script is made of named blocks (begin, process, end, dynamicparam, clean) at its top level,
    /// and the offset of the brace that closes the one that runs last when the script is run without pipeline input:
    /// end, else process, else begin. It is read with only as much of PowerShell's syntax as tells code from strings
    /// and comments. Where that does not come out even (a brace left open, code after the last block), the answer is
    /// "no blocks", which is what every script was taken for before.
    /// </summary>
    internal static (bool blocks, int? runsLast) NamedBlocks(string script)
    {
        var closes = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var i = 0;
        var loose = false;
        if (!SkipCode(script, ref i, false, closes, ref loose) || closes.Count == 0 || loose) return (false, null);
        foreach (var name in new[] { "end", "process", "begin" })
        {
            if (closes.TryGetValue(name, out var at)) return (true, at);
        }

        return (true, null);
    }

    private static readonly string[] BlockNames = ["begin", "process", "end", "dynamicparam", "clean"];

    /// <summary>
    /// Goes over PowerShell code to its end, or (<paramref name="inner"/>) to the parenthesis that closes a $( ) inside
    /// a string. False when it does not come out even.
    /// </summary>
    /// <param name="closes">Gets each top-level named block with the offset of its closing brace.</param>
    /// <param name="loose">Set when code follows the last named block at the top level: then they are not the script's own blocks.</param>
    private static bool SkipCode(string s, ref int i, bool inner, Dictionary<string, int> closes, ref bool loose)
    {
        var depth = 0;        // of { and ( together
        string? block = null; // the named block that is open
        var start = true;     // a statement can start here: nothing came yet, or a line break, a ; or a closing bracket came last
        while (i < s.Length)
        {
            var c = s[i];
            if (c is '\n' or ';')
            {
                start = true;
                i++;
                continue;
            }

            if (char.IsWhiteSpace(c))
            {
                i++;
                continue;
            }

            if (c == '<' && i + 1 < s.Length && s[i + 1] == '#')
            {
                var end = s.IndexOf("#>", i + 2, StringComparison.Ordinal);
                if (end < 0) return false;
                i = end + 2;
                continue;
            }

            // A # inside a word (a#b) is part of the word.
            if (c == '#' && (i == 0 || char.IsWhiteSpace(s[i - 1]) || ";{}(),|".Contains(s[i - 1])))
            {
                var end = s.IndexOf('\n', i);
                i = end < 0 ? s.Length : end;
                continue;
            }

            if (inner && c == ')' && depth == 0)
            {
                i++;
                return true;
            }

            var top = !inner && depth == 0;
            if (top && start && char.IsAsciiLetter(c))
            {
                var end = i;
                while (end < s.Length && (char.IsAsciiLetterOrDigit(s[end]) || s[end] is '_' or '-' or '.' or ':' or '\\')) end++;
                var brace = end;
                while (brace < s.Length && char.IsWhiteSpace(s[brace])) brace++;
                if (brace < s.Length && s[brace] == '{' && BlockNames.Contains(s[i..end], StringComparer.OrdinalIgnoreCase))
                {
                    block = s[i..end];
                    depth = 1;
                    i = brace + 1;
                    continue;
                }
            }

            if (top) loose = true;
            start = false;
            switch (c)
            {
                case '`':
                    i += 2; // the character after it is taken as it is
                    continue;
                case '@' when i + 1 < s.Length && s[i + 1] is '\'' or '"':
                {
                    // A here-string ends at a line that begins with its closing mark, whatever is in between.
                    var end = s.IndexOf("\n" + s[i + 1] + "@", i + 2, StringComparison.Ordinal);
                    if (end < 0) return false;
                    i = end + 3;
                    continue;
                }

                case '\'':
                    for (i++; ; i++)
                    {
                        if (i >= s.Length) return false;
                        if (s[i] != '\'') continue;
                        if (i + 1 < s.Length && s[i + 1] == '\'') i++; // '' is a quote inside the string
                        else break;
                    }

                    i++;
                    continue;
                case '"':
                    for (i++; ; i++)
                    {
                        if (i >= s.Length) return false;
                        if (s[i] == '`' || (s[i] == '"' && i + 1 < s.Length && s[i + 1] == '"'))
                        {
                            i++;
                        }
                        else if (s[i] == '$' && i + 1 < s.Length && s[i + 1] == '(')
                        {
                            // $( ) holds code again, with strings and braces of its own.
                            i += 2;
                            var ignored = false;
                            if (!SkipCode(s, ref i, true, closes, ref ignored)) return false;
                            i--;
                        }
                        else if (s[i] == '"')
                        {
                            break;
                        }
                    }

                    i++;
                    continue;
                case '{' or '(':
                    depth++;
                    break;
                case '}' or ')':
                    if (--depth < 0) return false;
                    start = true;
                    if (depth == 0 && block != null && !inner)
                    {
                        closes[block] = i;
                        block = null;
                        loose = false;
                    }

                    break;
                case ']':
                    start = true; // an attribute in front of param or of a block
                    break;
            }

            i++;
        }

        return !inner && depth == 0;
    }

    /// <summary>
    /// How many items the last statement of a PowerShell script takes with <c>Select-Object -First N</c> (or
    /// <c>select -f N</c>), or null when it does not end in such a pipeline (or N is not a plain number). Select-Object
    /// stops the program in front of it once it has N items, and PowerShell then reports -1 as that program's exit
    /// code: it was ended, it did not fail.
    /// </summary>
    internal static int? SelectFirstAtEnd(string script)
    {
        var lines = script.Replace("\r\n", "\n").Split('\n').Select(l => l.TrimEnd()).ToList();
        var i = lines.Count - 1;
        while (i >= 0 && (lines[i].Length == 0 || lines[i].TrimStart().StartsWith('#'))) i--;
        if (i < 0) return null;
        var statement = lines[i];
        while (i > 0 && (lines[i - 1].EndsWith('|') || lines[i - 1].EndsWith('`') || statement.TrimStart().StartsWith('|'))) statement = lines[--i] + " " + statement; // a pipeline over several lines
        var m = System.Text.RegularExpressions.Regex.Match(statement, @"\|\s*(select-object|select)\b[^|;]*?\s-f(i(r(st?)?)?)?(\s+|:)(\d+)\b[^|;]*(\|[^;]*)?$", System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);
        return m.Success && int.TryParse(m.Groups[6].Value, out var n) && n > 0 ? n : null;
    }

    /// <summary>
    /// One argument for a script, as PowerShell source: parameter names (-Port), numbers and $true/$false/$null go in
    /// as they are, everything else as a literal string, so spaces and quotes in a value cannot change the command.
    /// </summary>
    private static string PsArgument(string value)
    {
        const System.Text.RegularExpressions.RegexOptions options = System.Text.RegularExpressions.RegexOptions.IgnoreCase;
        const string literal = @"(-?\d+(\.\d+)?|\$(true|false|null))"; // \A..\z: "$" would also match before a trailing newline

        // -Name:value and -Switch:$false: the name as it is, the value by the same rule.
        var named = System.Text.RegularExpressions.Regex.Match(value, @"\A(-[A-Za-z_][\w-]*:)(.+)\z", options | System.Text.RegularExpressions.RegexOptions.Singleline);
        if (named.Success) return named.Groups[1].Value + PsArgument(named.Groups[2].Value);
        return System.Text.RegularExpressions.Regex.IsMatch(value, @"\A(-[A-Za-z_][\w-]*:?|" + literal + @")\z", options)
            ? value
            : PsLiteral(value);
    }

    /// <summary>A text as a literal PowerShell string. PowerShell takes the typographic single quotes for ' as well, so each of them is doubled.</summary>
    public static string PsLiteral(string value) => "'" + PsEscape(value) + "'";

    /// <summary>A text for the inside of a single-quoted PowerShell string.</summary>
    public static string PsEscape(string value) => System.Text.RegularExpressions.Regex.Replace(value, "['\u2018\u2019\u201A\u201B]", "$0$0");

    /// <summary>Runs to completion, streaming decoded lines. Returns the exit code, or 124 on timeout, 130 when cancelled.</summary>
    /// <param name="onNote">Gets what this method itself has to say (output that was not taken); without it that goes to the error text.</param>
    public static async Task<int> RunAsync(ProcessStartInfo psi, Action<string, bool> onText, TimeSpan? timeout, CancellationToken ct, Action<Process>? onStarted = null, Action<string>? onNote = null)
    {
        using var p = new Process { StartInfo = psi };
        p.Start();
        using var group = new Native.ProcessGroup(p);
        var startedAt = DateTime.UtcNow.AddSeconds(-2).ToFileTimeUtc(); // what it starts is younger than this
        onStarted?.Invoke(p);
        p.StandardInput.Close(); // anything that prompts fails fast instead of hanging forever

        // Once the command has ended and its own output is in, nothing more is passed on: a program it started
        // and left running holds the same pipes and may write for as long as it lives.
        var closed = 0;
        var forward = onText;
        onText = (text, isError) =>
        {
            if (Volatile.Read(ref closed) == 0) forward(text, isError);
        };
        var (outLines, errLines) = (new LineDecoder(), new LineDecoder());
        var outTask = PumpAsync(p.StandardOutput.BaseStream, s => onText(s, false), outLines);
        var errTask = PumpAsync(p.StandardError.BaseStream, s => onText(s, true), errLines);

        // The pipes stay open: nothing more is taken, but a last line without a line break has come and is the command's.
        void StopListening()
        {
            Volatile.Write(ref closed, 1);
            foreach (var (lines, isError) in new[] { (outLines, false), (errLines, true) })
                if (lines.Flush() is { Length: > 0 } rest) forward(rest + "\n", isError);
        }

        using var timeoutCts = new CancellationTokenSource();
        if (timeout is { } t) timeoutCts.CancelAfter(t);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token);
        try
        {
            await p.WaitForExitAsync(linked.Token);

            // What the command itself wrote is in the pipes by now. When it left a program running (an app a
            // script launched), that program keeps the pipes open: its output is taken for a moment longer, so
            // that the command's last lines are not cut, and then no more. Without such a program the pipes
            // close by themselves.
            var pumps = Task.WhenAll(outTask, errTask);
            var left = LeftRunning(p.Id, startedAt);
            if (await Task.WhenAny(pumps, Task.Delay(left.Count > 0 ? 1000 : 3000)) != pumps)
            {
                StopListening();
                var who = left.Count > 0
                    ? $"{string.Join(", ", left.Take(4))}{(left.Count > 4 ? $" and {left.Count - 4} more" : "")}, which it started, is still running and writes"
                    : "something it started (not one of its direct child processes) is still running and holds";
                var note = $"[the command ended, but {who} to the same output: that is not shown from here on. Start an app with `start --exe` to keep its output apart.]\n";
                if (onNote != null) onNote(note);
                else forward(note, true);
            }

            return p.ExitCode;
        }
        catch (OperationCanceledException)
        {
            var alive = group.Kill();
            var ended = Task.WhenAll(outTask, errTask);
            if (await Task.WhenAny(ended, Task.Delay(1500)) != ended) StopListening();
            var except = alive.Count > 0 ? $", except {string.Join(", ", alive.Take(6))}{(alive.Count > 6 ? $" and {alive.Count - 6} more" : "")}, which could NOT be ended" : "";
            if (ct.IsCancellationRequested)
            {
                forward($"[cancelled{(alive.Count > 0 ? "; process tree killed" + except : "")}]\n", true);
                return 130;
            }

            forward($"[timed out after {Format.Duration(timeout!.Value)}; process tree killed{except}]\n", true);
            return 124;
        }
        catch (TimeoutException)
        {
            // A grandchild still holds the pipes open; the exit code is already known.
            Volatile.Write(ref closed, 1);
            return p.ExitCode;
        }
    }

    /// <summary>"name.exe(pid)" of the processes that a process which has just ended started and left running (the console host is not one).</summary>
    internal static List<string> LeftRunning(int parentPid, long startedAfter)
    {
        try
        {
            // Younger than the command: a pid is reused, and an older process with that parent pid is nobody's child here.
            return Native.ProcessSnapshot.Take().Where(c => c.ParentPid == parentPid && c.CreateTime >= startedAfter && !c.Name.Equals("conhost.exe", StringComparison.OrdinalIgnoreCase))
                .Select(c => $"{c.Name}({c.Pid})").ToList();
        }
        catch (InvalidOperationException)
        {
            return [];
        }
    }

    /// <summary>Removes the script files a command was run from: the workspace is the agent's, not a pile of these.</summary>
    public static void DeleteScripts(IReadOnlyList<string>? files)
    {
        foreach (var file in files ?? [])
        {
            // The shell has ended, yet the file can be held for a moment more: a virus scanner reads a script that
            // has just run. Tried again for half a second before it is left to go with the workspace at the end.
            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    File.Delete(file);
                    break;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    if (attempt == 5) break;
                    Thread.Sleep(100);
                }
            }
        }
    }

    public static void KillTree(Process p)
    {
        try
        {
            if (!p.HasExited) p.Kill(entireProcessTree: true);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or AggregateException)
        {
            // already gone, or some descendants could not be terminated
        }
    }

    /// <param name="decoder">Given by a caller that wants to see the line that has not ended yet.</param>
    public static async Task PumpAsync(Stream stream, Action<string> onText, LineDecoder? decoder = null)
    {
        decoder ??= new LineDecoder();
        var buf = new byte[16 * 1024];
        try
        {
            int n;
            while ((n = await stream.ReadAsync(buf)) > 0)
            {
                var text = decoder.Feed(buf.AsSpan(0, n));
                if (text.Length > 0) onText(text);
            }
        }
        catch (IOException)
        {
            // pipe closed
        }

        var rest = decoder.Flush();
        if (rest.Length > 0) onText(rest + "\n");
    }
}

internal sealed class Job
{
    private const int MaxBuffer = 4 * 1024 * 1024;
    private const int KeptWhenOld = 64 * 1024;
    private readonly StringBuilder _buffer = new();
    private bool _old;
    private Task? _exited;
    private long _dropped;
    private long _readCursor;

    public int Id { get; init; }

    public string Command { get; init; } = "";

    public string? Name { get; init; }

    public Process Process { get; init; } = null!;

    public int Pid { get; init; }

    /// <summary>The process with all it starts, to end them together.</summary>
    public required Native.ProcessGroup Group { get; init; }

    /// <summary>
    /// The process has ended. One wait that everybody shares: .NET keeps only one of two that begin at the same
    /// moment on one Process, and the job whose own wait was lost stayed "running" for ever.
    /// </summary>
    public Task Exited
    {
        get
        {
            lock (_buffer) return _exited ??= Process.WaitForExitAsync();
        }
    }

    /// <summary>What reads its output and its errors: they hold the line that has not ended yet.</summary>
    public LineDecoder Output { get; } = new();

    public LineDecoder Errors { get; } = new();

    /// <summary>What the job has written since its last line break (a prompt, "Listening on 5000").</summary>
    public List<string> Unfinished()
    {
        var errors = Errors.Peek();
        if (errors.IndexOf("<Objs", StringComparison.Ordinal) is >= 0 and var at) errors = errors[..at] + PsErrors.OfBlock(errors[at..]); // PowerShell ends its error records without a line break
        return new[] { Output.Peek(), errors }.Where(l => l.Trim().Length > 0).ToList();
    }

    /// <summary>The program (or shell) the job runs, the arguments it got as one string, and the folder it started in.</summary>
    public string FileName { get; init; } = "";

    public string Arguments { get; init; } = "";

    public string WorkingDirectory { get; init; } = "";

    /// <summary>False for a program started with the person's rights (<c>start --unelevated</c>): what it writes is not read.</summary>
    public bool CapturesOutput { get; init; } = true;

    public DateTime StartUtc { get; } = DateTime.UtcNow;

    public DateTime? EndUtc { get; set; }

    public int? ExitCode { get; set; }

    public void Append(string text)
    {
        if (text.Length == 0) return;
        lock (_buffer)
        {
            _buffer.Append(text);
            if (_buffer.Length > MaxBuffer)
            {
                var cut = _buffer.Length - (MaxBuffer * 3 / 4);
                _buffer.Remove(0, cut);
                _dropped += cut;
            }
        }
    }

    /// <summary>A job that ended a while ago: only the end of what it wrote is kept.</summary>
    public void Shrink()
    {
        lock (_buffer)
        {
            var cut = _buffer.Length - KeptWhenOld;
            if (cut <= 0) return;
            while (cut < _buffer.Length && _buffer[cut - 1] != '\n') cut++;
            _buffer.Remove(0, cut);
            _dropped += cut;
            _old = true;
        }
    }

    /// <summary>Output written since the previous call (or everything still buffered when <paramref name="all"/>).</summary>
    public string Read(bool all)
    {
        var text = Read(all, out var lost);
        return lost > 0 ? $"[{Lost(lost)}]\n" + text : text;
    }

    public string Lost(long characters) => $"{characters} characters of earlier output were dropped: " + (_old
        ? $"of a job that ended before the last {JobManager.KeptWhole} that did, only the last {KeptWhenOld / 1024}K characters are kept"
        : $"the job writes more than the {MaxBuffer / (1024 * 1024)} MB buffer keeps");

    /// <param name="lost">How many characters scrolled out of the buffer before they were read.</param>
    public string Read(bool all, out long lost)
    {
        lock (_buffer)
        {
            var total = _dropped + _buffer.Length;
            var from = all ? _dropped : Math.Max(_readCursor, _dropped);

            // Output that scrolled out of the buffer before it was read is gone: say so instead of starting mid-stream silently.
            lost = all ? _dropped : Math.Max(0, _dropped - _readCursor);
            _readCursor = total;
            return _buffer.ToString((int)(from - _dropped), (int)(total - from));
        }
    }

    /// <summary>The last lines of what the job wrote, and how many there are in all; `logs` still returns them as new.</summary>
    /// <param name="dropped">How many characters before those are not kept any more: then they are not all it wrote.</param>
    public (List<string> lines, int total) Tail(int count, out long dropped)
    {
        string text;
        lock (_buffer) (text, dropped) = (_buffer.ToString() + string.Join('\n', Unfinished()), _dropped);
        var all = text.Replace("\r\n", "\n").Split('\n').Select(l => l.TrimEnd()).Where(l => l.Length > 0).ToList();
        return (all.TakeLast(count).ToList(), all.Count);
    }
}

/// <summary>Long-running processes started with <c>start</c>. They survive connection drops; output is buffered here.</summary>
internal sealed class JobManager(TargetRuntime runtime)
{
    /// <summary>How many ended jobs keep all of their output (up to 4 MB each); of older ones the end is kept.</summary>
    public const int KeptWhole = 10;

    private readonly List<Job> _jobs = [];
    private int _nextId;

    public Job Start(string shell, string command, string cwd, string? name, IReadOnlyList<string>? fileArgs = null, IReadOnlyList<(string name, string value)>? env = null)
    {
        var scripts = new List<string>();
        try
        {
            var psi = Shell.Build(shell, command, cwd, runtime, fileArgs, scripts.Add);
            Apply(psi, env);
            return Track(psi, command, name, scripts);
        }
        catch
        {
            Shell.DeleteScripts(scripts); // nothing runs from them
            throw;
        }
    }

    /// <summary>
    /// Starts a program itself, without a shell in between, so the job IS that program: its pid, its exit code,
    /// and <c>kill</c> ends it. A GUI app started through a shell is not waited for, and the job would end at once.
    /// </summary>
    /// <param name="rawArguments">Arguments as one command-line string (what a shortcut holds); <paramref name="args"/> follow them.</param>
    /// <param name="unelevated">Start it with the rights of the person at the PC instead of agentprobe's administrator rights.</param>
    public Job StartExe(string exe, IReadOnlyList<string> args, string? cwd, string? name, IReadOnlyList<(string name, string value)>? env = null, string? rawArguments = null, bool unelevated = false)
    {
        var folder = cwd ?? Path.GetDirectoryName(exe) ?? runtime.WorkDir;
        if (unelevated)
        {
            var quoted = string.Join(' ', args.Select(QuoteArgument));
            return StartUnelevated(exe, string.IsNullOrWhiteSpace(rawArguments) ? quoted : (rawArguments.Trim() + " " + quoted).TrimEnd(), folder, name, env);
        }

        var psi = new ProcessStartInfo(exe)
        {
            WorkingDirectory = folder,
            UseShellExecute = false,
            CreateNoWindow = true, // no console window for a console program; a GUI program shows its windows as usual
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        if (string.IsNullOrWhiteSpace(rawArguments))
        {
            foreach (var a in args) psi.ArgumentList.Add(a);
        }
        else
        {
            psi.Arguments = (rawArguments.Trim() + " " + string.Join(' ', args.Select(QuoteArgument))).TrimEnd();
        }

        runtime.UseCallerEnvironment(psi);
        Apply(psi, env);
        var shown = string.IsNullOrWhiteSpace(rawArguments) ? string.Join(' ', args) : psi.Arguments;
        return Track(psi, (exe + " " + shown).TrimEnd(), name);
    }

    /// <summary>
    /// The program with the token of the desktop shell: what the person at the PC gets when they start it. It is
    /// opened while still suspended, so its exit code can be read however soon it ends. Its output is not captured.
    /// </summary>
    private Job StartUnelevated(string exe, string arguments, string folder, string? name, IReadOnlyList<(string name, string value)>? env)
    {
        // Only what --env sets: the rest is the person's own environment, which UnelevatedStart reads for the account
        // it starts the program as. agentprobe's own is another account's (its profile, its %APPDATA%) when it was
        // elevated with an administrator's password.
        var environment = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (env != null)
        {
            foreach (var (n, v) in env) environment[n] = v;
        }

        Process? p = null;
        Native.ProcessGroup? group = null;
        var pid = Native.UnelevatedStart.Start(exe, arguments, folder, environment, id =>
        {
            p = Process.GetProcessById(id);
            _ = p.SafeHandle;
            p.EnableRaisingEvents = true;
            group = new Native.ProcessGroup(p);
        });
        var job = new Job
        {
            Id = Interlocked.Increment(ref _nextId), Command = (exe + " " + arguments).TrimEnd(), Name = name, Process = p!, Pid = pid,
            FileName = exe, Arguments = arguments, WorkingDirectory = folder, CapturesOutput = false, Group = group!,
        };
        lock (_jobs) _jobs.Add(job);
        Watch(job, Task.CompletedTask, null);
        return job;
    }

    private static void Apply(ProcessStartInfo psi, IReadOnlyList<(string name, string value)>? env)
    {
        if (env == null) return;
        foreach (var (name, value) in env) psi.Environment[name] = value;
    }

    /// <summary>One argument as Windows programs read their command line (quotes and the backslashes before them escaped).</summary>
    public static string QuoteArgument(string a)
    {
        const char quote = '"';
        const char backslash = '\\';
        if (a.Length > 0 && a.IndexOfAny([' ', '\t', quote]) < 0) return a;
        var sb = new StringBuilder().Append(quote);
        var slashes = 0;
        foreach (var c in a)
        {
            if (c == backslash)
            {
                slashes++;
                continue;
            }

            sb.Append(backslash, c == quote ? (slashes * 2) + 1 : slashes);
            slashes = 0;
            sb.Append(c);
        }

        return sb.Append(backslash, slashes * 2).Append(quote).ToString();
    }

    /// <param name="scripts">Script files written for this job, deleted when it has ended.</param>
    private Job Track(ProcessStartInfo psi, string command, string? name, IReadOnlyList<string>? scripts = null)
    {
        var p = new Process { StartInfo = psi, EnableRaisingEvents = true };
        p.Start();
        var group = new Native.ProcessGroup(p);
        p.StandardInput.Close();
        var job = new Job
        {
            Group = group,
            Id = Interlocked.Increment(ref _nextId), Command = command, Name = name, Process = p, Pid = p.Id,
            FileName = psi.FileName, Arguments = psi.Arguments, WorkingDirectory = psi.WorkingDirectory,
        };
        lock (_jobs) _jobs.Add(job);

        // Windows PowerShell writes its error stream as CLIXML when stderr is redirected: the job keeps the
        // messages, as a person would read them, not the XML.
        var errors = new ClixmlStream();
        var pumps = Task.WhenAll(
            Shell.PumpAsync(p.StandardOutput.BaseStream, job.Append, job.Output),
            Shell.PumpAsync(p.StandardError.BaseStream, text => job.Append(errors.Feed(text)), job.Errors).ContinueWith(_ => job.Append(errors.Flush()), TaskScheduler.Default));
        Watch(job, pumps, scripts);
        return job;
    }

    /// <summary>Notes the job's end: its exit code once its output has been read to the end, and its script files deleted.</summary>
    private void Watch(Job job, Task pumps, IReadOnlyList<string>? scripts)
    {
        var p = job.Process;
        // What the job starts is younger than this. Without it, a process that has run for days and whose parent, long
        // gone, had the pid Windows now gave to this job counted as left running by it, and the script file stayed.
        var startedAfter = DateTime.UtcNow.AddSeconds(-5).ToFileTimeUtc();
        _ = Task.Run(async () =>
        {
            await job.Exited;
            await Task.WhenAny(pumps, Task.Delay(2000));
            job.EndUtc = DateTime.UtcNow;
            job.ExitCode = p.ExitCode;
            job.Group.Dispose(); // what it left running goes on, and is not the job's any more
            foreach (var old in List().Where(j => j.ExitCode != null).OrderByDescending(j => j.EndUtc).Skip(KeptWhole)) old.Shrink();
            if (Shell.LeftRunning(p.Id, startedAfter).Count == 0) Shell.DeleteScripts(scripts); // not while something it started may still read them
            runtime.Audit.Write($"job {job.Id} exited: {Native.ProcessDetails.ExitCodeName((uint)p.ExitCode)}  ({Format.Clip(job.Command, 80)})");
        });
    }

    public List<Job> List()
    {
        lock (_jobs) return [.. _jobs];
    }

    public Job? Find(string idOrName)
    {
        lock (_jobs)
        {
            return int.TryParse(idOrName, out var id)
                ? _jobs.FirstOrDefault(j => j.Id == id)
                : _jobs.LastOrDefault(j => string.Equals(j.Name, idOrName, StringComparison.OrdinalIgnoreCase));
        }
    }

    /// <summary>Ends every job that runs. Returns the ones of which something could not be ended.</summary>
    public List<string> KillAll()
    {
        var left = new List<string>();
        foreach (var j in List().Where(j => !j.Process.HasExited))
            if (j.Group.Kill() is { Count: > 0 } alive) left.Add($"{j.Name ?? "job " + j.Id} ({string.Join(", ", alive)})");
        return left;
    }
}

internal static class ExecTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("exec", "Run", "Run a command (PowerShell by default) and wait for it",
            """
            exec [--shell powershell|pwsh|ps32|cmd] [--cwd DIR] [--timeout TIME] [--quiet-ok] [--no-fold] [--reattach 5m] <command>
                                            Without --timeout there is no time limit.
            exec -f local-script.ps1 [args] send a local script file and run it; what follows the file name goes
                                            to the script (its param block works): exec -f t.ps1 -Port 8080 -Fast
                                            Put --shell/--cwd/--timeout before -f; write -- before script arguments
                                            that look like those: exec --timeout 5m -f t.ps1 -- --timeout 3
            exec -f - [args]                read the script from stdin (exec - is the same):
                                            @'<newline>...script...<newline>'@ | agentprobe exec -f -
                                            no file, and no quoting to get wrong
              Output is UTF-8, stdin is closed (prompts fail fast), the exit code is the remote exit code.
              When --timeout passes, the command and everything it started are ended (exit 124).
              --shell cmd takes one line; send more as a script (-f), as cmd would run only the first.
              Default folder is the session workspace (where relative `push` paths land).
              Runs as the logged-on user in their desktop session, so GUI apps you launch are visible.
              --shell ps32 is the 32-bit PowerShell (what a 32-bit app sees: SysWOW64, WOW6432Node).
              Trailing spaces and runs of blank lines are removed from the output. The same PowerShell error from
              the same place of the script, three times or more, is printed once with how many more came and the
              last one's message; --no-fold prints each.
              --quiet-ok   for a command whose output only matters when it fails (a build, an installer, a test
                           run): exit code 0 prints its last 5 lines and where the whole output was saved on
                           the developer PC; any other exit code prints the output as usual.
              --reattach 5m  when the connection drops while the command runs (it goes on there), wait that
                           long for the target to connect again and for the command to end, then answer with
                           the rest of its output and its exit code, instead of exit 75 and `result <#>` later.
              A PowerShell script whose last command ends in `| Select-Object -First N` stops the program in
              front of it once it has N lines, and PowerShell gives that program -1 for an exit code: with N
              lines out, the answer is exit 0 and says so.
            """, ExecAsync),
        new("start", "Run", "Start a long-running command in the background",
            """
            start [--name NAME] [--shell ..] [--cwd DIR] [--env NAME=VALUE]... <command>
            start [--name NAME] [--shell ..] [--cwd DIR] [--env NAME=VALUE]... -f <script> [args]   (-f - : from stdin)
            start [--name NAME] [--cwd DIR] [--env NAME=VALUE]... [--replace IMAGE] [--dismiss-firewall] [--measure] [--unelevated] --exe <path> [arguments for the program]
            start [--name NAME] [--cwd DIR] [--env NAME=VALUE]... [--replace IMAGE] [--dismiss-firewall] [--measure] [--unelevated] --lnk <shortcut.lnk> [more arguments]
              Returns a job id. A --name is not a number (that is a job's id). The job keeps running if the connection drops. Read it with `logs`, stop it with `kill`.
              -f sends a local script and runs it as the job, as `exec -f` does: the way to send a command with
              quotes in it. A job that ends at once answers with the last lines it wrote. Windows PowerShell's
              error records come out of `logs` as their messages, not as CLIXML.
              --exe starts the program itself, with no shell in between: use it for an app with a window. The job
              is then that app (its pid, its exit code with crash codes and .NET host errors named, `kill <job>`
              closes it, `wait --job` waits for it), and it starts in its own folder unless --cwd says otherwise.
              Started as a <command> instead, a GUI app is not waited for and the job ends at once while the app
              runs on untracked.
              EVERYTHING after the --exe path goes to the program as its arguments, words that look like options
              included: --name, --cwd and --env belong BEFORE --exe.
              --lnk starts what a shortcut starts: its target with its arguments in its "Start in" folder, the way
              the person at the PC starts the app from the desktop or the Start menu. `stat <shortcut.lnk>` shows
              those three without starting anything.
              --env sets an environment variable for the job; repeat it for more (--env COREHOST_TRACE=1).
              --unelevated (with --exe or --lnk, before it) starts the program with the rights of the person at
              the PC when agentprobe runs as administrator there, which otherwise makes everything it starts
              elevated too. That is another environment: what other products put into every ordinary process
              (a game overlay, a sound or input tool's hook) stays out of an elevated one, and drag and drop
              from Explorer does not reach it. "It breaks for the person but not in the copy I started" is the
              sign. The program gets the desktop shell's rights, as from the Start menu; the answer says which
              it got. Its environment is the one Windows gives that person's programs (their profile folders
              and PATH, not agentprobe's own variables), with --env on top.
              What it writes is not captured (`logs` says so); everything else about the job works.
              --replace IMAGE first closes the running instances of that program (MyApp.exe) the way a person
              does, by closing their windows, and waits for them to end (--replace-wait 15s): "swap the installed
              app for the build under test" in one command. When one does not close in time (an unsaved-changes
              question?) nothing is started and nothing is killed; `kill --name` is the forceful way.
              --measure (with --exe or --lnk) waits for the app to come up and says how long each stage took, from
              the moment the process was created: its first window on the screen, the first time it waits for
              input, and its CPU use settling (under 5% of one core for a second). Numbers to compare between two
              builds or two PCs; each is measured to about 20 ms. It gives up after --timeout (default 60s) and says
              which stages were not reached. --timeout without --measure is refused (a job has no time limit), as
              are --measure without --exe or --lnk and --replace-wait without --replace.
              --dismiss-firewall closes a Windows Firewall prompt that appears within a minute of the start, as
              its "Cancel" would (the program stays reachable on 127.0.0.1 only): for a target without
              administrator rights, where `firewall allow` cannot prevent the prompt. `logs <job>` says when it did.
              What it closes is any new prompt of the program Windows shows that question with (PickerHost.exe),
              whichever program it is about; that program also shows the file picker of a Store app.
              The answer names the folder the job started in (cwd=): an app can behave differently from another
              folder. A program started with --exe or --lnk that is gone within moments is reported with its exit code.
            """, StartAsync),
        new("jobs", "Run", "List background jobs",
            """
            jobs
              What was started with `start` in this session: job id, name, pid, state (running, or its exit code with a
              crash code named), how long it has run or ran, and its command.
            """, JobsAsync) { Quiet = true },
        new("logs", "Run", "Output of a background job (only what is new since the last call)",
            """
            logs <job> [--all] [--tail N] [--grep REGEX] [--no-fold]
              Without --all, returns only output produced since the previous `logs` call for that job.
              --grep prints the lines that match; the new lines that do not match count as read all the same.
              The last line says how many there were ("0 of 12 new lines match"), and --all still has them.
              Four or more lines in a row that differ only in their numbers (a retry loop, a progress counter)
              are printed as the first one and a line that says how many followed and gives the last, and so is
              the same PowerShell error from the same place of a script; --no-fold prints them all.
            """, LogsAsync) { Quiet = true },
        new("kill", "Run", "Stop a background job, or any process by pid/name",
            """
            kill <job>                     stop a job started with `start` (its whole process tree); for a job that
                                           had ended already the answer says so, with its exit code
            kill --pid 1234 [--tree]       terminate one process (--tree: also what it started, as far as parent
                                           ids lead: not what a program that has ended since had started)
            kill --name foo.exe [--tree]   terminate every process with exactly that image name
              Processes Windows cannot run without are refused.
            """, KillAsync),
        new("close", "Run", "Ask a program to end as a person does, by closing its window, and wait for it",
            """
            close <job|name> [--timeout 15s]
            close --pid N [--timeout 15s]
            close --window TITLE|HWND [--timeout 15s]     one window only, whatever its program does then
              Closes the program's windows as their X button does (WM_CLOSE) and waits until it has ended: it can
              save its settings and ask about unsaved work on the way, which `kill` does not let it do. A name is
              the program's file name (MyApp or MyApp.exe; every instance in this logon session), a job is one
              started with `start --exe`.
              The answer says when it ended and with what exit code. When it has not ended, it says why as far as
              it can be seen: a question it opened (its text and buttons; the wait stops early for one), windows
              it hid while it keeps running (an app that goes to the notification area), or a window that is still
              open. Nothing is killed: `kill` does that.
              A program whose window is disabled under a dialog is not asked (the answer gives what the dialog
              says): answer or close the dialog first. One without a window cannot be closed this way; of several
              processes of one name (a browser, an Electron app) the ones with a window are asked, and the answer
              says when others are left. The window of a Store app (Calculator, Settings) belongs to a process of
              Windows, not to the app's: use --window for it.
            """, CloseAsync),
    ];

    private static async Task<int> ExecAsync(ToolContext ctx, string[] args)
    {
        // The CLI puts the command text in --script. With --as-file it is a whole script file (-f or stdin) and the
        // words after -- are that script's arguments.
        var a = ArgParser.Parse(args, "as-file", "no-fold");
        var command = a.Get("script") ?? string.Join(' ', a.Positionals);
        if (string.IsNullOrWhiteSpace(command)) return ctx.Fail("exec: no command given.");
        if (a.Has("name")) throw new UsageException("--name names a background job, and exec waits for its command: it goes with `start`. Nothing was run.");

        var cwd = a.Get("cwd") is { } c ? ctx.Runtime.ResolvePath(c) : ctx.Runtime.BaseDir;
        ProcessStartInfo psi;
        var scripts = new List<string>();
        var started = 0; // the shell's pid, once it runs
        var startedAfter = DateTime.UtcNow.AddSeconds(-2).ToFileTimeUtc(); // what it starts is younger than this
        try
        {
            psi = Shell.Build(a.Get("shell") ?? "powershell", command, cwd, ctx.Runtime, a.Flag("as-file") ? a.Positionals : null, scripts.Add);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            Shell.DeleteScripts(scripts); // nothing runs from them
            return ctx.Fail("exec: " + ex.Message);
        }

        try
        {
            var squeeze = new Squeezer();
            var stderr = new ErrorText(); // all of it is needed at the end, to fold the same error coming again and again
            var notes = new StringBuilder();
            var outLines = 0L;
            var code = await Shell.RunAsync(psi, (text, err) =>
            {
                if (err)
                {
                    lock (stderr) stderr.Append(text);
                }
                else
                {
                    outLines += text.Count(ch => ch == '\n'); // as written, before blank lines are squeezed
                    ctx.Out.Write(squeeze.Apply(text));
                }
            }, a.GetWait("timeout"), ctx.Ct, onStarted: process => started = process.Id, onNote: n => notes.Append(n));
            string errorText;
            lock (stderr) errorText = stderr.Finish();
            if (!a.Flag("no-fold")) errorText = PsErrors.FoldRepeats(errorText);
            if (errorText.Length > 0) ctx.Err.Write(new Squeezer().Apply(errorText));
            if (notes.Length > 0) ctx.Out.Write(notes.ToString()); // a note about the output, not an error of the command

            // `program | Select-Object -First 15` at the end: once Select-Object has its 15 lines it stops the
            // program, PowerShell gives that program -1 for an exit code, and the script would end with it. With
            // fewer lines than that the program ended by itself, and its -1 is its own.
            if (code == -1 && !(a.Get("shell") ?? "powershell").Equals("cmd", StringComparison.OrdinalIgnoreCase) && Shell.SelectFirstAtEnd(command) is { } first && outLines >= first)
            {
                ctx.Out.WriteLine($"[exit 0, not -1: the last command ends in Select-Object -First {first}, which stops the program in front of it once it has {first} lines (the output has {outLines}), and PowerShell reports -1 for a program it stopped. Without -First you get that program's own exit code]");
                code = 0;
            }

            // A crash exit code reads better with its meaning next to it.
            if (Native.ProcessDetails.IsFailureCode((uint)code)) ctx.Err.WriteLine($"[exit code {Native.ProcessDetails.ExitCodeName((uint)code)}]");
            SystemPrompts.Warn(ctx.Out);
            return code;
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            return ctx.Fail($"exec: cannot start {psi.FileName}: {ex.Message}");
        }
        finally
        {
            // Not while a program the script left running may still read it (a script that starts itself again):
            // then the file goes with the workspace when the session ends.
            if (scripts.Count > 0 && (started == 0 || Shell.LeftRunning(started, startedAfter).Count == 0)) Shell.DeleteScripts(scripts);
        }
    }

    private static Task<int> StartAsync(ToolContext ctx, string[] args)
    {
        return StartCoreAsync(ctx, args);
    }

    /// <summary>
    /// <c>start --replace</c>: closes every running instance of a program the way a person would, by closing its
    /// windows, and waits for the processes to end. False when one is still there afterwards: nothing is killed.
    /// </summary>
    private static async Task<(bool ok, string report)> CloseRunningAsync(ToolContext ctx, string image, TimeSpan wait)
    {
        wait = TimeSpan.FromSeconds(Math.Clamp(wait.TotalSeconds, 1, 300));
        // A path is taken as the program's file name.
        if (ProcessTools.BareName(Path.GetFileName(image.Trim('"'))) is not { } bare) return (false, "--replace needs the image name of the program to close first (MyApp.exe).");

        // The instances on this desktop: one in another logon session (a service, another user) has no window
        // here and is not this session's to close.
        int session;
        using (var self = Process.GetCurrentProcess()) session = self.SessionId;
        var all = Native.ProcessSnapshot.Take().Where(p => p.Name.Equals(bare + ".exe", StringComparison.OrdinalIgnoreCase) && p.Pid != Environment.ProcessId).ToList();
        var running = all.Where(p => p.SessionId == session).ToList();
        var elsewhere = all.Count > running.Count ? $" ({all.Count - running.Count} more run in another logon session and were left alone)" : "";
        if (running.Count == 0) return (true, $"  no {bare}.exe was running here{elsewhere}");

        var windows = UiTools.EnumerateWindows().Where(w => w.Visible && w.Title.Length > 0 && running.Any(p => p.Pid == w.Pid)).ToList();
        if (windows.Any(w => UiTools.IsOwnWindow(w.Hwnd)))
            return (false, $"--replace: {bare}.exe is what shows agentprobe's own window on the target; that is not closed remotely.");
        var windowless = running.Where(p => windows.All(w => w.Pid != p.Pid)).ToList();
        if (windowless.Count > 0)
            return (false, $"--replace: {bare}.exe (pid {string.Join(", ", windowless.Select(p => p.Pid))}) has no window to close, so it cannot be asked to end like a person would; `kill --name {bare}.exe` ends it by force.");

        ctx.Runtime.Audit.Write($"start --replace: closing the windows of {bare}.exe (pid {string.Join(", ", running.Select(p => p.Pid))})");
        var refused = windows.Where(w => !UiTools.Close(w.Hwnd)).Select(w => w.Pid).Distinct().ToList();
        if (refused.Count > 0)
            return (false, $"--replace: Windows did not let agentprobe ask {bare}.exe (pid {string.Join(", ", refused)}) to close: it runs with higher rights than agentprobe on the target (run agentprobe elevated there).");
        var sw = System.Diagnostics.Stopwatch.StartNew();
        List<int> still;
        do
        {
            await Task.Delay(250, ctx.Ct);
            var now = Native.ProcessSnapshot.Take();
            still = running.Where(p => now.Any(x => x.Pid == p.Pid && x.CreateTime == p.CreateTime)).Select(p => p.Pid).ToList();
        }
        while (still.Count > 0 && sw.Elapsed < wait);

        return still.Count == 0
            ? (true, $"  closed {bare}.exe (pid {string.Join(", ", running.Select(p => p.Pid))}) by closing its window{(running.Count == 1 ? "" : "s")}; it ended after {Format.Duration(sw.Elapsed)}")
            : (false, $"--replace: {bare}.exe (pid {string.Join(", ", still)}) was asked to close and is still running after {Format.Duration(sw.Elapsed)} (a question about unsaved changes? `windows` shows what is open). It was not killed; `kill --name {bare}.exe` does that.");
    }

    /// <summary><c>--env NAME=VALUE</c>, any number of times. Null (after saying why) when one of them is not of that form.</summary>
    public static List<(string name, string value)>? ParseEnv(ToolContext ctx, string tool, ArgParser a)
    {
        var env = new List<(string, string)>();
        foreach (var pair in a.GetAll("env"))
        {
            var eq = pair.IndexOf('=');
            if (eq <= 0)
            {
                ctx.Fail($"{tool}: --env wants NAME=VALUE, got '{pair}'.");
                return null;
            }

            env.Add((pair[..eq], pair[(eq + 1)..]));
        }

        return env;
    }

    private static async Task<int> StartCoreAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "as-file", "dismiss-firewall", "measure", "unelevated");
        var cwd = a.Get("cwd") is { } c ? ctx.Runtime.ResolvePath(c) : null;
        if (cwd != null && !Directory.Exists(cwd)) return ctx.Fail($"start: the folder {cwd} does not exist on the target.");
        var env = ParseEnv(ctx, "start", a);
        if (env == null) return 2;
        if ((a.Has("replace") || a.Flag("dismiss-firewall")) && !(a.Has("exe") || a.Has("lnk")))
            return ctx.Fail("start: --replace and --dismiss-firewall go with --exe or --lnk (a program that is started itself).");
        if (int.TryParse(a.Get("name"), out _)) return ctx.Fail($"start: --name {a.Get("name")} is a number, and `logs`, `kill` and `wait --job` take a number for a job's id: they would mean another job. Nothing was started.");
        if (a.Has("replace") && string.IsNullOrWhiteSpace(a.Get("replace"))) return ctx.Fail("start: --replace needs the image name of the program to close first (MyApp.exe).");
        if (a.Flag("unelevated") && !(a.Has("exe") || a.Has("lnk")))
            return ctx.Fail("start: --unelevated goes with --exe or --lnk (a program that is started itself).");

        // Only an elevated agentprobe starts programs elevated. Asked before anything is closed (--replace): without
        // a desktop shell there are no rights of the person to take, and the app must not be left closed.
        var unelevated = a.Flag("unelevated") && Environment.IsPrivilegedProcess;
        if (unelevated && !Native.UnelevatedStart.HasShell)
            return ctx.Fail("start: --unelevated: there is no desktop shell (explorer.exe) in this session to take the person's rights from. Nothing was started.");
        if (a.Has("replace-wait") && a.GetWait("replace-wait") == null) return ctx.Fail($"start: --replace-wait wants a time like 15s, got '{a.Get("replace-wait")}'.");

        // An option that does nothing without the one it belongs to is refused, not ignored: the answer would look
        // like one to the command that was meant.
        if (a.Flag("measure") && !(a.Has("exe") || a.Has("lnk")))
            return ctx.Fail("start: --measure goes with --exe or --lnk (a program that is started itself). Nothing was started.");
        if (a.Has("timeout") && !a.Flag("measure"))
            return ctx.Fail("start: --timeout says how long --measure waits, and a job has no time limit of its own (`wait --job N --timeout ..` waits for one, `kill` ends it). Nothing was started.");
        if (a.Has("replace-wait") && !a.Has("replace"))
            return ctx.Fail("start: --replace-wait says how long --replace waits for the running program to close; there is no --replace. Nothing was started.");
        var measureFor = a.GetWait("timeout") ?? TimeSpan.FromSeconds(60); // read before anything is started: a bad value refuses the whole command

        // Only once the program to start is known to be there: a mistyped path must not leave the app closed.
        async Task<string?> ReplaceFirstAsync()
        {
            if (a.Get("replace") is not { } image) return null;
            var (closedAll, report) = await CloseRunningAsync(ctx, image, a.GetDuration("replace-wait") ?? TimeSpan.FromSeconds(15));
            if (!closedAll) return "start: " + report + " Nothing was started.";
            ctx.Out.WriteLine(report);
            return null;
        }

        var promptsBefore = a.Flag("dismiss-firewall") ? FirewallTools.PromptPids() : null;
        var windowsBefore = UiTools.EnumerateWindows().Where(w => w.Visible && !UiTools.Cloaked(w.Hwnd)).Select(w => w.Hwnd).ToHashSet();
        var envNote = env.Count > 0 ? "  env: " + string.Join(' ', env.Select(e => $"{e.name}={Format.Clip(e.value, 60)}")) : "";
        try
        {
            Job job;
            var direct = a.Has("exe") || a.Has("lnk"); // the job is the program itself, not a shell
            if (a.Get("lnk") is { } lnk)
            {
                var shortcut = ctx.Runtime.ResolvePath(lnk);
                if (!File.Exists(shortcut)) return ctx.Fail($"start: {shortcut} does not exist on the target.");
                var link = Native.ShellLink.Read(shortcut, out var why);
                if (link == null) return ctx.Fail($"start: cannot read the shortcut {shortcut}: {why}.");
                if (link.Target.Length == 0)
                    return ctx.Fail($"start: the shortcut {shortcut} does not point to a file (a Store app, a web link or a shell folder): nothing was started.");
                if (link.Advertised)
                    return ctx.Fail($"start: {shortcut} is a shortcut made by Windows Installer: it holds no program path (Windows works it out when the shortcut is used), so nothing was started. Give the program itself: start --exe <path>.");
                if (!File.Exists(link.Target))
                    return ctx.Fail($"start: the shortcut {shortcut} points to {link.Target}, which does not exist on the target: nothing was started.");
                if (!link.Target.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    return ctx.Fail($"start: the shortcut {shortcut} points to {link.Target}, which is not a program (.exe): nothing was started.");

                // Explorer starts a shortcut that names no "Start in" folder in a folder of its own choosing; here
                // it is the program's folder, and the answer says so.
                var startIn = cwd ?? (link.WorkingDirectory.Length > 0 ? link.WorkingDirectory : null);
                if (startIn != null && !Directory.Exists(startIn))
                    return ctx.Fail($"start: the shortcut's \"Start in\" folder {startIn} does not exist on the target: nothing was started.");
                if (await ReplaceFirstAsync() is { } notReplaced) return ctx.Fail(notReplaced);
                job = ctx.Runtime.Jobs.StartExe(link.Target, a.Positionals, startIn, a.Get("name"), env, link.Arguments, unelevated);
                var folderNote = cwd != null ? " (--cwd, not the shortcut's)"
                    : link.WorkingDirectory.Length > 0 ? " (the shortcut's \"Start in\")"
                    : " (the shortcut names no \"Start in\" folder: the program's own folder was used, Explorer may use another)";
                var shownArgs = job.Arguments is { Length: > 0 } raw ? raw : string.Join(' ', a.Positionals.Select(JobManager.QuoteArgument));
                ctx.Runtime.Audit.Write($"start --lnk: {shortcut} starts {link.Target}{(shownArgs.Length > 0 ? " " + Format.Clip(shownArgs, 200) : "")} in {job.WorkingDirectory} (job {job.Id}, pid {job.Pid})");
                ctx.Out.WriteLine($"job {job.Id} started (pid {job.Pid}): {Path.GetFileName(link.Target)}  cwd={job.WorkingDirectory}{folderNote}");
                ctx.Out.WriteLine($"  shortcut target {link.Target}" + (shownArgs.Length > 0 ? "  args: " + Format.Clip(shownArgs, 200) : "") + envNote);
            }
            else if (a.Get("exe") is { } exe)
            {
                var path = ctx.Runtime.ResolvePath(exe);
                if (!File.Exists(path)) return ctx.Fail(PathLook.At(path, out var cannot) == null && cannot != null ? $"start: {PathLook.NotThere(path)}" : $"start: {path} does not exist on the target.");
                if (await ReplaceFirstAsync() is { } notReplaced) return ctx.Fail(notReplaced);
                job = ctx.Runtime.Jobs.StartExe(path, a.Positionals, cwd, a.Get("name"), env, unelevated: unelevated);
                ctx.Out.WriteLine($"job {job.Id} started (pid {job.Pid}): {Path.GetFileName(path)}  cwd={job.WorkingDirectory}" +
                                  (a.Positionals.Count > 0 ? "  args: " + Format.Clip(string.Join(' ', a.Positionals.Select(JobManager.QuoteArgument)), 200) : "") + envNote);
            }
            else
            {
                var command = a.Get("script") ?? string.Join(' ', a.Positionals);
                if (string.IsNullOrWhiteSpace(command)) return ctx.Fail("start: no command given.");
                job = ctx.Runtime.Jobs.Start(a.Get("shell") ?? "powershell", command, cwd ?? ctx.Runtime.BaseDir, a.Get("name"), a.Flag("as-file") ? a.Positionals : null, env);
                ctx.Out.WriteLine($"job {job.Id} started (pid {job.Pid})  cwd={job.WorkingDirectory}{envNote}");
            }

            if (direct) ctx.Out.Write(RightsNote(job, a.Flag("unelevated")));

            // A shell that only launched something is done within moments: say so now, instead of leaving a job
            // that looks like the app but is not. A program that was started itself and is gone within moments
            // did not start: its exit code is the first clue, so it is given right away.
            // (The process is asked directly: the job's own exit code is set only after its output has been read,
            // and an app the shell launched keeps that output open.)
            if (promptsBefore != null)
            {
                FirewallTools.DismissNewPrompts(ctx.Runtime, job, promptsBefore, TimeSpan.FromSeconds(60));
                ctx.Out.WriteLine($"  a new prompt of PickerHost.exe (the Windows Firewall question) within 60s, while the job runs, is closed like its Cancel (127.0.0.1 keeps working, other PCs cannot connect): `logs {job.Id}` says when");
            }

            if (a.Flag("measure") && direct) await MeasureStartAsync(ctx, job, measureFor);
            else await Task.WhenAny(job.Exited, Task.Delay(direct ? 1500 : 2500, ctx.Ct));
            if (job.Process.HasExited)
            {
                // What it wrote is the first clue (a script that failed to parse says why): its last lines come with
                // the answer. They are in once the job's output has been read to its end (the job's own exit code is
                // set then); an app the shell launched may keep that output open, so this waits a moment at most.
                for (var i = 0; i < 20 && job.ExitCode == null; i++) await Task.Delay(100, ctx.Ct);
                var (last, total) = job.Tail(8, out var dropped);
                var code = Native.ProcessDetails.ExitCodeName((uint)job.Process.ExitCode);
                var wrote = !job.CapturesOutput ? " What it wrote was not captured (--unelevated)."
                    : total == 0 ? (job.ExitCode == null ? " It has written nothing so far." : " It wrote nothing.")
                    : dropped > 0 ? $" The last {last.Count} lines it wrote ({job.Lost(dropped)}; `logs {job.Id} --all` has the {total} lines that are left):"
                    : $" What it wrote{(total > last.Count ? $" (the last {last.Count} of {total} lines; `logs {job.Id} --all` has them all)" : "")}:";
                ctx.Out.WriteLine(direct
                    ? $"[job {job.Id} already ended with exit {code}.{wrote}" + (total > 0 ? "" : job.Process.ExitCode == 0 ? "]" : " If nothing explains it: `deps <exe>`, and `deps <exe> --run` for a .NET app.]")
                    : $"[job {job.Id} already ended with exit {code}.{wrote}" + (total > 0 ? "" : " If it launched an app with a window, the app is NOT this job: start it with `start --exe <path> [args]` to track the app itself.]"));
                foreach (var line in last) ctx.Out.WriteLine("  " + Format.Clip(line, 300));
                if (total > 0)
                    ctx.Out.WriteLine(direct
                        ? job.Process.ExitCode == 0 ? "]" : "  If that explains nothing: `deps <exe>`, and `deps <exe> --run` for a .NET app.]"
                        : "  If it launched an app with a window, the app is NOT this job: start it with `start --exe <path> [args]` to track the app itself.]");
                if (direct && job.Process.ExitCode == 0) await HandoverAsync(ctx, job, windowsBefore);
            }

            SystemPrompts.Warn(ctx.Out);
            return 0;
        }
        catch (Exception ex) when (ex is ArgumentException or System.ComponentModel.Win32Exception or IOException or UnauthorizedAccessException
                                   || (unelevated && ex is InvalidOperationException))
        {
            return ctx.Fail("start: " + ex.Message + (unelevated ? " Nothing was started." : ""));
        }
    }

    /// <summary>
    /// With whose rights a program that was started itself runs, when that is worth a line: an elevated agentprobe
    /// starts programs elevated, which is not how the person at the PC runs them.
    /// </summary>
    private static string RightsNote(Job job, bool asked)
    {
        if (!Environment.IsPrivilegedProcess)
            return asked ? "  agentprobe is not elevated here: what it starts has the person's rights already (--unelevated changed nothing)\n" : "";
        if (!asked)
            return "  elevated, as agentprobe is here: what other products put into every ordinary process (an overlay, a hook) stays out of it, unlike the copy the person starts. --unelevated starts it their way\n";
        var h = Native.ProcessDetails.Open(job.Pid);
        var (_, integrity, elevated) = h != 0 ? Native.ProcessDetails.TokenInfo(h) : (null, null, null);
        if (h != 0) Native.Win32.CloseHandle(h);
        return elevated switch
        {
            false => $"  started with the person's rights (integrity {integrity}), not agentprobe's administrator rights; what it writes is not captured\n",
            true => $"  the desktop shell itself runs elevated on this PC (User Account Control is off, or it is the built-in Administrator), so the program is elevated all the same (integrity {integrity}); what it writes is not captured\n",
            null => "  started with the desktop shell's rights (its integrity could not be read: it has ended, or it is protected); what it writes is not captured\n",
        };
    }

    /// <summary>
    /// A program with a window that ends at once with exit 0 often handed over to another one: calc.exe and
    /// notepad.exe of Windows 11 start the Store app, an app that runs already brings its window up. The window that
    /// opened meanwhile is named, with its title (Notepad opens the files it had open last time, not an empty page).
    /// </summary>
    private static async Task HandoverAsync(ToolContext ctx, Job job, HashSet<nint> before)
    {
        try
        {
            using var image = new System.Reflection.PortableExecutable.PEReader(File.OpenRead(job.FileName));
            if (image.PEHeaders.PEHeader?.Subsystem != System.Reflection.PortableExecutable.Subsystem.WindowsGui) return;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or BadImageFormatException)
        {
            return;
        }

        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < TimeSpan.FromSeconds(3))
        {
            var opened = UiTools.EnumerateWindows().Where(w => w.Visible && w.Title.Length > 0 && w.Rect.Width > 1 && !before.Contains(w.Hwnd) && !UiTools.Cloaked(w.Hwnd)).ToList();
            if (opened.Count > 0)
            {
                foreach (var w in opened.Take(2))
                    ctx.Out.WriteLine($"  a window opened since: 0x{(long)w.Hwnd:X} {UiTools.Describe(w.Hwnd)}. The program most likely handed over to it: work with that window (`close --window 0x{(long)w.Hwnd:X}` ends it); it is not this job");
                return;
            }

            await Task.Delay(150, ctx.Ct);
        }
    }

    /// <summary>
    /// How long a program that was just started takes to come up, from the creation of its process: its first
    /// visible window, the first time its window thread waits for input, and its CPU use settling. The clock is
    /// Windows' own creation time of the process, so the time agentprobe needed to get here is not lost.
    /// </summary>
    private static async Task MeasureStartAsync(ToolContext ctx, Job job, TimeSpan timeout)
    {
        DateTime created;
        try
        {
            created = job.Process.StartTime.ToUniversalTime();
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            ctx.Out.WriteLine("  measure: the process ended before it could be measured");
            return;
        }

        TimeSpan Since() => DateTime.UtcNow - created;
        TimeSpan? window = null, input = null, quiet = null;
        var title = "";
        var cores = Environment.ProcessorCount;
        var lastCpu = TimeSpan.Zero;
        var lastAt = DateTime.UtcNow;
        var quietSince = (DateTime?)null;
        var inputKnown = true; // false: Windows does not track this for the program (a console program, even one that opens a window)
        var idleTask = Task.Run(() =>
        {
            try
            {
                // Returns when the thread that owns the first window waits for input with nothing left to do.
                // It also returns when the program ends: that is not waiting for input.
                return job.Process.WaitForInputIdle((int)timeout.TotalMilliseconds) && !job.Process.HasExited ? Since() : (TimeSpan?)null;
            }
            catch (InvalidOperationException)
            {
                inputKnown = false;
                return null;
            }
        });

        while (Since() < timeout && !ctx.Ct.IsCancellationRequested && !job.Process.HasExited)
        {
            if (window == null && UiTools.EnumerateWindows().FirstOrDefault(w => w.Pid == job.Pid && w.Visible && w.Rect.Width > 1 && !w.Minimized) is { } first)
            {
                window = Since();
                title = first.Title;
            }

            if (input == null && idleTask.IsCompleted) input = idleTask.Result;
            try
            {
                job.Process.Refresh();
                var cpu = job.Process.TotalProcessorTime;
                var now = DateTime.UtcNow;
                if ((now - lastAt).TotalMilliseconds >= 200)
                {
                    var share = (cpu - lastCpu).TotalMilliseconds / (now - lastAt).TotalMilliseconds; // of one core
                    (lastCpu, lastAt) = (cpu, now);
                    if (share < 0.05) quietSince ??= now - TimeSpan.FromMilliseconds(200);
                    else quietSince = null;
                    if (quiet == null && window != null && quietSince is { } q && (now - q).TotalSeconds >= 1) quiet = q - created;
                }
            }
            catch (InvalidOperationException)
            {
                break; // it ended
            }

            if (window != null && quiet != null && (input != null || idleTask.IsCompleted)) break;
            await Task.Delay(20, CancellationToken.None);
        }

        if (input == null && idleTask.IsCompleted) input = idleTask.Result;
        static string T(TimeSpan? t) => t is { } v ? (v.TotalSeconds < 10 ? v.TotalSeconds.ToString("0.00", System.Globalization.CultureInfo.InvariantCulture) : v.TotalSeconds.ToString("0.0", System.Globalization.CultureInfo.InvariantCulture)) + "s" : "not reached";
        var gaveUp = window == null || quiet == null ? job.Process.HasExited ? " (the program ended first)" : $" (gave up after {Format.Duration(timeout)})" : "";
        ctx.Out.WriteLine($"  measured from the creation of the process: first window {T(window)}{(title.Length > 0 ? $" (\"{Format.Clip(title, 40)}\")" : "")}, " +
                          (inputKnown || input != null ? $"waits for input {T(input)}, " : "") + $"CPU settled {T(quiet)}{gaveUp}" +
                          (inputKnown || input != null ? "" : " (\"waits for input\" is not known for a console program)"));
    }

    private static Task<int> JobsAsync(ToolContext ctx, string[] args)
    {
        var jobs = ctx.Runtime.Jobs.List();
        if (jobs.Count == 0)
        {
            ctx.Out.WriteLine("no jobs");
            return Task.FromResult(0);
        }

        var t = new Table(">JOB", "NAME", ">PID", "STATE", ">AGE", "COMMAND");
        foreach (var j in jobs)
        {
            var state = j.ExitCode is { } code ? "exit " + Native.ProcessDetails.ExitCodeName((uint)code) : "running";
            t.Add(j.Id, j.Name ?? "-", j.Pid, state, Format.Duration((j.EndUtc ?? DateTime.UtcNow) - j.StartUtc), Format.Clip(j.Command, 90));
        }

        ctx.Out.Write(t.ToString());
        return Task.FromResult(0);
    }

    private static Task<int> LogsAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "all", "no-fold");
        if (a.Positionals.Count == 0) return Task.FromResult(ctx.Fail("logs: which job? (see `jobs`)"));
        var job = ctx.Runtime.Jobs.Find(a.Positionals[0]);
        if (job == null) return Task.FromResult(ctx.Fail($"logs: no job '{a.Positionals[0]}'."));

        // The options are read before the output is: reading marks it as read, and a pattern or a number that is
        // refused must not cost the lines it was meant for.
        var all = a.Flag("all") || a.Has("tail");
        int? tail = a.Bare("tail") ? 50 : a.Has("tail") ? a.GetInt("tail", 50) : null;
        System.Text.RegularExpressions.Regex? grep = null;
        if (a.Get("grep") is { } pattern)
        {
            try
            {
                grep = new System.Text.RegularExpressions.Regex(pattern, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            }
            catch (ArgumentException ex)
            {
                return Task.FromResult(ctx.Fail($"logs: bad --grep pattern: {ex.Message} Nothing was read."));
            }
        }

        var text = job.Read(all, out var lost);
        if (lost > 0) ctx.Out.WriteLine($"[{job.Lost(lost)}{(grep != null ? "; they were not searched" : "")}]"); // whatever --grep and --tail leave of the rest
        int lines = 0, matching = 0;
        if (grep != null)
        {
            var kept = new StringBuilder();
            foreach (var line in text.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                lines++;
                if (!grep.IsMatch(line)) continue;
                matching++;
                kept.Append(line).Append('\n');
            }

            text = kept.ToString();
        }

        text = TextFilter.Apply(text, null, null, tail, ctx.Err);
        if (!a.Flag("no-fold")) text = LineFold.Text(PsErrors.FoldRepeats(text));
        ctx.Out.Write(text);
        if (text.Length > 0 && !text.EndsWith('\n')) ctx.Out.WriteLine();

        // A line without its line break (a prompt, "Listening on 5000") is not lost and not "no new output": it is
        // shown as what it is, and comes as an ordinary line once it has ended.
        var unfinished = job.Unfinished();
        foreach (var line in unfinished) ctx.Out.WriteLine($"[a line that has not ended yet: {Format.Clip(line, 300)}]");
        var state = job.ExitCode is { } code ? "exited " + Native.ProcessDetails.ExitCodeName((uint)code) : "still running";

        // The lines --grep left out are read all the same: how many there were is said, so that "nothing matches"
        // is not taken for "it wrote nothing".
        var filtered = grep != null && lines > 0
            ? $", {matching} of {lines} {(all ? "" : "new ")}lines match /{Format.Clip(grep.ToString(), 40)}/" + (matching < lines && !all ? $" (the others count as read; `logs {job.Id} --all` has them)" : "")
            : null;
        ctx.Out.WriteLine($"[job {job.Id} {state}{(!job.CapturesOutput ? ", its output is not captured (started with --unelevated)" : filtered ?? (text.Length == 0 && unfinished.Count == 0 ? ", no new output" : ""))}]");
        return Task.FromResult(0);
    }

    private static Task<int> KillAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "tree");
        var tree = a.Flag("tree");
        if (a.Get("pid") is { } pidText)
        {
            if (!int.TryParse(pidText, out var pid)) return Task.FromResult(ctx.Fail("kill: --pid needs a number."));
            return Task.FromResult(KillProcess(ctx, pid, tree, Native.ProcessSnapshot.Take().FirstOrDefault(p => p.Pid == pid)));
        }

        if (a.Get("name") is { } name)
        {
            ProcessTools.NeedName(name); // never every process
            var procs = ProcessTools.Named(Native.ProcessSnapshot.Take(), name);
            if (procs.Count == 0) return Task.FromResult(ctx.Fail($"kill: no process named {name}."));
            var rc = 0;
            foreach (var p in procs) rc |= KillProcess(ctx, p.Pid, tree, p);
            return Task.FromResult(rc);
        }

        if (a.Positionals.Count == 0) return Task.FromResult(ctx.Fail("kill: give a job id, --pid or --name."));
        var job = ctx.Runtime.Jobs.Find(a.Positionals[0]);
        if (job == null) return Task.FromResult(ctx.Fail($"kill: no job '{a.Positionals[0]}'. For a process use --pid."));
        if (job.Process.HasExited)
        {
            // Nothing was killed: said with how it ended, which "killed" would hide (a crash before the kill came).
            ctx.Out.WriteLine($"job {job.Id} had already ended (exit {Native.ProcessDetails.ExitCodeName((uint)job.Process.ExitCode)}); nothing was killed");
            return Task.FromResult(0);
        }

        var alive = job.Group.Kill();
        ctx.Out.WriteLine($"job {job.Id} killed" + (alive.Count > 0 ? $", except {string.Join(", ", alive)}, which could NOT be ended" : ""));
        return Task.FromResult(alive.Count > 0 ? 1 : 0);
    }

    /// <summary>Terminates exactly one process unless <paramref name="tree"/> is asked for: its children are not ours to take down.</summary>
    /// <param name="entry">The process that was meant, when it was there a moment ago.</param>
    private static int KillProcess(ToolContext ctx, int pid, bool tree, Native.ProcessEntry? entry)
    {
        if (pid == Environment.ProcessId) return ctx.Fail("kill: that is agentprobe itself. Use `end` to close the session.");
        bool Gone() => entry != null && Native.ProcessSnapshot.Take().All(p => p.Pid != pid || p.CreateTime != entry.CreateTime);
        if (Gone())
        {
            // Of several with one name, a --tree that ended another one took it along.
            ctx.Out.WriteLine($"{entry!.Name} ({pid}) had ended by then");
            return 0;
        }

        if (pid is 0 or 4 || ControlTools.IsCritical(pid)) return ctx.Fail($"kill: {entry?.Name ?? "pid"} ({pid}) is a critical process of Windows: the whole PC stops when it ends. It was left alone.");
        try
        {
            using var p = Process.GetProcessById(pid);
            var name = p.ProcessName;
            p.Kill(entireProcessTree: tree);
            ctx.Out.WriteLine($"killed {name} ({pid}){(tree ? " and the processes it started" : "")}");
            return 0;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception or AggregateException)
        {
            // Windows refuses access to a process that is just ending: it may be one that the tree before it took along.
            for (var i = 0; i < 10 && entry != null; i++)
            {
                if (Gone())
                {
                    ctx.Out.WriteLine($"{entry.Name} ({pid}) has ended");
                    return 0;
                }

                Thread.Sleep(100);
            }

            return ctx.Fail($"kill: pid {pid}: {ex.GetBaseException().Message}");
        }
    }

    /// <summary>`close --window`: one window by its title or handle, until it is gone from the screen.</summary>
    private static async Task<int> CloseWindowAsync(ToolContext ctx, string spec, TimeSpan timeout)
    {
        if (string.IsNullOrWhiteSpace(spec)) return ctx.Fail("close --window: which window? Give its title or handle.");
        if (UiTools.FindWindow(spec, false, out var choice) is not { } w) return ctx.Fail($"close --window: no window matches '{spec}' (see `windows`)." + UiTools.UntitledHint());
        if (UiTools.IsOwnWindow(w.Hwnd)) return ctx.Fail("close --window: that is agentprobe's own window on the target, which is not closed remotely.");
        if (choice != null) ctx.Out.WriteLine(choice);
        var name = $"window 0x{(long)w.Hwnd:X} {UiTools.Describe(w.Hwnd)}";
        if (w.Disabled)
        {
            ctx.Out.WriteLine("close: nothing was sent, it waits at a dialog:");
            foreach (var line in AppDialogs.Over(w) ?? []) ctx.Out.WriteLine("  " + line);
            return 1;
        }

        ctx.Runtime.Audit.Write($"close --window: asking {name} to close");
        if (!UiTools.Close(w.Hwnd)) return ctx.Fail($"close --window: Windows did not let agentprobe ask {name} to close: it runs with higher rights than agentprobe on the target.");
        var sw = Stopwatch.StartNew();
        var blockedSince = (TimeSpan?)null;
        while (sw.Elapsed < timeout)
        {
            await Task.Delay(100, ctx.Ct);
            if (!Native.Win32.IsWindowVisible(w.Hwnd) || UiTools.Cloaked(w.Hwnd)) // closed, hidden, or (a Store app) put away
            {
                var runs = Native.ProcessSnapshot.Take().Any(p => p.Pid == w.Pid);
                ctx.Out.WriteLine($"{name} is gone from the screen, {Format.Duration(sw.Elapsed)} after it was asked to close; its process {(runs ? "still runs" : "has ended")}");
                return 0;
            }

            blockedSince = Native.Win32.IsWindowEnabled(w.Hwnd) ? null : blockedSince ?? sw.Elapsed;
            if (blockedSince is { } since && sw.Elapsed - since >= TimeSpan.FromSeconds(1)) break; // it asks a question
        }

        ctx.Out.WriteLine($"{name} is still open {Format.Duration(sw.Elapsed)} after it was asked to close.");
        if (UiTools.EnumerateWindows().FirstOrDefault(x => x.Hwnd == w.Hwnd) is { Disabled: true } now)
            foreach (var line in AppDialogs.Over(now) ?? []) ctx.Out.WriteLine("  " + line);
        return 1;
    }

    /// <summary>
    /// `close`: what the X button does, then the wait for the program to end. When it does not end, what can be
    /// seen of why: a question it opened, windows it hid while it keeps running, a window that is still open.
    /// </summary>
    private static async Task<int> CloseAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args);
        var timeout = a.GetDuration("timeout") ?? TimeSpan.FromSeconds(15);
        if (timeout < TimeSpan.FromSeconds(1) || timeout > TimeSpan.FromMinutes(10)) return ctx.Fail("close: --timeout is from 1s to 10m.");
        if (a.Has("window")) return await CloseWindowAsync(ctx, string.Join(' ', new[] { a.Get("window") }.Concat(a.Positionals).Where(x => !string.IsNullOrEmpty(x))), timeout);
        var snapshot = Native.ProcessSnapshot.Take();
        List<Native.ProcessEntry> targets;
        string asked;
        if (a.Get("pid") is { } pidText)
        {
            if (!int.TryParse(pidText, out var pid)) return ctx.Fail("close: --pid needs a number.");
            targets = snapshot.Where(p => p.Pid == pid).ToList();
            asked = $"pid {pid}";
        }
        else if (a.Positionals.Count == 1)
        {
            var spec = a.Positionals[0];
            if (ctx.Runtime.Jobs.Find(spec) is { } job)
            {
                if (job.Process.HasExited) return ctx.Fail($"close: job {job.Id} has already ended (exit {Native.ProcessDetails.ExitCodeName((uint)job.Process.ExitCode)}).");
                targets = snapshot.Where(p => p.Pid == job.Pid).ToList();
                asked = $"job {job.Id}";
            }
            else if (int.TryParse(spec, out var pid))
            {
                targets = snapshot.Where(p => p.Pid == pid).ToList();
                asked = $"pid {pid}";
            }
            else
            {
                // The program by its file name only: a name that merely contains it (its setup, a helper) is not it.
                var bare = ProcessTools.NeedName(spec);
                targets = ProcessTools.Named(snapshot, spec).Where(p => p.Pid != Environment.ProcessId).ToList();
                asked = bare + ".exe";
                if (targets.Count == 0)
                {
                    var like = snapshot.Where(p => p.Name.Contains(bare, StringComparison.OrdinalIgnoreCase) && p.Pid != Environment.ProcessId).Take(3).ToList();
                    return ctx.Fail($"close: no process is named {bare}.exe." + (like.Count > 0 ? $" Named like it: {string.Join(", ", like.Select(p => $"{p.Name} (pid {p.Pid})"))}; give the whole name or --pid." : ""));
                }
            }
        }
        else
        {
            return ctx.Fail("close: which program? Give a job, a program name (MyApp.exe), --pid N or --window TITLE.");
        }

        if (targets.Count == 0) return ctx.Fail($"close: no process with {asked} is running.");
        if (targets.Any(p => p.Pid == Environment.ProcessId)) return ctx.Fail("close: that is agentprobe itself. `end` closes the session.");

        // The instances on this desktop: one in another logon session (a service, another user) has no window here.
        int session;
        using (var self = Process.GetCurrentProcess()) session = self.SessionId;
        var elsewhere = targets.Count(p => p.SessionId != session);
        targets = targets.Where(p => p.SessionId == session).ToList();
        if (targets.Count == 0) return ctx.Fail($"close: {asked} runs in another logon session (a service, another user): it has no window on this desktop to close. `kill` ends it.");

        var foreground = Native.Win32.GetForegroundWindow();
        var all = UiTools.EnumerateWindows();
        var pids = targets.Select(p => p.Pid).ToHashSet();
        var shown = all.Where(w => pids.Contains(w.Pid) && w.Visible && (w.Title.Length > 0 || UiTools.Shown(w, foreground))).ToList();
        if (shown.Any(w => UiTools.IsOwnWindow(w.Hwnd))) return ctx.Fail("close: that program shows agentprobe's own window on the target, which is not closed remotely.");
        var toClose = shown.Where(w => Native.Win32.GetWindow(w.Hwnd, 4) == 0).ToList(); // GW_OWNER: its main windows; a dialog goes with its owner
        if (toClose.Count == 0) toClose = shown;
        var windowless = targets.Where(p => toClose.All(w => w.Pid != p.Pid)).ToList();
        if (windowless.Count == targets.Count)
            return ctx.Fail($"close: {string.Join(", ", windowless.Take(4).Select(p => $"{p.Name} pid {p.Pid}"))}{(windowless.Count > 4 ? $" and {windowless.Count - 4} more" : "")} {(windowless.Count == 1 ? "has" : "have")} no window to close, so it cannot be asked to end as a person would; `kill --pid {windowless[0].Pid}` ends it by force. (The window of a Store app: `close --window <title>`.)");

        // A browser or an Electron app is one process with the window and several helpers of the same name without
        // one, which end with it: only the ones with a window are asked, and what is left is said at the end.
        targets = targets.Where(p => !windowless.Contains(p)).ToList();
        pids = targets.Select(p => p.Pid).ToHashSet();

        // A window under a dialog does not close (and .NET's CloseMainWindow gives up on one): the dialog is the
        // thing to answer first.
        if (toClose.FirstOrDefault(w => w.Disabled) is { } blocked)
        {
            ctx.Out.WriteLine($"close: nothing was sent. {Format.Clip(targets.First(p => p.Pid == blocked.Pid).Name, 60)} pid {blocked.Pid} waits at a dialog:");
            foreach (var line in AppDialogs.Over(blocked) ?? []) ctx.Out.WriteLine("  " + line);
            return 1;
        }

        var processes = new List<(Native.ProcessEntry entry, Process? process)>();
        foreach (var p in targets)
        {
            Process? held = null;
            try
            {
                held = Process.GetProcessById(p.Pid);
                _ = held.SafeHandle; // opened now, so that its exit code can be read after it has ended
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                held?.Dispose();
                held = null; // higher rights: its end shows by its disappearance only
            }

            processes.Add((p, held));
        }

        try
        {
            var names = string.Join(", ", toClose.Take(3).Select(w => UiTools.Label(w, 50)));
            ctx.Runtime.Audit.Write($"close: asking {asked} (pid {string.Join(", ", pids)}) to end by closing its window{(toClose.Count == 1 ? "" : "s")} {names}");
            var postedAt = DateTime.Now;
            var refused = toClose.Where(w => !UiTools.Close(w.Hwnd)).Select(w => w.Pid).Distinct().ToList();
            if (refused.Count > 0)
                return ctx.Fail($"close: Windows did not let agentprobe ask pid {string.Join(", ", refused)} to close: it runs with higher rights than agentprobe on the target (run agentprobe elevated there).");

            var sw = Stopwatch.StartNew();
            var blockedSince = TimeSpan.Zero;
            bool Ended((Native.ProcessEntry entry, Process? process) x)
            {
                try
                {
                    return x.process?.HasExited ?? Native.ProcessSnapshot.Take().All(p => p.Pid != x.entry.Pid || p.CreateTime != x.entry.CreateTime);
                }
                catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
                {
                    return false;
                }
            }

            while (sw.Elapsed < timeout && !processes.All(Ended))
            {
                await Task.Delay(200, ctx.Ct);

                // A question it opened ("save changes?") is not answered by waiting: report it once it has been up a moment.
                var disabled = UiTools.EnumerateWindows().Any(w => pids.Contains(w.Pid) && w.Visible && w.Disabled && !UiTools.IsPopup(w));
                blockedSince = disabled ? (blockedSince == TimeSpan.Zero ? sw.Elapsed : blockedSince) : TimeSpan.Zero;
                if (disabled && sw.Elapsed - blockedSince >= TimeSpan.FromSeconds(1)) break;
            }

            var code = 0;
            foreach (var x in processes)
            {
                if (Ended(x))
                {
                    var exit = x.process is { } held ? $", exit code {Native.ProcessDetails.ExitCodeName((uint)held.ExitCode)}" : " (its exit code could not be read)";
                    var after = x.process is { } p && p.ExitTime is var at && at >= postedAt ? $"{Format.Duration(at - postedAt)} after" : $"within {Format.Duration(sw.Elapsed)} of";
                    ctx.Out.WriteLine($"{x.entry.Name} pid {x.entry.Pid} ended {after} its window was asked to close{exit}");
                    continue;
                }

                code = 1;
                var now = UiTools.EnumerateWindows().Where(w => w.Pid == x.entry.Pid && w.Visible && !UiTools.Cloaked(w.Hwnd)).ToList();
                var mine = toClose.Where(w => w.Pid == x.entry.Pid).ToList();
                ctx.Out.WriteLine($"{x.entry.Name} pid {x.entry.Pid} is still running {Format.Duration(sw.Elapsed)} after its window was asked to close; nothing was killed (`kill --pid {x.entry.Pid}` ends it by force).");
                var question = AppDialogs.OfProcess(x.entry.Pid);
                if (question != null)
                {
                    foreach (var line in question) ctx.Out.WriteLine("  " + line);
                }
                else if (mine.All(w => now.All(n => n.Hwnd != w.Hwnd)))
                {
                    ctx.Out.WriteLine($"  its window{(mine.Count == 1 ? " is" : "s are")} no longer shown, and it keeps running: a program that goes on in the background or the notification area when closed (`windows --pid {x.entry.Pid} --all` lists what it has).");
                }
                else
                {
                    ctx.Out.WriteLine($"  its window {string.Join(", ", mine.Where(w => now.Any(n => n.Hwnd == w.Hwnd)).Take(2).Select(w => $"0x{(long)w.Hwnd:X} {UiTools.Label(w, 50)}"))} is still open and takes input: the program did not act on the request, or is still busy with it (--timeout waits longer).");
                }

                foreach (var w in question != null ? [] : now.Where(n => all.All(b => b.Hwnd != n.Hwnd) && (n.Title.Length > 0 || UiTools.Shown(n, Native.Win32.GetForegroundWindow()))).Take(2))
                {
                    ctx.Out.WriteLine($"  + window 0x{(long)w.Hwnd:X} {UiTools.Describe(w.Hwnd)} opened meanwhile, {w.Rect.Width}x{w.Rect.Height}");
                    foreach (var line in UiaTools.Brief(w.Hwnd, 6, out _) ?? []) ctx.Out.WriteLine("      " + Format.Clip(line, 120));
                }
            }

            if (windowless.Count > 0)
            {
                bool Left(Native.ProcessEntry p) => Native.ProcessSnapshot.Take().Any(x => x.Pid == p.Pid && x.CreateTime == p.CreateTime);
                for (var i = 0; code == 0 && i < 8 && windowless.Any(Left); i++) await Task.Delay(250, ctx.Ct); // its helpers end a moment after it
                var left = windowless.Where(Left).ToList();
                ctx.Out.WriteLine(left.Count == 0
                    ? $"({windowless.Count} more of that name had no window; {(windowless.Count == 1 ? "it has" : "they have")} ended too)"
                    : $"({left.Count} more of that name {(left.Count == 1 ? "has" : "have")} no window, {(left.Count == 1 ? "was" : "were")} not asked and still run{(left.Count == 1 ? "s" : "")}: pid {string.Join(", ", left.Take(6).Select(p => p.Pid))}{(left.Count > 6 ? ", ..." : "")})");
            }

            if (elsewhere > 0) ctx.Out.WriteLine($"({elsewhere} more with that name run in another logon session and were left alone)");
            return code;
        }
        finally
        {
            foreach (var (_, process) in processes) process?.Dispose();
        }
    }
}

/// <summary>
/// PowerShell pads table rows with spaces and surrounds output with blank lines. None of that carries information,
/// so it is dropped before it costs tokens: trailing whitespace goes, blank-line runs collapse to one, leading blanks go.
/// </summary>
internal sealed class Squeezer
{
    private bool _started;
    private int _blankRun;

    public string Apply(string text)
    {
        var sb = new StringBuilder(text.Length);
        var lines = text.Split('\n');
        var count = text.EndsWith('\n') ? lines.Length - 1 : lines.Length; // Split leaves one empty piece after a final newline
        for (var i = 0; i < count; i++)
        {
            var line = lines[i].TrimEnd();
            if (line.Length == 0)
            {
                _blankRun++;
                continue;
            }

            if (_started && _blankRun > 0) sb.Append('\n');
            _blankRun = 0;
            _started = true;
            sb.Append(line).Append('\n');
        }

        return sb.ToString();
    }
}

/// <summary>
/// Windows PowerShell writes its error stream as "#&lt; CLIXML" + an XML blob when stderr is redirected.
/// This turns it back into the message a person would see, minus the decoration lines that only cost tokens.
/// </summary>
internal static class PsErrors
{
    /// <summary>A whole error stream. What a program wrote straight to it, between PowerShell's own records, stays where it is.</summary>
    public static string ToPlainText(string stderr)
    {
        var stream = new ClixmlStream();
        return stream.Feed(stderr) + stream.Flush();
    }

    /// <summary>The messages in one &lt;Objs&gt; block.</summary>
    public static string OfBlock(string xml)
    {
        var sb = new StringBuilder();
        foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(xml, "<S S=\"(\\w+)\">(.*?)</S>", System.Text.RegularExpressions.RegexOptions.Singleline))
        {
            if (m.Groups[1].Value is "progress" or "Progress") continue;
            var text = System.Net.WebUtility.HtmlDecode(m.Groups[2].Value);
            text = System.Text.RegularExpressions.Regex.Replace(text, "_x([0-9A-Fa-f]{4})_", x => ((char)Convert.ToInt32(x.Groups[1].Value, 16)).ToString());
            sb.Append(text);
        }

        // Drop the squiggle underline and the CategoryInfo line; keep message, position and error id.
        var lines = sb.ToString().Replace("\r\n", "\n").Split('\n')
            .Where(l => !l.TrimStart().StartsWith("+ ~", StringComparison.Ordinal) && !l.TrimStart().StartsWith("+ CategoryInfo", StringComparison.Ordinal));
        return string.Join('\n', lines).TrimEnd() + "\n";
    }

    /// <summary>
    /// The same error from the same place of a script, over and over (a loop in which one step fails), is printed
    /// once, followed by a line that says how many more came and gives the last one's message. An error record is
    /// the lines up to "+ FullyQualifiedErrorId : ..."; it is the same error when that line, the position line and
    /// the quoted code are the same (the message may name a different file each time).
    /// </summary>
    public static string FoldRepeats(string text)
    {
        var lines = text.Replace("\r\n", "\n").Split('\n');
        var records = new List<(int from, int to, string key, string message)>();
        var start = 0;
        for (var i = 0; i < lines.Length; i++)
        {
            if (!lines[i].TrimStart().StartsWith("+ FullyQualifiedErrorId", StringComparison.Ordinal)) continue;
            var firstPlus = i;
            while (firstPlus - 1 >= start && lines[firstPlus - 1].TrimStart().StartsWith('+')) firstPlus--;
            var position = firstPlus - 1; // "At line:2 char:32" in the PC's language
            if (position < start)
            {
                start = i + 1;
                continue;
            }

            // At most a few lines of message before the position: anything earlier stays outside the record.
            var from = position;
            while (from - 1 >= start && position - from < 4 && lines[from - 1].Trim().Length > 0) from--;
            var key = lines[position].Trim() + "\n" + string.Join("\n", lines[firstPlus..(i + 1)].Where(l => !l.TrimStart().StartsWith("+ CategoryInfo", StringComparison.Ordinal)).Select(l => l.Trim()));
            records.Add((from, i, key, string.Join(" ", lines[from..position].Select(l => l.Trim()))));
            start = i + 1;
        }

        var groups = records.GroupBy(r => r.key).Where(g => g.Count() >= 3).ToDictionary(g => g.Key, g => g.ToList());
        if (groups.Count == 0) return text;
        var drop = new HashSet<int>();
        var after = new Dictionary<int, string>();
        foreach (var (_, list) in groups)
        {
            foreach (var r in list.Skip(1))
                for (var i = r.from; i <= r.to; i++) drop.Add(i);
            after[list[0].to] = $"[the same error from the same place came {list.Count - 1} more times (x{list.Count} in all); the last one: {Util.Format.Clip(list[^1].message, 200).TrimEnd('.')}. --no-fold prints each]";
        }

        var sb = new StringBuilder();
        for (var i = 0; i < lines.Length; i++)
        {
            if (drop.Contains(i))
            {
                if (i + 1 < lines.Length && lines[i + 1].Trim().Length == 0) i++; // and the blank line after it
                continue;
            }

            sb.Append(lines[i]);
            if (i < lines.Length - 1) sb.Append('\n');
            if (after.TryGetValue(i, out var note)) sb.Append(note).Append('\n');
        }

        return sb.ToString();
    }
}

/// <summary>
/// The error stream of a job as it comes, turned from Windows PowerShell's CLIXML ("#&lt; CLIXML" and one
/// &lt;Objs&gt; block per record) into the messages a person would read. Text that is not CLIXML passes as it is.
/// </summary>
internal sealed class ClixmlStream
{
    private readonly StringBuilder _held = new();
    private bool _xml;

    public string Feed(string text)
    {
        lock (_held)
        {
            _held.Append(text);
            var s = _held.ToString();
            var output = new StringBuilder();
            var marker = s.IndexOf("#< CLIXML", StringComparison.Ordinal);
            if (!_xml && marker < 0)
            {
                // Plain text, but a marker may be arriving in pieces: hold back a last line that could be its start.
                var cut = s.LastIndexOf('\n') + 1;
                var tail = s[cut..];
                if (tail.Length > 0 && "#< CLIXML".StartsWith(tail, StringComparison.Ordinal))
                {
                    _held.Clear().Append(tail);
                    return s[..cut];
                }

                _held.Clear();
                return s;
            }

            if (marker >= 0)
            {
                output.Append(s, 0, marker);
                var lineEnd = s.IndexOf('\n', marker);
                s = lineEnd < 0 ? "" : s[(lineEnd + 1)..];
                _xml = true;
            }

            while (true)
            {
                var start = s.IndexOf("<Objs", StringComparison.Ordinal);
                var end = start < 0 ? -1 : s.IndexOf("</Objs>", start, StringComparison.Ordinal);
                if (end < 0) break;
                output.Append(s, 0, start);
                var block = s[start..(end + 7)];
                var plain = PsErrors.OfBlock(block);
                if (plain.Trim().Length > 0) output.Append(plain.TrimEnd('\n')).Append('\n');
                s = s[(end + 7)..].TrimStart('\r', '\n');
            }

            // Whole lines that are not part of a block are passed on now; a block that is still arriving is kept, and
            // one that never ends would grow without bound, so past 1 MB it is passed on as it is.
            var open = s.IndexOf("<Objs", StringComparison.Ordinal);
            var lines = (open < 0 ? s : s[..open]).LastIndexOf('\n') + 1;
            if (lines > 0)
            {
                output.Append(s, 0, lines);
                s = s[lines..];
            }

            if (s.Length > 1 << 20)
            {
                output.Append(s);
                s = "";
            }

            _held.Clear().Append(s);
            return output.ToString();
        }
    }

    public string Flush()
    {
        lock (_held)
        {
            var rest = _held.ToString();
            _held.Clear();
            var open = rest.IndexOf("<Objs", StringComparison.Ordinal);
            return _xml && open >= 0 ? rest[..open] + PsErrors.OfBlock(rest[open..]) : rest; // a block that was cut off (PowerShell was ended)
        }
    }
}

/// <summary>
/// The error text of a command until it ends: all of it, or, past 2 million characters, its beginning and its end
/// (why a command failed is mostly in its last lines) with the number that was left out in between.
/// </summary>
internal sealed class ErrorText
{
    private const int Part = 1_000_000;
    private readonly ClixmlStream _records = new();
    private readonly StringBuilder _first = new();
    private readonly StringBuilder _last = new();
    private long _left;

    public void Append(string text) => Keep(_records.Feed(text));

    private void Keep(string text)
    {
        if (_last.Length == 0 && _first.Length + text.Length <= Part)
        {
            _first.Append(text);
            return;
        }

        _last.Append(text);
        if (_last.Length > 2 * Part) Cut();
    }

    private void Cut()
    {
        var cut = _last.Length - Part;
        if (cut <= 0) return;
        for (var i = cut; i < Math.Min(_last.Length, cut + 20_000); i++) // to the start of a line, when one is near
        {
            if (_last[i - 1] != '\n') continue;
            cut = i;
            break;
        }

        _last.Remove(0, cut);
        _left += cut;
    }

    public string Finish()
    {
        Keep(_records.Flush());
        if (_last.Length == 0) return _first.ToString();
        Cut();
        return _first + (_left > 0 ? $"{(_first.Length > 0 && _first[^1] != '\n' ? "\n" : "")}[{_left} characters of the error output are left out here: its beginning and its end are kept]\n" : "") + _last;
    }
}

/// <summary>grep / head / tail applied on the target, so only the lines that matter cross the network.</summary>
internal static class TextFilter
{
    public static string Apply(string text, string? grep, int? head, int? tail, TextWriter err)
    {
        if (grep == null && head == null && tail == null) return text;
        IEnumerable<string> lines = text.Split('\n');
        if (text.EndsWith('\n')) lines = lines.SkipLast(1);
        if (grep != null)
        {
            try
            {
                var re = new System.Text.RegularExpressions.Regex(grep, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
                lines = lines.Where(l => re.IsMatch(l));
            }
            catch (ArgumentException ex)
            {
                throw new UsageException("bad --grep pattern: " + ex.Message);
            }
        }

        if (head is { } h) lines = lines.Take(h);
        if (tail is { } t) lines = lines.TakeLast(t);
        var result = string.Join('\n', lines);
        return result.Length > 0 ? result + "\n" : "";
    }
}
