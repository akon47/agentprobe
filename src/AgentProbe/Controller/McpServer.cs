using System.Text;
using System.Text.Json;
using AgentProbe.Tools;
using AgentProbe.Transport;

namespace AgentProbe.Controller;

/// <summary>Turns one typed command line ("ps --top 5", "exec Get-Date") into a tool name and arguments.</summary>
internal static class CommandLine
{
    public static (Tool? tool, string[] args, string? error) Parse(string line)
    {
        var tokens = Tokenize(line);
        if (tokens.Count > 1 && tokens[0].text.Equals(AppInfo.Name, StringComparison.OrdinalIgnoreCase)) tokens.RemoveAt(0);
        if (tokens.Count == 0) return (null, [], "Type a command, for example: triage");
        var name = tokens[0].text.ToLowerInvariant();
        if (ToolRegistry.Find(name) is not { } tool)
            return (null, [], $"'{name}' is not a command that runs on a target. Try: triage, ps, top, proc <name>, exec <powershell>, events, windows ...");

        if (tool.Name is "exec" or "start")
        {
            // Options first, then the command text.
            var options = new List<string>();
            var quietOk = false;
            var i = 1;
            while (i < tokens.Count && ExecOption(tool.Name, line, tokens[i]) is > 0 and var words)
            {
                if (i + words > tokens.Count) return (tool, [], $"{tool.Name}: {tokens[i].text} needs a value after it. Nothing was run.");
                var option = words == 2 ? [tokens[i].text, tokens[i + 1].text] : tokens[i].text.Split('=', 2);
                if (option[0] == "--reattach") return (tool, [], "exec: --reattach is for the command line (a terminal); it does nothing here. Nothing was run.");
                if (option[0] == "--quiet-ok") quietOk = true;
                else options.AddRange(option);
                i += words;
            }

            if (quietOk) options.Insert(0, "--quiet-ok"); // first, where the caller takes it out again: it is not sent to the target
            if (i >= tokens.Count) return (tool, [], $"{tool.Name}: no command given.");
            if (tool.Name == "start" && tokens[i].text is "--exe" or "--lnk")
            {
                // start --exe <path> [args] / --lnk <shortcut> [args]: the program itself, with the words after
                // the path as its arguments.
                if (Unreadable(tokens) is { } notRead) return (tool, [], $"start: {notRead} Nothing was run.");
                if (i + 1 >= tokens.Count) return (tool, [], $"start: {tokens[i].text} needs a path on the target.");
                return (tool, [.. options, tokens[i].text, tokens[i + 1].text, "--", .. tokens.Skip(i + 2).Select(t => t.text)], null);
            }

            if ((Unreadable(tokens.Take(i)) ?? "") is { Length: > 0 } wrong) return (tool, [], $"{tool.Name}: {wrong} Nothing was run.");
            if (CommandText(line[tokens[i].start..], out wrong) is not { } text) return (tool, [], $"{tool.Name}: {wrong} Nothing was run.");
            return (tool, [.. options, "--script", text], null);
        }

        return Unreadable(tokens) is { } unreadable ? (tool, [], $"{tool.Name}: {unreadable} Nothing was run.") : (tool, [.. tokens.Skip(1).Select(t => t.text)], null);
    }

    /// <summary>
    /// How many words an option of exec or start takes (with its value; 1 for <c>--timeout=5s</c>): 0 when the word is
    /// none, and the command text starts there. Everything that reads such a line asks here.
    /// </summary>
    internal static int ExecOption(string tool, string word)
    {
        static bool Valued(string tool, string name) => name is "--shell" or "--cwd" or "--timeout" or "--name" || (tool == "exec" ? name == "--reattach" : name is "--env" or "--replace" or "--replace-wait");
        if (tool == "exec" ? word is "--quiet-ok" or "--no-fold" : word is "--dismiss-firewall" or "--measure" or "--unelevated") return 1;
        if (Valued(tool, word)) return 2;
        return word.IndexOf('=') is > 0 and var eq && Valued(tool, word[..eq]) ? 1 : 0;
    }

    /// <summary>The same for a word of a typed line: one in quotes is no option.</summary>
    internal static int ExecOption(string tool, string line, (string text, int start, string? problem) token) => line[token.start] == '-' ? ExecOption(tool, token.text) : 0;

    private const string EscapedQuote = "\\\" is not a quote inside \"...\" here, so the text would arrive without it. Put the text in single quotes: '{\"a\": 1}' ('' is a ' inside them).";

    private static string Unclosed(char quote) => $"a quote ({quote}) is opened and not closed." + (quote == '\'' ? " (Text with an apostrophe goes in double quotes.)" : "");

    /// <summary>Why one of these words cannot be read as it was meant, or null.</summary>
    internal static string? Unreadable(IEnumerable<(string text, int start, string? problem)> tokens) => tokens.Select(t => t.problem).FirstOrDefault(p => p != null);

    /// <summary>
    /// The command text of exec and start, from where it begins to the end of the line: as it stands, with the quotes
    /// the target's shell is to read. Given in one pair of quotes, as it is typed in a shell, it is what is inside
    /// them, where a doubled quote is one. Null, with the reason, when the quotes do not say what was meant.
    /// </summary>
    internal static string? CommandText(string rest, out string why)
    {
        why = "";
        rest = rest.Trim();
        if (rest.Length == 0 || rest[0] is not ('"' or '\'')) return rest;
        var quote = rest[0];
        var inside = new StringBuilder();
        for (var i = 1; i < rest.Length; i++)
        {
            if (rest[i] != quote) inside.Append(rest[i]);
            else if (i + 1 < rest.Length && rest[i + 1] == quote) inside.Append(rest[i++]);
            else if (IsEscaped(rest, i))
            {
                why = EscapedQuote;
                return null;
            }
            else return i == rest.Length - 1 ? inside.ToString() : rest;
        }

        why = Unclosed(quote);
        return null;
    }

    /// <summary>Is the double quote at <paramref name="i"/>, which would close a text, meant as \"? Not at the end of a word: "C:\My App\" is a folder.</summary>
    private static bool IsEscaped(string line, int i) => line[i] == '"' && line[i - 1] == '\\' && i + 1 < line.Length && !char.IsWhiteSpace(line[i + 1]);

    /// <summary>
    /// Splits into words, honoring double and single quotes (inside them a doubled quote is one); remembers where each
    /// word starts, and what is wrong with its quotes, if anything.
    /// </summary>
    internal static List<(string text, int start, string? problem)> Tokenize(string line)
    {
        var result = new List<(string, int, string?)>();
        var sb = new StringBuilder();
        var start = -1;
        var quote = '\0';
        string? problem = null;
        for (var i = 0; i < line.Length; i++)
        {
            var ch = line[i];
            if (quote != '\0')
            {
                if (ch != quote) sb.Append(ch);
                else if (i + 1 < line.Length && line[i + 1] == quote) sb.Append(line[i++]);
                else
                {
                    if (IsEscaped(line, i)) problem ??= EscapedQuote;
                    quote = '\0';
                }
            }
            else if (ch is '"' or '\'')
            {
                if (ch == '"' && start >= 0 && sb.Length > 0 && sb.ToString().All(c => c == '\\')) problem ??= EscapedQuote; // \"text\"
                if (start < 0) start = i;
                quote = ch;
            }
            else if (char.IsWhiteSpace(ch))
            {
                if (start >= 0)
                {
                    result.Add((sb.ToString(), start, problem));
                    sb.Clear();
                    start = -1;
                    problem = null;
                }
            }
            else
            {
                if (start < 0) start = i;
                sb.Append(ch);
            }
        }

        if (quote != '\0') problem ??= Unclosed(quote);
        if (start >= 0) result.Add((sb.ToString(), start, problem));
        return result;
    }
}

/// <summary>
/// <c>agentprobe mcp</c>: a Model Context Protocol server over stdio, for agents that are set up through MCP.
/// <para>
/// It is deliberately thin. Tool definitions are loaded into an agent's context on every turn, so instead of one MCP
/// tool per diagnostic there are four: list targets, run any agentprobe command line, take a screenshot (returned as
/// an image), and read the guide. The server's instructions also tell the agent where the exe is, so an agent with a
/// shell can switch to the CLI, where output can be piped, filtered and saved.
/// </para>
/// </summary>
internal static class McpServer
{
    private static readonly SemaphoreSlim WriteLock = new(1, 1);
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, CancellationTokenSource> Calls = new(); // by the id of the request
    private static Stream _stdout = Stream.Null;

    /// <summary>The versions of the protocol whose messages this server speaks (it uses only what they have in common), newest first.</summary>
    private static readonly string[] Protocols = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

    public static async Task<int> RunAsync()
    {
        _stdout = Console.OpenStandardOutput();
        Cli.StdinTaken = true; // stdin carries the protocol: `exec -` must not read a script from it
        using var reader = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false));
        var pending = new List<Task>();
        while (await reader.ReadLineAsync() is { } line)
        {
            if (line.Length == 0) continue;
            JsonDocument doc;
            try
            {
                doc = JsonDocument.Parse(line);
            }
            catch (JsonException)
            {
                await ReplyAsync(null, w => Error(w, -32700, "Parse error"));
                continue;
            }

            // Calls may take minutes (a remote command): never block the read loop on them. Which call is running is
            // noted here, in the order the messages came, so that a cancel right behind its call finds it.
            var root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("method", out var what) && Text(what) == "notifications/cancelled")
            {
                if (root.TryGetProperty("params", out var about) && about.ValueKind == JsonValueKind.Object && about.TryGetProperty("requestId", out var which) && Calls.TryGetValue(which.GetRawText(), out var running)) running.Cancel();
                doc.Dispose();
                continue;
            }

            CancellationTokenSource? cts = null;
            var key = root.ValueKind == JsonValueKind.Object && root.TryGetProperty("id", out var callId) ? callId.GetRawText() : null;
            if (key != null) Calls[key] = cts = new CancellationTokenSource();
            pending.Add(Task.Run(async () =>
            {
                try
                {
                    using (doc) await HandleAsync(root, cts);
                }
                finally
                {
                    if (key != null) Calls.TryRemove(new KeyValuePair<string, CancellationTokenSource>(key, cts!));
                }
            }));
            pending.RemoveAll(t => t.IsCompleted);
        }

        // The client closed stdin: let calls that are still running send their answers before exiting.
        await Task.WhenAll(pending);
        return 0;
    }

    private static async Task HandleAsync(JsonElement msg, CancellationTokenSource? cts)
    {
        if (msg.ValueKind != JsonValueKind.Object)
        {
            await ReplyAsync(null, w => Error(w, -32600, "Invalid Request: one JSON object per line"));
            return;
        }

        var hasId = msg.TryGetProperty("id", out var id);
        var hasMethod = msg.TryGetProperty("method", out var m);
        if (!hasMethod || !hasId) return; // a response or a notification: nothing to answer
        if (Text(m) is not { } method)
        {
            await ReplyAsync(id, w => Error(w, -32600, "Invalid Request: method must be a string"));
            return;
        }

        msg.TryGetProperty("params", out var p);
        var cancelled = cts?.Token ?? CancellationToken.None;
        Cli.CallCancelled.Value = cancelled;
        try
        {
            switch (method)
            {
                case "initialize":
                    var version = p.ValueKind == JsonValueKind.Object && p.TryGetProperty("protocolVersion", out var v) ? v.GetString() : null;
                    await ReplyAsync(id, w => Result(w, r =>
                    {
                        r.WriteString("protocolVersion", version != null && Protocols.Contains(version) ? version : Protocols[0]); // one it does not know: the client decides
                        r.WriteStartObject("capabilities");
                        r.WriteStartObject("tools");
                        r.WriteEndObject();
                        r.WriteEndObject();
                        r.WriteStartObject("serverInfo");
                        r.WriteString("name", AppInfo.Name);
                        r.WriteString("version", AppInfo.Version);
                        r.WriteEndObject();
                        r.WriteString("instructions", Instructions());
                    }));
                    break;
                case "ping":
                    await ReplyAsync(id, w => Result(w, _ => { }));
                    break;
                case "tools/list":
                    await ReplyAsync(id, w => Result(w, WriteTools));
                    break;
                case "tools/call":
                    await CallAsync(id, p);
                    break;
                default:
                    await ReplyAsync(id, w => Error(w, -32601, $"Method not found: {method}"));
                    break;
            }
        }
        catch (OperationCanceledException) when (cancelled.IsCancellationRequested)
        {
            // The client asked for this and expects no answer to the call.
        }
        catch (ArgumentTypeException ex)
        {
            await ReplyAsync(id, w => Error(w, -32602, ex.Message));
        }
        catch (Exception ex)
        {
            await ReplyAsync(id, w => Error(w, -32603, ex.Message));
        }
    }

    /// <summary>A JSON string's text, or null for anything else (a string that is not valid text included).</summary>
    private static string? Text(JsonElement value)
    {
        try
        {
            return value.ValueKind == JsonValueKind.String ? value.GetString() : null;
        }
        catch (InvalidOperationException)
        {
            return null; // half of a surrogate pair
        }
    }

    private sealed class ArgumentTypeException(string message) : Exception(message);

    private static string Instructions()
    {
        var exe = $"\"{AppInfo.ExePath}\"";
        return "agentprobe debugs and tests other Windows PCs that a person shared with this developer PC. " +
               "The person there sees on the screen what you run; whatever changes something, reads a file, takes a picture or sends input is logged there too.\n" +
               $"If you can run shell commands, prefer the CLI over these tools: {exe} <command>. It is the same tool, " +
               "and its output can be piped, filtered and saved to files instead of filling your context.\n" +
               $"Start with `{exe} guide` (or the `guide` tool), then `list`, then `triage`. " +
               "Typical commands: triage, ps, top, proc <name>, threads <pid>, modules <pid>, handles <pid>, mem, sys, events, crashes, " +
               "dbg, watch start <name> / watch, deps <exe>, compare <target> local, exec '<powershell>', start/logs/kill, push/pull, " +
               "windows, ui <window>, screenshot, click/touch/type/key, wait, history, reboot --wait, end. `help <command>` shows options.";
    }

    private static void WriteTools(Utf8JsonWriter w)
    {
        w.WriteStartArray("tools");
        Tool(w, "list_targets", "List the Windows PCs currently shared with this developer PC (name, user, rights, state, last command).", s =>
        {
            Prop(s, "all", "boolean", "Also show PCs that went offline, with when they were last seen.");
        });
        Tool(w, "run",
            "Run one agentprobe command on a shared PC and return its compact text output. " +
            "Examples: 'triage', 'ps --top 10', 'proc MyApp', 'events --since 30m', 'watch start MyApp', 'exec Get-Service Spooler', 'help exec'. " +
            "Call `guide` first to learn which command answers which question. " +
            "Several lines are run as steps, stopping at the first that fails: only the output of steps that start with 'show ' and of the failed one comes back ('help run').", s =>
        {
            Prop(s, "command", "string", "The command line, without the leading 'agentprobe'. One per line for several steps.");
            Prop(s, "target", "string", "Target name (see list_targets). Omit when only one PC is shared. 'all' or 'LAB-*' run on several and group identical results.");
        }, "command");
        Tool(w, "screenshot", "Capture a shared PC's screen and return it as an image. Use `run` with 'windows' first when you only need to know which windows exist.", s =>
        {
            Prop(s, "target", "string", "Target name. Omit when only one PC is shared.");
            Prop(s, "window", "string", "Capture just the window whose title contains this text.");
            Prop(s, "scale", "number", "Shrink factor, 0.1 to 1. Default 0.5; smaller images cost less to read.");
            Prop(s, "diff", "boolean", "Only the part that changed since the previous screenshot of the same area; no image at all when nothing changed.");
        });
        Tool(w, "guide", "How to use agentprobe: which command answers which question, and the rules. Short; it lists topics to read when needed.", s =>
        {
            Prop(s, "topic", "string", "A topic the guide lists (ui, exec, ...), or 'all'. Omit for the core guide.");
        });
        w.WriteEndArray();
    }

    private static void Tool(Utf8JsonWriter w, string name, string description, Action<Utf8JsonWriter> properties, params string[] required)
    {
        w.WriteStartObject();
        w.WriteString("name", name);
        w.WriteString("description", description);
        w.WriteStartObject("inputSchema");
        w.WriteString("type", "object");
        w.WriteStartObject("properties");
        properties(w);
        w.WriteEndObject();
        w.WriteStartArray("required");
        foreach (var r in required) w.WriteStringValue(r);
        w.WriteEndArray();
        w.WriteEndObject();

        // Hints for the client's own questions to its user: only `run` can change a PC.
        w.WriteStartObject("annotations");
        w.WriteBoolean("readOnlyHint", name != "run");
        if (name == "run") w.WriteBoolean("destructiveHint", true);
        w.WriteBoolean("openWorldHint", false);
        w.WriteEndObject();
        w.WriteEndObject();
    }

    private static void Prop(Utf8JsonWriter w, string name, string type, string description)
    {
        w.WriteStartObject(name);
        w.WriteString("type", type);
        w.WriteString("description", description);
        w.WriteEndObject();
    }

    /// <summary>A text argument, or null when it is not given. One of another type is refused: a target given as a list would be dropped, and the command would run on another PC.</summary>
    private static string? Arg(JsonElement args, string name)
    {
        if (args.ValueKind != JsonValueKind.Object || !args.TryGetProperty(name, out var v) || v.ValueKind == JsonValueKind.Null) return null;
        return Text(v) ?? throw new ArgumentTypeException($"{name} must be a string, for example \"{name}\": \"{(name == "target" ? "LAB-PC01" : "text")}\". Nothing was run.");
    }

    private static bool Flag(JsonElement args, string name)
    {
        if (args.ValueKind != JsonValueKind.Object || !args.TryGetProperty(name, out var v) || v.ValueKind == JsonValueKind.Null) return false;
        return v.ValueKind is JsonValueKind.True or JsonValueKind.False ? v.ValueKind == JsonValueKind.True : throw new ArgumentTypeException($"{name} must be true or false. Nothing was run.");
    }

    private static double Number(JsonElement args, string name, double fallback)
    {
        if (args.ValueKind != JsonValueKind.Object || !args.TryGetProperty(name, out var v) || v.ValueKind == JsonValueKind.Null) return fallback;
        return v.ValueKind == JsonValueKind.Number && v.TryGetDouble(out var number) ? number : throw new ArgumentTypeException($"{name} must be a number. Nothing was run.");
    }

    private static async Task CallAsync(JsonElement id, JsonElement p)
    {
        var name = p.ValueKind == JsonValueKind.Object && p.TryGetProperty("name", out var n) ? n.GetString() : null;
        var args = p.ValueKind == JsonValueKind.Object && p.TryGetProperty("arguments", out var a) ? a : default;
        switch (name)
        {
            case "guide":
            {
                var guide = Cli.Guide(Arg(args, "topic"), out var known);
                await TextAsync(id, guide, !known);
                return;
            }

            case "list_targets":
            {
                var (code, text) = await CapturedAsync(into => Cli.DaemonAsync(new PipeMsg { Op = "list", Args = Flag(args, "all") ? ["--all"] : [] }, "list", true, into));
                await TextAsync(id, text, code != 0);
                return;
            }

            case "run":
            {
                var command = (Arg(args, "command") ?? "").Trim();
                if (command.Contains('\n'))
                {
                    // Several lines: steps, run in order until one fails.
                    var report = new StringWriter { NewLine = "\n" };
                    var stepsCode = await Steps.RunTextAsync(command, Arg(args, "target") ?? Cli.DefaultTarget(), report);
                    await TextAsync(id, report.ToString().TrimEnd() + (stepsCode != 0 ? $"\n[exit {stepsCode}]" : ""), stepsCode is 2 or 3 or 75);
                    return;
                }

                var first = command.TrimStart().Split(' ', 2)[0].ToLowerInvariant();
                if (first is "guide")
                {
                    var guide = Cli.Guide(command.Split(' ', StringSplitOptions.RemoveEmptyEntries).Skip(1).FirstOrDefault(), out var known);
                    await TextAsync(id, guide, !known);
                    return;
                }

                if (first is "help")
                {
                    var topic = command.TrimStart().Split(' ', StringSplitOptions.RemoveEmptyEntries).Skip(1).FirstOrDefault();
                    var help = topic == null ? ToolRegistry.HelpList() + "\nhelp <command> shows options." : Cli.HelpFor(topic);
                    await TextAsync(id, help ?? Cli.UnknownCommandText(topic!), help == null);
                    return;
                }

                // Everything else is read and run by the code that runs the command line, so that a command means
                // the same here as in a shell: -t after the command, exec's quoted command, pull's local path,
                // compare, name, an option that is not known, a long answer that is saved to a file.
                var (code, text, ran) = await Steps.RunLineAsync(command, Arg(args, "target"));
                if (code != 0) text = text.TrimEnd() + $"\n[exit {code}]";
                // For exec/start (and result, which gives theirs again) a non-zero code is the remote program's own result,
                // not a failure of this tool; 75 is one when the answer says that the connection was lost.
                var programs = ran is "exec" or "start" or "result";
                await TextAsync(id, text, programs ? code == 75 && (text.Contains("[connection to ", StringComparison.Ordinal) || text.Contains("[agentprobe", StringComparison.Ordinal)) : code is 2 or 3 or 75);
                return;
            }

            case "screenshot":
            {
                var file = Path.Combine(Path.GetTempPath(), $"{AppInfo.Name}-mcp-{Guid.NewGuid():N}.png");
                var shotArgs = new List<string> { "--scale", Math.Clamp(Number(args, "scale", 0.5), 0.1, 1).ToString(System.Globalization.CultureInfo.InvariantCulture) };
                if (Arg(args, "window") is { } window) shotArgs.Add("--window=" + window);
                if (Flag(args, "diff")) shotArgs.Add("--diff");
                var target = Arg(args, "target") ?? Cli.DefaultTarget();
                try
                {
                    var (code, text) = await CapturedAsync(async into =>
                    {
                        var (exit, said) = await ClientSide.RemoteAsync(target, "screenshot", [.. shotArgs], file);
                        into.Write(said);
                        return exit;
                    });
                    if (code != 0 || !File.Exists(file))
                    {
                        await TextAsync(id, text, code != 0); // no file and no error: nothing changed since the last one (--diff)
                        return;
                    }

                    var png = Convert.ToBase64String(await File.ReadAllBytesAsync(file));
                    var note = string.Join('\n', text.Split('\n').Where(l => l.Length > 0 && !l.StartsWith("saved:", StringComparison.Ordinal)));
                    await ReplyAsync(id, w => Result(w, r =>
                    {
                        r.WriteStartArray("content");
                        r.WriteStartObject();
                        r.WriteString("type", "image");
                        r.WriteString("data", png);
                        r.WriteString("mimeType", "image/png");
                        r.WriteEndObject();
                        r.WriteStartObject();
                        r.WriteString("type", "text");
                        r.WriteString("text", note);
                        r.WriteEndObject();
                        r.WriteEndArray();
                    }));
                }
                finally
                {
                    File.Delete(file);
                }

                return;
            }

            default:
                await ReplyAsync(id, w => Error(w, -32602, $"Unknown tool: {name}"));
                return;
        }
    }

    /// <summary>Runs a command with everything it says in the answer, also what goes to the console (that the background process could not be reached).</summary>
    private static async Task<(int code, string text)> CapturedAsync(Func<TextWriter, Task<int>> run)
    {
        var text = new StringWriter { NewLine = "\n" };
        using (ConsoleCapture.Begin(text, text)) return (await run(text), text.ToString());
    }

    private static Task TextAsync(JsonElement id, string text, bool isError) => ReplyAsync(id, w => Result(w, r =>
    {
        r.WriteStartArray("content");
        r.WriteStartObject();
        r.WriteString("type", "text");
        r.WriteString("text", text.Length > 0 ? text : "(no output)");
        r.WriteEndObject();
        r.WriteEndArray();
        if (isError) r.WriteBoolean("isError", true);
    }));

    private static void Result(Utf8JsonWriter w, Action<Utf8JsonWriter> body)
    {
        w.WriteStartObject("result");
        body(w);
        w.WriteEndObject();
    }

    private static void Error(Utf8JsonWriter w, int code, string message)
    {
        w.WriteStartObject("error");
        w.WriteNumber("code", code);
        w.WriteString("message", message);
        w.WriteEndObject();
    }

    private static async Task ReplyAsync(JsonElement? id, Action<Utf8JsonWriter> body)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("jsonrpc", "2.0");
            if (id is { } value)
            {
                w.WritePropertyName("id");
                value.WriteTo(w);
            }
            else
            {
                w.WriteNull("id");
            }

            body(w);
            w.WriteEndObject();
        }

        ms.WriteByte((byte)'\n');
        await WriteLock.WaitAsync();
        try
        {
            await _stdout.WriteAsync(ms.GetBuffer().AsMemory(0, (int)ms.Length));
            await _stdout.FlushAsync();
        }
        finally
        {
            WriteLock.Release();
        }
    }
}
