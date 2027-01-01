using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using AgentProbe.Util;

namespace AgentProbe.Tools;

internal sealed class EventRecord
{
    public DateTime TimeUtc { get; set; }

    public int Level { get; set; }

    public string Log { get; set; } = "";

    public string Provider { get; set; } = "";

    /// <summary>The classic event source name a provider also has (BugCheck for WER-SystemErrorReporting), or "".</summary>
    public string SourceName { get; set; } = "";

    public int Id { get; set; }

    public long RecordId { get; set; }

    public string Message { get; set; } = "";

    /// <summary>True when <see cref="Message"/> is the provider's own text, not the event's data put together.</summary>
    public bool Rendered { get; set; }

    public List<(string name, string value)> Data { get; } = [];

    public byte[] Binary { get; set; } = [];

    public string? Field(string name, int index)
        => Data.FirstOrDefault(d => d.name.Equals(name, StringComparison.OrdinalIgnoreCase)).value ?? (index < Data.Count ? Data[index].value : null);

    public bool Is(string provider, int id) => Id == id && Provider.Equals(provider, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// EventLog 6008 ("the previous system shutdown was unexpected"): the last time the PC stamped that it was alive.
    /// Read from the event's binary data (a SYSTEMTIME in UTC), not from the message, whose date and time are
    /// written in the PC's language (with direction marks, and "오후 7:13" for 19:13 on a Korean PC).
    /// </summary>
    public DateTime? LastAliveUtc()
    {
        if (!Is("EventLog", 6008)) return null;
        if (Binary.Length >= 32 && SystemTime(Binary, 16) is { } utc) return utc;
        var text = string.Join(' ', Data.Take(2).Select(d => d.value).Reverse());
        return DateTime.TryParse(text, Lang.PcCulture, DateTimeStyles.AssumeLocal | DateTimeStyles.AdjustToUniversal, out var t) ? t : null;
    }

    private static DateTime? SystemTime(byte[] b, int at)
    {
        int W(int i) => BitConverter.ToUInt16(b, at + (i * 2));
        try
        {
            return new DateTime(W(0), W(1), W(3), W(4), W(5), W(6), W(7), DateTimeKind.Utc);
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }
}

/// <summary>Windows event logs, filtered on the target so only the relevant few lines come back.</summary>
internal static partial class EventTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("events", "Logs", "Windows event log entries, filtered (default: errors of the last hour)",
            """
            events [--since 1h] [--level error|warning|info] [--log Application,System | --all-logs] [--provider NAME[,NAME]]
                   [--id 41,6008] [--grep REGEX] [--max 30] [--long] [--data]
              One line per event, newest first: time, level, source, id, start of the message. --long prints whole
              messages, --data the event's own fields as Name=Value (what the message leaves out: Kernel-Power 41's
              BugcheckCode, PowerButtonTimestamp, ...). Other logs work too: --log Microsoft-Windows-Kernel-PnP/Configuration.
              --all-logs searches every log of the PC that holds events. A provider can be given by its classic source
              name (BugCheck); when nothing is found the answer says whether each provider exists on this PC.
              --grep looks in the message and the provider's name, with --data in the event's own fields too.
            events --around TIME[,TIME...] [--max 12] [--before 2m] [--after 30s] [--all-logs] [--level ..] [--per-window 3]
            events --around unexpected [--since 30d] ...      the unexpected ends `boots` lists
            events --around-file FILE ...                      times in a file on the target, one per line
              "What happened in every log around these moments?" TIME is 2026-11-24 06:35:22, 11-24 06:35:22 or
              06:35:22 (the last time it was that late), local time. Each window runs from --before ahead of the time to --after past it; for
              `unexpected` from --before ahead of the last-alive stamp to the next start. All levels unless --level says
              otherwise; --provider, --id, --grep, --long and --data work as above. The answer counts which (log, provider, id) came up in how many windows, then the last events of
              each window (newest windows first) and which windows had no event at all.
            """, EventsAsync) { Quiet = true },
        new("crashes", "Logs", "Recent application crashes and hangs, with faulting module and exception code",
            """
            crashes [--since 7d] [--max 20] [name]
              From Application Error / .NET Runtime / Application Hang events, plus crash dump files Windows kept
              (%LOCALAPPDATA%\CrashDumps). A .NET app's exception, its Environment.FailFast and a .NET app that its
              host could not start are the .NET lines; one crash often has a CRASH line too.
            crashes --why [name]
              Reads the newest of those dump files (of that app) where it lies: the exception, where it happened,
              the crashed thread's stack, and a .NET exception with its message and stack (see `help dump`).
              No dump there? Windows keeps none unless told to: `crashdumps on [app.exe] --full`, then reproduce.
            crashes --system [--since 30d]
              The PC as a whole: blue screens and resets. Unexpected shutdowns and what Kernel-Power 41 recorded about
              them, bugchecks, kernel dumps, whether a dump could have been written (dump settings, page file, volmgr
              errors), hardware errors (WHEA), Startup Repair. Ends with what that evidence is consistent with and what
              it cannot rule out. `boots` lists the starts and how each ended.
            """, CrashesAsync) { Quiet = true },
    ];

    public static List<EventRecord> Query(string log, string xpath, int max) => Query(log, xpath, max, out _);

    /// <summary>
    /// Reads events through the event log API, newest first unless <paramref name="newestFirst"/> is false.
    /// <paramref name="error"/> is set when the log could not be read, or not to the end. Messages are formatted
    /// for the events <paramref name="withMessage"/> picks (all by default): formatting is the slow part.
    /// </summary>
    public static List<EventRecord> Query(string log, string xpath, int max, out string? error, Func<EventRecord, bool>? withMessage = null, bool newestFirst = true, TimeSpan? limit = null)
    {
        var result = new List<EventRecord>();
        Native.EventLog.Read(log, xpath, max, (xml, message) =>
        {
            foreach (var e in Parse(xml, log))
            {
                if (!e.Rendered && (withMessage == null || withMessage(e)))
                {
                    if (message() is { } text)
                    {
                        e.Message = Clean(text);
                        e.Rendered = true;
                    }
                }

                result.Add(e);
            }

            return true;
        }, out error, newestFirst, limit);
        return result;
    }

    /// <summary>Events out of their XML (one &lt;Event&gt; element after the other), as wevtutil and the event log API write them.</summary>
    public static List<EventRecord> Parse(string xml, string log)
    {
        var result = new List<EventRecord>();
        try
        {
            using var reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings { CheckCharacters = false, ConformanceLevel = ConformanceLevel.Fragment, DtdProcessing = DtdProcessing.Ignore });
            reader.Read();
            while (!reader.EOF)
            {
                if (reader.NodeType == XmlNodeType.Element && reader.LocalName == "Event")
                {
                    if (XNode.ReadFrom(reader) is XElement el) result.Add(FromXml(el, log));
                }
                else
                {
                    reader.Read();
                }
            }
        }
        catch (XmlException)
        {
            // return what parsed so far
        }

        return result;
    }

    private static EventRecord FromXml(XElement el, string log)
    {
        var e = new EventRecord { Log = log };
        foreach (var part in el.Elements())
        {
            switch (part.Name.LocalName)
            {
                case "System":
                    foreach (var s in part.Elements())
                    {
                        switch (s.Name.LocalName)
                        {
                            case "Provider":
                                e.Provider = (string?)s.Attribute("Name") ?? "";
                                e.SourceName = (string?)s.Attribute("EventSourceName") ?? "";
                                break;
                            case "EventID":
                                e.Id = int.TryParse(s.Value, out var id) ? id : 0;
                                break;
                            case "Level":
                                e.Level = int.TryParse(s.Value, out var lv) ? lv : 0;
                                break;
                            case "EventRecordID":
                                e.RecordId = long.TryParse(s.Value, out var rid) ? rid : 0;
                                break;
                            case "Channel" when s.Value.Length > 0:
                                e.Log = s.Value;
                                break;
                            case "TimeCreated":
                                if (DateTime.TryParse((string?)s.Attribute("SystemTime"), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var t)) e.TimeUtc = t;
                                break;
                        }
                    }

                    break;
                case "EventData":
                    foreach (var d in part.Elements())
                    {
                        if (d.Name.LocalName == "Data") e.Data.Add(((string?)d.Attribute("Name") ?? "", Clean(d.Value)));
                        else if (d.Name.LocalName == "Binary") e.Binary = Hex(d.Value);
                    }

                    break;
                case "UserData":
                    // <UserData><SomeEvent xmlns=..><Field>value</Field>...: the leaves are the fields.
                    foreach (var leaf in part.Descendants().Where(x => !x.HasElements && x.Parent != part)) e.Data.Add((leaf.Name.LocalName, Clean(leaf.Value)));
                    break;
                case "RenderingInfo":
                    if (part.Elements().FirstOrDefault(x => x.Name.LocalName == "Message") is { } m && m.Value.Length > 0)
                    {
                        e.Message = Clean(m.Value);
                        e.Rendered = true;
                    }

                    break;
            }
        }

        if (e.LastAliveUtc() is { } alive)
        {
            // Its own message has the time in the PC's language and 12-hour form: say it plainly instead.
            e.Message = $"The previous system shutdown was unexpected. Last alive: {alive.ToLocalTime():yyyy-MM-dd HH:mm:ss} (the last time Windows stamped that it was running).";
            e.Rendered = true;
        }

        if (e.Message.Length == 0) e.Message = string.Join(" | ", e.Data.Select(d => d.value).Where(v => v.Length > 0));
        return e;
    }

    private static byte[] Hex(string text)
    {
        text = text.Trim();
        if (text.Length % 2 != 0) return [];
        try
        {
            return Convert.FromHexString(text);
        }
        catch (FormatException)
        {
            return [];
        }
    }

    /// <summary>
    /// Takes out the invisible direction marks (U+200E and its kind) Windows puts around dates and numbers in
    /// messages: in a console they come out as '?' or as nothing at all, and they break any search for the date.
    /// </summary>
    public static string Clean(string text) => DirectionMarks().Replace(text, "");

    [GeneratedRegex("[\u200E\u200F\u202A-\u202E\u2066-\u2069\u061C]")]
    private static partial Regex DirectionMarks();

    public static string LevelName(int level) => level switch
    {
        1 => "CRIT",
        2 => "ERROR",
        3 => "WARN",
        _ => "info",
    };

    private static string? LevelCondition(string? level) => (level ?? "error").ToLowerInvariant() switch
    {
        "critical" or "crit" => "Level=1",
        "error" => "(Level=1 or Level=2)",
        "warning" or "warn" => "(Level=1 or Level=2 or Level=3)",
        "info" or "information" or "verbose" or "all" => null,
        _ => throw new UsageException($"--level wants critical, error, warning or info (each with the worse ones); '{level}' is not one. Nothing was done."),
    };

    private static List<string> Names(string? list) => (list ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(n => n.Replace("'", "")).Where(n => n.Length > 0).ToList();

    /// <summary>The names of a list option that was given: an empty list is refused, it would be read as "any".</summary>
    private static List<string> Listed(string option, string? list)
    {
        var names = Names(list);
        return list == null || names.Count > 0 ? names : throw new UsageException($"--{option} was given without a value. Nothing was done.");
    }

    /// <summary>The --grep pattern of a command, or null; one that is no regular expression is refused before anything is done.</summary>
    internal static Regex? Pattern(ArgParser a)
    {
        if (a.Get("grep") is not { } grep) return null;
        try
        {
            return new Regex(grep, RegexOptions.IgnoreCase);
        }
        catch (ArgumentException ex)
        {
            throw new UsageException($"bad --grep pattern: {ex.Message} Nothing was done.");
        }
    }

    /// <summary>How many lines to show (--max and its kind): at least 1, since a list of none would read as "nothing found".</summary>
    internal static int AtLeastOne(ArgParser a, string option, int fallback)
        => a.GetInt(option, fallback) is var n && n >= 1 ? n : throw new UsageException($"--{option} wants a number from 1 up; '{a.Get(option)}' is not one. Nothing was done.");

    /// <summary>--since: how far back to look. No log is older than a century, and no date can be reckoned for much more.</summary>
    internal static TimeSpan? Since(ArgParser a) => a.GetDuration("since") is not { } t ? null
        : t <= TimeSpan.FromDays(36500) ? t : throw new UsageException($"--since takes at most 36500d; '{a.Get("since")}' is more. Nothing was done.");

    /// <summary>
    /// Said where nothing was found: which of the logs hold nothing from the beginning of the time that was asked
    /// about (a log keeps a limited amount). Null when all of them go back that far.
    /// </summary>
    internal static string? Reach(DateTime fromUtc, IReadOnlyCollection<string> logs)
    {
        var parts = new List<string>();
        foreach (var log in logs)
        {
            var oldest = Query(log, "*", 1, out var error, _ => false, newestFirst: false);
            if (error != null) continue; // said where the log is read
            if (oldest.Count == 0) parts.Add($"the {log} log is empty");
            else if (oldest[0].TimeUtc > fromUtc + TimeSpan.FromMinutes(5)) parts.Add($"the {log} log reaches back only to {Format.Dated(oldest[0].TimeUtc)}");
        }

        return parts.Count == 0 ? null : (parts.Count > 3 ? $"{parts.Count} of these {logs.Count} logs do not reach back to {Format.Dated(fromUtc)}" : string.Join(", ", parts)) + ": what was before that is not known";
    }

    /// <summary>Refuses options that this form of a command does not have, rather than leaving them out without a word.</summary>
    internal static void Refuse(ArgParser a, string why, params string[] options)
    {
        var given = options.Where(a.Has).Select(o => "--" + o).ToList();
        if (given.Count > 0) throw new UsageException($"{string.Join(" and ", given)}: {why} Nothing was done.");
    }

    /// <summary>The XPath conditions inside System[...] for provider, id and level; the time condition is added by the caller.</summary>
    private static List<string> Conditions(string? level, string? provider, string? id)
    {
        var conditions = new List<string>();
        if (LevelCondition(level) is { } lc) conditions.Add(lc);
        var providers = Listed("provider", provider);
        if (providers.Count > 0) conditions.Add("(" + string.Join(" or ", providers.Select(p => $"Provider[@Name='{p}'] or Provider[@EventSourceName='{p}']")) + ")");
        var ids = Listed("id", id);
        if (ids.FirstOrDefault(x => !ushort.TryParse(x, NumberStyles.None, CultureInfo.InvariantCulture, out _)) is { } bad)
            throw new UsageException($"--id wants event ids like 41 or 41,6008; '{bad}' is not one. Nothing was done.");
        if (ids.Count > 0) conditions.Add("(" + string.Join(" or ", ids.Select(x => "EventID=" + x)) + ")");
        return conditions;
    }

    private static string XPath(TimeSpan since, string? level, string? provider, string? id)
    {
        var conditions = Conditions(level, provider, id);
        conditions.Insert(0, $"TimeCreated[timediff(@SystemTime) <= {(long)since.TotalMilliseconds}]");
        return $"*[System[{string.Join(" and ", conditions)}]]";
    }

    /// <summary>Every log of this PC that holds events, and a line about the ones that could not even be looked at (or null).</summary>
    private static List<string> LogsWithEvents(out string? unreadable)
    {
        var logs = new List<string>();
        var why = new Dictionary<string, int>();
        foreach (var name in Native.EventLog.LogNames())
        {
            var count = Native.EventLog.RecordCount(name, out var error);
            if (count == null) why[error ?? "?"] = why.GetValueOrDefault(error ?? "?") + 1;
            else if (count > 0) logs.Add(name);
        }

        unreadable = why.Count == 0 ? null
            : $"{why.Values.Sum()} more logs could not be opened, so it is not known whether they hold events: " + string.Join("; ", why.OrderByDescending(w => w.Value).Select(w => $"{w.Value} {w.Key}"));
        return logs;
    }

    private static Task<int> EventsAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "long", "data", "all-logs");
        var re = Pattern(a);
        var allLogs = a.Flag("all-logs");
        if (allLogs) Refuse(a, "--all-logs searches every log already.", "log");
        if (a.Has("around") || a.Has("around-file")) return Task.FromResult(Around(ctx, a, re));

        Refuse(a, "that belongs to `events --around TIME`.", "before", "after", "per-window");
        var since = Since(a) ?? TimeSpan.FromHours(1);
        var data = a.Flag("data");
        var max = AtLeastOne(a, "max", 30);
        var xpath = XPath(since, a.Get("level"), a.Get("provider"), a.Get("id"));
        string? unreadableLogs = null;
        var logs = allLogs ? LogsWithEvents(out unreadableLogs) : Listed("log", a.Get("log") ?? "Application,System");
        var fetch = re != null ? max * 20 : max;
        var fetched = new List<EventRecord>();
        var failures = new List<string>();
        var hitLimit = false;
        foreach (var log in logs)
        {
            var part = Query(log, xpath, fetch, out var queryError);
            if (queryError != null) failures.Add($"{log}: {queryError}");
            if (part.Count >= fetch) hitLimit = true; // there may be more than we asked for
            fetched.AddRange(part);
        }

        // A log that could not be read is reported as such, never as "no events".
        foreach (var failure in failures.Take(allLogs ? 5 : int.MaxValue)) ctx.Err.WriteLine("could not read " + failure);
        if (allLogs && failures.Count > 5) ctx.Err.WriteLine($"… and {failures.Count - 5} more logs could not be read");
        if (logs.Count > 0 && failures.Count == logs.Count) return Task.FromResult(1);

        var events = fetched.Where(e => re == null || Matches(re, e, data))
            .OrderByDescending(e => e.TimeUtc).ToList();
        var where = allLogs ? $"any of the {logs.Count - failures.Count} logs that hold events"
            : string.Join("/", logs.Where(l => !failures.Any(x => x.StartsWith(l + ":", StringComparison.Ordinal))));
        if (events.Count == 0)
        {
            ctx.Out.WriteLine($"no {(a.Get("level") ?? "error")}-level events{(re != null || a.Has("id") || a.Has("provider") ? " that match" : "")} in {where} during the last {Format.Duration(since)}" +
                              (hitLimit ? $" among the newest {fetch} per log that were examined (raise --max or narrow --since)" : "") +
                              (re != null && !data ? " (--grep looked in the messages; with --data also in the events' own fields)" : "") +
                              (Reach(DateTime.UtcNow - since, logs.Where(l => !failures.Any(x => x.StartsWith(l + ":", StringComparison.Ordinal))).ToList()) is { } reach ? $". ! {reach}" : ""));
            foreach (var p in Names(a.Get("provider"))) ctx.Out.WriteLine(ProviderNote(p));
            if (unreadableLogs != null) ctx.Out.WriteLine(unreadableLogs);
            return Task.FromResult(failures.Count > 0 ? 1 : 0);
        }

        // Identical repeats collapse into one line with a count: identical in everything that is printed of them.
        var chars = a.Flag("long") ? int.MaxValue : 260;
        var kinds = events.GroupBy(e => (e.Log, e.Provider, e.Id, e.Level, msg: MessageText(e, chars), data: data ? DataLine(e) : "")).ToList();
        var groups = kinds.Take(max).ToList();
        var sb = new StringBuilder();
        foreach (var g in groups)
        {
            var first = g.First();
            var count = g.Count() > 1 ? $" x{g.Count()}" : "";
            sb.Append(EventLine(first, chars, count)).Append('\n');
            if (data) sb.Append("  data: ").Append(g.Key.data.Length > 0 ? g.Key.data : "(none)").Append('\n');
        }

        ctx.Out.Write(sb.ToString());
        if (unreadableLogs != null) ctx.Out.WriteLine(unreadableLogs);
        var left = kinds.Count > groups.Count ? $"{kinds.Count - groups.Count} older lines are not shown" : "";
        if (hitLimit)
            ctx.Out.WriteLine($"… {(left.Length > 0 ? left + ", and " : "")}only the newest {fetch} events per log were examined, so there may be more and the xN counts are lower bounds (narrow with --since/--provider/--grep, or raise --max)");
        else if (left.Length > 0)
            ctx.Out.WriteLine($"… {left} (--max {kinds.Count})");
        return Task.FromResult(failures.Count > 0 ? 1 : 0);
    }

    private static string ShortLog(string log) => log switch
    {
        "Application" => "App",
        "System" => "Sys",
        "Security" => "Sec",
        _ => log,
    };

    private static string EventLine(EventRecord e, int messageChars, string count = "")
        => $"{Format.Time(e.TimeUtc)} {LevelName(e.Level)} {ShortLog(e.Log)} {e.Provider}#{e.Id}{count}: {MessageText(e, messageChars)}";

    /// <summary>An event's message as it is printed: whole for int.MaxValue, else its start on one line.</summary>
    private static string MessageText(EventRecord e, int chars) => chars == int.MaxValue ? e.Message.Trim().Replace("\r", "") : Format.Clip(e.Message, chars);

    /// <summary>--grep: the message and the provider's name, and with --data the event's own fields, whole.</summary>
    private static bool Matches(Regex re, EventRecord e, bool data) => re.IsMatch(e.Message) || re.IsMatch(e.Provider) || (data && re.IsMatch(DataLine(e, whole: true)));

    /// <summary>The event's own fields as Name=Value, one line.</summary>
    public static string DataLine(EventRecord e, bool whole = false)
    {
        var parts = e.Data.Select((d, i) => $"{(d.name.Length > 0 ? d.name : $"[{i}]")}={(whole ? d.value : Format.Clip(d.value, 100))}").ToList();
        var bytes = whole ? int.MaxValue : 48;
        if (e.Binary.Length > 0) parts.Add($"binary={Convert.ToHexString(e.Binary, 0, Math.Min(e.Binary.Length, bytes))}{(e.Binary.Length > bytes ? $"…({e.Binary.Length} bytes)" : "")}");
        return string.Join(" ", parts);
    }

    /// <summary>For a provider that brought no events: is there one by that name on this PC at all?</summary>
    private static string ProviderNote(string name)
    {
        if (Native.EventLog.PublisherExists(name)) return $"provider {name}: registered on this PC";
        using var classic = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\EventLog");
        if (classic != null)
        {
            foreach (var log in classic.GetSubKeyNames())
            {
                using var source = classic.OpenSubKey($@"{log}\{name}");
                if (source != null) return $"provider {name}: registered on this PC (a classic event source of the {log} log)";
            }
        }

        var similar = Native.EventLog.PublisherNames().Where(p => p.Contains(name, StringComparison.OrdinalIgnoreCase)).Take(3).ToList();
        return $"provider {name}: NOT registered on this PC, so no event can come from it" + (similar.Count > 0 ? $" (names that contain it: {string.Join(", ", similar)})" : "");
    }

    // ------------------------------------------------------------------ events --around

    private sealed class Window
    {
        public DateTime FromUtc { get; init; }

        public DateTime ToUtc { get; init; }

        public string Label { get; init; } = "";

        public List<EventRecord> Events { get; } = [];

        /// <summary>A log had more events in this window than are read: only its newest were looked at.</summary>
        public bool Cut { get; set; }
    }

    /// <summary>"2026-11-24 06:35:22", "11-24 06:35:22", "06:35:22" (today, or yesterday when that is still to come), with or without seconds or a T: local time.</summary>
    public static DateTime? ParseLocalTime(string text)
    {
        text = Clean(text).Trim().Replace('T', ' ');
        string[] full = ["yyyy-MM-dd HH:mm:ss", "yyyy-MM-dd HH:mm", "yyyy-MM-dd HH:mm:ss.fff", "yyyy-MM-dd H:mm:ss", "yyyy-MM-dd H:mm"];
        if (DateTime.TryParseExact(text, full, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var t)) return t.ToUniversalTime();
        string[] noYear = ["MM-dd HH:mm:ss", "MM-dd HH:mm", "M-d HH:mm:ss", "M-d H:mm:ss", "MM-dd H:mm:ss"];
        if (DateTime.TryParseExact(text, noYear, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out t))
        {
            t = new DateTime(DateTime.Now.Year, t.Month, t.Day, t.Hour, t.Minute, t.Second, DateTimeKind.Local);
            if (t > DateTime.Now.AddDays(1)) t = t.AddYears(-1); // "12-30" asked in January
            return t.ToUniversalTime();
        }

        string[] timeOnly = ["HH:mm:ss", "HH:mm", "H:mm:ss", "H:mm"];
        if (DateTime.TryParseExact(text, timeOnly, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal | DateTimeStyles.NoCurrentDateDefault, out t))
        {
            var day = DateTime.Today + t.TimeOfDay;
            return (day > DateTime.Now.AddMinutes(1) ? day.AddDays(-1) : day).ToUniversalTime(); // "23:58" asked after midnight
        }

        return null;
    }

    private static int Around(ToolContext ctx, ArgParser a, Regex? re)
    {
        var before = a.GetDuration("before") ?? TimeSpan.FromMinutes(2);
        var after = a.GetDuration("after");
        var conditions = Conditions(a.Get("level") ?? "info", a.Get("provider"), a.Get("id"));
        var perWindow = AtLeastOne(a, "per-window", 3);
        var detail = AtLeastOne(a, "max", 12);
        var windows = new List<Window>();
        var spec = a.Get("around") ?? "";
        string what;
        if (!spec.Equals("unexpected", StringComparison.OrdinalIgnoreCase)) Refuse(a, "the times say when; it goes with `--around unexpected` only (--before and --after set the windows).", "since");
        if (spec.Equals("unexpected", StringComparison.OrdinalIgnoreCase))
        {
            Refuse(a, "give either `--around unexpected` or times.", "around-file");
            var since = Since(a) ?? TimeSpan.FromDays(30);
            var history = BootHistory.Load(since, out var error);
            if (error != null && history.Sessions.Count == 0) return ctx.Fail("events --around unexpected: could not read the System log: " + error);
            foreach (var s in history.Sessions.Where(s => s.End == EndKind.Unexpected && s.LastAliveUtc != null && s.NextStartUtc != null))
            {
                var to = after is { } af ? Min(s.NextStartUtc!.Value, s.LastAliveUtc!.Value + af) : s.NextStartUtc!.Value;
                windows.Add(new Window { FromUtc = s.LastAliveUtc!.Value - before, ToUtc = to, Label = $"last alive {Format.Time(s.LastAliveUtc!.Value)}, next start {Format.TimeAfter(s.NextStartUtc!.Value, s.LastAliveUtc!.Value)}" });
            }

            var noStamp = history.Sessions.Count(s => s.End == EndKind.Unexpected && (s.LastAliveUtc == null || s.NextStartUtc == null));
            what = $"{windows.Count} unexpected ends of the last {Format.Duration(since)}, each from {Format.Duration(before)} before its last-alive stamp to " +
                   (after != null ? $"{Format.Duration(after.Value)} after it (or the next start, if sooner)" : "the next start") +
                   (noStamp > 0 ? $"; {noStamp} more unexpected ends have no last-alive stamp or next start and are left out" : "") +
                   (error != null ? $"; ! the System log could not be read to the end ({error}): there may be more" : "") +
                   (history.Truncated ? $"; ! the System log reaches back only to {Format.Dated(history.LogStartsUtc!.Value)}" : "");
            if (windows.Count == 0)
            {
                ctx.Out.WriteLine($"no unexpected end with a last-alive stamp in the last {Format.Duration(since)}" + (noStamp > 0 ? $" ({noStamp} without one)" : "") + ": nothing to look around" +
                                  (error != null ? $". ! The System log could not be read to the end ({error}): there may be some" : "") +
                                  (history.Truncated ? $". ! The System log reaches back only to {Format.Dated(history.LogStartsUtc!.Value)}: what was before that is not known" : ""));
                return 0;
            }
        }
        else
        {
            var texts = new List<string>();
            if (a.Get("around-file") is { } file)
            {
                var path = ctx.Runtime.ResolvePath(file);
                if (!File.Exists(path)) return ctx.Fail($"events: {path} does not exist on the target.");
                texts.AddRange(File.ReadAllLines(path));
            }

            texts.AddRange(spec.Split(',', StringSplitOptions.RemoveEmptyEntries));
            var bad = new List<string>();
            foreach (var text in texts.Select(x => x.Trim()).Where(x => x.Length > 0))
            {
                if (ParseLocalTime(text) is { } t) windows.Add(new Window { FromUtc = t - before, ToUtc = t + (after ?? TimeSpan.FromSeconds(30)), Label = Format.Time(t) });
                else bad.Add(text);
            }

            if (bad.Count > 0) return ctx.Fail($"events --around: cannot read {string.Join(", ", bad.Take(3).Select(b => $"'{b}'"))} as a time (2026-11-24 06:35:22, 11-24 06:35:22 or 06:35:22, local time).");
            if (windows.Count == 0) return ctx.Fail("events --around: no time given.");
            what = $"{windows.Count} times, each from {Format.Duration(before)} before to {Format.Duration(after ?? TimeSpan.FromSeconds(30))} after";
        }

        windows = windows.OrderByDescending(w => w.FromUtc).ToList();
        var allLogs = a.Flag("all-logs");
        string? unreadableLogs = null;
        var logs = allLogs ? LogsWithEvents(out unreadableLogs) : Listed("log", a.Get("log") ?? "Application,System");
        var failures = new List<string>();
        var capped = new List<string>();
        const int perQuery = 5000;
        foreach (var log in logs)
        {
            // Several windows in one query (fewer passes over a big log); fewer when the log service finds the query too complex.
            var batch = 16;
            var alone = false; // the next window by itself
            for (var i = 0; i < windows.Count;)
            {
                var group = windows.Skip(i).Take(alone ? 1 : batch).ToList();
                var times = string.Join(" or ", group.Select(w => $"TimeCreated[@SystemTime>='{Iso(w.FromUtc)}' and @SystemTime<'{Iso(w.ToUtc)}']"));
                var xpath = $"*[System[({times}){string.Concat(conditions.Select(c => " and " + c))}]]";
                var shown = new Dictionary<Window, int>();
                var part = Query(log, xpath, perQuery, out var error, e =>
                {
                    // Messages only for the events that can be printed: the newest few of each window (results come
                    // newest first). Windows can overlap: the event counts in each that it lies in.
                    if (re != null) return true; // --grep searches the message of every one
                    var wanted = false;
                    foreach (var w in group.Where(x => e.TimeUtc >= x.FromUtc && e.TimeUtc < x.ToUtc))
                    {
                        shown[w] = shown.GetValueOrDefault(w) + 1;
                        wanted |= shown[w] <= perWindow;
                    }

                    return wanted;
                });
                if (error != null && part.Count == 0 && batch > 1 && error.Contains("query", StringComparison.OrdinalIgnoreCase))
                {
                    batch = Math.Max(1, batch / 4);
                    continue;
                }

                if (error != null)
                {
                    failures.Add($"{log}: {error}");
                    break;
                }

                if (part.Count >= perQuery)
                {
                    // The newest windows took all of it. Those that were read whole are done; the others are asked for
                    // again without them, and one that is too much by itself is counted in part.
                    var oldest = part.Min(e => e.TimeUtc);
                    var whole = group.TakeWhile(w => w.FromUtc > oldest).ToList();
                    if (whole.Count == 0 && group.Count > 1)
                    {
                        alone = true;
                        continue;
                    }

                    if (whole.Count > 0) group = whole;
                    else
                    {
                        group[0].Cut = true;
                        if (!capped.Contains(log)) capped.Add(log);
                    }
                }

                alone = false;

                foreach (var e in part)
                {
                    if (re != null && !Matches(re, e, a.Flag("data"))) continue;
                    foreach (var w in group.Where(x => e.TimeUtc >= x.FromUtc && e.TimeUtc < x.ToUtc)) w.Events.Add(e);
                }

                i += group.Count;
            }
        }

        var o = ctx.Out;
        var searched = logs.Count - failures.Count;
        o.WriteLine($"{what}; searched {(allLogs ? $"{searched} logs that hold events" : string.Join("/", logs.Where(l => !failures.Any(f => f.StartsWith(l + ":", StringComparison.Ordinal)))))}" +
                    (a.Get("level") is { } lv ? $", {lv}-level and worse" : ", all levels") + (re != null ? $", only events that match '{a.Get("grep")}'" : ""));
        foreach (var f in failures.Take(5)) o.WriteLine("could not read " + f);
        if (failures.Count > 5) o.WriteLine($"… and {failures.Count - 5} more logs could not be read");
        if (unreadableLogs != null) o.WriteLine(unreadableLogs);
        if (capped.Count > 0) o.WriteLine($"! more than {perQuery} events in these windows in {string.Join(", ", capped.Take(3))}: only the newest {perQuery} of a window were read, so the numbers below are lower bounds");
        var ahead = windows.Where(w => w.FromUtc > DateTime.UtcNow).ToList();
        if (ahead.Count > 0) o.WriteLine($"! {string.Join("; ", ahead.Take(3).Select(w => w.Label))}{(ahead.Count > 3 ? $" and {ahead.Count - 3} more" : "")}: still to come, by this PC's clock ({Format.Time(DateTime.UtcNow)})");
        if (Reach(windows[^1].FromUtc, logs.Where(l => !failures.Any(f => f.StartsWith(l + ":", StringComparison.Ordinal))).ToList()) is { } reach) o.WriteLine("! " + reach);

        var kinds = windows.SelectMany(w => w.Events.Select(e => (e.Log, e.Provider, e.Id, w))).GroupBy(x => (x.Log, x.Provider, x.Id))
            .Select(g => (key: g.Key, windows: g.Select(x => x.w).Distinct().Count(), total: g.Count())).OrderByDescending(k => k.windows).ThenByDescending(k => k.total).ToList();
        if (kinds.Count == 0)
        {
            o.WriteLine($"no event{(re != null || conditions.Count > 0 ? " that matches" : " at all")} in any of the {windows.Count} windows" + (windows.Count <= 3 ? $" ({string.Join("; ", windows.Select(w => w.Label))})" : "") + (windows.Any(w => w.Cut) ? " as far as they were read" : ""));
            return failures.Count > 0 ? 1 : 0;
        }

        o.WriteLine($"seen in how many of the {windows.Count} windows (events in all):");
        foreach (var k in kinds.Take(15)) o.WriteLine($"  {k.windows,3}  {ShortLog(k.key.Log)} {k.key.Provider}#{k.key.Id} ({k.total})");
        if (kinds.Count > 15) o.WriteLine($"  … {kinds.Count - 15} more kinds of event, each in at most {kinds[15].windows} windows");

        var withEvents = windows.Where(w => w.Events.Count > 0).ToList();
        o.WriteLine($"the last {perWindow} events of each window, newest window first:");
        foreach (var w in withEvents.Take(detail))
        {
            o.WriteLine($"  {w.Label}: {w.Events.Count} events");
            foreach (var e in w.Events.OrderByDescending(e => e.TimeUtc).Take(perWindow))
            {
                o.WriteLine("    " + EventLine(e, a.Flag("long") ? int.MaxValue : 160));
                if (a.Flag("data")) o.WriteLine($"      data: {(DataLine(e) is { Length: > 0 } fields ? fields : "(none)")}");
            }
        }

        if (withEvents.Count > detail) o.WriteLine($"  … {withEvents.Count - detail} more windows with events not shown (--max {withEvents.Count})");
        var empty = windows.Where(w => w.Events.Count == 0).ToList();
        if (empty.Count > 0) o.WriteLine($"{empty.Count} of {windows.Count} windows had no event {(re != null || conditions.Count > 0 ? "that matches" : "at all")}: {Format.Clip(string.Join("; ", empty.Select(w => w.Label + (w.Cut ? " (not read to its beginning)" : ""))), 600)}");
        return failures.Count > 0 ? 1 : 0;
    }

    private static DateTime Min(DateTime x, DateTime y) => x < y ? x : y;

    private static string Iso(DateTime utc) => utc.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);

    // ------------------------------------------------------------------ crashes

    /// <summary>A crash or hang event as one line (without its time), or null for any other event.</summary>
    public static string? CrashLine(EventRecord e)
    {
        string line;
        if (e.Provider == "Application Error" && e.Id == 1000)
        {
            var code = e.Field("ExceptionCode", 6) ?? "?";
            var meaning = uint.TryParse(code.Replace("0x", ""), NumberStyles.HexNumber, null, out var c) ? Native.ProcessDetails.ExitCodeName(c) : code;
            var offset = (e.Field("FaultingOffset", 7) ?? "").TrimStart('0');
            line = $"CRASH {e.Field("AppName", 0)} {e.Field("AppVersion", 1)} in {e.Field("ModuleName", 3)} {e.Field("ModuleVersion", 4)}+0x{(offset.Length > 0 ? offset : "0")}  {meaning}  (pid {Pid(e.Field("ProcessId", 8))})";
        }
        else if (e.Provider == "Application Hang" && e.Id == 1002)
        {
            // What the event holds beyond the name: the pid, when the process had started (a hang at start-up or
            // after hours), and how Windows classified the hang. Who closed it is not recorded.
            var facts = new List<string> { "pid " + Pid(e.Field("ProcessId", 2)) };
            var start = e.Field("StartTime", 3)?.Trim() ?? "";
            if (start.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) start = start[2..];
            if (long.TryParse(start, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var ft) && ft > 0 && DateTime.FromFileTimeUtc(ft) is var started && started <= e.TimeUtc)
                facts.Add($"it had run {Format.Duration(e.TimeUtc - started)}");
            var type = e.Field("HangType", 9)?.Trim();
            if (!string.IsNullOrEmpty(type))
            {
                facts.Add("hang type " + type switch
                {
                    "Cross-process" => "Cross-process (it was waiting for another process)",
                    "Unknown" => "Unknown (Windows did not classify it)",
                    _ => type,
                });
            }

            line = $"HANG  {e.Field("AppName", 0)} {e.Field("AppVersion", 1)} stopped responding and was closed ({string.Join("; ", facts)})";
        }
        else if (e.Provider == ".NET Runtime" && e.Id is 1023 or 1025 or 1026)
        {
            var (app, info, frame, cause, host) = DotNetFailure(e);
            line = $".NET  {app}: {(host != null ? "its .NET host could not start it: " : e.Id == 1025 ? "ended itself (Environment.FailFast): " : "")}{Format.Clip(info, 160)}" +
                   $"{(frame.Length > 0 ? $" at {Format.Clip(frame, 120)}" : "")}{(cause.Length > 0 ? $"; caused by {Format.Clip(cause, 240)}" : "")}";
        }
        else
        {
            return null;
        }

        return line;
    }

    /// <summary>
    /// The program, the exception and the first frame of a .NET Runtime message (1026 an exception, 1025 FailFast, 1023
    /// the runtime or the host failed). .NET Framework writes it in the language of the PC ("응용 프로그램: ...",
    /// "예외 정보:...", "   위치: ..."), so it is read by its form: "label: program" first, then the last line before the
    /// frames, other than the "Stack:" above them.
    /// </summary>
    /// <returns>frame: where the exception itself was thrown; cause: the innermost exception inside it and where that was
    /// thrown, or ""; host: the exe's path when its host could not start it, else null.</returns>
    private static (string app, string info, string frame, string cause, string? host) DotNetFailure(EventRecord e)
    {
        var message = e.Message;
        static string AfterLabel(string line) => line.IndexOf(':') is >= 0 and var colon ? line[(colon + 1)..].Trim() : line.Trim();
        var lines = message.Replace("\r", "").Split('\n').Where(l => l.Trim().Length > 0).ToList();
        if (lines.Count == 0) return ("?", "", "", "", null);

        // A line of the message can be indented too: a frame is known by its form, "at " in English before any other word.
        var isFrame = lines.Exists(l => EnglishFrame().IsMatch(l)) ? EnglishFrame() : AnyFrame();
        string Frame(int from) => from >= 0 && lines.FindIndex(from, l => isFrame.IsMatch(l) && !l.Contains(" System.Environment.FailFast(", StringComparison.Ordinal)) is >= 0 and var at ? isFrame.Replace(lines[at], "").Trim() : "";
        var first = lines.FindIndex(l => isFrame.IsMatch(l) || InnerException().IsMatch(l));
        var head = (first < 0 ? lines : lines[..first]).ToList();
        string? Labelled(string label) => head.FirstOrDefault(l => l.StartsWith(label, StringComparison.Ordinal));
        var host = e.Id == 1023 ? Labelled("Path:") : null;
        var app = AfterLabel(Labelled("Application:") ?? lines[0]);
        while (head.Count > 1 && head[^1].TrimEnd().EndsWith(':')) head.RemoveAt(head.Count - 1); // "Stack:"
        var info = (e.Id == 1026 ? Labelled("Exception Info:") : Labelled("Message:")) ?? (e.Id == 1023 ? Labelled("Description:") : null) ?? (head.Count > 2 ? head[^1] : "");

        // "outer", " ---> inner", the inner one's frames, "   --- End of inner exception stack trace ---", the outer one's.
        // (With two inside each other: both ---> lines, the innermost one's frames, an end, the next one's, an end, the outer one's.)
        var body = lines.FindIndex(l => isFrame.IsMatch(l) || EndOfInner().IsMatch(l));
        var inner = lines.Take(body < 0 ? lines.Count : body).Select((l, i) => (l, i)).Where(x => InnerException().IsMatch(x.l)).Select(x => x.i).ToList();
        if (inner.Count == 0) return (app, info.Length > 0 ? AfterLabel(info) : "", Frame(0), "", host != null ? AfterLabel(host) : null);
        var ends = lines.Select((l, i) => (l, i)).Where(x => EndOfInner().IsMatch(x.l)).Select(x => x.i).ToList();
        var cause = Format.Clip(InnerException().Replace(lines[inner[^1]], "").Trim(), 120);
        if (body >= 0 && isFrame.IsMatch(lines[body])) cause += " at " + Frame(body);
        return (app, info.Length > 0 ? AfterLabel(info) : "", ends.Count >= inner.Count ? Frame(ends[inner.Count - 1]) : "", cause, null);
    }

    [GeneratedRegex(@"^\s+at (?=\S*\.\S.*\(|lambda_method)")]
    private static partial Regex EnglishFrame();

    [GeneratedRegex(@"^\s+\p{L}{1,12}:? (?=\S*\.\S.*\()")]
    private static partial Regex AnyFrame();

    [GeneratedRegex(@"^\s*---> ")]
    private static partial Regex InnerException();

    [GeneratedRegex(@"^\s+--- .+ ---\s*$")]
    private static partial Regex EndOfInner();

    private const int CrashScanLimit = 50_000;

    /// <summary>
    /// The newest <paramref name="max"/> crash and hang events, of the program or module <paramref name="name"/> when
    /// given. The log is read until that many match, so newer crashes of other programs never hide one.
    /// </summary>
    /// <param name="more">There are older ones that match.</param>
    /// <param name="problem">Why the log was not read, or not to the end: then an empty list does not mean "none".</param>
    private static List<(EventRecord e, string line)> CrashRecords(TimeSpan since, int max, string? name, out bool more, out string? problem)
    {
        var xpath = "*[System[((Provider[@Name='Application Error'] and EventID=1000) or (Provider[@Name='Application Hang'] and EventID=1002) or (Provider[@Name='.NET Runtime'] and (EventID=1023 or EventID=1025 or EventID=1026)))" +
                    $" and TimeCreated[timediff(@SystemTime) <= {(long)since.TotalMilliseconds}]]]";
        var found = new List<(EventRecord e, string line)>();
        var read = 0;
        var older = false;
        Native.EventLog.Read("Application", xpath, CrashScanLimit, (xml, message) =>
        {
            read++;
            foreach (var e in Parse(xml, "Application"))
            {
                if (!e.Rendered && e.Provider == ".NET Runtime" && message() is { } text)
                {
                    e.Message = Clean(text);
                    e.Rendered = true;
                }

                if (CrashLine(e) is not { } line || (name != null && !line.Contains(name, StringComparison.OrdinalIgnoreCase))) continue;
                if (found.Count >= max)
                {
                    older = true;
                    return false;
                }

                found.Add((e, line));
            }

            return true;
        }, out problem);
        more = older;
        if (problem == null && !older && read >= CrashScanLimit) problem = $"only the newest {CrashScanLimit} crash and hang events were looked at";
        return found.OrderByDescending(f => f.e.TimeUtc).ToList();
    }

    /// <summary>One line per crash/hang, newest first (see <see cref="CrashRecords"/>).</summary>
    public static List<string> Crashes(TimeSpan since, int max, string? nameFilter, out bool more, out string? problem)
        => CrashRecords(since, max, nameFilter, out more, out problem).Select(c => $"{Format.Time(c.e.TimeUtc)} {c.line}").ToList();

    /// <summary>Said under `crashes` when it lists a hang: what Windows records about one, and what it does not.</summary>
    private const string HangNote = "HANG = Windows wrote that the program had stopped responding and was then closed, usually by the person at the PC (the X of its greyed-out window, or End task); the event does not say who, nor where it was stuck. The hang type is Windows' own label. When it hangs again: `stacks <pid>` while it does not respond.";

    /// <param name="Pid">The process id the event recorded (a .NET Runtime event records none).</param>
    private sealed record CrashEvent(EventRecord Event, string Line, bool Hang, int? Pid, string App);

    private const int MostCrashes = 20; // read for `crashes --why`

    /// <summary>Crash and hang events of the Application log, newest first; of one program when <paramref name="app"/> is given.</summary>
    private static List<CrashEvent> CrashEvents(TimeSpan since, string? app, out string? problem)
    {
        var bare = app == null ? null : app.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? app[..^4] : app;
        var list = new List<CrashEvent>();
        foreach (var (e, line) in CrashRecords(since, MostCrashes, bare, out _, out problem))
        {
            var hang = e.Provider == "Application Hang";
            int? pid = e.Provider != ".NET Runtime" && int.TryParse(Pid(e.Field("ProcessId", hang ? 2 : 8)), NumberStyles.None, CultureInfo.InvariantCulture, out var p) ? p : null;
            list.Add(new CrashEvent(e, line, hang, pid, e.Provider == ".NET Runtime" ? DotNetFailure(e).app : e.Field("AppName", 0) ?? bare ?? ""));
        }

        return list;
    }

    /// <summary>How many crashes and hangs these events tell of: a .NET program's crash leaves one of .NET and one of Windows.</summary>
    private static int Failures(List<CrashEvent> events) => events.Count(c => c.Event.Provider != ".NET Runtime" || !events.Any(o => o.Event.Provider == "Application Error"
        && o.App.Equals(c.App, StringComparison.OrdinalIgnoreCase) && Math.Abs((o.Event.TimeUtc - c.Event.TimeUtc).TotalSeconds) < 10));

    /// <summary>
    /// `crashes --why`: whether the dump it reads is the one of the newest crash or hang. A dump is not written for
    /// every failure (Windows keeps none unless told to, never one for a hang), so the newest dump can be days older
    /// than what went wrong today, and would be read as its cause.
    /// </summary>
    private static List<string> DumpAgainstEvents(FileInfo dump, List<CrashEvent> events)
    {
        var dumpUtc = dump.LastWriteTimeUtc;
        int? dumpPid = System.Text.RegularExpressions.Regex.Match(dump.Name, @"\.(\d+)\.dmp$", System.Text.RegularExpressions.RegexOptions.IgnoreCase) is { Success: true } m
                       && int.TryParse(m.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var dp) ? dp : null;

        // The event a dump belongs to: the same process (a dump's file name holds its pid), else the same moment.
        bool Of(CrashEvent c) => c.Pid != null && dumpPid != null
            ? c.Pid == dumpPid && Math.Abs((c.Event.TimeUtc - dumpUtc).TotalMinutes) < 30
            : Math.Abs((c.Event.TimeUtc - dumpUtc).TotalMinutes) < 2;
        var lines = new List<string>();
        var newer = events.Where(c => c.Event.TimeUtc > dumpUtc.AddMinutes(2) && !Of(c)).ToList();
        if (newer.Count > 0)
        {
            var n = newer[0];
            lines.Add($"! this dump is not of the newest {(n.Hang ? "hang" : "crash")}, {Format.Time(n.Event.TimeUtc)} {n.Line}, which left no dump. " +
                      $"The dump was written {Format.Dated(dumpUtc)}{(dumpPid != null ? $" by pid {dumpPid}" : "")}, {Format.Duration(n.Event.TimeUtc - dumpUtc)} earlier: what it says is about that earlier failure" +
                      (Failures(newer) is > 1 and var many ? $" ({(events.Count >= MostCrashes ? "at least " : "")}{many} crashes and hangs came after it: `crashes`)" : ""));
            lines.AddRange(AfterEvent(n));
            lines.Add("the dump:");
        }
        else if (events.FirstOrDefault(Of) is { } same)
        {
            lines.Add($"this dump is of {Format.Time(same.Event.TimeUtc)} {same.Line}{(same == events[0] ? ", the newest crash or hang in the Application log" : "")}");
        }

        return lines;
    }

    /// <summary>What else there is to know about a crash or hang that left no dump, and how to catch the next one.</summary>
    private static List<string> AfterEvent(CrashEvent c)
    {
        var name = c.App.Length > 0 ? c.App : "<app>.exe";
        if (c.Event.Provider == ".NET Runtime" && DotNetFailure(c.Event).host is { } exe) return [$"  The program never ran, so there is no dump: `deps \"{exe}\"` says what its host is missing."];
        if (!c.Hang) return [$"  Windows kept no dump of that crash: `crashdumps on {name} --full` (elevated target) keeps one of the next."];
        var lines = new List<string>();
        if (HangSignature(c.Event) is var (signature, same))
        {
            lines.Add($"  Windows' error report of that hang has the hang signature {signature} (a short hash of where it hung)" +
                      (same > 0 ? $", the same as {same} other hang{(same == 1 ? "" : "s")} of {name} in the last 30 days: most likely stuck in the same place" : ", which no other hang of this program in the last 30 days has"));
        }

        var shortName = Path.GetFileNameWithoutExtension(name);
        if (shortName.Contains(' ')) shortName = $"'{shortName}'";
        lines.Add($"  The event does not say who closed it (usually the person at the PC: the X of the greyed-out window, End task), nor where it was stuck. When it hangs again: `stacks {shortName}` while it does not respond (what its UI thread waits for), then `dump {shortName}`.");
        return lines;
    }

    /// <summary>
    /// The hang signature Windows Error Reporting gave a hang, and how many other hangs of that program have the same.
    /// Read from its event 1001, which names the same report id as the hang's event 1002: the report's own folder
    /// (under names like AppHang_, Critical_ and NonCritical_) may only be read by administrators.
    /// </summary>
    private static (string signature, int same)? HangSignature(EventRecord hang)
    {
        if (hang.Field("ReportId", 6) is not { Length: > 0 } id) return null;
        var xpath = $"*[System[Provider[@Name='Windows Error Reporting'] and EventID=1001 and TimeCreated[timediff(@SystemTime) <= {(long)TimeSpan.FromDays(31).TotalMilliseconds}]]]";
        var reports = Query("Application", xpath, 2000, out _, _ => false)
            .Where(e => e.Field("EventName", 2)?.Contains("AppHang", StringComparison.OrdinalIgnoreCase) == true)
            .Select(e =>
            {
                // AppHangB1: program, version, time stamp, hang signature, hang type. MoAppHang (a packaged app) has
                // the package's name before them.
                var packaged = e.Field("EventName", 2)!.StartsWith("Mo", StringComparison.Ordinal);
                return (id: e.Field("ReportId", 19) ?? "", app: e.Field(packaged ? "P2" : "P1", packaged ? 6 : 5) ?? "", signature: e.Field(packaged ? "P5" : "P4", packaged ? 9 : 8) ?? "");
            })
            .DistinctBy(r => r.id).ToList(); // the same report is logged when it is queued and when it is sent
        var mine = reports.FirstOrDefault(r => r.id.Equals(id, StringComparison.OrdinalIgnoreCase));
        if (string.IsNullOrWhiteSpace(mine.signature) || mine.signature.Equals("unknown", StringComparison.OrdinalIgnoreCase)) return null;
        return (mine.signature, reports.Count(r => r.id != mine.id && r.app == mine.app && r.signature == mine.signature));
    }

    /// <summary>Application Error stores the process id in hexadecimal, with or without "0x": show it as the decimal pid everything else uses.</summary>
    private static string Pid(string? raw)
    {
        var hex = (raw ?? "").Trim();
        if (hex.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) hex = hex[2..];
        return int.TryParse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var pid) ? pid.ToString(CultureInfo.InvariantCulture) : (raw ?? "?");
    }

    /// <summary>The errors of Application and System by source.</summary>
    /// <param name="cut">What was not counted (a log with more events than are read), or "".</param>
    /// <param name="unread">The logs that could not be read, or not to the end, with the reason.</param>
    public static List<(string provider, int count)> ErrorSummary(TimeSpan since, out string cut, out List<string> unread)
    {
        const int most = 2000;
        var xpath = XPath(since, "error", null, null);
        var all = new List<EventRecord>();
        var full = new List<string>();
        unread = [];
        foreach (var log in new[] { "Application", "System" })
        {
            var part = Query(log, xpath, most, out var error, _ => false);
            if (error != null) unread.Add($"{log}: {error}");
            else if (part.Count >= most) full.Add(log);
            all.AddRange(part);
        }

        cut = full.Count > 0 ? $"only the newest {most} errors of {string.Join(" and ", full)} were counted: lower bounds" : "";
        return all.GroupBy(e => e.Provider).Select(g => (g.Key, g.Count())).OrderByDescending(x => x.Item2).ToList();
    }

    private static Task<int> CrashesAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "system", "why");
        if (a.Flag("system")) Refuse(a, "`crashes --system` lists all there is in its time (--since).", "max", "why");
        if (a.Has("why")) Refuse(a, "`crashes --why` reads the newest dump, and only that.", "since", "max");
        if (a.Flag("system")) return Task.FromResult(BootHistory.SystemReport(ctx, Since(a) ?? TimeSpan.FromDays(30)));
        if (a.Has("why"))
        {
            // --why MyApp and --why (then a name) both work: the name is whatever follows.
            var app = a.Get("why") ?? (a.Positionals.Count > 0 ? a.Positionals[0] : null);
            var folders = TraceTools.DumpFolders().Where(Directory.Exists).ToList();
            var closed = new List<string>();
            var newest = TraceTools.Dumps(folders, closed)
                .FirstOrDefault(f => app == null || f.Name.Contains(app.Replace(".exe", "", StringComparison.OrdinalIgnoreCase), StringComparison.OrdinalIgnoreCase));
            foreach (var f in closed) ctx.Out.WriteLine($"! {f} could not be read: a dump there is not looked at");
            // What the event log knows decides whether this dump is about the failure that matters: the newest
            // crash or hang may have left no dump at all, and an older dump would then be read as its cause.
            var events = CrashEvents(TimeSpan.FromDays(30), app, out var unread);
            if (unread != null) ctx.Out.WriteLine($"! the Application log was not read to the end ({unread}): a newer crash or hang may be missing below");
            if (newest == null)
            {
                var where = folders.Count > 0 ? string.Join(" or ", folders) : "%LOCALAPPDATA%\\CrashDumps (the folder does not exist)";
                if (events.Count == 0)
                {
                    return Task.FromResult(ctx.Fail($"crashes --why: no crash dump{(app != null ? $" of '{app}'" : "")} in {where}. " +
                                                    "Windows keeps none unless told to: `crashdumps on [app.exe] --full` (elevated target), then reproduce the crash. `crashes` lists what the event log knows."));
                }

                ctx.Out.WriteLine($"no crash dump{(app != null ? $" of '{app}'" : "")} in {where}, so there is nothing to read. The newest {(events[0].Hang ? "hang" : "crash")} in the Application log:");
                ctx.Out.WriteLine($"  {Format.Time(events[0].Event.TimeUtc)} {events[0].Line}");
                foreach (var line in AfterEvent(events[0])) ctx.Out.WriteLine(line);
                return Task.FromResult(1);
            }

            foreach (var line in DumpAgainstEvents(newest, events)) ctx.Out.WriteLine(line);
            return Task.FromResult(DumpAnalysis.Report(ctx, newest.FullName));
        }

        var since = Since(a) ?? TimeSpan.FromDays(7);
        var filter = a.Positionals.Count > 0 ? a.Positionals[0] : null;
        var lines = Crashes(since, AtLeastOne(a, "max", 20), filter, out var more, out var problem);
        var matching = filter != null ? $" matching '{filter}'" : "";
        if (lines.Count > 0) ctx.Out.WriteLine(string.Join('\n', lines));
        else if (problem == null) ctx.Out.WriteLine($"no application crashes or hangs recorded in the last {Format.Duration(since)}{matching}");
        if (more) ctx.Out.WriteLine($"… only the newest {lines.Count}{matching} are shown, there are older ones in the last {Format.Duration(since)} (--max)");
        if (problem != null) ctx.Out.WriteLine($"! the Application log was not read to the end ({problem}): " + (lines.Count == 0 ? $"none{matching} found so far, which does not mean there was none" : "there may be more crashes and hangs"));
        if (lines.Any(l => l.Contains(" HANG ", StringComparison.Ordinal))) ctx.Out.WriteLine(HangNote);

        // Blue screens: the bugcheck event plus the kernel minidumps Windows kept.
        var bugchecks = Query("System", $"*[System[Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and TimeCreated[timediff(@SystemTime) <= {(long)since.TotalMilliseconds}]]]", 6);
        foreach (var b in bugchecks.Take(5)) ctx.Out.WriteLine($"{Format.Time(b.TimeUtc)} BSOD  {Format.Clip(b.Message, 220)}");
        if (bugchecks.Count > 5) ctx.Out.WriteLine($"  … only the newest 5 blue screens are shown, there are older ones in the last {Format.Duration(since)}: `crashes --system`");
        try
        {
            var kernelDumps = new DirectoryInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Minidump"));
            if (kernelDumps.Exists)
            {
                var kept = kernelDumps.GetFiles("*.dmp").OrderByDescending(f => f.LastWriteTimeUtc).ToList();
                foreach (var d in kept.Take(5))
                    ctx.Out.WriteLine($"kernel dump  {Format.Dated(d.LastWriteTimeUtc)}  {Format.Bytes(d.Length)}  {d.FullName}");
                if (kept.Count > 5) ctx.Out.WriteLine($"… {kept.Count - 5} older kernel dumps in {kernelDumps.FullName}");
            }
        }
        catch (UnauthorizedAccessException)
        {
            if (bugchecks.Count > 0) ctx.Out.WriteLine(@"kernel dumps are in C:\Windows\Minidump (listing them needs agentprobe elevated on the target)");
        }

        // Resets and power losses leave no crash event: say that there were some, rather than nothing.
        var history = BootHistory.Load(since, out var bootError);
        var unexpected = history.Sessions.Count(s => s.End == EndKind.Unexpected);
        if (!more && Reach(DateTime.UtcNow - since, ["Application"]) is { } reach) ctx.Out.WriteLine($"! {reach}");
        if (history.Truncated) ctx.Out.WriteLine($"! the System log reaches back only to {Format.Dated(history.LogStartsUtc!.Value)}: blue screens and resets before that are not known");
        if (bootError != null) ctx.Out.WriteLine($"! the System log was not read to the end ({bootError}): blue screens and unexpected shutdowns may be missing here");
        if (unexpected > 0) ctx.Out.WriteLine($"the PC as a whole: {unexpected} unexpected shutdown{(unexpected == 1 ? "" : "s")} (reset, power loss or blue screen) in the last {Format.Duration(since)}: `crashes --system`, `boots`");

        var dumpDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CrashDumps");
        if (Directory.Exists(dumpDir))
        {
            var dumps = new DirectoryInfo(dumpDir).GetFiles("*.dmp").Where(f => f.LastWriteTimeUtc > DateTime.UtcNow - since && (filter == null || f.Name.Contains(filter, StringComparison.OrdinalIgnoreCase)))
                .OrderByDescending(f => f.LastWriteTimeUtc).ToList();
            if (dumps.Count > 0)
            {
                ctx.Out.WriteLine($"dump files in {dumpDir}{(dumps.Count > 8 ? $" (the newest 8 of {dumps.Count})" : "")}:");
                foreach (var d in dumps.Take(8)) ctx.Out.WriteLine($"  {Format.Time(d.LastWriteTimeUtc)}  {Format.Bytes(d.Length)}  {d.Name}");
            }
        }

        return Task.FromResult(problem != null && lines.Count == 0 ? 1 : 0);
    }
}
