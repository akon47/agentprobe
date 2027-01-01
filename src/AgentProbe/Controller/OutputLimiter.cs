using System.Text;

namespace AgentProbe.Controller;

/// <summary>
/// Keeps an agent's context small: prints the first lines as they arrive and the last lines at the end,
/// and writes everything to a local file the agent can grep instead of reading it all.
/// <para>
/// What is printed has a budget in characters as well as in lines, because it is characters that cost tokens:
/// three hundred lines of a minified log are a hundred times three hundred short ones. A line that comes several
/// times in a row is printed once with its count. The saved file always holds the output as it came.
/// </para>
/// </summary>
internal sealed partial class OutputLimiter
{
    private const int HeadLines = 200;
    private const int TailLines = 100;
    private const int HeadChars = 16_000;
    private const int TailChars = 8_000;
    private const int MaxLineChars = 2000;
    private const int QuietTail = 5;

    private readonly string _tool;
    private readonly bool _unlimited;
    private readonly bool _quietOk;
    private readonly TextWriter _out;
    private readonly TextWriter _err;

    private readonly List<(string text, bool err, int raw)> _head = []; // quiet mode only: held back until the exit code is known
    private readonly Queue<(string text, bool err, int raw)> _tail = new();
    private readonly StringBuilder _partialOut = new(), _partialErr = new(); // the line that has not ended yet, of each stream
    private readonly StringBuilder _all = new();
    private StreamWriter? _file;
    private bool _headClosed;
    private bool _unsaved; // the file could not be written: what is cut says so
    private int _headCount, _headChars, _tailChars;
    private long _lines, _headRaw, _tailRaw;
    private readonly List<(string header, Queue<string> last, List<string> notes, int lines)>? _groups; // quiet mode with several PCs: what is shown of each
    private readonly List<string> _notes = []; // quiet mode: lines agentprobe added, which are said once only

    // The line that came last, held back until a different one follows: a run of the same line is one line.
    private string? _held;
    private bool _heldErr;
    private int _heldCount;

    /// <param name="quietOk">
    /// <c>exec --quiet-ok</c>: nothing is printed until the command has ended. Exit code 0 then gives its last few
    /// lines and where the rest is; any other code gives the output as usual.
    /// </param>
    /// <param name="several">The output is that of several PCs, in groups with a header line each (see Daemon.RunOnManyAsync).</param>
    public OutputLimiter(string tool, bool unlimited, TextWriter? stdout = null, TextWriter? stderr = null, bool quietOk = false, bool several = false)
    {
        _groups = quietOk && several && !unlimited ? [] : null;
        _tool = tool;
        _unlimited = unlimited;
        _quietOk = quietOk && !unlimited;
        _out = stdout ?? Console.Out;
        _err = stderr ?? Console.Error;
    }

    public string? FilePath { get; private set; }

    /// <summary>The same limits for text that is already complete (the MCP server collects a command's output first).</summary>
    public static string Cut(string text, string tool, bool quietOk = false, int exitCode = 0)
    {
        var sw = new StringWriter { NewLine = "\n" };
        var limiter = new OutputLimiter(tool, false, sw, sw, quietOk);
        limiter.Write(text, false);
        limiter.Finish(exitCode);
        return sw.ToString();
    }

    public void Write(string text, bool err)
    {
        if (_unlimited)
        {
            (err ? _err : _out).Write(text);
            return;
        }

        // Each character is looked at once: an answer of 40,000 lines that comes in one piece (as over MCP) took half a
        // minute when what was left of it was copied for every line.
        var partial = err ? _partialErr : _partialOut;
        var from = 0;
        for (int nl; (nl = text.IndexOf('\n', from)) >= 0; from = nl + 1)
        {
            if (partial.Length == 0)
            {
                Line(text[from..nl], err);
                continue;
            }

            partial.Append(text, from, nl - from);
            Line(partial.ToString(), err);
            partial.Clear();
        }

        partial.Append(text, from, text.Length - from);
    }

    private void Line(string line, bool err)
    {
        _lines++;
        if (_quietOk) Quiet(line);
        if (_file != null)
        {
            try
            {
                _file.WriteLine(line);
            }
            catch (IOException)
            {
                CloseFile(); // the disk is full: what is printed goes on, and says that it was not saved
                FilePath = null;
                _unsaved = true;
            }
        }
        else if (!_unsaved) _all.Append(line).Append('\n');

        if (_held != null && line.Length > 0 && err == _heldErr && line == _held)
        {
            _heldCount++;
            return;
        }

        FlushHeld();
        (_held, _heldErr, _heldCount) = (line, err, 1);
    }

    /// <summary>Keeps what --quiet-ok shows beside the last lines: agentprobe's own notes, and each PC's header and last lines when there are several.</summary>
    private void Quiet(string line)
    {
        var note = Steps.IsNote(line.TrimEnd());
        if (note) _notes.Add(line);
        if (_groups == null) return;
        if (GroupHeader().IsMatch(line))
        {
            _groups.Add((line, new Queue<string>(), [], 0));
            return;
        }

        if (_groups.Count == 0 || line.Length == 0) return;
        var g = _groups[^1];
        g.last.Enqueue(line);
        if (note) g.notes.Add(line);
        if (g.last.Count > QuietTail) g.last.Dequeue();
        _groups[^1] = g with { lines = g.lines + 1 };
    }

    [System.Text.RegularExpressions.GeneratedRegex(@"^== \d+ targets? \(exit -?\d+\): ")]
    internal static partial System.Text.RegularExpressions.Regex GroupHeader();

    private void CloseFile()
    {
        try
        {
            _file?.Dispose();
        }
        catch (IOException)
        {
            // what it still held did not fit either
        }

        _file = null;
    }

    private void FlushHeld()
    {
        if (_held == null) return;
        var shown = _held;
        if (_held.Length > MaxLineChars)
        {
            // The rest of the line is not lost: the file holds it whole, and is made now when nothing else needed one.
            OpenFile();
            shown = Util.Format.Head(_held, MaxLineChars) + $"…[+{_held.Length - MaxLineChars} chars of this line are not shown; the whole line: {FilePath ?? "(could not be saved)"}]";
        }

        if (_heldCount >= 3) Emit($"{shown}  [x{_heldCount}: this line came {_heldCount} times in a row]", _heldErr, _heldCount);
        else for (var i = 0; i < _heldCount; i++) Emit(shown, _heldErr, 1);
        _held = null;
    }

    private void Emit(string text, bool err, int raw)
    {
        if (!_headClosed && _headCount < HeadLines && _headChars + text.Length <= HeadChars)
        {
            _headCount++;
            _headChars += text.Length;
            _headRaw += raw;
            if (_quietOk) _head.Add((text, err, raw));
            else (err ? _err : _out).WriteLine(text);
            return;
        }

        _headClosed = true;
        if (_file == null) OpenFile();
        _tail.Enqueue((text, err, raw));
        _tailChars += text.Length;
        _tailRaw += raw;
        while (_tail.Count > 1 && (_tail.Count > TailLines || _tailChars > TailChars))
        {
            var dropped = _tail.Dequeue();
            _tailChars -= dropped.text.Length;
            _tailRaw -= dropped.raw;
        }
    }

    private void OpenFile()
    {
        if (_file != null || FilePath != null || _unsaved) return;
        try
        {
            var dir = Path.Combine(Path.GetTempPath(), AppInfo.Name, "out");
            Directory.CreateDirectory(dir);
            FilePath = Path.Combine(dir, $"{DateTime.Now:yyyyMMdd-HHmmss}-{_tool}-{Environment.ProcessId}-{Guid.NewGuid().ToString("N")[..4]}.txt");
            _file = new StreamWriter(FilePath, false, new UTF8Encoding(false));
            _file.Write(_all.ToString());
            _all.Clear();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            CloseFile();
            FilePath = null;
            _unsaved = true;
        }
    }

    public void Finish(int exitCode = 0)
    {
        if (_unlimited) return;
        if (_partialOut.Length > 0) Line(_partialOut.ToString(), false);
        if (_partialErr.Length > 0) Line(_partialErr.ToString(), true);
        FlushHeld();

        if (_groups is { Count: > 0 } && exitCode == 0)
        {
            // Of several PCs: the end of each answer, under the names of the PCs that gave it.
            var hiddenLines = _groups.Sum(g => g.lines - g.last.Count - g.notes.Count(n => !g.last.Contains(n)));
            if (hiddenLines > 0)
            {
                OpenFile();
                CloseFile();
                _out.WriteLine($"[exit 0; --quiet-ok shows the last lines of each answer only. {hiddenLines} earlier lines not shown. Full output ({_lines} lines): {FilePath ?? "(could not be saved)"}]");
            }

            foreach (var g in _groups)
            {
                _out.WriteLine(g.header);
                foreach (var note in g.notes.Where(n => !g.last.Contains(n))) _out.WriteLine(note);
                foreach (var line in g.last) _out.WriteLine(line);
            }

            CloseFile();
            return;
        }

        if (_quietOk && exitCode == 0)
        {
            // It went well: the end of the output and where the rest is. (Nothing is "omitted" when it all fits.)
            var entries = _head.Concat(_tail).ToList();
            var last = entries.TakeLast(QuietTail).ToList();
            var added = _notes.Where(n => last.All(e => e.text != n)).ToList();
            var hidden = _lines - last.Sum(e => (long)e.raw) - added.Count;
            if (hidden > 0)
            {
                OpenFile();
                CloseFile();
                _out.WriteLine($"[exit 0; --quiet-ok shows the last lines only. {hidden} earlier lines not shown. Full output ({_lines} lines): {FilePath ?? "(could not be saved)"}]");
            }

            foreach (var note in added) _out.WriteLine(note);
            foreach (var (text, err, _) in last) (err ? _err : _out).WriteLine(text);
            CloseFile();
            return;
        }

        CloseFile();
        foreach (var (text, err, _) in _head) (err ? _err : _out).WriteLine(text);
        if (_tail.Count == 0) return;
        var omitted = _lines - _headRaw - _tailRaw;
        if (omitted > 0)
            _out.WriteLine($"[... {omitted} lines omitted. Full output ({_lines} lines): {FilePath ?? "(could not be saved)"} - search it locally, or rerun with --grep/--tail, or --full ...]");
        foreach (var (text, err, _) in _tail) (err ? _err : _out).WriteLine(text);
    }
}
