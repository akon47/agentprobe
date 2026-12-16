using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using AgentProbe.Native;
using AgentProbe.Target;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>
/// What a person does in a program, as lines for `agentprobe run`: they show once how the problem comes about, and it can
/// be done again as often as needed.
/// <para>
/// This must not become a key logger. Only clicks inside the named program are noted. Typed letters are not looked at:
/// what counts is what an edit field holds when the person leaves it, which `ui get` could read as well, and never a
/// password field. Of the keyboard only Enter, Esc, the function keys and shortcuts with Ctrl or Alt are noted, and only
/// while that program is in front.
/// </para>
/// </summary>
internal sealed unsafe partial class Learner : IDisposable
{
    private readonly record struct Input(DateTime At, uint Message, int X, int Y, uint Key, string Mods);

    private static Learner? _current; // the hook callbacks are static functions
    private readonly BlockingCollection<Input> _inputs = new(2000);
    private readonly List<(DateTime at, string line)> _steps = [];
    private readonly Thread _hooks, _worker;
    private uint _hookThread;
    private nint _mouse, _keyboard;
    private Input _down, _lastClick;
    private volatile bool _stopping;

    public Learner(string program, string name)
    {
        (Program, Name) = (program, name);
        _current = this;
        _worker = new Thread(Work) { IsBackground = true, Name = "learn" };
        _worker.Start();
        var ready = new ManualResetEventSlim();
        _hooks = new Thread(() =>
        {
            _hookThread = GetCurrentThreadId();
            _mouse = SetWindowsHookExW(14, &OnMouse, GetModuleHandleW(0), 0);      // WH_MOUSE_LL
            _keyboard = SetWindowsHookExW(13, &OnKey, GetModuleHandleW(0), 0);     // WH_KEYBOARD_LL
            ready.Set();
            var msg = stackalloc byte[48];
            while (GetMessageW(msg, 0, 0, 0) > 0) { }
            if (_mouse != 0) UnhookWindowsHookEx(_mouse);
            if (_keyboard != 0) UnhookWindowsHookEx(_keyboard);
        }) { IsBackground = true, Name = "learn hooks" };
        _hooks.Start();
        ready.Wait(5000);
        if (_mouse == 0 || _keyboard == 0)
        {
            Dispose();
            throw new InvalidOperationException("Windows did not let it see the mouse and the keyboard (no interactive desktop?)");
        }
    }

    public string Program { get; }

    public string Name { get; }

    public DateTime SinceUtc { get; } = DateTime.UtcNow;

    public int Elsewhere { get; private set; } // clicks in other programs: counted, not described

    public int Passwords { get; private set; }

    public List<(DateTime at, string line)> Steps()
    {
        lock (_steps) return [.. _steps];
    }

    // ------------------------------------------------------------------ the hooks: they only pass on, Windows waits for them

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint OnMouse(int code, nint message, nint data)
    {
        if (code >= 0 && message is 0x201 or 0x202 or 0x204) // left down, left up, right down
            _current?._inputs.TryAdd(new Input(DateTime.UtcNow, (uint)message, *(int*)data, *(int*)(data + 4), 0, ""));
        return CallNextHookEx(0, code, message, data);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint OnKey(int code, nint message, nint data)
    {
        if (code >= 0 && message is 0x100 or 0x104)
        {
            var key = *(uint*)data;
            static bool Down(int vk) => (GetAsyncKeyState(vk) & 0x8000) != 0;
            var (ctrl, alt, shift) = (Down(0x11), Down(0x12), Down(0x10));

            // A letter or a digit without Ctrl or Alt is somebody typing: not looked at. Ctrl and Alt together is how
            // some keyboards write a character (AltGr).
            var named = key is 0x0D or 0x1B or (>= 0x70 and <= 0x87);
            var shortcut = ctrl != alt && key is (>= 0x30 and <= 0x39) or (>= 0x41 and <= 0x5A) or 0x2E;
            if (named || shortcut) _current?._inputs.TryAdd(new Input(DateTime.UtcNow, 0x100, 0, 0, key, (ctrl ? "ctrl+" : "") + (alt ? "alt+" : "") + (shift ? "shift+" : "")));
        }

        return CallNextHookEx(0, code, message, data);
    }

    // ------------------------------------------------------------------ what it was

    private void Work() => UiaTools.Learn(automation =>
    {
        UiaTools.Field? field = null;
        while (!_stopping)
        {
            if (!_inputs.TryTake(out var input, 200))
            {
                field = Follow(automation, field);
                continue;
            }

            try
            {
                if (input.Message == 0x100)
                {
                    if (!Ours(Win32.GetForegroundWindow())) continue;
                    field = Left(field);
                    Add(input.At, $"key {input.Mods}{KeyName(input.Key)}");
                }
                else if (input.Message == 0x202)
                {
                    // A press and a release far apart is a drag.
                    if (_down.Message == 0x201 && Math.Abs(input.X - _down.X) + Math.Abs(input.Y - _down.Y) > 12 && Ours(UiTools.RootAt(_down.X, _down.Y)))
                    {
                        lock (_steps)
                            if (_steps.Count > 0 && _steps[^1].at == _down.At) _steps.RemoveAt(_steps.Count - 1);
                        Add(_down.At, $"drag {_down.X} {_down.Y} {input.X} {input.Y} --screen");
                    }
                }
                else
                {
                    var root = UiTools.RootAt(input.X, input.Y);
                    if (!Ours(root))
                    {
                        if (!UiTools.IsOwnWindow(root)) Elsewhere++;
                        _down = default;
                        continue;
                    }

                    field = Left(field); // what was typed before this click comes before it
                    var twice = input.Message == 0x201 && _lastClick.Message == 0x201 && (input.At - _lastClick.At).TotalMilliseconds <= GetDoubleClickTime() && Math.Abs(input.X - _lastClick.X) + Math.Abs(input.Y - _lastClick.Y) <= 8;
                    if (twice)
                    {
                        lock (_steps)
                            if (_steps.Count > 0 && _steps[^1].line.StartsWith("ui click ", StringComparison.Ordinal)) _steps[^1] = (input.At, "ui dblclick " + _steps[^1].line[9..]);
                        (_down, _lastClick) = (input, default);
                        continue;
                    }

                    (_down, _lastClick) = (input, input);
                    Add(input.At, UiaTools.StepFor(automation, root, input.X, input.Y, input.Message == 0x204 ? "rclick" : "click"));
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
            {
                Add(input.At, $"# a click at {input.X},{input.Y} could not be read: {ex.Message}");
            }
        }

        Left(field);
    });

    private void Add(DateTime at, string line)
    {
        lock (_steps) _steps.Add((at, line));
    }

    /// <summary>The edit field that has the focus: remembered with what it held when it got it.</summary>
    private UiaTools.Field? Follow(nint automation, UiaTools.Field? field)
    {
        if (!Ours(Win32.GetForegroundWindow())) return field;
        var now = UiaTools.Focused(automation);
        if (now == null || (field != null && now.Same(field)))
        {
            if (now != null && field != null) return field with { Now = now.Now };
            return now == null ? Left(field) : field;
        }

        Left(field);
        if (now.Password) Passwords++;
        return now;
    }

    /// <summary>The person left a field: what they entered is a step.</summary>
    private UiaTools.Field? Left(UiaTools.Field? field)
    {
        if (field is { Password: false, Now: { } text } && text != field.Before)
            Add(DateTime.UtcNow, text.Contains('\n') || text.Contains('\r') ? $"# {field.Step("...")}: several lines, which a step cannot hold" : field.Step(text));
        return null;
    }

    private bool Ours(nint window)
    {
        if (window == 0) return false;
        Win32.GetWindowThreadProcessId(window, out var pid);
        return ProcessTools.Find(ProcessSnapshot.Take(), Program).Any(p => p.Pid == (int)pid);
    }

    private static string KeyName(uint key) => key switch
    {
        0x0D => "enter",
        0x1B => "esc",
        0x2E => "delete",
        >= 0x70 and <= 0x87 => "f" + (key - 0x6F),
        _ => ((char)key).ToString().ToLowerInvariant(),
    };

    public void Dispose()
    {
        _stopping = true;
        if (_hookThread != 0) PostThreadMessageW(_hookThread, 0x12, 0, 0); // WM_QUIT
        if (_worker.IsAlive) _worker.Join(3000);
        if (_current == this) _current = null;
    }

    [LibraryImport("user32.dll", SetLastError = true)]
    private static partial nint SetWindowsHookExW(int id, delegate* unmanaged[Stdcall]<int, nint, nint, nint> proc, nint module, uint thread);

    [LibraryImport("user32.dll")]
    private static partial int UnhookWindowsHookEx(nint hook);

    [LibraryImport("user32.dll")]
    private static partial nint CallNextHookEx(nint hook, int code, nint w, nint l);

    [LibraryImport("user32.dll")]
    private static partial int GetMessageW(byte* message, nint window, uint first, uint last);

    [LibraryImport("user32.dll")]
    private static partial int PostThreadMessageW(uint thread, uint message, nint w, nint l);

    [LibraryImport("user32.dll")]
    private static partial short GetAsyncKeyState(int key);

    [LibraryImport("user32.dll")]
    private static partial uint GetDoubleClickTime();

    [LibraryImport("kernel32.dll")]
    private static partial uint GetCurrentThreadId();

    [LibraryImport("kernel32.dll")]
    private static partial nint GetModuleHandleW(nint name);
}

internal static partial class UiaTools
{
    /// <summary>An edit field with the focus. Now: what it holds (null for a password field, which is never read).</summary>
    internal sealed record Field(string Spec, string Window, string Place, bool Password, string? Before, string? Now)
    {
        public bool Same(Field other) => Place == other.Place && Spec == other.Spec && Window == other.Window;

        public string Step(string text) => $"ui set {Word(Spec)} {Word(text)} --window {Word(Window)}";
    }

    /// <summary>A word of a step line, in quotes when it needs them.</summary>
    private static string Word(string text) => text.Length > 0 && !text.Any(c => char.IsWhiteSpace(c) || c is '"' or '\'' or '#' or '>') && text[0] != '-' ? text : text.Contains('"') && !text.Contains('\'') ? $"'{text}'" : $"\"{text.Replace("\"", "\\\"")}\"";

    /// <summary>Runs <paramref name="work"/> on this thread with UI Automation at hand.</summary>
    internal static unsafe void Learn(Action<nint> work)
    {
        CoInitializeEx(0, 0);
        nint automation = 0;
        try
        {
            var clsid = ClsidAutomation;
            var iid = IidAutomation;
            if (CoCreateInstance(&clsid, 0, 1, &iid, &automation) >= 0 && automation != 0) work(automation);
        }
        finally
        {
            Release(automation);
            CoUninitialize();
        }
    }

    private static string WindowSpec(nint root)
    {
        var w = UiTools.EnumerateWindows().FirstOrDefault(x => x.Hwnd == root);
        return w == null ? $"0x{(long)root:X}" : w.Title.Length > 0 ? w.Title : w.Class;
    }

    internal static unsafe Field? Focused(nint automation)
    {
        nint element = 0;
        if (((delegate* unmanaged[Stdcall]<nint, nint*, int>)(*(void***)automation)[8])(automation, &element) < 0 || element == 0) return null; // GetFocusedElement
        try
        {
            var n = Describe(element, 0);
            if (n.Type is not (50004 or 50003 or 50030)) return null; // Edit, ComboBox, Document
            var root = Win32.GetAncestor(Win32.GetForegroundWindow(), 2);
            var password = StateProperty(element, 30019) == 1; // IsPassword
            var text = password ? null : ReadValue(element);
            var spec = n.Id.Length > 0 && !n.Id.All(char.IsDigit) ? "#" + n.Id : n.Name.Length > 0 ? n.Name : $"@{(n.Rect.Left + n.Rect.Right) / 2},{(n.Rect.Top + n.Rect.Bottom) / 2}";
            return new Field(spec, WindowSpec(root), $"{n.Rect.Left},{n.Rect.Top}", password, text, text);
        }
        finally
        {
            Release(element);
        }
    }

    /// <summary>The step that does again what a click at that point did: the control by its id or name as `ui click` would find it.</summary>
    internal static unsafe string StepFor(nint automation, nint root, int x, int y, string verb)
    {
        var window = WindowSpec(root);
        string ByPlace(string why) => $"{(verb == "rclick" ? "click --right" : "click")} {x} {y} --screen   # {why}";
        nint element = 0;
        if (((delegate* unmanaged[Stdcall]<nint, long, nint*, int>)(*(void***)automation)[7])(automation, (uint)x | ((long)y << 32), &element) < 0 || element == 0) return ByPlace("no control is known there");
        var walker = ControlViewWalker(automation);
        Node hit;
        try
        {
            // The text or picture inside a button is not what was meant: the nearest thing around it that can be clicked.
            hit = Describe(element, 0);
            var at = element;
            for (var i = 0; i < 6 && !Clickable(hit.Type); i++)
            {
                var up = Out(walker, 3, at); // GetParentElement
                if (at != element) Release(at);
                at = up;
                if (up == 0) break;
                var above = Describe(up, 0);
                if (above.Type == 50032) break; // the window
                if (Clickable(above.Type)) hit = above;
            }

            if (at != 0 && at != element) Release(at);
        }
        finally
        {
            Release(element);
            Release(walker);
        }

        var spec = hit.Id.Length > 0 && !hit.Id.All(char.IsDigit) ? "#" + hit.Id : hit.Name;
        if (spec.Length == 0 || hit.Type == 50032) return ByPlace($"a {TypeName(hit.Type)} without a name in {window}");

        // Which of several, as `ui click` counts them. A click that closed the window leaves nothing to count.
        var nth = "";
        var top = Out(automation, 6, root); // ElementFromHandle
        if (top != 0)
        {
            var nodes = Walk(automation, top, 40, 3000, false, out _, System.Diagnostics.Stopwatch.GetTimestamp() + System.Diagnostics.Stopwatch.Frequency);
            var same = FindAll(nodes, spec);
            if (same.Count > 1)
            {
                var place = same.FindIndex(n => n.Rect.Left == hit.Rect.Left && n.Rect.Top == hit.Rect.Top && n.Type == hit.Type);
                if (place > 0) nth = $" --nth {place + 1}";
            }

            foreach (var n in nodes) Release(n.Element);
            if (nodes.Count == 0) Release(top);
        }

        return $"ui {verb} {Word(spec)} --window {Word(window)}{nth}";
    }

    private static bool Clickable(int type) => type is 50000 or 50002 or 50003 or 50004 or 50005 or 50007 or 50011 or 50013 or 50015 or 50016 or 50019 or 50024 or 50029 or 50030 or 50031 or 50035;
}

internal static class LearnTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("learn", "Desktop", "Watch a person do it once, and get it as steps for `run`",
            """
            learn on <name|pid>       from now on, what is done in that program is noted
            learn                     the steps so far
            learn off                 the steps, and stop       (learn off > steps.txt, then: run steps.txt)
              For "I will show you how it happens": the person at the PC does it, and their clicks come back as
              `ui click` / `ui dblclick` / `drag` lines with the control's id or name, what they entered in a field as
              `ui set` with the text the field held when they left it, and Enter, Esc, function keys and shortcuts as
              `key`. A `wait --window` is put before the first step in a window.
              Only that program is noted; clicks elsewhere are counted. Letters typed are not recorded as keys, and a
              password field is never read: a # line says where one was filled in.
              Read the steps before running them: a click on something without a name has a place on the screen
              instead, a list may look different next time, and checks (`expect`) are for you to add.
            """, (ctx, args) => Task.FromResult(Learn(ctx, args))) { Quiet = true, LoudWhen = args => args.FirstOrDefault() is "on" or "off" },
    ];

    private static int Learn(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args);
        var learner = ctx.Runtime.Learner;
        switch (a.Positionals.FirstOrDefault()?.ToLowerInvariant())
        {
            case "on":
            {
                if (a.Positionals.Count != 2) return ctx.Fail("learn on: which program? Its name or pid.");
                var matches = ProcessTools.Find(ProcessSnapshot.Take(), a.Positionals[1]);
                if (matches.Count == 0) return ctx.Fail($"learn on: no process matches '{a.Positionals[1]}'. Start it first.");
                learner?.Dispose();
                ctx.Runtime.Learner = null;
                try
                {
                    ctx.Runtime.Learner = new Learner(a.Positionals[1], matches[0].Name);
                }
                catch (InvalidOperationException ex)
                {
                    return ctx.Fail($"learn on: {ex.Message}.");
                }

                var name = matches[0].Name;
                ctx.Runtime.Audit.Write($"noting the clicks in {name}, and what is entered in its fields (never a password), as steps");
                ctx.Out.WriteLine($"noting what is done in {name}. Ask the person at the PC to show it, then `learn off`.");
                return 0;
            }

            case null:
                if (learner == null) return ctx.Fail("learn: not on. `learn on MyApp` first.");
                Print(ctx.Out, learner);
                return 0;
            case "off":
                if (learner == null) return ctx.Fail("learn: not on.");
                ctx.Runtime.Learner = null;
                learner.Dispose(); // the field the person is still in counts too
                Print(ctx.Out, learner);
                ctx.Runtime.Audit.Write("no longer noting clicks");
                return 0;
            case var other:
                return ctx.Fail($"learn: unknown subcommand '{other}'. Use on, off, or nothing for the steps so far.");
        }
    }

    private static void Print(TextWriter output, Learner learner)
    {
        var steps = learner.Steps();
        output.WriteLine($"# done by a person in {learner.Name}, {learner.SinceUtc.ToLocalTime():yyyy-MM-dd HH:mm}; {steps.Count} step{(steps.Count == 1 ? "" : "s")}" +
                         (learner.Elsewhere > 0 ? $"; {learner.Elsewhere} click{(learner.Elsewhere == 1 ? "" : "s")} in other programs left out" : ""));
        if (learner.Passwords > 0) output.WriteLine($"# a password field had the focus {(learner.Passwords == 1 ? "once" : $"{learner.Passwords} times")}: what was entered is not known; add it yourself");
        var window = "";
        foreach (var (_, line) in steps)
        {
            var at = line.LastIndexOf(" --window ", StringComparison.Ordinal);
            if (at > 0 && !line.StartsWith('#'))
            {
                var w = line[(at + 10)..].Split(" --nth ")[0];
                if (w != window) output.WriteLine($"wait --window {w} --timeout 30s");
                window = w;
            }

            output.WriteLine(line);
        }
    }
}
