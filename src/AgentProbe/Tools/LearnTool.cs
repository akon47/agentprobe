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
/// while that program is in front. (Tab is seen too, and not noted: it is a moment to read the field that is being left.)
/// </para>
/// <para>
/// Three threads. The hooks hand each click and noted key to the reader and hold it back for a moment
/// (<see cref="HoldMs"/>): the reader reads what the input is about to change (what the field with the focus holds,
/// which control is at that point) and lets the hook go. Only then does the program see the input. The worker does
/// what may take long (counting the controls of that name) and writes the steps, in the order the reader passes them on.
/// </para>
/// </summary>
internal sealed unsafe partial class Learner : IDisposable
{
    /// <summary>One step line. <paramref name="Window"/>: the window it acts in; <paramref name="Note"/>: what to check about it, printed as a # line above it.</summary>
    internal sealed record Step(DateTime At, string Line, string? Window = null, string? Note = null);

    /// <summary>A click or key as the hook saw it, with what was read for it. Message 0: nothing was pressed, it only carries steps.</summary>
    private sealed class Input
    {
        public DateTime At;
        public uint Message;
        public int X, Y;
        public uint Key;
        public string Mods = "";
        public nint Root; // a mouse button: the window at that point when the hook saw it, before the click did anything
        public readonly ManualResetEventSlim Read = new(); // set by the reader; the hook waits for it, but not for long
        public volatile bool Passed; // the hook waited no longer: the program has the input, what is read from now on is read late
        public bool Ours; // it went to the program that is watched
        public List<Step> Before = []; // steps that come before this input's own: what was entered in the field that had the focus
        public UiaTools.Hit? Hit; // a mouse button: the control at that point, or null when none could be read
        public bool Late; // Hit was read when the click may have taken effect already
        public bool Moved; // ... and by then another window was at that point: Hit is not what was clicked
        public string? Failed; // why it could not be read at all
    }

    /// <summary>
    /// How long a hook holds an input back for the reader, in ms. A low-level hook that takes long makes the whole PC's
    /// input lag, and Windows removes one that passes its limit (300 ms by default): this stays far below it.
    /// </summary>
    private const int HoldMs = 70;

    private static Learner? _current; // the hook callbacks are static functions
    private readonly BlockingCollection<Input> _inputs = new(2000); // hooks -> reader
    private readonly BlockingCollection<Input> _read = new(); // reader -> worker
    private readonly List<Step> _steps = [];
    private readonly Dictionary<int, (bool ours, long until)> _ours = []; // the reader's: which processes are the watched program
    private readonly Thread _hooks, _reader, _worker;
    private uint _hookThread;
    private nint _mouse, _keyboard;
    private Input? _down, _lastClick; // the worker's
    private UiaTools.Field? _lastPassword, _lastUnseen; // the reader's: what a # line was last written about
    private int _menu; // the reader's: 1: a menu was opened on an edit field and has the focus until it closes; 2: and something was chosen in it
    private long _movedAt; // the reader's: when the focus was last likely to move (Tab, a click), as a tick count; 0: seen since
    private volatile bool _stopping;

    public Learner(string program, string name)
    {
        (Program, Name) = (program, name);
        _current = this;
        var (reading, working, hooked) = (new ManualResetEventSlim(), new ManualResetEventSlim(), new ManualResetEventSlim());
        _reader = new Thread(() => Reader(reading)) { IsBackground = true, Name = "learn reader" };
        _worker = new Thread(() => Work(working)) { IsBackground = true, Name = "learn" };
        _reader.Start();
        _worker.Start();
        _hooks = new Thread(() =>
        {
            _hookThread = GetCurrentThreadId();
            _mouse = SetWindowsHookExW(14, &OnMouse, GetModuleHandleW(0), 0);      // WH_MOUSE_LL
            _keyboard = SetWindowsHookExW(13, &OnKey, GetModuleHandleW(0), 0);     // WH_KEYBOARD_LL
            hooked.Set();
            var msg = stackalloc byte[48];
            while (GetMessageW(msg, 0, 0, 0) > 0) { }
            if (_mouse != 0) UnhookWindowsHookEx(_mouse);
            if (_keyboard != 0) UnhookWindowsHookEx(_keyboard);
        }) { IsBackground = true, Name = "learn hooks" };

        // The hooks only once somebody reads what they hand over: each input would wait its whole time for nobody.
        var automation = reading.Wait(5000) && working.Wait(5000);
        if (automation)
        {
            _hooks.Start();
            hooked.Wait(5000);
        }

        if (!automation || _mouse == 0 || _keyboard == 0)
        {
            Dispose();
            throw new InvalidOperationException(automation
                ? "Windows did not let it see the mouse and the keyboard (no interactive desktop?)"
                : "UI Automation did not start on the target, and without it a click cannot be told as a control's name");
        }
    }

    public string Program { get; }

    public string Name { get; }

    public DateTime SinceUtc { get; } = DateTime.UtcNow;

    public int Elsewhere { get; private set; } // clicks in other programs: counted, not described

    public int Passwords { get; private set; }

    public List<Step> Steps()
    {
        lock (_steps) return [.. _steps];
    }

    // ------------------------------------------------------------------ the hooks: they pass on and wait a moment, Windows waits for them

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint OnMouse(int code, nint message, nint data)
    {
        if (code >= 0 && message is 0x201 or 0x202 or 0x204 && _current is { } learner) // left down, left up, right down
        {
            var input = new Input { At = DateTime.UtcNow, Message = (uint)message, X = *(int*)data, Y = *(int*)(data + 4) };
            var down = message != 0x202;
            if (down) input.Root = UiTools.RootAt(input.X, input.Y); // now: the click may close that window or open another over it
            learner.Hand(input, down);
        }

        return CallNextHookEx(0, code, message, data);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint OnKey(int code, nint message, nint data)
    {
        if (code >= 0 && message is 0x100 or 0x104 && _current is { } learner)
        {
            var key = *(uint*)data;
            static bool Down(int vk) => (GetAsyncKeyState(vk) & 0x8000) != 0;
            var (ctrl, alt, shift) = (Down(0x11), Down(0x12), Down(0x10));

            // A letter or a digit without Ctrl or Alt is somebody typing: not looked at. Ctrl and Alt together is how
            // some keyboards write a character (AltGr). Tab is handed over too, to read the field before it is left.
            var named = key is 0x0D or 0x1B or 0x09 or (>= 0x70 and <= 0x87);
            var shortcut = ctrl != alt && key is (>= 0x30 and <= 0x39) or (>= 0x41 and <= 0x5A) or 0x2E;
            if (named || shortcut)
                learner.Hand(new Input { At = DateTime.UtcNow, Message = 0x100, Key = key, Mods = (ctrl ? "ctrl+" : "") + (alt ? "alt+" : "") + (shift ? "shift+" : "") }, true);
        }

        return CallNextHookEx(0, code, message, data);
    }

    /// <summary>
    /// Gives an input to the reader and, with <paramref name="hold"/>, keeps it from the program until the reader has
    /// read what it needs or <see cref="HoldMs"/> have passed. Looked at every 200 ms only, a field's text was up to
    /// that old when Enter or a click ended it (`report` came out as `repor`), and the control under a click was
    /// looked up after the click had closed its dialog.
    /// </summary>
    private void Hand(Input input, bool hold)
    {
        if (_stopping || !_inputs.TryAdd(input) || !hold) return;
        if (!input.Read.Wait(HoldMs)) input.Passed = true;
    }

    // ------------------------------------------------------------------ the reader: what an input is about to change, read before it does

    private void Reader(ManualResetEventSlim started)
    {
        try
        {
            UiaTools.Learn(automation =>
            {
                started.Set();
                UiaTools.Field? field = null;
                while (!_stopping)
                {
                    // After Tab or a click the next field is looked at soon: what was in it before the person types.
                    if (!_inputs.TryTake(out var input, Environment.TickCount64 - _movedAt < 200 ? 30 : 200))
                    {
                        // Nothing is pressed: which field has the focus, and what it holds.
                        var idle = new Input();
                        field = Follow(automation, field, idle.Before);
                        if (idle.Before.Count > 0) Pass(idle);
                        continue;
                    }

                    if (input.Message != 0x100 || input.Key == 0x09) _movedAt = Environment.TickCount64;
                    if (input.Message != 0x202)
                    {
                        try
                        {
                            field = Prepare(automation, input, field);
                        }
                        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
                        {
                            input.Failed = ex.Message;
                        }
                        finally
                        {
                            input.Read.Set();
                        }
                    }

                    Pass(input);
                }

                // The field the person is still in counts too.
                var last = new Input();
                Left(field, last.Before);
                if (last.Before.Count > 0) Pass(last);
            });
        }
        finally
        {
            _read.CompleteAdding(); // the worker writes what it has and ends
        }
    }

    private void Pass(Input input)
    {
        try
        {
            _read.Add(input);
        }
        catch (InvalidOperationException)
        {
            // learning was ended while this was still being read: nobody takes it any more
        }
    }

    /// <summary>
    /// What has to be read before the program sees the input, while the hook holds it back: what the field with the
    /// focus holds (Enter or a click may empty it or close its window), and for a click the control at that point.
    /// Nothing here may take long; what does is the worker's.
    /// </summary>
    private UiaTools.Field? Prepare(nint automation, Input input, UiaTools.Field? field)
    {
        var key = input.Message == 0x100;
        var front = Ours(Win32.GetForegroundWindow());
        input.Ours = key ? front : Ours(input.Root); // a key goes to the window in front, a click to the one under it
        if (!input.Ours) return field;
        var now = front ? UiaTools.Focused(automation) : null;
        if (now != null && !input.Passed && (field == null || !now.SameControl(field)))
        {
            // A field that was never looked at: reached and filled in faster than that. What it held before is not known.
            Left(field == null ? null : field with { Unsure = true }, input.Before);
            now = now with { Late = true };
            if (now.Password) Followed(now);
            field = now;
        }
        else if (field != null)
        {
            // A read counts only when the hook still held the input when it was done: after that the input may have
            // changed the field already (Enter empties many a field). Then the text of the last look is kept, and
            // marked as maybe too old unless the field still holds just that.
            var same = now != null && now.Same(field);
            if (!input.Passed && same) field = field with { Now = now!.Now, Unsure = false };
            else if (!input.Passed) field = field with { Unsure = field.Unsure || front }; // not the same any more, as with a title that changed: only the last look is left
            else if (!same || now!.Now != field.Now) field = field with { Unsure = true };
        }

        // What was entered before this click or key comes before it. A key that edits the text leaves the person in the
        // field: it goes on from the text of this moment, so that what is pasted is a change of it.
        var entered = field;
        if (!(key && input.Key == 0x09)) field = Left(field, input.Before);
        if (entered is { Password: false }) entered = entered with { Before = entered.Now, Unsure = false, Late = false };
        if (key)
        {
            var edits = input.Mods is "ctrl+" or "ctrl+shift+" && input.Key is 0x41 or 0x43 or 0x56 or 0x58 or 0x59 or 0x5A or 0x2E; // A C V X Y Z Delete
            _menu = _menu != 0 && input.Key is 0x0D or 0x1B ? 2 : 0;
            return edits || _menu != 0 ? entered : field;
        }

        input.Hit = UiaTools.HitAt(automation, input.X, input.Y);
        input.Late = input.Passed;
        input.Moved = input.Late && UiTools.RootAt(input.X, input.Y) != input.Root;

        // The same through a menu: a right click in the field, then "Paste" (an entry, or a button of a flyout).
        _menu = input.Message == 0x204 && input.Hit is { Type: 50004 or 50003 or 50030 } ? 1
            : _menu != 0 && input.Message == 0x201 && input.Hit is { Type: 50011 or 50000 } ? 2 : 0;
        return _menu != 0 ? entered : field;
    }

    /// <summary>The edit field that has the focus: remembered with what it held when it got it.</summary>
    private UiaTools.Field? Follow(nint automation, UiaTools.Field? field, List<Step> into)
    {
        if (!Ours(Win32.GetForegroundWindow())) return field;
        var asked = Environment.TickCount64;
        var now = UiaTools.Focused(automation);
        if (now != null && field != null && now.Same(field)) return field with { Now = now.Now, Unsure = false };
        if (now == null && _menu != 0) return field; // its menu is open
        Left(field, into);
        if (now == null) return null;

        // Seen long after the key or click that led to it, or only after "Paste" in its menu: it may have been filled in by then.
        if (!now.SameControl(field) && (_menu == 2 || (_movedAt != 0 && asked - _movedAt is > 100 and < 1000))) now = now with { Late = true };
        _movedAt = 0;
        Followed(now);
        return now;
    }

    private void Followed(UiaTools.Field field)
    {
        if (field.Password && (_lastPassword == null || !field.SameControl(_lastPassword))) Passwords++;
    }

    /// <summary>The person left a field: what they entered is a step.</summary>
    private UiaTools.Field? Left(UiaTools.Field? field, List<Step> into)
    {
        if (field == null) return null;
        var at = DateTime.UtcNow;
        if (field.Password)
        {
            // Once for a field, also when it is left several times in a row (Enter, a click in it).
            if (_lastPassword == null || !field.SameControl(_lastPassword))
                into.Add(new Step(at, $"# a password field had the focus here; what was entered is not known: {field.Step("...") ?? $"the field {field.Spec} in {field.Window}"}"));
            _lastPassword = field;
            return null;
        }

        _lastPassword = null;
        if (field.Now is not { } text) return null;
        if (text == field.Before)
        {
            if (!field.Late || text.Length == 0 || (field.SameControl(_lastUnseen) && _lastUnseen!.Now == text)) return null;
            _lastUnseen = field;
            into.Add(new Step(at, $"# the field {field.Spec} could not be read before it may have been filled in: when it was left it held {Format.Clip(text, 200)}" +
                                  (field.Step(text) is { Length: < 400 } ready ? $" (if that was entered here: {ready})" : "")));
            return null;
        }

        _lastUnseen = field;
        if (text.Contains('\n') || text.Contains('\r'))
            into.Add(new Step(at, $"# {field.Step("...") ?? $"the field {field.Spec} in {field.Window}"}: several lines, which a step cannot hold"));
        else if (field.Step(text) is { } line)
            into.Add(new Step(at, line, field.Window, field.Unsure ? "the PC was busy when the next step's text was read: it is what the field held up to 0.2 s before it was left, and may lack the last letters typed" : null));
        else
            into.Add(new Step(at, $"# the field {field.Spec} in {field.Window} was given a text that a step line cannot hold (it, or one of those names, has both kinds of quotes); enter it another way. The text: {text}"));
        return null;
    }

    /// <summary>
    /// Is that a window of the watched program? Asked while a hook holds an input back, so the answer for a process
    /// is kept for a second: listing all processes for every click takes longer than a click should wait.
    /// </summary>
    private bool Ours(nint window)
    {
        if (window == 0) return false;
        Win32.GetWindowThreadProcessId(window, out var pid);
        var now = Environment.TickCount64;
        if (_ours.TryGetValue(pid, out var known) && now < known.until) return known.ours;
        var ours = ProcessTools.Find(ProcessSnapshot.Take(), Program).Any(p => p.Pid == pid);
        if (_ours.Count > 200) _ours.Clear();
        _ours[pid] = (ours, now + 1000);
        return ours;
    }

    // ------------------------------------------------------------------ the worker: what it was, as steps

    private void Work(ManualResetEventSlim started) => UiaTools.Learn(automation =>
    {
        started.Set();
        foreach (var input in _read.GetConsumingEnumerable())
        {
            lock (_steps) _steps.AddRange(input.Before);
            try
            {
                if (input.Failed != null)
                {
                    Add(new Step(input.At, $"# {(input.Message == 0x100 ? "a key" : $"a click at {input.X},{input.Y}")} could not be read: {input.Failed}"));
                    if (input.Message != 0x100) (_down, _lastClick) = (null, null); // no step to make a drag or a double-click of
                }
                else if (input.Message == 0x100)
                {
                    if (input.Ours && input.Key != 0x09)
                        Add(new Step(input.At, $"key {input.Mods}{KeyName(input.Key)}", null, input.Key == 0x56 && input.Mods.StartsWith("ctrl+", StringComparison.Ordinal)
                            ? "this pastes what the clipboard holds when the steps are run; what the field held afterwards follows as `ui set` when it could be read" : null));
                }
                else if (input.Message == 0x202)
                {
                    // A press and a release far apart is a drag.
                    if (_down is { Message: 0x201 } down && Math.Abs(input.X - down.X) + Math.Abs(input.Y - down.Y) > 12)
                    {
                        lock (_steps)
                            if (_steps.Count > 0 && _steps[^1].At == down.At) _steps.RemoveAt(_steps.Count - 1);
                        Add(new Step(down.At, $"drag {down.X} {down.Y} {input.X} {input.Y} --screen"));
                    }
                }
                else if (input.Message != 0)
                {
                    if (!input.Ours)
                    {
                        if (!UiTools.IsOwnWindow(input.Root)) Elsewhere++;
                        _down = null;
                        continue;
                    }

                    // The second click of a double-click makes the step of the first one a double-click. When that
                    // step is not there to change, it is a click of its own: never dropped.
                    var twice = input.Message == 0x201 && _lastClick is { Message: 0x201 } first && (input.At - first.At).TotalMilliseconds <= GetDoubleClickTime()
                                && Math.Abs(input.X - first.X) + Math.Abs(input.Y - first.Y) <= 8 && Doubled(first, input);
                    if (twice)
                    {
                        (_down, _lastClick) = (input, null);
                        continue;
                    }

                    (_down, _lastClick) = (input, input);
                    Add(UiaTools.StepFor(automation, input.At, input.Root, input.X, input.Y, input.Message == 0x204 ? "rclick" : "click", input.Hit, input.Late, input.Moved));
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
            {
                Add(new Step(input.At, $"# a click at {input.X},{input.Y} could not be read: {ex.Message}"));
            }
        }
    });

    /// <summary>Makes the step of the click before a double-click. False when the last step is not that click's.</summary>
    private bool Doubled(Input first, Input second)
    {
        lock (_steps)
        {
            if (_steps.Count == 0 || _steps[^1].At != first.At) return false;
            var last = _steps[^1];
            if (last.Line.StartsWith("ui click ", StringComparison.Ordinal)) _steps[^1] = last with { At = second.At, Line = "ui dblclick " + last.Line[9..] };
            else if (last.Line.StartsWith("click ", StringComparison.Ordinal) && !last.Line.Contains(" --button ", StringComparison.Ordinal)) _steps[^1] = last with { At = second.At, Line = last.Line + " --double" };
            else return false;
            return true;
        }
    }

    private void Add(Step step)
    {
        lock (_steps) _steps.Add(step);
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

        // The reader ends with the field the person is still in, then the worker with what is left to write. A reader
        // that is stuck in a program that does not answer is not waited for: the worker ends with what it has.
        if (_reader.IsAlive) _reader.Join(3000);
        _read.CompleteAdding();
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
    /// <summary>
    /// An edit field with the focus. Now: what it holds (null for a password field, which is never read).
    /// Unsure: Now could not be read again when the field was left, and is as old as the last look at it.
    /// Late: Before was read when the person may have typed already.
    /// </summary>
    internal sealed record Field(string Spec, string Window, string Place, bool Password, string? Before, string? Now, bool Unsure = false, bool Late = false)
    {
        public bool Same(Field other) => SameControl(other) && Window == other.Window;

        /// <summary>The same but for the window's title, which can change while the person types ("Form *").</summary>
        public bool SameControl(Field? other) => other != null && Place == other.Place && Spec == other.Spec;

        /// <summary>The step that enters that text again, or null when a step line cannot hold it (see <see cref="Word"/>).</summary>
        public string? Step(string text)
        {
            if (Word(Spec) is not { } spec || Word(text) is not { } value || WindowArg(Window) is not { } window) return null;

            // A text or a name that begins with - would be read as an option (and the word after it as its value:
            // `ui set "#args" "-v" --window "My App"` set the text "My App"). After a lone -- nothing is an option.
            return Spec.StartsWith('-') || text.StartsWith('-') ? $"ui set {window} -- {spec} {value}" : $"ui set {spec} {value} {window}";
        }
    }

    /// <summary>The control under a click, as far as a step needs it: how `ui click` names it ("" when it has no name), its kind and its place.</summary>
    internal sealed record Hit(string Spec, int Type, RECT Rect);

    /// <summary>
    /// A word of a step line, in quotes when it needs them; null when a step line cannot hold it. `run` splits a line
    /// at spaces and takes what is between two quotes of one kind as it stands: it knows no escape, so a text with
    /// both kinds of quotes, or with a line break, cannot be written.
    /// </summary>
    private static string? Word(string text)
    {
        if (text.Contains('\n') || text.Contains('\r')) return null;
        if (text.Length > 0 && !text.Any(c => char.IsWhiteSpace(c) || c is '"' or '\'' or '#' or '>') && text[0] != '-') return text;
        if (!text.Contains('"')) return $"\"{text}\"";
        return text.Contains('\'') ? null : $"'{text}'";
    }

    /// <summary>
    /// <c>--window "Title"</c> for a step line, or null when a step line cannot hold the title. A title that begins
    /// with - is written <c>--window="-x"</c>: as a word of its own it would be taken for an option.
    /// </summary>
    internal static string? WindowArg(string window) => Word(window) is not { } word ? null : window.StartsWith('-') ? "--window=" + word : "--window " + word;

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

    /// <summary>
    /// A window as a step names it: its title, its class when it has none, its handle when it is gone. The class of a
    /// WPF window ends in an id that is another one each time the program runs (HwndWrapper[MyApp;;9f6c…]): without it.
    /// </summary>
    internal static string WindowName(string title, string cls)
        => title.Length > 0 ? title : cls.StartsWith("HwndWrapper[", StringComparison.Ordinal) && cls.LastIndexOf(';') is > 0 and var end ? cls[..(end + 1)] : cls;

    private static unsafe string WindowSpec(nint root)
    {
        // Asked of that one window (not looked up in the list of all windows): this is read while a hook holds an input back.
        if (!Win32.IsWindow(root)) return $"0x{(long)root:X}";
        var buf = stackalloc char[512];
        var title = new string(buf, 0, Math.Max(0, Win32.GetWindowText(root, buf, 512)));
        return WindowName(title, title.Length > 0 ? "" : UiTools.ClassOf(root));
    }

    /// <summary>
    /// A control's kind, name, id and place, and nothing else: read while a hook holds an input back, so not its
    /// state or its text (<see cref="Describe"/> reads the text of an edit field, which can be long, and a password).
    /// </summary>
    private static unsafe (int type, string name, string id, RECT rect) Glance(nint element)
    {
        RECT rect = default;
        ((delegate* unmanaged[Stdcall]<nint, RECT*, int>)(*(void***)element)[43])(element, &rect); // get_CurrentBoundingRectangle
        return (Int(element, 21), Bstr(element, 23), Bstr(element, 29), rect);
    }

    internal static unsafe Field? Focused(nint automation)
    {
        nint element = 0;
        if (((delegate* unmanaged[Stdcall]<nint, nint*, int>)(*(void***)automation)[8])(automation, &element) < 0 || element == 0) return null; // GetFocusedElement
        try
        {
            var (type, name, id, rect) = Glance(element);
            if (type is not (50004 or 50003 or 50030)) return null; // Edit, ComboBox, Document
            var root = Win32.GetAncestor(Win32.GetForegroundWindow(), 2);
            var password = StateProperty(element, 30019) == 1; // IsPassword
            var text = password ? null : ReadValue(element);
            var spec = id.Length > 0 && !id.All(char.IsDigit) ? "#" + id : name.Length > 0 ? name : $"@{(rect.Left + rect.Right) / 2},{(rect.Top + rect.Bottom) / 2}";
            return new Field(spec, WindowSpec(root), $"{rect.Left},{rect.Top}", password, text, text);
        }
        finally
        {
            Release(element);
        }
    }

    /// <summary>
    /// The control at a point, as a click there means it: the text or picture inside a button is not what was meant,
    /// but the nearest thing around it that can be clicked. Null when UI Automation gives none.
    /// </summary>
    internal static unsafe Hit? HitAt(nint automation, int x, int y)
    {
        nint element = 0;
        if (((delegate* unmanaged[Stdcall]<nint, long, nint*, int>)(*(void***)automation)[7])(automation, (uint)x | ((long)y << 32), &element) < 0 || element == 0) return null; // ElementFromPoint (the POINT goes by value)
        var walker = ControlViewWalker(automation);
        try
        {
            var hit = Glance(element);
            var at = element;
            for (var i = 0; i < 6 && walker != 0 && !Clickable(hit.type); i++)
            {
                var up = Out(walker, 3, at); // GetParentElement
                if (at != element) Release(at);
                at = up;
                if (up == 0) break;
                var above = Glance(up);
                if (above.type == 50032) break; // the window
                if (Clickable(above.type)) hit = above;
            }

            if (at != 0 && at != element) Release(at);
            return new Hit(hit.id.Length > 0 && !hit.id.All(char.IsDigit) ? "#" + hit.id : hit.name, hit.type, hit.rect);
        }
        finally
        {
            Release(element);
            Release(walker);
        }
    }

    /// <summary>
    /// The step that does again what a click at that point did: the control by its id or name as `ui click` would find
    /// it, or the point itself when it has no name. The control was read before the click took effect
    /// (<paramref name="hit"/>); which of several controls of that name it is, is counted here, afterwards.
    /// </summary>
    /// <param name="late">The control was read when the click may have taken effect already.</param>
    /// <param name="moved">By then another window was at that point: the control that was read is not the one that was clicked.</param>
    internal static unsafe Learner.Step StepFor(nint automation, DateTime at, nint root, int x, int y, string verb, Hit? hit, bool late, bool moved)
    {
        var window = WindowSpec(root);
        Learner.Step ByPlace(string why) => new(at, verb == "rclick" ? $"click {x} {y} --screen --button right" : $"click {x} {y} --screen", null, why);
        if (moved) return ByPlace($"a click in {window}, by its place on the screen: the PC was busy, and when the control could be read another window was at that point");
        if (hit == null) return ByPlace("no control is known there: by its place on the screen");
        var spec = hit.Spec;
        if (spec.Length == 0 || hit.Type == 50032) return ByPlace($"a {TypeName(hit.Type)} without a name in {window}: by its place on the screen");
        if (Word(spec) is not { } name || WindowArg(window) is not { } windowArg)
            return ByPlace($"a {TypeName(hit.Type)} in {window} whose name, or the window's title, a step line cannot hold (both kinds of quotes, or a line break): by its place on the screen");

        // Which of several, as `ui click` counts them. A click that closed the window leaves nothing to count.
        var nth = "";
        var note = late ? "the PC was busy: the control of the next step was read after the click, not before it; check that it is the one that was clicked" : null;
        void Check(string what) => note = note == null ? what : note + "; " + what;
        if (window.Length > 0 && window == WindowName("", UiTools.ClassOf(root))) Check("the window of the next step has no title (a popup, a menu) and is named by its class, which other windows of the program can share");
        var top = Out(automation, 6, root); // ElementFromHandle
        if (top != 0)
        {
            const int most = 3000;
            var nodes = Walk(automation, top, 40, most, true, out _, System.Diagnostics.Stopwatch.GetTimestamp() + (2 * System.Diagnostics.Stopwatch.Frequency));
            var partly = _walkTimedOut || _walkFailed != 0 || nodes.Count >= most;
            var same = FindAll(nodes, spec, out var unseen);
            var place = same.FindIndex(n => n.Rect.Left == hit.Rect.Left && n.Rect.Top == hit.Rect.Top && n.Type == hit.Type);
            if (same.Count > 1 && place > 0) nth = $" --nth {place + 1}";

            // Counted in a part of the window, or not found among the ones of that name: the number is not known.
            var unsure = partly ? "the window has more controls than were counted in 2 seconds, so which of several with that name the next step means (--nth) may be off"
                : same.Count > 1 && place < 0 ? $"{same.Count} controls have that name, and which of them was clicked could not be told: the next step takes the first, check --nth"
                : null;
            if (unsure != null) Check(unsure);

            // Scrolling is not a step, and --nth counts what is in sight.
            if (place >= 0 && same.Count + unseen > 1 && ScrolledTo(nodes, same[place]) is > 0 and var percent)
                Check($"several controls have that name, and the next step means the one it was with the list scrolled to {percent:0}%: scrolling is not noted, so scroll there first or name the row by its text");
            foreach (var n in nodes) Release(n.Element);
            if (nodes.Count == 0) Release(top);
        }

        // A name that begins with - would be read as an option: after a lone -- nothing is.
        return new(at, spec.StartsWith('-') ? $"ui {verb} {windowArg}{nth} -- {name}" : $"ui {verb} {name} {windowArg}{nth}", window, note);
    }

    /// <summary>How far down the nearest scrolled thing around a control is, in percent; 0 when nothing around it is.</summary>
    private static double ScrolledTo(List<Node> nodes, Node control)
    {
        var depth = control.Depth;
        for (var i = nodes.IndexOf(control); i >= 0 && depth > 0; i--)
        {
            if (nodes[i].Depth >= depth) continue;
            depth = nodes[i].Depth;
            if (NumberProperty(nodes[i].Element, 30055) is > 0 and var percent) return percent; // ScrollVerticalScrollPercent
        }

        return 0;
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
              password field is never read: a # line says where one was. So does one for a field that was filled in
              faster than it could be read.
              Scrolling is not noted: a step is for what was in sight then, and a # line says when that matters.
              Read the steps before running them: a click on something without a name has a place on the screen
              instead (`click X Y --screen`), a list may look different next time, and checks (`expect`) are for you
              to add. A # line above a step says what to check about it: a control that was read late because the
              PC was busy, several controls of one name, a text that a step line cannot hold.
              While it is on, each click and each noted key is held back for up to 70 ms, so that the field and the
              control are read as they were before it.
            """, (ctx, args) => Task.FromResult(Learn(ctx, args))) { Quiet = true, LoudVerbs = ["on", "off"] },
    ];

    private static readonly object Starting = new();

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
                lock (Starting) // two at once: none goes on that nobody can end
                {
                    ctx.Runtime.Learner?.Dispose();
                    ctx.Runtime.Learner = null;
                    try
                    {
                        ctx.Runtime.Learner = new Learner(a.Positionals[1], matches[0].Name);
                    }
                    catch (InvalidOperationException ex)
                    {
                        return ctx.Fail($"learn on: {ex.Message}.");
                    }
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

    /// <summary>A note may name a window or a control whose title has a line break: what follows it would be run as a step.</summary>
    private static string OneLine(string text) => text.Replace('\r', ' ').Replace('\n', ' ');

    private static void Print(TextWriter output, Learner learner)
    {
        var steps = learner.Steps();
        output.WriteLine($"# done by a person in {learner.Name}, {learner.SinceUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture)}; {steps.Count} step{(steps.Count == 1 ? "" : "s")}" +
                         (learner.Elsewhere > 0 ? $"; {learner.Elsewhere} click{(learner.Elsewhere == 1 ? "" : "s")} in other programs left out" : ""));
        if (learner.Passwords > 0) output.WriteLine($"# a password field had the focus {(learner.Passwords == 1 ? "once" : $"{learner.Passwords} times")}: what was entered is not known; add it yourself where the # line is");
        var window = "";
        foreach (var step in steps)
        {
            // Before the first step in a window: the window has to be there.
            if (step.Window is { } w && w != window && UiaTools.WindowArg(w) is { } arg)
            {
                output.WriteLine($"wait {arg} --timeout 30s");
                window = w;
            }

            if (step.Note != null) output.WriteLine("# " + OneLine(step.Note));
            output.WriteLine(OneLine(step.Line));
        }
    }
}
