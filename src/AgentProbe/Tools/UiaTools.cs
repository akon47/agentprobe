using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>
/// The window's controls as text, through Windows UI Automation: every button, field, list item and label with its
/// name, value and position. An agent can then act by NAME ("ui click Save") instead of guessing pixel coordinates
/// from a screenshot, which is cheaper to read and survives layout, DPI and theme changes.
/// <para>
/// COM is called through raw vtables (no runtime COM interop under NativeAOT). Slots follow UIAutomationClient.h.
/// </para>
/// </summary>
internal static unsafe partial class UiaTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("ui", "Desktop", "Read a window's controls as text and act on them by name (UI Automation)",
            """
            ui [window] [--grep REGEX] [--depth 12] [--max 300] [--all] [--class] [--pos] [--items] [--diff]
            ui --at @<x>,<y> [--depth 6]         what is at that point of the screen: the control there, the ones it
                                                 lies in (up to its window) and the ones inside it, each with its class
                 The control tree of a window (default: the foreground window; give part of its title, an HWND,
                 or for a window without a title its class as `windows` shows it in [brackets]).
                 One line per control: type, "name", #automation-id, =value, state.
                 --pos adds each control's center on screen (@x,y), for click/touch/drag by coordinates; a
                 control with neither name nor id always has it, and so does `ui get`. You act by name, so the
                 positions are left out unless asked for: they are a quarter of the text.
                 A long run of list, tree or grid items is cut to its first 8 and any selected one, with a line
                 that says how many are not listed; --items lists them all.
                 --diff prints only what changed since the last `ui` of that window (controls that appeared,
                 went, or read differently), instead of the whole tree again.
                 State is what the control reports: (selected) on the tab, list item or radio button that is the
                 selected one, (checked) / (unchecked) for a check box or toggle button, (expanded) / (collapsed),
                 (disabled), and (maximized) / (minimized) / (normal) on the window's own line. Without such a
                 word the control is not selected, or does not report that kind of state at all.
                 What can scroll says how far it is scrolled: (scroll v=52.8%), with h= when it scrolls sideways.
                 A slider, progress bar or spinner that reports a range gives its value with it: =0.739 (0..1)
                 (WPF and most modern controls do; an old Win32 trackbar only gives a bare number, its percentage).
                 The window's own line also has its position and size, so a window that moved or resized shows.
                 --class adds each control's class name in [brackets] ([ListBoxItem], [HwndHost]: a control that
                 is a native child window inside a WPF window takes input differently from the rest).
                 Unnamed layout containers are folded away. --all also lists off-screen controls.
                 --grep searches the WHOLE tree, off-screen controls included (to depth 40 unless --depth says
                 otherwise), also in the part of a long name or value that a line leaves out, and prints the matching
                 lines; --max then limits how many of them are printed, and the total is stated. A search that could
                 not cover everything says INCOMPLETE.
                 Every action below answers with what it did AND what changed on the screen in the moment after:
                 a window or menu that opened (with its text and buttons), one that closed, a control of this
                 window that reads differently, the program ending. "no change seen" is an answer too. So there
                 is no need to follow an action with `windows`, `ui` or a screenshot to see its effect; what
                 happens later than about a second is for `wait --ui` / `expect`. --no-watch leaves that out.
            ui click <name|#id> [--window W] [--nth N] [--mouse]   press a button / select an item (falls back to a mouse click on it)
            ui rclick <name|#id> [--window W]    right-click it (opens its context menu; `windows` then shows a popup)
            ui dblclick <name|#id> [--window W]  double-click it
            ui tap <name|#id> [--window W]       tap it by touch, as a finger on a touch screen would (see `touch`)
            ui dtap <name|#id> [--window W]      tap it twice by touch (a double tap)
            ui set <name|#id> <text> [--window W]  put text into an edit field
            ui get <name|#id> [--window W]       one control's line: value and state (compare before and after an action),
                                                 its name and value as long as they are (a listing cuts long ones with …)
              A control is named by its name (or part of it) or #automation-id. One that has neither is named by
              its kind and number, Edit:1 being the first edit field `ui` lists (Button:2, Text:3...; an action
              counts to depth 40, as `ui --depth 40` lists them), or by where
              it is: @512,294 (the innermost control at that point, as `ui --pos` prints it; quote it in PowerShell).
              Works with WPF, WinForms, Win32, UWP/WinUI and most browsers/Electron apps. Read the tree once, then act
              by name; take a screenshot only when you need to judge how something looks.
              ui click uses the control's own action where it has one (it works even when the control is
              covered or scrolled away) and the mouse otherwise; --mouse makes it the mouse in any case. A button
              that can only be toggled (a WPF ToggleButton) and a radio button are clicked with the mouse: their
              own action would set them without the app's click handler or command running (when the mouse
              cannot reach one, its own action is used and the answer says so). After toggling, the answer
              gives the new state.
              ui set puts the text into the edit field of a combo box when the name is the combo box's, reads
              the value back, and fails when the control still reads as before; --nth counts the edit fields,
              combo boxes, documents and spinners of that name when there are any. An action that finds no such
              control names the window it looked in.
              When several controls have that name the first is taken and the answer says how many there are:
              --nth 2 takes the second. They count in the order `ui` lists them, panes and groups after the
              controls (a tab and the page it shows have the same name: the tab is the first). The text inside a
              button, check box or list item that is its own label is not counted, nor is what is scrolled out of
              sight as long as one of that name is in sight. --nth works with every action.
              An action that needs the mouse or touch (rclick, dblclick, tap, dtap, and click on a control without an
              action of its own) is not done when another window covers the control: the answer names it. A
              control it needs that is scrolled out of sight (in a list, a drop-down) is scrolled into view first,
              by the control or its list item where they offer that, else by paging its list (put back when that
              does not find it), and the answer says so.
            """, UiAsync) { Quiet = true, Flags = UiFlags },
    ];

    private static readonly Guid ClsidAutomation = new("FF48DBA4-60EF-4201-AA87-54103EEF594E");
    private static readonly Guid IidAutomation = new("30CBE57D-D9D0-452A-AB13-7AC5AC4825EE");
    private static readonly Guid IidInvoke = new("FB377FBE-8EA6-46D5-9C73-6499642D3059");
    private static readonly Guid IidValue = new("A94CD8B1-0844-4CD6-9D2D-640537AB39E9");
    private static readonly Guid IidSelectionItem = new("A8EFA66A-0FDA-421A-9194-38021F3578EA");
    private static readonly Guid IidToggle = new("94CF8058-9B8D-4AB9-8BFD-4CD0A33C8C70");
    private static readonly Guid IidScrollItem = new("B488300F-D015-4F19-9C29-BB595E3645EF");

    private static readonly string[] TypeNames =
    [
        "Button", "Calendar", "CheckBox", "ComboBox", "Edit", "Hyperlink", "Image", "ListItem", "List", "Menu", "MenuBar", "MenuItem",
        "ProgressBar", "RadioButton", "ScrollBar", "Slider", "Spinner", "StatusBar", "Tab", "TabItem", "Text", "ToolBar", "ToolTip", "Tree",
        "TreeItem", "Custom", "Group", "Thumb", "DataGrid", "DataItem", "Document", "SplitButton", "Window", "Pane", "Header", "HeaderItem",
        "Table", "TitleBar", "Separator", "SemanticZoom", "AppBar",
    ];

    private sealed record Node(nint Element, int Type, string Name, string Id, string Value, bool Enabled, bool Offscreen, RECT Rect, int Depth);

    // ---- raw COM helpers

    private static void Release(nint p)
    {
        if (p != 0) ((delegate* unmanaged[Stdcall]<nint, uint>)(*(void***)p)[2])(p);
    }

    private static string Bstr(nint obj, int slot)
    {
        nint bstr = 0;
        if (((delegate* unmanaged[Stdcall]<nint, nint*, int>)(*(void***)obj)[slot])(obj, &bstr) < 0 || bstr == 0) return "";
        var s = new string((char*)bstr, 0, (int)SysStringLen(bstr));
        SysFreeString(bstr);
        return s;
    }

    private static int Int(nint obj, int slot)
    {
        var value = 0;
        ((delegate* unmanaged[Stdcall]<nint, int*, int>)(*(void***)obj)[slot])(obj, &value);
        return value;
    }

    /// <summary>
    /// The first call through <see cref="Out"/> on this thread that failed since this was last set to 0, as its HRESULT.
    /// "No element" is also what a tree walker answers at the last child, so only this tells "there is none" from
    /// "it could not be asked" (the control went while its program rebuilt a list, the program did not answer in time).
    /// </summary>
    [ThreadStatic]
    private static int _outFailed;

    private static nint Out(nint obj, int slot, nint arg)
    {
        nint result = 0;
        var hr = ((delegate* unmanaged[Stdcall]<nint, nint, nint*, int>)(*(void***)obj)[slot])(obj, arg, &result);
        if (hr >= 0) return result;
        if (_outFailed == 0) _outFailed = hr;
        return 0;
    }

    /// <summary>An HRESULT as it is printed, with what the ones UI Automation gives most often mean.</summary>
    private static string Hr(int hr) => $"0x{hr:X8}" + (uint)hr switch
    {
        0x80040201 => ": a control was gone before it could be read", // UIA_E_ELEMENTNOTAVAILABLE
        0x80131505 => ": the program did not answer in time", // UIA_E_TIMEOUT
        0x80070005 => ": access denied", // E_ACCESSDENIED
        _ => "",
    };

    private static nint Pattern(nint element, int patternId, Guid iid)
    {
        nint result = 0;
        ((delegate* unmanaged[Stdcall]<nint, int, Guid*, nint*, int>)(*(void***)element)[14])(element, patternId, &iid, &result); // GetCurrentPatternAs
        return result;
    }

    /// <summary>The control's current text (ValuePattern), e.g. what is typed in an edit box; "" also when it cannot be read.</summary>
    private static string ValueOf(nint element) => ReadValue(element) ?? "";

    /// <summary>The control's current text, or null when the control did not give one (which is not the same as an empty text).</summary>
    private static string? ReadValue(nint element)
    {
        var variant = stackalloc byte[24];
        new Span<byte>(variant, 24).Clear();
        if (((delegate* unmanaged[Stdcall]<nint, int, int, byte*, int>)(*(void***)element)[11])(element, 30045, 1, variant) < 0) return null; // GetCurrentPropertyValueEx(Value.Value), "not supported" told apart
        var text = *(ushort*)variant == 8 ? (*(nint*)(variant + 8) != 0 ? new string((char*)*(nint*)(variant + 8)) : "") : null; // VT_BSTR
        VariantClear(variant);
        return text;
    }

    /// <summary>
    /// A property that only some controls have (is selected, toggle state...), or null when this control does not
    /// report it. Asked with "ignore the default value", so "not supported" is not mistaken for false or 0.
    /// </summary>
    private static int? StateProperty(nint element, int propertyId)
    {
        var variant = stackalloc byte[24];
        new Span<byte>(variant, 24).Clear();
        if (((delegate* unmanaged[Stdcall]<nint, int, int, byte*, int>)(*(void***)element)[11])(element, propertyId, 1, variant) < 0) return null; // GetCurrentPropertyValueEx
        int? value = *(ushort*)variant switch
        {
            3 => *(int*)(variant + 8), // VT_I4
            11 => *(short*)(variant + 8) != 0 ? 1 : 0, // VT_BOOL
            _ => null, // VT_UNKNOWN: the "not supported" marker
        };
        VariantClear(variant);
        return value;
    }

    /// <summary>A number that only some controls have (a scroll position, a slider's value), or null when this control does not report it.</summary>
    private static double? NumberProperty(nint element, int propertyId)
    {
        var variant = stackalloc byte[24];
        new Span<byte>(variant, 24).Clear();
        if (((delegate* unmanaged[Stdcall]<nint, int, int, byte*, int>)(*(void***)element)[11])(element, propertyId, 1, variant) < 0) return null; // GetCurrentPropertyValueEx
        double? value = *(ushort*)variant switch
        {
            5 => *(double*)(variant + 8), // VT_R8
            4 => *(float*)(variant + 8), // VT_R4
            3 => *(int*)(variant + 8), // VT_I4
            _ => null, // VT_UNKNOWN: the "not supported" marker
        };
        VariantClear(variant);
        return value is { } v && double.IsFinite(v) ? v : null;
    }

    private static string Number(double v) => v.ToString(Math.Abs(v) >= 100 ? "0.#" : "0.###", System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>"0.739 (0..1)" for a control with a value in a range (slider, progress bar, spinner, scroll bar); "" for one without.</summary>
    private static string RangeOf(Node n)
    {
        if (n.Type is not (50015 or 50012 or 50016 or 50014)) return "";
        if (NumberProperty(n.Element, 30047) is not { } value) return ""; // RangeValue.Value
        var (min, max) = (NumberProperty(n.Element, 30049), NumberProperty(n.Element, 30050)); // Minimum, Maximum
        return min != null && max != null ? $"{Number(value)} ({Number(min.Value)}..{Number(max.Value)})" : Number(value);
    }

    [ThreadStatic]
    private static bool _withClass; // --class, --at and `ui get`: lines carry the control's class name

    [ThreadStatic]
    private static bool _mouseOnly; // ui click --mouse: not the control's own action

    [ThreadStatic]
    private static bool _withPos; // --pos, --at and `ui get`: lines carry the control's center on screen

    [ThreadStatic]
    private static bool _walkTimedOut; // the last walk on this thread stopped at its deadline

    [ThreadStatic]
    private static int _walkFailed; // not 0: the last walk on this thread could not read part of the tree, with this HRESULT

    /// <summary>" (selected)", " (checked)", " (expanded)"... as the control reports them; "" for one that reports none.</summary>
    private static string StateOf(Node n)
    {
        var sb = new StringBuilder();

        // How far something that scrolls is scrolled, in each direction it can scroll in (asked first: a
        // direction that cannot scroll answers 0 or -1 for its position, depending on the framework).
        if (n.Type is 50008 or 50023 or 50028 or 50036 or 50033 or 50030 or 50025 or 50026 or 50004) // List, Tree, DataGrid, Table, Pane, Document, Custom, Group, Edit
        {
            var parts = new List<string>();
            if (StateProperty(n.Element, 30058) == 1 && NumberProperty(n.Element, 30055) is >= 0 and var v) parts.Add($"v={Number(v)}%"); // Scroll.VerticallyScrollable, VerticalScrollPercent
            if (StateProperty(n.Element, 30057) == 1 && NumberProperty(n.Element, 30053) is >= 0 and var h) parts.Add($"h={Number(h)}%"); // Scroll.HorizontallyScrollable, HorizontalScrollPercent
            if (parts.Count > 0) sb.Append(" (scroll ").Append(string.Join(' ', parts)).Append(')');
        }

        // Controls that never have such a state are not asked: every question is a call into the other process.
        if (n.Type is 50020 or 50006 or 50033 or 50038 or 50027 or 50014 or 50037 or 50022 or 50017 or 50012 or 50004 or 50030) return sb.ToString();
        if (n.Type == 50032)
        {
            sb.Append(StateProperty(n.Element, 30075) switch { 0 => " (normal)", 1 => " (maximized)", 2 => " (minimized)", _ => "" }); // Window.WindowVisualState
            if (n.Rect.Width > 0) sb.Append($" {n.Rect.Left},{n.Rect.Top} {n.Rect.Width}x{n.Rect.Height}"); // where it is and how big: a window that moved shows
            return sb.ToString();
        }

        if (StateProperty(n.Element, 30079) == 1) sb.Append(" (selected)"); // SelectionItem.IsSelected
        sb.Append(StateProperty(n.Element, 30086) switch { 0 => " (unchecked)", 1 => " (checked)", 2 => " (indeterminate)", _ => "" }); // Toggle.ToggleState
        sb.Append(StateProperty(n.Element, 30070) switch { 0 => " (collapsed)", 1 => " (expanded)", 2 => " (partially expanded)", _ => "" }); // ExpandCollapse state; 3 = a leaf
        return sb.ToString();
    }

    private static Node Describe(nint element, int depth)
    {
        RECT rect = default;
        ((delegate* unmanaged[Stdcall]<nint, RECT*, int>)(*(void***)element)[43])(element, &rect); // get_CurrentBoundingRectangle
        var type = Int(element, 21);
        var value = type is 50004 or 50003 or 50015 or 50016 or 50030 ? ValueOf(element) : ""; // Edit, ComboBox, Slider, Spinner, Document
        return new Node(element, type, Bstr(element, 23), Bstr(element, 29), value, Int(element, 28) != 0, Int(element, 38) != 0, rect, depth);
    }

    private static string TypeName(int type) => type is >= 50000 and < 50041 ? TypeNames[type - 50000] : "Control";

    // ---- the work, on its own COM thread with a time limit (a hung app blocks UI Automation calls)

    /// <summary>
    /// Where one call stands between reading the window and acting on it. The thread that does the work goes on after
    /// the caller's time limit (a call into a busy program cannot be taken back), so the two settle here which of
    /// them was first: the worker moves <see cref="Stage"/> from 0 to 1 right before it acts, the caller from 0 to -1
    /// when it gives up. Whoever loses does not do its part: an action is never carried out after the caller has
    /// answered that it was not, and the caller does not say "not done" of one that was begun.
    /// </summary>
    private sealed class Gate
    {
        public int Stage;
        public int DoneCode;
        public volatile string? Done; // what the action answered, once it has come back
    }

    [ThreadStatic]
    private static Gate? _gate; // of the call this thread works for

    /// <param name="acts">The work ends in an action on a control (the answer at the time limit then says what became of it).</param>
    private static (int code, string text) OnComThread(Func<nint, (int, string)> work, int seconds = 20, bool acts = false)
    {
        (int, string) result = (1, "ui: no result");
        var gate = new Gate();
        var thread = new Thread(() =>
        {
            _gate = gate;
            CoInitializeEx(0, 0); // multithreaded apartment
            nint automation = 0;
            try
            {
                var clsid = ClsidAutomation;
                var iid = IidAutomation;
                var hr = CoCreateInstance(&clsid, 0, 1, &iid, &automation);
                result = hr < 0 || automation == 0 ? (1, $"ui: UI Automation is not available (0x{hr:X8}).") : work(automation);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                result = (1, "ui: " + (ex is RegexMatchTimeoutException slow ? Patterns.Unfinished(slow) : ex.Message));
            }
            finally
            {
                Release(automation);
                CoUninitialize();
            }
        })
        {
            IsBackground = true,
            Name = "uia",
        };
        thread.Start();
        if (thread.Join(TimeSpan.FromSeconds(seconds))) return result;
        const string why = "Either the application's UI thread is busy or hung (`windows`, `threads <pid>`), or the window has more controls than can be read in that time (a smaller --depth, or the HWND of a part of it).";
        if (Interlocked.CompareExchange(ref gate.Stage, -1, 0) == 0)
            return (1, $"ui: not finished within {seconds}s; whatever was read so far is not shown{(acts ? ", and the control was not acted on: nothing was done and nothing will be" : "")}. {why}");

        // The action was begun before the limit. What it answered is the answer; only the look at what it changed is missing.
        if (gate.Done is { } done)
            return (gate.DoneCode, $"{done}\n[the look at what changed afterwards did not finish within {seconds}s: the line above is what the action itself answered, and it is not repeated or undone. `ui` or `windows` shows what it led to]");
        return (1, $"ui: the action was begun within the {seconds}s limit and has not come back: it is not stopped, so it may have taken effect or still do so. Look before repeating it (`ui`, `windows`). {why}");
    }

    /// <summary>When several windows had the name: which was taken, for the answer (set by <see cref="RootFor"/> on this thread).</summary>
    [ThreadStatic]
    private static string? _windowChoice;

    private static nint RootFor(nint automation, string? window, out string title, out string error, out nint hwnd)
    {
        _windowChoice = null;
        error = "";
        title = "";
        hwnd = 0;
        if (string.IsNullOrEmpty(window))
        {
            hwnd = Win32.GetForegroundWindow();
            if (hwnd == 0)
            {
                error = "ui: there is no foreground window. Name one: ui <part of its title>   (see `windows`).";
                return 0;
            }
        }
        else if (window.StartsWith("0x", StringComparison.OrdinalIgnoreCase) && long.TryParse(window[2..], System.Globalization.NumberStyles.HexNumber, null, out var h))
        {
            hwnd = (nint)h;
        }
        else
        {
            // By title, or for a window without one by its class (as `windows` shows it in brackets).
            var match = UiTools.FindWindow(window, true, out _windowChoice);
            if (match == null)
            {
                error = $"ui: no window matches '{window}' (see `windows`)." + UiTools.UntitledHint();
                return 0;
            }

            hwnd = match.Hwnd;
        }

        if (UiTools.IsOwnWindow(Win32.GetAncestor(hwnd, 2) is var top && top != 0 ? top : hwnd))
        {
            error = "ui: that is agentprobe's own window on the target; its controls are not read or driven remotely. Name the app's window: ui <part of its title>   (see `windows`).";
            return 0;
        }

        var buf = stackalloc char[300];
        title = new string(buf, 0, Math.Max(0, Win32.GetWindowText(hwnd, buf, 300)));
        _outFailed = 0;
        var root = Out(automation, 6, hwnd); // ElementFromHandle
        if (root == 0)
        {
            // Why not is said as UI Automation said it: only "access denied" means a program with higher rights.
            var hr = _outFailed;
            error = !Win32.IsWindow(hwnd) ? $"ui: that window is gone (0x{(long)hwnd:X} is no window now): it closed before it could be read."
                : hr == unchecked((int)0x80070005) ? $"ui: could not attach to that window ({Hr(hr)}): it belongs to a program with higher rights than agentprobe has on the target. `elevate` asks the person there for administrator rights."
                : hr != 0 ? $"ui: could not attach to that window ({Hr(hr)}). Its controls were not read, which is not the same as it having none; `windows` shows whether it responds."
                : "ui: could not attach to that window: UI Automation gave no element for it and no reason. Its controls were not read, which is not the same as it having none.";
        }

        return root;
    }

    private static nint ControlViewWalker(nint automation)
    {
        nint walker = 0;
        ((delegate* unmanaged[Stdcall]<nint, nint*, int>)(*(void***)automation)[14])(automation, &walker); // get_ControlViewWalker
        return walker;
    }

    /// <summary>Depth-first walk of the control view. The caller releases every returned element.</summary>
    /// <remarks>
    /// A step to a child or a sibling that fails ends that branch like its last child would, and the walk goes on with
    /// the rest: <see cref="_walkFailed"/> then has the HRESULT, and what was read is not the whole tree.
    /// </remarks>
    /// <param name="deadline">A <see cref="System.Diagnostics.Stopwatch"/> timestamp after which the walk stops where it is (0: none); <see cref="_walkTimedOut"/> then says so.</param>
    private static List<Node> Walk(nint automation, nint root, int maxDepth, int maxNodes, bool includeOffscreen, out bool deeper, long deadline = 0)
    {
        deeper = false;
        _walkTimedOut = false;
        _walkFailed = 0;
        _outFailed = 0;
        var cutByDepth = false;
        var nodes = new List<Node>();
        var walker = ControlViewWalker(automation);
        if (walker == 0)
        {
            _walkFailed = unchecked((int)0x80004005); // E_FAIL: nothing was read, which is not a window without controls
            return nodes;
        }

        void Visit(nint element, int depth, bool inHidden)
        {
            // What lies in something that is out of sight is out of sight too, whatever it says of itself: a button in a
            // list item that is scrolled away calls itself visible, and was counted and pressed though no listing has it.
            var node = Describe(element, depth);
            if (inHidden && !node.Offscreen) node = node with { Offscreen = true };
            nodes.Add(node);
            if (nodes.Count >= maxNodes) return;
            if (deadline != 0 && System.Diagnostics.Stopwatch.GetTimestamp() > deadline)
            {
                _walkTimedOut = true;
                maxNodes = nodes.Count; // ends every loop above this one too
                return;
            }

            if (depth >= maxDepth)
            {
                var below = Out(walker, 4, element);
                if (below != 0)
                {
                    Release(below);
                    cutByDepth = true; // controls exist below the depth limit: the caller must be told
                }

                return;
            }

            var child = Out(walker, 4, element); // GetFirstChildElement
            var hidden = node.Offscreen && depth > 0;
            if (hidden && !inHidden && child != 0 && node.Rect.Width <= 0)
            {
                // One exception: the frame a WinUI app puts around an open menu has no size and says it is off-screen,
                // while the menu in it is there for everyone to see.
                hidden = StateProperty(child, 30022) != 0; // IsOffscreen
            }

            if (hidden && !includeOffscreen)
            {
                Release(child); // nothing useful below an off-screen container
                return;
            }

            while (child != 0 && nodes.Count < maxNodes)
            {
                Visit(child, depth + 1, hidden);
                child = Out(walker, 6, child); // GetNextSiblingElement
            }

            if (child != 0) Release(child);
        }

        Visit(root, 0, false);
        Release(walker);
        deeper = cutByDepth;
        _walkFailed = _outFailed;
        return nodes;
    }

    [ThreadStatic]
    private static bool _clipped; // a line built since the flag was last cleared had its name or value cut

    /// <summary>What a control's line says about the control itself: type, name, id, value and state. No class, no position.</summary>
    /// <param name="whole">The name and value as long as they are (`ui get`); otherwise long ones are cut, and <see cref="_clipped"/> says so.</param>
    private static string Core(Node n, bool whole = false) => Words(n, RangeOf(n), whole ? 4000 : 0) + States(n);

    /// <summary>The state part of a control's line.</summary>
    private static string States(Node n) => StateOf(n) + (n.Enabled ? "" : " (disabled)") + (n.Offscreen ? " (off-screen)" : "");

    /// <summary>
    /// A control for comparing and searching: its line as it is printed, and, when a name, id or value in it is cut, those
    /// words as long as they are (<see cref="UiEntry.Long"/>). What lies behind the cut counts like the rest: a line added to
    /// a log is a change, and an error number at the end of a long message is found.
    /// </summary>
    private static UiEntry EntryOf(Node n, out string whole)
    {
        var (range, states) = (RangeOf(n), States(n));
        var cut = n.Name.Length > 70 || n.Id.Length > 40 || (range.Length == 0 && n.Value.Length > 60);
        var words = Words(n, range, 0);
        var full = cut ? Words(n, range, 200_000) : null;
        whole = (full ?? words) + states;
        return new UiEntry(KeyOf(n), words + states, full);
    }

    /// <param name="most">0: long texts are cut as a listing prints them; else they are given whole, up to this many characters.</param>
    private static string Words(Node n, string range, int most)
    {
        string Cut(string text, int max)
        {
            if (most == 0)
            {
                if (text.Length > max) _clipped = true;
                return Format.Clip(text, max);
            }

            // Whole, up to a limit that a document's text can pass: a control can hold megabytes. For a comparison, what
            // is behind that limit is still told apart, by its length and a number made of it.
            return Format.Head(text, most).Replace('\r', ' ').Replace('\n', ' ').Replace('\t', ' ') + (text.Length <= most ? ""
                : most > 4000 ? $"…[{text.Length} characters, {text.GetHashCode():X}]"
                : $"…[cut: it holds {text.Length} characters; `ui set` and the app's own files have the rest]");
        }

        var sb = new StringBuilder();
        sb.Append(TypeName(n.Type));
        if (n.Name.Length > 0) sb.Append(" \"").Append(Cut(n.Name, 70)).Append('"');
        if (n.Id.Length > 0 && !n.Id.All(char.IsDigit)) sb.Append(" #").Append(Cut(n.Id, 40));
        if (range.Length > 0) sb.Append(" =").Append(range);
        else if (n.Value.Length > 0) sb.Append(" =").Append(Cut(n.Value, 60));
        return sb.ToString();
    }

    /// <summary>A control that cannot be named in `ui click`: it has neither a name nor an id of its own.</summary>
    private static bool Nameless(Node n) => n.Name.Length == 0 && (n.Id.Length == 0 || n.Id.All(char.IsDigit));

    /// <summary>
    /// The line as it is printed: the class when asked for, and the position when asked for (--pos, `ui get`,
    /// --at) or when the position is the only handle the control has.
    /// </summary>
    private static string Line(Node n, int indent, string? core = null)
    {
        core ??= Core(n);
        var sb = new StringBuilder();
        sb.Append(' ', indent * 2);
        var type = TypeName(n.Type);
        if (_withClass && Bstr(n.Element, 30) is { Length: > 0 } cls) sb.Append(type).Append(" [").Append(Format.Clip(cls, 40)).Append(']').Append(core, type.Length, core.Length - type.Length); // get_CurrentClassName
        else sb.Append(core);
        if ((_withPos || Nameless(n)) && !n.Offscreen && n.Rect.Width > 0) sb.Append(" @").Append((n.Rect.Left + n.Rect.Right) / 2).Append(',').Append((n.Rect.Top + n.Rect.Bottom) / 2);
        return sb.ToString();
    }

    /// <summary>An unnamed layout container, text or image: folded away in a listing, its children move up a level.</summary>
    private static bool Structural(Node n) =>
        n.Depth > 0 && n.Name.Length == 0 && n.Value.Length == 0 && (n.Id.Length == 0 || n.Id.All(char.IsDigit)) && n.Type is 50033 or 50026 or 50025 or 50020 or 50006 or 50038 or 50027;

    /// <summary>
    /// Every control the name stands for, by the first rule that finds any: the exact name, the exact id, part of
    /// the name. The ones on the screen are meant, which are the ones a listing shows; only when there is none, the ones
    /// that are not. (So an item that is scrolled away and has exactly that name comes before one in sight that has
    /// it as a part of its name: "item 1" is not "item 12".) They come in tree order, but a container (pane, group,
    /// window) after the controls: a tab and the page it shows have the same name, and "click that name" means the tab.
    /// </summary>
    /// <param name="unseen">How many more have that name, but are not on the screen and not in the result.</param>
    private static List<Node> FindAll(List<Node> nodes, string spec, out int unseen)
    {
        unseen = 0;
        if (spec.Trim() is "" or "#") return []; // nothing was named: that is not "every control without a name"

        // @x,y: the innermost control at that point of the screen (the smallest one there that is on the screen).
        if (Point(spec) is var (px, py))
        {
            return nodes.Where(n => !n.Offscreen && n.Rect.Width > 0 && px >= n.Rect.Left && px < n.Rect.Right && py >= n.Rect.Top && py < n.Rect.Bottom)
                .OrderBy(n => (long)n.Rect.Width * n.Rect.Height).ThenByDescending(n => n.Depth).Take(1).ToList();
        }

        // Type:N, for a control with neither name nor id: Edit:1 is the first edit field on the screen, in the order
        // `ui` lists them. (A control that is really named "Edit:1" is found by its name first.)
        if (ByType(spec) is var (type, number) && !nodes.Any(n => n.Name.Equals(spec, StringComparison.OrdinalIgnoreCase)))
        {
            var ofType = OfType(nodes, type);
            return number <= ofType.Count ? [ofType[number - 1]] : [];
        }

        var byId = spec.StartsWith('#');
        foreach (var rule in byId ? [n => n.Id.Equals(spec[1..], StringComparison.OrdinalIgnoreCase)] : new Func<Node, bool>[]
                 {
                     n => n.Name.Equals(spec, StringComparison.OrdinalIgnoreCase),
                     n => n.Id.Equals(spec, StringComparison.OrdinalIgnoreCase),
                     n => n.Name.Contains(spec, StringComparison.OrdinalIgnoreCase),
                 })
        {
            var found = nodes.Where(rule).ToList();
            if (found.Count == 0) continue;
            if (!byId) found = WithoutOwnLabels(nodes, found);
            var seen = found.Where(n => !n.Offscreen).ToList();
            if (seen.Count > 0) (unseen, found) = (found.Count - seen.Count, seen);
            return byId ? found : [.. found.OrderBy(n => n.Type is 50033 or 50026 or 50032 ? 1 : 0)]; // Pane, Group, Window; the sort is stable
        }

        return [];
    }

    /// <summary>The controls of a kind that a listing shows, in its order: what Type:N counts.</summary>
    private static List<Node> OfType(List<Node> nodes, int type) => nodes.Where((n, i) => n.Type == type && !n.Offscreen && !Structural(n) && !OwnLabel(nodes, i)).ToList();

    /// <summary>
    /// Leaves out the text that a button, check box, list item or the like holds as its own label: a WPF Button
    /// "Later" has a Text "Later" inside it, which is not a second control of that name.
    /// </summary>
    private static List<Node> WithoutOwnLabels(List<Node> nodes, List<Node> found)
    {
        if (found.Count < 2 || !found.Any(n => n.Type == 50020)) return found; // Text
        return found.Where(n => !OwnLabel(nodes, n.Type == 50020 ? nodes.IndexOf(n) : -1)).ToList();
    }

    /// <summary>The control at <paramref name="index"/> is a text that only repeats the name of the button, menu item, list item or the like it lies in.</summary>
    private static bool OwnLabel(List<Node> nodes, int index)
    {
        if (index < 0 || nodes[index].Type != 50020 || nodes[index].Name.Length == 0) return false;
        var depth = nodes[index].Depth;
        for (var i = index - 1; i >= 0 && depth > 0; i--)
        {
            if (nodes[i].Depth >= depth) continue;
            depth = nodes[i].Depth;
            if (nodes[i].Type is 50000 or 50002 or 50005 or 50007 or 50011 or 50013 or 50019 or 50024 or 50029 or 50031 or 50035 // Button, CheckBox, Hyperlink, ListItem, MenuItem, RadioButton, TabItem, TreeItem, DataItem, SplitButton, HeaderItem
                && (!nodes[i].Offscreen || nodes[index].Offscreen) && nodes[i].Name.Equals(nodes[index].Name, StringComparison.OrdinalIgnoreCase)) return true;
        }

        return false;
    }

    /// <summary>A window's name in a listing: its title in quotes, or (marked by a leading \0) its handle and class.</summary>
    private static string WindowName(string title) => title.StartsWith('\0') ? title[1..] : $"\"{Format.Clip(title, 70)}\"";

    /// <summary>"@512,294" as a point of the screen, or null.</summary>
    private static (int x, int y)? Point(string spec)
    {
        if (!spec.StartsWith('@')) return null;
        var parts = spec[1..].Split(',');
        return parts.Length == 2 && int.TryParse(parts[0].Trim(), out var x) && int.TryParse(parts[1].Trim(), out var y) ? (x, y) : null;
    }

    /// <summary>"Edit:1" as a control type and a number from 1, or null.</summary>
    private static (int type, int number)? ByType(string spec)
    {
        var colon = spec.LastIndexOf(':');
        if (colon <= 0 || !int.TryParse(spec[(colon + 1)..], out var number) || number < 1) return null;
        var index = Array.FindIndex(TypeNames, t => t.Equals(spec[..colon], StringComparison.OrdinalIgnoreCase));
        return index < 0 ? null : (50000 + index, number);
    }

    /// <summary>Why a control was not found, when the name looks like something else: a type, a number of a type, a point.</summary>
    private static string NotFoundHint(List<Node> nodes, string spec)
    {
        if (Point(spec) is var (x, y)) return $" No control of this window is on the screen at {x},{y} (`ui --at @{x},{y}` shows what is there).";
        if (ByType(spec) is var (type, _))
            return $" The window has {OfType(nodes, type).Count} {TypeName(type)} control(s) on the screen that `ui` lists.";
        if (Array.FindIndex(TypeNames, t => t.Equals(spec, StringComparison.OrdinalIgnoreCase)) is >= 0 and var i)
            return $" '{spec}' is a kind of control, not a name: a control without a name is picked by kind and number ({TypeNames[i]}:1 is the first one `ui` lists) or by where it is (@x,y, as `ui` prints it).";

        // The names there are to choose from: a button that is called something else than expected (a localized one,
        // "Restore Down" for "Restore") is then picked without another look at the window.
        var names = nodes.Where(n => n.Type is 50000 or 50002 or 50005 or 50011 or 50013 or 50019 or 50031) // Button, CheckBox, Hyperlink, MenuItem, RadioButton, TabItem, SplitButton
            .Where(n => !n.Offscreen && n.Name.Trim().Length > 0).Select(n => Format.Clip(n.Name.Trim(), 30)).Distinct().ToList();
        return names.Count == 0 ? "" : $" It has: {string.Join(", ", names.Take(10).Select(n => $"\"{n}\""))}{(names.Count > 10 ? $" and {names.Count - 10} more" : "")}.";
    }

    private static string[] UiFlags => ["all", "class", "mouse", "pos", "items", "diff", "no-watch"];

    private static Task<int> UiAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, UiFlags);
        var verb = a.Positionals.Count > 0 ? a.Positionals[0].ToLowerInvariant() : "";
        var isAction = verb is "click" or "rclick" or "dblclick" or "tap" or "dtap" or "set" or "get";
        var withClass = a.Flag("class") || verb == "get" || a.Has("at");
        var withPos = a.Flag("pos") || verb == "get";
        if (a.Has("at"))
        {
            var point = (a.Get("at") ?? "").TrimStart('@').Split(',');
            if (point.Length != 2 || !int.TryParse(point[0], out var ax) || !int.TryParse(point[1], out var ay))
                return Task.FromResult(ctx.Fail("ui --at: which point? Screen coordinates as `ui --pos` prints them: ui --at @342,1156"));
            var (atCode, atText) = OnComThread(automation =>
            {
                _withClass = true;
                _withPos = true;
                return At(automation, ax, ay, Math.Clamp(a.GetInt("depth", 6), 0, 40));
            });
            (atCode == 0 ? ctx.Out : ctx.Err).WriteLine(atText.TrimEnd());
            return Task.FromResult(atCode);
        }

        var window = isAction ? a.Get("window") : (a.Positionals.Count > 0 ? string.Join(' ', a.Positionals) : null);
        if (isAction && a.Positionals.Count < 2) return Task.FromResult(ctx.Fail($"ui {verb}: which control? Give its name or #id (see `ui`)."));
        if (isAction && a.Positionals[1].Trim() is "" or "#") return Task.FromResult(ctx.Fail($"ui {verb}: the name of the control is empty; nothing was done. Give its name or #id, or for one without either its kind and number (Edit:1) or its place (@x,y)."));
        if (verb == "set" && a.Positionals.Count < 3) return Task.FromResult(ctx.Fail("ui set: usage: ui set <name|#id> <text>"));
        if (isAction && verb != "set" && a.Positionals.Count > 2)
            return Task.FromResult(ctx.Fail($"ui {verb}: one control at a time, and '{Format.Clip(string.Join(' ', a.Positionals.Skip(2)), 60)}' is left over; nothing was done. A name of several words goes in quotes: ui {verb} \"{Format.Clip(string.Join(' ', a.Positionals.Skip(1)), 60)}\""));

        Regex? grep = null;
        if (a.Get("grep") is { } pattern)
        {
            try
            {
                grep = new Regex(pattern, RegexOptions.IgnoreCase);
            }
            catch (ArgumentException ex)
            {
                return Task.FromResult(ctx.Fail("ui: bad --grep pattern: " + ex.Message));
            }
        }

        // A search looks at the whole tree: its limit is on the lines printed, not on the controls looked at.
        const int searchLimit = 20000;
        // A listing prints at most --max lines, but looks at four times as many controls: a long list that is
        // folded into a few lines must not keep the rest of the window from being read.
        var max = Math.Max(1, a.GetInt("max", 300));
        var walkLimit = isAction ? 4000 : grep != null ? searchLimit : a.Flag("items") ? max : (int)Math.Min(max * 4L, int.MaxValue);
        var nth = a.Has("nth") ? a.GetInt("nth", 0) : (int?)null;
        if (nth is < 1) return Task.FromResult(ctx.Fail("ui: --nth wants a number from 1."));
        if (a.Flag("diff") && (isAction || grep != null)) return Task.FromResult(ctx.Fail("ui --diff compares two listings of a window: it goes with `ui [window]`, not with --grep or an action (an action says what changed by itself)."));
        var depth = a.GetInt("depth", isAction || grep != null ? 40 : 12);
        string? picked = null; // several windows had that name: which one was taken
        var (code, text) = OnComThread(automation =>
        {
            _withClass = withClass;
            _withPos = withPos;
            var root = RootFor(automation, window, out var title, out var error, out var hwnd);
            picked = _windowChoice;
            if (root == 0) return (2, error);
            var listingTitle = title.Length > 0 ? title : "\0" + $"0x{(long)hwnd:X} [{Format.Clip(UiTools.ClassOf(hwnd), 50)}]"; // a window without a title: by handle and class
            var nodes = Walk(automation, root, depth, walkLimit, a.Flag("all") || isAction || grep != null, out var deeper);
            var failed = _walkFailed;
            try
            {
                _mouseOnly = a.Flag("mouse");
                if (isAction) return Act(ctx, verb, a.Positionals, nodes, nth, hwnd, title, nodes.Count >= walkLimit ? walkLimit : 0, failed, automation, !a.Flag("no-watch"));
                var entries = grep == null ? new List<UiEntry>() : null;
                var listing = Render(nodes, listingTitle, grep, a.Flag("all"), max, walkLimit, deeper, a.Flag("items"), entries, failed, out var leftOut);
                if (entries == null) return (0, listing);

                // What a listing holds depends on how it was asked for: the next --diff must know, or every control
                // below an earlier --depth 3 would be one that "appeared".
                var now = new UiListing(DateTime.UtcNow, entries, $"--depth {depth} --max {max}{(a.Flag("all") ? " --all" : "")}{(a.Flag("items") ? " --items" : "")}", leftOut);
                var earlier = RememberListing(hwnd, now);
                if (!a.Flag("diff")) return (0, listing);
                if (earlier == null) return (0, $"[--diff: this is the first `ui` of that window in this session, so there is nothing to compare with; the whole listing follows]\n{listing}");
                if (earlier.Options != now.Options)
                    return (0, $"[--diff: the last `ui` of that window was made with other options ({earlier.Options}; this one with {now.Options}), and two such listings do not hold the same controls: nothing was compared, the whole listing follows]\n{listing}");
                return (0, DiffListing(listingTitle, earlier, now));
            }
            finally
            {
                foreach (var n in nodes) Release(n.Element);
            }
        }, grep != null ? 60 : isAction ? 30 : 20, isAction && verb != "get");

        if (picked != null) text = picked + "\n" + text;
        (code == 0 ? ctx.Out : ctx.Err).WriteLine(text.TrimEnd());
        return Task.FromResult(code);
    }

    /// <summary>
    /// <c>ui --at</c>: the control at a point of the screen, the controls it lies in (outermost first, up to its
    /// window) and what is inside it. For "what did that tap land on?".
    /// </summary>
    private static (int, string) At(nint automation, int x, int y, int depth)
    {
        if (UiTools.IsOwnWindow(UiTools.RootAt(x, y)))
            return (2, $"ui --at: {x},{y} is on agentprobe's own window on the target; its controls are not read remotely.");
        nint element = 0;
        var found = ((delegate* unmanaged[Stdcall]<nint, long, nint*, int>)(*(void***)automation)[7])(automation, (uint)x | ((long)y << 32), &element); // ElementFromPoint (the POINT goes by value)
        if (found < 0) return (1, $"ui --at: UI Automation could not look at {x},{y} (0x{found:X8}); that is not the same as nothing being there.");
        if (element == 0) return (1, $"ui --at: UI Automation finds no control at {x},{y}.");

        var walker = ControlViewWalker(automation);
        var above = new List<nint>();
        var inside = new List<Node>();
        try
        {
            // Upwards: its parents. The last one is the desktop itself, which is not listed (unless the chain
            // was cut before it got there, which the answer then says).
            const int most = 60;
            var cutAbove = false;
            var failedAbove = 0;
            if (walker != 0)
            {
                _outFailed = 0;
                var up = Out(walker, 3, element); // GetParentElement
                while (up != 0 && above.Count < most)
                {
                    above.Add(up);
                    up = Out(walker, 3, up);
                }

                cutAbove = up != 0;
                failedAbove = _outFailed; // the chain ended at a parent that could not be asked, not at the desktop
                Release(up);
                if (!cutAbove && failedAbove == 0 && above.Count > 0)
                {
                    Release(above[^1]);
                    above.RemoveAt(above.Count - 1);
                }
            }

            above.Reverse();
            var sb = new StringBuilder();
            for (var i = 0; i < above.Count; i++) sb.Append(Line(Describe(above[i], 0), i)).Append('\n');

            inside = Walk(automation, element, depth, 400, true, out var deeper);
            var failedInside = _walkFailed;
            for (var i = 0; i < inside.Count; i++)
            {
                var line = Line(inside[i], above.Count + inside[i].Depth);
                sb.Append(i == 0 ? "> " + line.TrimStart().PadLeft(line.TrimStart().Length + Math.Max(0, (above.Count * 2) - 2)) : line).Append('\n');
            }

            var note = (cutAbove ? $" (only the nearest {most} of what it lies in)" : failedAbove != 0 ? $" (INCOMPLETE: what it lies in could not be read up to its window, {Hr(failedAbove)})" : "") +
                       (inside.Count >= 400 ? " (stopped at 400 controls inside it)" : deeper ? $" (more below depth {depth}: raise --depth)" : "") +
                       (failedInside != 0 ? $" (INCOMPLETE: reading what is inside it failed part way, {Hr(failedInside)})" : "");
            return (0, $"at {x},{y}: '>' marks the control there; above it the {above.Count} it lies in, below it the {Math.Max(0, inside.Count - 1)} inside it{note}; [class] after each type\n" + sb);
        }
        finally
        {
            foreach (var n in inside) Release(n.Element); // the walk hands back the element it started from as its first node
            if (inside.Count == 0) Release(element);
            foreach (var e in above) Release(e);
            Release(walker);
        }
    }

    /// <param name="entries">When given, filled with what the listing says about each control it lists (for <c>--diff</c>).</param>
    /// <param name="failed">Not 0 when the walk could not read part of the tree: its HRESULT.</param>
    /// <param name="leftOut">In a few words what of the window is not in the listing ("" when it is whole), for <c>--diff</c>.</param>
    private static string Render(List<Node> nodes, string title, Regex? grep, bool all, int max, int walkLimit, bool deeper, bool items, List<UiEntry>? entries, int failed, out string leftOut)
    {
        _clipped = false;
        var sb = new StringBuilder();
        var shown = 0;
        var matched = 0;
        var folded = 0;
        var cutLines = false;

        // Fold away unnamed layout containers: their children move up one level, which keeps the tree short.
        var indentAt = new int[64];

        // A long run of items (list items, tree items, grid rows) under one parent: the first few are listed and
        // the rest counted. A run is tracked per depth; `parentAt` is the node last seen at each depth.
        const int foldAbove = 12, keep = 8;
        var parentAt = new int[64];
        var runParent = new int[64];
        var runType = new int[64];
        var runSeen = new int[64];
        var runFolded = new int[64];
        var runIndent = new int[64];
        var runLong = new bool[64];
        Array.Fill(runParent, -2);
        var open = new List<int>(); // depths that have a run with folded items
        var skipBelow = -1;

        void EndRun(int depth)
        {
            if (runFolded[depth] > 0)
            {
                sb.Append(' ', runIndent[depth] * 2).Append($"… {runFolded[depth]} more {TypeName(runType[depth])} here, not listed (--items lists them, --grep finds one)\n");
                folded += runFolded[depth];
                open.Remove(depth);
            }

            runFolded[depth] = 0;
            runParent[depth] = -2;
        }

        for (var i = 0; i < nodes.Count; i++)
        {
            var n = nodes[i];
            if (skipBelow >= 0)
            {
                if (n.Depth > skipBelow) continue; // inside an item that is not listed
                skipBelow = -1;
            }

            var d = Math.Min(n.Depth, 63);
            parentAt[d] = i;
            var structural = Structural(n);
            var parentIndent = n.Depth == 0 ? -1 : indentAt[Math.Min(n.Depth - 1, 63)];
            var unseen = n.Offscreen && !all && grep == null && n.Depth > 0;
            var indent = structural || unseen ? parentIndent : parentIndent + 1; // what is not listed does not indent what is in it
            indentAt[d] = indent;
            for (var k = open.Count - 1; k >= 0; k--)
            {
                if (open[k] > d) EndRun(open[k]); // back above it: that run is over
            }

            if (grep == null && !all && OwnLabel(nodes, i)) continue; // the button's line has that text already
            if (structural || unseen) continue; // a search covers off-screen controls too; they say "(off-screen)"
            if (grep == null && !items && n.Type is 50007 or 50029 or 50024) // ListItem, DataItem, TreeItem
            {
                var parent = d == 0 ? -1 : parentAt[d - 1];
                if (runParent[d] != parent || runType[d] != n.Type)
                {
                    EndRun(d);
                    (runParent[d], runType[d], runSeen[d], runIndent[d]) = (parent, n.Type, 0, Math.Max(0, indent));
                    var length = 0;
                    for (var j = i; j < nodes.Count && nodes[j].Depth >= n.Depth; j++)
                    {
                        if (nodes[j].Depth > n.Depth) continue;
                        if (nodes[j].Type != n.Type) break;
                        if (!nodes[j].Offscreen || all) length++;
                    }

                    runLong[d] = length > foldAbove;
                }

                runSeen[d]++;
                if (runLong[d] && runSeen[d] > keep && StateProperty(n.Element, 30079) != 1) // SelectionItem.IsSelected: the selected one is always listed
                {
                    if (runFolded[d]++ == 0) open.Add(d);
                    skipBelow = n.Depth;
                    continue;
                }
            }
            else
            {
                EndRun(d);
            }

            if (grep == null && shown >= max)
            {
                cutLines = true; // looked at, not printed: the first line says so
                continue;
            }

            var wasClipped = _clipped;
            var entry = EntryOf(n, out var whole);
            if (grep != null)
            {
                // Looked for in the line as it would be without the cuts and without the indent, which is not printed here.
                var uncut = Line(n, 0, whole);
                var found = grep.Match(uncut);
                if (found.Success) matched++;
                if (!found.Success || shown >= max) // the ones past --max are counted, not printed
                {
                    _clipped = wasClipped;
                    continue;
                }

                var printed = Line(n, 0, entry.Text);
                sb.Append(printed);
                if (entry.Long != null && !grep.IsMatch(printed))
                {
                    var from = Math.Max(0, found.Index - 40);
                    sb.Append("  (past the cut: …").Append(Format.Clip(uncut[from..], found.Index - from + Math.Min(found.Length, 100) + 40)).Append(')');
                }

                sb.Append('\n');
                shown++;
                continue;
            }

            entries?.Add(entry);
            sb.Append(Line(n, Math.Max(0, indent), entry.Text)).Append('\n');
            shown++;
        }

        for (var k = open.Count - 1; k >= 0; k--) EndRun(open[k]);
        if (folded > 0) entries?.Add(new UiEntry(FoldedKey, $"{folded} list, tree or grid items that are not listed", null));

        // What was left out is said in the first line: a search that stopped early is not "no match".
        var cut = nodes.Count >= walkLimit;
        var note = grep == null
            ? (cut ? $" (stopped at {walkLimit} controls: narrow with --grep, or raise --max)" : cutLines ? $" (the first {max} lines; the window has more: narrow with --grep, or raise --max)" : "")
            : (matched > shown ? $" of {matched} that match (--max prints more)" : "") +
              (cut ? $" (INCOMPLETE: the search stopped after {walkLimit} controls, there may be more matches; name a smaller window)" : "");
        if (deeper) note += grep == null ? " (more controls exist below the depth limit: raise --depth)" : " (controls below the depth limit were not searched: raise --depth)";

        // A step of the walk failed: what is below or after that control is missing, and nothing else shows it.
        if (failed != 0) note += $" (INCOMPLETE: part of the window could not be read, {Hr(failed)}; {(grep == null ? "controls are missing here" : "there may be more matches")}, try again)";
        leftOut = string.Join(" and ", new[]
        {
            cut ? $"what comes after the first {walkLimit} controls" : cutLines ? $"what comes after the first {max} lines" : "",
            deeper ? "what lies below the depth limit" : "",
            failed != 0 ? "a part that could not be read" : "",
            folded > 0 ? $"{folded} folded list, tree or grid items (--items compares them too)" : "",
        }.Where(x => x.Length > 0));
        var what = grep == null ? "controls" : matched > shown ? "matching controls shown" : "controls match";
        var positions = _withPos ? "'@x,y' is each control's center on screen" : "--pos adds positions (@x,y)";
        if (_clipped) positions += "; a long name or value ends in … (cut: `ui get <name>` gives it whole)";
        return $"window {WindowName(title)}: {shown} {what}{note}; {positions}\n" +
               (shown > 0 ? sb.ToString() : grep != null && (cut || deeper || failed != 0) ? "[no match among the controls that were searched; see the first line for what was not]\n" : "[no control matches]\n");
    }

    /// <param name="cutAt">Not 0 when only the first that many controls of the window were read.</param>
    /// <param name="failed">Not 0 when the walk could not read part of the window: its HRESULT.</param>
    /// <param name="watch">Also say what changed on the screen in the moment after the action.</param>
    private static (int, string) Act(ToolContext ctx, string verb, List<string> positionals, List<Node> nodes, int? nth, nint hwnd, string title, int cutAt, int failed, nint automation, bool watch)
    {
        var (code, text, node, several, unseen) = ActOn(ctx, verb, positionals, nodes, nth, hwnd, title, watch && verb != "get" ? automation : 0, out var watching);
        if (code != 0 && watching != null && node != null && watching.Hwnd != 0 && watching.Visible && _acted && !Win32.IsWindowVisible(watching.Hwnd))
        {
            // The window went away under the action (a button that closes it, or ends the program): the control
            // could not answer any more, which is not the same as the action not having run. Only when the window
            // was there before and the control was really called or input sent: a refusal that came before
            // that (a disabled button of a hidden window) stays the refusal it is.
            code = 0;
            text = $"acted on {TypeName(node.Type)} \"{Format.Clip(node.Name.Length > 0 ? node.Name : node.Id, 50)}\": its window went away during the action, so the control gave no proper answer; the action did run";
        }

        if (code == 0 && watching != null)
        {
            text += "\n" + Changes(automation, watching);
        }

        if (cutAt > 0 && (code != 0 || several > 1))
            text += $"\n[only the first {cutAt} controls of the window were read: there may be more with that name]";
        if (failed != 0 && (code != 0 || several > 1))
            text += $"\n[INCOMPLETE: part of the window could not be read ({Hr(failed)}): there may be controls with that name that were not looked at; try again]";

        // Several controls have that name: say so, and where the one that was taken is, so a wrong pick shows.
        if (several > 1 && node != null && nth == null)
        {
            var where = node.Offscreen || node.Rect.Width <= 0 ? "off-screen" : $"@{(node.Rect.Left + node.Rect.Right) / 2},{(node.Rect.Top + node.Rect.Bottom) / 2}";
            var first = $"[{several} controls have that name; this is the first ({where}). --nth 2 takes the next{(unseen > 0 ? $"; {unseen} more that are off-screen are not counted" : "")}]";
            var lineEnd = text.IndexOf('\n'); // right after what was done, before what changed
            text = lineEnd < 0 ? text + "\n" + first : text[..lineEnd] + "\n" + first + text[lineEnd..];
        }

        return (code, text);
    }

    /// <param name="watchWith">The automation object when what the action changes is to be reported, else 0.</param>
    /// <param name="watching">What the screen looked like right before the action (null when not asked for, or when nothing was done).</param>
    private static (int code, string text, Node? node, int several, int unseen) ActOn(ToolContext ctx, string verb, List<string> positionals, List<Node> nodes, int? nth, nint hwnd, string title, nint watchWith, out UiWatch? watching)
    {
        watching = null;
        var (code, text, node, several) = (0, "", (Node?)null, 0);
        var spec = positionals[1];
        var all = FindAll(nodes, spec, out var unseen);

        // The window that was looked in is part of the answer: without --window it is whatever was in front,
        // which after a command that started something can be the desktop itself.
        var where = title.Length > 0 ? $"window \"{Format.Clip(title, 60)}\"" : $"window 0x{(long)hwnd:X} {UiTools.Describe(hwnd)}";
        if (nodes.Count > 0 && Bstr(nodes[0].Element, 30) is "Progman" or "WorkerW") where += ", which is the desktop itself";
        if (all.Count == 0)
            return (1, $"ui {verb}: no control '{spec}' in {where}.{NotFoundHint(nodes, spec)} `ui --grep <text>` searches what is there; name another window with --window <title> (see `windows`).", null, 0, 0);

        // Text goes into a control that takes text: a label of the same name is not a choice for `set`.
        if (verb == "set" && all.Where(n => n.Type is 50004 or 50003 or 50030 or 50016).ToList() is { Count: > 0 } takeText) all = takeText; // Edit, ComboBox, Document, Spinner
        several = all.Count;
        if (nth > all.Count) return (1, $"ui {verb}: --nth {nth}, but only {all.Count} control{(all.Count == 1 ? " has" : "s have")} the name '{spec}' in {where}{(verb == "set" ? " (counting edit fields and combo boxes)" : "")}{(unseen > 0 ? $" and on the screen; {unseen} more {(unseen == 1 ? "is" : "are")} off-screen (scrolled away?) and not counted" : "")}.", null, all.Count, unseen);
        node = all[(nth ?? 1) - 1];

        // The text of a combo box lives in the edit field inside it.
        if (verb == "set" && node.Type == 50003)
        {
            var at = nodes.IndexOf(node);
            for (var i = at + 1; at >= 0 && i < nodes.Count && nodes[i].Depth > node.Depth; i++)
            {
                if (nodes[i].Type != 50004) continue;
                node = nodes[i];
                break;
            }
        }

        if (watchWith != 0) watching = Before(watchWith, hwnd, verb == "set" ? node.Element : 0); // its new value is in the answer already

        // The caller waits only so long, and reading the window (or the look before) may have taken longer: it has
        // then answered that nothing was done, and nothing is. See Gate.
        var changes = verb != "get";
        if (changes && _gate is { } gate && Interlocked.CompareExchange(ref gate.Stage, 1, 0) != 0)
        {
            watching?.Process?.Dispose();
            watching = null;
            return (1, $"ui {verb}: the time limit passed before the action; nothing was done.", null, 0, 0);
        }

        _scrolledInto = null;
        _acted = false;
        (code, text) = Do(ctx, verb, positionals, node, nodes, hwnd, title);
        if (changes && _gate is { } begun) (begun.DoneCode, begun.Done) = (code, text);
        return (code, text, _scrolledInto ?? node, several, unseen);
    }

    /// <summary>The nearest container a control lies in that can scroll (a list, a drop-down, a document), or null.</summary>
    private static Node? Scroller(List<Node> nodes, Node n)
    {
        var depth = n.Depth;
        for (var i = nodes.IndexOf(n) - 1; i >= 0 && depth > 0; i--)
        {
            if (nodes[i].Depth >= depth) continue;
            depth = nodes[i].Depth;
            if (StateProperty(nodes[i].Element, 30058) == 1 || StateProperty(nodes[i].Element, 30057) == 1) return nodes[i]; // Scroll.VerticallyScrollable, HorizontallyScrollable
        }

        return null;
    }

    /// <summary>
    /// The mouse or a finger cannot get to a control as it is: it is off-screen or has no size, its centre lies off
    /// the desktop, or outside what the nearest container that scrolls (a list, a drop-down) shows of it.
    /// </summary>
    private static bool OutOfSight(List<Node> nodes, Node n, Node? scroller = null)
    {
        if (n.Offscreen || n.Rect.Width <= 0 || n.Rect.Height <= 0) return true;
        var (x, y) = ((n.Rect.Left + n.Rect.Right) / 2, (n.Rect.Top + n.Rect.Bottom) / 2);
        var (vx, vy, vw, vh) = (Win32.GetSystemMetrics(76), Win32.GetSystemMetrics(77), Win32.GetSystemMetrics(78), Win32.GetSystemMetrics(79));
        if (x < vx || y < vy || x >= vx + vw || y >= vy + vh) return true;
        var a = scroller ?? Scroller(nodes, n);
        return a != null && a.Rect.Width > 0 && (x < a.Rect.Left || x >= a.Rect.Right || y < a.Rect.Top || y >= a.Rect.Bottom);
    }

    private static readonly Guid IidScroll = new("88F4D42A-E881-459D-A77C-73BBBB7E02DC");

    /// <summary>
    /// Scrolls a control into view. First the way UI Automation offers for that (ScrollItem), by the control itself or
    /// by the item it lies in (a check box or a button in a list item). A list that does not offer it (a Win32 list
    /// box) is scrolled itself, a page at a time, toward the control: the way follows from where the control lies, or
    /// else from its place among the items that are in sight. A list that never brings it into sight is put back where
    /// it was. The control as it is afterwards, or null and why not.
    /// </summary>
    private static (Node? moved, string? why) IntoView(ToolContext ctx, List<Node> nodes, Node node, string label)
    {
        static bool Same(Node a, Node b) => a.Offscreen == b.Offscreen && a.Rect.Left == b.Rect.Left && a.Rect.Top == b.Rect.Top && a.Rect.Right == b.Rect.Right && a.Rect.Bottom == b.Rect.Bottom;

        // What it says of itself now: that the item around it is out of sight (see Walk) is no answer to "did it move?".
        var start = Describe(node.Element, node.Depth);

        // The control's place, read until it stops changing: a list lays itself out again after a scroll.
        Node Settled(int pause = 50)
        {
            Thread.Sleep(pause + 10);
            var now = Describe(node.Element, node.Depth);
            for (var i = 0; i < 10; i++)
            {
                Thread.Sleep(pause);
                var next = Describe(node.Element, node.Depth);
                if (Same(next, now)) break;
                now = next;
            }

            return now;
        }

        var holders = new List<Node> { node };
        var depth = node.Depth;
        for (var i = nodes.IndexOf(node) - 1; i >= 0 && depth > 0 && holders.Count < 4; i--)
        {
            if (nodes[i].Depth >= depth) continue;
            depth = nodes[i].Depth;
            if (nodes[i].Type == 50032) break; // its window: there is nothing above to scroll
            holders.Add(nodes[i]);
        }

        foreach (var holder in holders)
        {
            var scrollItem = Pattern(holder.Element, 10017, IidScrollItem);
            if (scrollItem == 0) continue;
            ctx.Runtime.Audit.Write($"ui scroll {label} into view");
            var hr = ((delegate* unmanaged[Stdcall]<nint, int>)(*(void***)scrollItem)[3])(scrollItem); // ScrollIntoView
            Release(scrollItem);
            if (hr < 0) return (null, $" Scrolling it into view was refused (0x{hr:X8}).");
            var now = Settled();
            return Same(now, start) ? (null, " Scrolling it into view did not move it.") : (now, null);
        }

        // No item offers it: the list it lies in, scrolled by its own Scroll pattern.
        if (Scroller(nodes, node) is not { } box) return (null, " Neither it nor the item it lies in offers to be scrolled into view (UI Automation's ScrollItem), and nothing around it scrolls.");
        var scroll = Pattern(box.Element, 10004, IidScroll);
        if (scroll == 0) return (null, " Neither it nor the item it lies in offers to be scrolled into view, and the list around it cannot be scrolled from outside.");
        try
        {
            var vertical = StateProperty(box.Element, 30058) == 1;
            var percent = vertical ? 30055 : 30053; // Scroll.VerticalScrollPercent, HorizontalScrollPercent
            // Where it is now, to put it back; -1 leaves a direction that does not scroll alone.
            var h0 = StateProperty(box.Element, 30057) == 1 ? NumberProperty(box.Element, 30053) ?? -1 : -1;
            var v0 = vertical ? NumberProperty(box.Element, 30055) ?? -1 : -1;

            // Which way: from where the control lies when it has a place, else from its item's place among the
            // list's items next to the first one that is in sight.
            var way = 0;
            var (x, y) = ((node.Rect.Left + node.Rect.Right) / 2, (node.Rect.Top + node.Rect.Bottom) / 2);
            if (node.Rect.Width > 0 && node.Rect.Height > 0)
                way = vertical ? (y < box.Rect.Top ? -1 : y >= box.Rect.Bottom ? 1 : 0) : (x < box.Rect.Left ? -1 : x >= box.Rect.Right ? 1 : 0);
            if (way == 0)
            {
                // The list's own items only: its scroll bar is a child of it too, and always in sight.
                var children = new List<Node>();
                for (var i = nodes.IndexOf(box) + 1; i < nodes.Count && nodes[i].Depth > box.Depth; i++)
                    if (nodes[i].Depth == box.Depth + 1) children.Add(nodes[i]);
                var item = children.LastOrDefault(n => nodes.IndexOf(n) <= nodes.IndexOf(node));
                var items = item == null ? [] : children.Where(n => n.Type == item.Type).ToList();
                var mine = item == null ? -1 : items.IndexOf(item);
                var firstSeen = items.FindIndex(n => !OutOfSight(nodes, n, box));
                if (mine >= 0 && firstSeen >= 0) way = mine < firstSeen ? -1 : 1;
            }

            ctx.Runtime.Audit.Write($"ui scroll the list to {label}");
            var spent = System.Diagnostics.Stopwatch.StartNew();
            foreach (var direction in way != 0 ? [way, -way] : new[] { 1, -1 })
            {
                var last = start;
                for (var step = 0; step < 200 && spent.Elapsed < TimeSpan.FromSeconds(8); step++)
                {
                    var before = NumberProperty(box.Element, percent);
                    var amount = direction < 0 ? 0 : 3; // ScrollAmount_LargeDecrement, ScrollAmount_LargeIncrement
                    var hr = vertical
                        ? ((delegate* unmanaged[Stdcall]<nint, int, int, int>)(*(void***)scroll)[3])(scroll, 2, amount) // Scroll(NoAmount, amount)
                        : ((delegate* unmanaged[Stdcall]<nint, int, int, int>)(*(void***)scroll)[3])(scroll, amount, 2);
                    if (hr < 0) break;
                    var now = Settled(20);
                    if (!OutOfSight(nodes, now, box)) return (now, null);
                    var after = NumberProperty(box.Element, percent);
                    if (before != null ? after == before : Same(now, last)) break; // at the end: it moves no further
                    last = now;
                }
            }

            ((delegate* unmanaged[Stdcall]<nint, double, double, int>)(*(void***)scroll)[4])(scroll, h0, v0); // SetScrollPercent: back where it was (-1 = leave)
            return (null, " Scrolling its list through did not bring it into sight; the list was put back where it was.");
        }
        finally
        {
            Release(scroll);
        }
    }

    /// <summary>
    /// The mouse or a finger at a control's centre only reaches the control when nothing lies in front of it.
    /// Null when the way is clear, else the refusal to return (nothing is done then).
    /// </summary>
    private static string? Covered(string verb, string label, int x, int y, nint hwnd, string title) =>
        UiTools.WrongTarget(x, y, hwnd, $"`focus \"{Format.Clip(title, 60)}\"` brings its window to the front.") is { } wrong
            ? $"ui {verb}: {label} is at {x},{y}, but {wrong}"
            : null;

    /// <summary>
    /// <see cref="Covered"/>, and also that Windows lets the mouse through to that window: its program may have higher
    /// rights. <paramref name="unsure"/>: a line for the answer when that could not be told, else "". (Touch needs no
    /// such look: Windows refuses it with an error.)
    /// </summary>
    private static string? OutOfReach(string verb, string label, int x, int y, nint hwnd, string title, out string unsure)
    {
        unsure = "";
        if (Covered(verb, label, x, y, hwnd, title) is { } covered) return covered;
        var higher = UiTools.HigherRights(hwnd, out var note);
        if (note != null) unsure = "\n" + note;
        return higher == null ? null : $"ui {verb}: {label} needs the mouse here, but {higher}";
    }

    [ThreadStatic]
    private static Node? _scrolledInto; // the control as it was after the last action scrolled it into view

    [ThreadStatic]
    private static bool _acted; // the last action on this thread got as far as calling into the control or sending it input

    private static (int, string) Do(ToolContext ctx, string verb, List<string> positionals, Node node, List<Node> nodes, nint hwnd, string title)
    {
        // A control without a name or id is told by where it is: "Edit:1" alone would not show which one was taken.
        var label = Nameless(node) && node.Rect.Width > 0
            ? $"{TypeName(node.Type)} at @{(node.Rect.Left + node.Rect.Right) / 2},{(node.Rect.Top + node.Rect.Bottom) / 2}"
            : $"{TypeName(node.Type)} \"{Format.Clip(node.Name.Length > 0 ? node.Name : node.Id, 50)}\"";

        // What needs the mouse or a finger needs the control on the screen: one scrolled out of sight (in a list, a
        // drop-down) is scrolled into view first, as a person would, and the answer says so. When that is not
        // possible the action is refused as before, and the answer says what was tried.
        var seen = "";
        var triedToScroll = "";
        void BringIntoView()
        {
            if (!OutOfSight(nodes, node)) return;
            var was = node.Offscreen || node.Rect.Width <= 0 ? "off-screen" : $"at {(node.Rect.Left + node.Rect.Right) / 2},{(node.Rect.Top + node.Rect.Bottom) / 2}";
            var (moved, why) = IntoView(ctx, nodes, node, label);
            if (moved != null)
            {
                node = moved;
                _scrolledInto = moved;
                if (!OutOfSight(nodes, moved)) seen = $"; it was scrolled into view first (it was {was})";
                else
                {
                    node = moved with { Offscreen = true }; // where it is now belongs to something else: no mouse there
                    triedToScroll = " Scrolling it into view moved it, but not into sight.";
                }
            }
            else triedToScroll = why ?? "";
        }

        switch (verb)
        {
            case "get":
                return (0, Line(node, 0, Core(node, whole: true))); // one control: its name and value as long as they are

            case "tap" or "dtap":
            {
                // Touch has no action of its own in UI Automation either: a finger does it, at the control's centre.
                BringIntoView();
                if (node.Offscreen || node.Rect.Width <= 0) return (1, $"ui {verb}: {label} is not visible on screen.{triedToScroll}");
                var x = (node.Rect.Left + node.Rect.Right) / 2;
                var y = (node.Rect.Top + node.Rect.Bottom) / 2;
                if (Covered(verb, label, x, y, hwnd, title) is { } covered) return (1, covered + triedToScroll);
                var blocked = UiTools.DisabledWindowAt(x, y);
                ctx.Runtime.Audit.Write($"ui {verb} {label} at {x},{y}");
                _acted = true; // the first of two taps can close the window, and the second then fail
                if (UiTools.TouchTaps(x, y, verb == "dtap" ? 2 : 1, ctx.Ct) is { } failure) return (1, $"ui {verb}: {label} at {x},{y}: {failure}");
                return (0, $"{(verb == "dtap" ? "tapped twice" : "tapped")} {label} by touch at {x},{y}{seen}" + (blocked != null ? "\n" + blocked.Replace("The click did nothing there", "The touch did nothing there") : ""));
            }

            case "set":
            {
                var text = string.Join(' ', positionals.Skip(2));
                var value = Pattern(node.Element, 10002, IidValue);
                if (value == 0) return (1, $"ui set: {label} does not accept text. Click it and use `type` instead.");
                var before = ReadValue(node.Element);
                int hr;
                _acted = true;
                fixed (char* p = text)
                {
                    var bstr = SysAllocString(p);
                    hr = ((delegate* unmanaged[Stdcall]<nint, nint, int>)(*(void***)value)[3])(value, bstr); // SetValue
                    SysFreeString(bstr);
                }

                Release(value);
                if (hr < 0) return (1, $"ui set: {label} refused the text (0x{hr:X8}; read-only?).");
                ctx.Runtime.Audit.Write($"ui set {label} ({text.Length} characters)");

                // A control can accept the call and keep its value (a combo box that only takes entries of its
                // list does). What it holds now is read back, for up to a second: some programs take the text in
                // a moment later. A password field does not give its value away, and some controls give none.
                if (Int(node.Element, 35) != 0) return (0, $"set {label} ({text.Length} characters; not checked: a password field does not show what it holds)"); // get_CurrentIsPassword
                static string Plain(string v) => v.Replace("\r", "").TrimEnd();
                var now = ReadValue(node.Element);
                for (var i = 0; i < 5 && now != null && Plain(now) != Plain(text) && now == before; i++)
                {
                    Thread.Sleep(200);
                    now = ReadValue(node.Element);
                }

                if (now == null) return (0, $"set {label} ({text.Length} characters); the control does not give its value back, so that it took the text is not checked");
                if (Plain(now) == Plain(text)) return (0, $"set {label}: now =\"{Format.Clip(now, 60)}\"");
                return now == before
                    ? (1, $"ui set: {label} took the call and still reads =\"{Format.Clip(now, 60)}\", as before: the text does not seem to have been taken (a control that only accepts its own entries? the wrong one of several with that name: --nth? or it shows the same value in another form). `ui get` shows it; if the text is not in, click the control and use `type`.")
                    : (0, $"set {label}; it now reads =\"{Format.Clip(now, 60)}\", which is not exactly the text given (the control changes what it is given)");
            }

            case "rclick" or "dblclick":
            {
                // These have no action of their own in UI Automation: the mouse does them, at the control's centre.
                BringIntoView();
                if (node.Offscreen || node.Rect.Width <= 0) return (1, $"ui {verb}: {label} is not visible on screen.{triedToScroll}");
                var x = (node.Rect.Left + node.Rect.Right) / 2;
                var y = (node.Rect.Top + node.Rect.Bottom) / 2;
                if (OutOfReach(verb, label, x, y, hwnd, title, out var unsure) is { } covered) return (1, covered + triedToScroll);
                ctx.Runtime.Audit.Write($"ui {verb} {label} at {x},{y}");
                var blocked = UiTools.DisabledWindowAt(x, y); // these two go through the mouse, which a disabled window ignores
                var sent = UiTools.Mouse(x, y, 0x0001);
                Thread.Sleep(40);
                var (down, up, times) = verb == "rclick" ? (0x0008u, 0x0010u, 1) : (0x0002u, 0x0004u, 2);
                for (var i = 0; i < times; i++)
                {
                    sent &= UiTools.Mouse(x, y, down);
                    sent &= UiTools.Mouse(x, y, up);
                    Thread.Sleep(60);
                }

                if (!sent) return (1, $"ui {verb}: {label} at {x},{y}: {UiTools.InputNotTaken}");
                _acted = true;
                return (0, $"{(verb == "rclick" ? "right-clicked" : "double-clicked")} {label} at {x},{y}{seen}{unsure}" + (blocked != null ? "\n" + blocked : ""));
            }

            default:
            {
                if (!node.Enabled) return (1, $"ui click: {label} is disabled.");
                var logged = false;
                var refused = "";
                var why = _mouseOnly ? "--mouse" : "the control has no action of its own that worked";
                var hadInvoke = false;
                var toggleOnly = false; // a button whose only action is "toggle": the mouse is tried first
                var selectOnly = false; // a radio button: its "select" sets it without the app's click handler; the mouse first

                // Toggle, and say which way it went ("toggled" alone does not).
                (int, string)? Toggle(string note)
                {
                    var t = Pattern(node.Element, 10015, IidToggle);
                    if (t == 0) return null;
                    if (!logged) ctx.Runtime.Audit.Write($"ui click {label}");
                    logged = true;
                    _acted = true;
                    var result = ((delegate* unmanaged[Stdcall]<nint, int>)(*(void***)t)[3])(t);
                    Release(t);
                    if (result < 0)
                    {
                        refused = $" (its own action answered 0x{result:X8} first, and may have had an effect)";
                        return null;
                    }

                    var state = StateProperty(node.Element, 30086) switch { 0 => ": now unchecked", 1 => ": now checked", 2 => ": now indeterminate", _ => "" };
                    return (0, $"toggled {label}{state}{note}");
                }

                (int, string)? Select(string note)
                {
                    var sel = Pattern(node.Element, 10010, IidSelectionItem);
                    if (sel == 0) return null;
                    if (!logged) ctx.Runtime.Audit.Write($"ui click {label}");
                    logged = true;
                    _acted = true;
                    var result = ((delegate* unmanaged[Stdcall]<nint, int>)(*(void***)sel)[3])(sel); // Select
                    Release(sel);
                    if (result < 0)
                    {
                        refused = $" (its own action answered 0x{result:X8} first, and may have had an effect)";
                        return null;
                    }

                    return (0, $"selected {label}{note}");
                }

                // Prefer the control's own action; it works even when the window is covered or scrolled.
                foreach (var (patternId, iid, what) in new[] { (10000, IidInvoke, "invoked"), (10010, IidSelectionItem, "selected"), (10015, IidToggle, "toggled") })
                {
                    if (_mouseOnly) break;
                    if (patternId == 10015)
                    {
                        // A button that offers "toggle" and no "invoke" (a WPF ToggleButton): toggling flips its
                        // checked state and does NOT run the click handler the app hangs on it. A click with the
                        // mouse does both, so that comes first; toggling is what is left when the mouse cannot reach.
                        if (node.Type is 50000 or 50031 && !hadInvoke)
                        {
                            var only = Pattern(node.Element, patternId, iid);
                            if (only == 0) break;
                            Release(only);
                            toggleOnly = true;
                            why = "a button that can only be toggled: its own action would flip its state without the app's click handler running";
                            break;
                        }

                        if (Toggle("") is { } toggled) return toggled;
                        continue;
                    }

                    // A radio button (WPF, WinForms) offers "select", which sets it the way a binding to IsChecked sees
                    // but runs neither its Click handler nor its Command, and an app that acts there does nothing.
                    // The mouse does both; selecting is what is left when the mouse cannot reach it.
                    if (patternId == 10010 && node.Type == 50013 && !hadInvoke)
                    {
                        var only = Pattern(node.Element, patternId, iid);
                        if (only == 0) continue;
                        Release(only);
                        selectOnly = true;
                        why = "a radio button: its own action (select) would set it without the app's click handler or command running";
                        break;
                    }

                    // A WinForms button is clicked by a message posted to it, not by Invoke. Invoke runs the click handler
                    // inside the call, and a handler that opens a modal dialog itself (the ordinary way there) does not
                    // return until that dialog is closed: `ui click` stood still for its whole time limit and then said
                    // it had not finished, and for as long as the dialog stayed open UI Automation answered for that
                    // program only after long waits (15 s to read the dialog, seen). The posted BM_CLICK runs the same
                    // handler from the program's own message loop.
                    if (patternId == 10000 && node.Type == 50000 && WinFormsButton(node.Element) is var button && button != 0)
                    {
                        if (!logged) ctx.Runtime.Audit.Write($"ui click {label}");
                        logged = true;
                        if (UiTools.Post(button, 0x00F5)) return (0, $"{what} {label}"); // BM_CLICK
                    }

                    var p = Pattern(node.Element, patternId, iid);
                    if (p == 0) continue;
                    if (patternId == 10000) hadInvoke = true;
                    if (!logged) ctx.Runtime.Audit.Write($"ui click {label}"); // before the call: a button that opens a dialog may not return for a while
                    logged = true;
                    _acted = true;
                    if (!ActWithin(p, ActionPatience, Int(node.Element, 20), hwnd, out var hr)) // Invoke / Select; get_CurrentProcessId
                        return (0, $"{what} {label} (its action has not come back after {Number(ActionPatience.TotalSeconds)}s: the program is still in its click handler, as it is for as long as a dialog it opened there stays open)");
                    if (hr >= 0) return (0, $"{what} {label}");
                    refused = $" (its own action answered 0x{hr:X8} first, and may have had an effect)";
                }

                BringIntoView();
                var x = (node.Rect.Left + node.Rect.Right) / 2;
                var y = (node.Rect.Top + node.Rect.Bottom) / 2;
                var unsure = "";
                var unreachable = node.Offscreen || node.Rect.Width <= 0 ? $"ui click: {label} is not visible on screen, and the mouse is the only way here ({why}){refused}.{triedToScroll}"
                    : OutOfReach(verb, label, x, y, hwnd, title, out unsure) is { } covered ? covered + refused + triedToScroll
                    : null;
                if (unreachable != null)
                {
                    // The mouse cannot get to it. A toggle-only button can still be toggled, and the answer says
                    // what that does not do.
                    var refusedBefore = refused;
                    if (toggleOnly && !_mouseOnly && Toggle(" (the mouse could not reach it, so it was only toggled: the app's click handler may not have run)") is { } instead) return instead;
                    if (selectOnly && !_mouseOnly && Select(" (the mouse could not reach it, so it was only selected: the app's click handler or command may not have run)") is { } selected) return selected;
                    return (1, unreachable + (refused != refusedBefore ? $" Its own action was tried instead{refused}." : ""));
                }

                // No action of its own: the mouse does it, and a disabled window ignores the mouse.
                ctx.Runtime.Audit.Write($"ui click {label} at {x},{y} (mouse)");
                var blocked = UiTools.DisabledWindowAt(x, y);
                var sent = UiTools.Mouse(x, y, 0x0001);
                Thread.Sleep(40);
                sent &= UiTools.Mouse(x, y, 0x0002);
                sent &= UiTools.Mouse(x, y, 0x0004);
                if (!sent) return (1, $"ui click: {label} at {x},{y}: {UiTools.InputNotTaken}{refused}");
                _acted = true;
                return (0, $"clicked {label} at {x},{y} with the mouse ({why}){refused}{seen}{unsure}" + (blocked != null ? "\n" + blocked : ""));
            }
        }
    }

    [LibraryImport("ole32.dll")]
    private static partial int CoInitializeEx(nint reserved, uint model);

    /// <summary>How long a control's own action is waited for before the answer goes on without it.</summary>
    private static readonly TimeSpan ActionPatience = TimeSpan.FromSeconds(1.5);

    /// <summary>
    /// Calls a pattern's action (Invoke, Select) and waits for it only so long. A button whose click handler opens a
    /// modal dialog itself (the ordinary way in WinForms) does not return from Invoke until that dialog is closed:
    /// waited for, `ui click` stood still for its whole time limit and then said it had not finished, with the dialog
    /// open on the screen. The call goes on on its own thread and lets go of the pattern when it comes back.
    /// </summary>
    /// <param name="pid">The program the control is of; the window's own can be another (a Store app's frame).</param>
    /// <returns>False when the action has not come back in time; <paramref name="hr"/> is then not known.</returns>
    private static bool ActWithin(nint pattern, TimeSpan limit, int pid, nint hwnd, out int hr)
    {
        Win32.GetWindowThreadProcessId(hwnd, out var windowPid);
        int[] pids = pid == windowPid ? [pid] : [pid, windowPid];
        void Outstanding(int change)
        {
            lock (ActionsOutstanding)
            {
                foreach (var p in pids)
                {
                    var count = ActionsOutstanding.GetValueOrDefault(p) + change;
                    if (count > 0) ActionsOutstanding[p] = count;
                    else ActionsOutstanding.Remove(p);
                }
            }
        }

        var result = 0;
        var thread = new Thread(() =>
        {
            CoInitializeEx(0, 0); // multithreaded apartment, as the caller's: the pattern can be used from here
            result = ((delegate* unmanaged[Stdcall]<nint, int>)(*(void***)pattern)[3])(pattern);
            Release(pattern);
            Outstanding(-1);
        }) { IsBackground = true, Name = "ui action" };
        Outstanding(1);
        thread.Start();
        var returned = thread.Join(limit);
        hr = returned ? result : 0;
        return returned;
    }

    /// <summary>
    /// Actions that have not come back yet, by the process id of their program. While there is one, UI Automation answers
    /// for that program only when the action returns: what changed is then told from the windows alone, which Windows
    /// itself lists.
    /// </summary>
    private static readonly Dictionary<int, int> ActionsOutstanding = [];

    /// <summary>An action in that program has not come back yet.</summary>
    private static bool InAction(int pid)
    {
        lock (ActionsOutstanding) return ActionsOutstanding.ContainsKey(pid);
    }

    private const string StillInAction = "its controls were not compared: an action in that program has not come back yet (its click handler still runs, as it does for as long as a dialog it opened there stays open)";

    /// <summary>The window of a WinForms button behind an element, or 0 when it is not one.</summary>
    private static nint WinFormsButton(nint element)
    {
        var hwnd = (nint)(StateProperty(element, 30020) ?? 0); // NativeWindowHandle
        if (hwnd == 0) return 0;
        var name = stackalloc char[128];
        var length = Win32.GetClassName(hwnd, name, 128);
        return length > 0 && new string(name, 0, length).StartsWith("WindowsForms10.BUTTON", StringComparison.OrdinalIgnoreCase) ? hwnd : 0;
    }

    [LibraryImport("ole32.dll")]
    private static partial void CoUninitialize();

    [LibraryImport("ole32.dll")]
    private static partial int CoCreateInstance(Guid* clsid, nint outer, uint context, Guid* iid, nint* result);

    [LibraryImport("oleaut32.dll")]
    private static partial uint SysStringLen(nint bstr);

    [LibraryImport("oleaut32.dll")]
    private static partial void SysFreeString(nint bstr);

    [LibraryImport("oleaut32.dll")]
    private static partial nint SysAllocString(char* text);

    [LibraryImport("oleaut32.dll")]
    private static partial int VariantClear(byte* variant);
}
