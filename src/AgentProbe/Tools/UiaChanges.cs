using System.Diagnostics;
using System.Text;
using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>
/// What a listing says about one control: <paramref name="Key"/> tells controls apart, <paramref name="Text"/> is its line.
/// <paramref name="Long"/>: its name, id and value without the cuts, null when nothing of them is cut in the line.
/// </summary>
internal readonly record struct UiEntry(string Key, string Text, string? Long);

/// <summary>
/// What a `ui` listing of a window said, kept for the next <c>--diff</c>: with the options it was made with (two
/// listings with different ones do not hold the same controls) and what of the window it left out ("" when nothing).
/// </summary>
internal sealed record UiListing(DateTime At, List<UiEntry> Entries, string Options, string LeftOut);

/// <summary>The screen right before an input action, to say afterwards what the action changed.</summary>
internal sealed class UiWatch
{
    public nint Hwnd;
    public bool Visible; // the window was shown at this look (a hidden one cannot "go away" under an action)
    public string Title = "";
    public int Pid;
    public string ProcessName = "";
    public Process? Process; // held open, so that an exit code can still be read when the program ends
    public List<WindowInfo> Windows = [];
    public List<UiEntry>? Controls; // of the window acted on; null when they were not read
    public bool ControlsCut;
    public bool ControlsUnread; // UI Automation failed in the middle of them
    public string WhyNoControls = "";
    public nint Set; // the UI Automation element that `ui set` writes to: its new value is in the answer already

    // For the tools that send raw input: the thread that took this look stays connected to UI Automation until
    // it has also taken the look after (see UiaTools.Watch). Null when that thread is not there.
    public ManualResetEventSlim? Go;
    public ManualResetEventSlim? Done;
    public volatile bool Abandoned;
    public volatile string? Result;
}

/// <summary>
/// "What did that do?" answered by the action itself. An agent that clicks a button otherwise spends the next
/// two or three commands finding out (did a dialog open? what does it say? did the status line change?), and each
/// of them is a turn that carries the whole conversation again. So an action looks at the screen before and after:
/// windows that opened (with what they say) or closed, controls of the window that read differently, the program
/// ending. It is a look of about a second, and the answer says so; what happens later is for `wait` and `expect`.
/// </summary>
internal static unsafe partial class UiaTools
{
    private const int WatchNodes = 600;
    private const int WatchEntries = 400;
    private const int WatchLines = 10;

    private static readonly Dictionary<nint, UiListing> Listings = [];

    /// <summary>Tells controls apart across two looks: the type with the id, or with the name when there is no id.</summary>
    private static string KeyOf(Node n) => TypeName(n.Type) + (n.Id.Length > 0 && !n.Id.All(char.IsDigit) ? " #" + n.Id : n.Name.Length > 0 ? " \"" + n.Name + "\"" : "");

    /// <summary>
    /// The windows a person would notice appearing or going: titled ones, open menus or drop-downs, and windows
    /// without a title that are shown all the same (a dialog or a toast of a WPF app). Not agentprobe's own.
    /// </summary>
    private static List<WindowInfo> Noticeable()
    {
        var foreground = Win32.GetForegroundWindow();
        return UiTools.EnumerateWindows()
            .Where(w => w.Visible && w.Rect.Width > 1 && w.Pid != Environment.ProcessId && (w.Title.Length > 0 || UiTools.IsPopup(w) || UiTools.Shown(w, foreground))
                        && w.Class is not ("Progman" or "WorkerW") && !UiTools.IsOwnWindow(w.Hwnd) && !UiTools.Cloaked(w.Hwnd)).ToList();
    }

    private static string Signature(List<WindowInfo> windows)
    {
        var sb = new StringBuilder();
        foreach (var w in windows) sb.Append(w.Hwnd).Append(':').Append(w.Title).Append(':').Append(w.Disabled ? 'd' : 'e').Append(w.Minimized ? 'm' : 'n').Append('|');
        return sb.ToString();
    }

    /// <summary>The <see cref="UiEntry.Key"/> of the entry that stands for the items a listing folded away.</summary>
    private const string FoldedKey = "(items not listed)";

    /// <summary>Are these two the same control of the same window?</summary>
    private static bool SameElement(nint automation, nint a, nint b)
    {
        var same = 0;
        return ((delegate* unmanaged[Stdcall]<nint, nint, nint, int*, int>)(*(void***)automation)[3])(automation, a, b, &same) >= 0 && same != 0; // CompareElements
    }

    /// <summary>The controls of a window as a listing has them (on screen, layout containers folded away), within a time limit.</summary>
    /// <param name="without">A control to leave out (0: none): that one, not the others that look like it.</param>
    private static List<UiEntry>? Snapshot(nint automation, nint hwnd, int maxNodes, out bool cut, out bool unread, nint without = 0)
    {
        var withoutType = without != 0 ? Int(without, 21) : 0;
        cut = false;
        unread = false;
        var root = Out(automation, 6, hwnd); // ElementFromHandle
        if (root == 0) return null;
        var (withClass, withPos) = (_withClass, _withPos);
        var nodes = Walk(automation, root, 30, maxNodes, false, out var deeper, Stopwatch.GetTimestamp() + (long)(2.5 * Stopwatch.Frequency));
        unread = _walkFailed != 0;
        var timedOut = _walkTimedOut || unread; // either way not all of it was read
        try
        {
            var list = new List<UiEntry>();
            var deadline = Stopwatch.GetTimestamp() + (long)(2.5 * Stopwatch.Frequency);
            var titleBar = -1; // the depth of a title bar being skipped: its buttons are the same in every window
            for (var i = 0; i < nodes.Count; i++)
            {
                var n = nodes[i];
                if (titleBar >= 0)
                {
                    if (n.Depth > titleBar) continue;
                    titleBar = -1;
                }

                if (n.Type == 50037)
                {
                    titleBar = n.Depth;
                    continue;
                }

                if ((n.Offscreen && n.Depth > 0) || Structural(n) || OwnLabel(nodes, i)) continue;
                if (list.Count >= WatchEntries || Stopwatch.GetTimestamp() > deadline)
                {
                    cut = true;
                    break;
                }

                if (without != 0 && n.Type == withoutType && SameElement(automation, n.Element, without)) continue;
                list.Add(EntryOf(n, out _));
            }

            cut |= timedOut || deeper || nodes.Count >= maxNodes;
            return list;
        }
        finally
        {
            foreach (var n in nodes) Release(n.Element);
            (_withClass, _withPos) = (withClass, withPos);
        }
    }

    /// <summary>The look before an action, on the automation thread the action runs on.</summary>
    /// <param name="set">The control `ui set` is about to write to, else 0.</param>
    private static UiWatch Before(nint automation, nint hwnd, nint set = 0)
    {
        var top = Win32.GetAncestor(hwnd, 2) is var root && root != 0 ? root : hwnd; // GA_ROOT
        var watch = new UiWatch { Hwnd = top, Windows = Noticeable(), Set = set };
        if (top == 0) return watch;
        watch.Visible = Win32.IsWindowVisible(top);
        var buf = stackalloc char[300];
        watch.Title = new string(buf, 0, Math.Max(0, Win32.GetWindowText(top, buf, 300)));
        Win32.GetWindowThreadProcessId(top, out watch.Pid);
        try
        {
            watch.Process = Process.GetProcessById(watch.Pid);
            watch.ProcessName = watch.Process.ProcessName + ".exe";
            _ = watch.Process.SafeHandle; // opened now: afterwards the process may be gone
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            watch.Process = null; // a program with higher rights: its end shows by its window closing only
        }

        if (UiTools.IsOwnWindow(top)) watch.WhyNoControls = "";
        else if (Win32.IsHungAppWindow(top)) watch.WhyNoControls = "its controls were not compared: the window is not responding";
        else if (automation == 0) watch.WhyNoControls = "its controls were not compared: UI Automation did not answer in time";
        else if (InAction(watch.Pid)) watch.WhyNoControls = StillInAction;
        else
        {
            watch.Controls = Snapshot(automation, top, WatchNodes, out watch.ControlsCut, out watch.ControlsUnread, set);
            if (watch.Controls == null) watch.WhyNoControls = "its controls were not compared: UI Automation could not attach to the window (a window of a program with higher rights?)";
        }

        return watch;
    }

    /// <summary>
    /// For the tools that send raw input (click, touch, key, type, drag, scroll): the look before. One thread
    /// connects to UI Automation, takes this look, waits while the caller sends its input, and then takes the look
    /// after (<see cref="Report"/>) before it disconnects: one connection for both looks.
    /// </summary>
    public static UiWatch Watch(nint hwnd)
    {
        UiWatch? watch = null;
        var ready = new ManualResetEventSlim();
        var go = new ManualResetEventSlim();
        var done = new ManualResetEventSlim();
        var gaveUp = false;
        var thread = new Thread(() =>
        {
            CoInitializeEx(0, 0); // multithreaded apartment
            nint automation = 0;
            UiWatch? mine = null;
            try
            {
                var clsid = ClsidAutomation;
                var iid = IidAutomation;
                if (CoCreateInstance(&clsid, 0, 1, &iid, &automation) < 0) automation = 0;
                mine = Before(automation, hwnd);
                (mine.Go, mine.Done) = (go, done);
                watch = mine;
                ready.Set();
                if (Volatile.Read(ref gaveUp) || !go.Wait(TimeSpan.FromMinutes(3)) || mine.Abandoned) return;
                mine.Result = Changes(automation, mine);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                if (mine != null) mine.Result = "what changed on the screen was not determined: " + ex.Message;
            }
            finally
            {
                done.Set();
                Release(automation);
                CoUninitialize();
            }
        })
        {
            IsBackground = true,
            Name = "uia-watch",
        };
        thread.Start();
        if (ready.Wait(TimeSpan.FromSeconds(6)) && watch is { } taken) return taken;

        // UI Automation did not answer in time (a busy or hung window): the windows are still compared, here.
        Volatile.Write(ref gaveUp, true);
        return Before(0, hwnd);
    }

    /// <summary>The look after, as the lines to add to the action's answer.</summary>
    public static string Report(UiWatch watch)
    {
        if (watch.Go == null || watch.Done == null) return Changes(0, watch);
        watch.Go.Set();
        return watch.Done.Wait(TimeSpan.FromSeconds(20)) && watch.Result is { } text
            ? text
            : "what changed on the screen was not determined: UI Automation did not answer in time (`windows` shows whether the window stopped responding)";
    }

    /// <summary>The input was not sent after all: lets the thread that waits for it go.</summary>
    public static void Drop(UiWatch? watch)
    {
        if (watch?.Go == null) return;
        watch.Abandoned = true;
        watch.Go.Set();
    }

    /// <summary>Waits for the screen to settle (up to 1.5 s), then says what is different from <paramref name="watch"/>.</summary>
    private static string Changes(nint automation, UiWatch watch)
    {
        // An action that has not come back holds UI Automation for that program until it does: its windows are compared,
        // and not read. Other programs answer as ever.
        bool Readable(int pid) => automation != 0 && !InAction(pid);
        var sw = Stopwatch.StartNew();
        var beforeSignature = Signature(watch.Windows);
        var now = watch.Windows;
        var signature = beforeSignature;
        var stableSince = TimeSpan.Zero;

        // A window that opens is read as soon as it is seen: a toast or a short message can be gone again before the
        // screen has settled, and what it said is the point of it.
        var appeared = new Dictionary<nint, (WindowInfo window, bool popup, List<UiEntry>? inside, bool cut, bool tried)>();
        var stillBusy = false;
        while (true)
        {
            Thread.Sleep(90);
            now = Noticeable();
            var read = false;
            foreach (var w in now)
            {
                if (appeared.ContainsKey(w.Hwnd) || watch.Windows.Any(b => b.Hwnd == w.Hwnd)) continue;
                List<UiEntry>? early = null;
                var earlyCut = false;
                var tried = Readable(w.Pid) && !w.Hung && !w.Minimized && appeared.Count < 3;
                if (tried)
                {
                    early = Snapshot(automation, w.Hwnd, 150, out earlyCut, out _);
                    read = true;
                    if (early is { Count: <= 1 } && !Win32.IsWindow(w.Hwnd)) early = null; // it closed while it was read: not "it held no text"
                }

                appeared[w.Hwnd] = (w, UiTools.IsPopup(w), early, earlyCut, tried); // what kind of window it is: asked while it exists
            }

            // Reading a window can take seconds when its program is busy. What was there before is then no answer to
            // what is there now: a window that closed meanwhile would be reported as open.
            if (read) now = Noticeable();
            var current = Signature(now);
            if (current != signature) (signature, stableSince) = (current, sw.Elapsed);
            // Nothing moves any more. That means "nothing changed" only when the program has had its turn: while its
            // window does not answer, it has not come to the input yet or is in the middle of acting on it (a handler
            // that works for a second before it shows its dialog, any program on a PC that is busy). The look goes on
            // for as long as that lasts, within twice the usual limit.
            var settled = sw.ElapsedMilliseconds >= 450 && sw.Elapsed - stableSince >= TimeSpan.FromMilliseconds(250);
            var answers = !settled || watch.Hwnd == 0 || !Win32.IsWindow(watch.Hwnd) || Win32.SendMessageTimeoutW(watch.Hwnd, 0, 0, 0, 0x0002, 60, out _) != 0; // WM_NULL, abort if hung
            if (settled && answers) break;
            if (sw.ElapsedMilliseconds >= (settled ? 3000 : 1500))
            {
                stillBusy = settled;
                break;
            }
        }

        // The controls of the window that was acted on are read before the windows are compared, and the windows are
        // looked at once more after that read: it can take a second on a busy PC, and a dialog that opened meanwhile
        // was told as new controls of its owner (UI Automation lists it there too), not as the window that opened.
        var stillThere = watch.Hwnd != 0 && Win32.IsWindowVisible(watch.Hwnd);
        var readAfter = watch.Controls != null && stillThere && Readable(watch.Pid);
        List<UiEntry>? after = null;
        var cutAfter = false;
        var unreadAfter = false;
        if (readAfter)
        {
            after = Snapshot(automation, watch.Hwnd, WatchNodes, out cutAfter, out unreadAfter, watch.Set);
            now = Noticeable();
        }

        var lines = new List<string>();
        var names = new Lazy<Dictionary<int, string>>(() => ProcessSnapshot.Take().GroupBy(p => p.Pid).ToDictionary(g => g.Key, g => g.First().Name));
        string Named(WindowInfo w) => (w.Title.Length > 0 ? $"window \"{Format.Clip(w.Title, 60)}\""
                                          : (appeared.TryGetValue(w.Hwnd, out var seenAs) ? seenAs.popup : UiTools.IsPopup(w)) ? $"popup [{w.Class}]"
                                          : $"window [{Format.Clip(w.Class, 60)}]") + $" ({names.Value.GetValueOrDefault(w.Pid, "?")} pid {w.Pid})";

        // Windows that opened: each with what it says, so a message box needs no second look. One that closed again
        // within the look is reported too, with what it said while it was there.
        var opened = now.Where(w => watch.Windows.All(b => b.Hwnd != w.Hwnd)).ToList();
        // Only the acted-on program's: other programs show and hide their own small windows all the time (a
        // browser's link preview, a tooltip), and one that came and went meanwhile is not this action's doing.
        var flashed = appeared.Values.Where(x => now.All(w => w.Hwnd != x.window.Hwnd) && (watch.Pid == 0 || x.window.Pid == watch.Pid)).Select(x => x.window).ToList();

        // The key tips of a menu opened by keyboard (a small window for each letter) and the like say nothing: they are
        // counted, and the window that matters (the menu itself) is listed first.
        static bool Tiny(WindowInfo w) => w.Rect.Width < 60 && w.Rect.Height < 60;
        var tiny = opened.Count(Tiny);
        if (tiny > 1 && tiny < opened.Count) opened.RemoveAll(Tiny);
        else tiny = 0;
        opened = [.. opened.OrderByDescending(w => (long)w.Rect.Width * w.Rect.Height)];
        var inOpened = new HashSet<string>(); // what the opened windows hold: a dialog is also listed among its owner's controls
        foreach (var w in opened.Concat(flashed).Take(3))
        {
            var gone = flashed.Contains(w);
            var seen = appeared.TryGetValue(w.Hwnd, out var a) ? a : default;
            lines.Add($"+ {Named(w)} opened, {w.Rect.Width}x{w.Rect.Height}{(w.Minimized ? " (minimized)" : "")}" +
                      (gone ? ", and closed again within this look" + (seen.inside is { Count: > 1 } ? "; it said:" : !seen.tried ? "" : seen.inside == null ? "; what it said could not be read in time" : "; it held no text") : ""));
            List<UiEntry>? inside;
            bool cut;
            // Read again at the end for what it says now, unless the look has taken long already (each read has
            // a time limit of its own, and the whole answer has one too): then what it said when it opened.
            if (gone || !Readable(w.Pid) || w.Hung || w.Minimized || (seen.tried && sw.Elapsed > TimeSpan.FromSeconds(6))) (inside, cut) = (seen.inside, seen.cut);
            else
            {
                inside = Snapshot(automation, w.Hwnd, 150, out cut, out _);
                if (inside == null || inside.Count <= 1) (inside, cut) = (seen.inside, seen.cut); // it went in between: what it said when it was seen
            }

            if (inside == null || inside.Count <= 1) continue;
            foreach (var e in inside) inOpened.Add(e.Text);
            const int most = 12;
            foreach (var e in inside.Skip(1).Take(most)) lines.Add("    " + e.Text);
            if (!gone && (inside.Count - 1 > most || cut))
                lines.Add($"    … {(inside.Count - 1 > most ? $"{inside.Count - 1 - most} more controls" : "more controls")}{(cut && inside.Count - 1 > most ? " at least" : "")}: ui {(w.Title.Length > 0 ? "\"" + Format.Clip(w.Title, 40) + "\"" : "0x" + ((long)w.Hwnd).ToString("X"))}");
            else if (gone && inside.Count - 1 > most) lines.Add($"    … {inside.Count - 1 - most} more controls");
        }

        if (opened.Count + flashed.Count > 3) lines.Add($"+ {opened.Count + flashed.Count - 3} more windows opened, not listed here (`windows` lists the ones still open)");
        if (tiny > 0) lines.Add($"+ {tiny} tiny windows opened too (the key tips of a menu, most likely)");
        var closed = watch.Windows.Where(b => now.All(x => x.Hwnd != b.Hwnd)).ToList();
        var tinyClosed = closed.Count(Tiny);
        if (tinyClosed > 1) closed.RemoveAll(Tiny);
        foreach (var w in closed.Take(4)) lines.Add($"- {Named(w)} closed");
        if (closed.Count > 4) lines.Add($"- {closed.Count - 4} more windows closed");
        if (tinyClosed > 1) lines.Add($"- {tinyClosed} tiny windows closed");
        foreach (var w in now)
        {
            if (watch.Windows.FirstOrDefault(b => b.Hwnd == w.Hwnd) is not { } was) continue;
            var same = w.Pid == watch.Pid; // what other programs do to their own windows meanwhile is not this action's
            if (same && was.Title != w.Title) lines.Add($"~ window title: \"{Format.Clip(w.Title, 60)}\"  (was \"{Format.Clip(was.Title, 60)}\")");
            if (was.Disabled != w.Disabled) lines.Add($"~ {Named(w)} is {(w.Disabled ? "now disabled: it takes no input, usually because a dialog that belongs to it is open" : "enabled again")}");
            if (same && was.Minimized != w.Minimized) lines.Add($"~ {Named(w)} is {(w.Minimized ? "now minimized" : "no longer minimized")}");
        }

        try
        {
            if (watch.Process is { HasExited: true } ended)
                lines.Add($"- the program ended: {watch.ProcessName} pid {watch.Pid}, exit code {ProcessDetails.ExitCodeName((uint)ended.ExitCode)}");
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            // its exit code cannot be read: the closed window above is what is known
        }
        finally
        {
            watch.Process?.Dispose();
        }

        // The controls of the window that was acted on.
        var compared = false;
        var note = watch.WhyNoControls;
        if (readAfter)
        {
            if (after == null)
            {
                note = "its controls were not compared: UI Automation could not read the window afterwards";
            }
            else
            {
                compared = true;
                var partial = watch.ControlsCut || cutAfter;
                var controls = watch.Controls!; // read before, or nothing would have been read after
                var changes = DiffEntries(controls, after, onlyChanged: partial);

                // Said already: what an opened window holds, and that this window became disabled or enabled.
                changes.RemoveAll(c => c.StartsWith("+ ", StringComparison.Ordinal) && inOpened.Contains(c[2..]));
                if (controls.Count > 0 && now.FirstOrDefault(w => w.Hwnd == watch.Hwnd) is { } self && watch.Windows.FirstOrDefault(w => w.Hwnd == watch.Hwnd) is { } selfBefore && self.Disabled != selfBefore.Disabled)
                    changes.RemoveAll(c => c.StartsWith("~ " + controls[0].Key + " ", StringComparison.Ordinal) && c.Contains("(disabled)", StringComparison.Ordinal));
                foreach (var c in changes.Take(WatchLines)) lines.Add(c);
                if (changes.Count > WatchLines) lines.Add($"… {changes.Count - WatchLines} more controls of that window changed (`ui{(watch.Title.Length > 0 ? " \"" + Format.Clip(watch.Title, 40) + "\"" : "")}` lists them)");
                if (partial && (watch.ControlsUnread || unreadAfter)) note = "part of the window could not be read (it was changing just then): controls that appeared or went are not reported, only ones that read differently";
                else if (partial) note = $"the window has more controls than were compared (the first {WatchEntries}, read within 2.5s): controls that appeared or went are not reported, only ones that read differently";
            }
        }
        else if (watch.Controls != null && stillThere)
        {
            note = automation == 0 ? "its controls were not compared: UI Automation did not answer in time" : StillInAction;
        }

        if (stillBusy)
            note = (note.Length > 0 ? note + "; " : "") + "the program's window did not answer for the whole look: it was still busy, and what it shows after that is not in this answer";
        var took = (sw.Elapsed.TotalSeconds).ToString("0.0", System.Globalization.CultureInfo.InvariantCulture);
        if (lines.Count == 0)
        {
            var looked = compared ? "windows, and this window's controls" : "windows";
            return $"no change seen within {took}s ({looked}){(note.Length > 0 ? "; " + note : "")}";
        }

        return $"changed within {took}s:\n  " + string.Join("\n  ", lines) + (note.Length > 0 ? $"\n  ({note})" : "");
    }

    /// <summary>
    /// The difference between two looks at the same controls, as lines: "~" reads differently, "+" appeared,
    /// "-" went. Controls are told apart by <see cref="UiEntry.Key"/>; several with one key are compared as a group.
    /// </summary>
    private static List<string> DiffEntries(List<UiEntry> before, List<UiEntry> after, bool onlyChanged = false)
    {
        var result = new List<string>();
        var old = before.GroupBy(e => e.Key).ToDictionary(g => g.Key, g => g.ToList());
        var seen = new HashSet<string>();
        foreach (var g in after.GroupBy(e => e.Key))
        {
            seen.Add(g.Key);
            var removed = old.TryGetValue(g.Key, out var was) ? new List<UiEntry>(was) : [];
            if (onlyChanged && was == null) continue;
            var added = new List<UiEntry>();
            foreach (var entry in g)
            {
                if (!removed.Remove(entry)) added.Add(entry);
            }

            var pairs = Math.Min(removed.Count, added.Count);
            for (var i = 0; i < pairs; i++) result.Add("~ " + Reworded(removed[i], added[i]));
            if (onlyChanged) continue;
            for (var i = pairs; i < added.Count; i++) result.Add("+ " + added[i].Text);
            for (var i = pairs; i < removed.Count; i++) result.Add("- " + removed[i].Text);
        }

        if (onlyChanged) return result;
        foreach (var g in before.GroupBy(e => e.Key))
        {
            if (seen.Contains(g.Key)) continue;
            foreach (var e in g) result.Add("- " + e.Text);
        }

        return result;
    }

    /// <summary>
    /// <see cref="Reworded(string, string)"/>, and when what is printed of the texts is the same and the difference lies
    /// behind the cut, the part that differs there: <c>Edit #log ="12:00 started…"  (past the cut, new: 12:01 ERROR)</c>.
    /// </summary>
    private static string Reworded(UiEntry was, UiEntry now)
    {
        static string UpToCut(string line) => line[..(line.LastIndexOf('…') + 1)];
        var line = was.Text == now.Text ? now.Text : Reworded(was.Text, now.Text);
        if (was.Long == null || now.Long == null || was.Long == now.Long || UpToCut(was.Text) != UpToCut(now.Text)) return line;
        var (prefix, suffix) = Common(was.Long, now.Long);
        static string Part(string text)
        {
            text = text.Trim(' ', '"');
            return text.Length <= 200 ? text : Format.Head(text, 100) + " … " + Format.Tail(text, 100); // a log's newest line is its last
        }

        var (gone, added) = (Part(was.Long[prefix..^suffix]), Part(now.Long[prefix..^suffix]));
        return $"{line}  (past the cut{(added.Length > 0 ? ", new: " + added : "")}{(gone.Length > 0 ? (added.Length > 0 ? "; was: " : ", no longer: ") + gone : "")})";
    }

    /// <summary>How much two texts have in common at their start and at their end, in whole words.</summary>
    private static (int prefix, int suffix) Common(string was, string now)
    {
        var limit = Math.Min(was.Length, now.Length);
        var prefix = 0;
        while (prefix < limit && was[prefix] == now[prefix]) prefix++;
        if (prefix < was.Length || (prefix < now.Length && now[prefix] != ' ')) while (prefix > 0 && was[prefix - 1] != ' ') prefix--; // back to the start of a word
        var suffix = 0;
        while (suffix < limit - prefix && was[^(suffix + 1)] == now[^(suffix + 1)]) suffix++;
        while (suffix > 0 && was[^suffix] != ' ') suffix--; // forward to the start of a word
        return (prefix, suffix);
    }

    /// <summary>The new line with the part of the old one that differed: <c>Text "Saved" #status  (was "Ready")</c>.</summary>
    private static string Reworded(string was, string now)
    {
        // One is the other with more at its end: a state that came or went ("(disabled)", a scroll position).
        if (now.StartsWith(was + " ", StringComparison.Ordinal)) return $"{(now.Length - was.Length > 40 ? was : now)}  (new: {now[(was.Length + 1)..]})"; // a long addition (a document's text) is not printed twice
        if (was.StartsWith(now + " ", StringComparison.Ordinal)) return $"{now}  (no longer: {was[(now.Length + 1)..]})";
        var (prefix, suffix) = Common(was, now);

        // Inside a quoted name or a bracketed state: the whole of it, not a piece with one quote or bracket ("(was 64")").
        foreach (var (open, close) in new[] { ('"', '"'), ('(', ')') })
        {
            var start = now.LastIndexOf(open, Math.Max(0, Math.Min(prefix, now.Length - 1)));
            var piece = was[prefix..(was.Length - suffix)];
            if (start < 0 || start >= prefix || was[start] != open || piece.Count(c => c == open || c == close) % 2 == 0) continue;
            prefix = start;
        }

        var wasPart = was[prefix..(was.Length - suffix)].Trim();
        var nowPart = now[prefix..(now.Length - suffix)].Trim();
        return wasPart.Length > 0 ? $"{now}  (was {wasPart})" : $"{now}  (new: {nowPart})";
    }

    /// <summary>Keeps what a listing of a window said, and returns what the listing before it said (null: there was none).</summary>
    private static UiListing? RememberListing(nint hwnd, UiListing listing)
    {
        lock (Listings)
        {
            var earlier = Listings.GetValueOrDefault(hwnd);
            if (Listings.Count > 40)
            {
                foreach (var gone in Listings.Keys.Where(h => !Win32.IsWindowVisible(h)).ToList()) Listings.Remove(gone);
            }

            Listings[hwnd] = listing;
            return earlier;
        }
    }

    /// <summary>What differs between two listings of a window that were made with the same options.</summary>
    private static string DiffListing(string title, UiListing before, UiListing after)
    {
        var changes = DiffEntries(before.Entries, after.Entries);
        var ago = Format.Duration(after.At - before.At);

        // A listing that left part of the window out is compared as far as it goes, and the first line says so: a
        // control on the other side of that limit is neither "went" nor "appeared", and one that crossed it is both.
        static string Left(UiListing l) => l.LeftOut.Length > 0 ? l.LeftOut : "nothing";
        var partly = before.LeftOut.Length + after.LeftOut.Length == 0 ? ""
            : $" [NOT THE WHOLE WINDOW: the earlier listing left out {Left(before)}, this one {Left(after)}; what changed there is not seen, and a control that crossed such a limit shows as appeared or went]";
        var head = $"window {WindowName(title)}: ";
        if (changes.Count == 0) return head + $"nothing changed among its {after.Entries.Count(e => e.Key != FoldedKey)} listed controls since the last `ui` of it, {ago} ago{partly}";
        const int most = 60;
        return head + $"{changes.Count} change{(changes.Count == 1 ? "" : "s")} since the last `ui` of it, {ago} ago (~ reads differently, + appeared, - went){partly}\n" +
               string.Join('\n', changes.Take(most)) + (changes.Count > most ? $"\n… {changes.Count - most} more: `ui` without --diff lists the window as it is now" : "");
    }

    /// <summary>
    /// What a window says, in a few lines (its controls as `ui` lists them, the title bar left out), for `triage`.
    /// Null when UI Automation could not read it in time; <paramref name="more"/> is how many controls were not listed
    /// (-1: the window has more than were read).
    /// </summary>
    public static List<string>? Brief(nint hwnd, int lines, out int more)
    {
        var left = 0;
        List<string>? result = null;
        var (code, _) = OnComThread(automation =>
        {
            (_withClass, _withPos) = (false, false);
            var entries = Snapshot(automation, hwnd, 200, out var cut, out _);
            if (entries == null) return (1, "");
            var listed = entries.Skip(1).ToList(); // the first is the window itself
            result = listed.Take(lines).Select(e => e.Text).ToList();
            left = cut ? -1 : Math.Max(0, listed.Count - lines);
            return (0, "");
        }, 8);
        more = left;
        return code == 0 ? result : null;
    }

    /// <summary>
    /// One control, looked up by name or #id as the actions do it. Status 0: found, with its line (no position)
    /// and where it is; 1: the window has no such control; 2: the window was not found or could not be read, or only
    /// part of it was read and the control is not in that part (which is not "no such control"). Whole is the line without
    /// the cuts in a long name or value (for status 0).
    /// </summary>
    /// <param name="choice">When several windows had that name: which was taken, for the answer.</param>
    public static (int status, string text, RECT rect, nint hwnd, bool offscreen, string whole) Probe(string? window, string spec, int nth, out string? choice)
    {
        var whole = "";
        string? picked = null;
        RECT rect = default;
        nint found = 0;
        var off = false;
        var (code, text) = OnComThread(automation =>
        {
            (_withClass, _withPos) = (false, false);
            var root = RootFor(automation, window, out var title, out var error, out var hwnd);
            picked = _windowChoice;
            if (root == 0) return (2, error);
            const int most = 4000;
            var nodes = Walk(automation, root, 40, most, true, out var deeper);
            var failed = _walkFailed;
            try
            {
                var all = FindAll(nodes, spec, out _);
                if (all.Count < nth)
                {
                    var where = title.Length > 0 ? $"window \"{Format.Clip(title, 60)}\"" : $"window 0x{(long)hwnd:X} {UiTools.Describe(hwnd)}";
                    var counted = all.Count > 0 ? $" (--nth {nth}, and {all.Count} of the ones read have that name)" : "";

                    // Not found in a search that did not cover the window is not "there is no such control":
                    // `expect --no-ui` would pass on it, and a control further down is as much there as the first.
                    var notRead = nodes.Count >= most ? $"only the first {most} controls of {where} were read"
                        : failed != 0 ? $"part of {where} could not be read ({Hr(failed)})"
                        : deeper ? $"the controls of {where} below depth 40 were not read"
                        : null;
                    if (notRead != null)
                        return (2, $"{notRead}, and no control '{spec}' is among the ones that were{counted}: the search is INCOMPLETE, whether there is one is not known. " +
                                   (nodes.Count >= most ? "`ui --grep` searches up to 20000 controls." : failed != 0 ? "Try again." : "`ui --grep --depth N` searches deeper."));
                    return (1, $"no control '{spec}' in {where}" + (all.Count > 0 ? $" (--nth {nth}, and {all.Count} have that name)" : NotFoundHint(nodes, spec)));
                }

                var node = all[nth - 1];
                (rect, found, off) = (node.Rect, hwnd, node.Offscreen || node.Rect.Width <= 0);
                return (0, EntryOf(node, out whole).Text);
            }
            finally
            {
                foreach (var n in nodes) Release(n.Element);
            }
        }, 15);
        choice = picked;
        return (code == 0 ? 0 : code == 1 && text.StartsWith("no control", StringComparison.Ordinal) ? 1 : 2, text, rect, found, off, whole);
    }
}
