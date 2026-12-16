using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>
/// A program that waits for an answer: its window is disabled under a dialog it opened (an update notice, "save
/// changes?"), or another window of it lies in front of the one asked about. Said with what that window says, so
/// that a `wait` that succeeded, or a close that did nothing, needs no `windows` and `ui` afterwards.
/// </summary>
internal static class AppDialogs
{
    /// <summary>
    /// Lines for an answer about <paramref name="main"/>: the dialog of its program it is disabled under, or the
    /// window of its program in front of it, with that window's first controls. Null when the window takes input
    /// and nothing else of its program lies in front of it.
    /// </summary>
    public static List<string>? Over(WindowInfo main)
    {
        var all = UiTools.EnumerateWindows();
        var foreground = Win32.GetForegroundWindow();
        var others = all.Where(w => w.Pid == main.Pid && w.Hwnd != main.Hwnd && w.Visible && !w.Minimized && w.Rect.Width > 1 && !UiTools.Cloaked(w.Hwnd)
                                    && (w.Title.Length > 0 || UiTools.Shown(w, foreground) || UiTools.IsPopup(w))).ToList();
        WindowInfo? over;
        string state;
        if (main.Disabled)
        {
            // Its own modal dialog is owned by it; a WPF dialog shown without an owner disables every window of its
            // thread and is owned by none: then the program's window in front, else its one that takes input.
            over = UiTools.OwnedBy(all, main.Hwnd).FirstOrDefault(w => !w.Disabled && others.Contains(w))
                   ?? others.FirstOrDefault(w => w.Hwnd == foreground)
                   ?? others.FirstOrDefault(w => !w.Disabled && !UiTools.IsPopup(w));
            state = "is disabled: it takes no input (and does not close) while a dialog of its program is open";
            if (over == null) return [$"{Name(main)} {state}; no window of its program is shown that could be that dialog (`windows --pid {main.Pid} --all` lists the hidden ones)"];
        }
        else
        {
            over = others.FirstOrDefault(w => w.Hwnd == foreground && !UiTools.IsPopup(w));
            state = "is not in front: a window of its program is";
            if (over == null) return null;
        }

        var lines = new List<string> { $"{Name(main)} {state}: {Name(over)} {over.Rect.Width}x{over.Rect.Height}{(over.Hwnd == foreground ? ", in front" : "")}" };
        if (over.Hung)
        {
            lines.Add("    (it is NOT RESPONDING: what it says cannot be read)");
            return lines;
        }

        var text = UiaTools.Brief(over.Hwnd, 6, out var more);
        if (text == null) lines.Add("    (what it says could not be read in time)");
        else foreach (var line in text) lines.Add("    " + Format.Clip(line, 120));
        if (more != 0) lines.Add($"    … {(more > 0 ? $"{more} more controls" : "more controls")}");
        lines.Add($"  `ui click <button> --window 0x{(long)over.Hwnd:X}` answers it");
        return lines;
    }

    /// <summary>
    /// For a process that was expected to end and did not: the dialog one of its windows is disabled under, as
    /// <see cref="Over"/> says it. Null when none of its windows is disabled.
    /// </summary>
    public static List<string>? OfProcess(int pid)
    {
        var foreground = Win32.GetForegroundWindow();
        var disabled = UiTools.EnumerateWindows().FirstOrDefault(w => w.Pid == pid && w.Visible && w.Disabled && !w.Minimized && w.Rect.Width > 1 && !UiTools.IsPopup(w)
                                                                       && (w.Title.Length > 0 || UiTools.Shown(w, foreground)));
        return disabled == null ? null : Over(disabled);
    }

    private static string Name(WindowInfo w) => $"window 0x{(long)w.Hwnd:X} {UiTools.Describe(w.Hwnd)}";
}
