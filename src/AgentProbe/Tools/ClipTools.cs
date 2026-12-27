using System.Runtime.InteropServices;
using System.Text;
using AgentProbe.Target;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>
/// The clipboard of the person's desktop session: what a "Copy" button put there, and text to paste. It belongs to
/// the person at the PC, so reading it and writing it are both written to the activity log, and text that was there
/// before is put back when the session ends (only if the clipboard still holds what agentprobe put there).
/// </summary>
internal static unsafe partial class ClipTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("clip", "Desktop", "The clipboard: read what was copied, or put text there to paste",
            """
            clip [--full]            the text on the clipboard (the first 2,000 characters unless --full); without
                                     text, what it holds instead (a picture, files and their paths)
            clip set <text>          put text on the clipboard (then `key ctrl+v` pastes it: faster and exact for
                                     long or non-ASCII text, where `type` presses every key)
            clip clear               empty it
              After a "Copy" button: `clip` says what the app really copied. `clip set` and `clip clear` refuse to
              throw away a picture or files the person copied (--replace does it anyway); text that was there is
              put back at the end of the session, unless something else was copied in between.
            """, ClipAsync) { Quiet = true, Flags = ClipFlags },
    ];

    /// <summary>What agentprobe last put on the clipboard and what was there before, per session.</summary>
    private sealed class State
    {
        public string? Ours;
        public string? Before;
        public bool HadOther;
        public Action? Undo;
    }

    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<TargetRuntime, State> States = new();

    private static string[] ClipFlags => ["full", "replace"];

    private static Task<int> ClipAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, ClipFlags);
        var verb = a.Positionals.Count > 0 ? a.Positionals[0].ToLowerInvariant() : "";
        if (verb is "set" or "clear") return Task.FromResult(Set(ctx, verb == "clear" ? null : string.Join(' ', a.Positionals.Skip(1)), a.Flag("replace"), verb));
        if (verb.Length > 0) return Task.FromResult(ctx.Fail($"clip: unknown subcommand '{verb}'. Use `clip`, `clip set <text>` or `clip clear`."));

        if (!Open(out var error)) return Task.FromResult(ctx.Fail("clip: " + error));
        try
        {
            var text = ReadText();
            var formats = Formats();
            ctx.Runtime.Audit.Write("clipboard read" + (text != null ? $" ({text.Length} characters of text)" : ""));
            if (text != null)
            {
                var limit = a.Flag("full") ? int.MaxValue : 2000;
                ctx.Out.WriteLine($"clipboard: {text.Length} characters of text" + (text.Length > limit ? $", the first {limit} shown (--full for all)" : "") +
                                  (formats.Any(f => f is "Bitmap" or "Files") ? $"; also {string.Join(", ", formats.Where(f => f is "Bitmap" or "Files"))}" : ""));
                ctx.Out.WriteLine(text.Length > limit ? text[..limit] : text);
                return Task.FromResult(0);
            }

            if (formats.Count == 0)
            {
                ctx.Out.WriteLine("clipboard: empty");
                return Task.FromResult(0);
            }

            ctx.Out.WriteLine("clipboard: no text; it holds " + string.Join(", ", formats));
            foreach (var file in Files().Take(20)) ctx.Out.WriteLine("  " + file);
            return Task.FromResult(0);
        }
        finally
        {
            CloseClipboard();
        }
    }

    private static int Set(ToolContext ctx, string? text, bool replace, string verb)
    {
        if (verb == "set" && string.IsNullOrEmpty(text)) return ctx.Fail("clip set: which text?");
        if (!Open(out var error)) return ctx.Fail("clip: " + error);
        var state = States.GetOrCreateValue(ctx.Runtime);
        try
        {
            var before = ReadText();
            var formats = Formats();
            var other = before == null && formats.Count > 0;
            if (other && !replace)
                return ctx.Fail($"clip {verb}: the clipboard holds {string.Join(", ", formats)} that the person at the PC copied, which cannot be put back afterwards. Nothing was changed; --replace does it anyway.");

            // What was there before agentprobe first touched it is what the end of the session puts back. A clipboard
            // that is still as agentprobe left it is not that, and one it emptied reads as no text (null), not as "".
            if (state.Ours == null || other || (before ?? "") != state.Ours) (state.Before, state.HadOther) = (before, other);
            if (!EmptyClipboard()) return ctx.Fail($"clip {verb}: the clipboard could not be emptied (0x{Marshal.GetLastPInvokeError():X}).");
            if (text != null && !WriteText(text)) return ctx.Fail($"clip set: the text could not be put on the clipboard (0x{Marshal.GetLastPInvokeError():X}). It is empty now.");
            state.Ours = text ?? "";
        }
        finally
        {
            CloseClipboard();
        }

        if (state.Undo == null)
        {
            state.Undo = () =>
            {
                Restore(state);
                state.Ours = null;
                state.Undo = null; // the session can go on after this (a reboot that did not happen): the next change is taken back again
            };
            ctx.Runtime.AddUndo("clipboard text (unless something else was copied since)", state.Undo);
        }

        ctx.Runtime.Audit.Write(text != null ? $"clipboard set to {text.Length} characters of text: {Format.Clip(text.ReplaceLineEndings(" "), 80)}" : "clipboard emptied");
        ctx.Out.WriteLine((text != null ? $"clipboard now holds {text.Length} characters of text" : "clipboard emptied") +
                          (state.HadOther ? "; what it held before (not text) is gone and is NOT put back" :
                              state.Before != null ? $"; the {state.Before.Length} characters that were there are put back at the end of the session (unless something else is copied first)" : ""));
        return 0;
    }

    /// <summary>Puts back the text from before, but only while the clipboard still holds what agentprobe put there.</summary>
    private static void Restore(State state)
    {
        if (!Open(out var error)) throw new InvalidOperationException(error); // so that the end of the session does not call it put back
        try
        {
            // The person copied something since (text, or a picture or files where agentprobe left it empty): theirs stays.
            var now = ReadText();
            if ((now ?? "") != (state.Ours ?? "") || (now == null && Formats().Count > 0)) return;
            var emptied = EmptyClipboard();
            if (emptied) state.Ours = ""; // should the text not go in now, a second try still knows this clipboard as its own
            if (!emptied || (state.Before != null && !WriteText(state.Before))) throw new InvalidOperationException($"the clipboard could not be written (0x{Marshal.GetLastPInvokeError():X})");
        }
        finally
        {
            CloseClipboard();
        }
    }

    private static bool Open(out string error)
    {
        error = "";
        for (var i = 0; i < 10; i++)
        {
            if (OpenClipboard(0)) return true;
            Thread.Sleep(30); // another program has it open for a moment
        }

        error = $"the clipboard is held open by another program (0x{Marshal.GetLastPInvokeError():X}); try again.";
        return false;
    }

    private static string? ReadText()
    {
        var handle = GetClipboardData(13); // CF_UNICODETEXT
        if (handle == 0) return null;
        var p = (char*)GlobalLock(handle);
        if (p == null) return null;
        try
        {
            var max = (int)(GlobalSize(handle) / 2);
            var length = 0;
            while (length < max && p[length] != '\0') length++;
            return new string(p, 0, length);
        }
        finally
        {
            GlobalUnlock(handle);
        }
    }

    private static bool WriteText(string text)
    {
        var bytes = (nuint)((text.Length + 1) * 2);
        var memory = GlobalAlloc(0x0002, bytes); // GMEM_MOVEABLE
        if (memory == 0) return false;
        var p = (char*)GlobalLock(memory);
        text.AsSpan().CopyTo(new Span<char>(p, text.Length));
        p[text.Length] = '\0';
        GlobalUnlock(memory);
        if (SetClipboardData(13, memory) != 0) return true; // the clipboard owns the memory now
        GlobalFree(memory);
        return false;
    }

    /// <summary>What kinds of data are there, in words: "Bitmap", "Files", "HTML", or the format's registered name.</summary>
    private static List<string> Formats()
    {
        var list = new List<string>();
        var name = stackalloc char[128];
        for (var format = EnumClipboardFormats(0); format != 0; format = EnumClipboardFormats(format))
        {
            var word = format switch
            {
                1 or 7 or 13 or 16 => "Text",
                2 or 8 or 17 => "Bitmap",
                15 => "Files",
                3 or 14 => "Metafile",
                _ => GetClipboardFormatNameW(format, name, 128) is var n and > 0 ? new string(name, 0, n) : null,
            };
            if (word == "Text" || word == null || word.StartsWith("Ole", StringComparison.Ordinal) || word is "DataObject" or "Locale") continue;
            if (!list.Contains(word)) list.Add(word);
        }

        return list.Take(8).ToList();
    }

    private static List<string> Files()
    {
        var list = new List<string>();
        var drop = GetClipboardData(15); // CF_HDROP
        if (drop == 0) return list;
        var count = DragQueryFileW(drop, 0xFFFFFFFF, null, 0);
        var buffer = stackalloc char[1024];
        for (uint i = 0; i < count; i++)
        {
            var length = DragQueryFileW(drop, i, buffer, 1024);
            if (length > 0) list.Add(new string(buffer, 0, (int)length));
        }

        return list;
    }

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenClipboard(nint owner);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseClipboard();

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EmptyClipboard();

    [LibraryImport("user32.dll")]
    private static partial nint GetClipboardData(uint format);

    [LibraryImport("user32.dll", SetLastError = true)]
    private static partial nint SetClipboardData(uint format, nint memory);

    [LibraryImport("user32.dll")]
    private static partial uint EnumClipboardFormats(uint format);

    [LibraryImport("user32.dll")]
    private static partial int GetClipboardFormatNameW(uint format, char* name, int max);

    [LibraryImport("kernel32.dll")]
    private static partial nint GlobalAlloc(uint flags, nuint bytes);

    [LibraryImport("kernel32.dll")]
    private static partial nint GlobalFree(nint memory);

    [LibraryImport("kernel32.dll")]
    private static partial void* GlobalLock(nint memory);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalUnlock(nint memory);

    [LibraryImport("kernel32.dll")]
    private static partial nuint GlobalSize(nint memory);

    [LibraryImport("shell32.dll")]
    private static partial uint DragQueryFileW(nint drop, uint index, char* file, uint size);
}
