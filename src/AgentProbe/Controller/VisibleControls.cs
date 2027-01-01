using System.Text;

namespace AgentProbe.Controller;

/// <summary>
/// A terminal acts on control characters: text from a target (a line of a log, the title of a window) could wipe what
/// was printed before it or rename the window. On a screen they are shown instead (ESC as ^[); output that goes to a
/// file or a pipe stays as it came.
/// </summary>
internal sealed class VisibleControls(TextWriter inner) : TextWriter
{
    public static TextWriter Out => Console.IsOutputRedirected ? Console.Out : new VisibleControls(Console.Out);

    public static TextWriter Error => Console.IsErrorRedirected ? Console.Error : new VisibleControls(Console.Error);

    public override Encoding Encoding => inner.Encoding;

    public override void Write(char value) => inner.Write(value == '\r' ? "\r" : Show(value.ToString()));

    public override void Write(char[] buffer, int index, int count) => inner.Write(Show(new string(buffer, index, count)));

    public override void Write(string? value) => inner.Write(Show(value));

    public override void WriteLine(string? value) => inner.WriteLine(Show(value));

    public override void Flush() => inner.Flush();

    private static string? Show(string? text)
    {
        if (text == null || !text.Any(char.IsControl)) return text;
        var sb = new StringBuilder(text.Length + 16);
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (!char.IsControl(c) || c is '\t' or '\n' || (c == '\r' && (i + 1 == text.Length || text[i + 1] == '\n'))) sb.Append(c);
            else if (c < 0x80) sb.Append('^').Append((char)(c ^ 0x40));
            else sb.Append($"\\x{(int)c:X2}"); // C1: 9B alone begins a sequence, as ESC [ does
        }

        return sb.ToString();
    }
}
