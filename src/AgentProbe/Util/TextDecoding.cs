using System.Text;

namespace AgentProbe.Util;

/// <summary>
/// Decodes child-process output line by line: strict UTF-8 first, then the OEM code page.
/// Native tools on non-English Windows often write in the OEM code page (e.g. 949 on Korean Windows)
/// even when PowerShell itself was switched to UTF-8. A few (wsl.exe, sfc.exe) write UTF-16 into a pipe: their lines
/// are told by the zero bytes in them, line by line, as one stream can hold both.
/// </summary>
internal sealed class LineDecoder
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly Lazy<Encoding> Oem = new(() =>
    {
        try
        {
            Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
            return Encoding.GetEncoding((int)Native.Win32.GetOEMCP());
        }
        catch
        {
            return Encoding.Latin1;
        }
    });

    /// <summary>The console's OEM code page: what cmd.exe reads a batch file in.</summary>
    public static Encoding OemEncoding => Oem.Value;

    private readonly List<byte> _pending = []; // also the lock: the line that has not ended yet can be asked for from outside
    private bool _wide;                        // the last line was UTF-16

    /// <summary>Feeds bytes, returns the complete lines (with trailing newline) decoded so far.</summary>
    public string Feed(ReadOnlySpan<byte> data)
    {
        lock (_pending)
        {
            var sb = new StringBuilder();
            var start = 0;

            // A line that was held back for the byte after its line break: that byte is here now.
            if (_pending.Count > 0 && _pending[^1] == (byte)'\n' && data.Length > 0 && !EndLine(sb, data[0], ref start)) _pending.Add(data[start++]);
            for (var i = start; i < data.Length; i++)
            {
                if (data[i] != (byte)'\n') continue;
                _pending.AddRange(data[start..(i + 1)]);
                start = i + 1;
                if (start == data.Length && MayBeWide()) break; // whether the line ends here is known with the next byte
                EndLine(sb, start < data.Length ? data[start] : null, ref start);
                i = start - 1;
            }

            if (start < data.Length) _pending.AddRange(data[start..]);
            return sb.ToString();
        }
    }

    /// <summary>
    /// Takes the pending bytes, which end in 0x0A, as a line if they are one. In UTF-16 the line break is 0A 00, and
    /// 0A can also be half of a letter: then false, and the line goes on.
    /// </summary>
    private bool EndLine(StringBuilder sb, byte? next, ref int start)
    {
        var maybe = MayBeWide();
        if (maybe && next == 0)
        {
            _pending.Add(0);
            start++;
            _wide = true;
        }
        else if (_wide && _pending.Count > 1 && LooksWide())
        {
            return false;
        }
        else
        {
            _wide = false;
        }

        sb.Append(Decode(_pending, _wide));
        _pending.Clear();
        return true;
    }

    /// <summary>Could the pending bytes, up to a 0x0A at their end, be UTF-16 (little-endian, as Windows programs write it)?</summary>
    private bool MayBeWide()
    {
        if (_pending.Count % 2 == 0) return false;
        if (_pending.Count == 1) return _wide; // an empty line: what the line before it was
        return LooksWide() || (_pending[^3] == (byte)'\r' && _pending[^2] == 0);
    }

    /// <summary>A byte-order mark, or zero bytes mostly where UTF-16 has the high half of an ordinary letter.</summary>
    private bool LooksWide()
    {
        if (_pending.Count >= 2 && _pending[0] == 0xFF && _pending[1] == 0xFE) return true;
        int low = 0, high = 0;
        for (var i = 0; i < _pending.Count; i++)
        {
            if (_pending[i] != 0) continue;
            if (i % 2 == 0) low++;
            else high++;
        }

        return high > low;
    }

    /// <summary>Returns whatever is left without a trailing newline.</summary>
    public string Flush()
    {
        lock (_pending)
        {
            var s = Peek();
            _pending.Clear();
            return s;
        }
    }

    /// <summary>The same without taking it: the start of a line that has not ended yet (a prompt, "Listening on 5000").</summary>
    public string Peek()
    {
        lock (_pending)
        {
            if (_pending.Count == 0) return "";

            // Without a line break to go by, one zero byte (the end of a C string that was written along) is not enough.
            var wide = LooksWide() && (_wide || _pending[0] == 0xFF || _pending.Count(b => b == 0) * 4 > _pending.Count);
            return Decode(_pending, wide);
        }
    }

    private static string Decode(List<byte> bytes, bool wide)
    {
        var span = System.Runtime.InteropServices.CollectionsMarshal.AsSpan(bytes);
        string s;
        if (wide)
        {
            s = Encoding.Unicode.GetString(span[..(span.Length & ~1)]);
        }
        else
        {
            try
            {
                s = StrictUtf8.GetString(span);
            }
            catch (DecoderFallbackException)
            {
                s = Oem.Value.GetString(span);
            }
        }

        // Agents only need \n. Remove a BOM and every carriage return that merely ends the line: CRLF, and the
        // CR CR LF that C programs writing "\r\n" in text mode produce. A CR followed by more text is different:
        // that is a progress bar redrawing the line, and only the last version is kept.
        s = s.Replace("\uFEFF", "");
        var newline = s.EndsWith('\n');
        s = (newline ? s[..^1] : s).TrimEnd('\r');
        var cr = s.LastIndexOf('\r');
        if (cr >= 0) s = s[(cr + 1)..];
        if (newline) s += "\n";
        return s;
    }
}
