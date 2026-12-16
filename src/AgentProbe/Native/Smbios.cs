using System.Runtime.InteropServices;
using System.Text;

namespace AgentProbe.Native;

/// <summary>
/// The firmware's own description of the PC (SMBIOS, as GetSystemFirmwareTable returns it; no administrator rights
/// needed): the board, the BIOS, the memory slots and what is in them. What the board maker wrote, so a value can be
/// missing or a placeholder ("To be filled by O.E.M.", "Unknown").
/// </summary>
internal static partial class Smbios
{
    /// <param name="Data">The formatted part, header included: field offsets are those of the specification.</param>
    /// <param name="Strings">The strings that follow it; a string field holds its number from 1.</param>
    public sealed record Structure(byte Type, byte[] Data, List<string> Strings)
    {
        public byte Byte(int offset) => offset < Data.Length ? Data[offset] : (byte)0;

        public ushort Word(int offset) => offset + 2 <= Data.Length ? BitConverter.ToUInt16(Data, offset) : (ushort)0;

        public uint Dword(int offset) => offset + 4 <= Data.Length ? BitConverter.ToUInt32(Data, offset) : 0;

        /// <summary>The string a field refers to, or "" when there is none, or only a placeholder.</summary>
        public string Text(int offset)
        {
            var n = Byte(offset);
            if (n == 0 || n > Strings.Count) return "";
            var s = Strings[n - 1].Trim();
            return Placeholder(s) ? "" : s;
        }
    }

    private static bool Placeholder(string s) => s.Length == 0 || s.Equals("To be filled by O.E.M.", StringComparison.OrdinalIgnoreCase) || s.Equals("Default string", StringComparison.OrdinalIgnoreCase)
                                                 || s.Equals("Not Specified", StringComparison.OrdinalIgnoreCase) || s.Equals("System Product Name", StringComparison.OrdinalIgnoreCase)
                                                 || s.Equals("System manufacturer", StringComparison.OrdinalIgnoreCase) || s.All(c => c == ' ' || c == '0' || c == 'F' || c == 'f');

    /// <summary>Every structure of the table, in order; empty when the firmware gives none.</summary>
    public static unsafe List<Structure> Read()
    {
        var list = new List<Structure>();
        const uint rsmb = 0x52534D42; // 'RSMB'
        var size = GetSystemFirmwareTable(rsmb, 0, null, 0);
        if (size < 8) return list;
        var buffer = new byte[size];
        fixed (byte* b = buffer) size = GetSystemFirmwareTable(rsmb, 0, b, size);
        if (size < 8) return list;
        var end = (int)Math.Min(size, 8 + BitConverter.ToUInt32(buffer, 4)); // RawSMBIOSData: 8 bytes of header, then the table
        var at = 8;
        while (at + 4 <= end)
        {
            var type = buffer[at];
            var length = buffer[at + 1];
            if (length < 4 || at + length > end) break;
            var data = buffer[at..(at + length)];
            var strings = new List<string>();
            var next = at + length;
            while (next < end && buffer[next] != 0)
            {
                var stop = Array.IndexOf(buffer, (byte)0, next, end - next);
                if (stop < 0) stop = end;
                strings.Add(Encoding.ASCII.GetString(buffer, next, stop - next));
                next = stop + 1;
            }

            list.Add(new Structure(type, data, strings));
            if (type == 127) break; // end of table
            at = Math.Max(next, at + length) + 1; // past the string area's final 0 (an empty one is two 0s)
            if (strings.Count == 0) at++;
        }

        return list;
    }

    [LibraryImport("kernel32.dll")]
    private static unsafe partial uint GetSystemFirmwareTable(uint provider, uint id, byte* buffer, uint size);
}
