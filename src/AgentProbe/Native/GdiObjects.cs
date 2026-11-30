using System.Runtime.InteropServices;

namespace AgentProbe.Native;

/// <summary>
/// GDI objects of a process by kind (bitmap, font, DC, brush...). Windows counts them per process
/// (GetGuiResources) but says nothing about the kind; the GDI handle table that win32k shares read-only with every
/// GUI process does: each entry carries the owning process id and the object's type. This is what GDIView reads.
/// </summary>
internal static unsafe partial class GdiObjects
{
    private const int Entries = 0x10000; // MAX_GDI_HANDLES
    private const int EntrySize = 24;    // GDI_TABLE_ENTRY on x64: kernel address, pid, count, upper, type, user address

    /// <summary>Counts per kind, or null with the reason when the table could not be read.</summary>
    public static Dictionary<string, int>? ByKind(int pid, out string? problem)
    {
        problem = null;
        var process = Win32.OpenProcess(Win32.PROCESS_QUERY_INFORMATION | Win32.PROCESS_VM_READ, false, pid);
        if (process == 0)
        {
            problem = "the process cannot be opened to read its memory";
            return null;
        }

        var table = (byte*)NativeMemory.Alloc(Entries * EntrySize);
        try
        {
            var info = stackalloc nint[6]; // PROCESS_BASIC_INFORMATION
            if (Win32.NtQueryInformationProcess(process, 0, info, (uint)(6 * sizeof(nint)), out _) < 0 || info[1] == 0)
            {
                problem = "the process's PEB could not be found";
                return null;
            }

            nint shared = 0;
            if (!ReadProcessMemory(process, info[1] + 0xF8, &shared, (nuint)sizeof(nint), out _)) // PEB.GdiSharedHandleTable
            {
                problem = "the process's PEB could not be read";
                return null;
            }

            if (shared == 0)
            {
                problem = null; // not a GUI process: GDI was never initialized in it
                return [];
            }

            if (!ReadProcessMemory(process, shared, table, Entries * EntrySize, out var read) || read < EntrySize)
            {
                problem = "the GDI handle table could not be read";
                return null;
            }

            var counts = new Dictionary<string, int>(StringComparer.Ordinal);
            var n = (int)read / EntrySize;
            for (var i = 0; i < n; i++)
            {
                var e = table + (i * EntrySize);
                if (*(ushort*)(e + 8) != (ushort)pid) continue; // wProcessId (the low 16 bits)
                if ((*(ushort*)(e + 14) & 0x7F) == 0) continue; // wType: a free entry
                var kind = Kind(*(ushort*)(e + 12) & 0x7F);       // wUpper: the full type (a pen is a kind of brush in wType)
                counts[kind] = counts.GetValueOrDefault(kind) + 1;
            }

            return counts;
        }
        finally
        {
            NativeMemory.Free(table);
            Win32.CloseHandle(process);
        }
    }

    private static string Kind(int type) => type switch
    {
        0x01 => "DC",
        0x04 => "Region",
        0x05 => "Bitmap",
        0x08 => "Palette",
        0x0A => "Font",
        0x10 => "Brush",
        0x30 => "Pen",
        0x50 => "ExtPen",
        0x21 => "Metafile DC",
        0x26 => "Metafile",
        0x46 => "Enhanced metafile",
        0x66 => "Metafile DC",
        _ => $"other (type 0x{type:X2})",
    };

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ReadProcessMemory(nint process, nint address, void* buffer, nuint size, out nuint read);
}
