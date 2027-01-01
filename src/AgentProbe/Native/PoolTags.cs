using System.Diagnostics;
using System.Runtime.InteropServices;

namespace AgentProbe.Native;

/// <summary>
/// Kernel pool memory by tag, as poolmon shows it: every allocation a driver makes carries a four-letter tag, so a
/// driver that leaks shows as one tag whose bytes and outstanding allocations keep growing.
/// </summary>
internal static unsafe class PoolTags
{
    public sealed record Tag(string Name, long NonPaged, long Paged, long NonPagedOutstanding, long PagedOutstanding);

    /// <summary>All tags, or null with the reason when Windows does not answer.</summary>
    public static Dictionary<string, Tag>? Read(out string? problem)
    {
        problem = null;
        var size = 1u << 20;
        while (true)
        {
            var buffer = (byte*)NativeMemory.Alloc(size);
            try
            {
                var status = Win32.NtQuerySystemInformation(22, buffer, size, out var needed); // SystemPoolTagInformation
                if (status == unchecked((int)0xC0000004))
                {
                    size = Math.Max(size * 2, needed + 4096);
                    continue;
                }

                if (status < 0)
                {
                    problem = $"Windows did not give the pool tags (0x{status:X8})";
                    return null;
                }

                var count = *(uint*)buffer;
                var result = new Dictionary<string, Tag>(StringComparer.Ordinal);
                var e = buffer + 8; // SYSTEM_POOLTAG entries (40 bytes): tag, paged allocs/frees/used, nonpaged allocs/frees/used
                for (var i = 0; i < count; i++, e += 40)
                {
                    var name = new string((sbyte*)e, 0, 4).Replace('\0', ' ');
                    // The allocation and free counts are 32-bit and wrap: their difference is taken in 32 bits.
                    var tag = new Tag(name, (long)*(ulong*)(e + 32), (long)*(ulong*)(e + 16),
                        unchecked((uint)(*(uint*)(e + 24) - *(uint*)(e + 28))), unchecked((uint)(*(uint*)(e + 4) - *(uint*)(e + 8))));
                    result[name] = result.TryGetValue(name, out var same)
                        ? same with { NonPaged = same.NonPaged + tag.NonPaged, Paged = same.Paged + tag.Paged, NonPagedOutstanding = same.NonPagedOutstanding + tag.NonPagedOutstanding, PagedOutstanding = same.PagedOutstanding + tag.PagedOutstanding }
                        : tag;
                }

                return result;
            }
            finally
            {
                NativeMemory.Free(buffer);
            }
        }
    }

    /// <summary>A tag of one or two letters and spaces stands in nearly every file: it is not looked for.</summary>
    public static bool Searchable(string tag) => tag.Length == 4 && tag.Trim().Length >= 3;

    /// <summary>
    /// Which of the given files contain each tag's four bytes (what Microsoft suggests doing with findstr): the
    /// likely owner of a tag. Stops at the time limit; <paramref name="searched"/> says how many files it got through.
    /// </summary>
    public static Dictionary<string, List<string>> FindInFiles(IEnumerable<string> tags, List<string> files, TimeSpan limit, out int searched)
    {
        var wanted = new Dictionary<uint, string>();
        var maybe = new bool[65536]; // by the low 16 bits: most positions are ruled out without a lookup
        foreach (var t in tags)
        {
            if (!Searchable(t)) continue;
            var bytes = t.Select(c => (byte)c).ToArray();
            wanted[BitConverter.ToUInt32(bytes)] = t;
            maybe[BitConverter.ToUInt16(bytes)] = true;
        }

        var found = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        searched = 0;
        var clock = Stopwatch.StartNew();
        foreach (var file in files)
        {
            if (clock.Elapsed > limit) break;
            byte[] data;
            try
            {
                data = File.ReadAllBytes(file);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                continue;
            }

            searched++;
            var hits = new HashSet<string>(StringComparer.Ordinal);
            fixed (byte* p = data)
            {
                for (var i = 0; i + 4 <= data.Length; i++)
                {
                    if (maybe[*(ushort*)(p + i)] && wanted.TryGetValue(*(uint*)(p + i), out var tag)) hits.Add(tag);
                }
            }

            foreach (var tag in hits)
            {
                if (!found.TryGetValue(tag, out var list)) found[tag] = list = [];
                list.Add(Path.GetFileName(file));
            }
        }

        return found;
    }
}
