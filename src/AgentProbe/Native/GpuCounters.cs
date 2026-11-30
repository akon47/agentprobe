using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace AgentProbe.Native;

/// <summary>
/// GPU use per process from the performance counters Task Manager reads ("GPU Engine" and "GPU Process Memory",
/// WDDM 2.0 and later): how busy each process keeps the GPU's engines, and how much video memory it holds.
/// No administrator rights needed.
/// </summary>
internal sealed unsafe partial class GpuCounters : IDisposable
{
    private nint _query;
    private nint _engine, _dedicated, _shared;
    private int _collects;

    private GpuCounters()
    {
    }

    /// <summary>Opens the counters, or returns null with the reason (no WDDM 2 driver, counters disabled).</summary>
    /// <param name="engines">Also the engine counters, which utilization needs (several hundred instances: the slow part).</param>
    public static GpuCounters? Open(out string? problem, bool engines = true)
    {
        problem = null;
        var g = new GpuCounters();
        if (PdhOpenQueryW(null, 0, out g._query) != 0)
        {
            problem = "the performance counter library could not be opened";
            return null;
        }

        if ((engines && PdhAddEnglishCounterW(g._query, @"\GPU Engine(*)\Utilization Percentage", 0, out g._engine) != 0) |
            PdhAddEnglishCounterW(g._query, @"\GPU Process Memory(*)\Dedicated Usage", 0, out g._dedicated) != 0 |
            PdhAddEnglishCounterW(g._query, @"\GPU Process Memory(*)\Shared Usage", 0, out g._shared) != 0)
        {
            g.Dispose();
            problem = "this PC has no GPU performance counters (they need a WDDM 2.0 display driver, Windows 10 1709 or later)";
            return null;
        }

        g.Collect();
        return g;
    }

    /// <summary>Takes a sample. Utilization is the share of time between two samples, so it needs two.</summary>
    public void Collect()
    {
        if (PdhCollectQueryData(_query) == 0) _collects++;
    }

    /// <summary>
    /// Per process: the busiest engine type's utilization in percent (what Task Manager's GPU column shows) and
    /// that engine type ("3D", "VideoDecode", "Copy"...). Needs two <see cref="Collect"/> calls.
    /// </summary>
    public Dictionary<int, (double percent, string engine)> Engines()
    {
        var result = new Dictionary<int, (double, string)>();
        if (_collects < 2 || _engine == 0) return result;
        var perType = new Dictionary<(int pid, string luid, string type), double>();
        foreach (var (name, value) in Values(_engine, 0x200 | 0x8000)) // PDH_FMT_DOUBLE | PDH_FMT_NOCAP100
        {
            var m = EngineName().Match(name);
            if (!m.Success) continue;
            var key = (int.Parse(m.Groups[1].Value), m.Groups[2].Value, m.Groups[3].Value);
            perType[key] = perType.GetValueOrDefault(key) + value;
        }

        foreach (var ((pid, _, type), value) in perType)
        {
            if (!result.TryGetValue(pid, out var best) || value > best.Item1) result[pid] = (Math.Min(100, value), type);
        }

        return result;
    }

    /// <summary>Per process: video memory in bytes, dedicated (on the card) and shared (system memory the GPU uses).</summary>
    public Dictionary<int, (long dedicated, long shared)> Memory()
    {
        var result = new Dictionary<int, (long dedicated, long shared)>();
        foreach (var (name, value) in Values(_dedicated, 0x400))
        {
            if (Pid(name) is { } pid) result[pid] = (result.GetValueOrDefault(pid).dedicated + (long)value, result.GetValueOrDefault(pid).shared);
        }

        foreach (var (name, value) in Values(_shared, 0x400))
        {
            if (Pid(name) is { } pid) result[pid] = (result.GetValueOrDefault(pid).dedicated, result.GetValueOrDefault(pid).shared + (long)value);
        }

        return result;
    }

    private static int? Pid(string instance) => instance.StartsWith("pid_", StringComparison.Ordinal) && int.TryParse(instance.AsSpan(4, Math.Max(0, instance.IndexOf('_', 4) - 4)), out var pid) ? pid : null;

    [GeneratedRegex(@"^pid_(\d+)_luid_(0x[0-9A-Fa-f]+_0x[0-9A-Fa-f]+)_phys_\d+_eng_\d+_engtype_(.*)$")]
    private static partial Regex EngineName();

    private List<(string name, double value)> Values(nint counter, uint format)
    {
        var list = new List<(string, double)>();
        uint size = 0;
        var status = PdhGetFormattedCounterArrayW(counter, format, ref size, out _, null);
        if (status != unchecked((int)0x800007D2) || size == 0) return list; // PDH_MORE_DATA
        var buffer = (byte*)NativeMemory.Alloc(size);
        try
        {
            if (PdhGetFormattedCounterArrayW(counter, format, ref size, out var count, buffer) != 0) return list;
            for (var i = 0; i < count; i++)
            {
                var item = buffer + (i * 24); // PDH_FMT_COUNTERVALUE_ITEM_W: name, status, value
                if (*(uint*)(item + 8) is not (0 or 1)) continue; // PDH_CSTATUS_VALID_DATA / NEW_DATA
                var name = new string(*(char**)item);
                list.Add((name, format == 0x400 ? *(long*)(item + 16) : *(double*)(item + 16)));
            }
        }
        finally
        {
            NativeMemory.Free(buffer);
        }

        return list;
    }

    public void Dispose()
    {
        if (_query != 0) PdhCloseQuery(_query);
        _query = 0;
    }

    [LibraryImport("pdh.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int PdhOpenQueryW(string? dataSource, nint userData, out nint query);

    [LibraryImport("pdh.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int PdhAddEnglishCounterW(nint query, string path, nint userData, out nint counter);

    [LibraryImport("pdh.dll")]
    private static partial int PdhCollectQueryData(nint query);

    [LibraryImport("pdh.dll")]
    private static partial int PdhGetFormattedCounterArrayW(nint counter, uint format, ref uint bufferSize, out uint itemCount, byte* buffer);

    [LibraryImport("pdh.dll")]
    private static partial int PdhCloseQuery(nint query);
}
