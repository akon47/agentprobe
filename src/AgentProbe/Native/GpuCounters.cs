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
    private nint _engine, _dedicated, _shared, _adapterDedicated, _adapterShared;
    private int _collects;
    private readonly Dictionary<int, string> _luids = []; // the adapter each process uses most (by its dedicated memory)
    private readonly Dictionary<int, (long dedicated, long shared)> _onCard = []; // what it holds on that adapter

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

        // The adapters' own totals: what the card really holds, for all processes together.
        PdhAddEnglishCounterW(g._query, @"\GPU Adapter Memory(*)\Dedicated Usage", 0, out g._adapterDedicated);
        PdhAddEnglishCounterW(g._query, @"\GPU Adapter Memory(*)\Shared Usage", 0, out g._adapterShared);
        g.Collect();
        return g;
    }

    /// <summary>The adapter (its LUID, as <see cref="Adapters"/> keys it) a process used most at the last <see cref="Memory"/>, or null.</summary>
    public string? LuidOf(int pid) => _luids.GetValueOrDefault(pid);

    /// <summary>
    /// Per adapter: the video memory in use, dedicated and shared, by all processes together. This is memory the card
    /// really holds; a process's own counter also counts resources it opened that another process made (a shared
    /// texture), so the processes' figures can add up to many times this.
    /// </summary>
    public Dictionary<string, (long dedicated, long shared)> Adapters()
    {
        var result = new Dictionary<string, (long dedicated, long shared)>(StringComparer.OrdinalIgnoreCase);
        if (_adapterDedicated == 0) return result;
        foreach (var (name, value) in Values(_adapterDedicated, 0x400))
            if (AdapterLuid(name) is { } luid) result[luid] = (result.GetValueOrDefault(luid).dedicated + (long)value, result.GetValueOrDefault(luid).shared);
        if (_adapterShared != 0)
        {
            foreach (var (name, value) in Values(_adapterShared, 0x400))
                if (AdapterLuid(name) is { } luid) result[luid] = (result.GetValueOrDefault(luid).dedicated, result.GetValueOrDefault(luid).shared + (long)value);
        }

        return result;
    }

    /// <summary>
    /// When a process's dedicated video memory on one card (<see cref="OnCard"/>) is more than that whole card holds
    /// right now, the counter is counting shared resources, not memory: the text that says so, else null.
    /// </summary>
    public static string? Inflated(long processDedicated, string? luid, Dictionary<string, (long dedicated, long shared)> adapters, Dictionary<string, (string name, long vram)> cards)
    {
        if (luid == null || !adapters.TryGetValue(luid, out var card) || processDedicated <= card.dedicated + (64L << 20)) return null;
        var vram = cards.TryGetValue(luid, out var c) && c.vram > 0 ? $" of its {Util.Format.Bytes(c.vram)}" : "";
        return $"more than the whole card holds (it uses {Util.Format.Bytes(card.dedicated)}{vram}, for all processes): the per-process counter also counts textures the process opened that another process made, which it does not take again; it is not memory the process holds";
    }

    private static string? AdapterLuid(string instance)
    {
        var m = AdapterName().Match(instance);
        return m.Success ? m.Groups[1].Value : null;
    }

    [GeneratedRegex(@"^luid_(0x[0-9A-Fa-f]+_0x[0-9A-Fa-f]+)_phys_\d+$")]
    private static partial Regex AdapterName();

    [GeneratedRegex(@"^pid_(\d+)_luid_(0x[0-9A-Fa-f]+_0x[0-9A-Fa-f]+)_")]
    private static partial Regex ProcessName();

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
        var perCard = new Dictionary<(int pid, string luid), (long dedicated, long shared)>();
        _luids.Clear();
        _onCard.Clear();
        foreach (var (name, value) in Values(_dedicated, 0x400))
        {
            if (Pid(name) is { } pid) result[pid] = (result.GetValueOrDefault(pid).dedicated + (long)value, result.GetValueOrDefault(pid).shared);
            if (ProcessName().Match(name) is { Success: true } m && int.TryParse(m.Groups[1].Value, out var p))
            {
                var key = (p, m.Groups[2].Value.ToLowerInvariant());
                perCard[key] = (perCard.GetValueOrDefault(key).dedicated + (long)value, perCard.GetValueOrDefault(key).shared);
            }
        }

        foreach (var (name, value) in Values(_shared, 0x400))
        {
            if (Pid(name) is { } pid) result[pid] = (result.GetValueOrDefault(pid).dedicated, result.GetValueOrDefault(pid).shared + (long)value);
            if (ProcessName().Match(name) is { Success: true } m && int.TryParse(m.Groups[1].Value, out var p))
            {
                var key = (p, m.Groups[2].Value.ToLowerInvariant());
                perCard[key] = (perCard.GetValueOrDefault(key).dedicated, perCard.GetValueOrDefault(key).shared + (long)value);
            }
        }

        // Each process's main card (where it holds the most dedicated memory), and what it holds on that card alone.
        foreach (var g in perCard.GroupBy(x => x.Key.pid))
        {
            var main = g.OrderByDescending(x => x.Value.dedicated).ThenByDescending(x => x.Value.shared).First();
            _luids[g.Key] = main.Key.luid;
            _onCard[g.Key] = main.Value;
        }

        return result;
    }

    /// <summary>What a process holds on its main card alone (<see cref="LuidOf"/>), at the last <see cref="Memory"/>.</summary>
    public (long dedicated, long shared) OnCard(int pid) => _onCard.GetValueOrDefault(pid);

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
