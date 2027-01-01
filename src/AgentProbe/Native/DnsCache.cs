using System.Net;
using System.Runtime.InteropServices;

namespace AgentProbe.Native;

/// <summary>
/// Which names this PC's DNS client has looked up recently, and the addresses they resolved to: the address a
/// process is connected to, as the name the program asked for ("20.42.65.92" -> "api.example.com"). Read from the
/// DNS client's cache, as Get-DnsClientCache does (DnsGetCacheRecords); nothing is sent over the network.
/// </summary>
internal static unsafe partial class DnsCache
{
    /// <summary>Address -> the names that resolved to it (an address can serve several names). Empty when the cache cannot be read.</summary>
    public static Dictionary<string, List<string>> NamesByAddress()
    {
        var result = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        nint records;
        try
        {
            if (DnsGetCacheRecords(0, out records) != 0 || records == 0) return result;
        }
        catch (EntryPointNotFoundException)
        {
            return result; // an older Windows
        }

        try
        {
            // DNS_RECORD: next, owner name, type, data length, flags, ttl, reserved, then the data.
            var addresses = new List<(string owner, string address)>();
            var aliasOf = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase); // CNAME target -> the names that pointed to it
            for (var r = records; r != 0; r = *(nint*)r)
            {
                var owner = *(char**)(r + 8);
                if (owner == null) continue;
                switch (*(ushort*)(r + 16))
                {
                    case 1: // A
                        addresses.Add((new string(owner), new IPAddress(*(uint*)(r + 32)).ToString()));
                        break;
                    case 28: // AAAA
                        addresses.Add((new string(owner), new IPAddress(new ReadOnlySpan<byte>((byte*)(r + 32), 16)).ToString()));
                        break;
                    case 5: // CNAME
                        if (*(char**)(r + 32) is var target && target != null)
                        {
                            var to = new string(target).TrimEnd('.');
                            if (!aliasOf.TryGetValue(to, out var from)) aliasOf[to] = from = [];
                            from.Add(new string(owner).TrimEnd('.'));
                        }

                        break;
                }
            }

            foreach (var (owner, address) in addresses)
            {
                // The name the program asked for is at the start of a CNAME chain, not the CDN name at its end. Several
                // chains can end at the same name: then each of them may be the one.
                if (!result.TryGetValue(address, out var list)) result[address] = list = [];
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var open = new Queue<string>([owner.TrimEnd('.')]);
                while (open.TryDequeue(out var name))
                {
                    if (!seen.Add(name)) continue;
                    if (aliasOf.TryGetValue(name, out var asked) && asked.Exists(x => !seen.Contains(x))) asked.ForEach(open.Enqueue);
                    else if (!list.Contains(name, StringComparer.OrdinalIgnoreCase)) list.Add(name);
                }
            }
        }
        finally
        {
            DnsRecordListFree(records, 1); // DnsFreeRecordList
        }

        return result;
    }

    /// <summary>Every record in the DNS client's cache (undocumented; what the DNS client's CIM provider, and so Get-DnsClientCache, uses).</summary>
    [LibraryImport("dnsapi.dll")]
    private static partial int DnsGetCacheRecords(uint reserved, out nint records);

    [LibraryImport("dnsapi.dll")]
    private static partial void DnsRecordListFree(nint records, int freeType);
}
