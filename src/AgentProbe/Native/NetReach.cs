using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace AgentProbe.Native;

/// <summary>
/// Does this PC reach its network and the internet: whether the default gateway answers a fresh ARP request
/// (which a router answers even when it ignores ping; the cached entry is not taken as an answer), whether each DNS server answers a query, whether a well-known name resolves,
/// and what Windows itself concludes about internet access. Each check has a short time limit.
/// </summary>
internal static partial class NetReach
{
    /// <summary>The name Windows' own internet check looks up.</summary>
    public const string ProbeName = "www.msftconnecttest.com";

    /// <summary>How long each check waits. `sys` and `triage` both use it, so they agree about the same server.</summary>
    public static readonly TimeSpan Limit = TimeSpan.FromSeconds(3);

    /// <summary>A DNS server that has not answered by then is asked again; an answer after it is marked slow.</summary>
    private static readonly TimeSpan AskAgainAfter = TimeSpan.FromSeconds(1);

    /// <param name="Answers">true: it answered; false: no answer within the time limit; null: not checked.</param>
    /// <param name="Slow">It answered, later than <see cref="AskAgainAfter"/> (How says when).</param>
    public sealed record Probe(string Address, bool? Answers, string How, bool Slow = false);

    public sealed record Adapter(string Name, string Addresses, Probe? Gateway, List<Probe> Dns);

    public sealed record Report(List<Adapter> Adapters, string? Lookup, bool? LookupOk, string? WindowsSays);

    /// <summary>Checks every adapter that is up, in parallel, within about <see cref="Limit"/>.</summary>
    /// <param name="lookup">Also resolve <see cref="ProbeName"/> through the system resolver.</param>
    public static async Task<Report> CheckAsync(bool lookup, CancellationToken ct)
    {
        var limit = Limit;
        var adapters = new List<(string name, string addresses, IPAddress? gateway, List<IPAddress> dns, int index)>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                var props = nic.GetIPProperties();
                var ips = props.UnicastAddresses.Where(u => u.Address.AddressFamily == AddressFamily.InterNetwork).Select(u => $"{u.Address}/{u.PrefixLength}").ToList();
                if (ips.Count == 0) continue;
                var gw = props.GatewayAddresses.Select(g => g.Address).FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(IPAddress.Any));
                var dns = props.DnsAddresses.Where(d => d.AddressFamily == AddressFamily.InterNetwork).Take(2).ToList();
                adapters.Add((nic.Name, string.Join(" ", ips), gw, dns, props.GetIPv4Properties()?.Index ?? 0));
            }
        }
        catch (NetworkInformationException)
        {
            // the adapter list is not available: nothing to check
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(limit);
        var gatewayTasks = adapters.Select(a => a.gateway == null ? Task.FromResult<Probe?>(null) : ArpAsync(a.gateway, a.index, limit)).ToList();
        var dnsTasks = adapters.Select(a => Task.WhenAll(a.dns.Select(d => DnsServerAsync(d, limit, cts.Token)))).ToList();
        Task<(bool ok, string text)>? lookupTask = lookup ? LookupAsync(limit, cts.Token) : null;

        var result = new List<Adapter>();
        for (var i = 0; i < adapters.Count; i++)
        {
            var gateway = await gatewayTasks[i];
            var dns = await dnsTasks[i];
            result.Add(new Adapter(adapters[i].name, adapters[i].addresses, gateway, [.. dns]));
        }

        string? lookupText = null;
        bool? lookupOk = null;
        if (lookupTask != null) (lookupOk, lookupText) = await lookupTask;
        return new Report(result, lookupText, lookupOk, WindowsVerdict());
    }

    /// <summary>
    /// Asks the gateway for its hardware address anew (ResolveIpNetEntry2 drops the cached entry and sends ARP
    /// requests): a device on the local network answers this even when it ignores ping.
    /// </summary>
    private static Task<Probe?> ArpAsync(IPAddress gateway, int interfaceIndex, TimeSpan limit)
    {
        var work = Task.Run(() =>
        {
            var sw = Stopwatch.StartNew();
            var (rc, length) = Arp(gateway, interfaceIndex);

            // 67 (ERROR_BAD_NET_NAME): the requests went unanswered. Anything else: ARP could not be asked here (an
            // adapter without ARP, a point-to-point link), which says nothing either way.
            return (Probe?)(rc == 0 && length > 0 ? new Probe(gateway.ToString(), true, $"ARP {sw.ElapsedMilliseconds}ms")
                : rc == 67 ? new Probe(gateway.ToString(), false, "no ARP answer")
                : new Probe(gateway.ToString(), null, $"not checked: ARP error {rc}"));
        });
        return Task.WhenAny(work, Task.Delay(limit)).ContinueWith(t => t.Result == work ? work.Result : new Probe(gateway.ToString(), false, $"ARP, no answer in {limit.TotalSeconds:0.#}s"), TaskScheduler.Default);
    }

    /// <summary>
    /// Sends a DNS query (an A record of <see cref="ProbeName"/>) to the server itself, and once more when no answer
    /// came within <see cref="AskAgainAfter"/>: a server that has to forward a name it has not cached can take longer
    /// than that, and a UDP packet can be lost. Any answer, even "no such name", is an answer; a late one is marked slow.
    /// </summary>
    private static async Task<Probe> DnsServerAsync(IPAddress server, TimeSpan limit, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            using var udp = new UdpClient(AddressFamily.InterNetwork);
            var id = (ushort)Random.Shared.Next(1, 65535);
            var query = new List<byte> { (byte)(id >> 8), (byte)id, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
            foreach (var label in ProbeName.Split('.'))
            {
                query.Add((byte)label.Length);
                query.AddRange(System.Text.Encoding.ASCII.GetBytes(label));
            }

            query.AddRange([0, 0, 1, 0, 1]); // end of name, type A, class IN
            var packet = query.ToArray();
            var to = new IPEndPoint(server, 53);
            await udp.SendAsync(packet, to, ct);
            var askedAgain = false;
            var receive = udp.ReceiveAsync(ct).AsTask();
            while (true)
            {
                if (!askedAgain)
                {
                    var wait = AskAgainAfter - sw.Elapsed;
                    if (wait > TimeSpan.Zero && await Task.WhenAny(receive, Task.Delay(wait, ct)) != receive) ct.ThrowIfCancellationRequested();
                    if (!receive.IsCompleted)
                    {
                        await udp.SendAsync(packet, to, ct);
                        askedAgain = true;
                        continue;
                    }
                }

                var reply = await receive;
                if (reply.Buffer.Length >= 2 && ((reply.Buffer[0] << 8) | reply.Buffer[1]) == id && reply.RemoteEndPoint.Address.Equals(server))
                {
                    return sw.Elapsed <= AskAgainAfter
                        ? new Probe(server.ToString(), true, $"{sw.ElapsedMilliseconds}ms")
                        : new Probe(server.ToString(), true, $"{sw.Elapsed.TotalSeconds.ToString("0.0", System.Globalization.CultureInfo.InvariantCulture)}s{(askedAgain ? ", asked twice" : "")}", Slow: true);
                }

                receive = udp.ReceiveAsync(ct).AsTask();
            }
        }
        catch (OperationCanceledException)
        {
            return new Probe(server.ToString(), false, $"no answer in {limit.TotalSeconds:0.#}s");
        }
        catch (SocketException ex) when (ex.SocketErrorCode is SocketError.AccessDenied or SocketError.AddressFamilyNotSupported)
        {
            return new Probe(server.ToString(), null, $"not checked: {ex.SocketErrorCode}"); // this PC would not send it
        }
        catch (SocketException ex)
        {
            return new Probe(server.ToString(), false, ex.SocketErrorCode.ToString());
        }
    }

    private static async Task<(bool ok, string text)> LookupAsync(TimeSpan limit, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            var addresses = await Dns.GetHostAddressesAsync(ProbeName, ct);
            return addresses.Length > 0 ? (true, $"{ProbeName} resolves ({sw.ElapsedMilliseconds}ms)") : (false, $"{ProbeName} resolves to no address");
        }
        catch (OperationCanceledException)
        {
            return (false, $"{ProbeName} not resolved within {limit.TotalSeconds:0.#}s");
        }
        catch (SocketException ex)
        {
            return (false, $"{ProbeName} not resolved ({ex.SocketErrorCode})");
        }
    }

    private static unsafe (uint rc, uint length) Arp(IPAddress address, int interfaceIndex)
    {
        var row = stackalloc byte[88]; // MIB_IPNET_ROW2
        new Span<byte>(row, 88).Clear();
        *(ushort*)row = 2; // SOCKADDR_IN: AF_INET, then the address at 4
        address.GetAddressBytes().CopyTo(new Span<byte>(row + 4, 4));
        *(uint*)(row + 28) = (uint)interfaceIndex;
        var rc = ResolveIpNetEntry2(row, null);
        return (rc, *(uint*)(row + 72)); // PhysicalAddressLength
    }

    /// <summary>What Windows itself concludes about this PC's connectivity (Windows 10 2004 and later), or null.</summary>
    private static unsafe string? WindowsVerdict()
    {
        try
        {
            var hint = stackalloc int[4];
            if (GetNetworkConnectivityHint(hint) != 0) return null;
            return hint[0] switch
            {
                1 => "no network access",
                2 => "local network access only, no internet",
                3 => "internet access",
                4 => "constrained internet access (a captive portal? a sign-in page)",
                _ => null,
            };
        }
        catch (EntryPointNotFoundException)
        {
            return null; // an older Windows
        }
    }

    [LibraryImport("iphlpapi.dll")]
    private static unsafe partial uint ResolveIpNetEntry2(byte* row, byte* source);

    [LibraryImport("iphlpapi.dll")]
    private static unsafe partial int GetNetworkConnectivityHint(int* hint);
}
