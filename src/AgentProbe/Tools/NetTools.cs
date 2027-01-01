using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using AgentProbe.Native;
using AgentProbe.Util;
using Microsoft.Win32;

namespace AgentProbe.Tools;

/// <summary>Who is listening, who is connected to what, and can this PC reach a given endpoint.</summary>
internal static class NetTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("net", "System", "Listening ports and connections per process; reachability checks",
            """
            net [--name PROCESS | --pid N] [--port N] [--listen] [--all]
              Listeners, plus established connections summarized per process (--all lists each connection).
              A remote address is followed by the host name it was looked up as, when this PC's DNS cache has it.
            net check <host:port> [more...]
              From the target: DNS lookup, TCP connect and time for each endpoint; also shows proxy settings.
              Answers "the app cannot reach the server on that PC" without guessing. A name with several addresses,
              IPv4 and IPv6, is tried at each until one answers, and the answer says which did not.
            """, NetAsync) { Quiet = true },
    ];

    private sealed record Conn(string Proto, string Local, int LocalPort, string Remote, int RemotePort, int State, int Pid);

    private static int Port(uint raw) => (int)(((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF));

    /// <summary>
    /// The other end of a connection within this PC: has its process administrator rights? Null when that cannot be told
    /// (it is gone). Windows says whose end it is, not the process itself.
    /// </summary>
    public static bool? PeerIsElevated(IPEndPoint local, IPEndPoint remote)
    {
        // A TcpClient's socket is of both families: it calls 127.0.0.1 ::ffff:127.0.0.1, and the table does not.
        var (here, there) = (local.Address.MapToIPv4().ToString(), remote.Address.MapToIPv4().ToString());
        var pid = Connections().FirstOrDefault(c => c.Proto == "tcp" && c.LocalPort == remote.Port && c.RemotePort == local.Port && c.Local == there && c.Remote == here)?.Pid ?? 0;
        if (pid == 0) return null;
        var h = Win32.OpenProcess(0x1000, false, pid); // PROCESS_QUERY_LIMITED_INFORMATION
        if (h == 0) return null;
        try
        {
            return ProcessDetails.TokenInfo(h).elevated;
        }
        finally
        {
            Win32.CloseHandle(h);
        }
    }

    private static unsafe List<Conn> Connections()
    {
        var list = new List<Conn>();
        foreach (var (af, isUdp) in new[] { (2, false), (23, false), (2, true), (23, true) })
        {
            uint size = 0;
            if (isUdp) Win32.GetExtendedUdpTable(null, ref size, false, af, 1, 0);
            else Win32.GetExtendedTcpTable(null, ref size, false, af, 5, 0);
            if (size == 0) continue;
            var buffer = new byte[size + 4096];
            size = (uint)buffer.Length;
            fixed (byte* b = buffer)
            {
                var rc = isUdp ? Win32.GetExtendedUdpTable(b, ref size, false, af, 1, 0) : Win32.GetExtendedTcpTable(b, ref size, false, af, 5, 0);
                if (rc != 0) continue;
                var count = *(uint*)b;
                var row = b + 4;
                for (var i = 0; i < count; i++)
                {
                    if (!isUdp && af == 2)
                    {
                        list.Add(new Conn("tcp", new IPAddress(*(uint*)(row + 4)).ToString(), Port(*(uint*)(row + 8)), new IPAddress(*(uint*)(row + 12)).ToString(), Port(*(uint*)(row + 16)), (int)*(uint*)row, (int)*(uint*)(row + 20)));
                        row += 24;
                    }
                    else if (!isUdp)
                    {
                        list.Add(new Conn("tcp6", new IPAddress(new ReadOnlySpan<byte>(row, 16)).ToString(), Port(*(uint*)(row + 20)), new IPAddress(new ReadOnlySpan<byte>(row + 24, 16)).ToString(), Port(*(uint*)(row + 44)), (int)*(uint*)(row + 48), (int)*(uint*)(row + 52)));
                        row += 56;
                    }
                    else if (af == 2)
                    {
                        list.Add(new Conn("udp", new IPAddress(*(uint*)row).ToString(), Port(*(uint*)(row + 4)), "", 0, 0, (int)*(uint*)(row + 8)));
                        row += 12;
                    }
                    else
                    {
                        list.Add(new Conn("udp6", new IPAddress(new ReadOnlySpan<byte>(row, 16)).ToString(), Port(*(uint*)(row + 20)), "", 0, 0, (int)*(uint*)(row + 24)));
                        row += 28;
                    }
                }
            }
        }

        return list;
    }

    /// <summary>True when any process listens on that TCP port, on any address (IPv4 or IPv6). Does not connect to it.</summary>
    /// <summary>This PC's addresses on agentprobe's own connections to other PCs (not loopback).</summary>
    public static HashSet<System.Net.IPAddress> OwnRemoteLocalAddresses() => Connections()
        .Where(c => c.Pid == Environment.ProcessId && c.State == 5 && System.Net.IPAddress.TryParse(c.Local, out var ip) && !System.Net.IPAddress.IsLoopback(ip))
        .Select(c => System.Net.IPAddress.Parse(c.Local)).ToHashSet();

    /// <summary>How many TCP connections to other PCs a process has open.</summary>
    public static int OpenToOthers(int pid) => Connections().Count(c => c.Pid == pid && c.State == 5 && System.Net.IPAddress.TryParse(c.Remote, out var ip) && !System.Net.IPAddress.IsLoopback(ip));

    public static bool IsListening(int port) => Connections().Any(c => c.Proto.StartsWith("tcp", StringComparison.Ordinal) && c.State == 2 && c.LocalPort == port);

    private static string State(int s) => s switch
    {
        2 => "listen",
        3 => "syn-sent",
        4 => "syn-rcvd",
        5 => "established",
        6 or 7 => "fin-wait",
        8 => "close-wait",
        9 or 10 => "closing",
        11 => "time-wait",
        _ => "closed",
    };

    private static Task<int> NetAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "listen", "all");
        if (a.Flag("listen") && a.Flag("all")) return Task.FromResult(ctx.Fail("net: --all lists each connection, and --listen shows no connections: one or the other. Nothing was listed."));
        if (a.Positionals.Count > 0 && a.Positionals[0].Equals("check", StringComparison.OrdinalIgnoreCase)) return CheckAsync(ctx, a.Positionals.Skip(1).ToList());

        var names = ProcessSnapshot.Take().ToDictionary(p => p.Pid, p => p.Name);
        IEnumerable<Conn> conns = Connections();
        // A --pid or --port that is not a number is refused: passed over, every process's connections were listed
        // as if they were the answer.
        int? Number(string option) => !a.Has(option) ? null
            : a.Get(option) == null ? throw new UsageException($"--{option} wants a number. Nothing was listed.")
            : a.GetInt(option, 0);
        if (Number("pid") is { } pid)
        {
            conns = conns.Where(c => c.Pid == pid).ToList();
            if (!names.ContainsKey(pid) && !conns.Any()) return Task.FromResult(ctx.Fail($"net: no process matches '{pid}'."));
        }

        if (a.Get("name") is { } name)
        {
            var bare = ProcessTools.NeedName(name);
            if (!names.Values.Any(n => n.Contains(bare, StringComparison.OrdinalIgnoreCase))) return Task.FromResult(ctx.Fail($"net: no process matches '{name}'."));
            conns = conns.Where(c => names.GetValueOrDefault(c.Pid, "").Contains(bare, StringComparison.OrdinalIgnoreCase));
        }

        if (Number("port") is { } port) conns = conns.Where(c => c.LocalPort == port || c.RemotePort == port);
        var all = conns.ToList();
        // A connection that is closed and only waited out (time-wait) belongs to no process any more: Windows gives pid 0.
        string Owner(Conn c) => c.Pid == 0 ? "(closed, time-wait)" : $"{names.GetValueOrDefault(c.Pid, "?")}({c.Pid})";
        Dictionary<string, List<string>>? dns = null;
        var named = false;
        string Remote(Conn c)
        {
            dns ??= DnsCache.NamesByAddress();
            if (!dns.TryGetValue(c.Remote, out var hosts) || hosts.Count == 0) return $"{c.Remote}:{c.RemotePort}";
            named = true;
            return $"{c.Remote}:{c.RemotePort} ({hosts[0]}{(hosts.Count > 1 ? $" +{hosts.Count - 1}" : "")})";
        }

        var listeners = all.Where(c => c.Proto.StartsWith("tcp", StringComparison.Ordinal) && c.State == 2)
            .GroupBy(c => (c.LocalPort, c.Pid)).OrderBy(g => g.Key.LocalPort).ToList();
        ctx.Out.WriteLine($"listening (tcp): {listeners.Count}" + (listeners.Count == 0 && (a.Has("pid") || a.Has("name"))
            ? " (a web server on HTTP.sys, as IIS and .NET's HttpListener are, is not seen here: Windows gives its ports to System(4); `netsh http show servicestate view=requestq` names the process)" : ""));
        var lt = new Table(">PORT", "BIND", "PROCESS");
        foreach (var g in listeners) lt.Add(g.Key.LocalPort, string.Join(",", g.Select(c => c.Local is "0.0.0.0" or "::" ? "any" : c.Local).Distinct()), Owner(g.First()));
        if (lt.Count > 0) ctx.Out.Write(lt.ToString());
        if (a.Has("port") && listeners.Any(g => g.Key.Pid == 4)) ctx.Out.WriteLine("System(4) = Windows' kernel: file sharing (445, 139), or HTTP.sys for a web server such as IIS or .NET's HttpListener (`netsh http show servicestate view=requestq` names the process)");
        if (a.Flag("listen")) return Task.FromResult(0);

        var live = all.Where(c => c.Proto.StartsWith("tcp", StringComparison.Ordinal) && c.State != 2).ToList();
        ctx.Out.WriteLine();
        if (a.Flag("all") || a.Has("pid") || a.Has("name") || a.Has("port"))
        {
            ctx.Out.WriteLine($"connections (tcp): {live.Count}");
            var t = new Table("PROCESS", "LOCAL", "REMOTE", "STATE");
            foreach (var c in live.OrderBy(c => c.Pid).Take(300)) t.Add(Owner(c), $"{c.Local}:{c.LocalPort}", IPAddress.IsLoopback(IPAddress.Parse(c.Remote)) ? $"{c.Remote}:{c.RemotePort}" : Remote(c), State(c.State));
            if (t.Count > 0) ctx.Out.Write(t.ToString());
            if (live.Count > t.Count) ctx.Out.WriteLine($"… {live.Count - t.Count} more connections not shown (--name, --pid or --port narrows)");
        }
        else
        {
            ctx.Out.WriteLine($"connections (tcp): {live.Count}, by process (--all or --name lists each one)");
            var t = new Table("PROCESS", ">COUNT", "REMOTE ENDPOINTS");
            var owners = live.GroupBy(c => c.Pid).OrderByDescending(g => g.Count()).ToList();
            foreach (var g in owners.Take(25))
            {
                var ends = g.Where(c => !IPAddress.IsLoopback(IPAddress.Parse(c.Remote))).GroupBy(c => $"{c.Remote}:{c.RemotePort}").ToList();
                t.Add(Owner(g.First()), g.Count(), ends.Count > 0 ? string.Join(" ", ends.Take(4).Select(x => Remote(x.First()))) + (ends.Count > 4 ? $" +{ends.Count - 4} more" : "") : "(loopback only)");
            }

            if (t.Count > 0) ctx.Out.Write(t.ToString());
            if (owners.Count > 25) ctx.Out.WriteLine($"… {owners.Count - 25} more processes with {owners.Skip(25).Sum(g => g.Count())} connections not shown: {Format.Clip(string.Join(", ", owners.Skip(25).Select(g => Owner(g.First()))), 400)}");
        }

        var udp = all.Count(c => c.Proto.StartsWith("udp", StringComparison.Ordinal));
        ctx.Out.WriteLine($"udp endpoints: {udp}");
        if (named) ctx.Out.WriteLine("(name) = from this PC's DNS cache: a name looked up recently that resolved to that address (+N: more names share it). No name: not in the cache, or a literal address.");
        return Task.FromResult(0);
    }

    private static string Tried((IPAddress address, SocketError? error) x) => $"{x.address} {x.error?.ToString() ?? "timeout (5s)"}";

    private static async Task<int> CheckAsync(ToolContext ctx, List<string> endpoints)
    {
        if (endpoints.Count == 0) return ctx.Fail("net check: give at least one host:port.");
        using (var inet = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings"))
        {
            var proxy = inet?.GetValue("ProxyEnable") is 1 ? $"system proxy {inet.GetValue("ProxyServer")}" : "no system proxy";
            var pac = inet?.GetValue("AutoConfigURL") is string url ? $", PAC {url}" : "";
            var env = Environment.GetEnvironmentVariable("HTTPS_PROXY") ?? Environment.GetEnvironmentVariable("HTTP_PROXY");
            ctx.Out.WriteLine($"{proxy}{pac}{(env != null ? $", env proxy {env}" : "")}");
        }

        var failed = 0;
        foreach (var ep in endpoints)
        {
            var spec = ep.Contains("://", StringComparison.Ordinal) && Uri.TryCreate(ep, UriKind.Absolute, out var uri) ? $"{uri.Host}:{uri.Port}" : ep;
            var i = spec.LastIndexOf(':');
            if (i <= 0 || !int.TryParse(spec[(i + 1)..], out var port) || port is < 1 or > 65535)
            {
                ctx.Out.WriteLine($"{ep}: expected host:port, with a port from 1 to 65535");
                failed++;
                continue;
            }

            var host = spec[..i];
            IPAddress[] addresses;
            var sw = Stopwatch.StartNew();
            try
            {
                addresses = IPAddress.TryParse(host, out var literal) ? [literal] : await Dns.GetHostAddressesAsync(host, ctx.Ct);
            }
            catch (SocketException ex)
            {
                ctx.Out.WriteLine($"{ep}: DNS FAILED ({ex.SocketErrorCode})");
                failed++;
                continue;
            }

            // Every address is tried, IPv4 first, until one answers: a program gets through when one of them does.
            var dnsMs = sw.ElapsedMilliseconds;
            var open = false;
            var tried = new List<(IPAddress address, SocketError? error)>(); // no error: it timed out
            var spent = Stopwatch.StartNew();
            foreach (var address in addresses.OrderBy(x => x.AddressFamily == AddressFamily.InterNetwork ? 0 : 1))
            {
                if (spent.Elapsed > TimeSpan.FromSeconds(15)) break;
                sw.Restart();
                try
                {
                    using var c = new TcpClient(address.AddressFamily);
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(ctx.Ct);
                    cts.CancelAfter(5000);
                    await c.ConnectAsync(address, port, cts.Token);
                    open = true;
                    ctx.Out.WriteLine($"{ep}: OK  {address} connect {sw.ElapsedMilliseconds}ms (dns {dnsMs}ms{(addresses.Length > 1 ? $", {addresses.Length} addresses" : "")})" +
                                      (tried.Count > 0 ? $"; NOT at {string.Join(", ", tried.Select(Tried))}" : ""));
                    break;
                }
                catch (OperationCanceledException) when (!ctx.Ct.IsCancellationRequested)
                {
                    tried.Add((address, null));
                }
                catch (SocketException ex)
                {
                    tried.Add((address, ex.SocketErrorCode));
                }
            }

            if (open) continue;
            failed++;
            var untried = addresses.Length > tried.Count ? $"; {addresses.Length - tried.Count} more addresses not tried (15s were over)" : "";
            if (tried.All(x => x.error == null)) ctx.Out.WriteLine($"{ep}: TIMEOUT connecting to {string.Join(", ", tried.Select(x => x.address))} after 5s{(tried.Count > 1 ? " each" : "")} (filtered by a firewall, or host down){untried}");
            else
            {
                ctx.Out.WriteLine($"{ep}: FAILED {string.Join(", ", tried.Select(Tried))}" +
                                  (tried.All(x => x.error == SocketError.ConnectionRefused) && untried.Length == 0 ? " (host is up, nothing listens on that port)" : tried.Any(x => x.error == SocketError.ConnectionRefused) ? " (refused = that host is up, nothing listens on that port there)" : "") + untried);
            }
        }

        return failed == 0 ? 0 : 1;
    }
}
