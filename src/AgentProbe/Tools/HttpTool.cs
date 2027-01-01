using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>`http`: one request from the target, answered with what a person debugging a service asks for (status, body, also of an error).</summary>
internal static class HttpTools
{
    private static string[] HttpFlags => ["insecure", "no-redirect", "headers"];

    public static IEnumerable<Tool> Tools =>
    [
        new("http", "System", "One HTTP request from the target: status, time and body, also when the answer is an error",
            """
            http <url> [--method POST] [--json TEXT | --body TEXT | --file PATH] [--header "Name: value"]...
                       [--timeout 30s] [--no-redirect] [--insecure] [--headers] [--max 4000] [--save PATH]
              First line: status, content type, size and time. Then the body, also of a 4xx or 5xx (where the reason is).
              --json sends the text as JSON, --body as plain text (--header "Content-Type: ..." says otherwise), --file the
              file of the target as it is. With any of them the method is POST unless --method says something else. Text is
              sent as UTF-8. `--json -` and `--body -` read the text from stdin on the developer PC: no quoting to get wrong.
              --headers prints the answer's headers. A body that comes compressed (gzip, deflate, br) is unpacked, also for
              --save, and the first line then gives both sizes. A body longer than --max characters is cut, and the answer says so.
              --save writes the body to a file on the target instead of printing it.
              --insecure accepts a certificate Windows does not trust; without it the answer says what is wrong with it.
              Windows' proxy settings are used, as a browser does (not for this PC itself). When a request through a
              proxy fails, the answer names the proxy.
              A name with several addresses (localhost is ::1 and 127.0.0.1) is tried at all of them, almost at once.
              localhost is the target. "localhost:8080/health" without http:// is taken as http.
              The command with its headers and body is in the activity log there, like every command: no real passwords.
              Exit code 0 for 2xx and 3xx, 1 for 4xx and 5xx, 7 when there was no answer or it broke off (and why), 2 when the
              answer came and its body could not be taken: more than 64 MB without --save, or the file of --save
              cannot be written.
              A body in a code page (charset=euc-kr, shift_jis, windows-1252) is read as that.
              `wait --http URL` waits until a service answers.
            """, HttpAsync) { Flags = HttpFlags },
    ];

    /// <summary>GET and HEAD look; everything else may change what the service holds, and --save writes a file.</summary>
    public static bool Acts(ArgParser a)
    {
        try
        {
            return a.Has("save") || Method(a) is not ("GET" or "HEAD");
        }
        catch (UsageException)
        {
            return false; // --method without its value: the tool refuses that itself, and sends nothing
        }
    }

    private static string Method(ArgParser a) => (a.Get("method") ?? (a.Has("json") || a.Has("body") || a.Has("file") ? "POST" : "GET")).ToUpperInvariant();

    public static Uri? Address(string text)
    {
        // Only a scheme at the front counts: `localhost:8080/login?next=http://x` has none.
        if (!System.Text.RegularExpressions.Regex.IsMatch(text, @"^[A-Za-z][A-Za-z0-9+.-]*://")) text = "http://" + text;
        return Uri.TryCreate(text, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps) ? uri : null;
    }

    private static HttpClient Client(Uri uri, bool redirect, bool insecure, Action<string>? onCertificate)
    {
        var handler = new SocketsHttpHandler
        {
            UseProxy = !uri.IsLoopback,
            AllowAutoRedirect = redirect,
            MaxAutomaticRedirections = 10,
            AutomaticDecompression = DecompressionMethods.None, // Unpack does it: .NET takes the headers away that say so
            ConnectCallback = ConnectAsync,
            UseCookies = true, // within this one request: a login page that redirects back
        };
        handler.SslOptions.RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
        {
            if (errors == System.Net.Security.SslPolicyErrors.None) return true;
            var parts = new List<string>();
            if (errors.HasFlag(System.Net.Security.SslPolicyErrors.RemoteCertificateNameMismatch)) parts.Add("it is for another name");
            if (errors.HasFlag(System.Net.Security.SslPolicyErrors.RemoteCertificateNotAvailable)) parts.Add("the server sent none");
            if (chain != null) parts.AddRange(chain.ChainStatus.Select(s => s.StatusInformation.Trim().TrimEnd('.')).Where(s => s.Length > 0).Distinct());
            onCertificate?.Invoke($"certificate \"{Format.Clip(certificate?.Subject, 80)}\": {string.Join("; ", parts)}");
            return insecure;
        };
        var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        client.DefaultRequestHeaders.UserAgent.ParseAdd(AppInfo.Name);
        return client;
    }

    /// <summary>
    /// Connects to the addresses of a name side by side, each a moment after the one before. .NET takes one after the
    /// other, and Windows needs 2 seconds to be refused: a service that listens on 127.0.0.1 only then "answered" to
    /// `localhost` (::1 first) in 2.1s, and one that takes 3s not within the 5s of `wait --http`.
    /// </summary>
    private static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken ct)
    {
        var (host, port) = (context.DnsEndPoint.Host, context.DnsEndPoint.Port);
        var addresses = IPAddress.TryParse(host.Trim('[', ']'), out var one) ? [one] : await Dns.GetHostAddressesAsync(host, ct);
        if (addresses.Length == 0) throw new SocketException((int)SocketError.HostNotFound);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var trying = new List<Task<Socket>>();
        SocketException? failure = null;
        try
        {
            for (var next = 0; next < addresses.Length || trying.Count > 0;)
            {
                if (next < addresses.Length) trying.Add(TryAsync(addresses[next++], port, stop.Token));
                if (next < addresses.Length)
                {
                    // This PC itself takes a connection at once, or nothing listens there.
                    var gap = Task.Delay(IPAddress.IsLoopback(addresses[next - 1]) ? 20 : 250, stop.Token);
                    await Task.WhenAny([gap, .. trying]);
                }
                else
                {
                    await Task.WhenAny(trying);
                }

                foreach (var done in trying.Where(t => t.IsCompleted).ToList())
                {
                    trying.Remove(done);
                    try
                    {
                        return new NetworkStream(await done, ownsSocket: true);
                    }
                    catch (SocketException ex)
                    {
                        // "Refused" says more than "no route" of an address family this PC has no network for.
                        if (failure == null || ex.SocketErrorCode == SocketError.ConnectionRefused || failure.SocketErrorCode is SocketError.NetworkUnreachable or SocketError.HostUnreachable or SocketError.AddressNotAvailable) failure = ex;
                    }
                }
            }

            throw failure!;
        }
        finally
        {
            stop.Cancel();
            foreach (var late in trying) _ = late.ContinueWith(t => { if (t.IsCompletedSuccessfully) t.Result.Dispose(); else _ = t.Exception; }, TaskScheduler.Default);
        }
    }

    private static async Task<Socket> TryAsync(IPAddress address, int port, CancellationToken ct)
    {
        var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(new IPEndPoint(address, port), ct);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    /// <summary>The body with its compression taken off, the bytes that really came, and the name of the compression ("" for none).</summary>
    private static async Task<(Stream body, Counted wire, string packed)> BodyAsync(HttpResponseMessage response, CancellationToken ct)
    {
        var wire = new Counted(await response.Content.ReadAsStreamAsync(ct));
        Stream body = wire;
        var known = response.Content.Headers.ContentEncoding.Select(e => e.Trim().ToLowerInvariant()).Where(e => e is "gzip" or "x-gzip" or "deflate" or "br").ToList();
        foreach (var encoding in Enumerable.Reverse(known)) // the last one named was put on last
        {
            body = encoding switch
            {
                "br" => new BrotliStream(body, CompressionMode.Decompress),
                // "deflate" is a zlib stream by the standard, and plain deflate from some servers: the first byte tells.
                "deflate" when body == wire && await wire.PeekAsync(ct) is var first && (first & 0x0F) != 8 => new DeflateStream(body, CompressionMode.Decompress),
                "deflate" => new ZLibStream(body, CompressionMode.Decompress),
                _ => new GZipStream(body, CompressionMode.Decompress),
            };
        }

        return (body, wire, string.Join(" + ", known));
    }

    /// <summary>Counts what is read from a stream, and can look at its first byte.</summary>
    private sealed class Counted(Stream inner) : Stream
    {
        private int _first = -1;

        public long Count { get; private set; }

        /// <summary>The first byte, which is still read afterwards; 8 for an empty stream.</summary>
        public async Task<int> PeekAsync(CancellationToken ct)
        {
            var one = new byte[1];
            if (await inner.ReadAsync(one, ct) == 0) return 8;
            return _first = one[0];
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            if (_first >= 0 && buffer.Length > 0)
            {
                buffer.Span[0] = (byte)_first;
                _first = -1;
                Count++;
                return 1;
            }

            var n = await inner.ReadAsync(buffer, ct);
            Count += n;
            return n;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) => ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();

        public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing) inner.Dispose();
            base.Dispose(disposing);
        }
    }

    /// <summary>"host:port" of the proxy a request to this address goes through, or null when it goes there directly.</summary>
    private static string? ProxyFor(Uri uri)
    {
        if (uri.IsLoopback) return null;
        try
        {
            var proxy = HttpClient.DefaultProxy;
            return !proxy.IsBypassed(uri) && proxy.GetProxy(uri) is { } via && via != uri ? $"{via.Host}:{via.Port}" : null; // not the whole address: it can hold a password
        }
        catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException or UriFormatException)
        {
            return null;
        }
    }

    private static async Task<int> HttpAsync(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, HttpFlags);
        if (a.Positionals.Count != 1) return ctx.Fail(a.Positionals.Count == 0 ? "http: which address? For example: http localhost:8080/health" : $"http: one address at a time; what is '{a.Positionals[1]}'? (A body goes with --json or --body.)");
        if (Address(a.Positionals[0]) is not { } uri) return ctx.Fail($"http: '{a.Positionals[0]}' is not an http or https address.");
        if (new[] { "json", "body", "file" }.Count(a.Has) > 1) return ctx.Fail("http: --json, --body and --file are three ways to give one body; use one. Nothing was sent.");
        foreach (var o in new[] { "json", "body", "file", "save", "header", "method" })
            if (a.Has(o) && a.Get(o) == null) return ctx.Fail($"http: --{o} needs a value. Nothing was sent.");
        var method = Method(a);
        if (!method.All(char.IsAsciiLetter)) return ctx.Fail($"http: '{method}' is not a method. Nothing was sent.");
        var timeout = a.GetWait("timeout") ?? TimeSpan.FromSeconds(30);
        var max = Math.Max(0, a.GetInt("max", 4000));
        var save = a.Get("save") is { } s ? ctx.Runtime.ResolvePath(s) : null;

        using var request = new HttpRequestMessage(new HttpMethod(method), uri);
        if (a.Get("json") is { } json)
        {
            try
            {
                using (JsonDocument.Parse(json))
                {
                    // it is JSON
                }
            }
            catch (JsonException ex)
            {
                return ctx.Fail($"http: the text of --json is not JSON ({Format.Clip(ex.Message, 120)}). It arrived here as: {Format.Clip(json, 120)}\nNothing was sent. A shell may have taken its quotes away: `--json -` reads it from stdin, --file from a file on the target.");
            }

            request.Content = new StringContent(json, Encoding.UTF8, "application/json");
        }
        else if (a.Get("body") is { } body)
        {
            request.Content = new StringContent(body, Encoding.UTF8, "text/plain");
        }
        else if (a.Get("file") is { } file)
        {
            var path = ctx.Runtime.ResolvePath(file);
            if (!File.Exists(path)) return ctx.Fail($"http: {path} does not exist on the target. Nothing was sent.");
            request.Content = new StreamContent(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
            request.Content.Headers.ContentType = new MediaTypeHeaderValue(Path.GetExtension(path).ToLowerInvariant() switch { ".json" => "application/json", ".xml" => "application/xml", ".txt" => "text/plain", _ => "application/octet-stream" });
        }

        foreach (var h in a.GetAll("header"))
        {
            var colon = h.IndexOf(':');
            if (colon <= 0) return ctx.Fail($"http: --header wants \"Name: value\", not '{Format.Clip(h, 60)}'. Nothing was sent.");
            var (name, value) = (h[..colon].Trim(), h[(colon + 1)..].Trim());
            if (name.StartsWith("Content-", StringComparison.OrdinalIgnoreCase))
            {
                if (request.Content == null) return ctx.Fail($"http: {name} describes a body, and there is none. Nothing was sent.");
                request.Content.Headers.Remove(name);
                if (!request.Content.Headers.TryAddWithoutValidation(name, value)) return ctx.Fail($"http: '{name}' cannot be set. Nothing was sent.");
            }
            else
            {
                request.Headers.Remove(name);
                if (!request.Headers.TryAddWithoutValidation(name, value)) return ctx.Fail($"http: '{name}' cannot be set. Nothing was sent.");
            }
        }

        if (!request.Headers.Contains("Accept-Encoding")) request.Headers.TryAddWithoutValidation("Accept-Encoding", "gzip, deflate, br");
        string? certificate = null;
        using var client = Client(uri, !a.Flag("no-redirect"), a.Flag("insecure"), c => certificate = c);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ctx.Ct);
        limit.CancelAfter(timeout);
        var clock = Stopwatch.StartNew();
        try
        {
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, limit.Token);
            var first = clock.Elapsed;
            var type = response.Content.Headers.ContentType?.ToString() ?? "";
            var text = new StringBuilder();
            long size, came;
            string packed;
            byte[] data = [];
            if (save != null)
            {
                (size, came, packed) = await SaveAsync(response, save, limit.Token);
            }
            else
            {
                (data, came, packed) = await ReadAsync(response, 64 * 1024 * 1024, limit.Token);
                size = data.Length;
            }

            var code = (int)response.StatusCode;
            var took = clock.Elapsed;
            ctx.Out.WriteLine($"{code} {response.ReasonPhrase}  {(type.Length > 0 ? type : "no content type")}  {Format.Bytes(size)}{(packed.Length > 0 && came > 0 ? $" ({Format.Bytes(came)} as {packed})" : "")} in {Format.Duration(took)}{(took - first > TimeSpan.FromSeconds(1) ? $" (the first byte after {Format.Duration(first)})" : "")}");
            if (response.RequestMessage?.RequestUri is { } final && final != uri) ctx.Out.WriteLine($"[redirected to {final}{(response.RequestMessage.Method.Method != method ? $", asked there with {response.RequestMessage.Method}" : "")}]");
            else if (code is >= 300 and < 400 && response.Headers.Location is { } to) ctx.Out.WriteLine($"[redirects to {to}]");
            if (certificate != null) ctx.Out.WriteLine($"[--insecure: accepted although Windows does not trust it: {certificate}]");
            if (a.Flag("headers"))
            {
                foreach (var h in response.Headers.Concat(response.Content.Headers)) ctx.Out.WriteLine($"{h.Key}: {string.Join(", ", h.Value)}");
                ctx.Out.WriteLine();
            }

            if (save != null)
            {
                ctx.Out.WriteLine($"saved on the target: {save}");
            }
            else if (data.Length > 0)
            {
                if (Decode(data, response.Content.Headers.ContentType?.CharSet) is not { } decoded)
                {
                    ctx.Out.WriteLine($"[the body is not text; --save PATH writes it to a file on the target]");
                }
                else
                {
                    var cut = decoded.Length > max;
                    ctx.Out.WriteLine((cut ? decoded[..max] : decoded).TrimEnd('\r', '\n'));
                    if (cut) ctx.Out.WriteLine($"[the first {max} of {decoded.Length} characters; --max N or --save PATH for the rest]");
                }
            }

            return code < 400 ? 0 : 1;
        }
        catch (OperationCanceledException) when (!ctx.Ct.IsCancellationRequested)
        {
            ctx.Err.WriteLine($"http: no complete answer from {uri.Host}:{uri.Port} within {Format.Duration(timeout)} (--timeout){(ProxyFor(uri) is { } via ? $"; it was asked through the proxy {via}" : "")}.");
            return 7;
        }
        catch (BodyCutOff ex)
        {
            ctx.Ct.ThrowIfCancellationRequested();
            ctx.Err.WriteLine($"http: {uri.Host}:{uri.Port} answered {ex.Status}, but {ex.Message}");
            return 7;
        }
        catch (BodyNotTaken ex)
        {
            // Not "no answer": the service answered, and what failed is on this side.
            return ctx.Fail($"http: {uri.Host}:{uri.Port} answered {ex.Status}, but {ex.Message}{(ex.TooLong ? ": nothing of it was printed. --save PATH writes it to a file on the target" : "")}");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException)
        {
            ctx.Err.WriteLine($"http: no answer from {uri.Host}:{uri.Port}: {Why(ex, a.Flag("insecure") ? null : certificate, uri)}");
            return 7;
        }
    }

    private static string Broke(Exception ex) => ex is OperationCanceledException ? "the time ran out" : "the connection broke off";

    /// <summary>The answer came, and its body did not come to its end.</summary>
    private sealed class BodyCutOff(HttpResponseMessage response, string message) : IOException(message)
    {
        public string Status { get; } = $"{(int)response.StatusCode} {response.ReasonPhrase}".TrimEnd();
    }

    /// <summary>The answer came, and its body could not be taken: too long to print, or the file for it cannot be written.</summary>
    private sealed class BodyNotTaken(HttpResponseMessage response, string message) : Exception(message)
    {
        public string Status { get; } = $"{(int)response.StatusCode} {response.ReasonPhrase}".TrimEnd();

        /// <summary>Longer than is read into memory (the other reason is a file that cannot be written).</summary>
        public bool TooLong { get; init; }
    }

    /// <summary>Writes the body to a file; returns its size. What goes wrong with the file is told apart from what goes wrong with the connection.</summary>
    private static async Task<(long size, long came, string packed)> SaveAsync(HttpResponseMessage response, string save, CancellationToken ct)
    {
        FileStream target;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(save)!);
            target = new FileStream(save, FileMode.Create, FileAccess.Write);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            throw new BodyNotTaken(response, $"{save} cannot be written: {ex.Message} Nothing was saved.");
        }

        await using (target)
        {
            var (body, wire, packed) = await BodyAsync(response, ct);
            await using var source = body;
            var buffer = new byte[1 << 16];
            while (true)
            {
                int n;
                try
                {
                    n = await source.ReadAsync(buffer, ct);
                }
                catch (Exception ex) when (ex is InvalidDataException or InvalidOperationException && packed.Length > 0)
                {
                    throw new BodyNotTaken(response, $"{Mislabeled(packed)} {save} is incomplete ({Format.Bytes(target.Length)}).");
                }
                catch (Exception ex) when (ex is IOException or HttpRequestException or OperationCanceledException)
                {
                    throw new BodyCutOff(response, $"{Broke(ex)} after {Format.Bytes(target.Length)}. {save} is incomplete.");
                }

                if (n == 0) break;
                try
                {
                    await target.WriteAsync(buffer.AsMemory(0, n), ct);
                    await target.FlushAsync(ct); // here, where a full disk is still told apart from a lost connection
                }
                catch (IOException ex)
                {
                    throw new BodyNotTaken(response, $"{save} could not be written after its first {Format.Bytes(target.Length)}: {ex.Message} The file is incomplete.");
                }
            }

            return (target.Length, wire.Count, packed);
        }
    }

    private static string Mislabeled(string packed) => $"its body is not the {packed} that its Content-Encoding header says, or is damaged. (--header \"Accept-Encoding: identity\" asks for a plain one.)";

    /// <summary>The reason in a few words, without the address again.</summary>
    private static string Why(Exception ex, string? certificate, Uri uri)
    {
        if (certificate != null) return $"Windows does not trust its {certificate} (--insecure goes ahead anyway)";
        for (Exception? e = ex; e != null; e = e.InnerException)
        {
            if (e is not SocketException socket) continue;

            // Through a proxy it is the proxy that was not reached: the server's port was never asked.
            if (ProxyFor(uri) is { } via)
            {
                return $"it was asked through the proxy {via} (Windows' proxy settings, or HTTP_PROXY), and " + socket.SocketErrorCode switch
                {
                    SocketError.ConnectionRefused => $"nothing listens there. {uri.Host} itself was not asked",
                    SocketError.HostNotFound or SocketError.NoData => $"the name of the proxy was not found (DNS). {uri.Host} itself was not asked",
                    SocketError.TimedOut => $"the proxy did not answer. {uri.Host} itself was not asked",
                    SocketError.ConnectionReset => "the proxy closed the connection without an answer",
                    _ => socket.Message,
                };
            }

            return socket.SocketErrorCode switch
            {
                SocketError.ConnectionRefused => "refused, nothing listens on that port",
                SocketError.HostNotFound or SocketError.NoData => "the name was not found (DNS)",
                SocketError.TimedOut => "it did not answer (a firewall, or no such PC)",
                SocketError.ConnectionReset => "it closed the connection without an answer",
                _ => socket.Message,
            };
        }

        return ex.GetBaseException().Message;
    }

    /// <exception cref="BodyNotTaken">The body is longer than <paramref name="most"/>.</exception>
    private static async Task<(byte[] data, long came, string packed)> ReadAsync(HttpResponseMessage response, int most, CancellationToken ct)
    {
        var (body, wire, packed) = await BodyAsync(response, ct);
        await using var source = body;
        using var all = new MemoryStream();
        var buffer = new byte[1 << 16];
        while (true)
        {
            int n;
            try
            {
                n = await source.ReadAsync(buffer, ct);
            }
            catch (Exception ex) when (ex is InvalidDataException or InvalidOperationException && packed.Length > 0)
            {
                throw new BodyNotTaken(response, Mislabeled(packed));
            }
            catch (Exception ex) when (ex is IOException or HttpRequestException or OperationCanceledException)
            {
                throw new BodyCutOff(response, $"{Broke(ex)} after {Format.Bytes(all.Length)} of its body, which are not shown.");
            }

            if (n == 0) break;
            all.Write(buffer, 0, n);
            if (all.Length > most) throw new BodyNotTaken(response, $"its body is more than {Format.Bytes(most)}") { TooLong = true };
        }

        return (all.ToArray(), wire.Count, packed);
    }

    /// <summary>The body as text in the character set it says, else as UTF-8 when it is that; null when it is not text.</summary>
    private static string? Decode(byte[] data, string? charset)
    {
        Encoding? said = null;
        charset = charset?.Trim('"', '\'', ' ');

        // Zero bytes are no text, except in the two character sets that are full of them, when it says it is one.
        var wide = charset != null && (charset.StartsWith("utf-16", StringComparison.OrdinalIgnoreCase) || charset.StartsWith("utf-32", StringComparison.OrdinalIgnoreCase));
        if (!wide && data.Take(2000).Any(b => b == 0) && !(data.Length > 1 && data[0] is 0xFF or 0xFE)) return null;
        if (charset is { Length: > 0 })
        {
            try
            {
                // The code pages (euc-kr, shift_jis, windows-1252 ...) are not known to .NET until they are registered:
                // without this every one of them was "unknown" and the body came out as Latin-1.
                Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
                said = Encoding.GetEncoding(charset);
            }
            catch (ArgumentException)
            {
                // not the name of a character set: tried as UTF-8
            }
        }

        try
        {
            using var reader = new StreamReader(new MemoryStream(data), said ?? new UTF8Encoding(false, true), detectEncodingFromByteOrderMarks: true);
            var text = reader.ReadToEnd();
            return text.Take(2000).Count(c => char.IsControl(c) && c is not ('\r' or '\n' or '\t' or '\f' or '\e')) > 4 ? null : text;
        }
        catch (DecoderFallbackException)
        {
            var text = Encoding.Latin1.GetString(data);
            return text.Take(2000).Count(c => char.IsControl(c) && c is not ('\r' or '\n' or '\t')) > 4 ? null
                : text + (charset is { Length: > 0 }
                    ? $"\n[not UTF-8, and \"{Format.Clip(charset, 30)}\", which it says it is, is no character set agentprobe knows: letters outside ASCII may be shown wrongly]"
                    : "\n[not UTF-8 and it does not say what it is: letters outside ASCII may be shown wrongly]");
        }
    }

    /// <summary>The condition `--http` of `wait` and `expect`: does the address answer as asked, and what does it say instead?</summary>
    public static (bool met, string instead) Check(Uri uri, int? status, System.Text.RegularExpressions.Regex? says, CancellationToken ct)
    {
        string? certificate = null;
        try
        {
            using var client = Client(uri, true, false, c => certificate = c);
            using var request = new HttpRequestMessage(HttpMethod.Get, uri);
            request.Headers.TryAddWithoutValidation("Accept-Encoding", "gzip, deflate, br");
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(TimeSpan.FromSeconds(5));
            using var response = client.Send(request, HttpCompletionOption.ResponseHeadersRead, limit.Token);
            var code = (int)response.StatusCode;
            var said = $"it answers {code} {response.ReasonPhrase}".TrimEnd();
            if (status != null ? code != status : code >= 400) return (false, said);
            if (says == null) return (true, "");
            var body = Decode(ReadAsync(response, 4 * 1024 * 1024, limit.Token).GetAwaiter().GetResult().data, response.Content.Headers.ContentType?.CharSet) ?? "";
            return says.IsMatch(body) ? (true, "") : (false, $"{said}: {(body.Length == 0 ? "no text" : Format.Clip(body.ReplaceLineEndings(" ").Trim(), 120))}");
        }
        catch (OperationCanceledException)
        {
            ct.ThrowIfCancellationRequested();
            return (false, "it takes longer than 5s to answer");
        }
        catch (BodyCutOff ex)
        {
            ct.ThrowIfCancellationRequested();
            return (false, $"it answers {ex.Status}, but {ex.Message}");
        }
        catch (BodyNotTaken ex)
        {
            return (false, $"it answers {ex.Status}, but {ex.Message}{(ex.TooLong ? ": too long to look for the text in" : "")}");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException)
        {
            return (false, "no answer: " + Why(ex, certificate, uri));
        }
    }
}
