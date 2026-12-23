using System.Diagnostics;
using System.Globalization;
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
              --headers prints the answer's headers. A body longer than --max characters is cut, and the answer says so.
              --save writes the body to a file on the target instead of printing it.
              --insecure accepts a certificate Windows does not trust; without it the answer says what is wrong with it.
              Windows' proxy settings are used, as a browser does (not for this PC itself).
              localhost is the target. "localhost:8080/health" without http:// is taken as http.
              The command with its headers and body is in the activity log there, like every command: no real passwords.
              Exit code 0 for 2xx and 3xx, 1 for 4xx and 5xx, 7 when there was no answer (and why).
              `wait --http URL` waits until a service answers.
            """, HttpAsync) { Flags = HttpFlags },
    ];

    /// <summary>GET and HEAD look; everything else may change what the service holds, and --save writes a file.</summary>
    public static bool Acts(ArgParser a) => a.Has("save") || Method(a) is not ("GET" or "HEAD");

    private static string Method(ArgParser a) => (a.Get("method") ?? (a.Has("json") || a.Has("body") || a.Has("file") ? "POST" : "GET")).ToUpperInvariant();

    public static Uri? Address(string text)
    {
        if (!text.Contains("://", StringComparison.Ordinal)) text = "http://" + text;
        return Uri.TryCreate(text, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps) ? uri : null;
    }

    private static HttpClient Client(Uri uri, bool redirect, bool insecure, Action<string>? onCertificate)
    {
        var handler = new SocketsHttpHandler
        {
            UseProxy = !uri.IsLoopback,
            AllowAutoRedirect = redirect,
            MaxAutomaticRedirections = 10,
            AutomaticDecompression = DecompressionMethods.All,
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
        var timeout = a.GetDuration("timeout") ?? TimeSpan.FromSeconds(30);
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
            long size;
            byte[] data = [];
            if (save != null)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(save)!);
                await using var target = new FileStream(save, FileMode.Create, FileAccess.Write);
                await response.Content.CopyToAsync(target, limit.Token);
                size = target.Length;
            }
            else
            {
                data = await ReadAsync(response, 64 * 1024 * 1024, limit.Token);
                size = data.Length;
            }

            var code = (int)response.StatusCode;
            var took = clock.Elapsed;
            ctx.Out.WriteLine($"{code} {response.ReasonPhrase}  {(type.Length > 0 ? type : "no content type")}  {Format.Bytes(size)} in {Format.Duration(took)}{(took - first > TimeSpan.FromSeconds(1) ? $" (the first byte after {Format.Duration(first)})" : "")}");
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
            ctx.Err.WriteLine($"http: no complete answer from {uri.Host}:{uri.Port} within {Format.Duration(timeout)} (--timeout).");
            return 7;
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException)
        {
            ctx.Err.WriteLine($"http: no answer from {uri.Host}:{uri.Port}: {Why(ex, certificate)}");
            return 7;
        }
        catch (UnauthorizedAccessException ex) when (save != null)
        {
            return ctx.Fail($"http: {save} cannot be written: {ex.Message}");
        }
    }

    /// <summary>The reason in a few words, without the address again.</summary>
    private static string Why(Exception ex, string? certificate)
    {
        if (certificate != null) return $"Windows does not trust its {certificate} (--insecure goes ahead anyway)";
        for (Exception? e = ex; e != null; e = e.InnerException)
        {
            if (e is not SocketException socket) continue;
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

    private static async Task<byte[]> ReadAsync(HttpResponseMessage response, int most, CancellationToken ct)
    {
        await using var source = await response.Content.ReadAsStreamAsync(ct);
        using var all = new MemoryStream();
        var buffer = new byte[1 << 16];
        int n;
        while ((n = await source.ReadAsync(buffer, ct)) > 0)
        {
            all.Write(buffer, 0, n);
            if (all.Length > most) throw new IOException($"the body is more than {Format.Bytes(most)}: --save PATH writes it to a file on the target");
        }

        return all.ToArray();
    }

    /// <summary>The body as text in the character set it says, else as UTF-8 when it is that; null when it is not text.</summary>
    private static string? Decode(byte[] data, string? charset)
    {
        if (data.Take(2000).Count(b => b == 0) > 0 && !(data.Length > 1 && data[0] is 0xFF or 0xFE)) return null;
        Encoding? said = null;
        if (charset is { Length: > 0 })
        {
            try
            {
                said = Encoding.GetEncoding(charset.Trim('"', '\''));
            }
            catch (ArgumentException)
            {
                // one this build does not know: tried as UTF-8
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
            return text.Take(2000).Count(c => char.IsControl(c) && c is not ('\r' or '\n' or '\t')) > 4 ? null : text + "\n[not UTF-8 and it does not say what it is: letters outside ASCII may be shown wrongly]";
        }
    }

    /// <summary>The condition `--http` of `wait` and `expect`: does the address answer as asked, and what does it say instead?</summary>
    public static (bool met, string instead) Check(Uri uri, int? status, System.Text.RegularExpressions.Regex? says, CancellationToken ct)
    {
        string? certificate = null;
        try
        {
            using var client = Client(uri, true, false, c => certificate = c);
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(TimeSpan.FromSeconds(5));
            using var response = client.Send(new HttpRequestMessage(HttpMethod.Get, uri), HttpCompletionOption.ResponseHeadersRead, limit.Token);
            var code = (int)response.StatusCode;
            var said = $"it answers {code} {response.ReasonPhrase}".TrimEnd();
            if (status != null ? code != status : code >= 400) return (false, said);
            if (says == null) return (true, "");
            var body = Decode(ReadAsync(response, 4 * 1024 * 1024, limit.Token).GetAwaiter().GetResult(), response.Content.Headers.ContentType?.CharSet) ?? "";
            return says.IsMatch(body) ? (true, "") : (false, $"{said}: {(body.Length == 0 ? "no text" : Format.Clip(body.ReplaceLineEndings(" ").Trim(), 120))}");
        }
        catch (OperationCanceledException)
        {
            ct.ThrowIfCancellationRequested();
            return (false, "it takes longer than 5s to answer");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException)
        {
            return (false, "no answer: " + Why(ex, certificate));
        }
    }
}
