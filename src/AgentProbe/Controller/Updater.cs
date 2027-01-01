using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AgentProbe.Controller;

/// <summary>A published release: its version, and where its exe and the signed description of that exe are (null: the release has none).</summary>
internal sealed record UpdateInfo(string Version, string ExeUrl, string? ManifestUrl, string? SignatureUrl, string PageUrl);

/// <summary>An update that did not go through. <see cref="Changed"/> says whether the exe on disk is still the one from before.</summary>
internal sealed class UpdateFailedException(string message, bool changed) : Exception(message)
{
    public bool Changed { get; } = changed;
}

/// <summary>
/// Updating a program that is one exe and nothing else. The new exe is downloaded next to the running one and
/// checked against the release's signature (<see cref="UpdateVerifier"/>), and started once to see that it runs. A running exe cannot be
/// overwritten but it can be renamed, so the old one is moved aside and the new one takes its name: every later
/// start, including the background process restarting itself, is the new version. What was moved aside is deleted
/// as soon as nothing runs from it any more, so no second file stays behind.
/// </summary>
internal static partial class Updater
{
    public const string ReleaseFeed = "https://api.github.com/repos/akon47/agentprobe/releases/latest";
    private const string ExeAsset = "agentprobe.exe";
    private const long MaxBytes = 200L * 1024 * 1024;

    /// <summary>AGENTPROBE_UPDATE_URL points at another feed of the same shape (a mirror, or the test suite's).</summary>
    private static string? FeedOverride => Environment.GetEnvironmentVariable("AGENTPROBE_UPDATE_URL") is { Length: > 0 } url ? url : null;

    public static string Feed => FeedOverride ?? ReleaseFeed;

    /// <summary>
    /// The keys a release may be signed with. AGENTPROBE_UPDATE_KEY adds one for a feed on this PC itself, and only for
    /// that: the test suite cannot sign with the real key. For any other feed it is not looked at, so it cannot be used
    /// to make agentprobe take somebody's exe from the network.
    /// </summary>
    private static IReadOnlyList<byte[]> TrustedKeys =>
        Uri.TryCreate(FeedOverride, UriKind.Absolute, out var feed) && feed.IsLoopback
        && Environment.GetEnvironmentVariable("AGENTPROBE_UPDATE_KEY") is { Length: > 0 } text && UpdateVerifier.ParseKey(text) is { } key
            ? [key] : UpdateVerifier.EmbeddedKeys;

    /// <summary>
    /// Whether to look for a new release without being asked. Off with AGENTPROBE_NO_UPDATE_CHECK=1, and for a
    /// separate test instance unless it was given a feed of its own.
    /// </summary>
    public static bool ChecksByItself =>
        Environment.GetEnvironmentVariable("AGENTPROBE_NO_UPDATE_CHECK") != "1" && (FeedOverride != null || AppInfo.Instance.Length == 0);

    private static HttpClient Client()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd($"{AppInfo.Name}/{AppInfo.Version}");
        client.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        return client;
    }

    /// <summary>Only https, except for a feed on this PC itself (the test suite serves one over http).</summary>
    private static Uri Checked(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || !(uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)))
            throw new InvalidDataException($"refusing the update address {url}: it must be https");
        return uri;
    }

    /// <summary>The newest published release. Throws when it cannot be read: "could not check" is not "up to date".</summary>
    public static async Task<UpdateInfo> LatestAsync(CancellationToken ct)
    {
        using var client = Client();
        using var response = await client.GetAsync(Checked(Feed), ct);
        if (!response.IsSuccessStatusCode) throw new HttpRequestException($"{Feed} answered {(int)response.StatusCode} {response.ReasonPhrase}");
        var text = await response.Content.ReadAsStringAsync(ct);
        try
        {
            return Read(text);
        }
        catch (InvalidOperationException)
        {
            // Valid JSON of another shape: a list, a number where a text belongs.
            throw new InvalidDataException("the release feed answered with something that does not describe a release");
        }
    }

    private static UpdateInfo Read(string feed)
    {
        using var doc = JsonDocument.Parse(feed);
        var root = doc.RootElement;
        var version = (root.TryGetProperty("tag_name", out var tag) ? tag.GetString() ?? "" : "").TrimStart('v', 'V');
        if (!VersionPattern().IsMatch(version)) throw new InvalidDataException($"the release feed names no usable version (tag '{version}')");

        string? exe = null, manifest = null, signature = null;
        if (root.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array)
        {
            foreach (var asset in assets.EnumerateArray())
            {
                var name = asset.TryGetProperty("name", out var n) ? n.GetString() : null;
                var url = asset.TryGetProperty("browser_download_url", out var u) ? u.GetString() : null;
                if (url == null) continue;
                if (string.Equals(name, ExeAsset, StringComparison.OrdinalIgnoreCase)) exe = url;
                else if (string.Equals(name, UpdateVerifier.ManifestName, StringComparison.OrdinalIgnoreCase)) manifest = url;
                else if (string.Equals(name, UpdateVerifier.SignatureName, StringComparison.OrdinalIgnoreCase)) signature = url;
            }
        }

        if (exe == null) throw new InvalidDataException($"release {version} has no {ExeAsset}");
        Checked(exe);
        return new UpdateInfo(version, exe, manifest, signature, root.TryGetProperty("html_url", out var page) ? page.GetString() ?? "" : "");
    }

    /// <summary>True when <paramref name="latest"/> is a later version than <paramref name="current"/> (1.2.3, or 1.2.3-beta.1).</summary>
    public static bool IsNewer(string latest, string current)
    {
        static (Version number, bool pre) Parse(string text)
        {
            var dash = text.IndexOf('-');
            return (Version.TryParse(dash < 0 ? text : text[..dash], out var v) ? v : new Version(0, 0), dash >= 0);
        }

        var (l, lPre) = Parse(latest.TrimStart('v', 'V'));
        var (c, cPre) = Parse(current.TrimStart('v', 'V'));
        return l != c ? l > c : cPre && !lPre; // the final 1.2.3 comes after 1.2.3-beta
    }

    /// <summary>A read of a download that gives up when nothing has come for a minute: the client's own limit ends with the answer's headers.</summary>
    internal static async Task<int> ReadAsync(Stream source, Memory<byte> buffer, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromMinutes(1));
        try
        {
            return await source.ReadAsync(buffer, limit.Token);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new HttpRequestException("the download stopped: nothing has come for a minute");
        }
    }

    /// <summary>
    /// Checks the release's signature, downloads its exe next to <paramref name="exePath"/>, checks that it is the file
    /// that was signed, and starts it once to see that it runs. Returns the path of the checked file; nothing has been replaced yet.
    /// </summary>
    public static async Task<string> DownloadAsync(UpdateInfo info, string exePath, CancellationToken ct)
    {
        var file = exePath + ".new-" + Guid.NewGuid().ToString("N")[..8];
        try
        {
            using var client = Client();
            client.Timeout = TimeSpan.FromMinutes(10);

            // Before anything of the exe is downloaded.
            var signature = await SmallAsync(client, info.SignatureUrl, ct);
            var expected = UpdateVerifier.Verify(await SmallAsync(client, info.ManifestUrl, ct), signature == null ? null : System.Text.Encoding.ASCII.GetString(signature),
                TrustedKeys, info.Version, AppInfo.Version, ExeAsset);
            if (expected.Size > MaxBytes) throw new InvalidDataException("the download is implausibly large");

            using (var response = await client.GetAsync(Checked(info.ExeUrl), HttpCompletionOption.ResponseHeadersRead, ct))
            {
                if (!response.IsSuccessStatusCode) throw new HttpRequestException($"the download answered {(int)response.StatusCode} {response.ReasonPhrase}");
                if (response.Content.Headers.ContentLength is { } length && length != expected.Size) throw new InvalidDataException($"the exe does not match the release's signed description ({length} bytes instead of {expected.Size})");
                await using var target = new FileStream(file, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 16, true);
                await using var source = await response.Content.ReadAsStreamAsync(ct);
                var buffer = new byte[1 << 16];
                long total = 0;
                int n;
                while ((n = await ReadAsync(source, buffer, ct)) > 0)
                {
                    if ((total += n) > expected.Size) throw new InvalidDataException($"the exe does not match the release's signed description (more than its {expected.Size} bytes)");
                    await target.WriteAsync(buffer.AsMemory(0, n), ct);
                }
            }

            string actual;
            await using (var stream = File.OpenRead(file)) actual = Convert.ToHexString(await SHA256.HashDataAsync(stream, ct));
            if (!actual.Equals(expected.Sha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException($"the downloaded exe does not match the release's signed SHA-256 (expected {expected.Sha256.ToLowerInvariant()[..12]}..., got {actual.ToLowerInvariant()[..12]}...)");

            var reported = await ReportedVersionAsync(file, ct);
            if (reported == null) throw new InvalidDataException("the downloaded exe does not start on this PC");
            return file;
        }
        catch
        {
            await DeleteWhenFreeAsync(file);
            throw;
        }
    }

    /// <summary>A small file of the release (the manifest, its signature); null when the release has none.</summary>
    private static async Task<byte[]?> SmallAsync(HttpClient client, string? url, CancellationToken ct)
    {
        if (url == null) return null;
        using var response = await client.GetAsync(Checked(url), HttpCompletionOption.ResponseHeadersRead, ct);
        if (!response.IsSuccessStatusCode) throw new HttpRequestException($"{Path.GetFileName(url)} of the release answered {(int)response.StatusCode} {response.ReasonPhrase}");
        await using var source = await response.Content.ReadAsStreamAsync(ct);
        var buffer = new byte[64 * 1024];
        var total = 0;
        int n;
        while (total < buffer.Length && (n = await ReadAsync(source, buffer.AsMemory(total), ct)) > 0) total += n;
        return total < buffer.Length ? buffer[..total] : throw new InvalidDataException($"{Path.GetFileName(url)} of the release is implausibly large");
    }

    /// <summary>
    /// Downloads, checks and installs a release in the place of <paramref name="exePath"/>. On failure nothing of
    /// the download stays behind, and the exception says whether the exe on disk was touched.
    /// </summary>
    /// <param name="mayReplace">Asked when the new exe has been downloaded and checked, right before it takes its place.</param>
    /// <returns>False when <paramref name="mayReplace"/> said no: nothing was changed.</returns>
    public static async Task<bool> InstallAsync(UpdateInfo info, string exePath, CancellationToken ct, Func<bool>? mayReplace = null)
    {
        string file;
        try
        {
            file = await DownloadAsync(info, exePath, ct);
        }
        catch (Exception ex) when (ex is HttpRequestException or InvalidDataException or IOException or UnauthorizedAccessException or OperationCanceledException)
        {
            throw new UpdateFailedException(ex is OperationCanceledException ? "it was cancelled, or the download did not answer in time" : ex.GetBaseException().Message, changed: false);
        }

        try
        {
            if (mayReplace?.Invoke() == false) return false;
            Replace(file, exePath, ct);
            return true;
        }
        catch (OperationCanceledException)
        {
            throw new UpdateFailedException("it was cancelled", changed: false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new UpdateFailedException($"{exePath} could not be replaced ({ex.Message})", changed: false);
        }
        finally
        {
            await DeleteWhenFreeAsync(file); // gone already when it is the exe now
        }
    }

    /// <summary>What <c>&lt;exe&gt; version</c> prints, or null when the file does not run as agentprobe.</summary>
    public static async Task<string?> ReportedVersionAsync(string exe, CancellationToken ct)
    {
        Process? p = null;
        try
        {
            p = Process.Start(new ProcessStartInfo(exe, "version") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true });
            if (p == null) return null;
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(15000);
            var text = await p.StandardOutput.ReadToEndAsync(limit.Token);
            await p.WaitForExitAsync(limit.Token);
            text = text.Trim();
            return p.ExitCode == 0 && VersionPattern().IsMatch(text) ? text : null;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or OperationCanceledException or IOException)
        {
            // Whatever that file is, it was started only to ask its version: do not leave it running.
            try
            {
                if (p is { HasExited: false }) p.Kill(entireProcessTree: true);
            }
            catch (Exception kill) when (kill is InvalidOperationException or System.ComponentModel.Win32Exception or AggregateException)
            {
                // it ended by itself in the meantime
            }

            ct.ThrowIfCancellationRequested(); // being cancelled is not the same as "does not run"
            return null;
        }
        finally
        {
            p?.Dispose();
        }
    }

    /// <summary>
    /// Puts <paramref name="newExe"/> in the place of <paramref name="exePath"/>. Processes that run from the old
    /// file keep running; it is moved aside under a name that <see cref="CleanupOld"/> removes later.
    /// Between the two moves there is no exe at all, and if this process or the PC ends just then nothing puts it
    /// back. So everything that can take time is done before: the new file is moved once, to a name beside the exe
    /// (from another drive that copies it), which shows that nothing has it open; what is left is two renames.
    /// </summary>
    /// <exception cref="OperationCanceledException">Cancelled while the old exe was still in its place.</exception>
    public static void Replace(string newExe, string exePath, CancellationToken ct = default)
    {
        var ready = exePath + ".new-" + Guid.NewGuid().ToString("N")[..8];
        try
        {
            MoveWhenFree(newExe, ready, 10, ct);
            Swap(ready, exePath, ct);
        }
        finally
        {
            TryDelete(ready);
        }
    }

    private static void Swap(string newExe, string exePath, CancellationToken ct)
    {
        var aside = exePath + ".old-" + DateTime.UtcNow.Ticks.ToString("x");
        MoveWhenFree(exePath, aside, 10, ct);
        try
        {
            MoveWhenFree(newExe, exePath, 1);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Put the working exe back: never leave the PC without one. If even that fails, say exactly where it is.
            try
            {
                MoveWhenFree(aside, exePath, 10);
            }
            catch (Exception back) when (back is IOException or UnauthorizedAccessException)
            {
                throw new UpdateFailedException(
                    $"the new exe could not be put in place ({ex.Message}) and the previous one could not be moved back ({back.Message}). " +
                    $"The previous exe is now {aside}: rename it to {Path.GetFileName(exePath)}", changed: true);
            }

            throw;
        }
    }

    /// <summary>
    /// Moves a file, trying again for some seconds while something else has it open: a virus scanner reads an exe
    /// that was just written or just started, and a move fails for as long as it does.
    /// </summary>
    private static void MoveWhenFree(string from, string to, int seconds, CancellationToken ct = default)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                File.Move(from, to);
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException && sw.Elapsed < TimeSpan.FromSeconds(seconds) && File.Exists(from) && !File.Exists(to))
            {
                Thread.Sleep(200);
            }
        }
    }

    /// <summary>Deletes what earlier updates moved aside or left half-downloaded, as far as nothing runs from it any more.</summary>
    public static void CleanupOld()
    {
        try
        {
            var exe = AppInfo.ExePath;
            var dir = Path.GetDirectoryName(exe);
            if (dir == null) return;
            foreach (var pattern in new[] { ".old-*", ".new-*" })
            {
                foreach (var file in Directory.EnumerateFiles(dir, Path.GetFileName(exe) + pattern))
                {
                    if (file.Equals(exe, StringComparison.OrdinalIgnoreCase)) continue;
                    if (pattern == ".new-*" && IsRecent(file)) continue; // an update, here or in another agentprobe, is about to put it in place
                    TryDelete(file);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // a folder that cannot be listed has nothing of ours to clean
        }
    }

    private static bool IsRecent(string file) =>
        new[] { File.GetCreationTimeUtc(file), File.GetLastWriteTimeUtc(file) }.Any(t => (DateTime.UtcNow - t).Duration() < TimeSpan.FromMinutes(30));

    /// <summary>
    /// For a process that itself still runs from a file an update moved aside and is about to end: has that file
    /// (and any other leftover) deleted a moment after this process is gone, the way `end --remove-exe` removes the exe.
    /// </summary>
    public static void CleanupOldAfterExit()
    {
        try
        {
            var pattern = AppInfo.ExePath + ".old-*";
            Process.Start(new ProcessStartInfo(AppInfo.WindowsProgram("cmd.exe"), $"/d /c ping -n 3 127.0.0.1 >nul & del /f /q \"{pattern}\"") { UseShellExecute = false, CreateNoWindow = true })?.Dispose();
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // the next start of agentprobe removes it
        }
    }

    /// <summary>For a download that is not used: it was started a moment ago to see that it runs, and can be in use for a little longer.</summary>
    private static async Task DeleteWhenFreeAsync(string file)
    {
        for (var i = 0; i < 20 && !TryDelete(file); i++) await Task.Delay(250, CancellationToken.None);
    }

    private static bool TryDelete(string file)
    {
        try
        {
            // An exe that was copied here as read-only keeps that when it is moved aside, and is not deleted with it.
            if (File.Exists(file) && File.GetAttributes(file) is var has && has.HasFlag(FileAttributes.ReadOnly)) File.SetAttributes(file, has & ~FileAttributes.ReadOnly);
            File.Delete(file);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false; // still running from it, or a download in progress: a later start removes it
        }
    }

    [GeneratedRegex(@"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$")]
    private static partial Regex VersionPattern();
}
