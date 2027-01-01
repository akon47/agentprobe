using System.Collections.Concurrent;
using System.Net;
using System.Text;

namespace AgentProbe.Controller;

/// <summary>
/// The PDBs Microsoft publishes for its own files, fetched to the developer PC for `stacks --ms-symbols`. Only when
/// asked for: the request names a file of Windows and its build, nothing else.
/// </summary>
internal static class MsSymbols
{
    public const string Server = "https://msdl.microsoft.com/download/symbols";

    private const long MaxBytes = 600L << 20;

    public static string Folder => Path.Combine(AppInfo.StateDir, "symbols");

    /// <summary>The local PDBs for the wanted ones ("ntdll.pdb", GUID and age): a path, or why there is none.</summary>
    public static async Task<Dictionary<(string pdb, string id), (string? path, string? problem, long fetched)>> GetAsync(IEnumerable<(string pdb, string id)> wanted)
    {
        var result = new ConcurrentDictionary<(string, string), (string?, string?, long)>();
        using var client = new HttpClient { Timeout = TimeSpan.FromMinutes(3) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd(AppInfo.Name);
        await Parallel.ForEachAsync(wanted.Distinct(), new ParallelOptions { MaxDegreeOfParallelism = 4 }, async (w, _) => result[w] = await OneAsync(client, w.pdb, w.id));
        return new(result);
    }

    /// <summary>A name that is only a file name, and an id that is only one: both come from the other PC and become a path here.</summary>
    public static bool Sane(string pdb, string id) => pdb.Length is > 4 and < 100 && pdb.EndsWith(".pdb", StringComparison.OrdinalIgnoreCase) && pdb.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_') && !pdb.Contains("..", StringComparison.Ordinal) && id.Length is > 32 and <= 40 && id.All(char.IsAsciiHexDigit);

    private static ReadOnlySpan<byte> Magic => "Microsoft C/C++ MSF "u8;

    /// <summary>Is a kept PDB as long as it says it is? One that was cut short or never reached the disk (power lost right after the download) is fetched again.</summary>
    private static bool Whole(string path)
    {
        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            Span<byte> head = stackalloc byte[44]; // the signature (32 bytes), the size of a block, which map is valid, how many blocks
            return file.ReadAtLeast(head, 44, throwOnEndOfStream: false) == 44 && head.StartsWith(Magic) &&
                   (long)BitConverter.ToUInt32(head[32..]) * BitConverter.ToUInt32(head[40..]) <= file.Length;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return true; // it is there and could not be looked at: loading it will say why
        }
    }

    private static async Task<(string?, string?, long)> OneAsync(HttpClient client, string pdb, string id)
    {
        var path = Path.Combine(Folder, pdb, id, pdb);
        if (File.Exists(path) && Whole(path)) return (path, null, 0);
        var part = $"{path}.{Environment.ProcessId}.part";
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            using var response = await client.GetAsync($"{Server}/{pdb}/{id}/{pdb}", HttpCompletionOption.ResponseHeadersRead);
            if (response.StatusCode == HttpStatusCode.NotFound) return (null, "Microsoft's server has no PDB for that build", 0);
            if (!response.IsSuccessStatusCode) return (null, $"Microsoft's server answered {(int)response.StatusCode}", 0);
            if (response.Content.Headers.ContentLength > MaxBytes) return (null, "its PDB is too large", 0);
            long size = 0;
            await using (var from = await response.Content.ReadAsStreamAsync())
            await using (var to = new FileStream(part, FileMode.Create, FileAccess.Write))
            {
                var buffer = new byte[1 << 17];
                int n;
                while ((n = await Updater.ReadAsync(from, buffer, CancellationToken.None)) > 0)
                {
                    if (size == 0 && !buffer.AsSpan(0, n).StartsWith(Magic)) return (null, "its PDB is in a form Windows' symbol library cannot read", 0);
                    size += n;
                    if (size > MaxBytes) return (null, "its PDB is too large", 0);
                    await to.WriteAsync(buffer.AsMemory(0, n));
                }
            }

            if (size == 0) return (null, "Microsoft's server sent an empty file", 0);
            File.Move(part, path, true);
            return (path, null, size);
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException or UnauthorizedAccessException)
        {
            return (null, $"its PDB could not be fetched ({ex.GetBaseException().Message.TrimEnd('.')})", 0);
        }
        finally
        {
            try
            {
                File.Delete(part);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // a part file stays; the next fetch uses another name
            }
        }
    }
}
