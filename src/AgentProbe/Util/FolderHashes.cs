using System.IO.Compression;
using System.Security.Cryptography;

namespace AgentProbe.Util;

/// <summary>
/// The content of every file in a folder as one line each, so that two PCs can tell which files differ without sending
/// them. By content, not by time: a build writes every file anew, and most of them come out the same.
/// </summary>
internal static class FolderHashes
{
    public const string Header = "folder-hashes 1";

    /// <summary>Relative path (with \) to SHA-256. A file that cannot be read is left out: it then counts as different.</summary>
    public static Dictionary<string, string> Of(string folder, CancellationToken ct, List<string>? unread = null)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        Span<byte> mark = stackalloc byte[3];
        var closed = new List<string>();
        foreach (var file in Files(folder, closed))
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan);

                // The target gives a pushed PowerShell script a byte-order mark: the script is still the same one.
                if (Path.GetExtension(file).ToLowerInvariant() is ".ps1" or ".psm1" or ".psd1")
                {
                    if (stream.ReadAtLeast(mark, 3, throwOnEndOfStream: false) < 3 || !mark.SequenceEqual((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF])) stream.Position = 0;
                }

                result[Path.GetRelativePath(folder, file)] = Convert.ToHexString(SHA256.HashData(stream));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // in use by a program, or gone meanwhile
                unread?.Add(Path.GetRelativePath(folder, file));
            }
        }

        unread?.AddRange(closed.Select(d => Path.GetRelativePath(folder, d) + "\\"));
        return result;
    }

    /// <summary>"12 files", or what can be said when a folder in it cannot be read.</summary>
    public static string CountFiles(string folder)
    {
        var closed = new List<string>();
        var count = Files(folder, closed).Count();
        return $"{(closed.Count > 0 ? "at least " : "")}{count} file{(count == 1 ? "" : "s")}" + (closed.Count > 0 ? $"; {closed.Count} folder{(closed.Count == 1 ? "" : "s")} in it could NOT be read: {string.Join(", ", closed.Take(3).Select(d => Path.GetRelativePath(folder, d) + "\\"))}{(closed.Count > 3 ? ", …" : "")}" : "");
    }

    /// <summary>Every file in the folder and the ones below it. A folder below it without access is noted and passed over.</summary>
    private static IEnumerable<string> Files(string folder, List<string> closed)
    {
        var left = new Stack<string>([folder]);
        while (left.TryPop(out var at))
        {
            string[] files, folders;
            try
            {
                (files, folders) = (Directory.GetFiles(at), Directory.GetDirectories(at));
            }
            catch (UnauthorizedAccessException) when (at != folder)
            {
                closed.Add(at);
                continue;
            }

            foreach (var f in files) yield return f;
            foreach (var d in folders) left.Push(d);
        }
    }

    /// <summary>Reads what `stat FOLDER --hashes` printed; null when it is anything else (an older agentprobe, no such folder).</summary>
    public static Dictionary<string, string>? Parse(string text)
    {
        var lines = text.Replace("\r\n", "\n").Split('\n');
        if (lines.Length < 2 || lines[0] != Header) return null;
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines.Skip(1))
        {
            if (line == "end") return result;
            if (line.Length < 66 || line[64] != ' ') return null;
            result[line[65..]] = line[..64];
        }

        return null; // cut short: not to be trusted
    }

    /// <summary>A zip of some of a folder's files, and of its empty folders, as ZipFile.CreateFromDirectory would make it of all.</summary>
    public static void Zip(string folder, IEnumerable<string> files, string destination)
    {
        using var zip = ZipFile.Open(destination, ZipArchiveMode.Create);
        foreach (var f in files) zip.CreateEntryFromFile(Path.Combine(folder, f), f.Replace('\\', '/'), CompressionLevel.Fastest);
        foreach (var d in Directory.EnumerateDirectories(folder, "*", SearchOption.AllDirectories))
            if (!Directory.EnumerateFileSystemEntries(d).Any()) zip.CreateEntry(Path.GetRelativePath(folder, d).Replace('\\', '/') + "/");
    }
}
