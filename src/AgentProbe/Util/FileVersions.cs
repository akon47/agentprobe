using System.Diagnostics;
using System.Globalization;

namespace AgentProbe.Util;

/// <summary>
/// The version of a file. Its version information holds it twice: as numbers, which Windows, installers and the
/// Details tab go by, and as a text anybody can write anything into ("10.0.19041.1" in a DLL of another build,
/// "1, 0, 0, 1", "2024 R2"). The numbers are the version; the text is said only where it says something else.
/// </summary>
internal static class FileVersions
{
    /// <summary>The version of a file in one word, "" when it carries none. Throws as <see cref="FileVersionInfo.GetVersionInfo"/> does.</summary>
    public static string Of(string path) => Of(FileVersionInfo.GetVersionInfo(path));

    public static string Of(FileVersionInfo vi) => Say(vi.FileVersion, vi.FileMajorPart, vi.FileMinorPart, vi.FileBuildPart, vi.FilePrivatePart).version;

    /// <summary>As <see cref="Of(FileVersionInfo)"/>, and what the text says instead when it says something else.</summary>
    public static string WithText(FileVersionInfo vi) => Said(Say(vi.FileVersion, vi.FileMajorPart, vi.FileMinorPart, vi.FileBuildPart, vi.FilePrivatePart));

    public static string Product(FileVersionInfo vi) => Said(Say(vi.ProductVersion, vi.ProductMajorPart, vi.ProductMinorPart, vi.ProductBuildPart, vi.ProductPrivatePart));

    private static string Said((string version, string? otherText) v) => v.version + (v.otherText != null ? $" (its text says \"{Format.Clip(v.otherText, 40)}\")" : "");

    private static (string version, string? otherText) Say(string? text, params int[] numbers)
    {
        text = text?.Trim() ?? "";
        var word = text.Split(' ')[0];
        if (numbers.All(n => n == 0)) return (word, null); // no numbers, or a file nobody gave any
        var said = string.Join('.', numbers);
        if (text.Length == 0) return (said, null);

        var at = text.AsSpan().TrimStart("vV");
        var parsed = new List<int>();
        while (parsed.Count < 4)
        {
            var digits = 0;
            while (digits < at.Length && char.IsAsciiDigit(at[digits])) digits++;
            if (digits == 0 || !int.TryParse(at[..digits], NumberStyles.None, CultureInfo.InvariantCulture, out var n)) break;
            parsed.Add(n);
            at = at[digits..];
            if (at.Length == 0 || at[0] is not ('.' or ',')) break;
            at = at[1..].TrimStart();
        }

        while (parsed.Count < 4) parsed.Add(0);
        if (!parsed.SequenceEqual(numbers)) return (said, text);
        return (word.Contains(',') ? said : word, null);
    }
}
