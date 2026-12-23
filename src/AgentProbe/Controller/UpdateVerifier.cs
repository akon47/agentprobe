using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AgentProbe.Controller;

/// <summary>What a signed <c>update.json</c> says about a release. The only facts about its exe that are believed.</summary>
internal sealed record UpdateManifest(string App, string Version, string File, long Size, string Sha256);

/// <summary>
/// May the exe of a release be started here? A release carries <c>update.json</c> (app, version, file name, size,
/// SHA-256) and <c>update.json.sig</c>, an ECDSA P-256 / SHA-256 signature of its bytes that the release workflow makes
/// with a private key only it has (a GitHub Actions secret). This exe holds the public keys. A checksum next to the exe
/// only shows that the download is whole: whoever can replace the exe in a release can replace the checksum too, but
/// cannot sign.
/// <para>
/// The order matters: the signature first, and only then is the manifest read; it has to be for this program, for the
/// version the release says it is, and newer than this exe (an old release that was signed once is not offered again
/// under a new number); last, the downloaded file has to be the one it describes.
/// </para>
/// </summary>
internal static class UpdateVerifier
{
    public const string AppId = "akon47.agentprobe";
    public const string ManifestName = "update.json";
    public const string SignatureName = "update.json.sig";

    /// <summary>
    /// The public keys in this exe (signing/update-keys/*.pub). There can be several: a new key is added in a version
    /// that is still signed with the old one, and signs from the next on.
    /// </summary>
    public static IReadOnlyList<byte[]> EmbeddedKeys { get; } = Load();

    /// <exception cref="InvalidDataException">It cannot be trusted; the message says why.</exception>
    public static UpdateManifest Verify(byte[]? manifest, string? signature, IReadOnlyList<byte[]> keys, string releaseVersion, string currentVersion, string expectedFile)
    {
        if (keys.Count == 0) throw new InvalidDataException("this build of agentprobe holds no key to check a release with (it was not built from the released source), so it does not update itself. Download the new version by hand");
        if (manifest is not { Length: > 0 } || string.IsNullOrWhiteSpace(signature))
            throw new InvalidDataException($"the release has no signature ({ManifestName} with {SignatureName}), so it is not installed");
        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(signature.Trim().Trim('\uFEFF'));
        }
        catch (FormatException)
        {
            throw new InvalidDataException("the release's signature is not valid, so it is not installed");
        }

        if (!keys.Any(k => IsSignedBy(manifest, bytes, k)))
            throw new InvalidDataException("the release is not signed with agentprobe's key: somebody else made it or changed it. It is not installed");

        // From here on the manifest is believed.
        var m = Parse(manifest) ?? throw new InvalidDataException($"the release's {ManifestName} cannot be read");
        if (m.App != AppId) throw new InvalidDataException($"the release's {ManifestName} is for another program ({m.App})");
        if (m.Version != releaseVersion) throw new InvalidDataException($"the release says it is {releaseVersion}, but its signed {ManifestName} is for {m.Version}");
        if (!Updater.IsNewer(m.Version, currentVersion)) throw new InvalidDataException($"the signed {ManifestName} is for {m.Version}, which is not newer than {currentVersion}");
        if (m.File != expectedFile) throw new InvalidDataException($"the release's {ManifestName} names another file ({m.File})");
        if (m.Size <= 0 || m.Sha256.Length != 64 || !m.Sha256.All(Uri.IsHexDigit)) throw new InvalidDataException($"the release's {ManifestName} has no usable size or SHA-256");
        return m;
    }

    private static bool IsSignedBy(byte[] data, byte[] signature, byte[] publicKey)
    {
        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(publicKey, out _);
            return key.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (CryptographicException)
        {
            return false; // a key or a signature that cannot be read does not match
        }
    }

    private static UpdateManifest? Parse(byte[] manifest)
    {
        try
        {
            using var doc = JsonDocument.Parse(manifest);
            var r = doc.RootElement;
            return r.ValueKind == JsonValueKind.Object
                   && r.TryGetProperty("app", out var app) && app.GetString() is { } a
                   && r.TryGetProperty("version", out var version) && version.GetString() is { } v
                   && r.TryGetProperty("file", out var file) && file.GetString() is { } f
                   && r.TryGetProperty("size", out var size) && size.TryGetInt64(out var bytes)
                   && r.TryGetProperty("sha256", out var sha) && sha.GetString() is { } hash
                ? new UpdateManifest(a, v, f, bytes, hash)
                : null;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>The Base64 of a public key (SubjectPublicKeyInfo); lines that begin with # or - are comments.</summary>
    public static byte[]? ParseKey(string text)
    {
        var base64 = string.Concat(text.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0 && l[0] is not ('#' or '-')));
        try
        {
            return base64.Length > 0 ? Convert.FromBase64String(base64) : null;
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private static List<byte[]> Load()
    {
        var assembly = Assembly.GetExecutingAssembly();
        var keys = new List<byte[]>();
        foreach (var name in assembly.GetManifestResourceNames().Where(n => n.StartsWith("update-key/", StringComparison.Ordinal)))
        {
            using var stream = assembly.GetManifestResourceStream(name);
            if (stream == null) continue;
            using var reader = new StreamReader(stream, Encoding.UTF8);
            if (ParseKey(reader.ReadToEnd()) is { } key) keys.Add(key);
        }

        return keys;
    }
}
