using System.Security.Cryptography;
using AgentProbe.Util;

namespace AgentProbe.Transport;

/// <summary>
/// A long-term P-256 signing key, like an SSH host key. The controller keeps one per user;
/// so does a target (see <see cref="Target.TargetIdentity"/>), so that the developer PC recognizes it again.
/// </summary>
internal sealed class Identity : IDisposable
{
    private Identity(ECDsa key)
    {
        Key = key;
        PublicKey = key.ExportSubjectPublicKeyInfo();
        Fingerprint = FingerprintOf(PublicKey);
    }

    public ECDsa Key { get; }

    public byte[] PublicKey { get; }

    public string Fingerprint { get; }

    public static Identity Create() => new(ECDsa.Create(ECCurve.NamedCurves.nistP256));

    public static Identity FromPrivateKey(byte[] pkcs8)
    {
        var key = ECDsa.Create();
        key.ImportPkcs8PrivateKey(pkcs8, out _);
        return new Identity(key);
    }

    public byte[] ExportPrivateKey() => Key.ExportPkcs8PrivateKey();

    /// <summary>
    /// Loads (or creates) the identity stored at <paramref name="path"/>, protected with DPAPI. A new key is made
    /// only when there is none, or when this account cannot decrypt the stored one: every PC that approved the old
    /// key has to approve the new one again. A file that merely cannot be read right now is an error to report.
    /// </summary>
    /// <param name="replaced">Where a key was put that this account cannot use, when a new one has just taken its place: who approved the old one has to be told. Null otherwise.</param>
    /// <exception cref="IOException">The key file is there and could not be read; it was left as it is.</exception>
    public static Identity LoadOrCreate(string path, out string? replaced)
    {
        replaced = null;
        for (var attempt = 0; ; attempt++)
        {
            if (File.Exists(path))
            {
                byte[] stored;
                try
                {
                    stored = ReadKeyFile(path);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    throw new IOException($"The key file {path} could not be read ({ex.Message.TrimEnd('.')}). It was left as it is: a new key would void every approval given to this one. Try again.", ex);
                }

                try
                {
                    return FromPrivateKey(Dpapi.Unprotect(stored));
                }
                catch (Exception ex) when (ex is CryptographicException or System.ComponentModel.Win32Exception)
                {
                    // Not a key this account can decrypt (copied from another account or PC, or damaged): replace it.
                    replaced = path + ".damaged";
                    File.Move(path, replaced, overwrite: true);
                }
            }

            var id = Create();
            if (StoreNew(path, Dpapi.Protect(id.ExportPrivateKey()))) return id;
            id.Dispose(); // another process has made one in this very moment: that one is the key
            if (attempt == 5) throw new IOException($"The key file {path} could not be written.");
        }
    }

    public static Identity LoadOrCreate(string path) => LoadOrCreate(path, out _);

    /// <summary>Writes a new key file, whole or not at all. False when there is one by now, which is left as it is.</summary>
    public static bool StoreNew(string path, byte[] content)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temp = $"{path}.{Guid.NewGuid():N}";
        try
        {
            File.WriteAllBytes(temp, content);
            File.Move(temp, path);
            return true;
        }
        catch (IOException) when (File.Exists(path))
        {
            return false;
        }
        finally
        {
            File.Delete(temp);
        }
    }

    /// <summary>
    /// The bytes of a key file. One that another program holds for a moment (a virus scanner, a backup) is tried
    /// again for a second before that counts as an error.
    /// </summary>
    public static byte[] ReadKeyFile(string path)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                return File.ReadAllBytes(path);
            }
            catch (IOException) when (attempt < 10 && File.Exists(path))
            {
                Thread.Sleep(100);
            }
        }
    }

    /// <summary>How every P-256 public key starts as it is sent (SubjectPublicKeyInfo, uncompressed point); 64 bytes of X and Y follow.</summary>
    private static ReadOnlySpan<byte> P256KeyStart =>
        [0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04];

    /// <summary>
    /// A peer's long-term public key as it came off the wire. It has to be a P-256 key in its one standard encoding
    /// and nothing more: the import alone ignores bytes after the key, and the same key with something appended has
    /// another fingerprint, so one key could come as any number of "different" PCs.
    /// </summary>
    /// <exception cref="CryptographicException">Not such a key.</exception>
    public static ECDsa ImportPublicKey(ReadOnlySpan<byte> publicKey)
    {
        if (publicKey.Length != P256KeyStart.Length + 64 || !publicKey.StartsWith(P256KeyStart))
            throw new CryptographicException("Not a P-256 public key in its standard encoding.");
        var key = ECDsa.Create();
        try
        {
            key.ImportSubjectPublicKeyInfo(publicKey, out var read);
            if (read != publicKey.Length) throw new CryptographicException("The public key has bytes after its end.");
            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    /// <summary>Short human-comparable fingerprint: first 8 bytes of SHA-256 over the public key, as XXXX-XXXX-XXXX-XXXX.</summary>
    public static string FingerprintOf(ReadOnlySpan<byte> publicKey)
    {
        var hash = SHA256.HashData(publicKey);
        var hex = Convert.ToHexString(hash, 0, 8);
        return $"{hex[..4]}-{hex[4..8]}-{hex[8..12]}-{hex[12..16]}";
    }

    public void Dispose() => Key.Dispose();
}
