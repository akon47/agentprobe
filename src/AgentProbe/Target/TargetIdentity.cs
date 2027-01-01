using System.Security.Cryptography;
using System.Text;
using AgentProbe.Native;
using AgentProbe.Transport;
using AgentProbe.Util;

namespace AgentProbe.Target;

/// <summary>
/// This PC's own key, kept between sessions like an SSH host key, so that the developer PC can tell this PC from
/// another one that says it is the same (a cloned disk image reports the same machine id). The file is one small
/// DPAPI-protected key in the per-user folder; `end --remove-exe`, which leaves nothing behind, deletes it.
/// </summary>
internal static class TargetIdentity
{
    private static string FilePath => Path.Combine(AppInfo.StateDir, "target.key");

    /// <param name="kept">False when the key could not be stored: the next session then has another one, and the developer PC is told so.</param>
    public static Identity Load(out bool kept) => Load(out kept, again: true);

    private static Identity Load(out bool kept, bool again)
    {
        var hardware = Hardware();
        var unusable = false;
        try
        {
            if (File.Exists(FilePath))
            {
                var data = Dpapi.Unprotect(Identity.ReadKeyFile(FilePath));
                if (data.Length > 32 && data.AsSpan(0, 32).SequenceEqual(hardware))
                {
                    kept = true;
                    return Identity.FromPrivateKey(data[32..]);
                }

                // Made on other hardware: this disk was cloned from another PC. Two PCs must not share a key.
                unusable = true;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The file is there and cannot be read right now (another program holds it): the stored key stays as it
            // is, and this session gets a key of its own, which the developer PC is told.
            kept = false;
            return Identity.Create();
        }
        catch (Exception ex) when (ex is CryptographicException or System.ComponentModel.Win32Exception)
        {
            unusable = true; // cannot be decrypted (another account, a damaged file): replaced below
        }

        var id = Identity.Create();
        try
        {
            if (unusable) File.Delete(FilePath); // not otherwise: another process may have stored its key since
            kept = Identity.StoreNew(FilePath, Dpapi.Protect([.. hardware, .. id.ExportPrivateKey()]));
            if (!kept && again) return Load(out kept, again: false); // another process has just made one: that one is the key
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            kept = false;
        }

        return id;
    }

    /// <summary>Is this the stored key? (A session resumed from an older agentprobe brings a key of its own.)</summary>
    public static bool IsKept(Identity identity)
    {
        try
        {
            if (!File.Exists(FilePath)) return false;
            var data = Dpapi.Unprotect(File.ReadAllBytes(FilePath));
            if (data.Length <= 32) return false;
            using var stored = Identity.FromPrivateKey(data[32..]);
            return stored.PublicKey.AsSpan().SequenceEqual(identity.PublicKey);
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }

    public static void Forget()
    {
        try
        {
            File.Delete(FilePath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // best effort
        }
    }

    /// <summary>What a cloned disk does not take along: the firmware's id of the PC (the PC's name where the firmware has none).</summary>
    private static byte[] Hardware()
    {
        var id = "";
        try
        {
            var system = Smbios.Read().FirstOrDefault(s => s.Type == 1);
            if (system is { Data.Length: >= 24 }) id = Convert.ToHexString(system.Data, 8, 16);
        }
        catch (Exception ex) when (ex is ArgumentException or IndexOutOfRangeException)
        {
            // a table that cannot be read is no id
        }

        if (id.Length == 0 || id.All(c => c == '0') || id.All(c => c == 'F')) id = Environment.MachineName;
        return SHA256.HashData(Encoding.UTF8.GetBytes("agentprobe target|" + id));
    }
}
