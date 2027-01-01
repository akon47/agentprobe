using System.Text.Json;
using AgentProbe.Transport;

namespace AgentProbe.Controller;

/// <summary>
/// A small file of names and values in the state folder that has to outlive this process. One that cannot be read right
/// now is never taken for an empty one: it is not written over, and is read again later. One that is no JSON any more is
/// kept next to the new one. It is replaced as a whole, so a process that ends in the middle leaves the old one.
/// </summary>
internal sealed class StateFile(string name, Action<string> log)
{
    private bool _loaded;
    private bool _said;

    public string Name => name;

    /// <summary>It was damaged when this process read it: what it held is not known any more.</summary>
    public bool Damaged { get; private set; }

    /// <summary>It is there, and could not be read yet.</summary>
    public bool Unread => !_loaded;

    private string FilePath => Path.Combine(AppInfo.StateDir, name);

    /// <summary>Reads it unless that has been done, and hands over each entry.</summary>
    /// <param name="patient">At the start: one that another program holds for a moment is tried again for a second.</param>
    public void Read(Action<string, string> entry, bool patient = false)
    {
        if (_loaded) return;
        string text;
        try
        {
            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    text = File.Exists(FilePath) ? File.ReadAllText(FilePath) : "{}";
                    break;
                }
                catch (IOException) when (patient && attempt < 10)
                {
                    Thread.Sleep(100);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            if (!_said) log($"{name} could not be read, and is tried again later: {ex.Message}");
            _said = true;
            return;
        }

        _loaded = true;
        try
        {
            foreach (var (key, value) in JsonSerializer.Deserialize(text, JsonCtx.Default.DictionaryStringString) ?? [])
                if (value != null) entry(key, value);
        }
        catch (JsonException ex)
        {
            Damaged = true;
            log($"{name} is damaged ({ex.Message}); it is kept as {name}.damaged");
            try
            {
                File.Copy(FilePath, FilePath + ".damaged", true);
            }
            catch (Exception copy) when (copy is IOException or UnauthorizedAccessException)
            {
                log($"{name}.damaged could not be written: {copy.Message}");
            }
        }
    }

    /// <exception cref="IOException">Not saved; the file is as it was.</exception>
    /// <exception cref="UnauthorizedAccessException">Not saved; the file is as it was.</exception>
    public void Save(Dictionary<string, string> entries)
    {
        if (!_loaded) throw new IOException($"{FilePath} cannot be read right now, so it was not written over");
        var temp = FilePath + ".new";
        File.WriteAllText(temp, JsonSerializer.Serialize(entries, JsonCtx.Default.DictionaryStringString));
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                File.Move(temp, FilePath, overwrite: true);
                return;
            }
            catch (IOException) when (attempt < 5)
            {
                Thread.Sleep(50); // held for a moment (a virus scanner, a backup)
            }
        }
    }
}
