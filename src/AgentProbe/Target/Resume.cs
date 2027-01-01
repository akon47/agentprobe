using System.Diagnostics;
using System.Security;
using System.Text;
using System.Text.Json;
using AgentProbe.Transport;
using AgentProbe.Util;
using Microsoft.Win32;

namespace AgentProbe.Target;

/// <summary>
/// Coming back after a reboot without installing a service.
/// Right before rebooting, the target writes a small DPAPI-protected state file and registers a ONE-SHOT autostart:
/// HKCU RunOnce for a normal user, or a logon scheduled task ("highest privileges") when it was running elevated.
/// The resumed instance removes both again, so nothing is left once the session ends.
/// </summary>
internal static class Resume
{
    private const string RunOnceKey = @"Software\Microsoft\Windows\CurrentVersion\RunOnce";
    // Per instance (AGENTPROBE_INSTANCE), so a test instance ending its session cannot remove a real one's entry.
    private static readonly string ValueName = "agentprobe-resume" + AppInfo.Instance;
    private static readonly string TaskName = "agentprobe-resume" + AppInfo.Instance;

    private static string StatePath => Path.Combine(AppInfo.StateDir, "resume.bin");

    /// <param name="autostart">
    /// False when the next instance is started directly (an update, not a reboot): only the state file is written,
    /// and nothing is registered to run at logon.
    /// </param>
    public static string Register(ResumeState state, bool autostart = true)
    {
        var elevated = Environment.IsPrivilegedProcess;
        state.ScheduledTask = elevated && autostart;
        Directory.CreateDirectory(AppInfo.StateDir);
        Save(state);
        if (!autostart) return "state file only";

        var command = $"\"{AppInfo.ExePath}\" share --resume";
        if (elevated && RegisterTask())
            return "one-shot logon task (keeps administrator rights)";

        using var key = Registry.CurrentUser.CreateSubKey(RunOnceKey);
        key.SetValue(ValueName, command);
        return "one-shot RunOnce entry (runs when this user logs on)";
    }

    /// <summary>What was registered, as things are now: what came after that (a pause, more commands) goes along. Whether it could be written.</summary>
    public static bool Update(ResumeState state)
    {
        try
        {
            state.ScheduledTask = Environment.IsPrivilegedProcess && state.Reason.Length == 0;
            Save(state);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }

    /// <summary>Written beside it and moved over it: one that fails halfway leaves the state there was.</summary>
    private static void Save(ResumeState state)
    {
        var bytes = Dpapi.Protect(JsonSerializer.SerializeToUtf8Bytes(state, JsonCtx.Default.ResumeState));
        var fresh = StatePath + ".new";
        File.WriteAllBytes(fresh, bytes);
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                File.Move(fresh, StatePath, overwrite: true);
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException && attempt < 10)
            {
                Thread.Sleep(100); // another program has it open for a moment
            }
            catch
            {
                File.Delete(fresh);
                throw;
            }
        }
    }

    /// <summary>
    /// Loads and consumes the resume state. Returns null when there is none or it has expired, and when it is there
    /// but cannot be read: <paramref name="unreadable"/> then says why, and it is left as it is.
    /// </summary>
    public static ResumeState? Take(out string? unreadable)
    {
        unreadable = null;
        ResumeState? state = null;
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                if (File.Exists(StatePath)) state = JsonSerializer.Deserialize(Dpapi.Unprotect(File.ReadAllBytes(StatePath)), JsonCtx.Default.ResumeState);
                break;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (!File.Exists(StatePath)) break;
                if (attempt == 50)
                {
                    unreadable = ex.Message.TrimEnd('.');
                    return null;
                }

                Thread.Sleep(100); // another program (a virus scanner, a backup) has it open: nobody else brings this session back
            }
            catch (Exception ex) when (ex is JsonException or System.ComponentModel.Win32Exception)
            {
                break; // not one that this account wrote
            }
        }

        Unregister();
        return state != null && state.ExpiresUtc > DateTime.UtcNow ? state : null;
    }

    /// <summary>Removes the state file and any autostart entry. Safe to call when nothing is registered. Returns what could not be removed, or null.</summary>
    public static string? Unregister()
    {
        var left = new List<string>();

        // The entry first, and each on its own: without it nothing starts at the next logon, whatever becomes of the file.
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunOnceKey, writable: true);
            if (key?.GetValue(ValueName) != null) key.DeleteValue(ValueName, false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            left.Add($"the RunOnce entry {ValueName} ({ex.Message.TrimEnd('.')})");
        }

        for (var attempt = 0; ; attempt++)
        {
            try
            {
                if (File.Exists(StatePath)) File.Delete(StatePath);
                break;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (attempt == 10)
                {
                    left.Add($"{StatePath} ({ex.Message.TrimEnd('.')})");
                    break;
                }

                Thread.Sleep(100);
            }
        }

        if (Environment.IsPrivilegedProcess) RunSchtasks($"/Delete /TN \"{TaskName}\" /F");
        return left.Count > 0 ? string.Join(", ", left) : null;
    }

    private static bool RegisterTask()
    {
        var user = SecurityElement.Escape(Environment.UserDomainName + "\\" + Environment.UserName);
        var exe = SecurityElement.Escape(AppInfo.ExePath);
        var xml = $"""
            <?xml version="1.0" encoding="UTF-16"?>
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <RegistrationInfo><Description>agentprobe: resume the debugging session once after a reboot. Removes itself.</Description></RegistrationInfo>
              <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId></LogonTrigger></Triggers>
              <Principals><Principal id="Author"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
              <Settings>
                <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
                <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
                <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
                <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
                <Priority>4</Priority>
              </Settings>
              <Actions Context="Author"><Exec><Command>{exe}</Command><Arguments>share --resume</Arguments></Exec></Actions>
            </Task>
            """;
        var file = Path.Combine(Path.GetTempPath(), $"{AppInfo.Name}-task-{Guid.NewGuid():N}.xml");
        try
        {
            File.WriteAllText(file, xml, Encoding.Unicode);
            return RunSchtasks($"/Create /TN \"{TaskName}\" /XML \"{file}\" /F");
        }
        finally
        {
            File.Delete(file);
        }
    }

    private static bool RunSchtasks(string arguments)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo(AppInfo.WindowsProgram("schtasks.exe"), arguments)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });
            if (p == null) return false;
            p.WaitForExit(15000);
            return p.HasExited && p.ExitCode == 0;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }
}
