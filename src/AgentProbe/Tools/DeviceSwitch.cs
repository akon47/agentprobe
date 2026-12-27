using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using AgentProbe.Target;
using AgentProbe.Util;
using Microsoft.Win32;

namespace AgentProbe.Tools;

/// <summary>
/// `devices off`: what an app does when a device goes away, without anybody at the PC to pull the plug. It is Device
/// Manager's "Disable", made so that it cannot outlive the test: it is never written to the registry (a restart brings
/// the device back), --for ends it by itself, and so does the end of the session.
/// </summary>
internal static unsafe partial class DeviceTools
{
    private sealed class SwitchedOff
    {
        public string Id = "";
        public string Name = "";
        public DateTime SinceUtc;
        public DateTime? Until;
        public Action Undo = () => { };
        public Timer? Timer;
        public bool Done; // switched on again (or gone), so there is nothing left to do
        public string? Outcome; // what was wrong with it then
    }

    private static readonly List<SwitchedOff> Off = [];
    private static readonly List<string> OnAgain = []; // said with the next answer

    /// <summary>A device that --for has switched on again since the last command.</summary>
    public static void Report(TextWriter notes)
    {
        lock (Off)
        {
            foreach (var line in OnAgain) notes.WriteLine($"[{line}]");
            OnAgain.Clear();
        }
    }

    private static int Switch(ToolContext ctx, bool on, string? which, TimeSpan? time)
    {
        var verb = on ? "on" : "off";
        if (string.IsNullOrWhiteSpace(which)) return ctx.Fail($"devices {verb}: which device? Part of its name, or its instance id (`devices --grep ...` lists them).");
        if (on && time != null) return ctx.Fail("devices on: --for belongs to `devices off`.");
        if (time is { } t && (t < TimeSpan.FromSeconds(1) || t > TimeSpan.FromHours(1))) return ctx.Fail("devices off: --for is from 1s to 1h.");
        if (!Environment.IsPrivilegedProcess) return ctx.Fail($"devices {verb}: needs administrator rights on the target (start agentprobe there as administrator). Nothing was changed.");

        var all = Devices(false, out var error);
        if (error != null) return ctx.Fail("devices: " + error);
        var matches = all.Where(d => d.Id.Equals(which, StringComparison.OrdinalIgnoreCase)).ToList();
        if (matches.Count == 0) matches = all.Where(d => d.Name.Equals(which, StringComparison.OrdinalIgnoreCase)).ToList();
        if (matches.Count == 0) matches = all.Where(d => d.Name.Contains(which, StringComparison.OrdinalIgnoreCase) || d.Id.Contains(which, StringComparison.OrdinalIgnoreCase)).ToList();
        if (matches.Count == 0) return ctx.Fail($"devices {verb}: no present device's name or instance id contains '{which}'. Nothing was changed.");
        if (matches.Count > 1)
        {
            ctx.Err.WriteLine($"devices {verb}: {matches.Count} devices match '{which}': give one instance id. Nothing was changed.");
            foreach (var m in matches.Take(12)) ctx.Err.WriteLine($"  {m.Id}  {m.Name} ({m.Class})");
            if (matches.Count > 12) ctx.Err.WriteLine($"  ... and {matches.Count - 12} more");
            return 2;
        }

        var d = matches[0];
        SwitchedOff? ours;
        lock (Off) ours = Off.FirstOrDefault(o => o.Id.Equals(d.Id, StringComparison.OrdinalIgnoreCase));
        if (on)
        {
            // Only what this session switched off: a device somebody disabled on purpose is not ours to enable.
            if (ours == null) return ctx.Fail($"devices on: \"{d.Name}\" was not switched off by this session{(d.Problem == 22 ? ": somebody disabled it, and it stays that way" : "")}. Nothing was changed.");
            var problem = Enable(ours, ctx.Runtime);
            AuditOn(ctx.Runtime, d.Name, problem);
            if (problem != null) return ctx.Fail($"devices on: \"{d.Name}\": {problem}");
            ctx.Out.WriteLine($"on again: {d.Name} (it was off for {Format.Duration(DateTime.UtcNow - ours.SinceUtc)})");
            return 0;
        }

        if (ours != null) return ctx.Fail($"devices off: \"{d.Name}\" is off already, since {Format.Time(ours.SinceUtc)}. `devices on` switches it on.");
        if (d.Problem == 22) return ctx.Fail($"devices off: \"{d.Name}\" is disabled already, not by this session. Nothing was changed.");
        if (WhyNot(d, all, time) is { } refusal) return ctx.Fail($"devices off: {refusal} Nothing was changed.");

        uint node, rc;
        fixed (char* id = d.Id)
            if (CM_Locate_DevNode(out node, id, 0) != 0) return ctx.Fail($"devices off: \"{d.Name}\" has gone away meanwhile.");
        rc = CM_Disable_DevNode(node, 0x4); // CM_DISABLE_UI_NOT_OK; without CM_DISABLE_PERSIST: a restart brings it back
        if (rc != 0)
        {
            return ctx.Fail(rc == 0x17
                ? $"devices off: Windows refused: a program or a driver that uses \"{d.Name}\" would not let go of it (`handles` finds an open file on it). Nothing was changed."
                : $"devices off: Windows refused to disable \"{d.Name}\" (CONFIGRET 0x{rc:X}). Nothing was changed.");
        }

        var entry = new SwitchedOff { Id = d.Id, Name = d.Name, SinceUtc = DateTime.UtcNow, Until = time is { } x ? DateTime.UtcNow + x : null };
        var runtime = ctx.Runtime;
        entry.Undo = () =>
        {
            // Thrown, so that the end of the session says "NOT ... (why)" and not that it was put back.
            if (Enable(entry, runtime) is { } problem) throw new InvalidOperationException(problem);
        };
        lock (Off) Off.Add(entry);
        runtime.AddUndo($"device \"{d.Name}\" (switched off)", entry.Undo);
        runtime.Audit.Write($"device off: {d.Name}{(time is { } w ? $", for {Format.Duration(w)}" : "")}");
        if (time is { } wait)
        {
            entry.Timer = new Timer(_ =>
            {
                lock (Off)
                    if (!Off.Contains(entry)) return; // `devices on` or the end of the session was first
                var problem = Enable(entry, runtime);
                AuditOn(runtime, entry.Name, problem);
                lock (Off) OnAgain.Add(problem == null ? $"device \"{entry.Name}\" is on again since {Format.Time(DateTime.UtcNow)}" : $"device \"{entry.Name}\" could NOT be switched on again: {problem}");
            }, null, wait, Timeout.InfiniteTimeSpan);
        }

        var below = Under(d, all).Count;
        ctx.Out.WriteLine($"off: {d.Name} ({d.Class}){(below > 0 ? $" and the {below} device{(below == 1 ? "" : "s")} below it" : "")}. " +
                          (entry.Until is { } until ? $"On again by itself at {Format.Time(until)}." : "`devices on` with the same name switches it on, and so does the end of the session."));
        return 0;
    }

    /// <summary>The line in the activity log once it is known what became of it.</summary>
    private static void AuditOn(TargetRuntime runtime, string name, string? problem)
        => runtime.Audit.Write(problem == null ? $"device on: {name}" : $"device NOT on again as it was: {name}: {problem}");

    /// <summary>
    /// Switches a device on again, once: by the timer, by `devices on` or at the end of the session, whichever comes
    /// first; one that comes while another is at it waits and gets the same answer. When Windows refuses, the device
    /// is still off: it stays on the list, so that `devices on` and the end of the session try again.
    /// </summary>
    /// <returns>Null when the device works again, else what is wrong.</returns>
    private static string? Enable(SwitchedOff entry, TargetRuntime runtime)
    {
        lock (entry)
        {
            if (entry.Done)
            {
                // It was switched on, but had not started then: asked again later, what counts is how it is now.
                fixed (char* id = entry.Id)
                    if (entry.Outcome != null && CM_Locate_DevNode(out var again, id, 0) == 0) entry.Outcome = Started(again);
                return entry.Outcome;
            }

            entry.Timer?.Dispose();
            uint node, rc = 0;
            bool gone;
            fixed (char* id = entry.Id) gone = CM_Locate_DevNode(out node, id, 0) != 0;
            if (!gone) rc = CM_Enable_DevNode(node, 0);
            if (rc != 0) return $"it is still OFF: Windows refused to enable it (CONFIGRET 0x{rc:X}). `devices on` tries again; Device Manager or a restart of the PC brings it back too";

            entry.Outcome = gone ? "it is not there any more (unplugged meanwhile?)" : Started(node);
            entry.Done = true;
            lock (Off) Off.Remove(entry);
            runtime.RemoveUndo(entry.Undo);
            return entry.Outcome;
        }
    }

    /// <summary>Waits until an enabled device's driver has started; null when it has, else what is wrong.</summary>
    private static string? Started(uint node)
    {
        for (var i = 0; i < 50; i++) // its driver starts in the background
        {
            if (CM_Get_DevNode_Status(out var status, out var problem, node, 0) == 0)
            {
                if ((status & 0x8) != 0) return null; // DN_STARTED
                if ((status & 0x400) != 0 && problem is not (0 or 22) && i > 10) return $"it is enabled, but does not work: {ProblemText(problem)}";
            }

            Thread.Sleep(100);
        }

        return "it is enabled, but had not started after 5s";
    }

    /// <summary>Devices whose loss would end the session, the PC, or the way the person there can do anything about it.</summary>
    private static string? WhyNot(Device d, List<Device> all, TimeSpan? time)
    {
        if ((d.Status & 0x2000) == 0) return $"Windows says that \"{d.Name}\" cannot be disabled (it needs it to run)."; // DN_DISABLEABLE
        // Windows itself would let go of an interrupt controller or a disk's volume.
        if (d.Class.ToLowerInvariant() is "system" or "computer" or "processor" or "firmware") return $"\"{d.Name}\" is a part of the PC itself (class {d.Class}), not a device somebody could unplug.";
        var tree = Under(d, all).Append(d).ToList();
        var disk = tree.FirstOrDefault(x => x.Class.ToLowerInvariant() is "diskdrive" or "volume" && !FromUsb(x, all));
        if (disk != null) return $"\"{disk.Name}\" ({disk.Class}) belongs to a built-in disk: files could be lost.";

        var sessions = NetTools.OwnRemoteLocalAddresses();
        if (sessions.Count > 0)
        {
            foreach (var n in NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up))
            {
                if (Registry.GetValue($@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Network\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\{n.Id}\Connection", "PnPInstanceId", null) is not string id
                    || !tree.Any(x => x.Id.Equals(id, StringComparison.OrdinalIgnoreCase))) continue;
                var ip = n.GetIPProperties();
                if (ip.UnicastAddresses.Any(u => sessions.Contains(u.Address))) return $"\"{n.Name}\" carries this very session.";

                // Behind a VPN the session's address is the tunnel's; the adapter that carries the tunnel is one with a gateway.
                if (ip.GatewayAddresses.Any(g => !g.Address.Equals(IPAddress.Any) && !g.Address.Equals(IPAddress.IPv6Any))) return $"\"{n.Name}\" may carry this session (it has a gateway). `firewall block` takes the network from one program.";
            }
        }

        // (Of what is below it, only real input devices: a headset with volume buttons has a HIDClass device too.)
        var input = tree.FirstOrDefault(x => x.Class is "Keyboard" or "Mouse" or "Display" || (x == d && x.Class is "HIDClass"));
        if (input != null && (time == null || time > TimeSpan.FromMinutes(1))) return $"the person at the PC may need \"{input.Name}\" ({input.Class}): give a time of at most a minute (--for 10s).";
        return null;
    }

    /// <summary>Everything that goes away with a device: what is below it, down to the last level, whatever bus it is on.</summary>
    private static List<Device> Under(Device d, List<Device> all)
    {
        var children = all.Where(x => x.Present && x.Parent.Length > 0).ToLookup(x => x.Parent, StringComparer.OrdinalIgnoreCase);
        var found = new List<Device>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { d.Id };
        var next = new Queue<string>([d.Id]);
        while (next.TryDequeue(out var id))
        {
            foreach (var child in children[id])
            {
                if (!seen.Add(child.Id)) continue;
                found.Add(child);
                next.Enqueue(child.Id);
            }
        }

        return found;
    }

    private static bool FromUsb(Device d, List<Device> all)
    {
        for (var at = d; at != null; at = all.FirstOrDefault(x => x.Id.Equals(at.Parent, StringComparison.OrdinalIgnoreCase)))
            if (at.Id.StartsWith("USB", StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    /// <summary>Instance ids of all present devices, quickly (no properties): what arrived or went away since the last look.</summary>
    internal static HashSet<string> PresentIds()
    {
        if (CM_Get_Device_ID_List_Size(out var length, null, 0x100) != 0 || length == 0) return [];
        var buffer = new char[length + 1024];
        fixed (char* b = buffer)
            if (CM_Get_Device_ID_List(null, b, (uint)buffer.Length, 0x100) != 0) return [];
        return new string(buffer).Split('\0', StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>A device's name and class by its instance id, also when it has just gone.</summary>
    internal static (string name, string cls) NameOf(string instance)
    {
        uint node;
        fixed (char* id = instance)
            if (CM_Locate_DevNode(out node, id, 0) != 0 && CM_Locate_DevNode(out node, id, 1) != 0) return (instance, "");
        var name = Text(node, General, 14) is { Length: > 0 } friendly ? friendly : Text(node, General, 2);
        return (name.Length > 0 ? name : instance, Text(node, General, 9));
    }

    [LibraryImport("cfgmgr32.dll")]
    private static partial uint CM_Disable_DevNode(uint node, uint flags);

    [LibraryImport("cfgmgr32.dll")]
    private static partial uint CM_Enable_DevNode(uint node, uint flags);
}
