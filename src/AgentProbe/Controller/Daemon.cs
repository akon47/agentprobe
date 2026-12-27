using System.Collections.Concurrent;
using System.Globalization;
using System.IO.Compression;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using AgentProbe.Transport;
using AgentProbe.Util;

namespace AgentProbe.Controller;

/// <summary>What the daemon remembers about a target, online or not (for `list` and the dashboard).</summary>
internal sealed class TargetRecord
{
    /// <summary>What this record is registered under: the machine id, plus the key fingerprint for a second PC that reports the same id.</summary>
    public string Key { get; set; } = "";

    public string MachineId { get; set; } = "";

    public string Name { get; set; } = "";

    public string Machine { get; set; } = "";

    public string User { get; set; } = "";

    public string Address { get; set; } = "";

    /// <summary>IPv4 addresses the PC says it also has (its other adapters). Shown, never used to pick a target: it is the PC's own claim.</summary>
    public List<string> OtherAddresses { get; set; } = [];

    public string Os { get; set; } = "";

    public string Version { get; set; } = "";

    public bool Admin { get; set; }

    /// <summary>The PC was shared with --read-only.</summary>
    public bool ReadOnly { get; set; }

    public DateTime LastSeenUtc { get; set; }

    public string LastCommand { get; set; } = "";

    public TargetConnection? Connection { get; set; }

    public bool Online => Connection is { Alive: true };

    /// <summary>The session on this PC itself (-t local), not another PC.</summary>
    public bool IsLocal => Key == Target.LocalSession.Name;
}

/// <summary>
/// Background process on the developer PC. Targets dial in to it and stay connected; each short-lived CLI call
/// (<c>agentprobe exec ...</c>) talks to it over a per-user named pipe. Started automatically by the first CLI call.
/// </summary>
internal sealed partial class Daemon
{
    private readonly ConcurrentDictionary<string, TargetRecord> _targets = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly object _logGate = new();
    private Identity _identity = null!;
    private Dictionary<string, string> _labels = new();

    private static string LabelsPath => Path.Combine(AppInfo.StateDir, "labels.json");

    private static string LogPath => Path.Combine(AppInfo.StateDir, "daemon.log");

    public string DashboardToken { get; private set; } = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(12));

    public int DashboardPort { get; private set; }

    private long _dashboardSeenTicks;
    private int _pipeRequests; // agentprobe commands being served right now

    /// <summary>Called for every request an open dashboard page makes (it polls every few seconds).</summary>
    public void DashboardSeen() => Interlocked.Exchange(ref _dashboardSeenTicks, DateTime.UtcNow.Ticks);

    public IEnumerable<TargetRecord> Records => _targets.Values;

    public static async Task<int> RunAsync(string[] args)
    {
        // Started by a background process that has just updated the exe and is about to leave: wait for it to go.
        var after = ArgParser.Parse(args).GetInt("after", 0);
        if (after > 0) WaitForExit(after, 20000);

        using var single = new Mutex(true, $"Local\\{AppInfo.PipeName}-daemon", out var created);
        if (!created) return 0; // already running

        var d = new Daemon();
        try
        {
            await d.ServeAsync();
            return 0;
        }
        catch (Exception ex)
        {
            d.Log("fatal: " + ex);
            Console.Error.WriteLine(ex.Message);
            return 1;
        }
    }

    private async Task ServeAsync()
    {
        Directory.CreateDirectory(AppInfo.StateDir);
        _identity = Identity.LoadOrCreate(Path.Combine(AppInfo.StateDir, "controller.key"));
        LoadLabels();
        LoadKnownKeys();
        LoadNames();
        Updater.CleanupOld();
        TakeOverFromUpdate();

        var listener = new TcpListener(IPAddress.Any, AppInfo.Port);
        listener.Start();
        Log($"daemon {AppInfo.Version} listening on {AppInfo.Port}, key {_identity.Fingerprint}");

        var dashboard = new Dashboard(this);
        DashboardPort = dashboard.Start(_stop.Token);
        _ = Task.Run(WatchForUpdatesAsync);

        var tasks = new[]
        {
            Task.Run(() => AcceptTargetsAsync(listener)),
            Task.Run(() => Discovery.RespondAsync(_identity.Fingerprint, AppInfo.Port, _stop.Token)),
            Task.Run(AcceptPipesAsync),
        };
        var ended = await Task.WhenAny(tasks);
        if (ended.IsFaulted) Log("daemon stopping: " + ended.Exception!.GetBaseException());
        _stop.Cancel();
        listener.Stop();
        if (ended.IsFaulted) throw ended.Exception!.GetBaseException();
    }

    public void Log(string message)
    {
        lock (_logGate)
        {
            try
            {
                var info = new FileInfo(LogPath);
                if (info.Exists && info.Length > 2 * 1024 * 1024) File.Delete(LogPath);
                File.AppendAllText(LogPath, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {message}{Environment.NewLine}");
            }
            catch (IOException)
            {
                // logging must never take the daemon down
            }
        }
    }

    // ---------------------------------------------------------------- targets

    private async Task AcceptTargetsAsync(TcpListener listener)
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient tcp;
            try
            {
                tcp = await listener.AcceptTcpClientAsync(_stop.Token);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            _ = Task.Run(() => ServeTargetAsync(tcp));
        }
    }

    private async Task ServeTargetAsync(TcpClient tcp)
    {
        var remote = (tcp.Client.RemoteEndPoint as IPEndPoint)?.Address ?? IPAddress.None;
        try
        {
            tcp.NoDelay = true;
            tcp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
            SecureChannel channel;
            Dictionary<string, string> hello;
            using (var cts = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token))
            {
                cts.CancelAfter(15000);
                channel = await SecureChannel.RespondAsync(tcp.GetStream(), _identity, cts.Token);
                var first = await channel.ReceiveAsync(cts.Token);
                if (first?.Message is not { Type: "hello", Info: { } info }) throw new InvalidDataException("expected hello");

                // A target describes itself; treat that as untrusted text: known keys only, bounded length, no control characters.
                hello = new Dictionary<string, string>();
                foreach (var key in new[] { "name", "label", "user", "admin", "ro", "os", "arch", "ver", "machine", "kept", "started", "utc", "resumed", "addrs" })
                {
                    if (!info.TryGetValue(key, out var value) || value == null) continue;
                    var clean = new string(value.Where(ch => !char.IsControl(ch)).Take(120).ToArray()).Trim();
                    if (clean.Length > 0) hello[key] = clean;
                }

                // The two names are what -t takes, and a file that several PCs send back is saved as <name>-<file>:
                // they hold only what a name given here may hold. A PC that calls itself "..\..\Startup\a" would
                // otherwise choose where that file lands on this PC.
                if (hello.TryGetValue("label", out var label) && (label = TargetName(label)).Length > 0) hello["label"] = label;
                else hello.Remove("label");
                hello["name"] = TargetName(hello.GetValueOrDefault("name", "")) is { Length: > 0 } machine ? machine : "PC";
            }

            await using (channel)
            {
                // This PC's own key: the session on this PC. The key is this user's and the connection comes from this
                // PC; the same key from anywhere else is somebody who has a copy of it.
                var isLocal = channel.PeerPublicKey.AsSpan().SequenceEqual(_identity.PublicKey);
                if (isLocal && !IPAddress.IsLoopback(remote)) throw new AuthenticationFailedException("this PC's own key, from another address");
                if (!isLocal && hello.GetValueOrDefault("machine") == Target.LocalSession.Name) throw new InvalidDataException("a PC that calls itself the session on this PC");
                var conn = new TargetConnection(channel, remote, hello) { IsLocal = isLocal };
                var record = Register(conn);
                Log($"target connected: {record.Name} ({conn.Machine}, {remote}) key {conn.Fingerprint}");

                // A PC that loses power or its network sends no goodbye. It does send a heartbeat every 5 s, so a
                // long silence means the link is dead: drop it, and commands waiting on it are told at once.
                using var watchdogStop = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
                var watchdog = Task.Run(async () =>
                {
                    try
                    {
                        while (conn.Alive)
                        {
                            await Task.Delay(5000, watchdogStop.Token);
                            if (DateTime.UtcNow - conn.LastFrameUtc > TimeSpan.FromSeconds(25))
                            {
                                Log($"target {record.Name} went silent; dropping the connection");
                                conn.Abort();
                                return;
                            }
                        }
                    }
                    catch (OperationCanceledException)
                    {
                        // connection ended normally
                    }
                });

                try
                {
                    await conn.PumpAsync(_stop.Token);
                }
                finally
                {
                    conn.Abort();
                    watchdogStop.Cancel();
                    record.LastSeenUtc = DateTime.UtcNow;
                    record.LastCommand = conn.LastCommand.Length > 0 ? conn.LastCommand : record.LastCommand;
                    lock (_targets)
                    {
                        if (record.IsLocal && record.Connection == conn) _targets.TryRemove(record.Key, out _); // over, not a PC that is away
                    }

                    Log($"target disconnected: {record.Name}");
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Unauthenticated peers can send anything; none of it may stop the daemon.
            Log($"connection from {remote} dropped: {ex.GetType().Name}: {ex.Message}");
        }
        finally
        {
            tcp.Dispose();
        }
    }

    private TargetRecord Register(TargetConnection conn)
    {
        var machineId = conn.MachineId;
        lock (_targets)
        {
            if (conn.IsLocal)
            {
                conn.RecordKey = conn.DisplayName = Target.LocalSession.Name;
                var here = _targets.GetOrAdd(conn.RecordKey, k => new TargetRecord { Key = k, MachineId = k, Name = k });
                if (here.Connection is { Alive: true } stale && stale != conn) stale.Abort();
                Fill(here, conn);
                return here;
            }

            // Normally one record per machine id. If a live connection with a DIFFERENT key already holds that id,
            // this is another PC reporting the same id (cloned disk image): give it its own record instead of
            // letting it take the first one's place.
            // A PC that comes back with the key it had before (after a reboot, or after restarting for an update)
            // keeps the record it had, whichever of the clones reconnects first.
            // A PC keeps its key between sessions, so the key and not the id it reports says which PC it is: another
            // key than the one this id had is another PC until somebody here says otherwise, and neither the name
            // nor the commands meant for the first one go to it unseen.
            var key = machineId;
            var own = machineId + ":" + conn.Fingerprint;
            if (_targets.Values.FirstOrDefault(r => r.MachineId == machineId && r.Connection?.Fingerprint == conn.Fingerprint) is { } mine)
            {
                // The same key twice at the same time, from two sessions: a clone that took the key along.
                key = mine.Connection is { Alive: true } twin && DateTime.UtcNow - twin.LastFrameUtc < TimeSpan.FromSeconds(15)
                      && twin.Info.GetValueOrDefault("started") != conn.Info.GetValueOrDefault("started")
                    ? own + ":" + conn.Info.GetValueOrDefault("started") : mine.Key;
            }
            else if (_knownKeys.TryGetValue(machineId, out var known) && known != conn.Fingerprint)
            {
                key = own;
                if (!_knownKeys.ContainsKey(own)) conn.KeyNote = ("", ""); // its text needs the name it gets, below
            }
            else if (_targets.TryGetValue(machineId, out var holder) && holder.Connection is { Alive: true } current
                     && current.Fingerprint != conn.Fingerprint && DateTime.UtcNow - current.LastFrameUtc < TimeSpan.FromSeconds(15))
            {
                key = own;
            }

            if (conn.Info.GetValueOrDefault("kept") == "1" && _knownKeys.GetValueOrDefault(key) != conn.Fingerprint)
            {
                _knownKeys[key] = conn.Fingerprint;
                SaveKnownKeys();
            }

            conn.RecordKey = key;
            var targetLabel = conn.Info.GetValueOrDefault("label");
            conn.Label = _labels.GetValueOrDefault(key) ?? (string.IsNullOrEmpty(targetLabel) ? null : targetLabel);

            // Addressable name: label, else machine name; made unique against other PCs.
            var name = UniqueName(conn.Label ?? conn.Machine, key);
            conn.DisplayName = name;
            Remember(key, name, conn.Label ?? conn.Machine);
            if (conn.KeyNote != null)
            {
                var before = _labels.GetValueOrDefault(machineId) ?? _targets.GetValueOrDefault(machineId)?.Name ?? _names.GetValueOrDefault(machineId) ?? conn.Machine;
                conn.KeyNote = (
                    $"[{name} ({conn.Machine}) reports the machine id of {before}, a PC known here, but has another key: a different PC (a cloned disk image), or the same one after its agentprobe key was deleted. It is NOT treated as {before}. If the person there confirms that it is the same PC: agentprobe -t {name} name {(before == name ? "<name>" : before)}]",
                    $"[{name}({conn.Machine})은(는) 이미 아는 PC인 {before}와(과) 같은 컴퓨터 ID를 알려 왔지만 키가 다릅니다. 다른 PC(복제한 디스크 이미지)이거나, 같은 PC에서 agentprobe 키가 지워진 경우입니다. {before}(으)로 취급하지 않습니다. 그 PC 앞의 사용자가 같은 PC라고 확인하면: agentprobe -t {name} name {(before == name ? "<이름>" : before)}]");
                Log($"{name}: machine id {machineId} with another key ({conn.Fingerprint}, known: {_knownKeys.GetValueOrDefault(machineId)})");
            }

            var record = _targets.GetOrAdd(key, _ => new TargetRecord { Key = key, MachineId = machineId });

            // The same PC connecting again means its previous link is stale (it may not know yet): retire it now.
            if (record.Connection is { Alive: true } previous && previous != conn) previous.Abort();

            record.Name = name;
            Fill(record, conn);
            return record;
        }
    }

    private static void Fill(TargetRecord record, TargetConnection conn)
    {
        record.Machine = conn.Machine;
        record.User = conn.Info.GetValueOrDefault("user", "?");
        record.Address = conn.IsLocal ? "this PC" : conn.Address.ToString();
        record.OtherAddresses = conn.IsLocal ? [] : OtherAddressesOf(conn, record.Address);
        record.Os = conn.Info.GetValueOrDefault("os", "?");
        record.Version = conn.Info.GetValueOrDefault("ver", "?");
        record.Admin = conn.IsAdmin;
        record.ReadOnly = conn.Info.GetValueOrDefault("ro") == "1";
        record.LastSeenUtc = DateTime.UtcNow;
        record.Connection = conn;
    }

    private readonly SemaphoreSlim _localGate = new(1, 1);

    private TargetConnection? LocalConnection => _targets.GetValueOrDefault(Target.LocalSession.Name) is { Online: true, Connection.Ending: false } r ? r.Connection : null;

    /// <summary>
    /// For a command with -t local: the session on this PC is there when this returns null, started if need be (and
    /// said). Otherwise the exit code; why has been said then.
    /// </summary>
    private async Task<int?> EnsureLocalAsync(PipeMsg req, bool ko, Func<string, Task> err, CancellationToken ct)
    {
        string L(string english, string korean) => ko ? korean : english;
        if (req.Op == "run" && Target.LocalSession.Refusal(req.Tool, req.Args ?? []) is { } refused)
        {
            await err(refused);
            return 2;
        }

        if (req.Op == "push" && LocalPushRefusal(req) is { } noPush)
        {
            await err(noPush);
            return 2;
        }

        if (LocalConnection != null) return null;
        async Task<int> NoneAsync()
        {
            await err(L($"{req.Tool}: no session is running on this PC, so there is nothing to show or end. A command that needs one starts it: agentprobe -t local start --exe <path>",
                $"{req.Tool}: 이 PC에서 실행 중인 세션이 없어 보여 주거나 끝낼 것이 없습니다. 세션이 필요한 명령이 자동으로 시작합니다: agentprobe -t local start --exe <경로>"));
            return 3;
        }

        await _localGate.WaitAsync(ct); // two commands at once start one session
        try
        {
            // One that is there may be about to connect again, or about to end: then the next one is started.
            var started = false;
            for (var until = DateTime.UtcNow.AddSeconds(30); LocalConnection == null; await Task.Delay(50, ct))
            {
                if (!started && !Target.LocalSession.Exists())
                {
                    if (req.Op == "run" && Target.LocalSession.NeedsOneRunning(req.Tool)) return await NoneAsync();
                    if (Target.LocalSession.Start() is { } why)
                    {
                        await err(L($"Could not start a session on this PC: {why} Nothing was run.", $"이 PC에서 세션을 시작하지 못했습니다: {why} 아무것도 실행하지 않았습니다."));
                        return 3;
                    }

                    started = true;
                    until = DateTime.UtcNow.AddSeconds(30);
                }

                if (DateTime.UtcNow < until) continue;
                await err(L("The session on this PC did not connect within 30 s. Nothing was run. Look at its window in the taskbar, or close it and try again.",
                    "이 PC의 세션이 30초 안에 연결되지 않았습니다. 아무것도 실행하지 않았습니다. 작업 표시줄의 agentprobe 창을 확인하거나, 닫고 다시 시도하세요."));
                return 3;
            }

            if (started)
            {
                Log("session on this PC started");
                await err(L("[started a session on this PC (its window is in the taskbar). `agentprobe -t local end` ends it: what it started is stopped, what it changed is put back]",
                    "[이 PC에서 세션을 시작했습니다 (창은 작업 표시줄에 있습니다). `agentprobe -t local end`로 끝내면 시작한 프로그램은 멈추고 바꾼 설정은 되돌립니다]"));
            }

            return null;
        }
        finally
        {
            _localGate.Release();
        }
    }

    /// <summary>Its workspace is no place to look for a file that is on this PC already, and is deleted at the end.</summary>
    private static string? LocalPushRefusal(PipeMsg req)
    {
        var to = Environment.ExpandEnvironmentVariables(req.RemotePath ?? "");
        if (!Path.IsPathFullyQualified(to))
            return "push: with -t local the files are on this PC already: use them where they are (agentprobe -t local start --exe <path>). To copy them somewhere, give a full path to copy to. Nothing was copied.";
        return string.Equals(Path.GetFullPath(to).TrimEnd('\\'), Path.GetFullPath(req.LocalPath!).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)
            ? $"push: {req.LocalPath} would be copied onto itself. Nothing was copied." : null;
    }

    /// <summary>`end` for the session on this PC answers once it is gone, so that the next command cannot meet it while it closes.</summary>
    private async Task<int> RunLocalEndAsync(TargetConnection t, PipeMsg req, RunSink sink, CancellationToken ct)
    {
        var code = -1;
        t.Ending = true;
        try
        {
            code = await RunOneAsync(t, req, sink, ct);
            for (var until = DateTime.UtcNow.AddSeconds(15); code == 0 && Target.LocalSession.Exists() && DateTime.UtcNow < until;) await Task.Delay(50, ct);
        }
        finally
        {
            // Paused, or refused: it goes on. Cancelled: it may be ending all the same, which shows in a moment.
            if (code != 0 && !ct.IsCancellationRequested) t.Ending = false;
            else if (code != 0) _ = Task.Delay(3000).ContinueWith(_ => t.Ending = false);
        }

        return code;
    }

    /// <summary>`stop`: the session on this PC would be left without this process, so it ends first, and what became of it is said.</summary>
    private async Task EndLocalAsync(bool ko, Func<string, Task> output)
    {
        if (!Target.LocalSession.Exists()) return;
        var said = new StringBuilder();
        if (LocalConnection is { } conn)
        {
            Task Add(string s)
            {
                lock (said) said.Append(s);
                return Task.CompletedTask;
            }

            using var limit = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
            limit.CancelAfter(TimeSpan.FromSeconds(30));
            try
            {
                await RunOneAsync(conn, new PipeMsg { Op = "run", Tool = "end", Args = [] }, new RunSink(Add, Add, _ => Task.CompletedTask, _ => Task.CompletedTask), limit.Token);
            }
            catch (OperationCanceledException)
            {
                // said below
            }
        }
        else
        {
            for (var until = DateTime.UtcNow.AddSeconds(8); Target.LocalSession.Exists() && DateTime.UtcNow < until;) await Task.Delay(50); // ending already
        }

        var still = Target.LocalSession.Exists();
        await output((ko ? "이 PC의 세션: " : "session on this PC: ") + (still
            ? (ko ? "아직 실행 중입니다. 작업 표시줄의 그 창을 닫아 끝내세요. " : "still running: close its window in the taskbar to end it. ") : "") + said.ToString().Trim().Replace("session ended: ", "ended: ", StringComparison.Ordinal) + "\n");
    }

    private void LoadLabels()
    {
        try
        {
            if (File.Exists(LabelsPath))
                _labels = JsonSerializer.Deserialize(File.ReadAllText(LabelsPath), JsonCtx.Default.DictionaryStringString) ?? new();
        }
        catch (Exception ex) when (ex is IOException or JsonException)
        {
            _labels = new();
        }
    }

    // The key each PC had (by record key), only for PCs that keep theirs between sessions (0.11 and later).
    private Dictionary<string, string> _knownKeys = new();

    private static string KnownKeysPath => Path.Combine(AppInfo.StateDir, "known-targets.json");

    private void LoadKnownKeys()
    {
        try
        {
            if (File.Exists(KnownKeysPath))
                _knownKeys = JsonSerializer.Deserialize(File.ReadAllText(KnownKeysPath), JsonCtx.Default.DictionaryStringString) ?? new();
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            _knownKeys = new();
            Log("the known target keys could not be read: " + ex.Message);
        }
    }

    private void SaveKnownKeys()
    {
        try
        {
            File.WriteAllText(KnownKeysPath, JsonSerializer.Serialize(_knownKeys, JsonCtx.Default.DictionaryStringString));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log("the known target keys could not be saved: " + ex.Message);
        }
    }

    // The name each PC had here (by record key), kept across a restart of this process. Two PCs that share a machine
    // name are LAB-PC01 and LAB-PC01-2: after an update of this PC's agentprobe they must not swap those names by
    // the order in which they happen to come back, or -t LAB-PC01-2 would reach the other PC.
    private Dictionary<string, string> _names = new();
    private readonly Dictionary<string, string> _nameBases = new(); // what each was made from (LAB-PC01 of LAB-PC01-2): a PC that calls itself something else now gets a new one

    private static string NamesPath => Path.Combine(AppInfo.StateDir, "target-names.json");

    private void LoadNames()
    {
        try
        {
            if (!File.Exists(NamesPath)) return;
            foreach (var (key, value) in JsonSerializer.Deserialize(File.ReadAllText(NamesPath), JsonCtx.Default.DictionaryStringString) ?? new())
            {
                var parts = value.Split('|'); // a name cannot hold one
                _names[key] = parts[0];
                _nameBases[key] = parts[^1];
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            _names = new();
            Log("the target names could not be read: " + ex.Message);
        }
    }

    private void Remember(string key, string name, string madeFrom)
    {
        if (_names.GetValueOrDefault(key) == name && _nameBases.GetValueOrDefault(key) == madeFrom) return;
        _names[key] = name;
        _nameBases[key] = madeFrom;
        SaveNames();
    }

    private void SaveNames()
    {
        try
        {
            var both = _names.ToDictionary(n => n.Key, n => n.Value + "|" + _nameBases.GetValueOrDefault(n.Key, n.Value));
            File.WriteAllText(NamesPath, JsonSerializer.Serialize(both, JsonCtx.Default.DictionaryStringString));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log("the target names could not be saved: " + ex.Message);
        }
    }

    /// <summary>Is the name one that another PC has here (given by a person, or its own), which is not connected now?</summary>
    private bool NamedElsewhere(string name, string key) =>
        _labels.Concat(_names).Any(l => l.Key != key && _knownKeys.ContainsKey(l.Key) && l.Value.Equals(name, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// What a PC's name may hold, from what it or a person gave: nothing a file name cannot hold, no spaces or
    /// commas, nothing -t reads as something else ("all", "local", a wildcard, an address). "" when nothing is left.
    /// </summary>
    internal static string TargetName(string given)
    {
        var invalid = Path.GetInvalidFileNameChars();
        var name = new string(given.Where(c => !invalid.Contains(c) && !char.IsWhiteSpace(c) && c != ',').ToArray()).Trim('.').TrimStart('-');
        if (name.Length > 60) name = name[..60];
        return name is "" || name.Equals("all", StringComparison.OrdinalIgnoreCase) || name.Equals("local", StringComparison.OrdinalIgnoreCase)
               || System.Text.RegularExpressions.Regex.IsMatch(name, @"^\d+\.\d+\.\d+\.\d+$") ? "" : name;
    }

    /// <summary>
    /// The name a PC gets: the one it had, while it calls itself the same, else <paramref name="baseName"/>, or that
    /// with -2, -3... when another PC has it. A new name cannot be another PC's machine name either, as -t takes that:
    /// a PC cannot call itself what another one is reached by. (A name it has already stays: another PC that shares
    /// the machine name and was given a name of its own must not push this one off its name when it reconnects.)
    /// </summary>
    private string UniqueName(string baseName, string key)
    {
        bool Held(string name) => _targets.Values.Any(r => r.Key != key && r.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) || NamedElsewhere(name, key);

        if (_names.GetValueOrDefault(key) is { } had && baseName.Equals(_nameBases.GetValueOrDefault(key), StringComparison.OrdinalIgnoreCase) && !Held(had)) return had;
        var unique = baseName;
        for (var n = 2; Held(unique) || ReachedAs(unique, key) != null; n++) unique = $"{baseName}-{n}";
        return unique;
    }

    /// <summary>The connected PC that -t reaches by this machine name.</summary>
    private TargetRecord? ReachedAs(string name, string key) =>
        _targets.Values.FirstOrDefault(r => r.Key != key && r.Online && r.Machine.Equals(name, StringComparison.OrdinalIgnoreCase));

    /// <summary>Gives a PC a name. Returns what is wrong with the name, for a person (in Korean when <paramref name="ko"/>), or "".</summary>

    /// <param name="note">What the caller should be told although the name was given, or "".</param>
    public string SetLabel(string key, string? label, bool ko, out string note)
    {
        note = "";
        var machineId = key;
        if (key == Target.LocalSession.Name) return ko ? "이 PC의 세션 이름은 항상 local입니다" : "the session on this PC is always called local";
        lock (_targets)
        {
            if (!_targets.TryGetValue(key, out var record)) return ko ? "그런 PC가 없습니다" : "no such target";
            label = string.IsNullOrWhiteSpace(label) ? null : label.Trim();
            if (label != null && TargetName(label) != label)
            {
                return ko
                    ? "이름에는 공백, 쉼표, \\ / : * ? \" < > | 를 쓸 수 없고, all, local, 주소처럼 -t가 다르게 읽는 것도 이름이 될 수 없습니다 (60자 이내)"
                    : "a name cannot contain spaces, commas or any of \\ / : * ? \" < > |, and cannot be what -t reads as something else: all, local, an address (60 characters at most)";
            }
            // (Its own machine name a person may give it, also when another PC has the same one.)
            if (label != null && !label.Equals(record.Machine, StringComparison.OrdinalIgnoreCase) && ReachedAs(label, key) is { } reached)
                return ko ? $"{label}은(는) 연결된 다른 PC({reached.Name})의 컴퓨터 이름입니다" : $"{label} is the machine name of another connected PC ({reached.Name})";
            if (label != null && _targets.Values.FirstOrDefault(r => r != record && r.Name.Equals(label, StringComparison.OrdinalIgnoreCase)) is { } holder)
            {
                // The name of a PC with the same machine id that is not connected: "it is the same PC", said by a person.
                if (holder.Online || holder.MachineId != record.MachineId) return ko ? $"{label}은(는) 이미 다른 PC의 이름입니다" : $"another target is already called {label}";
                _targets.TryRemove(holder.Key, out _);
            }

            if (label != null)
            {
                // Known by its kept name alone since this process started: a person may give that name away, but not without being told.
                if (_labels.Concat(_names).Any(l => l.Key != key && l.Key.Split(':')[0] != record.MachineId && _knownKeys.ContainsKey(l.Key) && l.Value.Equals(label, StringComparison.OrdinalIgnoreCase)))
                {
                    note = ko
                        ? $"[{label}은(는) 지금 연결되어 있지 않은 다른 PC의 이름이었습니다. 그 PC는 다시 연결되면 다른 이름을 받습니다]"
                        : $"[{label} was the name of another PC, which is not connected now: it gets another name when it connects again]";
                    Log($"{label}: the name was taken from a PC that is not connected");
                }

                foreach (var other in _labels.Where(l => l.Key != key && l.Value.Equals(label, StringComparison.OrdinalIgnoreCase)).Select(l => l.Key).ToList()) _labels.Remove(other);
                foreach (var other in _names.Where(l => l.Key != key && l.Value.Equals(label, StringComparison.OrdinalIgnoreCase)).Select(l => l.Key).ToList()) _names.Remove(other);
            }

            if (label == null) _labels.Remove(machineId);
            else _labels[machineId] = label;
            File.WriteAllText(LabelsPath, JsonSerializer.Serialize(_labels, JsonCtx.Default.DictionaryStringString));

            // Without a name of its own it is called by its machine name again, which another PC may have by now.
            record.Name = label ?? UniqueName(record.Machine, key);
            Remember(key, record.Name, label ?? record.Machine);
            if (record.Connection != null)
            {
                record.Connection.Label = label;
                if (label != null) record.Connection.KeyNote = null; // somebody has decided what this PC is
                record.Connection.DisplayName = record.Name;
            }

            return "";
        }
    }

    // The target that commands without -t have been going to. When a second PC connects in the middle of a
    // piece of work, those commands keep going there instead of being refused half way through it.
    private string _implicitKey = "";
    private DateTime _implicitUtc;
    private static readonly TimeSpan ImplicitFor = TimeSpan.FromMinutes(30);

    /// <summary>Resolves -t: nothing (the only target), a name, a comma list, a * wildcard, or "all".</summary>
    /// <param name="ko">A person on a Korean Windows asked (see <see cref="PipeMsg.Lang"/>): the error is in Korean.</param>
    private List<TargetConnection> Resolve(string? spec, out string error, bool ko = false) => Resolve(spec, out error, out _, ko);

    /// <param name="notice">Something the caller should be told although the command goes ahead (which PC it went to, when that was not named).</param>
    /// <param name="inUseCounts">
    /// The caller is a command for a target (not `name`, not `update`, and not one that ends or reboots a PC):
    /// only those keep going to the target in use, and only those make a target the one in use.
    /// </param>
    private List<TargetConnection> Resolve(string? spec, out string error, out string notice, bool ko = false, bool inUseCounts = false)
    {
        string L(string english, string korean) => ko ? korean : english;
        error = "";
        notice = "";
        // The session on this PC is reached by its name alone: a command meant for a test PC, or for all of them, must
        // never run on the PC somebody works on.
        var online = _targets.Values.Where(r => r.Online && !r.IsLocal).OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase).ToList();
        var parts = (spec ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (online.Count == 0 && !parts.Any(Target.LocalSession.IsName))
        {
            error = L(
                "No target PC is connected. Nothing was run. A person has to do this at the PC to test (an agent asks its user):\n" +
                $"run agentprobe.exe there (same network or VPN), pick \"Share this PC\", and allow {Environment.MachineName} (key {_identity.Fingerprint}).\n" +
                $"If it does not find this PC, start it there as: agentprobe share <one of: {string.Join(", ", LocalAddresses().Select(a => a.Split(' ')[0]))}>, or let the user run `agentprobe setup` here once (it opens the firewall port and asks for administrator rights).\n" +
                "For an app on this PC itself, say so: -t local (it is never taken without its name).",
                "연결된 대상 PC가 없습니다. 아무것도 실행하지 않았습니다. 테스트할 PC(같은 네트워크 또는 VPN)에서 agentprobe.exe를 실행하고\n" +
                $"\"이 PC 공유\"를 고른 뒤 {Environment.MachineName} (키 {_identity.Fingerprint})을(를) 허용하세요.\n" +
                $"그 PC가 이 PC를 찾지 못하면 거기서: agentprobe share <다음 중 하나: {string.Join(", ", LocalAddresses().Select(a => a.Split(' ')[0]))}>, 또는 여기서 `agentprobe setup`을 한 번 실행하세요 (방화벽 포트를 열며 관리자 권한을 묻습니다).\n" +
                "이 PC에 있는 앱이라면 -t local을 붙이세요 (이름을 주지 않으면 이 PC에서는 실행하지 않습니다).");
            return [];
        }

        if (string.IsNullOrEmpty(spec))
        {
            var remembered = inUseCounts && _implicitKey.Length > 0 && DateTime.UtcNow - _implicitUtc < ImplicitFor;
            if (online.Count == 1)
            {
                // The PC that unnamed commands were going to is gone and another one is the only one left: the
                // work in progress must not move to it without anyone saying so.
                if (remembered && online[0].Key != _implicitKey)
                {
                    var gone = _targets.Values.FirstOrDefault(r => r.Key == _implicitKey)?.Name ?? "the target in use";
                    error = L(
                        $"{gone}, the target in use without -t until now, is not connected any more; {online[0].Name} is. Nothing was run. To run there, name it: -t {online[0].Name}",
                        $"지금까지 -t 없이 쓰던 {gone}의 연결이 끊겼고, 연결된 PC는 {online[0].Name}입니다. 아무것도 실행하지 않았습니다. 그 PC에서 실행하려면 이름을 지정하세요: -t {online[0].Name}");
                    return [];
                }

                if (inUseCounts) (_implicitKey, _implicitUtc) = (online[0].Key, DateTime.UtcNow);
                return [online[0].Connection!];
            }

            // Several PCs, none named. The one this PC has been working with (commands without -t, while it was
            // the only one) keeps getting them, and the answer says so; only without such a PC is it an error.
            if (remembered && online.FirstOrDefault(r => r.Key == _implicitKey) is { } inUse)
            {
                _implicitUtc = DateTime.UtcNow;
                var others = string.Join(", ", online.Where(r => r != inUse).Select(r => $"{r.Name} (connected {Format.Duration(DateTime.UtcNow - r.Connection!.ConnectedUtc)} ago)"));
                notice = L(
                    $"[{online.Count} targets are connected and none was named: this went to {inUse.Name}, the one in use without -t until now. Say -t {inUse.Name} from here on. Also connected: {others}]",
                    $"[대상 PC {online.Count}대가 연결되어 있고 이름을 지정하지 않았습니다. 지금까지 -t 없이 쓰던 {inUse.Name}에서 실행했습니다. 이제부터 -t {inUse.Name}을(를) 붙이세요. 함께 연결된 PC: {others}]");
                return [inUse.Connection!];
            }

            error = L(
                $"{online.Count} targets are connected; pick one with -t <name> (or -t all):\n  ",
                $"대상 PC {online.Count}대가 연결되어 있습니다. -t <이름>으로 하나를 고르세요 (또는 -t all):\n  ") + string.Join(", ", online.Select(r => r.Name));
            return [];
        }

        var result = new List<TargetConnection>();
        foreach (var part in parts)
        {
            List<TargetRecord> match;
            if (Target.LocalSession.IsName(part))
            {
                match = _targets.Values.Where(r => r is { IsLocal: true, Online: true, Connection.Ending: false }).ToList();
                if (match.Count == 0)
                {
                    error = L("No session is running on this PC (-t local). Nothing was run. A command with -t local alone starts one when it needs it: agentprobe -t local start --exe <path>",
                        "이 PC에서 실행 중인 세션이 없습니다 (-t local). 아무것도 실행하지 않았습니다. -t local만 준 명령이 필요할 때 시작합니다: agentprobe -t local start --exe <경로>");
                    return [];
                }
            }
            else if (part is "all" or "*") match = online;
            else if (part.Contains('*'))
            {
                var re = new System.Text.RegularExpressions.Regex(
                    "^" + System.Text.RegularExpressions.Regex.Escape(part).Replace("\\*", ".*") + "$",
                    System.Text.RegularExpressions.RegexOptions.IgnoreCase);
                match = online.Where(r => re.IsMatch(r.Name) || re.IsMatch(r.Machine)).ToList();
            }
            else
            {
                match = online.Where(r => r.Name.Equals(part, StringComparison.OrdinalIgnoreCase)).ToList();
                if (match.Count == 0 && !_targets.Values.Any(r => !r.Online && r.Name.Equals(part, StringComparison.OrdinalIgnoreCase)))
                {
                    // Also after a restart of this process, which knows such a PC by its kept name alone.
                    bool away;
                    lock (_targets) away = NamedElsewhere(part, "");
                    if (away)
                    {
                        error = L($"{part} is not connected (it is the name of a PC known here). Nothing was run. Connected: ", $"{part}은(는) 연결되어 있지 않습니다 (여기서 아는 PC의 이름입니다). 아무것도 실행하지 않았습니다. 연결된 PC: ") + string.Join(", ", online.Select(r => r.Name));
                        return [];
                    }

                    match = online.Where(r => r.Machine.Equals(part, StringComparison.OrdinalIgnoreCase) || r.Address == part).ToList();
                }

                if (match.Count > 1)
                {
                    // One word means one PC. (all, a * and a comma list are how several are asked for.)
                    var names = string.Join(", ", match.Select(r => r.Name));
                    error = L($"'{part}' is the machine name or address of {match.Count} connected PCs; name one of them: {names}", $"'{part}'은(는) 연결된 PC {match.Count}대의 컴퓨터 이름 또는 주소입니다. 하나를 이름으로 고르세요: {names}");
                    return [];
                }
            }

            if (match.Count == 0)
            {
                var offline = _targets.Values.FirstOrDefault(r => !r.Online && r.Name.Equals(part, StringComparison.OrdinalIgnoreCase));
                error = offline != null
                    ? L(
                        $"{offline.Name} is offline (last seen {Format.Duration(DateTime.UtcNow - offline.LastSeenUtc)} ago; last command: {Format.Clip(offline.LastCommand, 80)}).",
                        $"{offline.Name}은(는) 연결이 끊겨 있습니다 ({Format.Duration(DateTime.UtcNow - offline.LastSeenUtc)} 전에 마지막으로 연결됨, 마지막 명령: {Format.Clip(offline.LastCommand, 80)}).")
                    : L($"No connected target matches '{part}'. Connected: ", $"'{part}'에 해당하는 연결된 대상 PC가 없습니다. 연결된 PC: ") + string.Join(", ", online.Select(r => r.Name));
                return [];
            }

            foreach (var r in match)
                if (!result.Contains(r.Connection!)) result.Add(r.Connection!);
        }

        return result;
    }

    // ---------------------------------------------------------------- CLI pipe

    private async Task AcceptPipesAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            var pipe = new NamedPipeServerStream(AppInfo.PipeName, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            try
            {
                await pipe.WaitForConnectionAsync(_stop.Token);
            }
            catch (OperationCanceledException)
            {
                await pipe.DisposeAsync();
                return;
            }

            _ = Task.Run(() => ServePipeAsync(pipe));
        }
    }

    private async Task ServePipeAsync(NamedPipeServerStream pipe)
    {
        await using var _ = pipe;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
        var writeLock = new SemaphoreSlim(1, 1);

        async Task Emit(PipeMsg m)
        {
            var line = JsonSerializer.SerializeToUtf8Bytes(m, JsonCtx.Default.PipeMsg);
            await writeLock.WaitAsync();
            try
            {
                await pipe.WriteAsync(line);
                pipe.WriteByte((byte)'\n');
                await pipe.FlushAsync();
            }
            catch (IOException)
            {
                cts.Cancel(); // the CLI went away (Ctrl+C, or the agent's tool call timed out)
            }
            finally
            {
                writeLock.Release();
            }
        }

        try
        {
            var reader = new StreamReader(pipe, Encoding.UTF8);
            var line = await reader.ReadLineAsync(cts.Token);
            if (line == null) return;
            var req = JsonSerializer.Deserialize(line, JsonCtx.Default.PipeMsg);
            if (req?.Op == null) return;

            // If the CLI disappears mid-command, cancel the remote work instead of leaving it running.
            var watch = Task.Run(async () =>
            {
                try
                {
                    await reader.ReadLineAsync(cts.Token);
                }
                catch (Exception ex) when (ex is IOException or OperationCanceledException)
                {
                    // fall through to cancel
                }

                cts.Cancel();
            });

            Interlocked.Increment(ref _pipeRequests);
            int code;
            try
            {
                code = await HandleAsync(req, Emit, cts.Token);
            }
            finally
            {
                Interlocked.Decrement(ref _pipeRequests);
            }

            await Emit(new PipeMsg { Ev = "exit", Code = code });
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or JsonException)
        {
            // client gone
        }
        catch (Exception ex)
        {
            Log("pipe request failed: " + ex);
            await Emit(new PipeMsg { Ev = "err", Text = "agentprobe daemon error: " + ex.Message + "\n" });
            await Emit(new PipeMsg { Ev = "exit", Code = 1 });
        }
    }

    private async Task<int> HandleAsync(PipeMsg req, Func<PipeMsg, Task> emit, CancellationToken ct)
    {
        Task Out(string text) => emit(new PipeMsg { Ev = "out", Text = text });
        Task Err(string text) => emit(new PipeMsg { Ev = "err", Text = text.EndsWith('\n') ? text : text + "\n" });

        // What this process says itself is in Korean for a person on a Korean Windows; an agent always gets English.
        var ko = req.Lang == "ko";
        string L(string english, string korean) => ko ? korean : english;

        switch (req.Op)
        {
            case "ping":
                await Out($"{AppInfo.Version}\n");
                return 0;

            case "stop":
                await EndLocalAsync(ko, Out);
                await Out(L("daemon stopped\n", "백그라운드 프로세스를 종료했습니다\n"));
                _ = Task.Run(async () =>
                {
                    await Task.Delay(200);
                    Environment.Exit(0);
                });
                return 0;

            case "stop-idle":
            {
                // Closing the start screen's window ends this process too, unless that would cut someone off:
                // a connected PC, another agentprobe command that is being served (one that waits for a PC to come
                // back from a reboot or an update, for instance), or a dashboard page that asked for something
                // recently (a page in a background tab is slowed down by the browser, hence the generous window).
                var now = DateTime.UtcNow;
                var online = _targets.Values.Count(r => r.Online);
                var others = Volatile.Read(ref _pipeRequests) - 1; // this request is one of them
                var viewed = now - new DateTime(Interlocked.Read(ref _dashboardSeenTicks), DateTimeKind.Utc) < TimeSpan.FromSeconds(90);
                if (online > 0 || others > 0 || viewed)
                {
                    await Out(L(
                        "daemon kept running: " + (online == 1 && LocalConnection != null ? "the session on this PC is running (agentprobe -t local end ends it)"
                            : online > 0 ? $"{online} target PC{(online == 1 ? " is" : "s are")} connected"
                            : others > 0 ? "another agentprobe command is in progress"
                            : "the dashboard was used in a browser within the last 90 s") + "\n",
                        "백그라운드 프로세스를 그대로 둡니다: " + (online == 1 && LocalConnection != null ? "이 PC의 세션이 실행 중입니다 (agentprobe -t local end로 끝냅니다)"
                            : online > 0 ? $"대상 PC {online}대가 연결되어 있습니다"
                            : others > 0 ? "다른 agentprobe 명령이 실행 중입니다"
                            : "최근 90초 안에 브라우저에서 대시보드를 사용했습니다") + "\n"));
                    return 0;
                }

                goto case "stop";
            }

            case "list":
                await Out(ListText(req.Args?.Contains("--all") == true, ko));
                return 0;

            case "dashboard":
                await Out($"http://127.0.0.1:{DashboardPort}/?k={DashboardToken}\n");
                return 0;

            case "home": // what the start screen needs, as key=value lines
                await Out($"url=http://127.0.0.1:{DashboardPort}/?k={DashboardToken}\nkey={_identity.Fingerprint}\naddr={string.Join(", ", LocalAddresses().Select(a => a.Split(' ')[0]))}" +
                          $"\ntargets={string.Join(", ", _targets.Values.Where(r => r.Online && !r.IsLocal).Select(r => r.Name).Order(StringComparer.OrdinalIgnoreCase))}" +
                          $"\nupdate={NewerVersion}\nother={string.Join(", ", OtherVersions())}\nversion={AppInfo.Version}\n");
                return 0;

            case "update":
            {
                var options = req.Args ?? [];
                if (options.FirstOrDefault(o => o is not ("--check" or "--force")) is { } unknown)
                {
                    await Err(L($"update: unknown option '{unknown}'. It takes --check and --force.", $"update: 알 수 없는 옵션 '{unknown}'. --check와 --force만 받습니다."));
                    return 2;
                }

                return req.Target != null
                    ? await UpdateTargetsAsync(req.Target, options.Contains("--check"), options.Contains("--force"), ko, Out, Err, ct)
                    : await UpdateSelfAsync(options.Contains("--check"), options.Contains("--force"), ko, Out, Err, ct);
            }

            case "name":
            {
                var targets = Resolve(req.Target, out var error, ko);
                if (targets.Count != 1)
                {
                    await Err(error.Length > 0 ? error : L("name: pick exactly one target with -t.", "name: -t로 대상 PC를 정확히 하나 고르세요."));
                    return targets.Count == 0 ? 3 : 2; // 3: no such PC is connected, as for every command
                }

                var problem = SetLabel(targets[0].RecordKey, req.Text, ko, out var note);
                if (problem.Length > 0)
                {
                    await Err("name: " + problem);
                    return 2;
                }

                await Out(L($"{targets[0].Machine} is now called {targets[0].DisplayName}\n", $"{targets[0].Machine}의 이름을 {targets[0].DisplayName}(으)로 바꿨습니다\n") + (note.Length > 0 ? note + "\n" : ""));
                return 0;
            }

            case "run" or "push":
            {
                // What reboot --wait reads here after the reboot is read before it: a bad value must refuse the reboot,
                // not come up once the PC is already restarting (MCP sends it here without the command line's check).
                if (RebootRefused(req.Tool, req.Args) is { } refused)
                {
                    await Err(refused);
                    return 2;
                }

                if (Target.LocalSession.IsName(req.Target) && await EnsureLocalAsync(req, ko, Err, ct) is { } notLocal) return notLocal;

                // Ending or rebooting a PC is never done on a remembered target: with several connected it needs a name.
                var targets = Resolve(req.Target, out var error, out var notice, ko, inUseCounts: req.Tool is not ("end" or "reboot" or "selfupdate"));
                if (targets.Count == 0)
                {
                    await Err(error);
                    return 3;
                }

                // Naming another PC ends "the target in use": the next unnamed command has to choose again.
                // (Not the session on this PC, which is never used without its name.)
                if (!string.IsNullOrEmpty(req.Target) && targets.Any(t => t.RecordKey != _implicitKey && !t.IsLocal)) _implicitKey = "";
                if (req.Tool == "end" && targets.Any(t => t.RecordKey == _implicitKey)) _implicitKey = "";

                if (notice.Length > 0) await Err(notice); // which PC it went to: on stderr, so that output saved to a file (history --as-steps) stays clean

                foreach (var t in targets.Where(t => t.KeyNote != null && !t.KeyNoteSaid))
                {
                    t.KeyNoteSaid = true;
                    await Err(L(t.KeyNote!.Value.en, t.KeyNote.Value.ko));
                }

                if (targets.Count == 1)
                {
                    var sink = new RunSink(Out, Err, no => emit(new PipeMsg { Ev = "started", Code = no }), path => emit(new PipeMsg { Ev = "saved", Text = path }));
                    var code = await RunOneAsync(targets[0], req, sink, ct);
                    return await AfterRunAsync(targets[0], req, code, Out, Err, ct);
                }

                return await RunManyAsync(targets, req, Out, ct);
            }

            default:
                await Err($"unknown daemon operation '{req.Op}' (CLI and daemon versions differ? run `agentprobe stop`).");
                return 2;
        }
    }

    private static string? RebootRefused(string? tool, string[]? args)
    {
        if (tool != "reboot") return null;
        try
        {
            var check = ArgParser.Parse(args ?? [], "wait");
            _ = check.GetDuration("timeout");
            _ = check.GetInt("delay", 5);
            return null;
        }
        catch (UsageException ex)
        {
            return "reboot: " + ex.Message;
        }
    }

    /// <summary>
    /// What this PC does once a command has ended on a target: forget the key of a PC whose key was deleted with its
    /// exe, and wait for a PC that reboots. For each PC a command went to, also when it went to several.
    /// </summary>
    private async Task<int> AfterRunAsync(TargetConnection t, PipeMsg req, int code, Func<string, Task> output, Func<string, Task> err, CancellationToken ct)
    {
        if (code != 0) return code;
        if (req.Tool == "end" && (req.Args ?? []).Any(x => x.TrimStart('-').StartsWith("remove-exe", StringComparison.OrdinalIgnoreCase)))
        {
            // Its key was deleted with the exe: the next one it comes with is expected.
            lock (_targets)
            {
                _knownKeys.Remove(t.RecordKey);
                SaveKnownKeys();
            }
        }

        if (req.Tool == "reboot")
        {
            var ra = ArgParser.Parse(req.Args ?? [], "wait");
            if (req.Wait || ra.Flag("wait"))
            {
                var timeout = (int)(ra.GetDuration("timeout")?.TotalSeconds ?? req.TimeoutSec);
                code = await WaitForRebootAsync(t, timeout, Math.Clamp(ra.GetInt("delay", 5), 3, 600), output, err, ct);
            }
        }

        return code;
    }

    private string ListText(bool includeOffline, bool ko = false)
    {
        var records = _targets.Values.Where(r => includeOffline || r.Online)
            .OrderByDescending(r => r.Online).ThenBy(r => r.Name, StringComparer.OrdinalIgnoreCase).ToList();
        if (records.Count == 0 && ko)
        {
            return "연결된 대상 PC가 없습니다.\n" +
                   "  1. 테스트할 PC에 agentprobe.exe를 복사해 실행하고 \"이 PC 공유\"를 고릅니다 (같은 네트워크 또는 VPN).\n" +
                   "  2. 거기서 이 PC를 승인합니다 (" + Environment.MachineName + ", 키 " + _identity.Fingerprint + ").\n" +
                   "이 PC에 있는 앱을 테스트하려면 다른 PC가 필요 없습니다: agentprobe -t local start --exe <경로>\n" +
                   "대상이 이 PC를 찾지 못하면: 여기서 `agentprobe setup`을 한 번 실행하거나(방화벽), 대상에서\n" +
                   "  agentprobe share <이 PC의 주소>     (대상에서 `agentprobe share --dry-run`을 실행하면 어디를 찾는지 보여 줍니다)\n" +
                   "이 PC의 주소: " + string.Join(", ", LocalAddresses()) + "\n" + UpdateNotes(ko);
        }

        if (records.Count == 0)
        {
            return "No target PC is connected.\n" +
                   "  1. Copy agentprobe.exe to the PC you want to test and run it (same network or VPN).\n" +
                   "  2. Approve this PC there (" + Environment.MachineName + ", key " + _identity.Fingerprint + ").\n" +
                   "An app on this PC itself needs no other PC: agentprobe -t local start --exe <path>   (`agentprobe guide local`)\n" +
                   "If the target cannot find this PC: the user runs `agentprobe setup` here once (firewall, asks for admin rights), or on the target\n" +
                   "  agentprobe share <address-of-this-pc>     (`agentprobe share --dry-run` there shows where it looks)\n" +
                   "This PC's addresses: " + string.Join(", ", LocalAddresses()) + "\n" + UpdateNotes(ko);
        }

        // STATE is about commands: how long the oldest running one has been running, or how long ago the last
        // one ended. CONNECTED is when the PC connected (a PC that appears in the middle of work shows here).
        var t = new Table("NAME", "MACHINE", "USER", "ADDRESS", "RIGHTS", "STATE", "CONNECTED", "OS", "LAST COMMAND");
        foreach (var r in records)
        {
            var c = r.Connection;
            var now = DateTime.UtcNow;
            var state = !r.Online ? "offline " + Format.Duration(now - r.LastSeenUtc)
                : (c!.Paused ? "paused " : "") + (c.BusySinceUtc is { } since && c.Busy is > 0 and var running ? $"busy({running}) {Format.Duration(now - since)}" : "idle " + Format.Duration(now - c.LastActivityUtc));
            var connected = !r.Online ? "" : c!.ConnectedUtc.ToLocalTime() is var at && at.Date == DateTime.Now.Date ? at.ToString("HH:mm:ss", CultureInfo.InvariantCulture) : Format.Time(c.ConnectedUtc);
            var last = r.Online && c!.LastCommand.Length > 0 ? c.LastCommand : r.LastCommand;
            t.Add(r.Name, r.Machine == r.Name ? "=" : r.Machine, r.User, r.Address, (r.Admin ? "admin" : "user") + (r.ReadOnly ? ", read-only" : ""), state, connected, r.Os, Format.Clip(last, 50));
        }

        // A PC with several adapters is often known by another address than the one it connects from. What it
        // reports now: a target sends its addresses again when they change.
        foreach (var r in records.Where(r => r.Online && !r.IsLocal)) r.OtherAddresses = OtherAddressesOf(r.Connection!, r.Address);
        var others = records.Where(r => r.Online && r.OtherAddresses.Count > 0).Select(r => $"{r.Name} {string.Join(", ", r.OtherAddresses)}").ToList();
        var also = others.Count == 0 ? "" : (ko
            ? "ADDRESS는 각 PC가 접속해 온 주소입니다. 그 PC가 알려 온 다른 주소: "
            : "ADDRESS is the address each PC connects from. Other addresses it reports having: ") + string.Join("; ", others) + "\n";
        var paused = records.Where(r => r.Online && r.Connection!.Paused).Select(r => r.Name).ToList();
        var pausedNote = paused.Count == 0 ? "" : (ko
            ? $"paused: {string.Join(", ", paused)}의 사용자가 원격 명령을 잠시 멈췄습니다. 그 PC에서 다시 풀 때까지 명령은 거절됩니다 (종료 코드 5).\n"
            : $"paused: the person at {string.Join(", ", paused)} has paused remote commands there. They are refused (exit 5) until that person resumes.\n");
        var keys = string.Concat(records.Where(r => r.Online && r.Connection!.KeyNote != null).Select(r => (ko ? r.Connection!.KeyNote!.Value.ko : r.Connection!.KeyNote!.Value.en) + "\n"));
        var only = !records.Any(r => r.IsLocal) ? "" : ko
            ? "local은 이 PC에서 도는 세션입니다. -t local을 준 명령만 여기서 실행됩니다" + (records.Any(r => r.Online && !r.IsLocal) ? ".\n" : ". 연결된 다른 PC는 없습니다.\n")
            : "local is the session on this PC: only commands with -t local run there" + (records.Any(r => r.Online && !r.IsLocal) ? ".\n" : ". No other PC is connected.\n");
        return t.ToString() + only + keys + pausedNote + also + UpdateNotes(ko);
    }

    /// <summary>One line per thing that can be updated: this PC from a newer release, a connected PC from this PC.</summary>
    private string UpdateNotes(bool ko)
    {
        var sb = new StringBuilder();
        if (NewerVersion.Length > 0)
        {
            sb.Append(ko
                ? $"agentprobe {NewerVersion}이(가) 나왔습니다 (이 PC는 {AppInfo.Version}): agentprobe update\n"
                : $"agentprobe {NewerVersion} is available (this PC has {AppInfo.Version}): agentprobe update\n");
        }

        foreach (var r in _targets.Values.Where(r => r.Online && r.Version != AppInfo.Version).OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase))
        {
            if (r.IsLocal)
            {
                sb.Append(ko
                    ? $"이 PC의 세션(local)은 agentprobe {r.Version}(으)로 돌고 있습니다. 끝내고 다시 시작하면 {AppInfo.Version}이(가) 됩니다: agentprobe -t local end\n"
                    : $"the session on this PC (local) still runs agentprobe {r.Version}; the next one is {AppInfo.Version}: agentprobe -t local end\n");
                continue;
            }

            sb.Append(ko
                ? $"{r.Name}은(는) agentprobe {r.Version}입니다 (이 PC는 {AppInfo.Version}): agentprobe -t {r.Name} update\n"
                : $"{r.Name} runs agentprobe {r.Version} (this PC has {AppInfo.Version}): agentprobe -t {r.Name} update\n");
        }

        return sb.ToString();
    }

    private sealed record RunSink(Func<string, Task> Out, Func<string, Task> Err, Func<int, Task> Started, Func<string, Task> Saved);

    /// <summary>The only commands that may send a file back. A file offered in reply to anything else is refused.</summary>
    private static readonly HashSet<string> FileSendingTools = new(StringComparer.OrdinalIgnoreCase) { "screenshot", "dump", "pull", "wpr", "record", "bundle" };

    private async Task<int> RunOneAsync(TargetConnection t, PipeMsg req, RunSink sink, CancellationToken ct, string? blobPrefix = null)
    {
        if (t is { IsLocal: true, Ending: false } && req is { Op: "run", Tool: "end" }) return await RunLocalEndAsync(t, req, sink, ct);
        var description = req.Op == "push" ? $"push {req.RemotePath}" : $"{req.Tool} {string.Join(' ', (req.Args ?? []).Where(a => a != "--script"))}".Trim();

        // Prepare a push before talking to the target: a problem with the local file is this PC's problem,
        // and must not be reported as a lost connection.
        string? tempZip = null;
        FileStream? source = null;
        var isFolder = false;
        if (req.Op == "push")
        {
            var local = req.LocalPath!;
            if (t.IsLocal && LocalPushRefusal(req) is { } refused)
            {
                await sink.Err(refused);
                return 2;
            }

            try
            {
                isFolder = Directory.Exists(local);
                if (!isFolder && !File.Exists(local))
                {
                    await sink.Err($"push: {local} does not exist on this PC.");
                    return 2;
                }

                if (isFolder)
                {
                    tempZip = Path.Combine(Path.GetTempPath(), $"{AppInfo.Name}-push-{Guid.NewGuid():N}.zip");
                    if (await OnTargetAsync(t, req, ct) is { Count: > 0 } there)
                    {
                        var here = FolderHashes.Of(local, ct);
                        var all = Directory.EnumerateFiles(local, "*", SearchOption.AllDirectories).Select(f => Path.GetRelativePath(local, f)).ToList();
                        var differ = all.Where(f => !here.TryGetValue(f, out var h) || !there.TryGetValue(f, out var h2) || h != h2).ToList();
                        var same = all.Count - differ.Count;
                        var names = all.ToHashSet(StringComparer.OrdinalIgnoreCase);
                        var others = there.Keys.Count(f => !names.Contains(f));
                        var left = others > 0 ? $"; {others} other file{(others == 1 ? " is" : "s are")} only in the folder there, and {(others == 1 ? "stays" : "stay")}" : "";
                        if (same > 0 && differ.Count == 0)
                        {
                            await sink.Out($"nothing to push: all {all.Count} files are there already with the same content{left}\n");
                            return 0;
                        }

                        if (same > 0)
                        {
                            await sink.Out($"{same} of {all.Count} files are there already with the same content and are not sent again{left}\n");
                            FolderHashes.Zip(local, differ, tempZip);
                        }
                    }

                    if (!File.Exists(tempZip)) ZipFile.CreateFromDirectory(local, tempZip, CompressionLevel.Fastest, includeBaseDirectory: false);
                }

                source = new FileStream(tempZip ?? local, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or InvalidDataException)
            {
                if (tempZip != null) TryDelete(tempZip);
                await sink.Err($"push: cannot read {local} on this PC: {ex.Message}");
                return 2;
            }
        }

        var (id, replies) = t.Begin(Format.Clip(description, 120), req.Background);
        Download? download = null;
        var localFailure = false;
        var runNo = 0;
        var shown = req.ReattachSec > 0 ? new StringBuilder() : null; // what was passed on, so that a reattach does not repeat it
        try
        {
            if (source != null)
            {
                await t.Channel.SendAsync(new Msg { Type = "upload", Id = id, Path = req.RemotePath, Size = source.Length, Zip = isFolder, Name = Path.GetFileName(req.LocalPath!.TrimEnd('\\', '/')), Text = req.LocalPath }, ct);
                var buf = new byte[256 * 1024];
                int n;
                while ((n = await source.ReadAsync(buf, ct)) > 0) await t.Channel.SendDataAsync(id, buf.AsSpan(0, n), false, ct);
                await t.Channel.SendDataAsync(id, [], true, ct);
            }
            else
            {
                await t.Channel.SendAsync(new Msg { Type = "run", Id = id, Tool = req.Tool, Args = req.Args ?? [], Background = req.Background, Cwd = t.IsLocal ? req.Cwd : null, Env = t.IsLocal ? req.Env : null }, ct);
            }

            await foreach (var reply in replies.ReadAllAsync(ct))
            {
                if (reply.Message is { } m)
                {
                    switch (m.Type)
                    {
                        case "started":
                            runNo = m.Code;
                            await sink.Started(m.Code);
                            break;
                        case "out":
                            if (shown is { Length: < 300_000 }) shown.Append(m.Text);
                            await (m.Err ? sink.Err(m.Text ?? "") : sink.Out(m.Text ?? ""));
                            break;
                        case "blob":
                            download?.Abort();
                            download = null;
                            if (req.Op != "run" || !FileSendingTools.Contains(req.Tool ?? ""))
                            {
                                // A target does not get to write files on this PC unless a file was asked for.
                                await sink.Err("[refused a file the target tried to send: this command does not return files]");
                                Log($"refused unsolicited file '{m.Name}' from {t.DisplayName} during {req.Tool}");
                                break;
                            }

                            try
                            {
                                download = Download.Begin(req.LocalPath, blobPrefix, m.Name, m.Zip);
                            }
                            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
                            {
                                localFailure = true;
                                await sink.Err($"cannot save the file on this PC: {ex.Message}");
                            }

                            break;
                        case "exit":
                            return localFailure && m.Code == 0 ? 1 : m.Code;
                    }
                }
                else if (reply.Data != null && download != null)
                {
                    try
                    {
                        download.Write(reply.Data);
                        if (!reply.Eof) continue;
                        var saved = download.Finish();
                        download = null;
                        await sink.Saved(saved);
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
                    {
                        download?.Abort();
                        download = null;
                        localFailure = true;
                        await sink.Err($"cannot save the file on this PC: {ex.Message}");
                    }
                }
            }

            // The reply stream ended without an exit message: the connection dropped.
            if (shown != null && runNo > 0) return await ReattachAsync(t, runNo, shown.ToString(), TimeSpan.FromSeconds(req.ReattachSec), sink, ct);
            await sink.Err(runNo > 0
                ? $"[connection to {t.DisplayName} lost. The command keeps running there as run #{runNo}; when it reconnects: agentprobe result {runNo}]"
                : $"[connection to {t.DisplayName} lost]");
            return 75;
        }
        catch (OperationCanceledException)
        {
            try
            {
                await t.Channel.SendAsync(new Msg { Type = "cancel", Id = id }, CancellationToken.None);
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or SocketException)
            {
                // target already gone
            }

            return 130;
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or SocketException or System.Threading.Channels.ChannelClosedException)
        {
            if (shown != null && runNo > 0) return await ReattachAsync(t, runNo, shown.ToString(), TimeSpan.FromSeconds(req.ReattachSec), sink, ct);
            await sink.Err($"[connection to {t.DisplayName} lost: {ex.Message}]");
            return 75;
        }
        finally
        {
            t.End(id);
            download?.Abort();
            if (source != null) await source.DisposeAsync();
            if (tempZip != null) TryDelete(tempZip);
        }
    }

    /// <summary>What the target has in the folder a push goes to, by content; null when there is none, or an older agentprobe cannot say.</summary>
    private async Task<Dictionary<string, string>?> OnTargetAsync(TargetConnection t, PipeMsg push, CancellationToken ct)
    {
        var text = new StringBuilder();
        var quiet = new RunSink(s => { text.Append(s); return Task.CompletedTask; }, _ => Task.CompletedTask, _ => Task.CompletedTask, _ => Task.CompletedTask);
        var code = await RunOneAsync(t, new PipeMsg { Op = "run", Tool = "stat", Args = [push.RemotePath ?? "", "--hashes"] }, quiet, ct);
        return code == 0 ? FolderHashes.Parse(text.ToString()) : null;
    }

    /// <summary>
    /// exec --reattach: the connection dropped while the command ran, and the command goes on there. Waits for the
    /// target to connect again, then for that run to end (`result N --wait`), and answers with what it wrote after
    /// what was already passed on, and its exit code: the rest of the answer, in the same command, instead of
    /// `list`, `history` and `result` afterwards.
    /// </summary>
    private async Task<int> ReattachAsync(TargetConnection before, int runNo, string shown, TimeSpan limit, RunSink sink, CancellationToken ct)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        await sink.Out($"\n[connection to {before.DisplayName} lost; run #{runNo} goes on there. Waiting up to {Format.Duration(limit)} for it to connect again (--reattach)]\n");
        var lost = before;
        while (true)
        {
            TargetConnection? back = null;
            while (sw.Elapsed < limit)
            {
                if (_targets.TryGetValue(lost.RecordKey, out var r) && r.Online && r.Connection is { Alive: true } c && c != lost)
                {
                    back = c;
                    break;
                }

                await Task.Delay(1000, ct);
            }

            if (back == null)
            {
                await sink.Err($"[{before.DisplayName} did not connect again within {Format.Duration(limit)}. When it does: agentprobe result {runNo}]");
                return 75;
            }

            // One question that waits there for the run to end, rather than one every few seconds: each would be a
            // run of its own in the target's history.
            var left = limit - sw.Elapsed;
            var answer = new StringBuilder();
            Task Keep(string text)
            {
                answer.Append(text);
                return Task.CompletedTask;
            }

            var request = new PipeMsg { Op = "run", Tool = "result", Args = [runNo.ToString(CultureInfo.InvariantCulture), "--wait", $"{Math.Max(1, (int)left.TotalSeconds)}s"] };
            var code = await RunOneAsync(back, request, new RunSink(Keep, Keep, _ => Task.CompletedTask, _ => Task.CompletedTask), ct);
            var text = answer.ToString();
            if (code == 75)
            {
                lost = back; // lost again while it waited: wait for the next connection, within the same time
                continue;
            }

            var end = System.Text.RegularExpressions.Regex.Match(text, @"\[run #\d+: (still running|exit (-?\d+) after [^;\]]+)[^\]]*\]\s*$");
            var body = end.Success ? text[..end.Index] : text;
            var repeated = shown.Length > 0 && !body.StartsWith(shown, StringComparison.Ordinal);
            if (!repeated) body = body[shown.Length..];
            await sink.Out($"[connected again after {Format.Duration(sw.Elapsed)}; " + (repeated
                ? "what run #" + runNo + " wrote follows in whole, the part shown before the connection dropped included (its output was cut or kept by its end there)]\n"
                : "what run #" + runNo + " wrote after the connection dropped follows]\n"));
            if (body.Length > 0) await sink.Out(body);
            if (end.Success && end.Groups[2].Success && int.TryParse(end.Groups[2].Value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var exit))
            {
                await sink.Out(end.Value.Trim() + "\n");
                return exit;
            }

            await sink.Err(end.Success
                ? $"[run #{runNo} is still running after {Format.Duration(limit)} (--reattach): `agentprobe result {runNo} --wait 10m` waits for it again]"
                : $"[run #{runNo} could not be followed: {Format.Clip(text.Trim(), 300)}]");
            return end.Success ? 124 : 75;
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // a temp file that cannot be removed now is cleaned up by Windows later
        }
    }

    /// <summary>
    /// A file (or zipped folder) arriving from a target. The name the target suggests is reduced to a bare file name,
    /// so whatever it says, the result lands in the folder the user chose and nowhere else. Data goes to a temporary
    /// file first and only takes its final name once it is complete.
    /// </summary>
    private sealed class Download
    {
        private readonly string _final;
        private readonly string _temp;
        private readonly bool _zip;
        private FileStream? _stream;

        private Download(string final, string temp, bool zip)
        {
            _final = final;
            _temp = temp;
            _zip = zip;
            _stream = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16);
        }

        public static Download Begin(string? requested, string? prefix, string? suggestedName, bool zip)
        {
            // The prefix is a PC's name. Names are made safe where a PC connects; here once more, as this is where
            // a name turns into a path.
            if (prefix != null) prefix = new string(prefix.Where(c => !Path.GetInvalidFileNameChars().Contains(c) && !char.IsControl(c)).ToArray()).TrimStart('.', ' ');
            var name = (prefix ?? "") + SafeName(suggestedName);
            var where = string.IsNullOrEmpty(requested) ? Environment.CurrentDirectory : requested;
            var isFolderTarget = Directory.Exists(where) || where.EndsWith('\\') || where.EndsWith('/');

            // Like `copy`: into an existing folder under the item's own name, otherwise the given path IS the copy.
            string final;
            if (isFolderTarget) final = Path.Combine(where, name);
            else if (prefix == null) final = where;
            else final = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(where)) ?? ".", prefix + Path.GetFileName(where)); // several targets, one requested name
            final = Path.GetFullPath(final);

            if (zip) return new Download(final, Path.Combine(Path.GetTempPath(), $"{AppInfo.Name}-pull-{Guid.NewGuid():N}.zip"), true);
            Directory.CreateDirectory(Path.GetDirectoryName(final)!);
            return new Download(final, final + ".part", false);
        }

        private static string SafeName(string? suggested)
        {
            var name = Path.GetFileName((suggested ?? "").Replace('/', '\\').TrimEnd('\\'));
            var invalid = Path.GetInvalidFileNameChars();
            name = new string(name.Where(c => !invalid.Contains(c) && !char.IsControl(c)).ToArray()).Trim(' ', '.');
            return name.Length == 0 ? "file.bin" : name.Length > 120 ? name[..120] : name;
        }

        public void Write(byte[] data) => _stream!.Write(data);

        /// <summary>Completes the transfer and returns a description of where it landed.</summary>
        public string Finish()
        {
            var size = _stream!.Length;
            _stream.Dispose();
            _stream = null;
            if (_zip)
            {
                Directory.CreateDirectory(_final);
                ZipFile.ExtractToDirectory(_temp, _final, overwriteFiles: true); // refuses entries that would leave the folder
                File.Delete(_temp);
                return $"{_final}\\ ({Format.Bytes(size)} zipped)";
            }

            File.Move(_temp, _final, overwrite: true);
            return $"{_final} ({Format.Bytes(size)})";
        }

        public void Abort()
        {
            _stream?.Dispose();
            _stream = null;
            TryDelete(_temp);
        }
    }

    /// <summary>
    /// Runs one tool on one target for the dashboard and returns its combined output.
    /// Files the tool sends back are saved to <paramref name="localPath"/> (a file, or a folder when it ends in a slash).
    /// </summary>
    public async Task<(int code, string text)> RunCapturedAsync(string key, string tool, string[] args, bool background, string localPath, CancellationToken ct)
    {
        if (!_targets.TryGetValue(key, out var record) || record.Connection is not { Alive: true } conn) return (3, "That PC is offline.");
        if (RebootRefused(tool, args) is { } refused) return (2, refused);
        var sb = new StringBuilder();
        Task Add(string s)
        {
            lock (sb) sb.Append(s);
            return Task.CompletedTask;
        }

        var sink = new RunSink(Add, Add, _ => Task.CompletedTask, p => background ? Task.CompletedTask : Add("saved on this PC: " + p + "\n"));
        var req = new PipeMsg { Op = "run", Tool = tool, Args = args, Background = background, LocalPath = localPath };
        var code = await RunOneAsync(conn, req, sink, ct);
        if (!background) code = await AfterRunAsync(conn, req, code, Add, Add, ct);
        return (code, sb.ToString());
    }

    /// <summary>
    /// Fan-out: run on many targets at once and print each distinct result once, with the list of targets that produced it.
    /// For a fleet of look-alike PCs this turns hundreds of outputs into a handful of lines.
    /// </summary>
    private async Task<int> RunManyAsync(List<TargetConnection> targets, PipeMsg req, Func<string, Task> output, CancellationToken ct)
    {
        using var gate = new SemaphoreSlim(48);
        var results = await Task.WhenAll(targets.Select(async t =>
        {
            await gate.WaitAsync(ct);
            try
            {
                var sb = new StringBuilder();
                Task Add(string s)
                {
                    lock (sb) sb.Append(s);
                    return Task.CompletedTask;
                }

                var sink = new RunSink(Add, Add, _ => Task.CompletedTask, p => Add("saved: " + p + "\n"));
                var code = await RunOneAsync(t, req, sink, ct, blobPrefix: t.DisplayName + "-");
                code = await AfterRunAsync(t, req, code, Add, Add, ct);
                return (t.DisplayName, code, text: sb.ToString().TrimEnd() + "\n");
            }
            finally
            {
                gate.Release();
            }
        }));

        var worst = 0;
        foreach (var g in results.GroupBy(r => (r.code, r.text)).OrderByDescending(g => g.Count()))
        {
            var names = g.Select(r => r.DisplayName).OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList();
            var shown = string.Join(", ", names.Take(12)) + (names.Count > 12 ? $", +{names.Count - 12} more" : "");
            await output($"== {names.Count} target{(names.Count == 1 ? "" : "s")} (exit {g.Key.code}): {shown}\n{g.Key.text}");
            if (g.Key.code != 0) worst = g.Key.code;
        }

        return worst;
    }

    private async Task<int> WaitForRebootAsync(TargetConnection before, int timeoutSec, int delaySec, Func<string, Task> output, Func<string, Task> err, CancellationToken ct)
    {
        var timeout = TimeSpan.FromSeconds(timeoutSec > 0 ? timeoutSec : 600);
        var goDown = TimeSpan.FromSeconds(delaySec + 90);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (before.Alive && sw.Elapsed < goDown) await Task.Delay(500, ct);
        if (before.Alive)
        {
            await err($"{before.DisplayName} did not go down within {Format.Duration(goDown)} (shutdown blocked or aborted?).");
            return 1;
        }

        var downAt = sw.Elapsed;
        while (sw.Elapsed < timeout)
        {
            if (_targets.TryGetValue(before.RecordKey, out var r) && r.Online && r.Connection != before)
            {
                await output($"{r.Name} is back: down {Format.Duration(sw.Elapsed - downAt)}, reconnected {Format.Duration(sw.Elapsed)} after the reboot command.\n");
                return 0;
            }

            await Task.Delay(1000, ct);
        }

        await err($"{before.DisplayName} did not reconnect within {Format.Duration(timeout)}. It resumes when the same user logs on " +
                  "(enable auto-logon on unattended test PCs). `agentprobe list --all` shows when it was last seen.");
        return 1;
    }

    /// <summary>IPv4 addresses of this PC per adapter, so a person can pick the one the target's network can reach.</summary>
    /// <summary>The IPv4 addresses a target reports having, other than the one it connects from.</summary>
    private static List<string> OtherAddressesOf(TargetConnection conn, string connectedFrom) =>
        conn.Info.GetValueOrDefault("addrs", "").Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .Select(a => IPAddress.TryParse(a, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork ? ip.ToString() : "")
            .Where(a => a.Length > 0 && a != connectedFrom).Distinct().Take(6).ToList();

    private static List<string> LocalAddresses()
    {
        var list = new List<string>();
        try
        {
            foreach (var nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up || nic.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback) continue;
                // A tunnel adapter is a VPN: say so, because that address is the one a PC across the VPN has to use.
                var kind = Discovery.CarriesBroadcast(nic) ? "" : ", VPN";
                foreach (var ua in nic.GetIPProperties().UnicastAddresses.Where(u => u.Address.AddressFamily == AddressFamily.InterNetwork))
                    list.Add($"{ua.Address} ({nic.Name}{kind})");
            }
        }
        catch (System.Net.NetworkInformation.NetworkInformationException)
        {
            // no adapter list
        }

        return list;
    }

    public static string Iso(DateTime utc) => utc.ToString("o", CultureInfo.InvariantCulture);
}
