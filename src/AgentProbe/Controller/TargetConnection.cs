using System.Collections.Concurrent;
using System.Net;
using System.Threading.Channels;
using AgentProbe.Transport;

namespace AgentProbe.Controller;

/// <summary>What the daemon forwards to a waiting CLI for one request.</summary>
internal readonly record struct Reply(Msg? Message, byte[]? Data, bool Eof);

/// <summary>A command was given up here because nobody read its output; the connection is fine.</summary>
internal sealed class ReaderTooSlowException : Exception;

/// <summary>A connected target PC as the daemon sees it: identity, facts from its hello, and in-flight requests.</summary>
internal sealed class TargetConnection(SecureChannel channel, IPAddress address, Dictionary<string, string> info)
{
    // Keys a heartbeat may set are made here, before the frame pump runs: later it only replaces values, and adding a
    // key to the dictionary while `list` reads it on another thread could break it.
    private readonly bool _keysMade = info.TryAdd("addrs", "") | info.TryAdd("cpu", "") | info.TryAdd("mem", "") | info.TryAdd("paused", "") | true;

    /// <summary>A request whose client stopped reading is failed once this many replies are waiting for it.</summary>
    private const int MaxQueuedReplies = 20000;

    private readonly ConcurrentDictionary<int, Channel<Reply>> _pending = new();
    private readonly ConcurrentDictionary<int, DateTime> _isForeground = new(); // when each command someone asked for began
    private readonly CancellationTokenSource _abort = new();
    private int _nextId;
    private int _foreground;

    public SecureChannel Channel { get; } = channel;

    public IPAddress Address { get; } = address;

    public Dictionary<string, string> Info { get; } = info;

    public string Fingerprint => Channel.PeerFingerprint;

    public string Machine => Info.GetValueOrDefault("name", "?");

    public string MachineId => Info.GetValueOrDefault("machine", Fingerprint);

    /// <summary>The key this connection is registered under in the daemon (set by the daemon).</summary>
    public string RecordKey { get; set; } = "";

    /// <summary>This PC says it is one that is known here, but its key is another one: what to tell about it (English, Korean).</summary>
    public (string en, string ko)? KeyNote { get; set; }

    /// <summary>The session on this PC itself (-t local): proven by this user's own key, from this PC.</summary>
    public bool IsLocal { get; init; }

    /// <summary>That session has been told to end: nothing new is sent to it, and the next command waits for the next session.</summary>
    public bool Ending { get; set; }

    /// <summary>The request that tells the session there to end (`end`); 0 while there is none.</summary>
    public int EndId { get; set; }

    /// <summary>The session has ended because it was told to: it does not come back, and nor do the results it holds.</summary>
    public bool Ended { get; private set; }

    /// <summary><see cref="KeyNote"/> has been added to an answer.</summary>
    public bool KeyNoteSaid { get; set; }

    /// <summary>It was looked whether that PC runs another version, and if so, said.</summary>
    public bool VersionNoteSaid { get; set; }

    /// <summary>Label set on the developer PC (wins) or given on the target with --name.</summary>
    public string? Label { get; set; }

    /// <summary>The name used to address this target: its label, else its machine name (made unique by the daemon).</summary>
    public string DisplayName { get; set; } = "";

    public DateTime ConnectedUtc { get; } = DateTime.UtcNow;

    public DateTime LastActivityUtc { get; private set; } = DateTime.UtcNow;

    /// <summary>When the last frame of any kind arrived. The target sends a heartbeat every 5 s.</summary>
    public DateTime LastFrameUtc { get; private set; } = DateTime.UtcNow;

    public string LastCommand { get; private set; } = "";

    /// <summary>Commands in flight that someone asked for (dashboard refreshes do not count as "busy").</summary>
    public int Busy => _foreground;

    /// <summary>When the oldest command still running began; null when none is.</summary>
    public DateTime? BusySinceUtc => _isForeground.IsEmpty ? null : _isForeground.Values.DefaultIfEmpty(DateTime.UtcNow).Min();

    /// <summary>The person at the target has paused remote commands there (the target says so in its heartbeat).</summary>
    public bool Paused => Info.GetValueOrDefault("paused") == "1";

    public bool Alive { get; private set; } = true;

    public bool IsAdmin => Info.GetValueOrDefault("admin") == "1";

    public (int id, ChannelReader<Reply> replies) Begin(string description, bool background = false)
    {
        var id = Interlocked.Increment(ref _nextId);

        // Unbounded: the one frame reader must never wait for a slow client, or every other command on this
        // target would freeze with it. A client that stops reading is failed instead (see PumpAsync).
        // (Not SingleReader: that variant cannot report how many items are waiting, which PumpAsync needs.)
        var ch = System.Threading.Channels.Channel.CreateUnbounded<Reply>(new UnboundedChannelOptions { SingleWriter = true });
        _pending[id] = ch;
        if (!background)
        {
            _isForeground[id] = DateTime.UtcNow;
            Interlocked.Increment(ref _foreground);
            LastActivityUtc = DateTime.UtcNow;
            if (description.Length > 0) LastCommand = description;
        }

        // The connection may have ended while this was set up: the frame reader has then completed the channels it
        // knew of and will never see this one, and whoever reads it would wait for good.
        if (!Alive) ch.Writer.TryComplete();
        return (id, ch.Reader);
    }

    public void End(int id)
    {
        if (_pending.TryRemove(id, out var ch)) ch.Writer.TryComplete();
        if (_isForeground.TryRemove(id, out _))
        {
            Interlocked.Decrement(ref _foreground);
            LastActivityUtc = DateTime.UtcNow;
        }
    }

    /// <summary>Drops the connection: the frame reader stops and every waiting request is told the link is gone.</summary>
    public void Abort()
    {
        Alive = false;
        try
        {
            _abort.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // already torn down
        }
    }

    /// <summary>Reads frames until the target disconnects, routing each to the request it belongs to.</summary>
    public async Task PumpAsync(CancellationToken ct)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, _abort.Token);
        try
        {
            while (await Channel.ReceiveAsync(linked.Token) is { } frame)
            {
                LastFrameUtc = DateTime.UtcNow;
                if (frame.Message is { Type: "stat", Info: { } stat })
                {
                    // Only the two numbers the dashboard shows, and only if they really are numbers:
                    // nothing a target sends is trusted to be harmless text.
                    foreach (var key in new[] { "cpu", "mem", "paused" })
                        if (stat.TryGetValue(key, out var value) && int.TryParse(value, out var n) && n is >= 0 and <= 100) Info[key] = n.ToString();

                    // Its addresses, when they changed since the hello: IPv4 addresses only, as the hello's are taken.
                    if (stat.TryGetValue("addrs", out var addrs) && addrs != null)
                        Info["addrs"] = string.Join(' ', addrs.Split(' ', StringSplitOptions.RemoveEmptyEntries).Where(a => IPAddress.TryParse(a, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork).Take(6));
                    continue;
                }

                var id = frame.Message?.Id ?? frame.DataId;
                if (id != 0 && id == EndId && frame.Message is { Type: "exit", Code: 0 }) Ended = true; // set here, before the commands still waiting hear that the link is gone
                if (!_pending.TryGetValue(id, out var ch)) continue;
                if (ch.Reader.Count > MaxQueuedReplies)
                {
                    ch.Writer.TryComplete(new ReaderTooSlowException());
                    continue;
                }

                ch.Writer.TryWrite(new Reply(frame.Message, frame.Data, frame.Eof));
            }
        }
        finally
        {
            Alive = false;
            foreach (var ch in _pending.Values) ch.Writer.TryComplete();
        }
    }
}
