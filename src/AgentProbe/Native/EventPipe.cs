using System.Buffers.Binary;
using System.IO.Pipes;
using System.Text;

namespace AgentProbe.Native;

/// <summary>
/// The events of one .NET process from its own diagnostics port (.NET Core 3.0 and later): the same events ETW gives an
/// administrator, for a process of the same user without any rights. One session per process, read as it is written
/// (the "nettrace" stream, format 4).
/// </summary>
internal sealed class EventPipe : IDisposable
{
    /// <param name="Stack">Instruction pointers, top first.</param>
    public readonly record struct Event(string Provider, int Id, DateTime TimeUtc, long Thread, byte[] Payload, ulong[] Stack);

    private readonly NamedPipeClientStream _pipe;
    private readonly Action<Event> _onEvent;
    private readonly byte[] _small = new byte[8];
    private long _position; // in the stream, for the alignment of its blocks

    private readonly Dictionary<int, (string provider, int id)> _kinds = [];
    private readonly Dictionary<int, ulong[]> _stacks = [];
    private DateTime _syncUtc;
    private long _syncTicks, _frequency = 1;
    private int _pointerSize = 8;

    private EventPipe(NamedPipeClientStream pipe, Action<Event> onEvent) => (_pipe, _onEvent) = (pipe, onEvent);

    /// <summary>The processes that offer the port now (a pipe named after the pid).</summary>
    public static HashSet<int> Available()
    {
        var pids = new HashSet<int>();
        try
        {
            foreach (var path in Directory.EnumerateFiles(@"\\.\pipe\", "dotnet-diagnostic-*"))
                if (int.TryParse(Path.GetFileName(path).Split('-')[^1], out var pid)) pids.Add(pid);
        }
        catch (IOException)
        {
            // the list of pipes changed while it was read: the next look has it
        }

        return pids;
    }

    /// <summary>Starts a session and reads it on a thread of its own until it is disposed or the process ends.</summary>
    /// <param name="arguments">For every provider, "key=value;...": EventCounterIntervalSec=1 has its counters reported.</param>
    /// <exception cref="IOException">The process does not answer, or refused.</exception>
    public static EventPipe Start(int pid, IReadOnlyList<(string name, ulong keywords, uint level)> providers, Action<Event> onEvent, Action<string>? onEnd = null, string? arguments = null)
    {
        var pipe = new NamedPipeClientStream(".", $"dotnet-diagnostic-{pid}", PipeDirection.InOut);
        try
        {
            pipe.Connect(2000);
            var body = new MemoryStream();
            using (var w = new BinaryWriter(body, Encoding.Unicode, true))
            {
                void Text(string s)
                {
                    w.Write((uint)(s.Length + 1));
                    w.Write(Encoding.Unicode.GetBytes(s + "\0"));
                }

                w.Write(64u);  // buffer in MB
                w.Write(1u);   // nettrace
                w.Write(false); // no rundown: methods are named from the live process
                w.Write((uint)providers.Count);
                foreach (var (name, keywords, level) in providers)
                {
                    w.Write(keywords);
                    w.Write(level);
                    Text(name);
                    if (arguments != null) Text(arguments);
                    else w.Write(0u); // no arguments
                }
            }

            var message = new byte[20 + body.Length];
            Encoding.ASCII.GetBytes("DOTNET_IPC_V1\0").CopyTo(message, 0);
            BinaryPrimitives.WriteUInt16LittleEndian(message.AsSpan(14), (ushort)message.Length);
            message[16] = 0x02; // EventPipe
            message[17] = 0x03; // CollectTracing2
            body.ToArray().CopyTo(message, 20);
            pipe.Write(message);

            var answer = new byte[20];
            pipe.ReadExactly(answer);
            var rest = new byte[BinaryPrimitives.ReadUInt16LittleEndian(answer.AsSpan(14)) - 20];
            pipe.ReadExactly(rest);
            if (answer[16] != 0xFF || answer[17] != 0) throw new IOException($"the runtime refused the session (0x{(rest.Length >= 4 ? BinaryPrimitives.ReadUInt32LittleEndian(rest) : 0):X8})");

            var session = new EventPipe(pipe, onEvent);
            new Thread(() =>
            {
                var why = "the process ended";
                try
                {
                    session.Read();
                }
                catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
                {
                    // the process ended, or the session was stopped
                }
                catch (Exception ex) when (ex is InvalidDataException or ArgumentException or IndexOutOfRangeException)
                {
                    why = "its event stream could not be read: " + ex.Message;
                }

                onEnd?.Invoke(why);
            })
            {
                IsBackground = true,
                Name = "eventpipe-" + pid,
            }.Start();
            return session;
        }
        catch (Exception ex) when (ex is TimeoutException or UnauthorizedAccessException)
        {
            pipe.Dispose();
            throw new IOException(ex.Message, ex);
        }
        catch
        {
            pipe.Dispose();
            throw;
        }
    }

    public void Dispose() => _pipe.Dispose(); // the runtime ends a session whose reader is gone

    // ---- the stream

    private void Fill(Span<byte> into)
    {
        _pipe.ReadExactly(into);
        _position += into.Length;
    }

    private byte Byte()
    {
        Fill(_small.AsSpan(0, 1));
        return _small[0];
    }

    private int Int()
    {
        Fill(_small.AsSpan(0, 4));
        return BinaryPrimitives.ReadInt32LittleEndian(_small);
    }

    private void Read()
    {
        var magic = new byte[8];
        Fill(magic);
        if (Encoding.ASCII.GetString(magic) != "Nettrace") throw new InvalidDataException("not a nettrace stream");
        Fill(new byte[Int()]); // "!FastSerialization.1"
        while (true)
        {
            var tag = Byte();
            if (tag == 1) return; // NullReference: the end of the stream
            if (tag != 5) throw new InvalidDataException($"tag {tag} where an object begins");
            if (Byte() != 5 || Byte() != 1) throw new InvalidDataException("an object without its type");
            Int(); // version
            Int(); // the oldest reader that can read it
            var name = new byte[Math.Clamp(Int(), 0, 256)];
            Fill(name);
            if (Byte() != 6) throw new InvalidDataException("a type without its end");
            var type = Encoding.ASCII.GetString(name);
            if (type == "Trace")
            {
                var t = new byte[48];
                Fill(t);
                short S(int i) => BinaryPrimitives.ReadInt16LittleEndian(t.AsSpan(i * 2)); // SYSTEMTIME: year, month, day of week, day, hour...
                _syncUtc = new DateTime(S(0), S(1), S(3), S(4), S(5), S(6), S(7), DateTimeKind.Utc);
                _syncTicks = BinaryPrimitives.ReadInt64LittleEndian(t.AsSpan(16));
                _frequency = Math.Max(1, BinaryPrimitives.ReadInt64LittleEndian(t.AsSpan(24)));
                _pointerSize = BinaryPrimitives.ReadInt32LittleEndian(t.AsSpan(32));
            }
            else
            {
                var size = Int();
                if (size is < 0 or > 256 * 1024 * 1024) throw new InvalidDataException($"a block of {size} bytes");
                if (_position % 4 is > 0 and var off) Fill(new byte[4 - off]);
                var block = new byte[size];
                Fill(block);
                if (type is "MetadataBlock" or "EventBlock") Events(block, type == "MetadataBlock");
                else if (type == "StackBlock") Stacks(block);
                else if (type == "SPBlock") _stacks.Clear(); // a sequence point: stack ids start anew after it
            }

            if (Byte() != 6) throw new InvalidDataException($"a {type} without its end");
        }
    }

    private void Stacks(byte[] b)
    {
        var first = BinaryPrimitives.ReadInt32LittleEndian(b);
        var count = BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(4));
        var at = 8;
        for (var i = 0; i < count; i++)
        {
            var size = BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(at));
            at += 4;
            var stack = new ulong[size / _pointerSize];
            for (var k = 0; k < stack.Length; k++)
                stack[k] = _pointerSize == 8 ? BinaryPrimitives.ReadUInt64LittleEndian(b.AsSpan(at + (k * 8))) : BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(at + (k * 4)));
            _stacks[first + i] = stack;
            at += size;
        }
    }

    private void Events(byte[] b, bool metadata)
    {
        int headerSize = BinaryPrimitives.ReadInt16LittleEndian(b);
        var compressed = (BinaryPrimitives.ReadInt16LittleEndian(b.AsSpan(2)) & 1) != 0;
        var at = headerSize;
        int kind = 0, stackId = 0, length = 0;
        long thread = 0, time = 0;

        ulong Var()
        {
            ulong v = 0;
            for (var shift = 0; ; shift += 7)
            {
                var x = b[at++];
                v |= (ulong)(x & 0x7F) << shift;
                if ((x & 0x80) == 0) return v;
            }
        }

        while (at < b.Length)
        {
            if (compressed)
            {
                // Each field is written only when it differs from the event before.
                var flags = b[at++];
                if ((flags & 1) != 0) kind = (int)Var();
                if ((flags & 2) != 0)
                {
                    Var(); // sequence number
                    Var(); // capture thread
                    Var(); // processor
                }

                if ((flags & 4) != 0) thread = (long)Var();
                if ((flags & 8) != 0) stackId = (int)Var();
                time += (long)Var();
                if ((flags & 16) != 0) at += 16; // activity
                if ((flags & 32) != 0) at += 16; // related activity
                if ((flags & 128) != 0) length = (int)Var();
            }
            else
            {
                kind = BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(at + 4)) & 0x7FFFFFFF;
                thread = BinaryPrimitives.ReadInt64LittleEndian(b.AsSpan(at + 12));
                stackId = BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(at + 32));
                time = BinaryPrimitives.ReadInt64LittleEndian(b.AsSpan(at + 36));
                length = BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(at + 76));
                at += 80;
            }

            if (length < 0 || at + length > b.Length) throw new InvalidDataException("an event longer than its block");
            var payload = b.AsSpan(at, length);
            at += length;
            if (!compressed && at % 4 is > 0 and var off) at += 4 - off;

            if (metadata)
            {
                // What an event kind is: its number in this stream, its provider and its id there.
                var number = BinaryPrimitives.ReadInt32LittleEndian(payload);
                var provider = Text(payload[4..], out var used);
                _kinds[number] = (provider, BinaryPrimitives.ReadInt32LittleEndian(payload[(4 + used)..]));
                continue;
            }

            if (!_kinds.TryGetValue(kind, out var what)) continue;
            var at0 = _syncUtc + TimeSpan.FromSeconds((time - _syncTicks) / (double)_frequency);
            _onEvent(new Event(what.provider, what.id, at0, thread, payload.ToArray(), _stacks.GetValueOrDefault(stackId) ?? []));
        }
    }

    /// <summary>A zero-terminated UTF-16 text at the start of <paramref name="b"/>, and how many bytes it took.</summary>
    public static string Text(ReadOnlySpan<byte> b, out int used)
    {
        var end = 0;
        while (end + 1 < b.Length && (b[end] != 0 || b[end + 1] != 0)) end += 2;
        used = Math.Min(end + 2, b.Length);
        return Encoding.Unicode.GetString(b[..end]);
    }
}
