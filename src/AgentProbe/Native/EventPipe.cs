using System.Buffers.Binary;
using System.IO.Pipes;
using System.Security.Principal;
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

    /// <summary>It took the request and has not answered: it is stopped by a debugger or frozen. It may still answer, when it runs on.</summary>
    public sealed class NoAnswerException(string message) : IOException(message);

    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(3);

    private readonly int _pid;
    private readonly NamedPipeClientStream _pipe;
    private readonly Action<Event> _onEvent;
    private readonly CancellationTokenSource _stop = new(); // ends the reading, also in the middle of a wait for a quiet process
    private readonly TaskCompletionSource _answered = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private Thread? _reader;
    private ulong _id; // the runtime's number of the session, to end it by
    private bool _givenUp; // nobody waits for the answer any more
    private int _ending;
    private long _lost;
    private readonly byte[] _small = new byte[8];
    private long _position; // in the stream, for the alignment of its blocks

    private readonly Dictionary<int, (string provider, int id)> _kinds = [];
    private readonly Dictionary<int, ulong[]> _stacks = [];
    private DateTime _syncUtc;
    private long _syncTicks, _frequency = 1;
    private int _pointerSize = 8;

    private readonly Dictionary<long, int> _sequence = []; // by the thread that wrote: the number of its last event

    private EventPipe(int pid, Action<Event> onEvent) => (_pid, _pipe, _onEvent) = (pid, Open(pid), onEvent);

    // Any program can make a pipe of this name: it learns who asks, and cannot act in their name.
    private static NamedPipeClientStream Open(int pid) => new(".", $"dotnet-diagnostic-{pid}", PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);

    /// <summary>Events the runtime dropped because they came faster than they were read: at least so many, as a gap in their numbers shows only when a later one comes.</summary>
    public long Lost => Interlocked.Read(ref _lost);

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
    /// <param name="onEnd">Called with the reason when the events end by themselves, not by <see cref="Dispose"/>.</param>
    /// <param name="late">Given the session when the process answers after all, later than this waits for it (without it, that session is ended).</param>
    /// <exception cref="IOException">The process does not answer (<see cref="NoAnswerException"/>), or refused.</exception>
    public static EventPipe Start(int pid, IReadOnlyList<(string name, ulong keywords, uint level)> providers, Action<Event> onEvent, Action<string>? onEnd = null, string? arguments = null, Action<EventPipe>? late = null)
    {
        var session = new EventPipe(pid, onEvent);
        try
        {
            session._pipe.Connect(2000);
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

            using var limit = new CancellationTokenSource(Patience);
            session._pipe.WriteAsync(Message(0x03, body.ToArray()), limit.Token).AsTask().GetAwaiter().GetResult(); // CollectTracing2
        }
        catch (Exception ex) when (ex is TimeoutException or OperationCanceledException or UnauthorizedAccessException)
        {
            session._pipe.Dispose();
            throw new IOException(ex is UnauthorizedAccessException ? ex.Message : "it does not answer (stopped by a debugger, or frozen?)", ex);
        }
        catch
        {
            session._pipe.Dispose();
            throw;
        }

        session._reader = new Thread(() => session.Run(onEnd, late)) { IsBackground = true, Name = "eventpipe-" + pid };
        session._reader.Start();

        // A process that stands still takes the request and answers when it runs on, which may be never.
        if (!((IAsyncResult)session._answered.Task).AsyncWaitHandle.WaitOne(Patience))
        {
            lock (session._answered)
            {
                session._givenUp = !session._answered.Task.IsCompleted;
                if (session._givenUp) throw new NoAnswerException("it does not answer (stopped by a debugger, or frozen?)");
            }
        }

        session._answered.Task.GetAwaiter().GetResult(); // throws what went wrong
        return session;
    }

    /// <summary>The thread of a session: the answer, then the events until they end.</summary>
    private void Run(Action<string>? onEnd, Action<EventPipe>? late)
    {
        var why = "the process ended";
        var mine = false; // what went wrong is told to whoever waits in Start
        try
        {
            try
            {
                _id = Answer(_pipe, _stop.Token) is { Length: >= 8 } id ? BinaryPrimitives.ReadUInt64LittleEndian(id) : 0;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                lock (_answered)
                {
                    mine = !_givenUp;
                    if (mine) _answered.SetException(ex as IOException ?? new IOException(ex.Message, ex));
                }

                if (!mine) why = ex.Message;
                return;
            }

            lock (_answered)
            {
                if (!_givenUp) _answered.SetResult();
            }

            if (_givenUp)
            {
                if (late != null) late(this);
                else ThreadPool.QueueUserWorkItem(_ => Dispose()); // ended while it is read here
            }

            Read();
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
            // the process ended, or the session was stopped
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Whatever it sent: the pipe can be another program's, and nothing it says may end this one.
            why = "its event stream could not be read: " + ex.Message;
        }
        finally
        {
            _pipe.Dispose();
            if (!mine && Volatile.Read(ref _ending) == 0) onEnd?.Invoke(why);
        }
    }

    private static byte[] Message(byte command, byte[] body)
    {
        var message = new byte[20 + body.Length];
        Encoding.ASCII.GetBytes("DOTNET_IPC_V1\0").CopyTo(message, 0);
        BinaryPrimitives.WriteUInt16LittleEndian(message.AsSpan(14), (ushort)message.Length);
        message[16] = 0x02; // EventPipe
        message[17] = command;
        body.CopyTo(message, 20);
        return message;
    }

    /// <summary>Reads the answer to a command; what came with it.</summary>
    private static byte[] Answer(NamedPipeClientStream pipe, CancellationToken ct)
    {
        var head = new byte[20];
        pipe.ReadExactlyAsync(head, ct).AsTask().GetAwaiter().GetResult();
        var length = BinaryPrimitives.ReadUInt16LittleEndian(head.AsSpan(14));
        if (!head.AsSpan(0, 13).SequenceEqual("DOTNET_IPC_V1"u8) || length < 20) throw new IOException("what answers there is not a .NET runtime");
        var rest = new byte[length - 20];
        pipe.ReadExactlyAsync(rest, ct).AsTask().GetAwaiter().GetResult();
        if (head[16] != 0xFF || head[17] != 0) throw new IOException($"the runtime refused the session (0x{(rest.Length >= 4 ? BinaryPrimitives.ReadUInt32LittleEndian(rest) : 0):X8})");
        return rest;
    }

    /// <summary>
    /// Ends the session and waits a moment for its last events. The runtime is asked to: it notices a reader that is
    /// gone only at the next event, so a quiet program would keep the session, and it takes no more than 64.
    /// </summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _ending, 1) != 0) return;
        if (_id != 0 && _reader is { IsAlive: true })
        {
            try
            {
                using var pipe = Open(_pid);
                using var limit = new CancellationTokenSource(1000);
                pipe.Connect(500);
                var id = new byte[8];
                BinaryPrimitives.WriteUInt64LittleEndian(id, _id);
                pipe.WriteAsync(Message(0x01, id), limit.Token).AsTask().GetAwaiter().GetResult(); // StopTracing
                Answer(pipe, limit.Token);
                _reader.Join(1000);
            }
            catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException or UnauthorizedAccessException)
            {
                // it ended, or stands still: without a reader the session ends at its next event
            }
        }

        _stop.Cancel();
    }

    // ---- the stream

    private void Fill(byte[] into, int count)
    {
        _pipe.ReadExactlyAsync(into.AsMemory(0, count), _stop.Token).AsTask().GetAwaiter().GetResult();
        _position += count;
    }

    private void Fill(byte[] into) => Fill(into, into.Length);

    private byte Byte()
    {
        Fill(_small, 1);
        return _small[0];
    }

    private int Int()
    {
        Fill(_small, 4);
        return BinaryPrimitives.ReadInt32LittleEndian(_small);
    }

    private void Read()
    {
        var magic = new byte[8];
        Fill(magic);
        if (Encoding.ASCII.GetString(magic) != "Nettrace") throw new InvalidDataException("not a nettrace stream");
        Fill(new byte[Math.Clamp(Int(), 0, 256)]); // "!FastSerialization.1"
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
                else if (type == "SPBlock")
                {
                    _stacks.Clear(); // a sequence point: stack ids start anew after it
                    for (var i = 0; i < BinaryPrimitives.ReadInt32LittleEndian(block.AsSpan(8)); i++) // and the number each thread had come to
                        Sequence(BinaryPrimitives.ReadInt64LittleEndian(block.AsSpan(12 + (12 * i))), BinaryPrimitives.ReadInt32LittleEndian(block.AsSpan(20 + (12 * i))));
                }
            }

            if (Byte() != 6) throw new InvalidDataException($"a {type} without its end");
        }
    }

    /// <summary>The runtime numbers the events of each thread, also those it then has no room for: a gap is what was dropped.</summary>
    private void Sequence(long thread, int number, bool isEvent = false)
    {
        var last = _sequence.GetValueOrDefault(thread);
        var missing = unchecked(number - last) - (isEvent ? 1 : 0);
        if (missing > 0) Interlocked.Add(ref _lost, missing);
        if (missing >= 0) _sequence[thread] = number;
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
        int kind = 0, stackId = 0, length = 0, sequence = 0;
        long thread = 0, writer = 0, time = 0;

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
                    sequence += (int)Var() + 1; // what is written is how many numbers were skipped
                    writer = (long)Var(); // the thread that wrote it
                    Var(); // processor
                }
                else if (kind != 0)
                {
                    sequence++;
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
                sequence = BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(at + 8));
                thread = BinaryPrimitives.ReadInt64LittleEndian(b.AsSpan(at + 12));
                writer = BinaryPrimitives.ReadInt64LittleEndian(b.AsSpan(at + 20));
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

            Sequence(writer, sequence, isEvent: true);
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
