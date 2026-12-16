using System.Runtime.InteropServices;

namespace AgentProbe.Native;

/// <summary>
/// The samples Windows sends to a playback device, looked at for their level only (nothing is kept). The mixer's
/// level meter falls slowly after a sound ends, so it hides a break of a tenth of a second; the samples do not.
/// </summary>
internal sealed unsafe class AudioLoopback
{
    private const float Silence = 0.001f; // -60 dB
    private const double Shortest = 0.010;

    private nint _client, _capture;
    private int _channels, _rate, _bits;
    private bool _float;
    private double _zero = -1;      // Windows' clock at the first Read, in seconds
    private double _lastSound = -1; // the end of the last block with sound in it

    public List<(double at, double length)> Gaps { get; } = [];

    public double FirstSound { get; private set; } = -1;

    public double LastSound => _lastSound;

    public float Peak { get; private set; }

    /// <summary>Starts listening to a device. Null when Windows does not let it (another program has the device exclusively, an unusual format).</summary>
    public static AudioLoopback? Open(nint device, Func<nint, string, nint> activate, Action<nint> own)
    {
        var client = activate(device, "1CB9AD4C-DBFA-4C32-B178-C2F568A703B2");
        if (client == 0) return null;
        byte* format;
        if (((delegate* unmanaged[Stdcall]<nint, byte**, int>)Slot(client, 8))(client, &format) != 0) return null;
        try
        {
            var tag = *(ushort*)format;
            var result = new AudioLoopback
            {
                _client = client, _channels = *(ushort*)(format + 2), _rate = *(int*)(format + 4), _bits = *(ushort*)(format + 14),
                _float = tag == 3 || (tag == 0xFFFE && *(int*)(format + 24) == 3),
            };
            if (!(result._float && result._bits == 32) && !(!result._float && result._bits == 16)) return null;

            // Shared mode, AUDCLNT_STREAMFLAGS_LOOPBACK, room for one second.
            if (((delegate* unmanaged[Stdcall]<nint, int, uint, long, long, byte*, nint, int>)Slot(client, 3))(client, 0, 0x00020000, 10_000_000, 0, format, 0) != 0) return null;
            var iid = new Guid("C8ADBD64-E71E-48A0-A4DE-185C395CD317");
            nint capture;
            if (((delegate* unmanaged[Stdcall]<nint, Guid*, nint*, int>)Slot(client, 14))(client, &iid, &capture) != 0) return null;
            own(capture);
            result._capture = capture;
            return ((delegate* unmanaged[Stdcall]<nint, int>)Slot(client, 10))(client) == 0 ? result : null;
        }
        finally
        {
            Marshal.FreeCoTaskMem((nint)format);
        }
    }

    /// <summary>Takes what has been played since the last call. <paramref name="start"/>: Windows' performance clock when the measurement began, in seconds.</summary>
    public void Read(double start)
    {
        _zero = start;
        uint frames;
        while (((delegate* unmanaged[Stdcall]<nint, uint*, int>)Slot(_capture, 5))(_capture, &frames) == 0 && frames > 0)
        {
            byte* data;
            uint count, flags;
            ulong position, clock;
            if (((delegate* unmanaged[Stdcall]<nint, byte**, uint*, uint*, ulong*, ulong*, int>)Slot(_capture, 3))(_capture, &data, &count, &flags, &position, &clock) != 0) return;
            if ((flags & 2) == 0) Look(data, (int)count, (clock / 1e7) - _zero); // not AUDCLNT_BUFFERFLAGS_SILENT; when nothing plays there are no packets at all
            _ = ((delegate* unmanaged[Stdcall]<nint, uint, int>)Slot(_capture, 4))(_capture, count);
        }
    }

    private void Look(byte* data, int frames, double at)
    {
        var block = Math.Max(1, _rate / 1000); // a millisecond
        for (var from = 0; from < frames; from += block)
        {
            var to = Math.Min(frames, from + block);
            float peak = 0;
            for (var i = from * _channels; i < to * _channels; i++) peak = Math.Max(peak, _float ? Math.Abs(((float*)data)[i]) : Math.Abs(((short*)data)[i] / 32768f));
            if (peak <= Silence) continue;
            Peak = Math.Max(Peak, peak);
            var t = at + ((double)from / _rate);
            if (FirstSound < 0) FirstSound = t;
            else if (t - _lastSound >= Shortest) Gaps.Add((_lastSound, t - _lastSound));
            _lastSound = Math.Max(_lastSound, at + ((double)to / _rate));
        }
    }

    public void Stop() => _ = ((delegate* unmanaged[Stdcall]<nint, int>)Slot(_client, 11))(_client);

    private static void* Slot(nint com, int index) => (*(void***)com)[index];
}
