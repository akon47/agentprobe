using System.Runtime.InteropServices;

namespace AgentProbe.Native;

/// <summary>
/// Sound devices and the programs that have a stream open on them, with their level meters (the ones the volume mixer
/// shows). Used from one thread with COM initialized; the interfaces are called through their vtables.
/// </summary>
internal sealed unsafe partial class AudioMeters : IDisposable
{
    internal sealed class Stream
    {
        public nint Meter;
        public nint Control;
        public string Id = "";
        public int Pid;
        public bool SystemSounds;
        public float Volume = 1;
        public bool Muted;
        public bool Active;

        public float Peak() => Meter == 0 ? 0 : ReadPeak(Meter) ?? 0;

        public void Refresh()
        {
            int state;
            Active = ((delegate* unmanaged[Stdcall]<nint, int*, int>)Slot(Control, 3))(Control, &state) == 0 && state == 1; // AudioSessionStateActive
        }
    }

    internal sealed class Endpoint
    {
        public string Name = "";
        public bool Capture;
        public bool Default;
        public float Volume;
        public bool Muted;
        public nint Meter;
        public nint Manager;
        public nint Device;
        public List<Stream> Streams = [];

        /// <summary>Its meter stopped answering: it was unplugged, switched off or taken over.</summary>
        public bool Lost { get; private set; }

        public float Peak()
        {
            if (Meter == 0 || Lost) return 0;
            var peak = ReadPeak(Meter);
            Lost = peak == null;
            return peak ?? 0;
        }
    }

    private readonly List<nint> _owned = [];

    public List<Endpoint> Endpoints { get; } = [];

    /// <summary>The active devices, playing and recording. <paramref name="error"/> says why there are none, when it is not that there are none.</summary>
    public static AudioMeters? Open(out string? error)
    {
        error = null;
        _ = CoInitializeEx(0, 0);
        var clsid = new Guid("BCDE0395-E52F-467C-8E3D-C4579291692E");
        var iid = new Guid("A95664D2-9614-4F35-A746-DE8DB63617E6");
        nint enumerator;
        var hr = CoCreateInstance(&clsid, 0, 1 | 4, &iid, &enumerator);
        if (hr != 0)
        {
            error = $"Windows' sound service does not answer (0x{hr:X8})";
            return null;
        }

        var result = new AudioMeters();
        result._owned.Add(enumerator);
        foreach (var flow in new[] { 0, 1 }) // eRender, eCapture
        {
            var defaultId = "";
            nint device;
            if (((delegate* unmanaged[Stdcall]<nint, int, int, nint*, int>)Slot(enumerator, 4))(enumerator, flow, 0, &device) == 0)
            {
                defaultId = Id(device);
                Marshal.Release(device);
            }

            nint collection;
            if (((delegate* unmanaged[Stdcall]<nint, int, int, nint*, int>)Slot(enumerator, 3))(enumerator, flow, 1, &collection) != 0) continue; // DEVICE_STATE_ACTIVE
            result._owned.Add(collection);
            uint count;
            if (((delegate* unmanaged[Stdcall]<nint, uint*, int>)Slot(collection, 3))(collection, &count) != 0) continue;
            for (uint i = 0; i < count; i++)
            {
                if (((delegate* unmanaged[Stdcall]<nint, uint, nint*, int>)Slot(collection, 4))(collection, i, &device) != 0) continue;
                result._owned.Add(device);
                result.Endpoints.Add(result.Read(device, flow == 1, defaultId));
            }
        }

        return result;
    }

    private Endpoint Read(nint device, bool capture, string defaultId)
    {
        var e = new Endpoint { Device = device, Capture = capture, Name = FriendlyName(device), Default = Id(device) == defaultId && defaultId.Length > 0, Meter = Activate(device, "C02216F6-8C67-4B5B-9D00-D008E73E0064") };
        var volume = Activate(device, "5CDF2C82-841E-4546-9722-0CF74078229A");
        if (volume != 0)
        {
            float v;
            int muted;
            if (((delegate* unmanaged[Stdcall]<nint, float*, int>)Slot(volume, 9))(volume, &v) == 0) e.Volume = v;
            if (((delegate* unmanaged[Stdcall]<nint, int*, int>)Slot(volume, 15))(volume, &muted) == 0) e.Muted = muted != 0;
        }

        e.Manager = Activate(device, "77AA99A0-1BD6-484F-8BC7-2C654C9A9B6F");
        LookForStreams(e);
        return e;
    }

    /// <summary>Adds the streams that were opened on the device since the last look, and returns those.</summary>
    public List<Stream> LookForStreams(Endpoint e)
    {
        var fresh = new List<Stream>();
        nint sessions;
        if (e.Manager == 0 || ((delegate* unmanaged[Stdcall]<nint, nint*, int>)Slot(e.Manager, 5))(e.Manager, &sessions) != 0) return fresh;
        _owned.Add(sessions);
        int n;
        if (((delegate* unmanaged[Stdcall]<nint, int*, int>)Slot(sessions, 3))(sessions, &n) != 0) return fresh;
        for (var i = 0; i < n; i++)
        {
            nint session;
            if (((delegate* unmanaged[Stdcall]<nint, int, nint*, int>)Slot(sessions, 4))(sessions, i, &session) != 0) continue;
            _owned.Add(session);
            var control = Query(session, "BFB7FF88-7239-4FC9-8FA2-07C950BE9C6D");
            if (control == 0) continue;
            var id = "";
            nint text;
            if (((delegate* unmanaged[Stdcall]<nint, nint*, int>)Slot(control, 13))(control, &text) == 0)
            {
                id = Marshal.PtrToStringUni(text) ?? "";
                Marshal.FreeCoTaskMem(text);
            }

            if (id.Length > 0 && e.Streams.Any(x => x.Id == id)) continue;
            var s = new Stream { Id = id, Control = control, Meter = Query(session, "C02216F6-8C67-4B5B-9D00-D008E73E0064") };
            uint pid;
            _ = ((delegate* unmanaged[Stdcall]<nint, uint*, int>)Slot(control, 14))(control, &pid);
            s.Pid = (int)pid;
            if (s.Pid == Environment.ProcessId) continue; // the loopback this measures with
            s.SystemSounds = ((delegate* unmanaged[Stdcall]<nint, int>)Slot(control, 15))(control) == 0;
            var simple = Query(session, "87CE5498-68D6-44E5-9215-6DA47EF883D8");
            if (simple != 0)
            {
                float v;
                int muted;
                if (((delegate* unmanaged[Stdcall]<nint, float*, int>)Slot(simple, 4))(simple, &v) == 0) s.Volume = v;
                if (((delegate* unmanaged[Stdcall]<nint, int*, int>)Slot(simple, 6))(simple, &muted) == 0) s.Muted = muted != 0;
            }

            s.Refresh();
            e.Streams.Add(s);
            fresh.Add(s);
        }

        return fresh;
    }

    public AudioLoopback? Listen(Endpoint e) => AudioLoopback.Open(e.Device, Activate, _owned.Add);

    private static float? ReadPeak(nint meter)
    {
        float peak;
        return ((delegate* unmanaged[Stdcall]<nint, float*, int>)Slot(meter, 3))(meter, &peak) == 0 ? peak : null;
    }

    private static void* Slot(nint com, int index) => (*(void***)com)[index];

    private nint Activate(nint device, string iid)
    {
        var id = new Guid(iid);
        nint result;
        if (((delegate* unmanaged[Stdcall]<nint, Guid*, uint, nint, nint*, int>)Slot(device, 3))(device, &id, 1 | 4, 0, &result) != 0) return 0;
        _owned.Add(result);
        return result;
    }

    private nint Query(nint com, string iid)
    {
        var id = new Guid(iid);
        if (Marshal.QueryInterface(com, in id, out var result) != 0) return 0;
        _owned.Add(result);
        return result;
    }

    private static string Id(nint device)
    {
        nint text;
        if (((delegate* unmanaged[Stdcall]<nint, nint*, int>)Slot(device, 5))(device, &text) != 0) return "";
        var id = Marshal.PtrToStringUni(text) ?? "";
        Marshal.FreeCoTaskMem(text);
        return id;
    }

    private static string FriendlyName(nint device)
    {
        nint store;
        if (((delegate* unmanaged[Stdcall]<nint, uint, nint*, int>)Slot(device, 4))(device, 0, &store) != 0) return "?";
        var key = stackalloc byte[20]; // PKEY_Device_FriendlyName
        *(Guid*)key = new Guid("a45c254e-df1c-4efd-8020-67d146a850e0");
        *(uint*)(key + 16) = 14;
        var value = stackalloc byte[24]; // PROPVARIANT
        new Span<byte>(value, 24).Clear();
        var name = "?";
        if (((delegate* unmanaged[Stdcall]<nint, byte*, byte*, int>)Slot(store, 5))(store, key, value) == 0)
        {
            if (*(ushort*)value == 31) name = Marshal.PtrToStringUni(*(nint*)(value + 8)) ?? "?"; // VT_LPWSTR
            _ = PropVariantClear(value);
        }

        Marshal.Release(store);
        return name;
    }

    public void Dispose()
    {
        for (var i = _owned.Count - 1; i >= 0; i--) Marshal.Release(_owned[i]);
        _owned.Clear();
    }

    [LibraryImport("ole32.dll")]
    private static partial int CoInitializeEx(nint reserved, uint model);

    [LibraryImport("ole32.dll")]
    private static partial int CoCreateInstance(Guid* clsid, nint outer, uint context, Guid* iid, nint* result);

    [LibraryImport("ole32.dll")]
    private static partial int PropVariantClear(byte* value);
}
