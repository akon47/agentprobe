using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using AgentProbe.Native;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>
/// The pictures programs hand to Windows (IDXGISwapChain::Present and its Direct3D 9 counterpart), from the events
/// both write for every call: what `fps --presents` counts. The same source PresentMon begins with.
/// </summary>
internal static class PresentTrace
{
    private static string SessionName => "agentprobe-presents" + AppInfo.Instance + Target.LocalSession.Suffix;
    private static readonly Guid Dxgi = new("CA11C036-0102-4A2D-A6AD-F03CFED5D3C9");
    private static readonly Guid D3D9 = new("783ACA0A-790E-4D7F-8451-AA850511C6B9");

    /// <param name="At">When the call began, in 100 ns.</param>
    /// <param name="Took">How long the program was in it, in 100 ns; -1 while its end is not known.</param>
    /// <param name="Sync">The sync interval asked for (0: do not wait for the screen), -1 where the event does not say.</param>
    public sealed record Present(int Pid, ulong Chain, bool D3D9, long At, int Sync)
    {
        public long Took { get; set; } = -1;
    }

    private static List<Present> _presents = [];
    private static readonly Dictionary<int, Present> Open = []; // by thread: a call begins and ends on the same one

    /// <summary>One measurement at a time: the session has one name.</summary>
    private static readonly SemaphoreSlim One = new(1, 1);

    /// <returns>Also from when to when it was listened, in the time of <see cref="Present.At"/>.</returns>
    public static async Task<(List<Present> presents, string? lost, string? problem, long from, long to)> WatchAsync(TimeSpan length, CancellationToken ct)
    {
        await One.WaitAsync(ct);
        try
        {
            _presents = [];
            Open.Clear();
            if (Begin(out var session, out var trace) is { } problem) return ([], null, problem, 0, 0);
            var pump = new Thread(() => Pump(trace)) { IsBackground = true, Name = "etw-presents" };
            pump.Start();
            string? lost;
            var from = DateTime.UtcNow.ToFileTimeUtc();
            long to;
            try
            {
                await Task.Delay(length, ct);
            }
            finally
            {
                to = DateTime.UtcNow.ToFileTimeUtc();
                lost = End(session);
                pump.Join(5000); // what is still in the buffers is delivered first
                AccessTracer.CloseTrace(trace);
            }

            return (_presents, lost, null, from, to);
        }
        finally
        {
            One.Release();
        }
    }

    private static unsafe string? Begin(out ulong session, out ulong trace)
    {
        trace = 0;
        var size = 120 + ((SessionName.Length + 1) * 2);
        var props = (byte*)NativeMemory.AllocZeroed((nuint)size);
        try
        {
            AccessTracer.Fill(props, size);
            var rc = AccessTracer.StartTraceW(out session, SessionName, props);
            if (rc == 183) // left by a run that was killed
            {
                AccessTracer.Fill(props, size);
                AccessTracer.ControlTraceW(0, SessionName, props, 1);
                AccessTracer.Fill(props, size);
                rc = AccessTracer.StartTraceW(out session, SessionName, props);
            }

            if (rc == 5) return "Windows allows it only for an administrator or a member of its group \"Performance Log Users\" (`elevate` asks the person there). `fps` without --presents needs no rights";
            if (rc != 0) return $"the trace session could not be started (error {rc})";
            var (dxgi, d3d9) = (Dxgi, D3D9);
            var one = AccessTracer.EnableOnly(session, &dxgi, [0x2A, 0x2B, 0x37, 0x38]);
            var two = AccessTracer.EnableOnly(session, &d3d9, [1, 2]);
            if (one != 0 && two != 0)
            {
                End(session);
                return $"Windows refused the events of DXGI and Direct3D 9 (error {one})";
            }

            var logfile = (byte*)NativeMemory.AllocZeroed(448);
            fixed (char* name = SessionName)
            {
                *(char**)(logfile + 8) = name;
                *(uint*)(logfile + 28) = 0x00000100 | 0x10000000; // real time, event records
                *(delegate* unmanaged[Stdcall]<byte*, void>*)(logfile + 424) = &OnEvent;
                trace = AccessTracer.OpenTraceW(logfile);
            }

            NativeMemory.Free(logfile);
            if (trace is not (ulong.MaxValue or 0xFFFFFFFF)) return null;
            var error = Marshal.GetLastPInvokeError();
            End(session);
            return $"the trace session could not be read (error {error})";
        }
        finally
        {
            NativeMemory.Free(props);
        }
    }

    private static unsafe void Pump(ulong trace) => AccessTracer.ProcessTrace(&trace, 1, 0, 0);

    /// <summary>Ends the session; returns what it lost ("12 events"), or null.</summary>
    private static unsafe string? End(ulong session)
    {
        var size = 120 + ((SessionName.Length + 1) * 2);
        var props = (byte*)NativeMemory.AllocZeroed((nuint)size);
        AccessTracer.Fill(props, size);
        AccessTracer.ControlTraceW(session, null, props, 1);
        var (events, buffers) = (*(uint*)(props + 88), *(uint*)(props + 100)); // EventsLost, RealTimeBuffersLost
        NativeMemory.Free(props);
        return events + buffers == 0 ? null : string.Join(" and ", new[] { events > 0 ? $"{events} events" : "", buffers > 0 ? $"{buffers} buffers full of events" : "" }.Where(s => s.Length > 0));
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static unsafe void OnEvent(byte* record)
    {
        try
        {
            var d3d9 = new ReadOnlySpan<byte>(record + 24, 16).SequenceEqual(MemoryMarshal.AsBytes(new ReadOnlySpan<Guid>(in D3D9)));
            if (!d3d9 && !new ReadOnlySpan<byte>(record + 24, 16).SequenceEqual(MemoryMarshal.AsBytes(new ReadOnlySpan<Guid>(in Dxgi)))) return;
            var id = *(ushort*)(record + 40);
            var (tid, pid, at) = (*(int*)(record + 8), *(int*)(record + 12), *(long*)(record + 16));
            if (id is 1 or 0x2A or 0x37)
            {
                Open.Remove(tid);
                var flags = AccessTracer.Number(record, "Flags");
                if (!d3d9 && (flags & 1) != 0) return; // DXGI_PRESENT_TEST: only asks whether it could
                var chain = stackalloc byte[16];
                *(ulong*)chain = 0;
                AccessTracer.Property(record, d3d9 ? "pSwapchain" : "pIDXGISwapChain", chain, 16, out _);
                var p = new Present(pid, *(ulong*)chain, d3d9, at, d3d9 ? -1 : (int)AccessTracer.Number(record, "SyncInterval"));
                Open[tid] = p;
                _presents.Add(p);
            }
            else if (Open.Remove(tid, out var p))
            {
                p.Took = at - p.At;
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // never into ETW
        }
    }
}
