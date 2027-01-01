using System.Diagnostics;
using System.Runtime.InteropServices;

namespace AgentProbe.Native;

/// <summary>
/// A command or a job together with everything it starts, held by Windows in a job object, so that ending it finds a
/// program whose own parent has ended already (`cmd /c start /b ...`): by parent ids alone that one is not found and
/// runs on. Closing it ends nothing: what a command left running goes on.
/// </summary>
internal sealed partial class ProcessGroup : IDisposable
{
    private readonly Process _process;
    private readonly long _startedAfter = DateTime.UtcNow.AddSeconds(-5).ToFileTimeUtc(); // what it starts is younger than this
    private readonly object _gate = new();
    private nint _job;

    /// <summary>Taken right after the start: a program needs far longer than that to start another one.</summary>
    public ProcessGroup(Process process)
    {
        _process = process;
        _job = CreateJobObjectW(0, 0);
        if (_job == 0) return;
        try
        {
            if (AssignProcessToJobObject(_job, process.Handle)) return;
        }
        catch (InvalidOperationException)
        {
            // it has ended already
        }

        Win32.CloseHandle(_job);
        _job = 0;
    }

    /// <summary>Ends the process and everything it started. Returns what is still there afterwards, as "name(pid)".</summary>
    public List<string> Kill()
    {
        lock (_gate)
        {
            // Those that parent ids lead to as well: one started before the group was made is not in it.
            var under = new List<ProcessEntry>();
            try
            {
                under = ProcessSnapshot.Descendants(ProcessSnapshot.Take(), _process.Id, _startedAfter);
                if (!_process.HasExited) _process.Kill(entireProcessTree: true);
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or AggregateException)
            {
                // gone, or some could not be ended: what is left is looked at below
            }

            if (_job != 0) TerminateJobObject(_job, unchecked((uint)-1));

            // Windows ends them a moment after it was asked to.
            for (var i = 0; ; i++)
            {
                var inGroup = Members();
                var left = ProcessSnapshot.Take().Where(p => inGroup.Contains(p.Pid) || under.Any(u => u.Pid == p.Pid && u.CreateTime == p.CreateTime) || (p.Pid == _process.Id && p.CreateTime >= _startedAfter && !Ended())).ToList();
                if (left.Count == 0 || i == 20) return left.Select(p => $"{p.Name}({p.Pid})").ToList();
                Thread.Sleep(100);
            }
        }
    }

    private bool Ended()
    {
        try
        {
            return _process.HasExited;
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }

    private unsafe HashSet<int> Members()
    {
        if (_job == 0) return [];
        const int most = 1000;
        var list = new nuint[most + 1]; // JOBOBJECT_BASIC_PROCESS_ID_LIST: two counts of 4 bytes, then the ids
        fixed (nuint* p = list)
        {
            // False with "more data" when there are more than fit: the ones that do are in the list all the same.
            _ = QueryInformationJobObject(_job, 3, p, (uint)(list.Length * sizeof(nuint)), out _);
            var count = Math.Min(((uint*)p)[1], most);
            return list.Skip(1).Take((int)count).Select(id => (int)id).ToHashSet();
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_job != 0) Win32.CloseHandle(_job);
            _job = 0;
        }
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint CreateJobObjectW(nint attributes, nint name);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AssignProcessToJobObject(nint job, nint process);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool TerminateJobObject(nint job, uint exitCode);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool QueryInformationJobObject(nint job, int infoClass, void* info, uint length, out uint returned);
}
