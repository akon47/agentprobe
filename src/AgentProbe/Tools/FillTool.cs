using System.Runtime.InteropServices;
using AgentProbe.Target;
using AgentProbe.Util;

namespace AgentProbe.Tools;

/// <summary>
/// "The disk is full" for a test: the free space of a drive is taken by one file that nothing is written into (its
/// clusters are only reserved), and given back when the file is closed. Windows deletes it with its last handle, so it
/// is gone even when agentprobe is killed.
/// </summary>
internal sealed partial class DiskFill : IDisposable
{
    private readonly FileStream _file;
    private readonly Timer _timer;
    private readonly string _root;
    private long _taken;

    public DiskFill(string folder, string root, long leave)
    {
        (_root, Leave) = (root, leave);
        Path = System.IO.Path.Combine(folder, $"{AppInfo.Name}-fill-{Guid.NewGuid().ToString("N")[..8]}.tmp");
        _file = new FileStream(Path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read, 1, FileOptions.DeleteOnClose);
        try
        {
            Take();
        }
        catch
        {
            _file.Dispose();
            throw;
        }

        _timer = new Timer(_ =>
        {
            try
            {
                Take(); // space that something else gave back meanwhile
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
                // the next look
            }
        }, null, 1000, 1000);
    }

    public string Path { get; }

    public long Leave { get; }

    public long Taken => _taken;

    private void Take()
    {
        lock (_file)
        {
            for (var i = 0; i < 4; i++)
            {
                var more = new DriveInfo(_root).AvailableFreeSpace - Leave;
                if (more < 1 << 20) return;
                var size = _taken + more;
                if (!SetFileInformationByHandle(_file.SafeFileHandle, 5, in size, 8)) // FileAllocationInfo: reserves, writes nothing
                    throw new IOException($"Windows did not reserve {Format.Bytes(more)} (error {Marshal.GetLastPInvokeError()})");
                _taken = size;
            }
        }
    }

    public void Dispose()
    {
        _timer.Dispose();
        lock (_file) _file.Dispose();
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetFileInformationByHandle(SafeHandle file, int kind, in long size, uint length);
}

internal static class FillTools
{
    public static IEnumerable<Tool> Tools =>
    [
        new("fill", "Run", "Make a drive nearly full for a test: the app meets \"there is not enough space on the disk\"",
            """
            fill <drive or folder> --leave 10MB [--for 2m]
            fill --off
              Takes the free space of the drive but for --leave, with one file that is only reserved, not written, so it
              takes a moment and does not wear the disk. Free space that appears meanwhile is taken too; what the app
              writes comes out of what was left. Given back after --for, at `fill --off` and at the end of the session;
              Windows deletes the file even when agentprobe is killed.
              The drive Windows runs from needs --for of at most 10 minutes and --leave of at least 200MB: Windows and
              every other program there meet the full disk too. A drive or folder only the app uses is the better test.
            """, (ctx, args) => Task.FromResult(Fill(ctx, args))),
    ];

    private static readonly object Gate = new();
    private static (DiskFill fill, Action undo, Timer? timer)? _now;

    private static int Fill(ToolContext ctx, string[] args)
    {
        var a = ArgParser.Parse(args, "off");
        if (a.Flag("off"))
        {
            if (End(ctx.Runtime) is not { } text) return ctx.Fail("fill --off: this session has filled no drive.");
            ctx.Out.WriteLine(text);
            return 0;
        }

        if (a.Positionals.Count != 1) return ctx.Fail("fill: which drive or folder? For example: fill D: --leave 10MB --for 2m");
        var place = a.Positionals[0].Length == 2 && a.Positionals[0][1] == ':' ? a.Positionals[0] + "\\" : ctx.Runtime.ResolvePath(a.Positionals[0]);
        if (!Directory.Exists(place)) return ctx.Fail($"fill: {place} is not a drive or folder on the target. Nothing was changed.");
        if (a.Get("leave") is not { } leaveText || ControlTools.ParseSize(leaveText) is not { } leave || leave < 0) return ctx.Fail("fill: --leave says how much stays free, such as 10MB. Nothing was changed.");
        var time = a.GetDuration("for");
        var root = Path.GetPathRoot(Path.GetFullPath(place))!;
        if (!root.Contains(':')) return ctx.Fail("fill: only a drive of the target itself, not a network share. Nothing was changed.");
        if (root.Equals(Path.GetPathRoot(Environment.SystemDirectory), StringComparison.OrdinalIgnoreCase))
        {
            if (time == null || time > TimeSpan.FromMinutes(10)) return ctx.Fail($"fill: Windows runs from {root}: give a time of at most 10 minutes (--for 2m). Nothing was changed.");
            if (leave < 200L << 20) return ctx.Fail($"fill: Windows runs from {root}: --leave 200MB at least. Nothing was changed.");
            if (place.Equals(root, StringComparison.OrdinalIgnoreCase)) place = Path.GetTempPath(); // the root of that drive is not everybody's to write to
        }

        lock (Gate)
            if (_now != null) return ctx.Fail("fill: a drive is filled already: `fill --off` first.");
        var before = new DriveInfo(root).AvailableFreeSpace;
        if (before <= leave) return ctx.Fail($"fill: {root} has {Format.Bytes(before)} free, less than --leave already. Nothing was changed.");
        DiskFill fill;
        try
        {
            fill = new DiskFill(place, root, leave);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return ctx.Fail($"fill: {ex.Message} Nothing was changed.");
        }

        var runtime = ctx.Runtime;
        Action undo = () => End(runtime);
        lock (Gate) _now = (fill, undo, time is { } t ? new Timer(_ => EndInTime(runtime), null, t, Timeout.InfiniteTimeSpan) : null);
        runtime.AddUndo($"space taken on {root}", undo);
        runtime.Audit.Write($"took {Format.Bytes(fill.Taken)} of the free space on {root}{(time is { } x ? $" for {Format.Duration(x)}" : "")}");
        var now = new DriveInfo(root).AvailableFreeSpace;
        ctx.Out.WriteLine($"{root} has {Format.Bytes(now)} free now (it had {Format.Bytes(before)}): {Format.Bytes(fill.Taken)} taken by {fill.Path}. " +
                          (time is { } y ? $"Given back at {Format.Time(DateTime.UtcNow + y)}, or with `fill --off`." : "Given back with `fill --off` or at the end of the session."));
        return 0;
    }

    // Nobody is there to catch what a timer throws: it would take the whole of agentprobe with it.
    private static void EndInTime(TargetRuntime runtime)
    {
        try
        {
            End(runtime);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            runtime.Audit.Write($"the space that `fill` took could not be given back in the usual way: {ex.Message}");
        }
    }

    private static string? End(TargetRuntime runtime)
    {
        (DiskFill fill, Action undo, Timer? timer) held;
        lock (Gate)
        {
            if (_now is not { } n) return null;
            held = n;
            _now = null;
        }

        held.timer?.Dispose();
        runtime.RemoveUndo(held.undo);
        held.fill.Dispose();
        var root = Path.GetPathRoot(held.fill.Path)!;
        runtime.Audit.Write($"gave back the space on {root}");
        try
        {
            return $"given back: {root} has {Format.Bytes(new DriveInfo(root).AvailableFreeSpace)} free";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return $"given back: {root} is not there any more ({ex.Message.TrimEnd('.')})"; // a USB disk that was pulled out
        }
    }
}
