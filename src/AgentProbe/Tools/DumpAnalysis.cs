using System.Reflection.PortableExecutable;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using AgentProbe.Native;
using AgentProbe.Util;
using Microsoft.Diagnostics.Runtime;

namespace AgentProbe.Tools;

/// <summary>
/// What a crash dump says, read where it lies (on the target, next to the binaries it was made from): the exception
/// Windows recorded, the module and function it happened in, the stack of the thread that crashed, and for a .NET
/// process the exception object with its message and stack. The step that otherwise needs WinDbg on another PC.
/// </summary>
internal static unsafe partial class DumpAnalysis
{
    /// <param name="Version">The file version the dump recorded for the module as it was loaded ("" when none).</param>
    private sealed record Module(ulong Base, uint Size, uint TimeStamp, string Path, string Version = "");

    private sealed class Dump
    {
        public byte[] Head = [];                    // the first part of the file: header, directory, small streams
        public FileStream File = null!;
        public List<Module> Modules = [];
        public List<(ulong start, ulong size, long fileOffset)> Memory = [];
        public Dictionary<uint, (uint contextSize, uint contextRva)> Threads = [];
        public bool HasException;
        public uint ExceptionThread, ExceptionCode;
        public ulong ExceptionAddress;
        public ulong[] ExceptionParameters = [];
        public (uint size, uint rva) ExceptionContext;
        public bool FullMemory;
        public (long there, long wanted)? CutShort; // the file ends before the memory it says it holds
        public string? ReadProblem;                 // reading its memory failed in the middle (not: it is not in there)
        public int Processor = -1;                  // PROCESSOR_ARCHITECTURE_* of the system info stream; -1: the dump has none

        /// <summary>
        /// Null for a dump of x64 code, which is all this tool reads further (its stack walk reads x64 registers and
        /// unwind data, and a 64-bit program cannot load the .NET debugging DLL of another architecture); else what
        /// it is a dump of. A 32-bit program's crash dump is one of 32-bit code: Windows writes it with a 32-bit WerFault.
        /// </summary>
        public string? NotX64 => Processor switch
        {
            9 => null,
            0 => "32-bit (x86)",
            5 => "32-bit ARM",
            12 => "ARM64",
            -1 => HasException && ExceptionContext.size < 1232 ? "other than x64" : null, // told by the size of the registers it kept
            _ => $"processor type {Processor}",
        };
    }

    [ThreadStatic]
    private static Dump? _reading; // the dump the stack walk on this thread reads from (the callback has no other way to know)

    [ThreadStatic]
    private static Dictionary<ulong, (Module module, PEReader? image)>? _images;

    public static int Report(ToolContext ctx, string path)
    {
        if (!System.IO.File.Exists(path)) return ctx.Fail($"{path} does not exist on the target.");
        Dump dump;
        try
        {
            dump = Read(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or EndOfStreamException)
        {
            return ctx.Fail($"{path} cannot be read as a crash dump: {ex.Message}");
        }

        using var file = dump.File;
        if (dump.Threads.Count == 0 && dump.Modules.Count == 0)
            return ctx.Fail($"{path} cannot be read as a crash dump: it has no list of threads and none of modules{(dump.CutShort != null ? " (it is cut short)" : "")}.");
        var o = ctx.Out;
        var info = new FileInfo(path);
        ctx.Runtime.Audit.Write($"crash dump analysed: {path}");
        o.WriteLine($"{info.Name}  {Format.Bytes(info.Length)}  written {Format.Time(info.LastWriteTimeUtc)}  {(dump.FullMemory ? "full memory" : "small dump (stacks and modules, no heap)")}, {dump.Threads.Count} threads, {dump.Modules.Count} modules");
        if (dump.CutShort is { } cut)
            o.WriteLine($"CUT SHORT  the file has {cut.there} of the {cut.wanted} bytes it says it holds (an unfinished copy, or the disk was full): part of the memory is missing, and what is not found below may have been in that part");
        var exe = dump.Modules.FirstOrDefault(m => m.Path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase));
        if (exe != null) o.WriteLine($"process    {exe.Path}{Built(exe)}");

        string Where(ulong address)
        {
            var m = dump.Modules.FirstOrDefault(x => address >= x.Base && address < x.Base + x.Size);
            return m == null ? $"0x{address:X} (in no module: generated or freed code)" : $"{Path.GetFileName(m.Path)}+0x{address - m.Base:X}";
        }

        if (!dump.HasException)
        {
            o.WriteLine("exception  none recorded: this is a dump of a process that was running (taken with `dump`), not of a crash. For where its threads are, `stacks <pid>` on the live process says more.");
        }
        else
        {
            var code = dump.ExceptionCode == 0xE0434352 ? "0xE0434352: a .NET exception (which one is below)" : ProcessDetails.ExitCodeName(dump.ExceptionCode);
            var detail = "";
            if (dump.ExceptionCode == 0xC0000005 && dump.ExceptionParameters.Length >= 2)
                detail = $": {(dump.ExceptionParameters[0] switch { 0 => "reading", 1 => "writing", 8 => "executing", _ => "touching" })} address 0x{dump.ExceptionParameters[1]:X}{(dump.ExceptionParameters[1] < 0x10000 ? " (a null pointer)" : "")}";
            o.WriteLine($"exception  {code}{detail}");
            o.WriteLine($"           at {Where(dump.ExceptionAddress)}, in thread {dump.ExceptionThread}");
        }

        // The crashed thread's stack, walked from the registers the dump kept, with names from the binaries on this PC.
        if (dump.HasException && dump.NotX64 is { } other)
        {
            o.WriteLine($"stack      not walked: this is a dump of {other} code, and agentprobe walks x64 stacks only. The exception above is all it reads from it; `pull` the file and open it in WinDbg or Visual Studio for the stack.");
        }
        else if (dump.HasException && dump.ExceptionContext.size >= 1232)
        {
            var frames = NativeStack(dump, out var note, out var onStack);
            if (frames.Count > 0)
            {
                o.WriteLine($"stack of thread {dump.ExceptionThread} (native frames; names from the files on this PC{(note.Length > 0 ? "; " + note : "")}):");
                foreach (var f in frames) o.WriteLine("   " + f);
                if (frames.Count >= MostNative) o.WriteLine($"   … only the first {MostNative} frames are read");
                ModulesOnStack(o, dump, onStack);
            }
            else if (note.Length > 0)
            {
                o.WriteLine($"stack      not walked: {note}");
            }
        }

        Managed(ctx, path, dump);
        if (dump.ReadProblem != null) o.WriteLine($"[part of the dump's memory could not be read: {dump.ReadProblem}. A stack above may end too early for that.]");
        return 0;
    }

    /// <summary>
    /// The DLLs the crashed stack went through: where each was loaded from and its version, as the dump recorded them.
    /// "Which msvcp140.dll was it?" decides a crash where several copies exist on the PC: another copy of the same
    /// name loaded in the process, or one next to the program that was not the one loaded, is named too.
    /// </summary>
    private static void ModulesOnStack(TextWriter o, Dump dump, List<Module> onStack)
    {
        var exe = dump.Modules.FirstOrDefault(m => m.Path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase));
        var exeDir = exe != null ? Path.GetDirectoryName(exe.Path) : null;
        var lines = new List<string>();
        foreach (var m in onStack.Where(m => m != exe).Take(8))
        {
            var name = Path.GetFileName(m.Path);
            var line = $"   {Path.GetFileNameWithoutExtension(m.Path),-16} {m.Path}  {(m.Version.Length > 0 ? m.Version : "(no version recorded)")}{Built(m)}";
            var others = dump.Modules.Where(x => x != m && Path.GetFileName(x.Path).Equals(name, StringComparison.OrdinalIgnoreCase)).ToList();
            foreach (var x in others) line += $"\n     another {name} was loaded too: {x.Path} {x.Version}";
            if (exeDir != null && !string.Equals(Path.GetDirectoryName(m.Path), exeDir, StringComparison.OrdinalIgnoreCase) && others.All(x => !string.Equals(Path.GetDirectoryName(x.Path), exeDir, StringComparison.OrdinalIgnoreCase)))
            {
                var local = Path.Combine(exeDir, name);
                if (System.IO.File.Exists(local))
                {
                    string version;
                    try
                    {
                        version = FileVersions.Of(local) is { Length: > 0 } v ? v : "?";
                    }
                    catch (IOException)
                    {
                        version = "?";
                    }

                    line += $"\n     NOT the copy next to the program: {local} {version} was not the one loaded";
                }
            }

            lines.Add(line);
        }

        if (lines.Count == 0) return;
        var all = onStack.Count(m => m != exe);
        o.WriteLine($"modules on that stack (path and file version as loaded, from the dump){(all > lines.Count ? $"; the first {lines.Count} of {all}" : "")}:");
        foreach (var l in lines) o.WriteLine(l);
    }

    /// <summary>The link date of a module, when its time stamp is one (a reproducible build puts a hash there instead).</summary>
    private static string Built(Module m)
    {
        var built = DateTimeOffset.FromUnixTimeSeconds(m.TimeStamp).UtcDateTime;
        return built.Year >= 2000 && built <= DateTime.UtcNow.AddDays(2) ? $"  (built {built:yyyy-MM-dd})" : "";
    }

    // ------------------------------------------------------------------ the .NET side

    private static void Managed(ToolContext ctx, string path, Dump dump)
    {
        var o = ctx.Out;
        if (!dump.Modules.Any(m => Path.GetFileName(m.Path) is var n && (n.Equals("coreclr.dll", StringComparison.OrdinalIgnoreCase) || n.Equals("clr.dll", StringComparison.OrdinalIgnoreCase)))) return;
        if (dump.NotX64 is { } other)
        {
            // No hint at a full dump here: that would be read no better.
            o.WriteLine($".NET       not read: the .NET runtime in a dump of {other} code can only be read by a tool of that kind (dotnet-dump or WinDbg of the same architecture, on the developer PC)");
            return;
        }

        try
        {
            using var target = DataTarget.LoadDump(path);
            var clr = target.ClrVersions.FirstOrDefault();
            if (clr == null)
            {
                o.WriteLine($".NET       its runtime could not be found in the dump{(dump.CutShort != null ? ", which is cut short" : "")}: whether a .NET exception was there is not known");
                return;
            }

            using var runtime = clr.CreateRuntime();
            var crashed = runtime.Threads.FirstOrDefault(t => t.OSThreadId == dump.ExceptionThread);
            var withException = runtime.Threads.Where(t => t.CurrentException != null).OrderByDescending(t => t == crashed).ToList();
            o.WriteLine($".NET       {(clr.Flavor == ClrFlavor.Core ? "" : "Framework ")}{clr.Version}");
            if (withException.Count == 0)
            {
                o.WriteLine(dump.CutShort != null ? "           no .NET exception object could be read, and the dump is cut short: whether a thread was handling one is not known"
                    : dump.FullMemory
                    ? "           no thread was handling a .NET exception when the dump was written"
                    : "           no .NET exception object could be read: a small dump leaves the heap out. `crashdumps on --full` keeps it for the next crash.");
            }

            foreach (var thread in withException.Take(3))
            {
                var innerLeft = false;
                for (var (ex, depth) = (thread.CurrentException, 0); ex != null && depth < 4; (ex, depth) = (ex.Inner, depth + 1))
                {
                    o.WriteLine($"{(depth == 0 ? $"exception  in thread {thread.OSThreadId}{(thread == crashed ? " (the one that crashed)" : "")}: " : "  caused by: ")}{ex.Type?.Name ?? "?"}: {Format.Clip(ex.Message?.ReplaceLineEndings(" ") ?? "(no message readable)", 300)}");
                    if (depth == 3 && ex.Inner != null) innerLeft = true;
                    var all = ex.StackTrace.Where(f => f.Method != null).ToList();
                    var trace = all.Select(f => f.Method!.Signature ?? f.Method.Name).Where(n => !string.IsNullOrEmpty(n)).ToList();
                    foreach (var f in trace.Take(depth == 0 ? 14 : 6)) o.WriteLine("     at " + Format.Clip(f, 160));
                    if (trace.Count > (depth == 0 ? 14 : 6)) o.WriteLine($"     … {trace.Count - (depth == 0 ? 14 : 6)} more frames");
                    if (trace.Count == 0)
                    {
                        o.WriteLine(all.Count > 0
                            ? $"     (its stack has {all.Count} frames, but their method names are not in this dump{(dump.FullMemory ? "" : ": a small dump leaves them out; `crashdumps on --full` keeps them for the next crash")})"
                            : "     (the exception carries no stack: it was created but not thrown, or the dump lacks that memory)");
                    }
                }

                if (innerLeft) o.WriteLine("  … it has more inner exceptions, not shown");
            }

            if (withException.Count > 3) o.WriteLine($"… {withException.Count - 3} more threads were handling an exception");

            // Where the crashed thread was in .NET code, when the exception itself did not say (an exception gets its
            // stack while it is being handled; a dump from the moment it was raised has the thread's frames instead).
            if (crashed != null && (withException.Count == 0 || withException[0] != crashed || !crashed.CurrentException!.StackTrace.Any(f => !string.IsNullOrEmpty(f.Method?.Signature))))
            {
                var frames = crashed.EnumerateStackTrace(false).Select(f => f.Method?.Signature).Where(n => !string.IsNullOrEmpty(n)).Take(15).ToList();
                if (frames.Count > 0)
                {
                    o.WriteLine($".NET frames of thread {crashed.OSThreadId}:");
                    foreach (var f in frames.Take(14)) o.WriteLine("     " + Format.Clip(f, 160));
                    if (frames.Count > 14) o.WriteLine("     … more frames, not shown");
                }
                else if (!dump.FullMemory)
                {
                    o.WriteLine($".NET frames of thread {crashed.OSThreadId}: their method names are not in a small dump (`crashdumps on --full` keeps them for the next crash)");
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            o.WriteLine($".NET       its side of the dump could not be read ({Format.Clip(ex.Message.ReplaceLineEndings(" "), 160)})" +
                        (dump.CutShort != null ? ": the dump is cut short" : dump.FullMemory ? "" : ": a small dump leaves most of it out; `crashdumps on --full` keeps it for the next crash"));
        }
    }

    // ------------------------------------------------------------------ the minidump file

    private static Dump Read(string path)
    {
        var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16);
        var dump = new Dump { File = file };
        try
        {
            byte[] At(long offset, int size)
            {
                if (offset < 0 || size < 0 || offset + size > file.Length) throw new InvalidDataException("a part of the file it points to is missing (the dump is cut short)");
                var b = new byte[size];
                file.Position = offset;
                file.ReadExactly(b);
                return b;
            }

            var stacks = new List<(ulong start, ulong size, long fileOffset)>();
            // The signature first: a file that is something else is not "a dump cut short".
            if (file.Length < 4 || BitConverter.ToUInt32(At(0, 4), 0) != 0x504D444D) throw new InvalidDataException("it is not a minidump file (it does not begin with MDMP)");
            var header = At(0, 32);
            var streams = BitConverter.ToInt32(header, 8);
            var directory = At(BitConverter.ToUInt32(header, 12), Math.Clamp(streams, 0, 200) * 12);
            for (var i = 0; i + 12 <= directory.Length; i += 12)
            {
                var (type, size, rva) = (BitConverter.ToUInt32(directory, i), BitConverter.ToInt32(directory, i + 4), BitConverter.ToUInt32(directory, i + 8));
                if (type is 3 or 4 or 5 && size < 4) throw new InvalidDataException("it is damaged: one of its lists is too small to be one");
                switch (type)
                {
                    case 3: // ThreadListStream
                    {
                        var s = At(rva, size);
                        var n = BitConverter.ToInt32(s, 0);
                        for (var t = 0; t < n && 4 + ((t + 1) * 48) <= s.Length; t++)
                        {
                            var e = 4 + (t * 48);
                            dump.Threads[BitConverter.ToUInt32(s, e)] = (BitConverter.ToUInt32(s, e + 40), BitConverter.ToUInt32(s, e + 44));

                            // The thread's stack memory is part of a small dump even when nothing else is. (A dump
                            // with all memory keeps it in the one big list instead, and this entry points nowhere.)
                            stacks.Add((BitConverter.ToUInt64(s, e + 24), BitConverter.ToUInt32(s, e + 32), BitConverter.ToUInt32(s, e + 36)));
                        }

                        break;
                    }

                    case 4: // ModuleListStream
                    {
                        var s = At(rva, size);
                        var n = BitConverter.ToInt32(s, 0);
                        for (var m = 0; m < n && 4 + ((m + 1) * 108) <= s.Length; m++)
                        {
                            var e = 4 + (m * 108);
                            var nameRva = BitConverter.ToUInt32(s, e + 20);
                            var length = BitConverter.ToInt32(At(nameRva, 4), 0);
                            var name = Encoding.Unicode.GetString(At(nameRva + 4, Math.Clamp(length, 0, 2048)));

                            // VS_FIXEDFILEINFO of the module as it was loaded: the version that ran, whatever is on disk now.
                            var version = BitConverter.ToUInt32(s, e + 24) == 0xFEEF04BD
                                ? $"{BitConverter.ToUInt32(s, e + 32) >> 16}.{BitConverter.ToUInt32(s, e + 32) & 0xFFFF}.{BitConverter.ToUInt32(s, e + 36) >> 16}.{BitConverter.ToUInt32(s, e + 36) & 0xFFFF}"
                                : "";
                            dump.Modules.Add(new Module(BitConverter.ToUInt64(s, e), BitConverter.ToUInt32(s, e + 8), BitConverter.ToUInt32(s, e + 16), name, version));
                        }

                        break;
                    }

                    case 5: // MemoryListStream
                    {
                        var s = At(rva, size);
                        var n = BitConverter.ToInt32(s, 0);
                        for (var r = 0; r < n && 4 + ((r + 1) * 16) <= s.Length; r++)
                            dump.Memory.Add((BitConverter.ToUInt64(s, 4 + (r * 16)), BitConverter.ToUInt32(s, 12 + (r * 16)), BitConverter.ToUInt32(s, 16 + (r * 16))));
                        break;
                    }

                    case 9: // Memory64ListStream: the whole address space, one range after the other from BaseRva
                    {
                        var head = At(rva, 16);
                        var n = BitConverter.ToInt64(head, 0);
                        var offset = BitConverter.ToInt64(head, 8);
                        if (n < 0 || offset < 0) throw new InvalidDataException("it is damaged: its memory list points outside the file");
                        var ranges = At(rva + 16, (int)Math.Min(n, 2_000_000) * 16);
                        for (var r = 0; r + 16 <= ranges.Length; r += 16)
                        {
                            var length = BitConverter.ToUInt64(ranges, r + 8);
                            if (length > long.MaxValue - (ulong)offset) throw new InvalidDataException("it is damaged: its memory list points outside the file");
                            dump.Memory.Add((BitConverter.ToUInt64(ranges, r), length, offset));
                            offset += (long)length;
                        }

                        dump.FullMemory = true;
                        break;
                    }

                    case 7: // SystemInfoStream: begins with the processor architecture
                    {
                        if (size >= 2) dump.Processor = BitConverter.ToUInt16(At(rva, 2), 0);
                        break;
                    }

                    case 6: // ExceptionStream
                    {
                        var s = At(rva, Math.Min(size, 168));
                        if (s.Length < 168) break;
                        dump.HasException = true;
                        dump.ExceptionThread = BitConverter.ToUInt32(s, 0);
                        dump.ExceptionCode = BitConverter.ToUInt32(s, 8);
                        dump.ExceptionAddress = BitConverter.ToUInt64(s, 24);
                        var count = Math.Min(BitConverter.ToUInt32(s, 32), 15u);
                        dump.ExceptionParameters = Enumerable.Range(0, (int)count).Select(k => BitConverter.ToUInt64(s, 40 + (k * 8))).ToArray();
                        dump.ExceptionContext = (BitConverter.ToUInt32(s, 160), BitConverter.ToUInt32(s, 164));
                        break;
                    }
                }
            }

            if (!dump.FullMemory) dump.Memory.AddRange(stacks.Where(x => x.fileOffset > 0 && x.size > 0));
            var end = dump.Memory.Select(m => m.fileOffset + (long)m.size).DefaultIfEmpty(0).Max();
            if (end > file.Length) dump.CutShort = (file.Length, end);
            dump.Memory.Sort((x, y) => x.start.CompareTo(y.start));
            return dump;
        }
        catch
        {
            file.Dispose();
            throw;
        }
    }

    /// <summary>Reads memory as the process had it; returns how many bytes from <paramref name="address"/> on could be read.</summary>
    private static int ReadMemory(Dump dump, ulong address, Span<byte> into)
    {
        var done = 0;
        while (done < into.Length)
        {
            var n = ReadPiece(dump, address + (ulong)done, into[done..]);
            if (n <= 0) break;
            done += n;
        }

        return done;
    }

    private static int ReadPiece(Dump dump, ulong address, Span<byte> into)
    {
        // The dump's own memory first (a read may run from one range into the next); then, for code and unwind data
        // a small dump leaves out, the module's file.
        foreach (var (start, size, offset) in dump.Memory)
        {
            if (address < start || address >= start + size) continue;
            var take = (int)Math.Min((ulong)into.Length, start + size - address);
            dump.File.Position = offset + (long)(address - start);
            return dump.File.Read(into[..take]);
        }

        if (_images == null) return 0;
        foreach (var (moduleBase, (module, image)) in _images)
        {
            if (image == null || address < moduleBase || address >= moduleBase + module.Size) continue;
            try
            {
                var rva = (int)(address - moduleBase);
                if (rva < image.PEHeaders.PEHeader!.SizeOfHeaders)
                {
                    var whole = image.GetEntireImage().GetContent(rva, Math.Min(into.Length, image.PEHeaders.PEHeader.SizeOfHeaders - rva));
                    whole.AsSpan().CopyTo(into);
                    return whole.Length;
                }

                var data = image.GetSectionData(rva);
                var take = Math.Min(data.Length, into.Length);
                if (take <= 0) return 0;
                data.GetContent(0, take).AsSpan().CopyTo(into);
                return take;
            }
            catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException or ArgumentOutOfRangeException or IOException)
            {
                return 0;
            }
        }

        return 0;
    }

    // ------------------------------------------------------------------ the crashed thread's native stack

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int ReadCallback(nint process, ulong address, byte* buffer, uint size, uint* read)
    {
        var got = 0;
        try
        {
            if (_reading != null) got = ReadMemory(_reading, address, new Span<byte>(buffer, (int)size));
        }
        catch (Exception ex) // nothing may leave a function that Windows called: it would end agentprobe
        {
            _reading!.ReadProblem ??= Format.Clip(ex.Message.ReplaceLineEndings(" "), 160);
        }

        if (read != null) *read = (uint)got;
        return got == size ? 1 : 0;
    }

    [ThreadStatic]
    private static byte* _entry; // the function table entry handed to the walker (it reads it before asking again)

    [ThreadStatic]
    private static Dictionary<ulong, byte[]>? _tables;

    /// <summary>
    /// The unwind entry of the function an address is in, from the module's file: dbghelp's own lookup reads the
    /// process it is told about, and here there is no process, only a dump.
    /// </summary>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint FunctionTableCallback(nint process, ulong address)
    {
        if (_images == null) return 0;
        foreach (var (moduleBase, (module, image)) in _images)
        {
            if (image == null || address < moduleBase || address >= moduleBase + module.Size) continue;
            try
            {
                _tables ??= [];
                if (!_tables.TryGetValue(moduleBase, out var table))
                {
                    var directory = image.PEHeaders.PEHeader!.ExceptionTableDirectory;
                    table = directory.Size > 0 ? image.GetSectionData(directory.RelativeVirtualAddress).GetContent(0, directory.Size).ToArray() : [];
                    _tables[moduleBase] = table;
                }

                // RUNTIME_FUNCTION: begin, end, unwind info (12 bytes each, sorted by begin).
                var rva = (uint)(address - moduleBase);
                int low = 0, high = (table.Length / 12) - 1;
                while (low <= high)
                {
                    var mid = (low + high) / 2;
                    var begin = BitConverter.ToUInt32(table, mid * 12);
                    var end = BitConverter.ToUInt32(table, (mid * 12) + 4);
                    if (rva < begin) high = mid - 1;
                    else if (rva >= end) low = mid + 1;
                    else
                    {
                        if (_entry == null) _entry = (byte*)NativeMemory.Alloc(12);
                        table.AsSpan(mid * 12, 12).CopyTo(new Span<byte>(_entry, 12));
                        return (nint)_entry;
                    }
                }
            }
            catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException or ArgumentOutOfRangeException or IOException)
            {
                return 0;
            }

            return 0;
        }

        return 0;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static ulong ModuleBaseCallback(nint process, ulong address)
    {
        if (_images == null) return 0;
        foreach (var (moduleBase, (module, image)) in _images)
            if (image != null && address >= moduleBase && address < moduleBase + module.Size) return moduleBase;
        return 0;
    }

    private static List<string> NativeStack(Dump dump, out string note, out List<Module> modules)
    {
        note = "";
        var frames = new List<string>();
        modules = [];
        var context = (byte*)NativeMemory.AlignedAlloc(1232, 16);
        var handle = (nint)0x4150_0001; // a made-up process handle: dbghelp only uses it as a name for this session
        var images = new Dictionary<ulong, (Module, PEReader?)>();
        var differ = new List<string>();
        lock (InspectTools.DbgHelpLock)
        {
            try
            {
                dump.File.Position = dump.ExceptionContext.rva;
                if (dump.File.Read(new Span<byte>(context, 1232)) != 1232)
                {
                    note = "the registers of the crashed thread are not in the dump";
                    return frames;
                }

                SymSetOptions(0x2 | 0x4 | 0x200 | 0x80000);
                if (!SymInitializeW(handle, 0, 0))
                {
                    note = "the symbol library could not be started";
                    return frames;
                }

                foreach (var m in dump.Modules)
                {
                    PEReader? image = null;
                    try
                    {
                        if (File.Exists(m.Path))
                        {
                            image = new PEReader(new FileStream(m.Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
                            if ((uint)image.PEHeaders.CoffHeader.TimeDateStamp != m.TimeStamp || (uint)image.PEHeaders.PEHeader!.SizeOfImage != m.Size)
                            {
                                // Another build than the one that crashed: its code would be read wrongly.
                                image.Dispose();
                                image = null;
                                differ.Add(Path.GetFileName(m.Path));
                            }
                        }
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or BadImageFormatException)
                    {
                        image = null;
                    }

                    images[m.Base] = (m, image);
                    if (image != null) SymLoadModuleExW(handle, 0, m.Path, null, m.Base, m.Size, 0, 0);
                }

                _reading = dump;
                _images = images;
                var frame = stackalloc byte[264];
                new Span<byte>(frame, 264).Clear();
                *(ulong*)frame = *(ulong*)(context + 0xF8);        // AddrPC = Rip
                *(int*)(frame + 12) = 3;
                *(ulong*)(frame + 32) = *(ulong*)(context + 0xA0);  // AddrFrame = Rbp
                *(int*)(frame + 44) = 3;
                *(ulong*)(frame + 48) = *(ulong*)(context + 0x98);  // AddrStack = Rsp
                *(int*)(frame + 60) = 3;
                var symbol = stackalloc byte[88 + 512];
                for (var i = 0; i < 40 && frames.Count < MostNative; i++)
                {
                    if (!StackWalk64(0x8664, handle, 0, frame, context,
                            (nint)(delegate* unmanaged[Stdcall]<nint, ulong, byte*, uint, uint*, int>)&ReadCallback,
                            (nint)(delegate* unmanaged[Stdcall]<nint, ulong, nint>)&FunctionTableCallback,
                            (nint)(delegate* unmanaged[Stdcall]<nint, ulong, ulong>)&ModuleBaseCallback, 0)) break;
                    var pc = *(ulong*)frame;
                    if (pc == 0) break;
                    var module = dump.Modules.FirstOrDefault(m => pc >= m.Base && pc < m.Base + m.Size);
                    if (module == null)
                    {
                        frames.Add("[.NET or other generated code: its frames are in the .NET part below, when there is one]");
                        break;
                    }

                    var name = Path.GetFileNameWithoutExtension(module.Path);
                    if (!modules.Contains(module)) modules.Add(module);
                    new Span<byte>(symbol, 88 + 512).Clear();
                    *(uint*)symbol = 88;
                    *(uint*)(symbol + 80) = 255;
                    if (images[module.Base].Item2 != null && SymFromAddrW(handle, pc, out var displacement, symbol))
                    {
                        var fn = Format.Clip(new string((char*)(symbol + 84), 0, (int)Math.Min(*(uint*)(symbol + 76), 254u)), 90);
                        frames.Add(displacement <= 0x400 ? $"{name}!{fn}+0x{displacement:X}" : $"{name}+0x{pc - module.Base:X}  (internal; nearest name below: {fn})");
                    }
                    else
                    {
                        frames.Add($"{name}+0x{pc - module.Base:X}");
                    }
                }

                if (differ.Count > 0) note = $"{string.Join(", ", differ.Take(4))}{(differ.Count > 4 ? $" and {differ.Count - 4} more" : "")} on this PC {(differ.Count == 1 ? "is" : "are")} another build than in the dump: frames inside {(differ.Count == 1 ? "it" : "them")} are offsets only, and the walk may stop there";
            }
            catch (IOException ex)
            {
                note = $"the dump could not be read: {Format.Clip(ex.Message.ReplaceLineEndings(" "), 160)}";
            }
            finally
            {
                _reading = null;
                _images = null;
                _tables = null;
                SymCleanup(handle);
                foreach (var (_, image) in images.Values) image?.Dispose();
                NativeMemory.AlignedFree(context);
            }
        }

        if (frames.Count == 0 && note.Length == 0) note = "the stack could not be unwound from what the dump holds";
        return frames;
    }

    private const int MostNative = 24; // frames of the native stack

    [LibraryImport("dbghelp.dll")]
    private static partial uint SymSetOptions(uint options);

    [LibraryImport("dbghelp.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SymInitializeW(nint process, nint searchPath, int invadeProcess);

    [LibraryImport("dbghelp.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SymCleanup(nint process);

    [LibraryImport("dbghelp.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial ulong SymLoadModuleExW(nint process, nint file, string? imageName, string? moduleName, ulong baseOfDll, uint size, nint data, uint flags);

    [LibraryImport("dbghelp.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SymFromAddrW(nint process, ulong address, out ulong displacement, byte* symbol);

    [LibraryImport("dbghelp.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool StackWalk64(uint machine, nint process, nint thread, byte* frame, byte* context, nint readMemory, nint functionTableAccess, nint getModuleBase, nint translateAddress);
}
