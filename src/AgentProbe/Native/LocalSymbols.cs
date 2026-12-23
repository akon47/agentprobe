using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using AgentProbe.Tools;

namespace AgentProbe.Native;

/// <summary>
/// Function names and source lines from the PDBs on the developer PC, for addresses in a module on the target.
/// The PDBs are where the build is, not where the app runs: the target sends module+offset, and this PC, which has
/// the build output, says what is there. Only for a file that is the very build the target runs (same link time
/// stamp and image size): names from another build would be wrong names.
/// </summary>
internal sealed unsafe partial class LocalSymbols : IDisposable
{
    private readonly nint _handle = (nint)(0x4150_1000 + Environment.TickCount % 0x1000); // a name for this dbghelp session, not a real process
    private readonly Dictionary<string, ulong> _bases = new(StringComparer.OrdinalIgnoreCase);
    private ulong _next = 0x1_0000_0000;
    private bool _started;

    /// <summary>Loads the local copy of a module. Returns why it cannot be used, or null when its PDB is loaded.</summary>
    public string? Load(string moduleName, string localImage, uint timeStamp, uint imageSize)
    {
        try
        {
            using var pe = new PEReader(new FileStream(localImage, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
            var (stamp, size) = ((uint)pe.PEHeaders.CoffHeader.TimeDateStamp, (uint)pe.PEHeaders.PEHeader!.SizeOfImage);
            if (stamp != timeStamp || size != imageSize) return "another build than the one on the target (its link time stamp or size differs)";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or BadImageFormatException)
        {
            return "it cannot be read: " + ex.Message;
        }

        lock (InspectTools.DbgHelpLock)
        {
            if (!_started)
            {
                SymSetOptions(0x2 | 0x10 | 0x200 | 0x400 | 0x80000); // UNDNAME | LOAD_LINES | FAIL_CRITICAL_ERRORS | EXACT_SYMBOLS | NO_PROMPTS (not deferred: whether the PDB matches is asked right away)
                if (!SymInitializeW(_handle, Path.GetDirectoryName(localImage), 0)) return "the symbol library could not be started";
                _started = true;
            }

            var at = _next;
            _next += ((ulong)imageSize + 0xFFFFF) & ~0xFFFFFUL;
            SymSetSearchPathW(_handle, Path.GetDirectoryName(localImage)!);
            if (SymLoadModuleExW(_handle, 0, localImage, null, at, imageSize, 0, 0) == 0) return "the symbol library could not load it";
            var info = (byte*)NativeMemory.AllocZeroed(3264); // IMAGEHLP_MODULEW64
            try
            {
                *(uint*)info = 3264;
                if (!SymGetModuleInfoW64(_handle, at, info) || *(int*)(info + 32) is not (3 or 7)) // SymPdb, SymDia
                    return $"no PDB of that build next to it ({Path.ChangeExtension(Path.GetFileName(localImage), ".pdb")})";
            }
            finally
            {
                NativeMemory.Free(info);
            }

            _bases[moduleName] = at;
            return null;
        }
    }

    /// <summary>Loads a PDB alone, for a module of the target whose file is not on this PC. Returns why it cannot be used, or null.</summary>
    public string? LoadPdb(string moduleName, string pdb, uint imageSize)
    {
        lock (InspectTools.DbgHelpLock)
        {
            if (!_started)
            {
                SymSetOptions(0x2 | 0x10 | 0x200 | 0x400 | 0x80000);
                if (!SymInitializeW(_handle, Path.GetDirectoryName(pdb), 0)) return "the symbol library could not be started";
                _started = true;
            }

            var at = _next;
            _next += ((ulong)imageSize + 0xFFFFF) & ~0xFFFFFUL;
            if (SymLoadModuleExW(_handle, 0, pdb, null, at, imageSize, 0, 0) == 0) return "the symbol library could not load its PDB";
            _bases[moduleName] = at;
            return null;
        }
    }

    /// <summary>"Function+0x12 (file.cpp:34)" for an offset into a loaded module, or null.</summary>
    public string? Resolve(string moduleName, ulong offset)
    {
        if (!_bases.TryGetValue(moduleName, out var at)) return null;
        lock (InspectTools.DbgHelpLock)
        {
            var symbol = stackalloc byte[88 + 1024];
            new Span<byte>(symbol, 88 + 1024).Clear();
            *(uint*)symbol = 88;
            *(uint*)(symbol + 80) = 500;
            if (!SymFromAddrW(_handle, at + offset, out var displacement, symbol)) return null;
            var name = new string((char*)(symbol + 84), 0, (int)Math.Min(*(uint*)(symbol + 76), 499u));
            var line = stackalloc byte[40]; // IMAGEHLP_LINEW64: size, key, line number, file name, address
            new Span<byte>(line, 40).Clear();
            *(uint*)line = 40;
            var where = SymGetLineFromAddrW64(_handle, at + offset, out _, line) && *(char**)(line + 24) != null
                ? $" ({Path.GetFileName(new string(*(char**)(line + 24)))}:{*(uint*)(line + 16)})"
                : "";
            return $"{name}+0x{displacement:X}{where}";
        }
    }

    public void Dispose()
    {
        if (!_started) return;
        lock (InspectTools.DbgHelpLock) SymCleanup(_handle);
    }

    [LibraryImport("dbghelp.dll")]
    private static partial uint SymSetOptions(uint options);

    [LibraryImport("dbghelp.dll", StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SymInitializeW(nint process, string? searchPath, int invadeProcess);

    [LibraryImport("dbghelp.dll", StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SymSetSearchPathW(nint process, string searchPath);

    [LibraryImport("dbghelp.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SymCleanup(nint process);

    [LibraryImport("dbghelp.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial ulong SymLoadModuleExW(nint process, nint file, string? imageName, string? moduleName, ulong baseOfDll, uint size, nint data, uint flags);

    [LibraryImport("dbghelp.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SymGetModuleInfoW64(nint process, ulong address, byte* info);

    [LibraryImport("dbghelp.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SymFromAddrW(nint process, ulong address, out ulong displacement, byte* symbol);

    [LibraryImport("dbghelp.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SymGetLineFromAddrW64(nint process, ulong address, out uint displacement, byte* line);
}
