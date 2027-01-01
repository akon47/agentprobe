# ps, top, stacks, heap, handles, wait, expect, hangs, dump and deps: what they said about programs when that was not so.
# In the session on this PC (-t local), as an instance of its own; no window takes the focus and no input is sent.
$pInstance = $env:AGENTPROBE_INSTANCE; $pPort = $env:AGENTPROBE_PORT
$env:AGENTPROBE_INSTANCE = 'fixprocess'; $env:AGENTPROBE_PORT = '50010'
$p0 = Join-Path $work 'process'; New-Item -ItemType Directory $p0 | Out-Null
$pHelpers = @()
function pFile([string]$name, [string]$text) { $at = Join-Path $p0 $name; [void][IO.Directory]::CreateDirectory((Split-Path $at)); [IO.File]::WriteAllText($at, $text, (New-Object Text.UTF8Encoding $false)); $at }

# The smallest programs and DLLs that can be read as such: what they import and export is all that matters, they are never started.
Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.IO; using System.Text;
public static class ApPe {
  // imports: pairs of DLL and function; export: one name, or null for a DLL that exports nothing
  public static void Write(string path, bool x64, bool dll, string export, string[] imports) {
    var b = new byte[0x800]; Action<int, int> d = (at, v) => BitConverter.GetBytes(v).CopyTo(b, at); Action<int, int> w = (at, v) => BitConverter.GetBytes((ushort)v).CopyTo(b, at);
    w(0, 0x5A4D); d(0x3C, 0x80); d(0x80, 0x4550); w(0x84, x64 ? 0x8664 : 0x14C); w(0x86, 1); w(0x94, x64 ? 0xF0 : 0xE0); w(0x96, (x64 ? 0x22 : 0x102) | (dll ? 0x2000 : 1));
    int o = 0x98; w(o, x64 ? 0x20B : 0x10B); d(o + 4, 0x600); d(o + 20, 0x1000); if (!x64) { d(o + 24, 0x1000); d(o + 28, 0x400000); } else d(o + 24, 0x40000000);
    d(o + 32, 0x1000); d(o + 36, 0x200); w(o + 40, 6); w(o + 48, 6); d(o + 56, 0x2000); d(o + 60, 0x200); w(o + 68, 3); d(o + (x64 ? 108 : 92), 16);
    int dirs = o + (x64 ? 112 : 96), sec = o + (x64 ? 0xF0 : 0xE0); Encoding.ASCII.GetBytes(".text").CopyTo(b, sec); d(sec + 8, 0x600); d(sec + 12, 0x1000); d(sec + 16, 0x600); d(sec + 20, 0x200); d(sec + 36, unchecked((int)0xE0000020));
    int p = 0x1300; Func<int, int> raw = r => r - 0xE00; Func<string, int> str = s => { int a = p; Encoding.ASCII.GetBytes(s).CopyTo(b, raw(p)); p = (p + s.Length + 2) & ~1; return a; };
    int n = imports.Length / 2; if (n > 0) { d(dirs + 8, 0x1100); d(dirs + 12, 20 * (n + 1)); }
    for (int i = 0; i < n; i++) { int hint = p; p += 2; str(imports[2 * i + 1]); int name = str(imports[2 * i]), e = raw(0x1100 + 20 * i); d(raw(0x1200 + i * 32), hint); d(raw(0x1280 + i * 32), hint); d(e, 0x1200 + i * 32); d(e + 12, name); d(e + 16, 0x1280 + i * 32); }
    if (!string.IsNullOrEmpty(export)) { d(dirs, 0x1180); d(dirs + 4, 0x60); int e = raw(0x1180); d(e + 12, str("probe.dll")); d(e + 16, 1); d(e + 20, 1); d(e + 24, 1); d(e + 28, 0x11B0); d(e + 32, 0x11B4); d(e + 36, 0x11B8); d(raw(0x11B0), 0x1000); d(raw(0x11B4), str(export)); }
    Directory.CreateDirectory(Path.GetDirectoryName(path)); File.WriteAllBytes(path, b);
  }
  // A program with the mark of a .NET app host and its files packed behind it: the header says where the runtimeconfig is.
  public static void Pack(string path, string config) {
    Write(path, true, false, null, new[] { "kernel32.dll", "ExitProcess" });
    var mark = new byte[] { 0x8B, 0x12, 0x02, 0xB9, 0x6A, 0x61, 0x20, 0x38, 0x72, 0x7B, 0x93, 0x02, 0x14, 0xD7, 0xA0, 0x32, 0x13, 0xF5, 0xB9, 0xE6, 0xEF, 0xAE, 0x33, 0x18, 0xEE, 0x3B, 0x2D, 0xCE, 0x24, 0xB3, 0x6A, 0xAE };
    var text = Encoding.UTF8.GetBytes(config); var m = new MemoryStream(); var w = new BinaryWriter(m);
    w.Write(File.ReadAllBytes(path)); long at = m.Length; w.Write(text); long header = m.Length + 8 + mark.Length; w.Write(header); w.Write(mark);
    w.Write(6); w.Write(0); w.Write(1); w.Write("id"); w.Write(0L); w.Write(0L); w.Write(at); w.Write((long)text.Length); w.Write(0L); w.Flush(); File.WriteAllBytes(path, m.ToArray());
  }
}
'@
$pPath = $env:PATH
Push-Location $p0
try {
    # ------------------------------------------------------------------ deps: which file Windows takes, and whether it can
    $app = "$p0\arch\app\app.exe"; $app32 = "$p0\arch\app32\app.exe"
    [ApPe]::Write($app, $true, $false, $null, @('probe.dll', 'Probe')); [ApPe]::Write($app32, $false, $false, $null, @('probe.dll', 'Probe'))
    foreach ($to in "$p0\arch\app\probe.dll", "$p0\arch\x86\probe.dll") { [ApPe]::Write($to, $false, $true, 'Other', @('nosuch32.dll', 'F')) }
    foreach ($to in "$p0\arch\app32\probe.dll", "$p0\arch\x64\probe.dll") { [ApPe]::Write($to, $true, $true, 'Probe', @()) }
    [ApPe]::Write("$p0\arch\good32\probe.dll", $false, $true, 'Probe', @())
    $r = AP -t local deps $app
    Check 'deps: a DLL for the other bitness alone is the wrong one, and what it lacks itself is not said of the program' ($r.Code -eq 1 -and $r.Out -match '(?m)^WRONG ARCH .*probe\.dll is x86 but app\.exe is x64' -and $r.Out -match '(?m)^1 problem' -and $r.Out -notmatch 'NO EXPORT|nosuch32') "$($r.Code) $($r.Out)"
    $env:PATH = "$p0\arch\x86;$p0\arch\x64;$pPath"; $r = AP -t local deps $app
    $env:PATH = "$p0\arch\x64;$p0\arch\good32;$pPath"; $r2 = AP -t local deps $app32
    Check 'deps: a DLL for the other bitness is passed over when one that fits comes later, as Windows does it, and that is said' ($r.Code -eq 0 -and $r.Out -match "passed over: .*takes $([regex]::Escape("$p0\arch\x64\probe.dll"))" -and $r2.Code -eq 0 -and $r2.Out -match "takes $([regex]::Escape("$p0\arch\good32\probe.dll"))") "$($r.Code) $($r.Out)`n$($r2.Code) $($r2.Out)"
    $env:PATH = $pPath
    [void](pFile 'arch\app\probe.dll' 'no program at all'); $env:PATH = "$p0\arch\x64;$pPath"
    $r = AP -t local deps $app
    Check '... but a file that is no DLL at all is not passed over' ($r.Code -eq 1 -and $r.Out -match '(?m)^UNREADABLE .*probe\.dll') "$($r.Code) $($r.Out)"
    $env:PATH = $pPath
    [ApPe]::Write("$p0\known\app.exe", $true, $false, $null, @('msvcrt.dll', 'malloc')); [void](pFile 'known\msvcrt.dll' 'never looked at')
    $r = AP -t local deps "$p0\known\app.exe"
    Check 'deps: a DLL Windows keeps loaded comes from Windows, whatever lies next to the program' ($r.Code -eq 0) "$($r.Code) $($r.Out)"

    [ApPe]::Write("$p0\empty\app.exe", $true, $false, $null, @('probe.dll', 'Probe')); [ApPe]::Write("$p0\empty\probe.dll", $true, $true, $null, @())
    $r = AP -t local deps "$p0\empty\app.exe"
    Check 'deps: a DLL that exports nothing cannot give the function that is taken from it' ($r.Code -eq 1 -and $r.Out -match '(?m)^NO EXPORT .*probe\.dll exports nothing at all') "$($r.Code) $($r.Out)"
    foreach ($cut in 'app', 'dll') {
        $dir = "$p0\cut-$cut"; [ApPe]::Write("$dir\app.exe", $true, $false, $null, @('probe.dll', 'Probe')); [ApPe]::Write("$dir\probe.dll", $true, $true, 'Probe', @())
        $victim = if ($cut -eq 'app') { "$dir\app.exe" } else { "$dir\probe.dll" }
        [IO.File]::WriteAllBytes($victim, [IO.File]::ReadAllBytes($victim)[0..1791])
        $r = AP -t local deps "$dir\app.exe"
        Check "deps: a file cut short does not start ($cut)" ($r.Code -eq 1 -and $r.Out -match 'cut short: 1792 bytes are there') "$($r.Code) $($r.Out)"
    }
    $held = [IO.File]::Open("$p0\known\app.exe", 'Open', 'ReadWrite', 'None')
    try { $r = AP -t local deps "$p0\known\app.exe" } finally { $held.Close() }
    Check 'deps: a program another one has open is not called "not a Windows executable"' ($r.Code -ne 0 -and $r.Out -match 'cannot be read: another program has it open' -and $r.Out -notmatch 'is not a Windows') "$($r.Code) $($r.Out)"

    # ------------------------------------------------------------------ deps: .NET configuration, read as the .NET host reads it
    $net = '{"runtimeOptions":{"framework":{"name":"Microsoft.NETCore.App","version":"99.0.0"}}}'
    [ApPe]::Pack("$p0\packed\needs.exe", $net); [ApPe]::Pack("$p0\packed\brings.exe", '{"runtimeOptions":{"includedFrameworks":[{"name":"Microsoft.NETCore.App","version":"99.0.0"}]}}')
    $r = AP -t local deps "$p0\packed\needs.exe"; $r2 = AP -t local deps "$p0\packed\brings.exe"
    Check 'deps: a .NET app packed into one file needs its runtime too, unless it brings it' ($r.Code -eq 1 -and $r.Out -match '(?m)^NO RUNTIME\s+Microsoft\.NETCore\.App 99' -and $r2.Code -eq 0 -and $r2.Out -match 'self-contained') "$($r.Code) $($r.Out)`n$($r2.Code) $($r2.Out)"
    [ApPe]::Pack("$p0\packed\odd.exe", '')
    $r = AP -t local deps "$p0\packed\odd.exe"
    Check 'deps: ... and when that cannot be read, the "ok" says that it was not checked' ($r.Code -eq 0 -and $r.Out -match '(?m)^ok: .*NOT checked: which \.NET runtime') "$($r.Code) $($r.Out)"
    [ApPe]::Write("$p0\net\app.exe", $true, $false, $null, @('kernel32.dll', 'ExitProcess'))
    $wrong = @()
    foreach ($bad in '{"runtimeOptions":{"framework":{"name":"Microsoft.NETCore.App"}}}', '{"runtimeOptions":{"framework":{"version":"8.0.0"}}}', '{"runtimeOptions":{"framework":{"name":"Microsoft.NETCore.App","version":8}}}',
        '{"runtimeOptions":{"framework":{"name":"Microsoft.NETCore.App","version":null}}}', '{"runtimeOptions":{"frameworks":{}}}', '{"runtimeOptions":null}') {
        [void](pFile 'net\app.runtimeconfig.json' $bad); $r = AP -t local deps "$p0\net\app.exe"
        if ($r.Code -ne 1 -or $r.Out -notmatch '(?m)^BAD CONFIG' -or $r.Out -notmatch '(?m)^1 problem') { $wrong += "$bad -> $($r.Code) $($r.Out)" }
    }
    Check 'deps: a runtimeconfig.json of a shape the .NET host does not take is a problem' ($wrong.Count -eq 0) ($wrong -join "`n")
    [IO.File]::WriteAllText("$p0\net\app.runtimeconfig.json", $net, [Text.Encoding]::Unicode)
    $r = AP -t local deps "$p0\net\app.exe"
    [void](pFile 'net\app.runtimeconfig.json' "$net } and more"); $r2 = AP -t local deps "$p0\net\app.exe"
    Check 'deps: a runtimeconfig.json in UTF-16 is not read by the .NET host; text after the first value is not looked at' ($r.Code -eq 1 -and $r.Out -match '(?m)^BAD CONFIG .*UTF-16' -and $r2.Out -match '(?m)^NO RUNTIME' -and $r2.Out -notmatch 'BAD CONFIG') "$($r.Code) $($r.Out)`n$($r2.Code) $($r2.Out)"

    # ------------------------------------------------------------------ a program that holds one of each
    $source = pFile 'ApProc.cs' @'
using System; using System.Collections.Generic; using System.Diagnostics; using System.IO; using System.Linq; using System.Runtime.CompilerServices; using System.Runtime.InteropServices; using System.Text; using System.Threading;
[assembly: System.Reflection.AssemblyFileVersion("1.2.3.4")]
// A window that never becomes the active one, outside the screen. Its thread computes once the file is there, until the second is.
public class ApWindow : System.Windows.Forms.Form {
  protected override bool ShowWithoutActivation { get { return true; } }
  protected override System.Windows.Forms.CreateParams CreateParams { get { var p = base.CreateParams; p.ExStyle |= 0x08000080; return p; } }
  static volatile bool enough; // set by another thread: the one that computes is never found in anything else
  [MethodImpl(MethodImplOptions.NoInlining)] public static void Compute() { long x = 0; while (!enough) for (int i = 0; i < 10000000; i++) x += i * x; GC.KeepAlive(x); }
  public static void Run(string go, int mega) {
    var ballast = new List<byte[]>(); for (int i = 0; i < mega; i++) { var b = new byte[1 << 20]; for (int k = 0; k < b.Length; k += 4096) b[k] = 1; ballast.Add(b); }
    var f = new ApWindow { Text = "ApProc Window", StartPosition = System.Windows.Forms.FormStartPosition.Manual, Location = new System.Drawing.Point(-3000, -3000), ShowInTaskbar = false };
    var t = new System.Windows.Forms.Timer { Interval = 50 }; t.Tick += delegate { if (File.Exists(go)) { t.Stop(); new Thread(() => { var s = Stopwatch.StartNew(); while (s.ElapsedMilliseconds < 60000 && !File.Exists(go + ".stop")) Thread.Sleep(50); enough = true; }) { IsBackground = true }.Start(); Compute(); } }; t.Start(); System.Windows.Forms.Application.Run(f); GC.KeepAlive(ballast);
  }
}
public class ApHeld { public int A = 7; public static ApHeld Kept = new ApHeld(); }
public class ApUntouched { public int X; }
public class ApHolder { public int Before = 5; public ApUntouched Nothing; }
public class ApCache<T> { public class Node { public int N; } public List<Node> Nodes = new List<Node>(); }
public static class ApProc {
  [DllImport("kernel32")] static extern IntPtr VirtualAlloc(IntPtr at, UIntPtr size, uint type, uint protect);
  [DllImport("kernel32", CharSet = CharSet.Unicode)] static extern IntPtr LoadLibraryW(string path);
  [DllImport("kernel32")] static extern IntPtr GetModuleHandleA(string name);
  [DllImport("kernel32")] static extern uint SetErrorMode(uint mode);
  [DllImport("kernel32")] static extern IntPtr GetProcAddress(IntPtr module, string name);
  [DllImport("kernel32")] static extern IntPtr CreateThread(IntPtr a, UIntPtr stack, IntPtr start, IntPtr arg, uint flags, out uint id);
  [DllImport("kernel32", CharSet = CharSet.Unicode)] static extern IntPtr CreateFileMappingW(IntPtr file, IntPtr a, uint protect, uint high, uint low, string name);
  [DllImport("kernel32")] static extern IntPtr MapViewOfFile(IntPtr map, uint access, uint high, uint low, UIntPtr size);
  [DllImport("kernel32")] static extern IntPtr OpenThread(uint access, bool inherit, uint id);
  [DllImport("ntdll")] static extern int NtQueryInformationThread(IntPtr thread, int what, out uint value, int size, IntPtr back);
  [DllImport("ntdll")] static extern uint RtlComputeCrc32(uint start, byte[] data, int size);
  [DllImport("ntdll")] static extern UIntPtr RtlCompareMemory(byte[] a, byte[] b, UIntPtr size);
  static IntPtr block; static object root, root2; static byte[] one = new byte[1 << 20], two = new byte[1 << 20];
  [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate void Sort(IntPtr what, UIntPtr count, UIntPtr size, IntPtr compare);
  static void Put(int at, string text, Encoding e) { var b = e.GetBytes(text); Marshal.Copy(b, 0, new IntPtr(block.ToInt64() + at), b.Length); }
  [MethodImpl(MethodImplOptions.NoInlining)] static int Deep(int n) { if (n == 0) { Thread.Sleep(Timeout.Infinite); return 0; } return Deep(n - 1) + 1; }
  [MethodImpl(MethodImplOptions.NoInlining)] static ApHeld Make() { return new ApHeld(); }
  [MethodImpl(MethodImplOptions.NoInlining)] static void HoldLocal() { var h = Make(); Thread.Sleep(Timeout.Infinite); GC.KeepAlive(h); }
  static void Background(ThreadStart what) { var t = new Thread(what); t.IsBackground = true; t.Start(); }
  static void For(int ms, Action what) { var s = Stopwatch.StartNew(); while (s.ElapsedMilliseconds < ms) what(); }
  static void Hold(string dir, string ready) {
    // Text in memory, read in pieces of 4 MB: over the seams, several in one run, and in a run longer than a piece.
    const int piece = 4 << 20; string q = "apnee" + "dle"; block = VirtualAlloc(IntPtr.Zero, (UIntPtr)(uint)(20 << 20), 0x3000, 4);
    Put(1000, q + "=1 " + q + "=2 " + q + "=3", Encoding.ASCII); Put(piece - 5, q + "=4", Encoding.ASCII); Put(2 * piece - 7, q + "=5", Encoding.Unicode);
    int run = 2 * piece + 5000; Put(run, new string('x', piece + 900000), Encoding.ASCII); Put(run + 1000, " " + q + "=6 ", Encoding.ASCII); Put(3 * piece - 4, " " + q + "=7 ", Encoding.ASCII); Put(run + piece + 800000, " " + q + "=8 ", Encoding.ASCII);
    var cache = new ApCache<ApHeld>(); for (int i = 0; i < 3; i++) cache.Nodes.Add(new ApCache<ApHeld>.Node()); root = cache; root2 = new ApHolder();
    Background(() => Deep(140)); Background(HoldLocal);
    // Two different DLLs of one file name, and code in a mapping that has no file: each with a thread that sleeps in it.
    // (qsort asks Sleep which of two things comes first: the address of one is the time, and that is days.)
    uint id; var sleep = GetProcAddress(GetModuleHandleA("kernel32.dll"), "Sleep"); var things = new IntPtr((block.ToInt64() & 0x7FFFFFFF) > 100000000 ? block.ToInt64() : block.ToInt64() + 0x1000000);
    foreach (var d in new[] { "a", "b" }) { var sort = (Sort)Marshal.GetDelegateForFunctionPointer(GetProcAddress(LoadLibraryW(Path.Combine(dir, d, "apmod.dll")), "qsort"), typeof(Sort)); Background(() => sort(things, (UIntPtr)2u, (UIntPtr)8u, sleep)); }
    var view = MapViewOfFile(CreateFileMappingW(new IntPtr(-1), IntPtr.Zero, 0x40, 0, 40 << 20, null), 0x26, 0, 0, UIntPtr.Zero);
    var code = new byte[] { 0x48, 0x83, 0xEC, 0x28, 0xB9, 0xFF, 0xFF, 0xFF, 0x7F, 0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD0, 0xEB, 0xFE };
    BitConverter.GetBytes(sleep.ToInt64()).CopyTo(code, 11); Marshal.Copy(code, 0, view, code.Length);
    CreateThread(IntPtr.Zero, UIntPtr.Zero, view, IntPtr.Zero, 0, out id);
    var child = Process.Start(new ProcessStartInfo(Process.GetCurrentProcess().MainModule.FileName, "exit 259") { UseShellExecute = false, CreateNoWindow = true }); child.WaitForExit(); var handle = child.Handle;
    bool made; var mutex = new Mutex(false, "ApProc.Mutex." + Process.GetCurrentProcess().Id, out made);
    File.WriteAllText(ready, child.Id.ToString()); Thread.Sleep(Timeout.Infinite); GC.KeepAlive(mutex); GC.KeepAlive(child); GC.KeepAlive(handle);
  }
  // One thread that computes, and as much work again in threads that each live a tenth of a second.
  static void Churn(int seconds) {
    var life = Stopwatch.StartNew(); Background(() => { while (true) RtlComputeCrc32(0, one, one.Length); });
    while (life.Elapsed.TotalSeconds < seconds) { var t = new Thread(() => For(100, () => RtlCompareMemory(one, two, (UIntPtr)(uint)one.Length))); t.Start(); t.Join(); }
  }
  // Pipes that wait for somebody to connect: their names cannot be asked for meanwhile.
  static void Pipes(string ready) {
    for (int i = 0; i < 12; i++) { var p = new System.IO.Pipes.NamedPipeServerStream("approc-" + Process.GetCurrentProcess().Id + "-" + i); Background(p.WaitForConnection); }
    Thread.Sleep(300); File.WriteAllText(ready, "1"); Thread.Sleep(Timeout.Infinite);
  }
  static uint[] Suspended(int pid) {
    return Process.GetProcessById(pid).Threads.Cast<ProcessThread>().Select(t => { uint v; var h = OpenThread(0x800, false, (uint)t.Id); return NtQueryInformationThread(h, 35, out v, 4, IntPtr.Zero) < 0 ? 0 : v; }).ToArray();
  }
  [DllImport("user32", CharSet = CharSet.Unicode)] static extern IntPtr FindWindowW(string type, string title);
  [DllImport("user32")] static extern bool IsHungAppWindow(IntPtr window);
  // What Windows says of the window that hangs, all the time while agentprobe looks at its program. It says so only
  // some seconds after the window stopped answering: that is waited for.
  static void HungMeanwhile(string exe, string args) {
    var w = FindWindowW(null, "ApProc Window"); for (var s = Stopwatch.StartNew(); s.ElapsedMilliseconds < 20000 && !IsHungAppWindow(w);) Thread.Sleep(50); bool before = IsHungAppWindow(w); int answers = 0;
    var p = Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true }); var text = p.StandardOutput.ReadToEndAsync();
    while (!p.HasExited) { if (!IsHungAppWindow(w)) answers++; Thread.Sleep(2); }
    Console.WriteLine("hung before: " + before + ", looks that said it answers: " + answers + ", " + (text.Result.Contains("paused") ? "paused" : "not paused") + "\n" + text.Result);
  }
  // Ends the agentprobe it starts at the moment this process has the other one stopped, and says whether that goes on.
  static int KillWhileStopped(int pid, string exe, string args) {
    var threads = Process.GetProcessById(pid).Threads.Cast<ProcessThread>().Select(t => OpenThread(0x800, false, (uint)t.Id)).ToArray();
    var p = Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true }); bool seen = false;
    while (!seen && !p.HasExited) seen = threads.Count(h => { uint v; return NtQueryInformationThread(h, 35, out v, 4, IntPtr.Zero) >= 0 && v > 0; }) > threads.Length / 2;
    if (seen) try { p.Kill(); } catch (InvalidOperationException) { } catch (System.ComponentModel.Win32Exception) { }
    p.WaitForExit(); Console.WriteLine(!seen ? "never stopped" : p.ExitCode != -1 ? "too late" : "killed");
    for (int i = 0; i < 20 && Suspended(pid).Any(v => v > 0); i++) Thread.Sleep(100);
    Console.WriteLine("still stopped: " + Suspended(pid).Count(v => v > 0)); return 0;
  }
  static int Main(string[] a) {
    SetErrorMode(0x8003); // whatever goes wrong in here ends it without a window
    if (a[0] == "hold") Hold(a[1], a[2]); else if (a[0] == "churn") Churn(int.Parse(a[1])); else if (a[0] == "pipes") Pipes(a[1]); else if (a[0] == "window") ApWindow.Run(a[1], int.Parse(a[2])); else if (a[0] == "little") while (true) { For(40, () => RtlComputeCrc32(0, one, 1000)); Thread.Sleep(1600); } else if (a[0] == "exit") return int.Parse(a[1]);
    else if (a[0] == "kill") return KillWhileStopped(int.Parse(a[1]), a[2], a[3]); else if (a[0] == "hung") HungMeanwhile(a[1], a[2]); return 0;
  }
}
'@
    $proc = "$p0\ApProc.exe"
    $built = & (Join-Path ([Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory() -replace '\\Framework\\', '\Framework64\') 'csc.exe') /nologo /optimize+ /debug- /platform:x64 "/out:$proc" $source 2>&1 | Out-String
    foreach ($d in @('a', 'msvcrt.dll'), @('b', 'ucrtbase.dll')) { New-Item -ItemType Directory "$p0\$($d[0])" | Out-Null; Copy-Item "$env:WINDIR\System32\$($d[1])" "$p0\$($d[0])\apmod.dll" }
    $hold = Start-Process $proc -ArgumentList 'hold', "`"$p0`"", "`"$p0\ready.txt`"" -WindowStyle Hidden -PassThru; $pHelpers += $hold
    Wait-Until { (Test-Path "$p0\ready.txt") -and (Get-Item "$p0\ready.txt").Length -gt 0 }
    Check 'the helper of these checks runs' (-not $hold.HasExited -and (Test-Path "$p0\ready.txt")) $built
    $id = $hold.Id

    # ------------------------------------------------------------------ vmmap --strings, and how long a pattern may take
    $r = AP -t local vmmap $id --strings 'apneedle=[0-9]' --top 50
    $missed = @(1..8 | Where-Object { $r.Out -notmatch "apneedle=$_" })
    Check 'vmmap --strings: finds every text, also over the seams of what is read at once, in a text of 5 MB and several in one' ($r.Code -eq 0 -and $missed.Count -eq 0) "missed: $missed`n$($r.Out)"
    $slow = pFile 'slow.txt' (('a' * 28) + "!`n")
    $r = AP -t local read $slow --grep '(a+)+$'
    Check 'a pattern that would take for ever ends with a word about it' ($r.Code -ne 0 -and $r.Out -match 'did not finish') "$($r.Code) $($r.Out)"

    # ------------------------------------------------------------------ stacks
    $r = AP -t local stacks $id --native --rva --frames 8 --top 40
    $labels = @([regex]::Matches($r.Out, '(?m)^#module\|([^|]+)\|apmod\.dll') | ForEach-Object { $_.Groups[1].Value })
    Check 'stacks: two DLLs of one file name are told apart in the frames' ($labels.Count -eq 2 -and $labels[0] -ne $labels[1] -and @($labels | Where-Object { $r.Out -match "(?m)^\s+$([regex]::Escape($_))[!+]" }).Count -eq 2) $r.Out
    $r = AP -t local stacks $id --native --frames 5 --top 40
    Check 'stacks: a native stack that is not read to its end says so, and how many were folded is then a least number' ($r.Code -eq 0 -and $r.Out -match '(?m)^\s+. more native frames \(--frames\)' -and $r.Out -match 'at least \d+ more frames? inside clr') $r.Out
    $r = AP -t local vmmap $id
    Check 'vmmap: code in a mapping that belongs to no file (as .NET 8 and later keep theirs) is counted as generated code, not as a mapped file' ($r.Out -match '(?m)^\s*JIT[^\d\r\n]*([\d.]+)M' -and [double]$Matches[1] -ge 39 -and [double]$Matches[1] -lt 60) $r.Out
    if ([Environment]::OSVersion.Version.Build -ge 22000) {
        $stopped = ''
        foreach ($try in 1..5) { if ($stopped -notmatch '^killed') { $stopped = (& $proc kill $id $Exe "-t local stacks $id") -join ' ' } }
        if ($stopped -match '^killed') { Check 'stacks: a program goes on when agentprobe is killed while it has it stopped' ($stopped -match 'still stopped: 0') $stopped }
        else { Write-Host "  skipped: agentprobe was not caught while it had the program stopped ($stopped)" -ForegroundColor Yellow }
    }
    $churn = Start-Process $proc -ArgumentList 'churn', '60' -WindowStyle Hidden -PassThru; $pHelpers += $churn
    Wait-Until { (Get-Process -Id $churn.Id).TotalProcessorTime.TotalSeconds -gt 0.5 }
    $r2 = AP -t local threads $churn.Id --interval 2s
    $sum = if ($r2.Out -match '([\d.]+)% of one core in use over \S+ \(\d+ cores\); ([\d.]+) of that by threads that have ended') { [double]$Matches[1], [double]$Matches[2] } else { 0, 0 }
    Check 'threads: what threads used that ended meanwhile is in the sum (half of it here), and said' ($sum[1] -gt 0.2 * $sum[0] -and $sum[1] -lt 0.7 * $sum[0]) $r2.Out
    # How much those threads get is the scheduler's business, and on a busy PC fewer of them are met: Windows' own numbers
    # for the same time say what the share is, and what the answer itself calls missing may be theirs.
    $spent = { $p = Get-Process -Id $churn.Id; $p.TotalProcessorTime.TotalSeconds; ($p.Threads | ForEach-Object { try { $_.TotalProcessorTime.TotalSeconds } catch { 0 } } | Measure-Object -Maximum).Maximum }
    $before = & $spent; $r = AP -t local stacks $churn.Id --sample 3s; $after = & $spent; Stop-Process -Id $churn.Id -Force
    $real = 100 * (1 - ($after[1] - $before[1]) / [Math]::Max(0.01, $after[0] - $before[0]))
    $lost = if ($r.Out -match '(\d+)% of the processor time of the process is NOT in the table') { [double]$Matches[1] } else { 0 }
    $share = if ($r.Out -match '(?m)^\s*([\d.]+)%\s+[\d.]+%\s+ntdll!RtlCompareMemory') { [double]$Matches[1] * (1 - $lost / 100) } else { 0 }
    Check 'stacks --sample: work done by threads that live a tenth of a second is counted, or said to be missing' ($real -gt 15 -and $share -gt 5 -and $share -le $real + 15 -and $share + $lost -ge $real - 15) "in the table $share, missing $lost, by Windows $real`n$($r.Out)"
    $churn = Start-Process $proc -ArgumentList 'churn', '4' -WindowStyle Hidden -PassThru; $pHelpers += $churn
    Wait-Until { (Get-Process -Id $churn.Id -ErrorAction SilentlyContinue).TotalProcessorTime.TotalSeconds -gt 0.3 }
    $r = AP -t local stacks $churn.Id --sample 8s
    Check 'stacks --sample: a program that ends meanwhile is said to have ended, and is not given the time after it' ($r.Out -match 'of one core in use over ([\d.]+)(m?s); then it ENDED' -and ($Matches[2] -eq 'ms' -or [double]$Matches[1] -lt 6)) $r.Out

    # .NET itself samples a .NET (Core) program. Here ImportOrders does three times the work of SaveInvoice, through the
    # same 40 calls, next to ten threads that wake a hundred times a second and do nothing.
    if (Get-Command dotnet -ErrorAction SilentlyContinue | Where-Object { & $_.Source --list-sdks }) {
        $tfm = "net$((dotnet --version) -replace '^(\d+)\..*$', '$1').0"
        [void](pFile 'shop\ApShop.csproj' "<Project Sdk=`"Microsoft.NET.Sdk`"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>$tfm</TargetFramework><UseSharedCompilation>false</UseSharedCompilation></PropertyGroup></Project>")
        [void](pFile 'shop\Program.cs' @'
using System; using System.Diagnostics; using System.Runtime.CompilerServices; using System.Threading;
class Untouched { public int X; }
class Holder { public int Before = 5; public System.Text.Json.Nodes.JsonObject Nothing; }
static class Shop {
  static long x; static object kept = new Holder();
  [MethodImpl(MethodImplOptions.NoInlining)] static void Burn(int ms) { var s = Stopwatch.StartNew(); while (s.ElapsedMilliseconds < ms) for (int i = 0; i < 1000; i++) x += i * x; }
  [MethodImpl(MethodImplOptions.NoInlining)] static void Step(int n, int ms) { if (n > 0) { Step(n - 1, ms); x++; return; } Burn(ms); }
  [MethodImpl(MethodImplOptions.NoInlining)] static void ImportOrders() { Step(40, 30); x++; }
  [MethodImpl(MethodImplOptions.NoInlining)] static void SaveInvoice() { Step(40, 10); x++; }
  static void Main() {
    for (int i = 0; i < 10; i++) new Thread(() => { while (true) Thread.Sleep(10); }) { IsBackground = true }.Start();
    while (true) { ImportOrders(); SaveInvoice(); Thread.Sleep(80); }
  }
}
'@)
        $built = (& dotnet build "$p0\shop" -c Release -o "$p0\shop\out" --nologo --disable-build-servers 2>&1 | Out-String)
        if (-not (Test-Path "$p0\shop\out\ApShop.exe")) { Check 'a .NET program to sample could be built' $false $built }
        else {
            $shop = Start-Process "$p0\shop\out\ApShop.exe" -WindowStyle Hidden -PassThru; $pHelpers += $shop
            Wait-Until { $shop.HasExited -or (Get-Process -Id $shop.Id).TotalProcessorTime.TotalSeconds -gt 0.5 }
            $r = AP -t local stacks $shop.Id --sample 5s --top 10
            $within = { param($name) if ($r.Out -match "(?m)^\s*([\d.]+)%\s+([\d.]+)%\s+\S*$name\(") { [double]$Matches[2] } else { 0 } }
            $import = & $within 'ImportOrders'; $save = & $within 'SaveInvoice'; $sleep = & $within 'Sleep'
            Check 'stacks --sample (.NET): threads that only wake up now and then do not look busy, and a deep call is given to who made it' ($import -gt 55 -and $import -lt 90 -and $save -gt 10 -and $save -lt 45 -and $sleep -lt 15) $r.Out
            $r = AP -t local heap $shop.Id --show Holder
            Check 'heap --show: a field whose class the program has not used yet is null' ($r.Out -match '(?m)^\s+Before = 5' -and $r.Out -match '(?m)^\s+Nothing = null') $r.Out
        }
    } else { Write-Host '  skipped: no dotnet SDK here to build a program that .NET samples' -ForegroundColor Yellow }

    # ------------------------------------------------------------------ heap
    $r = AP -t local heap $id --show ApCache; $r2 = AP -t local heap $id --show Node
    Check 'heap: a class inside a generic one is not taken for the generic one, and is found by its own name' ($r.Out -match ': 1 reachable object of type' -and $r2.Out -match ': 3 reachable objects of type') "$($r.Out)`n$($r2.Out)"
    $r = AP -t local heap $id --type ApHeld --live
    Check 'heap: for .NET Framework it is said that objects only a local variable holds can be missing' ($r.Out -match '\.NET Framework: objects held only by a local variable') $r.Out

    # ------------------------------------------------------------------ dump --analyze: files that are damaged
    $dump = Join-Path $p0 'whole.dmp'
    $r = AP -t local dump $id -o $dump
    $bytes = [IO.File]::ReadAllBytes($dump); [IO.File]::WriteAllBytes("$p0\cut.dmp", $bytes[0..[int]($bytes.Length * 0.8)])
    $r = AP -t local dump --analyze $dump; $r2 = AP -t local dump --analyze "$p0\cut.dmp"
    Check 'dump --analyze: a dump that is cut short is called that, a whole one is not' ($r.Code -eq 0 -and $r.Out -notmatch 'CUT SHORT' -and $r2.Out -match '(?i)cut short') "$($r.Out)`n$($r2.Out)"
    # MDMP, its version, one stream in the list after the header: a thread list of 2 bytes; a memory list that begins before the file; nothing at all.
    $mini = { param([int]$type, [int]$size, [byte[]]$data) [byte[]]([Text.Encoding]::ASCII.GetBytes('MDMP') + [BitConverter]::GetBytes(42899) + [BitConverter]::GetBytes([int]($type -ge 0)) + [BitConverter]::GetBytes(32) + (New-Object byte[] 16) + [BitConverter]::GetBytes($type) + [BitConverter]::GetBytes($size) + [BitConverter]::GetBytes(44) + $data) }
    [IO.File]::WriteAllBytes("$p0\d1.dmp", (& $mini 3 2 (New-Object byte[] 8)))
    [IO.File]::WriteAllBytes("$p0\d2.dmp", (& $mini 9 32 ([byte[]]([BitConverter]::GetBytes([long]1) + [BitConverter]::GetBytes([long]-9000000000000) + [BitConverter]::GetBytes([long]65536) + [BitConverter]::GetBytes([long]4096)))))
    [IO.File]::WriteAllBytes("$p0\d3.dmp", (& $mini -1 0 (New-Object byte[] 8)))
    $bad = @('d1', 'd2', 'd3' | ForEach-Object { AP -t local dump --analyze "$p0\$_.dmp" })
    Check 'dump --analyze: a damaged dump is no crash dump, rather than one with nothing in it' (@($bad | Where-Object { $_.Code -eq 2 -and $_.Out -match 'cannot be read as a crash dump' -and $_.Out -notmatch 'Exception' }).Count -eq 3) (($bad | ForEach-Object { "$($_.Code) $($_.Out)" }) -join "`n")

    # ------------------------------------------------------------------ handles, ps, proc, top, threads
    $r = AP -t local handles $id --names --type Mutex; $r2 = AP -t local handles $id --names --type Nosuch
    Check 'handles --type Mutex is what Windows calls Mutant, and a type there is not is refused' ($r.Out -match "(?m)^Mutant\s+1\s+Local\\ApProc\.Mutex\.$id" -and $r2.Code -eq 2 -and $r2.Out -match 'Nosuch') "$($r.Out)`n$($r2.Code) $($r2.Out)"
    $r = AP -t local handles $id --names --type Process
    Check 'handles --names: a child that ended with exit code 259 has ended' ($r.Out -match '(?m)^Process\s+1\s+ApProc\.exe, ended') $r.Out
    $r = AP -t local ps lsass --cmd
    Check 'ps --cmd: a command line that cannot be read is a question mark, not an empty one' ($r.Out -match '(?m)^.*lsass\.exe.*(\?|lsass\.exe)\s*$') $r.Out
    $r = AP -t local top svchost --top 1
    Check 'top: says how many more there are' ($r.Out -match '(?m)^. \d+ more that match') $r.Out
    $r = AP -t local proc $id --grep x
    Check 'proc --grep without --env is refused, not ignored' ($r.Code -eq 2) "$($r.Code) $($r.Out)"
    $bytes = [IO.File]::ReadAllBytes($proc); $at = [Text.Encoding]::Unicode.GetString($bytes).IndexOf("FileVersion")   # the text beside the numbers
    if ($at -gt 0) { $at = [Text.Encoding]::Unicode.GetString($bytes).IndexOf('1.2.3.4', $at); [Text.Encoding]::Unicode.GetBytes('9.8.7.6').CopyTo($bytes, 2 * $at); [IO.File]::WriteAllBytes("$p0\version.exe", $bytes) }
    $r = AP -t local stat "$p0\version.exe"
    Check 'stat: the version is the one in numbers, which Windows and Explorer go by, and another one in words is said beside it' ($at -gt 0 -and $r.Out -match 'version\s+file 1\.2\.3\.4 \(its text says "9\.8\.7\.6"\)') $r.Out
    $pipes = Start-Process $proc -ArgumentList 'pipes', "`"$p0\pipes.txt`"" -WindowStyle Hidden -PassThru; $pHelpers += $pipes
    Wait-Until { Test-Path "$p0\pipes.txt" }
    $r = AP -t local handles $pipes.Id --names --type File --interval 1s
    Check 'handles --names --interval: a name that could be read only once is no handle that went' ($r.Code -eq 0 -and $r.Out -match 'not looked at' -and $r.Out -notmatch '(?m)^File\s+\d+\s+-\d') $r.Out

    # ------------------------------------------------------------------ wait and expect
    $little = Start-Process $proc -ArgumentList 'little' -WindowStyle Hidden -PassThru; $pHelpers += $little
    Wait-Until { (Get-Process -Id $little.Id).TotalProcessorTime.TotalMilliseconds -gt 0 }
    $r = AP -t local expect --idle $little.Id --below 4 --timeout 9s
    Check 'expect --idle: a program that uses two or three percent is below four, though Windows counts its time in steps of 16 ms' ($r.Code -eq 0) "$($r.Code) $($r.Out)"
    $r = AP -t local expect --start ApPro --timeout 1s
    Check 'expect --start: a name is the name of the program, not a part of it, and the one that is like it is named' ($r.Code -eq 1 -and $r.Out -match 'ApProc\.exe') "$($r.Code) $($r.Out)"
    $refused = @(@('expect', '--window', 'Program Manager', '--control', '#no-such', '--timeout', '1s'), @('stat', $slow, '--min', '9'), @('net', '--listen', '--all'), @('crashes', '--why', '--since', '1h'), @('crashes', '--system', '--max', '3'), @('stacks', "$id", '--sample', '1s', '--frames', '5'))
    $wrong = @(foreach ($line in $refused) { $r = AP -t local @line; if ($r.Code -ne 2) { "$line -> $($r.Code) $($r.Out)" } })
    Check 'an option that the form of a command given does not have is refused, not left out without a word' ($wrong.Count -eq 0) ($wrong -join "`n")
    # A letter beyond ASCII that this PC's own code page has: another one on a Korean PC than on an English one.
    $letter = [string](0xAC00, 0xE9, 0x416, 0x3B1 | ForEach-Object { [char]$_ } | Where-Object { [Text.Encoding]::Default.GetString([Text.Encoding]::Default.GetBytes([string]$_)) -ceq [string]$_ } | Select-Object -First 1)
    $ansi = Join-Path $p0 'ansi.log'; [IO.File]::WriteAllText($ansi, "first`r`nsaved $letter`r`n", [Text.Encoding]::Default)
    $r = AP -t local expect --file $ansi --grep "saved $letter" --timeout 1s
    Check 'expect --file --grep: reads a file in the PC''s own code page, as read does' ($letter -and $r.Code -eq 0) "$($r.Code) $($r.Out)"

    # ------------------------------------------------------------------ hangs: a window thread that computes is not "stuck"
    $window = Start-Process $proc -ArgumentList 'window', "`"$p0\go.txt`"", '0' -WindowStyle Hidden -PassThru; $pHelpers += $window
    Wait-Until { (AP -t local windows 'ApProc Window').Out -match "\b$($window.Id)\b" }
    $r = AP -t local hangs on $window.Id --after 500ms --no-dump
    Check 'hangs: with nothing caught it says what it cannot catch' ($r.Code -eq 0 -and (AP -t local hangs).Out -match ': 0 caught\. \(A window thread that waits in \.NET') $r.Out
    [void](New-Item "$p0\go.txt")
    Wait-Until { (AP -t local hangs show 1).Out -match '1\.5s later' } 50
    $r = AP -t local hangs show 1; $looks = (& $proc hung $Exe "-t local stacks $($window.Id)") -join "`n"; [void](New-Item "$p0\go.txt.stop")
    Check 'hangs show: a window thread that runs in one function is busy in there, not stuck' ($r.Out -match 'ApWindow\.Compute' -and $r.Out -match '1\.5s later \(the same function, and it runs: busy' -and $r.Out -notmatch 'stuck there') $r.Out
    Check 'stacks: a window that hangs is still hung for everybody who looks while its program is paused' ($looks -match '^hung before: True, looks that said it answers: 0, paused') $looks
    [void](AP stop)
}
finally {
    Pop-Location
    $env:PATH = $pPath
    foreach ($p in $pHelpers) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    $env:AGENTPROBE_INSTANCE = $pInstance; $env:AGENTPROBE_PORT = $pPort
}
