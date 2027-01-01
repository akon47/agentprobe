# trace, dbg, watch and blackbox: what they did not see or receive is said, and starting two at once leaves one. In the
# session on this PC (-t local), as an instance of its own. The .NET runtime that is traced is a stand-in that speaks the
# protocol of its diagnostics port, so nothing depends on a .NET SDK; no window takes the focus and no input is sent.
$trInstance = $env:AGENTPROBE_INSTANCE; $trPort = $env:AGENTPROBE_PORT
$env:AGENTPROBE_INSTANCE = 'fix-trace-checks'; $env:AGENTPROBE_PORT = '50061'
Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.IO; using System.IO.Pipes; using System.Runtime.InteropServices; using System.Text; using System.Threading;
namespace ApVerify
{
    /// <summary>The diagnostics port of a .NET process that is none: it answers as it is told to, and sends the exceptions it is given.</summary>
    public sealed class FakeRuntime
    {
        readonly string _name; readonly string _answer; readonly ManualResetEvent _go = new ManualResetEvent(false), _ended = new ManualResetEvent(false);
        readonly List<ulong> _stopped = new List<ulong>(); readonly List<string[]> _throws = new List<string[]>(); public int Asked;
        /// <param name="answer">"ok"; "late" (only after Go, or 25 s); "refuse"; "garbage"</param>
        public FakeRuntime(int pid, string answer, string throws) // a line for each: "number|message"
        {
            _name = "dotnet-diagnostic-" + pid; _answer = answer; if (answer != "late") _go.Set();
            foreach (var t in throws.Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries)) _throws.Add(t.Split(new[] { '|' }, 2));
            Listen();
        }
        public void Go() { _go.Set(); }
        public bool Stopped { get { lock (_stopped) return _stopped.Contains(77); } }
        void Listen()
        {
            var pipe = new NamedPipeServerStream(_name, PipeDirection.InOut, 10, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
            new Thread(() => { try { pipe.WaitForConnection(); Serve(pipe); } catch (Exception) { } finally { pipe.Dispose(); } }) { IsBackground = true }.Start();
        }
        static byte[] Read(Stream s, int n) { var b = new byte[n]; for (var at = 0; at < n;) { var got = s.Read(b, at, n - at); if (got == 0) throw new EndOfStreamException(); at += got; } return b; }
        void Serve(Stream pipe)
        {
            var head = Read(pipe, 20); var body = Read(pipe, BitConverter.ToUInt16(head, 14) - 20);
            Interlocked.Increment(ref Asked);
            _go.WaitOne(25000); // one that stands still takes no second request either
            Listen();
            if (_answer == "garbage") { pipe.Write(new byte[20], 0, 20); return; }
            if (_answer == "refuse") { Reply(pipe, 0xFF, BitConverter.GetBytes(0x80004005)); return; }
            if (head[17] == 1) { lock (_stopped) _stopped.Add(BitConverter.ToUInt64(body, 0)); Reply(pipe, 0, BitConverter.GetBytes(77UL)); _ended.Set(); return; }
            Reply(pipe, 0, BitConverter.GetBytes(77UL));
            var all = new MemoryStream(); Write(all);
            pipe.Write(all.ToArray(), 0, (int)all.Length); pipe.Flush();
            _ended.WaitOne(120000);
        }
        static void Reply(Stream pipe, byte code, byte[] body)
        {
            var m = new byte[20 + body.Length]; Encoding.ASCII.GetBytes("DOTNET_IPC_V1").CopyTo(m, 0); m[14] = (byte)m.Length; m[16] = 0xFF; m[17] = code; body.CopyTo(m, 20);
            pipe.Write(m, 0, m.Length); pipe.Flush();
        }
        // The stream ("nettrace"): objects with a type, blocks of events in them, each event with a number that counts the events of its thread.
        void Write(MemoryStream s)
        {
            var w = new BinaryWriter(s); w.Write(Encoding.ASCII.GetBytes("Nettrace")); w.Write(20); w.Write(Encoding.ASCII.GetBytes("!FastSerialization.1"));
            var now = DateTime.UtcNow; Begin(w, "Trace");
            foreach (var v in new[] { now.Year, now.Month, (int)now.DayOfWeek, now.Day, now.Hour, now.Minute, now.Second, now.Millisecond }) w.Write((short)v);
            w.Write(0L); w.Write(1000L); w.Write(8); w.Write(0); w.Write(1); w.Write(0); w.Write((byte)6);
            var kind = new MemoryStream(); var k = new BinaryWriter(kind); k.Write(1); k.Write(Encoding.Unicode.GetBytes("Microsoft-Windows-DotNETRuntime\0")); k.Write(80);
            Block(w, "MetadataBlock", new[] { Event(0, 0, kind.ToArray()) });
            var events = new List<byte[]>();
            foreach (var t in _throws) events.Add(Event(1, int.Parse(t[0]), Encoding.Unicode.GetBytes("System.InvalidOperationException\0" + t[1] + "\0")));
            Block(w, "EventBlock", events);
        }
        static void Begin(BinaryWriter w, string type) { w.Write(new byte[] { 5, 5, 1 }); w.Write(4); w.Write(4); w.Write(type.Length); w.Write(Encoding.ASCII.GetBytes(type)); w.Write((byte)6); }
        static void Block(BinaryWriter w, string type, IEnumerable<byte[]> events)
        {
            Begin(w, type); var b = new MemoryStream(); b.Write(new byte[] { 20, 0, 0, 0 }, 0, 4); b.Write(new byte[16], 0, 16); foreach (var e in events) b.Write(e, 0, e.Length);
            w.Write((int)b.Length); while (w.BaseStream.Position % 4 != 0) w.Write((byte)0); w.Write(b.ToArray()); w.Write((byte)6);
        }
        static byte[] Event(int kind, int number, byte[] payload)
        {
            var e = new byte[(80 + payload.Length + 3) / 4 * 4]; BitConverter.GetBytes(e.Length - 4).CopyTo(e, 0); BitConverter.GetBytes(kind).CopyTo(e, 4); BitConverter.GetBytes(number).CopyTo(e, 8);
            e[12] = 9; e[20] = 9; BitConverter.GetBytes(payload.Length).CopyTo(e, 76); payload.CopyTo(e, 80); return e;
        }
    }
    /// <summary>The section a debug-output viewer holds.</summary>
    public static class Viewer
    {
        [StructLayout(LayoutKind.Sequential)] struct SA { public int n; public IntPtr d; public int i; }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr CreateFileMappingW(IntPtr f, ref SA sa, uint p, uint hi, uint lo, string n);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string s, uint r, out IntPtr d, IntPtr z);
        static IntPtr _held;
        /// <summary>False when somebody on this PC has it already.</summary>
        public static bool Open(string sddl)
        {
            var sa = new SA { n = Marshal.SizeOf(typeof(SA)) }; ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out sa.d, IntPtr.Zero);
            _held = CreateFileMappingW(new IntPtr(-1), ref sa, 4, 0, 4096, "DBWIN_BUFFER"); var error = Marshal.GetLastWin32Error();
            if (_held != IntPtr.Zero && error != 183) return true;
            Close(); return false;
        }
        public static void Close() { if (_held != IntPtr.Zero) CloseHandle(_held); _held = IntPtr.Zero; }
    }
}
'@
$trAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
# A program that does nothing for a while: the stand-in answers in its name.
function Start-Quiet { $p = Start-Process ping -ArgumentList '-n', '300', '127.0.0.1' -WindowStyle Hidden -PassThru; $script:extra += $p; $p }
# Two commands at the same moment: what each said.
function Invoke-Both([string[]]$words) {
    $both = 1..2 | ForEach-Object {
        $i = New-Object Diagnostics.ProcessStartInfo $Exe, (($words | ForEach-Object { Quote $_ }) -join ' ')
        $i.UseShellExecute = $false; $i.CreateNoWindow = $true; $i.RedirectStandardOutput = $true; $i.RedirectStandardError = $true; $i.StandardOutputEncoding = [Text.Encoding]::UTF8
        [Diagnostics.Process]::Start($i)
    }
    $both | ForEach-Object { $_.StandardOutput.ReadToEnd() + $_.StandardError.ReadToEnd(); $_.WaitForExit() }
}
try {
    # ------------------------------------------------------------------ watch
    $r = AP -t local watch start ApVerifyNone --interval '2d'
    Check 'watch start: an interval longer than it can wait is refused' ($r.Code -eq 2 -and $r.Out -match '--interval is at most 1d') "$($r.Code) $($r.Out)"
    $r = AP -t local watch start ApVerifyNone --interval 1m; $r = AP -t local watch
    Check 'watch: processor time that was not measured yet is called that, not 0%' ($r.Out -match '(?m)^system\s+cpu not measured yet' -and $r.Out -notmatch 'cpu avg 0\.0%') $r.Out
    Check 'watch: nothing seen: says that what lives shorter than the interval may not have been' ($r.Out -match '(?m)^\(no process matching ApVerifyNone .*shorter than 1m' -and $r.Out -match '(?m)^no (events for|process start).*shorter than 1m') $r.Out
    [void](AP -t local watch stop)
    $alone = 0
    1..3 | ForEach-Object { $said = Invoke-Both '-t', 'local', 'watch', 'start', 'ApVerifyNone'; if (-not (@($said) -match 'the watch that was running')) { $alone++ }; [void](AP -t local watch stop) }
    Check 'watch start twice at the same moment: the second ends the first, and says so' ($alone -eq 0) "$alone of 3 times both said they were the only one: $($said -join ' / ')"
    # Looked at every 4 s, a program that ran for 5 s: how long it ran, not when it was missed.
    [void](AP -t local watch start ApVerifyNone PING --interval 4s)
    $short = Start-Process ping -ArgumentList '-n', '6', '127.0.0.1' -WindowStyle Hidden -PassThru; [void]$short.Handle

    # ------------------------------------------------------------------ trace: the diagnostics port of a .NET process
    $q = @(1..5 | ForEach-Object { Start-Quiet })
    $ok = New-Object ApVerify.FakeRuntime $q[0].Id, 'ok', (((1, 2, 3, 14 | ForEach-Object { "$_|order $_ has no customer" }) + '15|no connection') -join "`n")
    $late = New-Object ApVerify.FakeRuntime $q[1].Id, 'late', '1|the late one'
    $no = New-Object ApVerify.FakeRuntime $q[2].Id, 'refuse', ''
    $odd = New-Object ApVerify.FakeRuntime $q[3].Id, 'garbage', ''
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $r = AP -t local trace start $q[0].Id $q[1].Id $q[2].Id $q[3].Id $q[4].Id --exceptions --ports
    Check 'trace start: a .NET process that stands still does not hold it up' ($r.Code -eq 0 -and $clock.Elapsed.TotalSeconds -lt 20) "$($clock.Elapsed.TotalSeconds) s: $($r.Code) $($r.Out)"
    Check 'trace start: names each process that gives no exceptions, with its own reason' ($r.Out -match "\($($q[1].Id)\): it does not answer" -and $r.Out -match "\($($q[2].Id)\): the runtime refused the session \(0x80004005\)" -and $r.Out -match "\($($q[3].Id)\): what answers there is not a \.NET runtime" -and $r.Out -match "none from PING\.EXE \($($q[4].Id)\), which has no such port") $r.Out
    Wait-Until { $script:tr = AP -t local trace; $script:tr.Out -match 'no connection' } 20; $r = $script:tr
    Check 'trace: only a process without the port is called one that is not .NET Core 3' ($r.Out -match "no exceptions can be seen of PING\.EXE \($($q[4].Id)\): it offers no \.NET diagnostics port" -and $r.Out -match "no exceptions are received from .*\($($q[2].Id)\): the runtime refused" -and $r.Out -notmatch "\($($q[2].Id)\) none yet") $r.Out
    Check 'trace: exceptions that the runtime dropped are said, with how many' ($r.Out -match '(?m)^tracing .*! INCOMPLETE: at least 10 exceptions were dropped') $r.Out
    Check 'trace: messages that differ only in numbers are one line, which says so' ($r.Out -match '(?m)^tracing .*5 failures in 2 distinct' -and $r.Out -match '(?m)^EXCEPTION THROWN\s+4\s.*order 1 has no customer.*and 3 more messages that differ only in numbers') $r.Out
    $r = AP -t local trace --grep 'order 14'
    Check 'trace --grep: finds the one message among those' ($r.Out -match '(?m)^EXCEPTION THROWN\s+1\s.*order 14 has no customer') $r.Out
    $late.Go(); Wait-Until { $script:tr = AP -t local trace; $script:tr.Out -match 'the late one' } 20
    Check 'trace: a process that answers later is traced from then on' ($script:tr.Out -match 'the late one' -and $script:tr.Out -notmatch 'it does not answer') $script:tr.Out
    $r = AP -t local trace stop
    Check 'trace stop: every runtime is told that the session is over' ($r.Code -eq 0 -and $ok.Stopped -and $late.Stopped) "first $($ok.Stopped), second $($late.Stopped): $($r.Out)"
    # Stopped while a process still owes its answer: when it comes, its session is ended.
    $after = New-Object ApVerify.FakeRuntime $q[4].Id, 'late', ''
    [void](AP -t local trace start $q[4].Id --exceptions --ports); [void](AP -t local trace stop); $early = $after.Stopped; $after.Go(); Wait-Until { $after.Stopped } 20
    Check 'trace stop while a process has not answered yet: its session is ended when it does' ($after.Asked -ge 1 -and -not $early -and $after.Stopped) "asked $($after.Asked), ended $($after.Stopped)"
    if ($trAdmin) {
        # Windows' own trace (administrators only): a message longer than 1,000 characters is still a message.
        $long = Join-Path $work 'long.ps1'
        "Add-Type -TypeDefinition 'using System; public static class ApLong { public static void Run(string s) { try { throw new InvalidOperationException(s); } catch (InvalidOperationException) { } } }'`r`nwhile (`$true) { [ApLong]::Run('apverify-long ' + ('x' * 3000)); Start-Sleep -Milliseconds 200 }" | Set-Content $long -Encoding UTF8
        $thrower = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Quote $long) -WindowStyle Hidden -PassThru; $script:extra += $thrower
        [void](AP -t local trace start $thrower.Id --exceptions); Wait-Until { $script:tr = AP -t local trace --grep InvalidOperation; $script:tr.Out -match 'InvalidOperationException' } 60
        Check 'trace (elevated): an exception with a message of 3,000 characters keeps its message' ($script:tr.Out -match 'InvalidOperationException: apverify-long xxx') $script:tr.Out
        [void](AP -t local trace stop); $thrower.Kill()
    }

    # ------------------------------------------------------------------ watch: how long it ran
    $short.WaitForExit(); $ran = ($short.ExitTime - $short.StartTime).TotalSeconds
    Wait-Until { $script:tr = AP -t local watch --all-events; $script:seen = "$script:seen`n$($script:tr.Out)"; $script:seen -match "exit\s+PING\.EXE\($($short.Id)\)" } 30
    $told = [regex]::Match($script:seen, "exit\s+PING\.EXE\($($short.Id)\) code \S+.* after ([\d.]+)s")
    Check 'watch: how long a program ran is its own time, not the time until it was missed' ($told.Success -and [Math]::Abs([double]::Parse($told.Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture) - $ran) -le 0.6) "it ran $ran s: $($told.Value)"
    [void](AP -t local watch stop)

    # ------------------------------------------------------------------ dbg
    if ([ApVerify.Viewer]::Open('D:(D;;GA;;;WD)')) {
        $r = AP -t local dbg start; [ApVerify.Viewer]::Close(); $r2 = AP -t local dbg start
        Check 'dbg start: a channel that cannot be opened is an error, and the next start tries again' ($r.Code -ne 0 -and $r.Out -match 'nothing is captured' -and $r.Out -notmatch 'capture started' -and $r2.Code -eq 0 -and $r2.Out -match 'capture started') "$($r.Code) $($r.Out) / $($r2.Out)"
        [void](AP -t local dbg stop)
    }
    if ([ApVerify.Viewer]::Open('D:(A;;GA;;;WD)')) {
        $r = AP -t local dbg start --global; $r2 = AP -t local dbg; [ApVerify.Viewer]::Close()
        Check 'dbg start --global next to another viewer: says that lines are split, and so does each answer' ($r.Out -match 'lines are split' -and $r2.Out -match 'lines are split' -and ($trAdmin -or $r.Out -match 'needs agentprobe elevated')) "$($r.Out) / $($r2.Out)"
        [void](AP -t local dbg stop)
    }
    $alone = 0
    1..3 | ForEach-Object { $said = Invoke-Both '-t', 'local', 'dbg', 'start'; if (@(@($said) -match 'capture started').Count -ne 1) { $alone++ }; [void](AP -t local dbg stop) }
    Check 'dbg start twice at the same moment: one capture' ($alone -eq 0) "$alone of 3 times both started one: $($said -join ' / ')"

    # ------------------------------------------------------------------ blackbox
    function Start-Doomed { $p = Start-Process cmd -ArgumentList '/c', 'ping -n 4 127.0.0.1 >nul & exit -1073741819' -WindowStyle Hidden -PassThru; $script:extra += $p; $p }
    [void](AP -t local blackbox on --interval 500ms); Wait-Until { (AP -t local blackbox).Out -match '\d+ looks' }
    $one = Start-Doomed; $script:said = ''; Wait-Until { $script:said = (AP -t local ps $PID).Out; $script:said -match "cmd\.exe\($($one.Id)\) ended with" }
    $first = $script:said
    $two = Start-Doomed; $script:said = ''; Wait-Until { $script:said = (AP -t local ps $PID).Out; $script:said -match "cmd\.exe\($($two.Id)\) ended with" } 30
    Check 'blackbox: a second program that crashes soon after the first is told of, too' ($first -match "\[blackbox .*cmd\.exe\($($one.Id)\) ended with" -and $script:said -match "\[blackbox.*cmd\.exe\($($two.Id)\) ended with.*blackbox show \d") "$first / $($script:said)"
    $no = [regex]::Match($first, 'blackbox show (\d+)').Groups[1].Value
    1..30 | ForEach-Object { Start-Process cmd -ArgumentList '/c', 'ping -n 2 127.0.0.1 >nul' -WindowStyle Hidden }
    Wait-Until { (AP -t local blackbox show $no --all-events).Out -match '(?m)^\d+ \w+ events are not listed' } 20
    $r = AP -t local blackbox show $no --all-events
    Check 'blackbox show --all-events: of many events those nearest to the crash are listed, the crash among them' ($r.Out -match "exit  cmd\.exe\($($one.Id)\) code 0xC0000005" -and $r.Out -match '(?m)^\d+ other events are not listed \(the 40 nearest to') $r.Out
    $r = AP -t local blackbox show $no --at nonsense; $r2 = AP -t local blackbox show $no --all-events --at (Get-Date).ToString('HH:mm:ss')
    Check 'blackbox show --at: reads the time, and refuses what is none' ($r.Code -ne 0 -and $r.Out -match "'nonsense' is not a time" -and ($r2.Code -eq 0 -or $r2.Out -match 'is not in #')) "$($r.Code) $($r.Out) / $($r2.Out)"
}
finally {
    [ApVerify.Viewer]::Close()
    [void](AP -t local end); [void](AP stop)
    $q | Where-Object { $_ } | ForEach-Object { try { $_.Kill() } catch { } }
    Remove-Item (Join-Path $env:LOCALAPPDATA 'agentprobe-fix-trace-checks') -Recurse -Force -ErrorAction SilentlyContinue
    $env:AGENTPROBE_INSTANCE = $trInstance; $env:AGENTPROBE_PORT = $trPort
}
