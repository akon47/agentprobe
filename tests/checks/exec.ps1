# Checks of exec, start, logs, kill, freeze, limit, hold and http, with an instance, helpers and a small web server of
# their own. No check here gives `kill` a name that would mean other people's processes if a fix were missing.
$xInstance = $env:AGENTPROBE_INSTANCE; $xPort = $env:AGENTPROBE_PORT
$env:AGENTPROBE_INSTANCE = 'verifyexec'; $env:AGENTPROBE_PORT = '47920'
$x = Join-Path $work 'exec'; New-Item -ItemType Directory $x | Out-Null
$xHelpers = @()
$xTag = Get-Random -Minimum 10000 -Maximum 99999   # in the names and arguments of the helpers, so that only they are found
$xPing = { param($n) @(Get-CimInstance Win32_Process -Filter "Name='PING.EXE'" | Where-Object { $_.CommandLine -match "-n $n\b" }) }
# AP for a command that may leave a program running which holds the output: its end is what is waited for, not the output's.
function xAP([string[]]$arguments) {
    $p = Start-Process $Exe -ArgumentList ($arguments | ForEach-Object { Quote $_ }) -WindowStyle Hidden -PassThru -RedirectStandardOutput "$x\ap-out.txt" -RedirectStandardError "$x\ap-err.txt"
    [void]$p.Handle
    if (-not $p.WaitForExit(60000)) { $p.Kill(); return @{ Code = 'no answer within 60s'; Out = '' } }
    return @{ Code = $p.ExitCode; Out = ((Get-Content "$x\ap-out.txt", "$x\ap-err.txt" -Encoding UTF8) -join "`n") }
}
function xWrite([string]$name, [string]$text) { $p = Join-Path $x $name; [IO.File]::WriteAllText($p, $text, (New-Object Text.UTF8Encoding $false)); $p }
Push-Location $x
try {
    # ------------------------------------------------------------------ names
    # A script whose variable is empty sends ".exe" or "", and every process matches an empty name. `kill` shares the
    # rule that is read here through commands that only look.
    foreach ($option in '--start', '--exit') {
        $r = APRaw "-t local expect $option .exe --timeout 1s"
        Check "expect $option .exe: a name with nothing in it is refused, not met by any process" ($r.Code -eq 2 -and $r.Out -match 'names no program' -and $r.Out -notmatch '(?m)^ok') "$($r.Code) $($r.Out)"
    }
    $r = APRaw '-t local ps .exe'; $r2 = APRaw '-t local ps ""'
    Check 'ps with an empty name lists no process at all' ($r.Code -eq 2 -and $r2.Code -eq 2 -and $r.Out -match 'no matching process' -and $r2.Out -match 'no matching process') "$($r.Out)`n$($r2.Out)"
    $r = APRaw '-t local net --name .exe'
    Check 'net --name .exe is refused, it does not list the connections of every process' ($r.Code -eq 2 -and $r.Out -match 'names no program') "$($r.Code) $($r.Out)"

    # ------------------------------------------------------------------ exec
    $odd = "n-$([char]0xE9)$([char]0xD55C)$([char]0xE01).txt"   # a Latin, a Korean and a Thai letter: in no OEM code page together
    $f = xWrite 'odd.cmd' "@echo off`r`ngoto there`r`n:here`r`necho made %1`r`nexit /b 7`r`n:there`r`necho x> $odd`r`ngoto here`r`n"
    $r = AP -t local exec --shell cmd -f $f "a b"
    Check 'exec --shell cmd -f: letters outside the console''s code page stay what they are' ($r.Code -eq 7 -and $r.Out -match 'made "a b"' -and (Test-Path -LiteralPath (Join-Path $x $odd))) "$($r.Code) $($r.Out) / $((Get-ChildItem $x).Name -join ', ')"
    $r = AP -t local exec --shell cmd "echo one`necho two"
    Check 'exec --shell cmd with several lines is refused: cmd would run only the first' ($r.Code -eq 2 -and $r.Out -match 'only the first line' -and $r.Out -notmatch '(?m)^one') "$($r.Code) $($r.Out)"
    $r = AP -t local exec --shell cmd "echo one`r`n"
    Check '... and a line break at its end is no second line' ($r.Code -eq 0 -and $r.Out.Trim() -eq 'one') "$($r.Code) $($r.Out)"

    $f = xWrite 'wide.ps1' @'
$o = [Console]::OpenStandardOutput()
function Out-Wide($t) { $b = [Text.Encoding]::Unicode.GetBytes($t); $o.Write($b, 0, $b.Length); $o.Flush() }
Write-Output 'before'
Out-Wide ("first line`r`n`r`n" + [char]0xD55C + [char]0xAE00 + "`r`nlast wide`r`n")
Write-Output 'after'
'@
    $r = AP -t local exec -f $f
    Check 'exec: lines a program writes as UTF-16 are read as text, between lines that are not' ($r.Code -eq 0 -and $r.Out -eq "before`nfirst line`n`n$([char]0xD55C)$([char]0xAE00)`nlast wide`nafter") "$($r.Code) $($r.Out)"

    $r = AP -t local exec "Write-Error 'ps-one' -ErrorAction Continue; cmd /c 'echo NATIVE-ERR 1>&2 & exit 5'"
    Check 'exec: what a program writes to stderr is kept when PowerShell reported an error before it' ($r.Code -eq 5 -and $r.Out -match 'ps-one' -and $r.Out -match '(?m)^NATIVE-ERR' -and $r.Out -notmatch 'CLIXML|<Objs') "$($r.Code) $($r.Out)"

    $r = AP -t local exec --full '$s = New-Object Text.StringBuilder; $pad = "x" * 1000; foreach ($i in 1..3300) { [void]$s.Append("$i $pad`n") }; [Console]::Error.Write($s.ToString()); [Console]::Error.WriteLine("LAST-REASON"); exit 3'
    $leftOut = if ($r.Out -match '(?m)^\[(\d+) characters of the error output are left out here') { [int]$Matches[1] } else { 0 }
    Check 'exec: of more than 2 million characters of errors the end is kept, and the number left out is said' ($r.Code -eq 3 -and $r.Out -match 'LAST-REASON' -and $leftOut -gt 1000000 -and [Math]::Abs($r.Out.Length + $leftOut - 3300 * 1006) -lt 3000) "$($r.Code) length $($r.Out.Length), left out $leftOut"
    $script:lastRuns = @()   # megabytes that no later failure has to show

    $n = 300 + $xTag
    $r = xAP @('-t', 'local', 'exec', '--timeout', '8s', "cmd /c 'start /b ping -n $n 127.0.0.1 >nul 2>nul'; Set-Content '$x\spawned.txt' 1; Start-Sleep 120")
    Start-Sleep -Milliseconds 300
    $left = @(& $xPing $n)
    Check 'exec --timeout ends what a program that has ended itself had started, too' ((Test-Path "$x\spawned.txt") -and $r.Code -eq 124 -and $r.Out -match 'process tree killed\]' -and $left.Count -eq 0) "$($r.Code) $($r.Out) / still there: $($left.ProcessId)"
    $left | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

    $n++
    $r = AP -t local exec "Start-Process -NoNewWindow ping -ArgumentList '-n', '7', '127.0.0.1' -RedirectStandardOutput '$x\ping.txt'; Write-Output 'line one'; [Console]::Write('RESULT=42')"
    Check 'exec: a last line without a line break is given also when something is left running' ($r.Out -match '(?m)^RESULT=42$' -and $r.Out -match 'is still running') "$($r.Code) $($r.Out)"

    $r = AP -t local exec --timeout '60d' "Set-Content '$x\ran.txt' 1"
    Check 'exec --timeout 60d (longer than a timer runs) is refused before the command is started' ($r.Code -eq 2 -and $r.Out -match '24 days' -and -not (Test-Path "$x\ran.txt")) "$($r.Code) $($r.Out)"

    $f = xWrite 'arg.ps1' 'param($a, $b) "a=[$a] b=[$b]"'
    $value = "x$([char]0x2019); Write-Output INJECTED #"
    $r = AP -t local exec -f $f $value two
    Check 'exec -f: a typographic quote in an argument does not end the argument' ($r.Code -eq 0 -and $r.Out.Trim() -eq "a=[$value] b=[two]") "$($r.Code) $($r.Out)"

    # A program and a DLL with a name of Windows beside the exe (a downloads folder) are not used.
    $planted = Join-Path $x 'planted'; New-Item -ItemType Directory $planted | Out-Null
    if (Test-Path (Join-Path (Split-Path $Exe) 'agentprobe.dll')) { Get-ChildItem (Split-Path $Exe) -File | Copy-Item -Destination $planted } else { Copy-Item $Exe $planted }
    Copy-Item "$env:WINDIR\System32\hostname.exe" "$planted\powershell.exe"; Copy-Item "$env:WINDIR\System32\version.dll" "$planted\rstrtmgr.dll"
    $real = $Exe; $Exe = Join-Path $planted (Split-Path $real -Leaf)
    try { $r = AP -t local exec 'Write-Output real-powershell'; $r2 = AP -t local locks $f } finally { $Exe = $real }
    Check 'exec runs Windows'' PowerShell, not a powershell.exe beside agentprobe' ($r.Code -eq 0 -and $r.Out.Trim() -eq 'real-powershell') "$($r.Code) $($r.Out)"
    Check 'locks uses Windows'' DLL, not one of that name beside agentprobe' ($r2.Code -eq 0 -and $r2.Out -match 'not held open') "$($r2.Code) $($r2.Out)"

    # ------------------------------------------------------------------ http
    $server = xWrite 'server.ps1' @'
Add-Type -TypeDefinition @"
using System; using System.IO; using System.IO.Compression; using System.Net; using System.Net.Security; using System.Net.Sockets; using System.Security.Cryptography; using System.Security.Cryptography.X509Certificates; using System.Text; using System.Threading;
public static class ApServer {
  static int later; static X509Certificate2 cert;
  static byte[] Gzip(byte[] b) { var m = new MemoryStream(); using (var g = new GZipStream(m, CompressionMode.Compress)) g.Write(b, 0, b.Length); return m.ToArray(); }
  static void Answer(TcpClient c, bool tls) {
    try {
      using (c) {
        Stream s = c.GetStream(); if (tls) { var t = new SslStream(s); t.AuthenticateAsServer(cert); s = t; }
        var head = new StringBuilder(); int b; while (!head.ToString().EndsWith("\r\n\r\n") && (b = s.ReadByte()) >= 0) head.Append((char)b);
        if (head.Length == 0) return;
        var path = head.ToString().Split(' ')[1]; if (path == "/drop") return;
        byte[] body = Encoding.UTF8.GetBytes("Healthy"); string type = "text/plain", extra = "";
        if (path == "/gzip") { body = Gzip(Encoding.UTF8.GetBytes(new string('a', 14000))); extra = "Content-Encoding: gzip\r\n"; }
        if (path == "/badgzip" || (path == "/later" && Interlocked.Increment(ref later) < 4)) { body = Encoding.UTF8.GetBytes("plain text, not packed"); extra = "Content-Encoding: gzip\r\n"; }
        if (path == "/wide") { body = Encoding.Unicode.GetBytes("{\"ok\":true}"); type = "application/json; charset=utf-16"; }
        var h = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: " + type + "\r\n" + extra + "Content-Length: " + body.Length + "\r\nConnection: close\r\n\r\n");
        s.Write(h, 0, h.Length); s.Write(body, 0, body.Length); s.Flush();
      }
    } catch (Exception) { }
  }
  static int Listen(bool tls) {
    var l = new TcpListener(IPAddress.Loopback, 0); l.Start();
    new Thread(() => { while (true) { var c = l.AcceptTcpClient(); new Thread(() => Answer(c, tls)) { IsBackground = true }.Start(); } }) { IsBackground = true }.Start();
    return ((IPEndPoint)l.LocalEndpoint).Port;
  }
  public static string Start() {
    using (var key = RSA.Create()) {
      key.KeySize = 2048;
      var made = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSelfSigned(DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddDays(1));
      cert = new X509Certificate2(made.Export(X509ContentType.Pfx, "x"), "x");
    }
    return Listen(false) + " " + Listen(true);
  }
}
"@
Set-Content '__X__\ports.tmp' ([ApServer]::Start()); Rename-Item '__X__\ports.tmp' 'ports.txt'
Start-Sleep 7200
'@.Replace('__X__', $x)
    $xHelpers += Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Quote $server) -WindowStyle Hidden -PassThru
    Wait-Until { Test-Path "$x\ports.txt" }
    $plain, $tls = "$(Get-Content "$x\ports.txt" -ErrorAction SilentlyContinue)".Trim() -split ' '
    Check 'the small web server for the http checks runs' ($plain -and $tls) ''

    # It listens on 127.0.0.1 only, and localhost is ::1 first: that costs Windows two seconds when they are tried one
    # after the other. The best of three, as a busy machine can take long for anything.
    $times = foreach ($i in 1..3) { $r = AP -t local http "localhost:$plain/ok"; if ($r.Out -match ' in (\d+)ms') { [int]$Matches[1] } elseif ($r.Out -match ' in ([\d.]+)s') { [double]$Matches[1] * 1000 } }
    Check 'http localhost: a service that listens on 127.0.0.1 only is not said to take two seconds' ($times -and ($times | Measure-Object -Minimum).Minimum -lt 1500) "$times / $($r.Out)"
    $r = AP -t local http "localhost:$plain/gzip" --headers
    Check 'http: a compressed answer says so, with both sizes and the headers as they came' ($r.Code -eq 0 -and $r.Out -match '14K \(\d+B as gzip\)' -and $r.Out -match '(?m)^Content-Encoding: gzip$' -and $r.Out -match '(?m)^Content-Length: \d\d$' -and $r.Out -match 'aaaaaaaa') $r.Out
    $r = AP -t local http "localhost:$plain/badgzip"
    Check 'http: a body that is not the gzip its header says: the status is said, and what is wrong' ($r.Code -eq 2 -and $r.Out -match 'answered 200 OK, but its body is not the gzip' -and $r.Out -notmatch 'Exception|too long') "$($r.Code) $($r.Out)"
    $r = AP -t local wait --http "localhost:$plain/later" --says Healthy --timeout 60s
    Check 'wait --http --says goes on waiting while the body cannot be unpacked' ($r.Code -eq 0 -and $r.Out -match '^ok after') "$($r.Code) $($r.Out)"
    $r = AP -t local http "localhost:$plain/wide"; $r2 = AP -t local expect --http "localhost:$plain/wide" --says '"ok":true' --timeout 10s
    Check 'http: a body whose header says utf-16 is text, for http and for --says' ($r.Code -eq 0 -and $r.Out -match '\{"ok":true\}' -and $r2.Code -eq 0) "$($r.Out)`n$($r2.Out)"
    $r = AP -t local http "localhost:$plain/ok?next=http://x"
    Check 'http: "://" further back in an address without http:// is no scheme' ($r.Code -eq 0 -and $r.Out -match 'Healthy') "$($r.Code) $($r.Out)"
    $r = AP -t local http "https://localhost:$tls/drop" --insecure; $r2 = AP -t local http "https://localhost:$tls/ok" --insecure; $r3 = AP -t local http "https://localhost:$tls/drop"
    Check 'http --insecure: a server that hangs up is not said to have a certificate problem' ($r2.Code -eq 0 -and $r.Code -eq 7 -and $r.Out -match 'no answer' -and $r.Out -notmatch 'certificate|insecure' -and $r3.Out -match 'does not trust its certificate') "$($r.Out)`n$($r2.Out)`n$($r3.Out)"

    # A proxy that is not there any more (a debugging proxy that left its setting behind): it is named, not the server.
    $gone = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback), 0; $gone.Start(); $goneAt = $gone.LocalEndpoint.Port; $gone.Stop()
    $was = $env:HTTP_PROXY, $env:NO_PROXY; $env:HTTP_PROXY = "http://user:secret@127.0.0.1:$goneAt"; $env:NO_PROXY = $null
    try { $r = AP -t local http 'http://myserver.test:8080/health'; $r2 = AP -t local expect --http 'http://myserver.test:8080/health' --timeout 1s } finally { $env:HTTP_PROXY, $env:NO_PROXY = $was }
    Check 'http through a proxy that does not answer: the proxy is blamed, not the port of the server' ($r.Code -eq 7 -and $r2.Code -eq 1 -and ($r.Out, $r2.Out -notmatch "through the proxy 127\.0\.0\.1:$goneAt .*nothing listens there\. myserver\.test itself was not asked").Count -eq 0 -and "$($r.Out)$($r2.Out)" -notmatch 'secret') "$($r.Out)`n$($r2.Out)"

    # ------------------------------------------------------------------ jobs (from here on a session of its own on this PC)
    $r = AP -t local start --name first --shell cmd 'echo hi'
    $r2 = AP -t local wait --job first --timeout 30s
    Check 'a job that ended is seen to have ended, the first one of a session too' ($r2.Code -eq 0 -and (AP -t local jobs).Out -match '(?m)^\s*1\s+first\s.*\sexit 0') "$($r.Out)`n$($r2.Out)`n$((AP -t local jobs).Out)"
    $r = AP -t local start --name 1 --shell cmd 'echo hi'
    Check 'start --name 1: a number is refused as a name, it would mean another job' ($r.Code -eq 2 -and $r.Out -match 'is a number' -and (AP -t local jobs).Out -notmatch '(?m)^\s*2\s') "$($r.Code) $($r.Out)"
    [void](AP -t local start --name prompt "Write-Output 'starting'; [Console]::Write('Listening on 5000'); Start-Sleep 600")
    Wait-Until { (AP -t local logs prompt --all).Out -match 'Listening' } 15
    $r = AP -t local logs prompt
    Check 'logs: a line without its line break is shown as that, not as "no new output"' ($r.Out -match 'has not ended yet: Listening on 5000' -and $r.Out -notmatch 'no new output') $r.Out
    $n++
    [void](AP -t local start --name nest "cmd /c 'start /b ping -n $n 127.0.0.1 >nul 2>nul'; Start-Sleep 600")
    Wait-Until { @(& $xPing $n).Count -eq 1 }
    $r = AP -t local kill nest; Start-Sleep -Milliseconds 300; $left = @(& $xPing $n)
    Check 'kill <job> ends what a program that has ended itself had started, too' ($r.Code -eq 0 -and $r.Out -match '(?m)^job \d+ killed$' -and $left.Count -eq 0) "$($r.Code) $($r.Out) / still there: $($left.ProcessId)"
    $left | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

    $line = 'x' * 60 + "`r`n"; $big = xWrite 'big.txt' ($line * 100000)
    $r = AP -t local start --name big --shell cmd "type `"$big`""
    [void](AP -t local wait --job big --timeout 60s)
    $r2 = AP -t local logs big --tail 1
    Check 'start and logs: a job that wrote more than is kept is not said to have all of its lines' ($r.Out -notmatch 'has them all' -and $r2.Out -match '^\[\d+ characters of earlier output were dropped: the job writes more') "$($r.Out)`n$($r2.Out)"
    foreach ($i in 1..11) { $r = AP -t local start --name "small$i" --shell cmd "echo small $i" }   # answers when the job has ended
    Wait-Until { (AP -t local jobs).Out -notmatch '(?m)small\d+\s.*running' }
    $r = AP -t local logs big --tail 1; $r2 = AP -t local logs small1 --all
    Check 'jobs that ended long ago keep only the end of what they wrote, and logs says so' ($r.Out -match 'dropped: of a job that ended before the last 10 that did' -and $r.Out -match 'xxxxxx' -and $r2.Out -match 'small 1') "$($r.Out)`n$($r2.Out)"

    Add-Type -TypeDefinition 'public static class ApQuiet { public static void Main() { System.Threading.Thread.Sleep(1500); } }' -OutputType WindowsApplication -OutputAssembly "$x\quiet.exe"
    $r = AP -t local start --measure --timeout 30s --exe "$x\quiet.exe"
    Check 'start --measure: a program that ended did not "wait for input" at its end' ($r.Out -match 'waits for input not reached' -and $r.Out -match 'the program ended first') $r.Out

    # ------------------------------------------------------------------ kill, freeze, limit, hold
    $tree = "aptree$xTag"
    Add-Type -TypeDefinition 'public static class ApTree { public static void Main(string[] a) { if (a.Length == 0) System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(System.Reflection.Assembly.GetExecutingAssembly().Location, "x") { UseShellExecute = false, CreateNoWindow = true }); System.Threading.Thread.Sleep(600000); } }' -OutputType ConsoleApplication -OutputAssembly "$x\$tree.exe"
    $xHelpers += Start-Process "$x\$tree.exe" -WindowStyle Hidden -PassThru
    Wait-Until { @(Get-Process $tree -ErrorAction SilentlyContinue).Count -eq 2 }
    $r = AP -t local kill --name "$tree.exe" --tree
    Check 'kill --name --tree: one that ended with the other is no error' ($r.Code -eq 0 -and $r.Out -match "killed $tree" -and @(Get-Process $tree -ErrorAction SilentlyContinue).Count -eq 0) "$($r.Code) $($r.Out)"

    Add-Type -Namespace ApVerify -Name Suspend -MemberDefinition '[DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr process); [DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr process);'
    $stopped = { param($p) @((Get-Process -Id $p.Id).Threads | Where-Object { $_.ThreadState -ne 'Wait' -or $_.WaitReason -ne 'Suspended' }).Count -eq 0 }
    $one = "apx$xTag"
    $pair = foreach ($name in $one, "$($one)_helper") { Copy-Item "$env:WINDIR\System32\PING.EXE" "$x\$name.exe"; Start-Process "$x\$name.exe" -ArgumentList '-n', '3600', '127.0.0.1' -WindowStyle Hidden -PassThru }
    $xHelpers += $pair
    foreach ($p in $pair) { $p.PriorityClass = 'Normal'; [void](AP -t local freeze $p.Id); [void](AP -t local limit $p.Id --priority below) }
    $r = AP -t local freeze --off "$one.exe"; $r2 = AP -t local limit --off "$one.exe"
    $pair | ForEach-Object { $_.Refresh() }
    Check 'freeze --off and limit --off by name mean the program of exactly that name when there is one' ($r.Code -eq 0 -and $r2.Code -eq 0 -and "$($r.Out)$($r2.Out)" -notmatch '_helper' -and -not (& $stopped $pair[0]) -and (& $stopped $pair[1]) -and "$($pair[0].PriorityClass)" -eq 'Normal' -and "$($pair[1].PriorityClass)" -eq 'BelowNormal') "$($r.Out)`n$($r2.Out)"
    [void](AP -t local freeze --off); [void](AP -t local limit --off)

    # Suspended by something else as well: what this session did is taken back, and the program still does not run.
    [void][ApVerify.Suspend]::NtSuspendProcess($pair[0].Handle)
    $r0 = AP -t local freeze $pair[0].Id --off; $r1 = AP -t local freeze $pair[0].Id; $r = AP -t local freeze $pair[0].Id --off
    Check 'freeze --off: a program that something else holds suspended is not said to be resumed' ($r1.Code -eq 0 -and $r1.Out -match 'suspended already' -and $r.Code -eq 1 -and $r.Out -match 'STILL suspended' -and $r.Out -notmatch 'resumed' -and (& $stopped $pair[0])) "$($r1.Out)`n$($r.Out)"
    Check 'freeze --off of a program this session did not freeze says that it is suspended all the same' ($r0.Code -eq 2 -and $r0.Out -match 'has not frozen' -and $r0.Out -match 'is suspended all the same') $r0.Out
    [void][ApVerify.Suspend]::NtResumeProcess($pair[0].Handle)
    $r = AP -t local freeze $pair[0].Id --for '60d'; $holdMe = xWrite 'hold.txt' 'x'; $r2 = AP -t local hold $holdMe --for '60d'
    $free = try { [IO.File]::Open($holdMe, 'Open', 'ReadWrite', 'None').Close(); $true } catch { $false }
    Check 'freeze and hold --for 60d (longer than a timer runs) are refused with nothing frozen or locked' ($r.Code -eq 2 -and $r2.Code -eq 2 -and "$($r.Out)" -match '24 days' -and "$($r2.Out)" -match '24 days' -and $free -and -not (& $stopped $pair[0])) "$($r.Out)`n$($r2.Out)`nfree: $free"

    # What a limited program starts inherits its affinity and its low priority: that is put back with it.
    $parentScript = xWrite 'parent.ps1' ("Set-Content '$x\parent.txt' 1; while (-not (Test-Path '$x\go.txt')) { Start-Sleep -Milliseconds 100 }`r`n" +
        "`$i = New-Object Diagnostics.ProcessStartInfo `"`$env:WINDIR\System32\PING.EXE`", '-n 3600 127.0.0.1'; `$i.UseShellExecute = `$false; `$i.CreateNoWindow = `$true; `$c = [Diagnostics.Process]::Start(`$i); Set-Content '$x\child.tmp' `$c.Id; Rename-Item '$x\child.tmp' 'child.txt'; Start-Sleep 7200")
    $parent = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Quote $parentScript) -WindowStyle Hidden -PassThru
    $xHelpers += $parent
    Wait-Until { Test-Path "$x\parent.txt" }
    $parent.PriorityClass = 'Normal'; $affinity = [int64]$parent.ProcessorAffinity
    [void](AP -t local limit $parent.Id --cores 1 --priority below)
    Set-Content "$x\go.txt" 1; Wait-Until { Test-Path "$x\child.txt" }
    $child = Get-Process -Id ([int](Get-Content "$x\child.txt")); $xHelpers += $child
    $during = "$([int64]$child.ProcessorAffinity) $($child.PriorityClass)"
    $r = AP -t local limit $parent.Id --off; $child.Refresh()
    Check 'limit --off puts back what the program started meanwhile, too' ($during -eq '1 BelowNormal' -and $r.Code -eq 0 -and $r.Out -match '\d process(es)? it started meanwhile put back too' -and [int64]$child.ProcessorAffinity -eq $affinity -and "$($child.PriorityClass)" -eq 'Normal') "$during, then $([int64]$child.ProcessorAffinity) $($child.PriorityClass) / $($r.Out)"
    [void](AP -t local end)

    # ------------------------------------------------------------------ a PC shared read-only
    $key = [regex]::Match((AP list).Out, 'key ([0-9A-F]{4}(-[0-9A-F]{4}){3})').Groups[1].Value
    $xHelpers += Start-Minimized $Exe @('share', '--trust', $key, '--name', 'execlook', '--read-only')
    Wait-Until { (AP list).Out -match '(?m)^execlook\s' }
    $r = xAP @('-t', 'execlook', 'http', "http://127.0.0.1:$plain/ok", '--method')
    Check 'read-only: http with --method and no value is answered (it was not, ever)' ($r.Code -eq 2 -and $r.Out -match '--method needs a value') "$($r.Code) $($r.Out)"
    [void](AP -t execlook end)
}
finally {
    Pop-Location
    foreach ($p in $xHelpers) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    [void](AP stop)
    $env:AGENTPROBE_INSTANCE = $xInstance; $env:AGENTPROBE_PORT = $xPort
}
