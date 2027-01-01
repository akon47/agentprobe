# events, crashes, boots, net, reg, envsnap, mem --pool and firewall show: what they left out without a word, or said
# about more than they had looked at. In the session on this PC (-t local), as an instance of its own. Nothing on the PC
# is changed but keys made here under HKCU; no window takes the focus and no input is sent.
$sysInstance = $env:AGENTPROBE_INSTANCE; $sysPort = $env:AGENTPROBE_PORT
$env:AGENTPROBE_INSTANCE = 'fix-sys-checks'; $env:AGENTPROBE_PORT = '50041'
$y = Join-Path $work 'system'; New-Item -ItemType Directory $y | Out-Null
$sysTag = [Guid]::NewGuid().ToString('N').Substring(0, 8)
$sysKey = "Software\agentprobe-system-$sysTag"
$sysPrograms = 'Software\Microsoft\Windows\CurrentVersion\Uninstall'
$sysListen = @()
Add-Type -Namespace ApVerify -Name RegType -MemberDefinition '[DllImport("advapi32.dll", CharSet = CharSet.Unicode)] public static extern int RegSetKeyValueW(IntPtr key, string sub, string name, uint type, byte[] data, int size);'
function Set-Typed([string]$name, [int]$type, [byte[]]$data) { [void][ApVerify.RegType]::RegSetKeyValueW([IntPtr][int]0x80000001, $sysKey, $name, $type, $data, $data.Length) }
function Stamp([DateTime]$t) { $t.ToString('yyyy-MM-dd HH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture) }
try {
    # ------------------------------------------------------------------ reg
    $rk = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($sysKey)
    $rk.SetValue('long', ('a' * 450) + 'NEEDLE'); $rk.SetValue('q', [long]-1, 'QWord'); $rk.SetValue('tail', ('b' * 320) + 'END1'); $rk.SetValue('steady', ('c' * 320) + 'END1')
    $bytes = New-Object byte[] 64; $rk.SetValue('bytes', $bytes, 'Binary'); $rk.SetValue('place', '%USERPROFILE%\MyApp', 'ExpandString'); $rk.SetValue('plain', 'one')
    Set-Typed 'odd' 8 ([byte[]](1, 2, 3, 4)); Set-Typed 'void' 8 ([byte[]]@())
    $r = AP -t local reg "HKCU\$sysKey"
    Check 'reg: a value of a type that .NET does not read is not shown as an empty one; a QWORD is unsigned' ($r.Out -match '(?m)^\s+odd = \(REG_RESOURCE_LIST\) 01020304$' -and $r.Out -match '(?m)^\s+void = .*empty' -and $r.Out -match '(?m)^\s+q = 18446744073709551615 ') $r.Out
    $r = AP -t local reg "HKCU\$sysKey" --grep NEEDLE; $r2 = AP -t local reg "HKCU\$sysKey" --grep 'NoSuchText'
    Check 'reg --grep: finds what is behind the cut of a long value, and says when nothing matched' ($r.Out -match '(?m)^\s+long = a.*NEEDLE' -and $r2.Out -match '^no match in \d+ lines') "$($r.Out)`n$($r2.Out)"

    # ------------------------------------------------------------------ envsnap
    $pk = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("$sysPrograms\ApVerify-$sysTag-9"); $pk.SetValue('DisplayName', "ApVerify $sysTag"); $pk.SetValue('DisplayVersion', '9.0'); $pk.Close()
    $r0 = AP -t local envsnap --save $sysTag --reg "HKCU\$sysKey"
    $bytes[50] = 7; $rk.SetValue('bytes', $bytes, 'Binary'); $rk.SetValue('tail', ('b' * 320) + 'END2'); $rk.SetValue('place', "$env:USERPROFILE\MyApp", 'String'); Set-Typed 'odd' 8 ([byte[]](1, 2, 3, 5))
    $pk = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("$sysPrograms\ApVerify-$sysTag-1"); $pk.SetValue('DisplayName', "ApVerify $sysTag"); $pk.SetValue('DisplayVersion', '1.0'); $pk.Close()
    $r = AP -t local envsnap --diff $sysTag --reg "HKCU\$sysKey" --grep $sysTag
    $changed = @([regex]::Matches($r.Out, "(?m)^~ reg/\S*\\(\w+): ") | ForEach-Object { $_.Groups[1].Value } | Sort-Object) -join ','
    Check 'envsnap --diff: what changed behind the cut of a long value, in bytes, type, or an unusual type is a difference' ($changed -eq 'bytes,odd,place,tail') "$changed`n$($r0.Out)`n$($r.Out)"
    Check 'envsnap --diff: a second version of an installed program is a difference' ($r.Out -match "(?m)^~ program/ApVerify $sysTag \(user\): before=9\.0 \| now=1\.0, 9\.0") $r.Out
    $r = AP -t local envsnap --diff $sysTag --reg "HKCU\$sysKey" --grep 'NoSuchText'
    Check 'envsnap --diff --grep: no match is said' ($r.Out -match '--grep: no match in \d+ lines') $r.Out

    # ------------------------------------------------------------------ net
    $r = AP -t local net --name "NoSuchApp$sysTag"; $gone = Start-Process cmd -ArgumentList '/c exit' -WindowStyle Hidden -PassThru; $gone.WaitForExit(); $r2 = AP -t local net --pid $gone.Id
    Check 'net --name and --pid of a process that is not there: said, not "0"' ($r.Code -eq 2 -and $r2.Code -eq 2 -and ($r.Out + $r2.Out) -notmatch 'listening') "$($r.Out)`n$($r2.Out)"
    $web = New-Object Net.HttpListener; $web.Prefixes.Add('http://localhost:50043/'); $webOn = $false
    try { $web.Start(); $webOn = $true } catch { Write-Host "  skipped: HttpListener does not start here ($($_.Exception.Message))" -ForegroundColor Yellow }
    if ($webOn) {
        $r = AP -t local net --pid $PID --listen; $r2 = AP -t local net --port 50043 --listen; $web.Stop()
        Check 'net: a web server on HTTP.sys is not said to listen on nothing' ($r.Out -match 'listening \(tcp\): 0 .*HTTP\.sys' -and $r2.Out -match '(?s)System\(4\).*HTTP\.sys') "$($r.Out)`n$($r2.Out)"
    }
    $many = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback), 0; $many.Start(400); $sysListen += $many
    $clients = @(1..160 | ForEach-Object { $c = New-Object Net.Sockets.TcpClient; $c.Connect([Net.IPAddress]::Loopback, $many.LocalEndpoint.Port); $c; $many.AcceptTcpClient() })
    $r = AP -t local net --pid $PID; $clients | ForEach-Object { $_.Close() }
    $total = if ($r.Out -match 'connections \(tcp\): (\d+)') { [int]$Matches[1] } else { 0 }
    Check 'net: connections beyond the 300 that are listed are said' ($total -ge 320 -and $r.Out -match "$($total - 300) more connections not shown") "$total / $($r.Out.Substring([Math]::Max(0, $r.Out.Length - 300)))"
    $r = AP -t local net check 127.0.0.1:99999 "127.0.0.1:$($many.LocalEndpoint.Port)"
    Check 'net check: a port that cannot be does not keep the next address from being checked' ($r.Code -eq 1 -and $r.Out -match '99999: .*65535' -and $r.Out -match ': OK  127\.0\.0\.1') $r.Out
    if ([Net.Sockets.Socket]::OSSupportsIPv6 -and ([Net.Dns]::GetHostAddresses('localhost') | Where-Object { "$_" -eq '::1' })) {
        $six = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::IPv6Loopback), 0; $six.Server.ExclusiveAddressUse = $true; $six.Start(); $sysListen += $six
        $r = AP -t local net check "localhost:$($six.LocalEndpoint.Port)"
        Check 'net check <name>: a server that listens on IPv6 only is reached, and the address that refused is named' ($r.Code -eq 0 -and $r.Out -match ': OK  ::1 .*NOT at 127\.0\.0\.1 ConnectionRefused') $r.Out
    } else { Write-Host '  skipped: localhost has no IPv6 address here' -ForegroundColor Yellow }

    # ------------------------------------------------------------------ firewall show (only reads)
    $quote = [string][char]0x2019
    New-Item -ItemType Directory "$y\fw" | Out-Null; Push-Location "$y\fw"
    try {
        $odd = @("$y\fw\Bob${quote}s app.exe", "$y\fw\x$quote); Set-Content marker.txt hello; @(Write-Output ${quote}y.exe"); $odd | ForEach-Object { [IO.File]::WriteAllText($_, '') }
        $said = @($odd | ForEach-Object { AP -t local firewall show $_ })
        Check 'firewall show: a typographic quote in a path is a letter, not the end of a text in a command' (@($said | Where-Object { $_.Code -ne 0 -or $_.Out -notmatch '^no inbound rule for ' }).Count -eq 0 -and -not (Get-ChildItem $y -Recurse -Filter marker.txt)) (($said | ForEach-Object { $_.Out }) -join "`n")
    } finally { Pop-Location }
    $store = Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
    $inbound = @($store.GetValueNames() | ForEach-Object { "$($store.GetValue($_))" } | Where-Object { $_ -match '\|Dir=In\|' -and $_ -match '\|App=(%[^|]+)\|' } | ForEach-Object { [regex]::Match($_, '\|App=(%[^|]+)\|').Groups[1].Value })
    $stored = $inbound | Group-Object { [Environment]::ExpandEnvironmentVariables($_).ToLowerInvariant() } | Where-Object { Test-Path -LiteralPath $_.Name -PathType Leaf } | Sort-Object Count | Select-Object -First 1
    if ($stored) {
        $r = AP -t local firewall show $stored.Name
        Check 'firewall show: rules that Windows has stored with %SystemRoot% in the path are the program''s too' ($r.Code -eq 0 -and $r.Out -match '^ACTION' -and @($r.Out -split "`n" | Where-Object { $_ -match '^(allow|block)\s' }).Count -ge $stored.Count) "$($stored.Name) $($stored.Count)`n$($r.Out)"
    }

    # ------------------------------------------------------------------ events
    $all = @(AP -t local events --id 64999 --since '3650d'; AP -t local crashes "NoSuchApp$sysTag" --since '3650d'; AP -t local events --around unexpected --since '3650d')
    Check 'events, crashes and events --around unexpected: a time the log does not go back to is not said to have had nothing' (@($all | Where-Object { $_.Out -notmatch 'log reaches back only to \d' }).Count -eq 0) (($all | ForEach-Object { $_.Out }) -join "`n")
    $r = AP -t local boots --since '1000000d'; $r2 = AP -t local crashes --system --since '1000000d'
    Check 'boots and crashes --system: more days than there are is refused, not an exception' ($r.Code -eq 2 -and $r2.Code -eq 2 -and ($r.Out + $r2.Out) -notmatch 'Exception') "$($r.Out)`n$($r2.Out)"
    $events = @(Get-WinEvent -LogName System -MaxEvents 300 -ErrorAction SilentlyContinue)
    $found = $null
    foreach ($e in $events) {
        foreach ($d in @(([xml]$e.ToXml()).Event.EventData.Data)) {
            $v = if ($d -is [string]) { $d } else { "$($d.'#text')" }
            if ($v -match '^\w{6,60}$' -and $e.Message -and -not $e.Message.Contains($v) -and $e.ProviderName -notmatch $v) { $found = @{ Event = $e; Value = $v }; break }
        }
        if ($found) { break }
    }
    if ($found) {
        $asked = @('events', '--log', 'System', '--level', 'info', '--since', '60d', '--provider', $found.Event.ProviderName, '--id', $found.Event.Id, '--grep', $found.Value)
        $r = AP -t local @asked --data; $r2 = AP -t local @asked
        Check 'events --data --grep looks in the fields that --data prints; without --data the answer says where it looked' ($r.Out -match "(?m)^  data: .*$($found.Value.Substring(0, 6))" -and $r2.Out -match 'with --data also') "$($found.Value)`n$($r.Out)`n$($r2.Out)"
    } else { Write-Host '  skipped: no event in the System log has a field that its message leaves out' -ForegroundColor Yellow }
    # Two windows that overlap: an event that is the last of the older one only is printed as it is when asked for alone.
    $pair = $null
    for ($i = 1; $i -lt $events.Count - 1 -and -not $pair; $i++) {
        $one = $events[$i]; $gap = ($events[$i - 1].TimeCreated - $one.TimeCreated).TotalSeconds
        if ($gap -gt 2 -and $gap -lt 86400 -and $one.Message.Length -gt 30 -and $one.Properties.Count -gt 1 -and ($one.TimeCreated - $events[$i + 1].TimeCreated).TotalSeconds -gt 1) { $pair = @($events[$i - 1], $one) }
    }
    if ($pair) {
        $times = @($pair | ForEach-Object { Stamp $_.TimeCreated.AddMilliseconds(100) }); $span = "$([int][Math]::Ceiling(($pair[0].TimeCreated - $pair[1].TimeCreated).TotalSeconds) + 5)s"
        $alone = AP -t local events --around $times[1] --log System --before $span --after 100ms --per-window 1
        $line = @($alone.Out -split "`n" | Where-Object { $_ -match '^    \d\d-\d\d ' })[0]
        $r = AP -t local events --around ($times -join ',') --log System --before $span --after 100ms --per-window 1
        Check 'events --around: where windows overlap each event still has its message' ($line -and $r.Out.Contains($line)) "$line`n$($r.Out)"
    } else { Write-Host '  skipped: no two events in the System log lie far enough apart' -ForegroundColor Yellow }
    $r = AP -t local events --around (Get-Date).AddDays(40).ToString('yyyy-MM-dd HH:mm:ss') --log System
    Check 'events --around a time that has not come yet: said' ($r.Out -match 'still to come') $r.Out
    $later = (Get-Date).AddMinutes(20); $meant = if ($later.Date -eq (Get-Date).Date) { $later.AddDays(-1) } else { $later.Date + $later.TimeOfDay }
    if ($later.Date -eq (Get-Date).Date) {
        $r = AP -t local events --around $later.ToString('HH:mm:ss') --log System
        Check 'events --around a time of day that is still to come today: the one of yesterday' ($r.Out.Contains($meant.ToString('MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)) -and $r.Out -notmatch 'still to come') $r.Out
    }
    # A window that is not reached, because newer windows use up all that is read of a log, did not have "no event".
    $reader = New-Object Diagnostics.Eventing.Reader.EventLogReader (New-Object Diagnostics.Eventing.Reader.EventLogQuery 'System', 'LogName')
    $info = Get-WinEvent -ListLog System
    if ($info.RecordCount -gt 5400) {
        $reader.Seek([IO.SeekOrigin]::End, -5300); $far = $reader.ReadEvent().TimeCreated; $now = Get-Date
        $wide = "$([int]($now - $far).TotalSeconds - 120)s"   # the newest window begins two minutes after that event; the other one, as long, holds it
        $r = AP -t local events --around "$(Stamp $now),$(Stamp $far.AddSeconds(1))" --log System --before $wide --after 1s
        Check 'events --around: a window that was not read for the many events of a newer one is read by itself' ($r.Out -notmatch 'had no event' -and $r.Out -match "(?m)^  $($far.AddSeconds(1).ToString('MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)): \d+ events") "$far $wide`n$($r.Out)"
    } else { Write-Host "  skipped: the System log holds $($info.RecordCount) events, fewer than are read at once" -ForegroundColor Yellow }
    $reader.Dispose()

    # ------------------------------------------------------------------ crashes
    # Programs made here that end as a .NET program does when Windows writes nothing but .NET's own event about it.
    # Environment.FailFast puts Windows' "Unknown Hard Error" box on the screen, which SetErrorMode does not prevent:
    # only on a CI machine, never on a PC that a person uses.
    $app = "ApSys$sysTag"; $ways = @('throw'); if ($env:CI) { $ways += 'fast' } else { Write-Host '  skipped: Environment.FailFast shows an error box of Windows (only run on CI)' -ForegroundColor Yellow }
    Set-Content "$y\$app.cs" @'
using System; using System.Runtime.InteropServices;
public static class P {
    [DllImport("kernel32.dll")] static extern uint SetErrorMode(uint mode);
    public static void Main(string[] a) { SetErrorMode(3); if (a[0] == "fast") Environment.FailFast("apverify gives up"); throw new InvalidOperationException("apverify"); }
}
'@
    & powershell.exe -NoProfile -Command "Add-Type -Path '$y\$app.cs' -OutputAssembly '$y\$app.exe' -OutputType ConsoleApplication" | Out-Null
    $ends = @($ways | ForEach-Object { Start-Process "$y\$app.exe" -ArgumentList $_ -WindowStyle Hidden -PassThru }); $script:extra += $ends
    Wait-Until { @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = '.NET Runtime'; StartTime = (Get-Date).AddMinutes(-5) } -ErrorAction SilentlyContinue | Where-Object { $_.Message -match $app }).Count -ge $ways.Count } 20
    $ends | ForEach-Object { if (-not $_.HasExited) { try { $_.Kill() } catch { } } }   # one that failed fast can stand still until Windows' error reporting answers
    $r = AP -t local crashes --why $app
    Check 'crashes --why: the command it names has the program''s name, not the text of the event' ($r.Out -match "crashdumps on $app\.exe --full") $r.Out
    if ($env:CI) {
        $r = AP -t local crashes --since 10m $app
        Check 'crashes: a program that ended itself with Environment.FailFast is there, with what it said' ($r.Out -match "(?m)\.NET  $app\.exe: .*FailFast.*apverify gives up") $r.Out
        # The events of two other ends, written as .NET writes them (into the log of a CI machine only).
        [Diagnostics.EventLog]::WriteEntry('.NET Runtime', "Application: ${app}A.exe`nCoreCLR Version: 10.0.0`n.NET Version: 10.0.0`nDescription: The process was terminated due to an unhandled exception.`nStack:`n   at System.Runtime.InteropServices.Marshal.Release(IntPtr)`n", 'Error', 1026)
        [Diagnostics.EventLog]::WriteEntry('.NET Runtime', "Description: A .NET application failed.`nApplication: ${app}B.exe`nPath: C:\Apps\${app}B.exe`nMessage: A fatal error was encountered. The library 'hostpolicy.dll' required to execute the application was not found.`n", 'Error', 1023)
        $r = AP -t local crashes --since 10m $app
        Check 'crashes: a .NET line says what happened when .NET names no exception, and when its host could not start the program' ($r.Out -match "(?m)\.NET  ${app}A\.exe: The process was terminated" -and $r.Out -match "(?m)\.NET  ${app}B\.exe: its \.NET host could not start it: .*hostpolicy") $r.Out
    }

    # ------------------------------------------------------------------ crashes --system
    $live = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Windows Error Reporting'; Id = 1001; StartTime = (Get-Date).AddDays(-30) } -ErrorAction SilentlyContinue | Where-Object { "$($_.Properties[2].Value)" -eq 'LiveKernelEvent' })
    $written = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'volmgr'; Id = 162; StartTime = (Get-Date).AddDays(-30) } -ErrorAction SilentlyContinue).Count
    $r = AP -t local crashes --system --since '30d'
    $reports = @($live | ForEach-Object { "$($_.Properties[19].Value)" } | Sort-Object -Unique).Count
    Check 'crashes --system: a report that was logged several times is one report; a dump that was written is no problem' ($(if ($reports) { $r.Out -match "(?m)^live kernel events: $reports error report" } else { $r.Out -notmatch '(?m)^live kernel events: \d' }) -and $r.Out -notmatch '#162 x\d' -and (-not $written -or $r.Out -match '#162\): \d')) "$($live.Count) events, $reports reports`n$($r.Out)"

    # ------------------------------------------------------------------ mem --pool
    $r = AP -t local mem --pool --grep 'Io  '
    Check 'mem --pool: a tag too short to look for is not said to be in no driver' ($r.Out -match '(?m)^Io\s.*too short') $r.Out

    # The end of the session claims only what was still on. (Closes prompts of Windows that are on the screen: not on a PC in use.)
    if (-not $SkipInput) {
        [void](AP -t local firewall dismiss --auto); [void](AP -t local firewall dismiss --auto off); $r = AP -t local end
        Check 'end: does not claim to have switched off a `firewall dismiss --auto` that was off already' ($r.Out -notmatch 'firewall prompts') $r.Out
    }
}
finally {
    $sysListen | ForEach-Object { try { $_.Stop() } catch { } }; if ($web) { $web.Close() }
    [void](AP -t local end); [void](AP stop)
    if ($rk) { $rk.Close() }
    foreach ($k in $sysKey, "$sysPrograms\ApVerify-$sysTag-9", "$sysPrograms\ApVerify-$sysTag-1") { [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($k, $false) }
    Remove-Item (Join-Path $env:LOCALAPPDATA 'agentprobe-fix-sys-checks') -Recurse -Force -ErrorAction SilentlyContinue
    $env:AGENTPROBE_INSTANCE = $sysInstance; $env:AGENTPROBE_PORT = $sysPort
}
