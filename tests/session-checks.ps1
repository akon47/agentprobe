# Checks that need a session, with targets of their own. Dot-sourced by verify.ps1 (which has the helpers AP, Check,
# Start-Minimized...), as a further instance: own background process, state folders, port and temp folder.
Write-Host "`nsession checks with their own targets"
$moreInstance = $env:AGENTPROBE_INSTANCE; $morePort = $env:AGENTPROBE_PORT; $moreTemp = $env:TEMP; $moreTmp = $env:TMP
$m = Join-Path $work 'own-targets'; $mt = Join-Path $m 'temp'
New-Item -ItemType Directory $m, $mt | Out-Null
$moreStates = 'verifymore', 'verifymoreb', 'verifymorec' | ForEach-Object { Join-Path $env:LOCALAPPDATA "agentprobe-$_" }
$moreStates | Where-Object { Test-Path $_ } | ForEach-Object { Remove-Item $_ -Recurse -Force }   # names and keys of an earlier run
function Start-MoreShare([string]$instance, [string[]]$arguments) {
    $env:AGENTPROBE_INSTANCE = $instance; $env:TEMP = $mt; $env:TMP = $mt
    try { $p = Start-Minimized $Exe (@('share', '--trust', $moreKey) + $arguments) } finally { $env:AGENTPROBE_INSTANCE = 'verifymore'; $env:TEMP = $moreTemp; $env:TMP = $moreTmp }
    $script:extra += $p
    return $p
}
function MoreLine([string]$pattern) { @((AP list).Out -split "`n" | Where-Object { $_ -match $pattern }) | Select-Object -First 1 }
try {
    $env:AGENTPROBE_INSTANCE = 'verifymore'; $env:AGENTPROBE_PORT = '48658'
    $moreKey = [regex]::Match((AP list).Out, 'key ([0-9A-F]{4}(-[0-9A-F]{4}){3})').Groups[1].Value

    # Workspaces of sessions that were cut off: an old one goes, one that was used lately or has settings in it stays.
    $wf = Join-Path $mt 'agentprobe'
    foreach ($n in 'work-0ld00000', 'work-new00000', 'work-kept0000') {
        New-Item -ItemType Directory "$wf\$n" | Out-Null; Set-Content "$wf\$n\file.txt" x; Set-Content "$wf\$n.inuse" ''
        (Get-Item "$wf\$n").CreationTimeUtc = [DateTime]::UtcNow.AddDays(-4)
        (Get-Item "$wf\$n.inuse").LastWriteTimeUtc = [DateTime]::UtcNow.AddDays($(if ($n -eq 'work-new00000') { -0.5 } else { -3 }))
    }
    New-Item -ItemType Directory "$wf\work-kept0000\kept" | Out-Null; Set-Content "$wf\work-kept0000\kept\a.reg" x

    $moreShare = Start-MoreShare 'verifymore' @('--name', 'gpu-rig')
    Wait-Until { MoreLine '^gpu-rig\s' } 40
    if (-not (MoreLine '^gpu-rig\s')) { Check 'the target for the further session checks connects' $false (AP list).Out }
    else {
        Wait-Until { -not (Test-Path "$wf\work-0ld00000") } 20
        Check 'a workspace nobody used for days is removed at the next start; one used lately and one with remembered settings stay' (-not (Test-Path "$wf\work-0ld00000") -and -not (Test-Path "$wf\work-0ld00000.inuse") -and (Test-Path "$wf\work-new00000\file.txt") -and (Test-Path "$wf\work-kept0000\kept\a.reg")) ((Get-ChildItem $wf).Name -join ', ')

        # ------------------------------------------------------------------ http
        $webPort = 48677; $web = Join-Path $m 'web.ps1'
        @'
param($Port)
$l = New-Object System.Net.HttpListener; $l.Prefixes.Add("http://127.0.0.1:$Port/"); $l.Start()
while ($true) {
    $c = $l.GetContext(); $r = $c.Response; $type = 'text/plain'
    $body = (New-Object IO.StreamReader($c.Request.InputStream, [Text.Encoding]::UTF8)).ReadToEnd()
    $text = switch ($c.Request.Url.AbsolutePath) {
        '/health' { 'state: Healthy' }
        '/fail' { $r.StatusCode = 500; 'database is locked' }
        '/long' { 'y' * 6000 }
        '/go' { $r.StatusCode = 302; $r.RedirectLocation = '/health'; '' }
        '/echo' { $c.Request.HttpMethod + '|' + $c.Request.ContentType + '|' + $c.Request.Headers['X-Test'] + '|' + $body }
        default { $r.StatusCode = 404; 'nothing here' }
    }
    $b = [Text.Encoding]::UTF8.GetBytes($text); $r.ContentType = "$type; charset=utf-8"; $r.ContentLength64 = $b.Length
    if ($c.Request.HttpMethod -ne 'HEAD') { $r.OutputStream.Write($b, 0, $b.Length) }; $r.Close()
}
'@ | Set-Content $web -Encoding ascii
        $r = AP -t gpu-rig expect --timeout 1s --http "127.0.0.1:$webPort/health"
        Check 'expect --http: an address nothing listens on fails, and says that' ($r.Code -eq 1 -and $r.Out -match 'nothing listens') "$($r.Code) $($r.Out)"
        $script:extra += Start-Process powershell -WindowStyle Hidden -PassThru -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$web`"", $webPort
        $r = AP -t gpu-rig wait --timeout 60s --http "http://127.0.0.1:$webPort/health" --says 'state: \w+'
        Check 'wait --http: goes on when the service answers' ($r.Code -eq 0 -and $r.Out -match '^ok after') "$($r.Code) $($r.Out)"
        $base = "http://127.0.0.1:$webPort"
        $r = AP -t gpu-rig http "$base/fail"
        Check 'http: a 500 is exit 1 with its status and its text' ($r.Code -eq 1 -and $r.Out -match '^500 ' -and $r.Out -match 'database is locked') "$($r.Code) $($r.Out)"
        $han = [string][char]0xD55C + [char]0xAE00
        $r = AP -t gpu-rig http "$base/echo" --json "{`"a`":`"$han`"}" --header 'X-Test: one'
        Check 'http --json: a POST with the text as UTF-8, the type and the header' ($r.Code -eq 0 -and $r.Out.Contains("POST|application/json; charset=utf-8|one|{`"a`":`"$han`"}")) "$($r.Code) $($r.Out)"
        $r = APIn "{`"b`":`"$han`"}" -t gpu-rig http "$base/echo" --method PUT --json -
        Check 'http --json -: the text from stdin' ($r.Code -eq 0 -and $r.Out.Contains("PUT|") -and $r.Out.Contains("{`"b`":`"$han`"}")) "$($r.Code) $($r.Out)"
        $r = AP -t gpu-rig http "$base/echo" --json '{a:1}'
        Check 'http --json: what is not JSON is not sent (exit 2)' ($r.Code -eq 2 -and $r.Out -match 'not JSON' -and $r.Out -match 'Nothing was sent') "$($r.Code) $($r.Out)"
        $r = AP -t gpu-rig http "$base/go"
        Check 'http: a redirect is followed and said' ($r.Code -eq 0 -and $r.Out -match 'redirected to .*/health' -and $r.Out -match 'Healthy') "$($r.Code) $($r.Out)"
        $r = AP -t gpu-rig http "$base/long" --max 50
        Check 'http: a long body is cut and says so' ($r.Out -match '(?m)^y{50}$' -and $r.Out -match 'the first 50 of 6000 characters') "$($r.Code) $($r.Out)"
        $r = AP -t gpu-rig http '127.0.0.1:48678'
        Check 'http: no answer is exit 7 with the reason' ($r.Code -eq 7 -and $r.Out -match 'nothing listens') "$($r.Code) $($r.Out)"

        # ------------------------------------------------------------------ keep
        $kd = Join-Path $m 'settings'; $kk = "HKCU:\Software\agentprobe-verify-$([Guid]::NewGuid().ToString('N').Substring(0, 8))"; $kr = $kk.Replace(':', '')
        New-Item -ItemType Directory $kd, "$kd\sub" | Out-Null; Set-Content "$kd\a.json" 'one'; Set-Content "$kd\sub\b.txt" 'two'; Set-Content "$kd\ro.txt" 'ro'; (Get-Item "$kd\ro.txt").IsReadOnly = $true
        New-Item $kk | Out-Null; Set-ItemProperty $kk n 5; [void](New-ItemProperty $kk e -Value '%TEMP%\x' -PropertyType ExpandString); [void](New-ItemProperty $kk m -Value @('a', 'b') -PropertyType MultiString); New-Item "$kk\sub" | Out-Null; Set-ItemProperty "$kk\sub" q 1
        function KeepState { ((Get-ChildItem $kd -Recurse | Sort-Object FullName | ForEach-Object { "$($_.FullName) $($_.LastWriteTimeUtc.Ticks * [int](-not $_.PSIsContainer)) $(if (-not $_.PSIsContainer) { $_.IsReadOnly; (Get-FileHash $_.FullName).Hash })" }) + @(@($kk) + @(Get-ChildItem $kk -Recurse | ForEach-Object { $_.PSPath }) | Sort-Object | ForEach-Object { $key = Get-Item $_; $key.Name; $key.GetValueNames() | Sort-Object | ForEach-Object { "$_=$($key.GetValueKind($_)):$($key.GetValue($_, $null, 'DoNotExpandEnvironmentNames') -join '|')" } })) -join "`n" }
        function KeepChange { Set-Content "$kd\a.json" 'changed'; Remove-Item "$kd\sub" -Recurse; Set-ItemProperty "$kd\ro.txt" IsReadOnly $false; Set-Content "$kd\ro.txt" 'changed'; New-Item -ItemType Directory "$kd\new\deep" -Force | Out-Null; Set-Content "$kd\new\deep\c.txt" x; Set-ItemProperty $kk n 6; Remove-ItemProperty $kk e; Set-ItemProperty $kk added 1; Remove-Item "$kk\sub"; New-Item "$kk\other" | Out-Null; Set-Content "$m\later.txt" x }
        $was = KeepState
        $linked = Join-Path $m 'linked'; New-Item -ItemType Directory $linked | Out-Null; Set-Content "$linked\in.txt" x; New-Item -ItemType Junction "$linked\to" -Value "$kd\sub" | Out-Null
        $r = AP -t gpu-rig keep $linked
        Check 'keep says that a link in a folder is not part of what it puts back' ($r.Code -eq 0 -and $r.Out -match '1 file, .*NOT 1 link') "$($r.Code) $($r.Out)"
        [void](AP -t gpu-rig keep --forget)
        $r = AP -t gpu-rig keep $env:APPDATA
        Check 'keep refuses a folder that holds much more than one app''s settings' ($r.Code -eq 2 -and $r.Out -match 'Nothing was remembered') "$($r.Code) $($r.Out)"
        $r = AP -t gpu-rig keep $kd $kr "$m\later.txt"
        Check 'keep: remembers a folder, a registry key and that a file is not there' ($r.Code -eq 0 -and ([regex]::Matches($r.Out, 'remembered')).Count -eq 3) "$($r.Code) $($r.Out)"
        KeepChange
        $r = AP -t gpu-rig keep
        Check 'keep: says what has changed' ($r.Out -match 'changed a\.json' -and $r.Out -match 'gone sub\\b\.txt' -and $r.Out -match 'new new\\deep\\c\.txt' -and $r.Out -match 'changed n' -and $r.Out -match 'gone e\b' -and $r.Out -match 'it exists now') $r.Out
        $r = AP -t gpu-rig keep --restore
        Check 'keep --restore: files, times, attributes, folders and registry values are as they were' ($r.Code -eq 0 -and (KeepState) -eq $was -and -not (Test-Path "$m\later.txt")) "$($r.Code) $($r.Out)`n$(KeepState)`nwas`n$was"

        # ------------------------------------------------------------------ fps --presents, counters, Microsoft's symbols
        $r = AP -t gpu-rig fps --presents all --for 1s
        Check 'fps --presents: counts what programs draw, or says which right is missing' (($r.Code -eq 0 -and $r.Out -match 'swap chain|handed over no picture') -or ($r.Code -eq 2 -and $r.Out -match 'Performance Log Users')) "$($r.Code) $($r.Out)"
        $r = AP -t gpu-rig counters $PID
        if ($PSVersionTable.PSEdition -ne 'Core') { Check 'counters: a .NET Framework process is refused with the reason' ($r.Code -eq 2 -and $r.Out -match 'offers no \.NET diagnostics port') "$($r.Code) $($r.Out)" }
        if (Get-Command dotnet -ErrorAction SilentlyContinue) {
            $cd = Join-Path $m 'cnt'; New-Item -ItemType Directory $cd | Out-Null
            "<Project Sdk=`"Microsoft.NET.Sdk`"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net$((dotnet --version) -replace '^(\d+)\..*$', '$1').0</TargetFramework></PropertyGroup></Project>" | Set-Content "$cd\apcount.csproj"
            'using System; using System.Threading; class P { static void Main() { var end = DateTime.UtcNow.AddMinutes(5); while (DateTime.UtcNow < end) { try { throw new InvalidOperationException(); } catch { } Thread.Sleep(100); } } }' | Set-Content "$cd\p.cs"
            $built = & dotnet build $cd -c Release -o "$cd\out" 2>&1 | Out-String
            if (Test-Path "$cd\out\apcount.exe") {
                $counted = Start-Process "$cd\out\apcount.exe" -WindowStyle Hidden -PassThru; $script:extra += $counted
                Wait-Until { (AP -t gpu-rig counters $counted.Id --for 2s).Code -eq 0 } 20
                $r = AP -t gpu-rig counters $counted.Id --for 5s --grep '^(exception-count|working-set|threadpool-thread-count)$'
                $rate = [regex]::Match($r.Out, '(?m)^exception-count\s+[\d.]+/s\s+[\d.]+\s+([\d.]+)\s'); $ws = [regex]::Match($r.Out, '(?m)^working-set\s+([\d.]+)\s')
                $real = (Get-Process -Id $counted.Id).WorkingSet64 / 1e6
                Check 'counters: the exceptions a program throws (at most 10 a second) and its working set, as Windows gives it' ($r.Code -eq 0 -and $rate.Success -and [double]$rate.Groups[1].Value -gt 3 -and [double]$rate.Groups[1].Value -le 11.5 -and $ws.Success -and (Near ([double]$ws.Groups[1].Value) $real 0.4 5)) "$($r.Code) $($r.Out)  working set $real"
            } else { Check 'the program for the counters check could be built' $false $built }
        } else { Write-Host '  skipped: no dotnet SDK here to build a program with counters' -ForegroundColor Yellow }
        $ping = Start-Process ping -ArgumentList '-n', '300', '127.0.0.1' -WindowStyle Hidden -PassThru; $script:extra += $ping
        Start-Sleep -Milliseconds 500
        $r = AP -t gpu-rig stacks $ping.Id --ms-symbols
        if ($r.Out -match 'could not be fetched|server answered') { Write-Host '  skipped: the symbol server does not answer from here' -ForegroundColor Yellow }
        else { Check 'stacks --ms-symbols: Windows'' functions by the names in Microsoft''s PDBs, and no marks left in the output' ($r.Code -eq 0 -and $r.Out -match 'ms-symbols: named from Microsoft''s PDBs: .*ntdll\.dll' -and $r.Out -match '(?m)^\s+ntdll!\w+\+0x' -and $r.Out -notmatch "`t#|#pdb") "$($r.Code) $($r.Out)" }

        # ------------------------------------------------------------------ transfers that are cancelled, or large
        $big = Join-Path $m 'big.bin'; $f = [IO.File]::Create($big); $f.SetLength(4GB); $f.Close()
        $got = Join-Path $m 'got'; New-Item -ItemType Directory $got | Out-Null
        $pull = Start-Process $Exe -ArgumentList '-t', 'gpu-rig', 'pull', "`"$big`"", "`"$got`"" -WindowStyle Hidden -PassThru; [void]$pull.Handle
        Wait-Until { (AP -t gpu-rig history --last 1).Out -match 'running\s+pull ' -or $pull.HasExited } 30
        $early = -not $pull.HasExited; Stop-Process -Id $pull.Id -Force -ErrorAction SilentlyContinue
        Wait-Until { (AP -t gpu-rig history --last 3).Out -match '(?m)exit 130\s+pull ' } 15
        # The target writes its exit 130 when the cancel reaches it; this PC removes its partial file a moment after it
        # sent that (the file is closed first). Seen once in six runs: the file was still there 70 ms after the record.
        Wait-Until { @(Get-ChildItem $got -Recurse -File).Count -eq 0 } 10
        $h = (AP -t gpu-rig history --last 3).Out
        Check 'a pull whose command was ended stops on the target too (exit 130), and leaves no part of the file here' ($early -and $h -match '(?m)exit 130\s+pull ' -and @(Get-ChildItem $got -Recurse -File).Count -eq 0) "ended in time: $early`n$h`n$((Get-ChildItem $got -Recurse).Name)"
        Remove-Item $big -Force
        $many = Join-Path $m 'many'; New-Item -ItemType Directory $many | Out-Null; 1..5000 | ForEach-Object { [IO.File]::WriteAllText("$many\$_.txt", "$_") }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $push = Start-Process $Exe -ArgumentList '-t', 'gpu-rig', 'push', "`"$many`"", 'many' -WindowStyle Hidden -PassThru; [void]$push.Handle
        $slowest = 0; while (-not $push.HasExited) { $one = [Diagnostics.Stopwatch]::StartNew(); [void](AP -t gpu-rig ls C:\Windows\Fonts --top 1); $slowest = [Math]::Max($slowest, $one.ElapsedMilliseconds) }
        $whole = $clock.ElapsedMilliseconds
        Check 'other commands are answered while a pushed folder is unpacked' ($push.ExitCode -eq 0 -and ($slowest -lt 1000 -or $slowest -lt $whole / 3)) "slowest answer $slowest ms, whole push $whole ms, exit $($push.ExitCode)"

        $r = AP -t gpu-rig exec "'x' * 5000 + 'THE-END'"
        $saved = [regex]::Match($r.Out, 'the whole line: (.+?\.txt)\]').Groups[1].Value
        Check 'a line that is cut is saved whole, and the cut names the file' ($r.Out.Length -lt 3000 -and $saved -and (Test-Path $saved) -and (Get-Content $saved -Raw) -match 'xTHE-END') ($r.Out.Substring([Math]::Max(0, $r.Out.Length - 300)))

        # ------------------------------------------------------------------ mcp: long output, cancelling, versions
        function Mcp([string[]]$lines, [scriptblock]$between = $null) {
            $psi = New-Object System.Diagnostics.ProcessStartInfo; $psi.FileName = $Exe; $psi.Arguments = 'mcp'; $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
            $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
            $p = [System.Diagnostics.Process]::Start($psi); $o = $p.StandardOutput.ReadToEndAsync()
            for ($i = 0; $i -lt $lines.Count; $i++) { $p.StandardInput.WriteLine($lines[$i]); $p.StandardInput.Flush(); if ($i -eq 0 -and $between) { & $between } }
            $p.StandardInput.Close(); [void]$p.WaitForExit(120000)
            return @($o.Result -split "`n" | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
        }
        function McpCall($id, $command) { @{ jsonrpc = '2.0'; id = $id; method = 'tools/call'; params = @{ name = 'run'; arguments = @{ target = 'gpu-rig'; command = $command } } } | ConvertTo-Json -Depth 6 -Compress }
        $clock.Restart(); $a = Mcp @(McpCall 1 "exec 1..60000 | ForEach-Object { 'line ' + `$_ }"); $ms = $clock.ElapsedMilliseconds
        Check 'mcp: 60,000 lines of output come back in time (each line once cost more than the one before)' ("$($a[0].result.content[0].text)" -match 'line 60000' -and $ms -lt 40000) "$ms ms"
        $mk = Join-Path $m 'cancelled.txt'
        $a = Mcp @((McpCall 5 "exec Start-Sleep 12; Set-Content '$mk' x"), '{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":5}}', '{"jsonrpc":"2.0","id":6,"method":"ping"}') { Wait-Until { (AP -t gpu-rig history --last 2).Out -match 'running\s+exec Start-Sleep 12' } 20 }
        Wait-Until { (AP -t gpu-rig history --last 6).Out -match 'exit 130\s+exec Start-Sleep 12' } 20
        Check 'mcp: a cancelled call ends on the target and gets no answer' ((AP -t gpu-rig history --last 6).Out -match 'exit 130\s+exec Start-Sleep 12' -and -not (Test-Path $mk) -and @($a | Where-Object { $_.id -eq 5 }).Count -eq 0 -and @($a | Where-Object { $_.id -eq 6 }).Count -eq 1) "$($a | ConvertTo-Json -Depth 5 -Compress)`n$((AP -t gpu-rig history --last 6).Out)"
        # The same command means the same as in a shell. (Each is a call of its own: they are answered side by side.)
        $a = Mcp @((McpCall 1 "exec 'Write-Output quoted-ok'"), (McpCall 2 'ps --top 1 -t local'), (McpCall 3 'ps --bogus'), (McpCall 4 'exec -'), (McpCall 5 'help stop'), (McpCall 6 'name bad/name'))
        $t = @{}; foreach ($x in $a) { $t[[int]$x.id] = "$($x.result.content[0].text)" }
        Check 'mcp: a quoted exec command, -t after the command, an unknown option, exec - and help of a session command are read as on the command line' ($t[1] -match '^quoted-ok' -and $t[2] -match 'processes' -and $t[3] -match "unknown option '--bogus'" -and $t[4] -match 'not there for a command that comes through MCP' -and $t[5] -match '^stop \[--if-idle\]' -and $t[6] -match 'cannot contain') "$($t | ConvertTo-Json -Compress)"
        $a = Mcp @('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"1999-01-01","capabilities":{},"clientInfo":{"name":"verify","version":"1"}}}')
        Check 'mcp: an unknown protocol version is answered with one it speaks' ($a[0].result.protocolVersion -match '^20\d\d-\d\d-\d\d$') "$($a[0].result.protocolVersion)"

        $r = AP -t gpu-rig display --display 1 set --resolution 800x600
        Check 'display set does not take --display N, which it would not follow' ($r.Code -eq 2) "$($r.Code) $($r.Out)"

        # ------------------------------------------------------------------ the end: settings back after the jobs, and what could not be
        KeepChange
        [void](AP -t gpu-rig start --name writer "while (`$true) { Set-Content '$kd\a.json' (Get-Date).Ticks -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 50 }")
        [void](AP -t gpu-rig keep "$m\locked.txt")
        $lock = [IO.File]::Open("$m\locked.txt", 'Create', 'ReadWrite', 'None')
        $e = AP -t gpu-rig end
        $lock.Close(); [void]$moreShare.WaitForExit(20000)
        Check 'end puts remembered settings back, after the job that kept writing them was stopped' ($e.Out -match 'put back: .*settings ' -and (KeepState) -eq $was) "$($e.Out)`n$(KeepState)`nwas`n$was"
        Check 'end says what could not be put back' ($e.Out -match 'could NOT be put back: settings \S*locked\.txt') $e.Out
        Remove-Item $kk -Recurse -Force

        # ------------------------------------------------------------------ another PC under a name that is taken; read-only
        $other = Start-MoreShare 'verifymoreb' @('--name', 'gpu-rig', '--read-only')
        Wait-Until { MoreLine 'read-only' } 40
        $line = MoreLine 'read-only'; $name = ($line -split '\s+')[0]
        Check 'a PC with another key does not get the name of one that is away' ($line -and $name -ne 'gpu-rig') (AP list).Out
        $r = AP -t gpu-rig ps
        Check 'the name of the PC that is away leads to nobody else' ($r.Code -ne 0 -and $r.Out -match 'offline') "$($r.Code) $($r.Out)"
        if ($line) {
            foreach ($c in @(@('ui', '--window', 'NoSuchWindow', 'click', 'X'), @('devices', '--for', '10s', 'off', 'NoSuchDevice'), @('display', '--for', '5s', 'set', '--resolution', '1x1'), @('screenshot', '--raise=1'), @('http', "$base/echo", '--body', 'x'), @('keep', "$m\x.txt"))) {
                $r = AP -t $name @c
                Check "read-only: ``$($c -join ' ')`` is refused, whatever stands before the verb" ($r.Code -eq 6) "$($r.Code) $($r.Out)"
            }
            $r = AP -t $name http "$base/health"
            Check 'read-only: http with GET is looking' ($r.Code -eq 0) "$($r.Code) $($r.Out)"
            [void](AP -t $name end)
        }
        [void]$other.WaitForExit(8000)

        # ------------------------------------------------------------------ a PC does not choose a path on this PC by its name
        $third = Start-MoreShare 'verifymorec' @('--name', '..\..\ev il,*')
        Wait-Until { MoreLine '^evil\s' } 40
        Check 'a name a PC gives itself holds nothing a file name or -t could not' ([bool](MoreLine '^evil\s')) (AP list).Out
        if (MoreLine '^evil\s') {
            [void](AP stop)   # the names are kept across a restart of the background process
            Wait-Until { MoreLine '^evil\s' } 60
            Check 'a PC has the same name after the background process was restarted' ([bool](MoreLine '^evil\s')) (AP list).Out
            $r = AP -t evil name 'a\b'
            Check 'name: a name that is no file name is refused' ($r.Code -eq 2 -and $r.Out -match 'cannot contain') "$($r.Code) $($r.Out)"
            $r = AP -t evil name all
            Check 'name: a name that -t reads as something else is refused' ($r.Code -eq 2) "$($r.Code) $($r.Out)"
            [void](AP -t evil end)
        }
        [void]$third.WaitForExit(8000)
    }
}
finally {
    [void](AP stop)
    foreach ($p in $moreShare, $other, $third) { if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
    $env:AGENTPROBE_INSTANCE = $moreInstance; $env:AGENTPROBE_PORT = $morePort; $env:TEMP = $moreTemp; $env:TMP = $moreTmp
    if ($kk -and (Test-Path $kk)) { Remove-Item $kk -Recurse -Force }
    Start-Sleep -Milliseconds 500
    $moreStates | Where-Object { Test-Path $_ } | ForEach-Object { Remove-Item $_ -Recurse -Force -ErrorAction SilentlyContinue }
}
