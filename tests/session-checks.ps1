# Checks that need a session, with targets of their own. Dot-sourced by verify.ps1 (which has the helpers AP, Check,
# Start-Minimized...), as a further instance: own background process, state folders, port and temp folder.
Write-Host "`nsession checks with their own targets"
$moreInstance = $env:AGENTPROBE_INSTANCE; $morePort = $env:AGENTPROBE_PORT; $moreTemp = $env:TEMP; $moreTmp = $env:TMP
$m = Join-Path $work 'own-targets'; $mt = Join-Path $m 'temp'
New-Item -ItemType Directory $m, $mt | Out-Null
$moreStates = 'verifymore', 'verifymoreb', 'verifymorec', 'verifymoree' | ForEach-Object { Join-Path $env:LOCALAPPDATA "agentprobe-$_" }
$moreStates | Where-Object { Test-Path $_ } | ForEach-Object { Remove-Item $_ -Recurse -Force }   # names and keys of an earlier run
function Start-MoreShare([string]$instance, [string[]]$arguments) {
    $env:AGENTPROBE_INSTANCE = $instance; $env:TEMP = $mt; $env:TMP = $mt
    try { $p = Start-Minimized $Exe (@('share', '--trust', $moreKey) + $arguments) } finally { $env:AGENTPROBE_INSTANCE = 'verifymore'; $env:TEMP = $moreTemp; $env:TMP = $moreTmp }
    $script:extra += $p
    return $p
}
function MoreLine([string]$pattern) { @((AP list).Out -split "`n" | Where-Object { $_ -match $pattern }) | Select-Object -First 1 }
# `stop` answers when the background process has gone; the wait is for one that did not answer it.
function Stop-MoreDaemon { [void](AP stop); Wait-Until { @(Get-NetTCPConnection -LocalPort ([int]$env:AGENTPROBE_PORT) -State Listen -ErrorAction SilentlyContinue).Count -eq 0 } }
# The banner of a sharing agentprobe, and messages for it as Windows or another program would send them.
Add-Type -Namespace ApVerify -Name Banner -MemberDefinition @'
[DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindWindowExW(IntPtr parent, IntPtr after, string cls, string title);
[DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out int pid);
[DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
[DllImport("user32.dll")] public static extern IntPtr SendMessageTimeoutW(IntPtr h, uint m, IntPtr w, IntPtr l, uint flags, uint ms, out IntPtr result);
[DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr h, uint m, IntPtr w, IntPtr l);
public static IntPtr Of(int pid) {
  for (var h = FindWindowExW(IntPtr.Zero, IntPtr.Zero, "agentprobe.badge", null); h != IntPtr.Zero; h = FindWindowExW(IntPtr.Zero, h, "agentprobe.badge", null)) { int owner; GetWindowThreadProcessId(h, out owner); if (owner == pid) return h; }
  return IntPtr.Zero;
}
'@
try {
    $env:AGENTPROBE_INSTANCE = 'verifymore'; $env:AGENTPROBE_PORT = '48658'
    $moreKey = [regex]::Match((AP list).Out, 'key ([0-9A-F]{4}(-[0-9A-F]{4}){3})').Groups[1].Value

    # The developer PC's key is what every shared PC approved. A key file that cannot be read for a moment (here:
    # another program has it open and lets nobody read, while writing over it would work) is not a reason for a new key.
    Stop-MoreDaemon
    $keyFile = Join-Path $moreStates[0] 'controller.key'; $keyWas = [Convert]::ToBase64String([IO.File]::ReadAllBytes($keyFile))
    $held = [IO.File]::Open($keyFile, 'Open', 'Read', 'Write')
    try { $r = AP list } finally { $held.Close() }
    $keyIs = [Convert]::ToBase64String([IO.File]::ReadAllBytes($keyFile))
    $keyNow = [regex]::Match((AP list).Out, 'key ([0-9A-F]{4}(-[0-9A-F]{4}){3})').Groups[1].Value
    Check 'a key file that cannot be read right now is left as it is: the background process does not start, and the key is the same afterwards' ($r.Code -ne 0 -and $r.Out -notmatch 'key [0-9A-F]{4}-' -and $keyIs -eq $keyWas -and $keyNow -eq $moreKey) "$($r.Code) $($r.Out)`nkey before $moreKey, after $keyNow"

    # A PC is known by its key's fingerprint, and the import of a key ignores bytes after its end: with any appended the
    # same key had another fingerprint. The first message of a target is sent here by hand, with such a key and a plain one.
    function Hello-Answered([byte[]]$key, [byte[]]$session) {
        $hello = [byte[]](@(0x41, 0x50, 0x52, 0x42, 1) + [BitConverter]::GetBytes([uint16]$key.Length) + $key + [BitConverter]::GetBytes([uint16]$session.Length) + $session + (New-Object byte[] 32))
        $tcp = New-Object Net.Sockets.TcpClient
        try {
            $tcp.Connect('127.0.0.1', [int]$env:AGENTPROBE_PORT); $s = $tcp.GetStream(); $s.ReadTimeout = 60000
            $all = [byte[]]([BitConverter]::GetBytes([int]$hello.Length) + $hello); $s.Write($all, 0, $all.Length)
            return $s.Read((New-Object byte[] 4), 0, 4) -gt 0   # 0: closed without an answer
        } catch [IO.IOException] { return $false } finally { $tcp.Close() }
    }
    $k = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256)
    $keyStart = [byte[]]@(0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04)   # how every P-256 public key begins; X and Y follow
    $plain = [byte[]]($keyStart + $k.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)[8..71])
    $asPlain = Hello-Answered $plain $plain; $asLonger = Hello-Answered ([byte[]]($plain + 0)) $plain
    Check 'a key with a byte after its end is refused at the first message, where the key alone is answered' ($asPlain -and -not $asLonger) "plain key answered: $asPlain, with a byte appended: $asLonger"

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

        # ------------------------------------------------------------------ a file that cannot be read; the banner
        $heldDb = Join-Path $m 'held.db'; Set-Content $heldDb 'data'
        $lock = [IO.File]::Open($heldDb, 'Open', 'ReadWrite', 'None')
        $r = AP -t gpu-rig pull $heldDb (Join-Path $m 'held-copy.db')
        $lock.Close()
        $next = AP -t gpu-rig exec 'Write-Output still-connected'
        Check 'pull of a file another program holds is that command''s error (exit 1, naming the file), not a lost connection' ($r.Code -eq 1 -and $r.Out -match '(?m)^pull: .*held\.db' -and $next.Code -eq 0 -and $next.Out -match '(?m)^still-connected$' -and -not (Test-Path (Join-Path $m 'held-copy.db'))) "$($r.Code) $($r.Out)`n$($next.Code) $($next.Out)"
        # WM_CLOSE is what `taskkill` without /F posts. Sent, not posted: it has been answered when the call returns.
        Wait-Until { [ApVerify.Banner]::Of($moreShare.Id) -ne [IntPtr]::Zero }
        $banner = [ApVerify.Banner]::Of($moreShare.Id); $answer = [IntPtr]::Zero
        [void][ApVerify.Banner]::SendMessageTimeoutW($banner, 0x10, [IntPtr]::Zero, [IntPtr]::Zero, 2, 10000, [ref]$answer)
        Check 'the banner does not go away when a program asks its window to close' ($banner -ne [IntPtr]::Zero -and [ApVerify.Banner]::Of($moreShare.Id) -eq $banner -and [ApVerify.Banner]::IsWindowVisible($banner)) "banner $banner, now $([ApVerify.Banner]::Of($moreShare.Id))"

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
            $built = & dotnet build $cd -c Release --disable-build-servers -o "$cd\out" 2>&1 | Out-String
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
        # The connection goes while a push is arriving (the background process here is stopped; `list` starts it again
        # and the target connects again by itself). The push was listed as running for the rest of the session.
        $f = [IO.File]::Create($big); $f.SetLength(4GB); $f.Close()
        $push = Start-Process $Exe -ArgumentList '-t', 'gpu-rig', 'push', "`"$big`"", 'cut-off.bin' -WindowStyle Hidden -PassThru; [void]$push.Handle
        Wait-Until { (AP -t gpu-rig history --last 1).Out -match 'running\s+push ' -or $push.HasExited } 30
        $early = -not $push.HasExited
        Stop-MoreDaemon
        [void]$push.WaitForExit(30000)
        Wait-Until { MoreLine '^gpu-rig\s' }
        $h = (AP -t gpu-rig history --last 3).Out
        Check 'a push cut off by a lost connection is closed in the history (orphaned, exit 1), not left as running' ($early -and $h -match '(?m)orphaned exit 1\s+push ' -and $h -notmatch '(?m)running\s+push ') "cut off in time: $early`n$h"
        Remove-Item $big -Force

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
        $told = ($t.Keys | Sort-Object | ForEach-Object { "$($_): $($t[$_])" }) -join "`n"
        Check 'mcp: a quoted exec command, -t after the command, an unknown option, exec - and help of a session command are read as on the command line' ($t[1] -match '^quoted-ok' -and $t[2] -match 'processes' -and $t[3] -match "unknown option '--bogus'" -and $t[4] -match 'not there for a command that comes through MCP' -and $t[5] -match '^stop \[--if-idle\]' -and $t[6] -match 'cannot contain') $told
        $a = Mcp @('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"1999-01-01","capabilities":{},"clientInfo":{"name":"verify","version":"1"}}}')
        Check 'mcp: an unknown protocol version is answered with one it speaks' ($a[0].result.protocolVersion -match '^20\d\d-\d\d-\d\d$') "$($a[0].result.protocolVersion)"

        $r = AP -t gpu-rig display --display 1 set --resolution 800x600
        Check 'display set does not take --display N, which it would not follow' ($r.Code -eq 2) "$($r.Code) $($r.Out)"

        # ------------------------------------------------------------------ the end: settings back after the jobs, and what could not be
        KeepChange
        [void](AP -t gpu-rig start --name writer "while (`$true) { Set-Content '$kd\a.json' (Get-Date).Ticks -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 50 }")
        [void](AP -t gpu-rig keep "$m\locked.txt")
        $lock = [IO.File]::Open("$m\locked.txt", 'Create', 'ReadWrite', 'None')
        # A read-only file in the workspace (a pushed build has them) kept the workspace from being deleted, and `end`
        # had said "workspace removed" before anything was tried.
        $ws = @((AP -t gpu-rig exec 'Set-Content read-only.txt x; (Get-Item read-only.txt).IsReadOnly = $true; (Get-Location).Path').Out -split "`n")[0].Trim()
        $e = AP -t gpu-rig end
        $lock.Close(); [void]$moreShare.WaitForExit(20000)
        Check 'end puts remembered settings back, after the job that kept writing them was stopped' ($e.Out -match 'put back: .*settings ' -and (KeepState) -eq $was) "$($e.Out)`n$(KeepState)`nwas`n$was"
        Check 'end says what could not be put back' ($e.Out -match 'could NOT be put back: settings \S*locked\.txt') $e.Out
        Check 'end removes the workspace, read-only files and all, before it says so' ($ws -like "$wf\work-*" -and $e.Out -match 'jobs stopped, workspace removed' -and -not (Test-Path $ws)) "$ws`n$($e.Out)"
        Remove-Item $kk -Recurse -Force

        # ------------------------------------------------------------------ Windows ends the session
        # Under the same name: it is the same PC with the same key, and the checks after this one need the name to be taken.
        Wait-Until { -not (MoreLine '^gpu-rig\s') }
        $moreShare = Start-MoreShare 'verifymore' @('--name', 'gpu-rig')
        Wait-Until { MoreLine '^gpu-rig\s' }
        if (-not (MoreLine '^gpu-rig\s')) { Check 'the target for the end-of-session checks connects' $false (AP list).Out }
        else {
            # Windows ends the session of the person at the PC (logoff, shutdown). It asks every window, then tells it:
            # the banner is the window agentprobe has. What Windows sends then is sent here by hand; that Windows sends
            # it is not something a check can see without logging off.
            $ls = Join-Path $m 'logoff-settings.txt'; Set-Content $ls 'as it was'
            [void](AP -t gpu-rig keep $ls); Set-Content $ls 'changed in the session'
            Wait-Until { [ApVerify.Banner]::Of($moreShare.Id) -ne [IntPtr]::Zero }
            $banner = [ApVerify.Banner]::Of($moreShare.Id); $may = [IntPtr]::Zero; $answer = [IntPtr]::Zero
            [void][ApVerify.Banner]::SendMessageTimeoutW($banner, 0x11, [IntPtr]::Zero, [IntPtr]::Zero, 2, 10000, [ref]$may)       # WM_QUERYENDSESSION
            [void][ApVerify.Banner]::SendMessageTimeoutW($banner, 0x16, [IntPtr]::Zero, [IntPtr]::Zero, 2, 10000, [ref]$answer)    # WM_ENDSESSION, wParam 0: it was called off
            $calledOff = -not $moreShare.HasExited -and (Get-Content $ls -Raw).Trim() -eq 'changed in the session'
            [void][ApVerify.Banner]::PostMessageW($banner, 0x16, [IntPtr]1, [IntPtr]::Zero)                                          # WM_ENDSESSION: it ends
            $left = $moreShare.WaitForExit(60000)
            Check 'when Windows ends the session, agentprobe puts back what the session changed and closes (and not when the end is called off)' ($may.ToInt64() -eq 1 -and $calledOff -and $left -and (Get-Content $ls -Raw).Trim() -eq 'as it was') "may end: $may, untouched when called off: $calledOff, closed: $left, file: $(Get-Content $ls -Raw)"
        }

        # ------------------------------------------------------------------ coming back after a reboot
        # The logon entry runs `share --resume` and nothing else, so the name given with --name was lost. The file a target
        # writes before a reboot is made here by hand (for a PC with a key of its own), and what the entry runs is run.
        Add-Type -AssemblyName System.Security
        $mine = [Security.Cryptography.CngKey]::Import([Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes((Join-Path $moreStates[0] 'controller.key')), $null, 'CurrentUser'), [Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
        $p = New-Object Security.Cryptography.CngKeyCreationParameters; $p.ExportPolicy = [Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
        $its = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256, [NullString]::Value, $p)
        $state = @{
            controllerKey = [Convert]::ToBase64String([byte[]]($keyStart + $mine.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)[8..71])); controllerHost = '127.0.0.1'; controllerPort = [int]$env:AGENTPROBE_PORT
            targetKey = [Convert]::ToBase64String($its.Export([Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)); label = 'back-rig'; lang = 'en'; expiresUtc = [DateTime]::UtcNow.AddHours(1).ToString('o')
        } | ConvertTo-Json
        New-Item -ItemType Directory $moreStates[1] -Force | Out-Null
        [IO.File]::WriteAllBytes((Join-Path $moreStates[1] 'resume.bin'), [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($state), $null, 'CurrentUser'))
        $env:AGENTPROBE_INSTANCE = 'verifymoreb'; $env:TEMP = $mt; $env:TMP = $mt
        try { $back = Start-Minimized $Exe @('share', '--resume') } finally { $env:AGENTPROBE_INSTANCE = 'verifymore'; $env:TEMP = $moreTemp; $env:TMP = $moreTmp }
        $script:extra += $back
        Wait-Until { (MoreLine '^back-rig\s') -or $back.HasExited }
        Check 'a session that resumes after a reboot has the name it was shared under' ([bool](MoreLine '^back-rig\s')) "ended: $($back.HasExited)`n$((AP list).Out)"
        [void](AP -t back-rig end); [void]$back.WaitForExit(20000)
        if (-not $back.HasExited) { Stop-Process -Id $back.Id -Force }

        # ------------------------------------------------------------------ sharing that cannot ask
        # No console to ask in, and neither --yes nor --trust: nothing is shared, and the exit code says so.
        $env:AGENTPROBE_INSTANCE = 'verifymoreb'
        $psi = New-Object System.Diagnostics.ProcessStartInfo $Exe, 'share --lang en'
        $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true; $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true
        try { $asking = [System.Diagnostics.Process]::Start($psi) } finally { $env:AGENTPROBE_INSTANCE = 'verifymore' }
        $said = $asking.StandardOutput.ReadToEndAsync(); $ended = $asking.WaitForExit(60000)
        if (-not $ended) { Stop-Process -Id $asking.Id -Force -ErrorAction SilentlyContinue }
        Check 'share that cannot ask for approval (no console, no --yes, no --trust) ends with exit 2' ($ended -and $asking.ExitCode -eq 2 -and $said.Result -match 'Cannot ask for approval') "ended: $ended, exit $(if ($ended) { $asking.ExitCode })`n$($said.Result)"

        # A switch with a value, or a switch taken for the name: read otherwise than meant, this would share with full control.
        $loose = @('--read-only=True', '--dry-run=on', '--name -read-only' | Where-Object {
            $env:AGENTPROBE_INSTANCE = 'verifymoreb'; $psi.Arguments = "share 127.0.0.1 --lang en --yes $_"
            try { $asking = [System.Diagnostics.Process]::Start($psi) } finally { $env:AGENTPROBE_INSTANCE = 'verifymore' }
            $said = $asking.StandardOutput.ReadToEndAsync(); $ended = $asking.WaitForExit(20000)
            if (-not $ended) { Stop-Process -Id $asking.Id -Force -ErrorAction SilentlyContinue }
            -not $ended -or $asking.ExitCode -ne 2 })
        Check 'share refuses --read-only=True, --dry-run=on and --name -read-only instead of sharing with full control' ($loose.Count -eq 0) "accepted: $loose"

        # --yes does not take the place of --trust: the developer PC that answers here has another key.
        $env:AGENTPROBE_INSTANCE = 'verifymoreb'
        $psi.Arguments = 'share 127.0.0.1 --lang en --yes --trust 0000-0000-0000-0001'
        try { $asking = [System.Diagnostics.Process]::Start($psi) } finally { $env:AGENTPROBE_INSTANCE = 'verifymore' }
        $read = ''; $saw = $null; $until = (Get-Date).AddSeconds(60)
        while ((Get-Date) -lt $until -and $read -notmatch 'not the one given with --trust|connected to') {
            if (-not $saw) { $saw = $asking.StandardOutput.ReadLineAsync() }
            if ($saw.Wait(500)) { if ($null -eq $saw.Result) { break }; $read += $saw.Result + "`n"; $saw = $null }
        }
        Stop-Process -Id $asking.Id -Force -ErrorAction SilentlyContinue
        Check 'share --yes --trust KEY: a developer PC with another key is not allowed' ($read -match 'not the one given with --trust' -and $read -notmatch 'connected to') $read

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
            $r = AP -t $name end --remove-exe
            Check 'read-only: end --remove-exe, which deletes a file of that PC, is refused; the session and the exe stay' ($r.Code -eq 6 -and (Test-Path $Exe) -and -not $other.HasExited -and (MoreLine 'read-only')) "$($r.Code) $($r.Out)"

            # `end` when the workspace cannot be removed: a file in it is held by another program (this one).
            [void](AP -t $name ls .)   # a relative path: the session gets its workspace
            $ws = @(Get-ChildItem $wf -Directory -Filter 'work-*' | Where-Object { $_.Name -notin 'work-new00000', 'work-kept0000' })
            if ($ws.Count -ne 1) { Check 'end: the workspace of the read-only session is found' $false ((Get-ChildItem $wf).Name -join ', ') }
            else {
                $lock = [IO.File]::Open((Join-Path $ws[0].FullName 'held.txt'), 'Create', 'ReadWrite', 'None')
                $e = AP -t $name end
                [void]$other.WaitForExit(20000); $stays = Test-Path $ws[0].FullName; $lock.Close()
                Check 'end says that the workspace could not be removed, and why' ($e.Code -eq 0 -and $e.Out -match 'workspace NOT removed \(.*held\.txt.*\): ' -and $e.Out.Contains($ws[0].FullName) -and $e.Out -notmatch 'workspace removed' -and $stays) "$($e.Code) $($e.Out)`nfolder still there: $stays"
            }
            if (-not $other.HasExited) { [void](AP -t $name end) }
        }
        [void]$other.WaitForExit(8000)

        # ------------------------------------------------------------------ a PC does not choose a path on this PC by its name
        $third = Start-MoreShare 'verifymorec' @('--name', '..\..\ev il,*')
        Wait-Until { MoreLine '^evil\s' } 40
        Check 'a name a PC gives itself holds nothing a file name or -t could not' ([bool](MoreLine '^evil\s')) (AP list).Out
        if (MoreLine '^evil\s') {
            # The names are kept across a restart of the background process. (Looked at by its mutex: asking Windows for
            # the port takes longer than the old one took to leave.)
            $single = "Local\agentprobe-$env:USERNAME-verifymore-daemon"; $m = $null
            $was = [Threading.Mutex]::TryOpenExisting($single, [ref]$m); if ($m) { $m.Dispose(); $m = $null }
            $r = AP stop; $still = [Threading.Mutex]::TryOpenExisting($single, [ref]$m); if ($m) { $m.Dispose() }
            Check 'stop answers when the background process has gone, so that the next command cannot reach the old one' ($r.Code -eq 0 -and $r.Out -match 'daemon stopped' -and $was -and -not $still) "$($r.Code) $($r.Out) running before: $was, after: $still"
            Wait-Until { MoreLine '^evil\s' } 60
            Check 'a PC has the same name after the background process was restarted' ([bool](MoreLine '^evil\s')) (AP list).Out
            $r = AP -t evil name 'a\b'
            Check 'name: a name that is no file name is refused' ($r.Code -eq 2 -and $r.Out -match 'cannot contain') "$($r.Code) $($r.Out)"
            $r = AP -t evil name all
            Check 'name: a name that -t reads as something else is refused' ($r.Code -eq 2) "$($r.Code) $($r.Out)"
            [void](AP -t evil end)
        }
        [void]$third.WaitForExit(8000)

        # Two PCs with one machine name (a cloned disk image), of which one is given a name of its own. When the other
        # one connects again it was pushed off its name, onto the one that its twin had before.
        $pc = [regex]::Escape($env:COMPUTERNAME)
        $third = Start-MoreShare 'verifymorec' @(); Wait-Until { MoreLine "^$pc\s" } 40
        Check 'a PC that calls itself something else than the last time is listed under the new name' ([bool](MoreLine "^$pc\s")) (AP list).Out
        $other = Start-MoreShare 'verifymoreb' @(); Wait-Until { MoreLine "^$pc-2\s" } 40
        $r = AP -t "$env:COMPUTERNAME-2" name back
        Stop-Process -Id $third.Id -Force; Wait-Until { -not (MoreLine "^$pc\s.*\s(idle|busy)\s") } 40
        $third = Start-MoreShare 'verifymorec' @(); Wait-Until { MoreLine "^$pc(-\d+)?\s.*\s(idle|busy)\s" } 40
        $l = (AP list).Out
        Check 'a PC that connects again keeps its name although another PC with the same machine name got one of its own' ($r.Code -eq 0 -and $l -match "(?m)^$pc\s" -and $l -match '(?m)^back\s' -and $l -notmatch "(?m)^$pc-2\s") "$($r.Out)`n$l"
        # And one that is new here does not get the name by which -t reaches the PC that was renamed.
        # (The one that has the name now gives it up first, or its record alone would keep the name taken.)
        [void](AP -t $env:COMPUTERNAME name front); [void](AP -t front end); [void]$third.WaitForExit(8000)
        $moreStates += "$env:LOCALAPPDATA\agentprobe-verifymored"
        $third = Start-MoreShare 'verifymored' @(); Wait-Until { MoreLine "^$pc-\d+\s.*\s(idle|busy)\s" } 40
        Check 'a new PC does not get the machine name that leads to a PC with a name of its own' ([bool](MoreLine "^$pc-\d+\s.*\s(idle|busy)\s") -and -not (MoreLine "^$pc\s.*\s(idle|busy)\s")) (AP list).Out
        # The background process starts anew and knows a PC that is away by its kept name alone: here the machine name,
        # which is also that of the PC that is connected. Commands for the one must not run on the other.
        Stop-Process -Id $third.Id -Force; [void](AP -t back name keeper)
        $third = Start-MoreShare 'verifymorec' @(); Wait-Until { @((AP list).Out -split "`n" | Where-Object { $_ -match '\s(idle|busy)\s' }).Count -ge 2 } 40
        [void](AP -t front name $env:COMPUTERNAME); $before = (AP list).Out
        Stop-Process -Id $third.Id -Force
        Stop-MoreDaemon; Wait-Until { MoreLine '^keeper\s.*\s(idle|busy)\s' } 60
        $r = AP -t $env:COMPUTERNAME exec 'Write-Output reached'
        Check 'after a restart of the background process, too, the name of a PC that is away leads to nobody else' ($before -match "(?m)^$pc\s" -and $r.Code -eq 3 -and $r.Out -match 'is not connected' -and $r.Out -notmatch '(?m)^reached') "$($r.Code) $($r.Out)`n$before"

        [void](AP -t all end); [void]$third.WaitForExit(8000); [void]$other.WaitForExit(8000)
    }

    # ------------------------------------------------------------------ the session on this PC (-t local)
    # An app is tested on the PC it is written on: started by itself for a command that needs it, ended with what it did.
    Stop-MoreDaemon   # it has the port
    $env:AGENTPROBE_INSTANCE = 'verifymoree'
    $lt = Join-Path $work 'local-app'; [void](New-Item -ItemType Directory "$lt\bin" -Force)
    $appName = "ApLocal$([Guid]::NewGuid().ToString('N').Substring(0, 8))"; Copy-Item "$env:WINDIR\System32\ping.exe" "$lt\bin\$appName.exe"
    function LocalHost { Get-CimInstance Win32_Process -Filter "Name='agentprobe.exe'" | Where-Object { $_.ExecutablePath -eq $Exe -and $_.CommandLine -match 'share --local' } }
    function AppRuns { [bool](Get-Process $appName -ErrorAction SilentlyContinue) }
    $others = @(LocalHost | ForEach-Object ProcessId)   # one the person at this PC may have started from the same exe
    function MyLocalHost { LocalHost | Where-Object { $_.ProcessId -notin $others } | Select-Object -First 1 }
    Push-Location $lt
    try {
        $r = AP -t local history; $r2 = AP -t local ps --top 1
        Check '-t local: a command that only looks starts no session, and history says that there is none' ($r.Code -eq 3 -and $r.Out -match 'no session is running on this PC' -and $r2.Code -eq 0 -and -not (MyLocalHost)) "$($r.Code) $($r.Out)`n$($r2.Code)"
        $r = AP -t local reboot; $r2 = AP -t local end --remove-exe
        Check '-t local: reboot and end --remove-exe are refused, and start no session' ($r.Code -eq 2 -and $r2.Code -eq 2 -and (Test-Path $Exe) -and -not (MyLocalHost)) "$($r.Out)`n$($r2.Out)"
        $keepIni = Join-Path $lt 'app.ini'; Set-Content $keepIni 'before'

        $r = AP -t local start --name app --exe "bin\$appName.exe" -- -n 600 127.0.0.1
        $mine = MyLocalHost
        Check '-t local start: starts the session, says so, and finds the app from the folder the command was typed in' ($r.Code -eq 0 -and $r.Out -match 'job 1 started' -and $r.Out -match 'started a session on this PC' -and $mine -and (AppRuns)) "$($r.Code) $($r.Out)"
        Check '-t local: the banner is on the screen' ($mine -and [ApVerify.Banner]::Of($mine.ProcessId) -ne [IntPtr]::Zero) ''
        $l = (AP list).Out
        Check 'list has the session on this PC as local, and says that no other PC is connected' ($l -match '(?m)^local\s.*\sthis PC\s' -and $l -match 'No other PC is connected') $l
        $leaks = @(@(@('exec'), @('-t', 'all', 'exec'), @('-t', '*', 'exec'), @('-t', $env:COMPUTERNAME, 'exec'), @('-t', '127.0.0.1', 'exec')) | ForEach-Object { $r = AP @_ 'Write-Output reached'; if ($r.Code -ne 3 -or $r.Out -match '(?m)^reached') { "$_ -> $($r.Code)" } })
        Check 'the session on this PC is used only when it is named: not without -t, by all, *, the machine name or the address' ($leaks.Count -eq 0) ($leaks -join '; ')
        $r = AP -t local exec '(Get-Location).Path'
        Check '-t local exec runs in the folder the command was typed in' ($r.Code -eq 0 -and $r.Out -match "(?m)^$([regex]::Escape($lt))\s*$") "$($r.Code) $($r.Out)"
        $r = AP -t local push bin; $r2 = AP -t local push "bin\$appName.exe" "$lt\bin\$appName.exe"
        Check '-t local push: says that the files are here already, and copies nothing onto itself' ($r.Code -eq 2 -and $r.Out -match 'on this PC already' -and $r2.Code -eq 2 -and $r2.Out -match 'onto itself') "$($r.Out)`n$($r2.Out)"
        $env:AP_LOCAL_CHECK = 'from here'; $r = AP -t local exec '$env:AP_LOCAL_CHECK'; Remove-Item Env:AP_LOCAL_CHECK
        $r2 = AP -t local exec '"[$env:AP_LOCAL_CHECK]"'
        Check '-t local exec: has the environment variables of the terminal it was typed in, for that command only' ($r.Out -match '(?m)^from here\s*$' -and $r2.Out -match '(?m)^\[\]\s*$') "$($r.Out)`n$($r2.Out)"
        [void](AP -t local keep app.ini); Set-Content $keepIni 'after'

        # The background process dies: the next command starts it again, and the session comes back with its job.
        $owner = (Get-NetTCPConnection -LocalPort ([int]$env:AGENTPROBE_PORT) -State Listen | Select-Object -First 1).OwningProcess; Stop-Process -Id $owner -Force
        $r = AP -t local jobs
        Check '-t local: the session goes on when the background process was killed' ($r.Code -eq 0 -and $r.Out -match '(?m)^\s*1\s+app\s.*running' -and $r.Out -notmatch 'started a session' -and (MyLocalHost).ProcessId -eq $mine.ProcessId) "$($r.Code) $($r.Out)"
        $r = AP -t local end   # it answers when the session is gone: the next command must not meet it while it closes
        Check '-t local end: the app is stopped, the settings are back, the session is gone' ($r.Code -eq 0 -and -not (AppRuns) -and "$(Get-Content $keepIni)" -eq 'before' -and -not (MyLocalHost)) "$($r.Code) $($r.Out)`nfile: $(Get-Content $keepIni)"

        $r = AP -t local push bin
        Check '-t local push: refused without starting a session' ($r.Code -eq 2 -and -not (MyLocalHost)) "$($r.Code) $($r.Out)"
        $r = AP -t local start --exe "bin\$appName.exe" -- -n 600 127.0.0.1; Start-Sleep -Milliseconds 700; $ran = AppRuns
        $r2 = AP -t local end; $r = AP -t local start --exe "bin\$appName.exe" -- -n 600 127.0.0.1; Start-Sleep -Milliseconds 1500
        Check '-t local start right after end: a session of its own, in which the app stays' ($ran -and $r2.Code -eq 0 -and $r.Code -eq 0 -and $r.Out -match 'started a session on this PC' -and (AppRuns)) "$($r2.Out)`n$($r.Out)"

        # This PC shared with a developer PC (here: itself) at the same time: two sessions, each reached by its own name.
        $beside = Start-Minimized $Exe @('share', '127.0.0.1', '--yes', '--name', 'beside')
        Wait-Until { (AP list).Out -match '(?m)^beside\s.*\s(idle|busy)\s' } 40
        $r = AP exec '"to $((Get-Location).Path)"'; $r2 = AP -t local exec '"to $((Get-Location).Path)"'; $r3 = AP -t beside jobs; $r4 = AP -t local jobs
        Check 'a shared PC and its own session (-t local) side by side: a command without -t goes to the shared one, jobs are not mixed' ($r.Code -eq 0 -and $r.Out -match '(?m)^to ' -and $r.Out -notmatch [regex]::Escape($lt) -and $r2.Out -match "(?m)^to $([regex]::Escape($lt))\s*$" -and $r3.Out -match 'no jobs' -and $r4.Out -match '(?m)^\s*1\s.*\srunning\s') "$($r.Out)`n$($r2.Out)`n$($r3.Out)`n$($r4.Out)"
        [void](AP -t beside end); [void]$beside.WaitForExit(8000)
        Check 'ending the shared one leaves the session on this PC and its app alone' ($beside.HasExited -and (MyLocalHost) -and (AppRuns)) ''

        $k = AP stop --if-idle
        Check 'stop --if-idle keeps the background process while a session runs on this PC, and says which' ($ran -and $k.Out -match 'kept running: the session on this PC') "$($r.Out)`n$($k.Out)"
        $r = AP stop
        Check 'stop ends the session on this PC too, with its app' ($r.Code -eq 0 -and $r.Out -match 'session on this PC: ended' -and -not (AppRuns) -and -not (MyLocalHost)) "$($r.Code) $($r.Out)"
    }
    finally {
        Pop-Location
        Get-Process $appName -ErrorAction SilentlyContinue | Stop-Process -Force
        if ($beside -and -not $beside.HasExited) { Stop-Process -Id $beside.Id -Force }
        [void](AP stop); if ($left = MyLocalHost) { Stop-Process -Id $left.ProcessId -Force }
        $env:AGENTPROBE_INSTANCE = 'verifymore'
    }
}
finally {
    [void](AP stop)
    foreach ($p in $moreShare, $other, $third) { if ($p -is [System.Diagnostics.Process] -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
    $env:AGENTPROBE_INSTANCE = $moreInstance; $env:AGENTPROBE_PORT = $morePort; $env:TEMP = $moreTemp; $env:TMP = $moreTmp
    if ($kk -and (Test-Path $kk)) { Remove-Item $kk -Recurse -Force }
    Start-Sleep -Milliseconds 500
    $moreStates | Where-Object { Test-Path $_ } | ForEach-Object { Remove-Item $_ -Recurse -Force -ErrorAction SilentlyContinue }
}
