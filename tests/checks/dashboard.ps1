# Checks of the dashboard, the start screen, updates and the signing scripts. Updates come from a feed on this PC, signed
# with a key made for the run, and go to copies of the exe. The PCs are stand-ins (standin.cs); the dashboard's page is
# run in a browser without a window, against answers that are made up in the page itself (dashboard-page.js).
$dbBefore = @{}; foreach ($n in 'INSTANCE', 'PORT', 'NO_UPDATE_CHECK', 'TARGET', 'LANG', 'UPDATE_URL', 'UPDATE_KEY') { $dbBefore[$n] = [Environment]::GetEnvironmentVariable("AGENTPROBE_$n") }
$env:AGENTPROBE_INSTANCE = 'fixdash'; $env:AGENTPROBE_PORT = '48020'; $env:AGENTPROBE_NO_UPDATE_CHECK = '1'; $env:AGENTPROBE_TARGET = $null; $env:AGENTPROBE_LANG = 'en'
$dbState = "$env:LOCALAPPDATA\agentprobe-fixdash"; $dbFeedPort = 48030; $dbExe = $Exe
$db = Join-Path $work 'dashboard-checks'; $dbDev = "$db\dev\agentprobe.exe"; $dbPcs = @(); $dbFeed = $null; $dbScreen = $null
if (Test-Path $dbState) { Remove-Item $dbState -Recurse -Force }   # of a run that was cut off
New-Item -ItemType Directory $db, "$db\dev", "$db\feed" | Out-Null
if (-not ('ApVerify.SharedPc' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'standin.cs') -ReferencedAssemblies System.Core, System.Web.Extensions }
$dbVersion = (AP version).Out.Trim()

function Test-DbDaemon { @([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() | Where-Object { $_.Port -eq [int]$env:AGENTPROBE_PORT }).Count -gt 0 }
function Connect-DbPc($pc, [string]$name) { if ($script:dbPcs -notcontains $pc) { $script:dbPcs += $pc }; $pc.Connect(); Wait-Until { (AP list).Out -match "(?m)^$name\s.*\sidle\s" } 20 }
function New-DbPc([string]$name, [string]$version = $dbVersion) { $pc = New-Object ApVerify.SharedPc ([int]$env:AGENTPROBE_PORT), $name, "id$name"; $pc.Info['ver'] = $version; $pc }
function Start-DbAP([string[]]$arguments) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo $Exe, (($arguments | ForEach-Object { Quote $_ }) -join ' ')
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($psi); $script:extra += $p
    return @{ P = $p; Out = $p.StandardOutput.ReadToEndAsync(); Err = $p.StandardError.ReadToEndAsync() }
}
function Complete-DbAP($r) { if ($r.P.WaitForExit(60000)) { @{ Code = $r.P.ExitCode; Out = $r.Out.Result + $r.Err.Result } } else { @{ Code = -1; Out = '(still running)' } } }
function Get-DbHash { if (Test-Path $dbDev) { (Get-FileHash $dbDev -Algorithm SHA256).Hash } else { '(no exe)' } }
function Get-DbFiles { ((Get-ChildItem "$db\dev" -Force).Name | Where-Object { $_ -notlike '*.log' }) -join ', ' }

try {
    # ---- language: kok is Konkani, not Korean
    $r = AP home; $env:AGENTPROBE_LANG = 'ko-KR'; $ko = AP home; $env:AGENTPROBE_LANG = 'kok'; $kok = AP home; $env:AGENTPROBE_LANG = 'en'
    Check 'language: Korean for ko-KR, not for kok' ($r.Out -match 'Connected now' -and $ko.Out -notmatch 'Connected now' -and $kok.Out -match 'Connected now') $kok.Out

    # ---- the script that makes a signing key: a relative path is meant from the folder the shell is in
    $fake = "$db\gh"; New-Item -ItemType Directory $fake, "$db\start", "$db\safe" | Out-Null
    Add-Type -TypeDefinition 'class P { static int Main() { System.Console.In.ReadToEnd(); return 0; } }' -OutputAssembly "$fake\gh.exe" -OutputType ConsoleApplication
    $path = $env:PATH; $folder = [Environment]::CurrentDirectory; $said = ''
    Push-Location "$db\safe"
    try {
        $env:PATH = "$fake;$path"; [Environment]::CurrentDirectory = "$db\start"
        'an older key' | Set-Content "$db\start\reserve.key"
        if ((Get-Command gh).Source -ne "$fake\gh.exe") { throw 'the stand-in for gh is not the one that is found' }
        $password = New-Object Security.SecureString; 'for this run only'.ToCharArray() | ForEach-Object { $password.AppendChar($_) }
        $said = (& (Join-Path $PSScriptRoot '..\..\signing\new-update-key.ps1') -Name verify -ReserveKeyFile 'reserve.key' -KeysDir "$db\pub" -ReservePassword $password -SecretName AP_VERIFY_NONE -Repository example/none *>&1 | ForEach-Object { "$_" }) -join ' '
    }
    catch { $said = "$_" }
    finally { Pop-Location; [Environment]::CurrentDirectory = $folder; $env:PATH = $path }
    Check 'new-update-key: a relative path is taken from the current folder, and a file elsewhere is left alone' ((Get-Content "$db\start\reserve.key" -TotalCount 1) -eq 'an older key' -and (Test-Path "$db\safe\reserve.key") -and $said.Contains("private key in $db\safe\reserve.key")) "$said / $((Get-ChildItem "$db\start", "$db\safe" -Recurse).FullName -join ', ')"

    # ---- updates: a feed on this PC, a copy of the exe
    [void](AP stop)
    Copy-Item $dbExe $dbDev; Set-ItemProperty $dbDev IsReadOnly $false
    Copy-Item $dbDev "$db\feed\agentprobe.exe"; $f = [IO.File]::Open("$db\feed\agentprobe.exe", 'Append'); $f.Write([byte[]](1..32), 0, 32); $f.Dispose()
    $was = Get-DbHash; $released = (Get-FileHash "$db\feed\agentprobe.exe" -Algorithm SHA256).Hash
    $p = New-Object Security.Cryptography.CngKeyCreationParameters; $p.ExportPolicy = [Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
    $k = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256, [NullString]::Value, $p)
    $public = [Convert]::ToBase64String([byte[]](0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04) + $k.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)[8..71])
    New-Item -ItemType Directory "$db\keys" | Out-Null; Set-Content "$db\keys\run.pub" $public -Encoding ascii
    $env:AP_VERIFY_SIGN = [Convert]::ToBase64String($k.Export([Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob))
    try { & (Join-Path $PSScriptRoot '..\..\signing\sign-update.ps1') -Exe "$db\feed\agentprobe.exe" -Version 99.0.0 -KeyVariable AP_VERIFY_SIGN -KeysDir "$db\keys" | Out-Null } finally { Remove-Item Env:AP_VERIFY_SIGN }
    $latest = '{"tag_name":"v99.0.0","assets":[' + (('agentprobe.exe', 'update.json', 'update.json.sig' | ForEach-Object { '{"name":"' + $_ + '","browser_download_url":"http://127.0.0.1:' + $dbFeedPort + '/' + $_ + '"}' }) -join ',') + ']}'
    Set-Content "$db\feed\latest" $latest -Encoding ascii
    # While there is a file called gate, the exe is not sent: a slow download.
    $dbFeed = Start-Process powershell -WindowStyle Hidden -PassThru -ArgumentList '-NoProfile', '-Command', "`$l = New-Object System.Net.HttpListener; `$l.Prefixes.Add('http://127.0.0.1:$dbFeedPort/'); `$l.Start(); while (`$true) { `$c = `$l.GetContext(); try { `$n = `$c.Request.Url.AbsolutePath.TrimStart('/'); `$b = [IO.File]::ReadAllBytes((Join-Path '$db\feed' `$n)); if (`$n -eq 'agentprobe.exe') { Set-Content '$db\asked' 1; while (Test-Path '$db\gate') { Start-Sleep -Milliseconds 50 } }; `$c.Response.ContentLength64 = `$b.Length; `$c.Response.OutputStream.Write(`$b, 0, `$b.Length); `$c.Response.Close() } catch { `$c.Response.Abort() } }"
    $script:extra += $dbFeed
    Wait-Until { try { (Invoke-WebRequest "http://127.0.0.1:$dbFeedPort/latest" -UseBasicParsing -TimeoutSec 2).StatusCode -eq 200 } catch { $false } }
    $Exe = $dbDev; $env:AGENTPROBE_UPDATE_URL = "http://127.0.0.1:$dbFeedPort/latest"; $env:AGENTPROBE_UPDATE_KEY = $public

    foreach ($n in 'old-1', 'old-2', 'new-left', 'new-now') { 'x' | Set-Content "$dbDev.$n" }
    Set-ItemProperty "$dbDev.old-1" IsReadOnly $true; $f = Get-Item "$dbDev.new-left"; $f.CreationTime = $f.LastWriteTime = (Get-Date).AddDays(-1)
    [void](AP list)   # starts the background process, which cleans up first
    Check 'what an update left beside the exe is deleted, a read-only one too, but not a file that is about to be installed' ((Get-DbFiles) -eq 'agentprobe.exe, agentprobe.exe.new-now') (Get-DbFiles)
    Remove-Item "$db\dev\agentprobe.exe.*" -Force

    $said = foreach ($shape in '[]', '{"tag_name":5}', '{"tag_name":"v99.0.0","assets":[1]}') { Set-Content "$db\feed\latest" $shape -Encoding ascii; $r = AP update --check; if ($r.Code -ne 1 -or $r.Out -notmatch '^Could not check for a new version: .*does not describe a release') { "$shape -> $($r.Code) $($r.Out)" } }
    Check 'update: a feed of another shape is said to be one' (-not $said) ($said -join "`n")
    Set-Content "$db\feed\latest" $latest -Encoding ascii

    $a = New-DbPc 'PC-A'; $a.Does['exec'] = 'hold'; Connect-DbPc $a 'PC-A'; [void]$a.Got
    Set-Content "$db\gate" 1
    $update = Start-DbAP @('update'); Wait-Until { Test-Path "$db\asked" } 30
    $held = Start-DbAP @('-t', 'PC-A', 'exec', 'x'); Wait-Until { $a.Got -match 'exec' } 20
    Remove-Item "$db\gate"; $r = Complete-DbAP $update
    Check 'update: a command that was started during the download holds it back like one from before' ($r.Code -eq 4 -and $r.Out -match 'running right now: PC-A' -and (Get-DbHash) -eq $was -and (Get-DbFiles) -eq 'agentprobe.exe') "$($r.Code) $($r.Out) $(Get-DbFiles)"
    $a.Drop(); [void](Complete-DbAP $held)

    # ---- the start screen, in a console without a window: what is in keys.txt is typed there, screen.txt is what it shows
    $script = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'console-host.txt')).Replace('{DIR}', $db).Replace('{EXE}', $dbDev)
    [IO.File]::WriteAllText("$db\host.ps1", $script)
    $psi = New-Object System.Diagnostics.ProcessStartInfo 'powershell.exe', "-NoProfile -ExecutionPolicy Bypass -File `"$db\host.ps1`""
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $dbScreen = [System.Diagnostics.Process]::Start($psi); $script:extra += $dbScreen
    # The file is replaced several times a second: for a moment it is not there, or not to be read. That is no empty screen.
    function Get-Screen { for ($i = 0; $i -lt 20; $i++) { try { return [IO.File]::ReadAllText("$db\screen.txt") -replace '\s+', ' ' } catch { Start-Sleep -Milliseconds 50 } }; '' }
    function Send-Keys([string]$line) { Wait-Until { -not (Test-Path "$db\keys.txt") } 10; Set-Content "$db\keys.new" $line; Move-Item "$db\keys.new" "$db\keys.txt" }
    Wait-Until { (Get-Screen) -match 'Connected now' } 60

    $hold = [IO.File]::Open($dbDev, 'Open', 'Read', 'Read')   # as a virus scanner does: the exe cannot be moved yet
    try {
        Send-Keys 'update'
        Wait-Until { $f = Get-ChildItem "$db\dev" -Filter '*.new-*'; $f -and $f.Length -eq (Get-Item "$db\feed\agentprobe.exe").Length } 40
        Start-Sleep -Milliseconds 2500   # downloaded and checked by now; if not, it is stopped a little earlier
        Send-Keys '<esc>'; Wait-Until { (Get-Screen) -match '\(stopped' } 10
        Wait-Until { (Get-Content "$dbState\daemon.log" -Tail 3) -match 'update failed: it was cancelled' } 5
    }
    finally { $hold.Dispose() }
    Start-Sleep -Milliseconds 1500; $screen = Get-Screen
    Check 'start screen: an update that was stopped with Esc is not installed afterwards' ($screen -match '\(stopped' -and (Get-DbHash) -eq $was -and (Get-DbFiles) -eq 'agentprobe.exe') "$(Get-DbFiles) $screen"

    Send-Keys 'home'; Wait-Until { (Get-Screen) -match 'Connected now' } 10
    $link = 'http://127\.0\.0\.1:\d+/\?k=[0-9A-F]+'; $old = [regex]::Match((AP home).Out, $link).Value
    $r = AP stop; $script:back = $false; Wait-Until { $script:back = Test-DbDaemon; $script:back } 7; Wait-Until { (Get-Screen) -match 'background process was stopped' } 20; $screen = Get-Screen
    Check 'start screen: `stop` from elsewhere is not undone by it, and it says so' ($r.Code -eq 0 -and -not $script:back -and $screen -match 'background process was stopped') "$($r.Out); running again: $script:back; $screen"
    $new = [regex]::Match((AP home).Out, $link).Value
    Start-Sleep -Milliseconds 3800; Wait-Until { (Get-Screen) -match 'Connected now' } 10; Send-Keys '<esc>'; [void]$dbScreen.WaitForExit(20000); $screen = (Get-Screen) -replace ' ', ''
    Check 'start screen: it gives the address of the background process that runs now' ($new -and $new -ne $old -and $screen.Contains($new)) "now $new, before $old; $screen"
    if (-not $dbScreen.HasExited) { $dbScreen.Kill() }

    # ---- while the new exe cannot be moved, the old one stays where it is
    [void](AP stop); Wait-Until { -not (Test-DbDaemon) } 10
    $update = Start-DbAP @('update'); $script:hold = $null; $gone = 0
    Wait-Until { $f = Get-ChildItem "$db\dev" -Filter '*.new-*' | Select-Object -First 1; if ($f) { try { $script:hold = [IO.File]::Open($f.FullName, 'Open', 'Read', 'Read') } catch { } }; $script:hold } 40
    try { foreach ($i in 1..60) { if (-not (Test-Path $dbDev)) { $gone++ }; Start-Sleep -Milliseconds 100 } } finally { if ($script:hold) { $script:hold.Dispose() } }
    $r = Complete-DbAP $update
    Check 'update: there is an exe all the time, also while the new one is held by another program' ($script:hold -and $gone -eq 0 -and $r.Code -eq 0 -and (Get-DbHash) -eq $released) "missing in $gone of 60 looks; $($r.Code) $($r.Out)"
    Stop-Process -Id $dbFeed.Id -Force -ErrorAction SilentlyContinue
    $Exe = $dbExe; $env:AGENTPROBE_UPDATE_URL = $env:AGENTPROBE_UPDATE_KEY = $null

    # ---- PCs: clones with one key, several PCs and one exit code
    [void](AP list)
    $a = New-DbPc 'LAB' '0.1.0'; $b = $a.Clone(); $b.Info['ver'] = '0.1.0'; Connect-DbPc $a 'LAB'; Connect-DbPc $b 'LAB-2'
    $a.Info['ver'] = $b.Info['ver'] = $dbVersion; $a.Does['selfupdate'] = $b.Does['selfupdate'] = "out restarting`nexit 0`nrestart 1500"
    $r = AP -t LAB-2 update; $first = (AP list --all).Out; $r2 = AP -t LAB update; $second = (AP list --all).Out
    Check 'update: of two PCs with one key, the one that was updated is waited for' ($r.Code -eq 0 -and $r.Out -match '^LAB-2 is back' -and $r2.Code -eq 0 -and $r2.Out -match '^LAB is back') "$($r.Out)`n$($r2.Out)"
    Check 'two PCs with one key keep their names when they restart' ("$first`n$second" -notmatch 'LAB-3' -and $second -match '(?m)^LAB\s.*\sidle' -and $second -match '(?m)^LAB-2\s.*\sidle') "$first`n$second"
    $a.Drop(); $b.Drop()
    $a = New-DbPc 'PC-FAILS' '0.1.0'; $a.Does['selfupdate'] = 'exit 1'; $a.Does['ps'] = 'exit 3'; $a.Info['ro'] = '1'; Connect-DbPc $a 'PC-FAILS'
    $b = New-DbPc 'PC-NEWER' '99.0.0'; $b.Does['ps'] = 'exit 1'; Connect-DbPc $b 'PC-NEWER'
    $r = AP -t 'PC-FAILS,PC-NEWER' update
    Check 'update of several PCs: a failure counts before one that was held back' ($r.Code -eq 1 -and $r.Out -match 'PC-NEWER runs agentprobe 99') "$($r.Code) $($r.Out)"
    $r = AP -t 'PC-FAILS,PC-NEWER' ps; $r2 = AP -t 'PC-NEWER,PC-FAILS' ps
    Check 'a command on several PCs: the highest exit code, whatever their order' ($r.Code -eq 3 -and $r2.Code -eq 3) "$($r.Code) $($r2.Code)"

    # ---- the dashboard's server
    $address = [Uri][regex]::Match((AP home).Out, $link).Value; $root = $address.GetLeftPart('Authority'); $key = $address.Query
    $list = (Invoke-WebRequest "$root/api/targets$key" -UseBasicParsing).Content | ConvertFrom-Json
    Check 'dashboard: a PC that is shared read-only is marked' (($list | Where-Object { $_.name -eq 'PC-FAILS' }).readOnly -eq '1' -and ($list | Where-Object { $_.name -eq 'PC-NEWER' }).readOnly -eq '0') ($list | ConvertTo-Json)
    [void]$a.Got
    $said = foreach ($line in 'report', 'stacks 1 --symbols C:\x', 'expect --looks-like x.png') {
        $code = 200; try { $text = (Invoke-WebRequest "$root/api/run$key&id=idPC-FAILS" -Method Post -Body $line -UseBasicParsing).Content } catch { $code = [int]$_.Exception.Response.StatusCode; $text = "$($_.ErrorDetails.Message)" }
        if ($code -ne 400 -or -not $text.Contains("Nothing was run; use the terminal for it: agentprobe -t PC-FAILS $line")) { "$line -> $code $text" }
    }
    Check 'dashboard console: a command that the command line finishes on this PC is refused, not half answered' (-not $said -and $a.Got -eq '') ($said -join "`n")

    # ---- the dashboard's page, in Edge without a window
    $edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe" | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $edge) { Write-Host '  --    the checks of the dashboard page are left out: there is no Edge on this PC' }
    else {
        $web = New-Object Net.WebClient; $web.Encoding = [Text.Encoding]::UTF8; $html = $web.DownloadString("$address")
        $driver = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'dashboard-page.js')) -split '// ---- after the page'
        $html = $html.Replace('<head>', "<head><script>$($driver[0])</script>").Replace('</body>', "<script>$($driver[1])</script></body>")
        [IO.File]::WriteAllText("$db\page.html", $html, (New-Object Text.UTF8Encoding $false))
        $psi = New-Object System.Diagnostics.ProcessStartInfo $edge, "--headless=new --disable-gpu --disable-software-rasterizer --no-first-run --disable-extensions --disable-sync --disable-background-networking --disable-component-update `"--host-resolver-rules=MAP * ~NOTFOUND`" `"--user-data-dir=$db\edge`" --window-size=1400,900 --virtual-time-budget=120000 --dump-dom `"file:///$($db -replace '\\', '/')/page.html`""
        $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
        $p = [System.Diagnostics.Process]::Start($psi); $script:extra += $p; $dom = $p.StandardOutput.ReadToEndAsync(); [void]$p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit(60000)) { $p.Kill() }
        $result = [Net.WebUtility]::HtmlDecode([regex]::Match("$($dom.Result)", '(?s)<pre id="result">(.*?)</pre>').Groups[1].Value)
        foreach ($l in @($result -split "`n" | Where-Object { $_ -match '^(ok|no)\t' })) { $c = $l -split "`t"; Check "dashboard page: $($c[1])" ($c[0] -eq 'ok') $c[2] }
        Check 'dashboard page: all of its checks ran' ($result -match '(?m)^end$') "$(($result -split "`n")[-1])`n$("$($dom.Result)".Length) characters came back"
    }
}
finally {
    $Exe = $dbExe; [void](AP stop)
    foreach ($p in $dbPcs) { $p.Drop() }
    foreach ($p in $dbFeed, $dbScreen) { if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
    Get-CimInstance Win32_Process -Filter "Name='agentprobe.exe' or Name='msedge.exe'" | Where-Object { $_.ExecutablePath -like "$db\*" -or "$($_.CommandLine)".Contains("$db\edge") } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    if (Test-Path $dbState) { Remove-Item $dbState -Recurse -Force -ErrorAction SilentlyContinue }
    foreach ($n in $dbBefore.Keys) { [Environment]::SetEnvironmentVariable("AGENTPROBE_$n", $dbBefore[$n]) }
}
