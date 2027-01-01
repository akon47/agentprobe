# Checks of the background process and the connection to the PCs: which PC a command goes to, what happens when a link
# breaks, files that come from another PC, names and other things kept on disk. The PCs are stand-ins (standin.cs) that
# speak the protocol, so several of them fit on this one; only the last part shares this PC itself.
$dcInstance = $env:AGENTPROBE_INSTANCE; $dcPort = $env:AGENTPROBE_PORT; $dcCheck = $env:AGENTPROBE_NO_UPDATE_CHECK; $dcTarget = $env:AGENTPROBE_TARGET
$env:AGENTPROBE_INSTANCE = 'fixdaemon'; $env:AGENTPROBE_PORT = '47900'; $env:AGENTPROBE_NO_UPDATE_CHECK = '1'; $env:AGENTPROBE_TARGET = $null
$dcState = "$env:LOCALAPPDATA\agentprobe-fixdaemon"; $dcShareState = "$env:LOCALAPPDATA\agentprobe-fixdaemonshare"
$dc = Join-Path $work 'daemon-checks'; New-Item -ItemType Directory $dc | Out-Null
$dcPcs = @(); $dcDev = $null; $dcShare = $null
if (-not ('ApVerify.SharedPc' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'standin.cs') -ReferencedAssemblies System.Core, System.Web.Extensions }
$dcVersion = ((AP version).Out -split '\s+' | Where-Object { $_ -match '^\d+\.\d+\.\d+' } | Select-Object -First 1)

function New-Pc([string]$name, [string]$id = "id$name") {
    $pc = New-Object ApVerify.SharedPc ([int]$env:AGENTPROBE_PORT), $name, $id
    $pc.Info['ver'] = $dcVersion
    $script:dcPcs += $pc
    return $pc
}
function Test-Online([string]$name) { (AP list).Out -match "(?m)^$([regex]::Escape($name))\s.*\s(idle|busy\(\d+\))\s" }
function Connect-Pc($pc, [string]$name) { $pc.Connect(); Wait-Until { Test-Online $name } 20 }
function Disconnect-Pc($pc, [string]$name) { $pc.Drop(); Wait-Until { -not (Test-Online $name) } 20 }
function Stop-DcDaemon { [void](AP stop); foreach ($p in $dcPcs) { $p.Drop() } }
function Reset-Dc { Stop-DcDaemon; $script:dcPcs = @(); if (Test-Path $dcState) { Get-ChildItem $dcState | ForEach-Object { $_.IsReadOnly = $false }; Remove-Item $dcState -Recurse -Force }; [void](AP list) }
function Get-DcDaemon { (Get-NetTCPConnection -LocalPort ([int]$env:AGENTPROBE_PORT) -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1).OwningProcess }
# A command that is still running while others are given.
function Start-AP([string[]]$arguments) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo $Exe, (($arguments | ForEach-Object { Quote $_ }) -join ' ')
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.WorkingDirectory = (Get-Location).Path
    $p = [System.Diagnostics.Process]::Start($psi); $script:extra += $p
    return $p
}
function Complete-AP($p) {
    $err = $p.StandardError.ReadToEndAsync(); $out = $p.StandardOutput.ReadToEndAsync()
    $ended = $p.WaitForExit(60000)
    return @{ Out = $(if ($ended) { $out.Result + $err.Result } else { '(still running)' }); Code = $(if ($ended) { $p.ExitCode } else { -1 }) }
}

Push-Location $dc
try {
    # ---- the background process survives what anybody can do to it
    Reset-Dc
    $was = Get-Process -Id (Get-DcDaemon) -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 200 -and $was -and -not $was.HasExited; $i++) {
        $s = New-Object System.Net.Sockets.Socket 'InterNetwork', 'Stream', 'Tcp'; $s.LingerState = New-Object System.Net.Sockets.LingerOption $true, 0
        try { $s.Connect('127.0.0.1', [int]$env:AGENTPROBE_PORT) } catch { $s.Close(); break }
        $s.Close()   # with this linger option: a reset
    }
    Start-Sleep -Milliseconds 500
    Check 'daemon: connections that are reset at once do not end the background process' ($was -and -not $was.HasExited) "gone after $i connections"
    [void](AP list); $was = Get-Process -Id (Get-DcDaemon) -ErrorAction SilentlyContinue; $pipeName = "agentprobe-$env:USERNAME-fixdaemon"
    $i = [ApVerify.Clients]::HangUp($pipeName, 4, 1000)
    Start-Sleep -Milliseconds 500
    Check 'daemon: clients that close the pipe at once do not end the background process' ($was -and -not $was.HasExited) "gone after $i clients"

    # ---- a command that names no PC never goes to another one than the last
    Reset-Dc
    $a = New-Pc 'PC-A'; $b = New-Pc 'PC-B'
    Connect-Pc $a 'PC-A'
    $first = AP exec one; Disconnect-Pc $a 'PC-A'; Connect-Pc $a 'PC-A'; $again = AP exec two
    Check 'no -t, one PC: commands go there, also after its connection broke' ($first.Code -eq 0 -and $again.Code -eq 0 -and $a.Got -eq "exec --script one`nexec --script two") "$($first.Out) $($again.Out)"
    Stop-DcDaemon; [void](AP list); Connect-Pc $a 'PC-A'; $r = AP exec three
    Check 'no -t, one PC: nor does a restart of the background process make a difference' ($r.Code -eq 0 -and $r.Out -eq '' -and $a.Got -eq 'exec --script three') "$($r.Code) $($r.Out)"
    Connect-Pc $b 'PC-B'; $r = AP exec four
    Check 'no -t, a second PC connected: the command goes to the one in use and says so' ($r.Code -eq 0 -and $r.Out -match 'this went to PC-A' -and $a.Got -eq 'exec --script four' -and $b.Got -eq '') $r.Out
    Disconnect-Pc $a 'PC-A'
    $refused = 'PC-A, the PC in use until now \(last command \S+( \S+)? ago\), is not connected; PC-B is\. Nothing was run\. To run there, name it: -t PC-B'
    $said = foreach ($line in @('exec', 'x'), @('end'), @('reboot'), @('name', 'other'), @('push', $Exe)) { $r = AP @line; if ($r.Code -ne 3 -or $r.Out -notmatch $refused) { "$line -> $($r.Code) $($r.Out)" } }
    $got = $b.Got
    Check 'no -t, the PC in use is gone: exec, end, reboot, name and push are refused, not run on the other one' (-not $said -and $got -eq '') "$($said -join "`n") PC-B got: $got"
    Stop-DcDaemon; [void](AP list); Connect-Pc $b 'PC-B'
    $r = AP exec x; $e = AP end; $got = $b.Got
    Check 'no -t: nor on the other one after the background process was restarted' ($r.Code -eq 3 -and $r.Out -match $refused -and $e.Code -eq 3 -and $got -eq '') "$($r.Code) $($r.Out) / $($e.Code) $($e.Out) PC-B got: $got"
    Connect-Pc $a 'PC-A'; [void](AP exec five); $r = AP -t all ps; Disconnect-Pc $a 'PC-A'; [void]$b.Got
    $r = AP exec x; $got = $b.Got
    Check 'no -t: nor after a command that went to all of them' ($r.Code -eq 3 -and $r.Out -match $refused -and $got -eq '') "$($r.Code) $($r.Out) PC-B got: $got"
    Stop-DcDaemon
    $lastFile = "$dcState\last-target.json"
    if (Test-Path $lastFile) { [IO.File]::WriteAllText($lastFile, ((Get-Content $lastFile -Raw) -replace '"utc":"\d+"', "`"utc`":`"$([DateTime]::UtcNow.AddDays(-2).Ticks)`"")) }
    [void](AP list); Connect-Pc $b 'PC-B'; $r = AP exec x; $got = $b.Got
    Check 'no -t: nor when the last command was days ago' ($r.Code -eq 3 -and $r.Out -match 'PC-A, the PC in use until now \(last command 2d.* ago\)' -and $got -eq '') "$($r.Code) $($r.Out) PC-B got: $got"
    $r = AP -t PC-B exec named; $n = AP exec unnamed
    Check 'no -t: once the other one was named, commands go there' ($r.Code -eq 0 -and $n.Code -eq 0 -and $b.Got -eq "exec --script named`nexec --script unnamed") "$($r.Out) $($n.Code) $($n.Out)"
    [void](AP -t PC-B end); Disconnect-Pc $b 'PC-B'; Connect-Pc $a 'PC-A'; [void]$a.Got; $r = AP exec x
    Check 'no -t: after `end` on the PC in use the next one is used without a question' ($r.Code -eq 0 -and $a.Got -eq 'exec --script x') "$($r.Code) $($r.Out)"
    Stop-DcDaemon; [IO.File]::WriteAllText($lastFile, '{"key":"idPC-B","na'); $l = AP list; Connect-Pc $a 'PC-A'; $r = AP exec x
    Check 'a damaged record of the PC in use counts as none' ($l.Code -eq 0 -and $r.Code -eq 0) "$($l.Out) / $($r.Code) $($r.Out)"

    # ---- -t without a name
    [void]$a.Got
    $said = foreach ($line in @('-t', '', 'exec', 'x'), @('exec', '-t', '', 'x'), @('--target=', 'exec', 'x'), @('-t', ',', 'exec', 'x'), @('-t', ' ', 'push', $Exe), @('exec', '--target=', 'x')) { $r = AP @line; if ($r.Code -ne 2 -or $r.Out -notmatch 'Nothing was run|Unknown command') { "$line -> $($r.Code) $($r.Out)" } }
    $env:AGENTPROBE_TARGET = 'other-pc'; $r = AP -t '' exec x; $env:AGENTPROBE_TARGET = $null
    Check '-t with an empty name is refused, not taken for no -t' (-not $said -and $r.Code -eq 2 -and $a.Got -eq '') "$($said -join "`n")"
    $r = AP -t PC-A mcp
    Check '-t before mcp: says what is wrong, not that there is no such command' ($r.Code -eq 2 -and $r.Out -match 'first word' -and $r.Out -notmatch 'Unknown command') $r.Out

    # ---- a PC that is away
    [void](AP exec 'last thing'); Disconnect-Pc $a 'PC-A'
    $away = 'PC-A is offline \(last seen .* ago; last command: exec last thing\)\. Nothing was run\. .*connects again by itself'
    $r = AP -t PC-A exec x; $n = AP exec x; $l = AP list
    Check 'the only PC is away for a moment: said so, with and without -t, and in list' ($r.Code -eq 3 -and $r.Out -match $away -and $n.Code -eq 3 -and $n.Out -match $away -and $l.Out -match '(?m)^Connected before: .*PC-A \(until ') "$($r.Out)`n$($n.Out)`n$($l.Out)"
    Stop-DcDaemon; $l = AP list --all; $r = AP -t PC-A exec x
    Check 'after a restart of the background process: list --all names the PCs known from before, and -t says that it is one' ($l.Out -match '(?m)^Known from before, not seen since .*PC-A' -and $r.Code -eq 3 -and $r.Out -match 'PC-A is not connected \(it is the name of a PC known here') "$($l.Out)`n$($r.Out)"

    # ---- names
    Reset-Dc
    $a = New-Pc 'LAB-PC01' 'idA'; Connect-Pc $a 'LAB-PC01'; [void](AP -t LAB-PC01 name bench)
    $b = New-Pc 'LAB-PC02' 'idB'; Connect-Pc $b 'LAB-PC02'; [void](AP -t LAB-PC02 name rig)
    Stop-DcDaemon
    $held = [IO.File]::Open("$dcState\labels.json", 'Open', 'Read', 'None'); $held2 = [IO.File]::Open("$dcState\known-targets.json", 'Open', 'Read', 'None')
    try { $l = AP list } finally { $held.Dispose(); $held2.Dispose() }
    Connect-Pc $a 'bench'; $r = AP -t bench name bench2
    $labels = Get-Content "$dcState\labels.json" -Raw
    Check 'names: a file of names held by another program at the start is not lost' ($r.Code -eq 0 -and $labels -match '"idA":"bench2"' -and $labels -match '"idB":"rig"' -and (Get-Content "$dcState\known-targets.json" -Raw) -match '"idB"') "$($r.Out) $labels"
    $held = [IO.File]::Open("$dcState\labels.json", 'Open', 'Read', 'None')
    try { $r = AP -t bench2 name wrong } finally { $held.Dispose() }
    $a.Drop(); Wait-Until { -not (Test-Online 'bench2') } 20; $a.Connect(); Wait-Until { (AP list).Out -match '\sidle\s' } 20; $l = AP list
    Check 'names: one that cannot be saved is refused with the reason, and does not appear later' ($r.Code -eq 2 -and $r.Out -match 'could not be saved, so nothing was changed' -and $l.Out -match '(?m)^bench2\s') "$($r.Code) $($r.Out)`n$($l.Out)"
    $r = AP -t bench2 name rig
    Check 'names: that of a PC that is away can be given to another one, and is said to be taken' ($r.Code -eq 0 -and $r.Out -match 'was the name of another PC') "$($r.Code) $($r.Out)"
    $b.Info['label'] = 'own'; $b.Connect(); Wait-Until { Test-Online 'own' } 20
    [void](AP -t own name given); $r = AP -t given name ''; $l = AP list; Disconnect-Pc $b 'own'; Connect-Pc $b 'own'
    Check 'names: name "" goes back to the name the PC was shared with, now as after the next connection' ($r.Out -match 'is now called own' -and $l.Out -match '(?m)^own\s') "$($r.Out)`n$($l.Out)"
    Disconnect-Pc $a 'rig'
    $c = New-Pc 'LAB-PC01' 'idC'; Connect-Pc $c 'LAB-PC01'; $r = AP -t LAB-PC01 exec x; $second = AP -t LAB-PC01 exec x
    $n = AP -t LAB-PC01 name rig
    Check 'names: a new PC with the machine name of one that is away is pointed out once, and can take its name' ($r.Out -match '\[LAB-PC01 .*is new here.*NOT treated as rig.*agentprobe -t LAB-PC01 name rig\]' -and $second.Out -notmatch 'new here' -and $n.Code -eq 0) "$($r.Out)`n$($second.Out)`n$($n.Code) $($n.Out)"
    Stop-DcDaemon; [IO.File]::WriteAllText("$dcState\labels.json", '{"idA":"be'); $l = AP list
    Check 'names: a damaged file is kept and mentioned' ($l.Out -match 'labels\.json was damaged' -and (Get-Content "$dcState\labels.json.damaged" -Raw -ErrorAction SilentlyContinue) -eq '{"idA":"be') $l.Out

    # ---- versions
    Reset-Dc
    $a = New-Pc 'PC-RO'; $a.Info['ver'] = '0.1.0'; $a.Info['ro'] = '1'; Connect-Pc $a 'PC-RO'
    $b = New-Pc 'PC-NEW'; $b.Info['ver'] = '99.0.0'; Connect-Pc $b 'PC-NEW'
    $c = New-Pc 'PC-OLD'; $c.Info['ver'] = '0.1.0'; Connect-Pc $c 'PC-OLD'
    $l = (AP list).Out + "`n" + (AP -t all update --check).Out; $h = (AP home).Out
    Check 'another version: `-t X update` is offered only where it would not be refused' (([regex]::Matches($l, 'agentprobe -t PC-OLD update')).Count -eq 2 -and $l -notmatch '-t PC-(RO|NEW) update' -and $l -match 'PC-NEW.*update this PC: agentprobe update' -and $l -match 'PC-RO.*read-only' -and $h -match 'PC-OLD \(0\.1\.0\)' -and $h -notmatch 'PC-(RO|NEW) \(') "$l`n$h"

    # ---- files from another PC
    Reset-Dc
    $a = New-Pc 'PC-A'; Connect-Pc $a 'PC-A'
    $in = Join-Path $dc 'in'; New-Item -ItemType Directory $in | Out-Null; Push-Location $in
    try {
        'mine' | Set-Content build.cmd; 'mine' | Set-Content log.txt.part; 'mine' | Set-Content gitignore
        $a.Does['pull'] = "file build.cmd theirs`nfile more.txt theirs"
        $r = AP pull C:\x\log.txt; $got = $a.Got
        Check 'pull: one file, under the name that was asked for, whatever the PC sends' ($r.Code -eq 1 -and $r.Out -match 'saved: .*\\log\.txt ' -and $r.Out -match 'refused a second file' -and (Get-Content build.cmd) -eq 'mine' -and -not (Test-Path more.txt) -and (Get-Content log.txt) -eq 'theirs') "$($r.Code) $($r.Out)"
        $a.Does['pull'] = 'file log.txt theirs'; [void](AP pull C:\x\log.txt)
        Check 'pull: a file of the user called NAME.part is left alone' ((Get-Content log.txt.part -ErrorAction SilentlyContinue) -eq 'mine' -and @(Get-ChildItem -Force | Where-Object { $_.Name -like '~*' }).Count -eq 0) ((Get-ChildItem -Force).Name -join ', ')
        Check 'pull: the PC is told that the file is stored, and that another one is not' ($got -match "stored 0`nstored 1") $got
        $a.Does['dump'] = 'file build.cmd theirs'; $r = AP dump 1; $r2 = AP dump 1
        Check 'dump: a file nobody named is a .dmp and replaces nothing' ($r.Code -eq 0 -and $r2.Code -eq 0 -and (Get-Content build.cmd) -eq 'mine' -and (Test-Path 'build.cmd.dmp') -and (Test-Path 'build.cmd (2).dmp')) "$($r.Out) $($r2.Out) $((Get-ChildItem).Name -join ', ')"
        $long = 'r' * 130; $a.Does['pull'] = 'file .gitignore theirs'; $r = AP pull C:\x\.gitignore
        $a.Does['pull'] = "file $long-monday.log mon"; [void](AP pull "C:\x\$long-monday.log"); $a.Does['pull'] = "file $long-friday.log fri"; [void](AP pull "C:\x\$long-friday.log")
        Check 'pull: a name keeps its leading dot, and a long one its end' ((Test-Path .gitignore) -and (Get-Content gitignore) -eq 'mine' -and (Test-Path "$long-monday.log") -and (Test-Path "$long-friday.log")) ((Get-ChildItem -Force).Name -join ', ')
        [void]$a.Got; New-Item -ItemType Directory taken.txt | Out-Null; New-Item -ItemType Directory taken.txt\f.txt | Out-Null; $a.Does['pull'] = 'file f.txt theirs'; $r = AP pull C:\x\f.txt taken.txt; $got = $a.Got
        Check 'pull: a file that cannot be saved is said to the PC, too' ($r.Code -eq 1 -and $r.Out -match 'cannot save the file on this PC' -and $got -match 'stored 1') "$($r.Code) $($r.Out) $got"
    }
    finally { Pop-Location }

    # ---- files to another PC
    [IO.File]::WriteAllBytes("$dc\big.bin", (New-Object byte[] 3000000)); [void]$a.Got
    $held = [IO.File]::Open("$dc\big.bin", 'Open', 'Read', 'ReadWrite'); $held.Lock(2000000, 1000)
    try { $r = AP push big.bin } finally { $held.Unlock(2000000, 1000); $held.Dispose() }
    Wait-Until { $script:dcGot += $a.Got; $script:dcGot -match 'cancel' } 10
    Check 'push: a file that cannot be read to its end is no lost connection, and the PC is told to drop it' ($r.Code -eq 2 -and $r.Out -match 'cannot read .*big\.bin on this PC to its end' -and $r.Out -notmatch 'connection' -and $dcGot -match 'cancel') "$($r.Code) $($r.Out) PC-A got: $dcGot"
    $folder = Join-Path $dc 'folder'; New-Item -ItemType Directory $folder, "$folder\empty" | Out-Null; [IO.File]::WriteAllText("$folder\a.txt", 'a')
    $a.Does['stat'] = "out folder-hashes 1`nout $((Get-FileHash "$folder\a.txt").Hash) a.txt`nout end"; [void]$a.Got
    $r = AP push folder; $got = $a.Got
    Check 'push: an empty folder is sent also when all the files are there already' ($r.Code -eq 0 -and $r.Out -notmatch 'nothing to push' -and $r.Out -match 'all 1 files are there already' -and $got -match 'file arrived') "$($r.Out) $got"
    [IO.File]::WriteAllText("$dc\big.ps1", '#' + ('x' * 5000000)); [void]$a.Got
    $r = AP exec -f big.ps1
    Check 'exec -f: a script too large for one message is refused in words' ($r.Code -eq 2 -and $r.Out -match 'too large .*Nothing was run' -and $r.Out -notmatch 'daemon error' -and $a.Got -eq '') "$($r.Code) $($r.Out)"

    # ---- a connection that breaks, a session that ends
    $a.Does['exec'] = "out before`nbreak 1500"; $a.Does['result'] = "out before`nout after`nout [run #1: exit 75 after 2s]`nexit 75"
    $r = AP exec --reattach 30s x
    Check 'exec --reattach: the same session answers, also for a program that ends with 75' ($r.Code -eq 75 -and $r.Out -match '(?m)^after$' -and $r.Out -match 'exit 75 after' -and $r.Out -notmatch 'did not connect again') "$($r.Code) $($r.Out)"
    $a.Does['exec'] = "out before`nrestart 1500"; $a.Does['result'] = "out somebody else's`nout [run #1: exit 0 after 1s]`nexit 0"; [void]$a.Got
    $r = AP exec --reattach 30s x
    Check 'exec --reattach: another session is not asked for the result of this one' ($r.Code -eq 75 -and $r.Out -match 'with a new session' -and $r.Out -notmatch 'somebody else' -and $a.Got -notmatch 'result') "$($r.Code) $($r.Out)"
    Wait-Until { Test-Online 'PC-A' } 20
    $a.Does['exec'] = 'hold'; [void]$a.Got; $p = Start-AP @('exec', 'x'); Wait-Until { $a.Got -match 'exec' } 20
    [void](AP -t PC-A end); $a.Drop(); $r = Complete-AP $p; $n = AP -t PC-A ps
    Check 'a command cut off by `end` is not promised a result' ($r.Code -eq 75 -and $r.Out -match 'session on PC-A was ended' -and $r.Out -notmatch 'agentprobe result' -and $n.Out -match 'session was ended') "$($r.Code) $($r.Out)`n$($n.Out)"
    $a.Restart(); Connect-Pc $a 'PC-A'
    $a.Does['reboot'] = "out restarting`nexit 0`nsleep 700`nbreak 700`nsleep 4000`nrestart 700"
    $r = AP -t PC-A reboot --delay 3 --wait --timeout 60s
    Check 'reboot --wait: a short break before the reboot is not the reboot' ($r.Code -eq 0 -and $r.Out -match 'is back: .* reconnected ([\d.]+)s after' -and [double]::Parse($Matches[1], [Globalization.CultureInfo]::InvariantCulture) -ge 4) "$($r.Code) $($r.Out)"
    Wait-Until { Test-Online 'PC-A' } 20
    $a.Does['exec'] = "many 30000`nexit 0"; [void]$a.Got; $script:dcGot = ''; $p = Start-AP @('-t', 'PC-A', 'exec', 'x')
    Wait-Until { $script:dcGot += $a.Got; $script:dcGot -match 'sent' } 60; [void](AP -t PC-A ps)   # answered after all of it has arrived here
    $r = Complete-AP $p; $script:dcGot += $a.Got
    Check 'output that nobody reads: the command is cancelled, and no connection is said to be lost' ($r.Code -eq 1 -and $r.Out -match 'was cancelled: ' -and $r.Out -notmatch 'connection to .* lost' -and $dcGot -match 'cancel') "$($r.Code) $($r.Out.Substring([Math]::Max(0, $r.Out.Length - 400)))"

    # ---- a console shows control characters instead of obeying them (a console without a window, and what it holds)
    $a.Does['exec'] = 'out all \e[2K\e]0;title good'
    $script = "& '$Exe' -t PC-A exec x; & '$Exe' -t local read '$dc\esc.log'; `$c = `$Host.UI.RawUI.GetBufferContents((New-Object Management.Automation.Host.Rectangle 0, 0, 70, 12)); (`$c | ForEach-Object { `$_.Character }) -join '' | Set-Content '$dc\screen.txt' -Encoding UTF8"
    [IO.File]::WriteAllText("$dc\esc.log", "one`n$([char]27)[1A$([char]27)[2Ktwo`n")
    $psi = New-Object System.Diagnostics.ProcessStartInfo 'powershell.exe', "-NoProfile -EncodedCommand $([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script)))"
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi); $script:extra += $p; [void]$p.WaitForExit(60000)
    $screen = Get-Content "$dc\screen.txt" -Raw -ErrorAction SilentlyContinue; $r = AP -t PC-A exec x
    Check 'control characters of a target are shown on a console, and left as they are in a pipe' ($screen -match 'all \^\[\[2K\^\[\]0;title good' -and $screen -match '\^\[\[1A\^\[\[2Ktwo' -and $r.Out -eq "all $([char]27)[2K$([char]27)]0;title good") "$screen / $($r.Out -replace [char]27, '<ESC>')"

    # ---- what is on disk
    Stop-DcDaemon; $here = Join-Path $dc 'started-here'; New-Item -ItemType Directory $here | Out-Null
    Push-Location $here; [void](AP list); Pop-Location
    $moved = try { Rename-Item $here 'renamed' -ErrorAction Stop; $true } catch { "$_" }
    Check 'the folder of the first command can be renamed while the background process runs' ((Get-DcDaemon) -and $moved -eq $true) "$moved"
    [void](AP stop); Set-ItemProperty "$dcState\daemon.log" IsReadOnly $true; $r = AP list; [void](AP stop); Set-ItemProperty "$dcState\daemon.log" IsReadOnly $false
    Check 'a log that cannot be written does not keep the background process from starting' ($r.Code -eq 0) "$($r.Code) $($r.Out)"
    [IO.File]::WriteAllBytes("$dcState\controller.key", [byte[]](1..40)); $r = AP list
    Check 'a key that is no use any more: the new one is said to be new, and the old file is kept' ($r.Out -match "This PC's key has changed" -and (Test-Path "$dcState\controller.key.damaged") -and (Get-Item "$dcState\controller.key.damaged").Length -eq 40) $r.Out
    Stop-DcDaemon
    $r = AP share --dry-run --lang en 127.0.0.1:99999; $r0 = AP share --dry-run --lang en 127.0.0.1:0
    Check 'share: an address with an impossible port is refused before anything is searched' ($r.Code -eq 2 -and $r.Out -match '127\.0\.0\.1:99999 does not end in a port' -and $r0.Code -eq 2) "$($r.Code) $($r.Out) / $($r0.Code)"

    # ---- the shared PC's side: a file is delivered when the developer PC says so, and not when it was sent
    $dcDev = New-Object ApVerify.DeveloperPc ([int]$env:AGENTPROBE_PORT)
    $env:AGENTPROBE_INSTANCE = 'fixdaemonshare'
    try { $dcShare = Start-Minimized $Exe @('share', '--trust', $dcDev.Key.Fingerprint, '--minimized', '--lang', 'en') } finally { $env:AGENTPROBE_INSTANCE = 'fixdaemon' }
    $script:extra += $dcShare
    if (-not $dcDev.Accept(60)) { Check 'share connects to the stand-in of a developer PC' $false }
    else {
        [IO.File]::WriteAllText("$dc\small.txt", 'small')
        $r = $dcDev.Run('pull', @("$dc\small.txt"), $true, 'stored')
        Check 'pull: exit 0 once the developer PC has stored the file' ($r -eq '[file][exit 0]') $r
        $r = $dcDev.Run('pull', @("$dc\small.txt"), $false, '')
        Check 'pull: a developer PC of an older version, which says nothing, is not waited for' ($r -eq '[file][exit 0]') $r
        $r = $dcDev.Run('pull', @("$dc\small.txt"), $true, 'drop'); $ok = $dcDev.Accept(60); $h = if ($ok) { $dcDev.Run('history', @(), $true, '') }; $no = [regex]::Match("$h", '(?m)^\s*(\d+)\s.*orphaned').Groups[1].Value
        $r = if ($no) { $dcDev.Run('result', @($no), $true, '') }
        Check 'pull: cut off at its very end, its result is a failure that says so' ($r -match 'the connection dropped before small\.txt was delivered' -and $r -match '\[exit 1\]$') "$h`n$r"
        $r = $dcDev.Run('pull', @($folder), $true, 'not stored')
        $kept = [regex]::Match($r, 'agentprobe pull "([^"]+)"').Groups[1].Value
        Check 'a temporary file is kept there when the developer PC could not store it' ($r -match 'folder was not saved on the developer PC\. It is kept' -and $r -match '\[exit 1\]$' -and $kept -and (Test-Path $kept)) $r
        [void]$dcDev.Run('end', @(), $true, ''); [void]$dcShare.WaitForExit(15000)
    }
}
finally {
    Pop-Location
    foreach ($p in $dcPcs) { $p.Drop() }
    if ($dcDev) { $dcDev.Dispose() }
    [void](AP stop)
    if ($dcShare -and -not $dcShare.HasExited) { Stop-Process -Id $dcShare.Id -Force; $dcShare.WaitForExit() }
    $dcState, $dcShareState | Where-Object { Test-Path $_ } | ForEach-Object { Remove-Item $_ -Recurse -Force -ErrorAction SilentlyContinue }
    $env:AGENTPROBE_INSTANCE = $dcInstance; $env:AGENTPROBE_PORT = $dcPort; $env:AGENTPROBE_NO_UPDATE_CHECK = $dcCheck; $env:AGENTPROBE_TARGET = $dcTarget
}
