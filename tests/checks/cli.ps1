# Checks of the command line itself: no session needed.
$r = AP version
Check 'version answers with one line and exit 0' ($r.Code -eq 0 -and $r.Out.Trim() -match '\d+\.\d+\.\d+') "$($r.Code) $($r.Out)"

# None of these may send input or take a picture of the screen, also when a line that should be refused is run after
# all: every `run` whose steps can fail has --no-evidence, and no refused line here would act on the screen.
# An instance of its own, as the whole suite has one: some of these stop the background process.
$cInstance = $env:AGENTPROBE_INSTANCE; $cPort = $env:AGENTPROBE_PORT; $cTarget = $env:AGENTPROBE_TARGET; $cCheck = $env:AGENTPROBE_NO_UPDATE_CHECK
# A port nobody has: Windows gives ports of this range to outgoing connections, too.
function cListen { foreach ($port in 47960..47979) { try { $l = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Any), $port; $l.ExclusiveAddressUse = $true; $l.Start(); return $l } catch { } } }
$taken = cListen; $cOwn = "$($taken.LocalEndpoint.Port)"; $taken.Stop()
$env:AGENTPROBE_INSTANCE = 'fix-cli'; $env:AGENTPROBE_PORT = $cOwn; $env:AGENTPROBE_TARGET = $null; $env:AGENTPROBE_NO_UPDATE_CHECK = '1'
foreach ($s in 'fix-cli', 'fix-cli-b', 'fix-cli-c') { Remove-Item "$env:LOCALAPPDATA\agentprobe-$($s -replace '-')" -Recurse -Force -ErrorAction SilentlyContinue }   # names and keys of an earlier run
$c = Join-Path $work 'cli-checks'; New-Item -ItemType Directory $c | Out-Null
$cHelpers = @()
Push-Location $c
function cWrite([string]$name, [string]$text, $encoding = (New-Object Text.UTF8Encoding $false)) { $f = Join-Path $c $name; [void](New-Item -ItemType Directory -Force (Split-Path $f)); [IO.File]::WriteAllText($f, $text, $encoding); $f }
# Sends lines to `agentprobe mcp` and returns its answers by id; the server ends when its input does.
function cMcp([string[]]$lines, [int]$expect = $lines.Count) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo $Exe, 'mcp'
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true; $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.WorkingDirectory = $c; $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $p = [System.Diagnostics.Process]::Start($psi); $script:extra += $p
    $err = $p.StandardError.ReadToEndAsync(); $answers = @{}
    foreach ($l in $lines) { $b = [Text.Encoding]::UTF8.GetBytes($l + "`n"); try { $p.StandardInput.BaseStream.Write($b, 0, $b.Length); $p.StandardInput.BaseStream.Flush() } catch { break } }
    while ($answers.Count -lt $expect) {
        $t = $p.StandardOutput.ReadLineAsync()
        if (-not $t.Wait(20000) -or $null -eq $t.Result) { break }
        $o = $t.Result | ConvertFrom-Json; $answers["$($o.id)"] = $o
    }
    try { $p.StandardInput.Close() } catch { }
    if (-not $p.WaitForExit(20000)) { $p.Kill() }
    return $answers
}
function cCall($id, [string]$tool, $arguments) { @{ jsonrpc = '2.0'; id = $id; method = 'tools/call'; params = @{ name = $tool; arguments = $arguments } } | ConvertTo-Json -Depth 6 -Compress }
try {
    # ------------------------------------------------------------------ files that come back with -t local and no session
    [void](cWrite 'src\data\a.txt' 'new'); [void](cWrite 'work\a.txt' 'mine')
    $r = AP -t local pull "$c\src\data" "$c\work"
    Check '-t local pull <folder> into a folder that is there: under its own name, and no file of that folder is replaced' ($r.Code -eq 0 -and [IO.File]::ReadAllText("$c\work\a.txt") -eq 'mine' -and (Test-Path "$c\work\data\a.txt") -and [IO.File]::ReadAllText("$c\work\data\a.txt") -eq 'new') "$($r.Code) $($r.Out)"
    [void](cWrite 'to\a.txt' 'old'); [void](cWrite 'to\data\a.txt' 'old'); [void](cWrite 'to\data\b.txt' 'mine')
    $r = AP -t local pull "$c\src\data\a.txt" "$c\to"; $r2 = AP -t local pull "$c\src\data" "$c\to"
    Check 'pull does what its help says: a file of that name is replaced, a folder is merged into the one that is there' ($r.Code -eq 0 -and $r2.Code -eq 0 -and [IO.File]::ReadAllText("$c\to\a.txt") -eq 'new' -and [IO.File]::ReadAllText("$c\to\data\a.txt") -eq 'new' -and [IO.File]::ReadAllText("$c\to\data\b.txt") -eq 'mine') "$($r.Code) $($r.Out)`n$($r2.Code) $($r2.Out)"
    $r = AP -t local pull "$c\src\data\a.txt" "$c\not\yet\b.txt"; $r2 = AP -t local pull "$c\src\data\a.txt" "$c\new folder\"
    Check '-t local pull to a folder that is not there yet makes it, as from another PC' ($r.Code -eq 0 -and (Test-Path "$c\not\yet\b.txt") -and $r2.Code -eq 0 -and (Test-Path "$c\new folder\a.txt")) "$($r.Code) $($r.Out)`n$($r2.Code) $($r2.Out)"
    $r = AP -t local pull "$c\src\data\a.txt" "$c\work\a.txt\x.txt"
    Check '-t local pull to a place that cannot be written says so in one line' ($r.Code -eq 2 -and $r.Out -match 'could not write' -and $r.Out -notmatch '   at ') "$($r.Code) $($r.Out)"
    $r = AP -t local ps --top 3 -o "$c\ps.txt"
    Check '-o with a command that sends no file back is said, not ignored' ($r.Code -eq 0 -and $r.Out -match 'sent no file back' -and -not (Test-Path "$c\ps.txt")) $r.Out

    # ------------------------------------------------------------------ a picture is all that --looks-like looks at
    $r = AP -t local expect --looks-like "$c\none.png" --file "$c\not-there.txt"; $r2 = AP -t local expect --looks-like "$c\none.png" --timeout 5s
    Check 'expect --looks-like with another condition is refused (that one was dropped, and the picture alone passed)' ($r.Code -eq 2 -and $r.Out -match '--file does not go with it' -and $r2.Code -eq 2 -and $r2.Out -match '--timeout does not go with it') "$($r.Out)`n$($r2.Out)"

    # ------------------------------------------------------------------ options
    $r = AP -t local exec Write-Output --help; $r2 = AP -t local exec cmd /c echo -h
    Check 'exec runs a command that has --help or -h in it' ($r.Code -eq 0 -and $r.Out.Trim() -eq '--help' -and $r2.Out.Trim() -eq '-h') "$($r.Out.Substring(0, [Math]::Min(200, $r.Out.Length)))`n$($r2.Out.Substring(0, [Math]::Min(200, $r2.Out.Length)))"
    $r = AP exec --help; $r2 = AP -t local exec --timeout 5s --help
    Check 'exec --help, in front of a command, is still the help' ($r.Code -eq 0 -and $r.Out -match '--quiet-ok' -and $r2.Out -match '--quiet-ok') $r.Out
    $r = AP exec --timeout 20s -t local Write-Output here; $r2 = AP exec --no-fold -t local Write-Output here
    Check 'exec: -t after an option with a value is the target, not ignored' ($r.Code -eq 0 -and $r.Out.Trim() -eq 'here' -and $r2.Out.Trim() -eq 'here') "$($r.Code) $($r.Out)`n$($r2.Code) $($r2.Out)"
    $r = AP -t local exec --shell=cmd --timeout=20s echo '%OS%'
    Check 'exec --shell=cmd --timeout=20s: options with = are read, not run as part of the command' ($r.Code -eq 0 -and $r.Out.Trim() -eq 'Windows_NT') "$($r.Code) $($r.Out)"
    $r = AP -t local read "$c\src\data\a.txt" --grep; $r2 = AP -t local read "$c\src\data\a.txt" --grep --tail 2; $r3 = AP -t local read "$c\src\data\a.txt" --grep new --grep mine
    Check 'an option without its value is refused (--grep at the end; --grep --tail 2)' ($r.Code -eq 2 -and $r.Out -match '--grep needs a value' -and $r2.Code -eq 2 -and $r2.Out -match '--tail is an option') "$($r.Out)`n$($r2.Out)"
    Check 'an option given twice is refused, not read as its last value' ($r3.Code -eq 2 -and $r3.Out -match '--grep is there 2 times') $r3.Out
    $r = AP -t local read "$c\src\data\a.txt" --grep=--new; $r2 = AP -t local read "$c\src\data\a.txt" --tail -- ; $r3 = AP -t local read --no-such -- x
    Check 'a value that begins with a dash is given with =' ($r.Code -ne 2 -and $r.Out -notmatch 'needs a value') "$($r.Code) $($r.Out)"
    $ko = '-' + [char]0xAC00 + [char]0xB098
    $r = AP -t local ps $ko; $r2 = AP -t local ps --top=3 "-o=$c\ps2.txt"
    Check 'a word like an option in Korean is refused, not dropped, and -o=FILE is read as -o FILE' ($r.Code -eq 2 -and $r.Out -match 'unknown option' -and $r2.Code -eq 0 -and $r2.Out -match 'sent no file back') "$($r.Code) $($r.Out)`n$($r2.Code) $($r2.Out)"
    $r = AP stop --If-Idle=true; $r2 = AP -t someone stop; $r3 = AP -t someone compare local local; $r4 = APIn '' mcp -t someone
    Check 'stop --if-idle=true is refused, not read as stop' ($r.Code -eq 2 -and $r.Out -match 'takes no value') "$($r.Code) $($r.Out)"
    Check '-t PC stop is refused and names `end` (it ended the background process of this PC)' ($r2.Code -eq 2 -and $r2.Out -match '-t someone end' -and $r3.Code -eq 2 -and $r3.Out -match 'compare <target-a>') "$($r2.Code) $($r2.Out)`n$($r3.Out)"
    Check 'mcp -t PC is refused and names AGENTPROBE_TARGET' ($r4.Code -eq 2 -and $r4.Out -match 'AGENTPROBE_TARGET') "$($r4.Code) $($r4.Out)"
    $r = APRaw "-t local read `"$c\src\data\a.txt`" --grep `"`"level`":`"error`"`""; $r2 = APRaw "-t local read `"$c\src\data\a.txt`" --grep=`"n e|new`""; $r3 = APRaw "-t local read `"$c\src`"\data\a.txt"
    Check 'double quotes that Windows took out of a word are said for every command, not only for exec' ($r.Code -eq 2 -and $r.Out -match 'double quotes taken out') "$($r.Code) $($r.Out)"
    Check '--option="a b" and "C:\a b"\file are no such words' ($r2.Code -eq 0 -and $r2.Out -match 'new' -and $r3.Code -eq 0 -and $r3.Out -match 'new') "$($r2.Code) $($r2.Out)`n$($r3.Code) $($r3.Out)"

    # ------------------------------------------------------------------ long output and scripts with no session
    $r = APSplit -t local exec '1..3000'; $r2 = AP -t local exec --quiet-ok '1..500'
    Check '-t local cuts long output as from another PC and says where the whole of it is' ($r.Code -eq 0 -and ($r.Out -split "`n").Count -lt 600 -and $r.Out -match 'Full output \(3000 lines\)' -and $r.Out -match '(?m)^3000$') "$(($r.Out -split "`n").Count) lines"
    Check '-t local exec --quiet-ok shows the last lines only' (($r2.Out -split "`n").Count -lt 20 -and $r2.Out -match '(?m)^500$') "$(($r2.Out -split "`n").Count) lines"
    $script = cWrite 'where.ps1' '$MyInvocation.MyCommand.Path; (Get-ChildItem -Force).Count'
    $empty = Join-Path $c 'empty'; [void](New-Item -ItemType Directory $empty); Push-Location $empty
    $r = AP -t local exec -f $script; Pop-Location
    Check '-t local exec -f does not write its script into the folder one is in' ($r.Code -eq 0 -and $r.Out -notmatch [regex]::Escape($empty) -and $r.Out.Trim() -match '(?m)^0$') $r.Out
    $psi = New-Object System.Diagnostics.ProcessStartInfo $Exe, '-t local exec "1..3000"'
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.EnvironmentVariables['TEMP'] = "$script\x"; $psi.EnvironmentVariables['TMP'] = "$script\x"   # a file stands where the folder would be
    $p = [System.Diagnostics.Process]::Start($psi); $e = $p.StandardError.ReadToEndAsync(); $o = $p.StandardOutput.ReadToEnd(); $p.WaitForExit()
    Check 'long output that cannot be saved is still printed to its end, with the command''s own exit code' ($p.ExitCode -eq 0 -and $o -match '(?m)^3000\s*$' -and $o -match 'could not be saved') "$($p.ExitCode) $($o.Length) $($e.Result)"

    # ------------------------------------------------------------------ step files
    $steps = cWrite 'quotes.txt' "show exec 'Write-Output ''it is''; Write-Output two'`nshow exec 'a'+'b'`nshow exec --timeout=20s Write-Output `"x y`"`nshow exec echo it''s"
    $r = AP -t local run $steps --no-evidence
    Check 'steps: '''' inside single quotes is one quote, and a command that begins with a quoted text is left alone' ($r.Code -eq 0 -and $r.Out -match '(?m)^it is$' -and $r.Out -match '(?m)^two$' -and $r.Out -match '(?m)^ab$' -and $r.Out -match '(?m)^x y$') $r.Out
    $bad = @("exec --cwd 'C:\ Write-Output ran", 'read "a\"b.txt"', 'exec "Write-Output \"ran\" x"', 'read "never closed') | ForEach-Object { $r = APIn $_ -t local run - --no-evidence; if ($r.Code -ne 2 -or $r.Out -notmatch 'Nothing was run') { "$_ => $($r.Code) $($r.Out)" } }
    Check 'steps: a quote that is not closed, and \" which is none here, are refused before anything runs' (-not $bad) "$bad"
    $r = APIn 'exec Write-Output "C:\My App\"' -t local run - --no-evidence; $r2 = APIn 'try read "C:\Windows\" --bad' -t local run - --no-evidence
    Check 'steps: a folder in double quotes that ends in \ is no mistake' ($r.Code -eq 0 -and $r2.Out -notmatch 'is not a quote') "$($r.Out)`n$($r2.Out)"
    $word = -join ([char[]](0xAC00, 0xB098, 0xB2E4))
    $asUtf16 = cWrite 'utf16.txt' "show exec '$word'.Length; '$word'" ([Text.Encoding]::Unicode)
    $r = AP -t local run $asUtf16 --no-evidence; $r2 = APIn "show exec '$word'.Length; '$word'" -t local run - --no-evidence
    Check 'steps are read by their encoding: a UTF-16 file, and UTF-8 from a pipe' ($r.Code -eq 0 -and $r.Out -match "(?m)^$word$" -and $r.Out -match '(?m)^3$' -and $r2.Out -match "(?m)^$word$") "$($r.Code) $($r.Out)`n$($r2.Out)"
    $r = APIn 'sleep -1ms' -t local run - --no-evidence; $r2 = APIn 'sleep 100d' -t local run - --no-evidence
    Check 'steps: sleep for less than nothing, or for longer than a timer runs, is refused' ($r.Code -eq 2 -and $r.Out -match 'sleep wants a time' -and $r2.Code -eq 2 -and $r2.Out -match 'at most 24d') "$($r.Code) $($r.Out)`n$($r2.Code) $($r2.Out)"
    $r = APIn "try exec cmd /c exit 75`nexec cmd /c exit 5" -t local run - --no-evidence --repeat 2 --keep-going
    Check 'run --keep-going goes on after a program that ends with 5 or 75, which is not the PC being gone' ($r.Out -match '0 of 2 rounds passed, 2 failed' -and $r.Out -notmatch 'stopped there') $r.Out
    # (The evidence has a picture of the screen.)
    if (-not $SkipInput) { $r = APIn 'exec cmd /c exit 3' -t local run - }
    if (-not $SkipInput) { Check 'run: a program that ends with 3 leaves the evidence a failed step leaves' ($r.Code -eq 3 -and $r.Out -match 'windows on the target now') "$($r.Code) $($r.Out)" }

    # ------------------------------------------------------------------ compare

    $r = AP compare local local --grep zzz-none
    Check 'compare --grep says of how many differences' ($r.Code -eq 0 -and $r.Out -match '^0 of \d+ differences .*match /zzz-none/') ($r.Out -split "`n")[0]

    # ------------------------------------------------------------------ mcp
    $a = cMcp @('{"jsonrpc":"2.0","id":1,"method":5}', '{"jsonrpc":"2.0","id":2,"method":"\ud800"}', '{"jsonrpc":"2.0","id":3,"method":"ping"}')
    Check 'mcp: a method that is no text is answered as an invalid request, and the server goes on' ($a['1'].error.code -eq -32600 -and $a['2'].error.code -eq -32600 -and $a['3']) ($a | ConvertTo-Json -Depth 6 -Compress)
    $a = cMcp @((cCall 3 'run' @{ target = @('a', 'b'); command = 'ps' }), (cCall 4 'run' @{ target = 'local'; command = 'exec cmd /c exit 75' }), (cCall 5 'run' @{ target = 'local'; command = 'exec "never closed' }), (cCall 6 'list_targets' @{ all = 'yes' }))

    Check 'mcp: a target (or a switch) of another type is refused, not dropped' ($a['3'].error.code -eq -32602 -and $a['3'].error.message -match 'target must be a string' -and $a['6'].error.code -eq -32602) ($a['3'] | ConvertTo-Json -Depth 6 -Compress)
    Check 'mcp: a program that ends with 75 is no failure of the tool; a quote that is not closed is refused' (-not $a['4'].result.isError -and $a['5'].result.content.text -match 'not closed') "$($a['4'] | ConvertTo-Json -Depth 6 -Compress) $($a['5'] | ConvertTo-Json -Depth 6 -Compress)"
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $a = cMcp @((cCall 1 'run' @{ target = 'local'; command = "exec Start-Sleep 30; Set-Content '$c\cancelled.txt' x" }), '{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}', '{"jsonrpc":"2.0","id":2,"method":"ping"}') 1
    Check 'mcp: a cancelled call on this PC itself ends and gets no answer' (-not $a['1'] -and $a['2'] -and $clock.Elapsed.TotalSeconds -lt 20) "$($clock.Elapsed.TotalSeconds) s"
    $taken = cListen; $env:AGENTPROBE_INSTANCE = 'fix-cli-c'; $env:AGENTPROBE_PORT = "$($taken.LocalEndpoint.Port)"
    try { $a = cMcp @((cCall 1 'list_targets' @{}), (cCall 2 'screenshot' @{ target = 'nobody' })) } finally { [void](AP stop); $taken.Stop(); $env:AGENTPROBE_INSTANCE = 'fix-cli'; $env:AGENTPROBE_PORT = $cOwn }
    Check 'mcp: list_targets and screenshot say that the background process cannot be reached, as an error' ($a['1'].result.isError -and $a['1'].result.content.text -match 'background process|daemon|port' -and $a['2'].result.isError -and $a['2'].result.content.text -match 'background process|daemon|port') ($a | ConvertTo-Json -Depth 6 -Compress)

    # ------------------------------------------------------------------ two shared PCs (both are this one, each with a temp folder of its own)
    $key = [regex]::Match((AP list).Out, 'key ([0-9A-F]{4}(-[0-9A-F]{4}){3})').Groups[1].Value
    $temp = $env:TEMP, $env:TMP
    foreach ($s in @('fix-cli', 'clia'), @('fix-cli-b', 'clib')) {
        $env:AGENTPROBE_INSTANCE = $s[0]; $env:TEMP = $env:TMP = Join-Path $c "temp-$($s[1])"; [void](New-Item -ItemType Directory $env:TEMP)
        try { $p = Start-Minimized $Exe @('share', '127.0.0.1', '--trust', $key, '--name', $s[1]) } finally { $env:AGENTPROBE_INSTANCE = 'fix-cli'; $env:TEMP, $env:TMP = $temp }
        $cHelpers += $p; $script:extra += $p
        Wait-Until { (AP list).Out -match "(?m)^$($s[1])\s.*\sidle\s" }
    }
    $up = (AP list).Out
    Check 'two shared PCs are connected' ($up -match '(?m)^clia\s' -and $up -match '(?m)^clib\s') $up

    $r = AP -t 'clia,clib' report -o "$c\both.html"
    Check 'report of two PCs is refused, not written as one' ($r.Code -eq 2 -and $r.Out -match 'names 2 PCs' -and -not (Test-Path "$c\both.html")) "$($r.Code) $($r.Out)"
    $r = AP -t 'clia,clib' exec --quiet-ok "1..40; `$env:TEMP"
    Check 'exec --quiet-ok on several PCs: the last lines of each, under its name' ($r.Code -eq 0 -and $r.Out -match '(?m)^== 1 target \(exit 0\): .*clia' -and $r.Out -match '(?m)^== 1 target \(exit 0\): .*clib' -and $r.Out -match 'temp-clia' -and $r.Out -match 'temp-clib' -and $r.Out -notmatch '(?m)^3$') $r.Out
    $same = cWrite 'same.txt' "show exec Split-Path -Leaf `$env:TEMP`nexec Write-Output between`nshow exec Split-Path -Leaf `$env:TEMP`nshow exec Write-Output 'ok: as said'; 'after'"
    $r = AP run $same --no-evidence --on 'clia,clib'
    Check 'run --on: the same show step twice gives both answers, and a line like "ok:" does not end one' ($r.Code -eq 0 -and ([regex]::Matches($r.Out, 'temp-clia')).Count -eq 2 -and ([regex]::Matches($r.Out, 'temp-clib')).Count -eq 2 -and $r.Out -match 'after') $r.Out

    # compare: both are asked for a folder each has in its own temp folder.
    [void](cWrite 'temp-clia\eq\a=1.txt' 'x'); [void](cWrite 'temp-clib\eq\a=1.txt' 'longer'); 'clia', 'clib' | ForEach-Object { [void](cWrite "temp-$_\eq\a=2.txt" 'same') }; $log = cWrite 'follow.log' "start`n"
    [void](AP -t clia follow $log --grep boom); [IO.File]::AppendAllText($log, "boom happened`n")
    $r = AP compare clia clib --dir '%TEMP%\eq'
    Check 'compare --dir: a file with = in its name that differs is a difference' ($r.Out -match '(?m)a=1\.txt') $r.Out
    [void](AP -t clia report -o "$c\one.html"); $r2 = AP -t clia ps --top 1
    Check 'compare and report do not use up what the target has to say: the next answer has it' ($r.Out -notmatch 'boom' -and $r2.Out -match 'boom happened') "$($r.Out)`n$($r2.Out)"
    $page = [IO.File]::ReadAllText("$c\one.html")
    Check 'report: the page does not say that looks are in the activity log' ($page -match 'except the ones that only looked|보기만 한 명령' -and $page -notmatch 'not counted') ''
    $r = AP compare clia clib --reg 'HKLM\SYSTEM\CurrentControlSet\Control'
    Check 'compare: a registry tree that was not read whole is said in the first line' (($r.Out -split "`n")[0] -match 'INCOMPLETE.*clia: .*clib: ') ($r.Out -split "`n")[0]

    $round = cWrite 'round.txt' 'exec Write-Output 1'
    $r = AP run $round --no-evidence --on 'clia,clib' --repeat 2 --watch ApVerifyNone
    # Two PCs that took exactly as long give the same text, which is printed once for both.
    Check 'run --on --repeat --watch: a PC that passed has its rounds'' times and its watch report, too' ($r.Code -eq 0 -and $r.Out -match '(?s)(\[clia\]\na round took .*watching ApVerifyNone.*\[clib\]|\[clia, clib\])\na round took .*watching ApVerifyNone') $r.Out
    [void](AP -t clib watch start ApVerifyMine); $r = AP -t clib run $round --no-evidence --repeat 2 --watch ApVerifyNone; $r2 = AP -t clib watch; $r3 = AP -t clib watch start ApVerifyOther; [void](AP -t clib watch stop)
    Check 'run --watch does not end a watch that is running: it says so and runs nothing; watch start says that it ends one' ($r.Code -ne 0 -and $r.Out -match 'running already \(of ApVerifyMine.*Nothing was run' -and $r2.Code -eq 0 -and $r2.Out -match 'watching ApVerifyMine' -and $r3.Out -match 'of ApVerifyMine.* has ended') "$($r.Out)`n$($r2.Out)`n$($r3.Out)"

    # Two PCs with another build of the same file each: stand-ins, as this PC has one build only.
    if (-not ('ApVerify.SharedPc' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'standin.cs') -ReferencedAssemblies System.Core, System.Web.Extensions }
    $stand = foreach ($n in 'a', 'b') {
        $pc = New-Object ApVerify.SharedPc ([int]$env:AGENTPROBE_PORT), "PC-$n", "idcli$n"; $pc.Info['ver'] = ((AP version).Out -split '\s+' -match '^\d+\.\d+\.\d+')[0]
        $pc.Does['stacks'] = "out MyApp.exe (4711), 1 threads.`nout    plugin+0x21000`nout #module|plugin|plugin-$n.dll|69A78AA3|19D000"; $pc.Connect(); $pc
        Wait-Until { (AP list).Out -match "(?m)^PC-$n\s.*\sidle\s" }
    }
    $r = AP -t 'PC-a,PC-b' stacks 4711 --symbols "$c\src"; foreach ($pc in $stand) { $pc.Drop() }
    Check 'stacks --symbols of several PCs: each PC''s frames are named by the modules of that PC' ($r.Out -match '(?s): PC-a\n.*symbols: plugin-a\.dll: [^;\n]*\n== 1 target \(exit 0\): PC-b\n.*symbols: plugin-b\.dll: [^;\n]*$') $r.Out

    # history as steps, and the text of a page cut in the middle of an emoji.
    $smile = [char]::ConvertFromUtf32(0x1F600)
    [void](AP -t clib exec "'it is'.Length"); [void](AP -t clib exec "'a' + `"b`"  "); $r = AP -t clib history --as-steps
    Check 'history --as-steps: a command that begins with a quote is written so that it is read back' ($r.Out -match "(?m)^exec '''it is''\.Length'$" -and $r.Out -match "(?m)^exec '''a'' \+ `"b`".*'$") $r.Out
    $file = cWrite 'as-steps.txt' $r.Out; $r = AP -t clib run $file --no-evidence
    Check 'history --as-steps runs again as it is' ($r.Code -eq 0) $r.Out
    [void](0..1 | ForEach-Object { AP -t clib exec ('#' + ('x' * (103 - $_)) + ($smile * 3)) }); $r = AP -t clib history --last 3
    Check 'a text that is cut is not cut through an emoji' ($r.Out -match 'xxx' -and $r.Out.IndexOf([char]0xFFFD) -lt 0) $r.Out

    $r = AP -t clib hangs on ApVerifyNothing --full; [void](AP -t clib hangs off)
    Check 'hangs on X --full: a full dump, not a small one' ($r.Code -eq 0 -and $r.Out -match 'a full dump') $r.Out
    $r = AP -t clib stacks $cHelpers[0].Id --native --symbols "$c\src"
    Check 'stacks --symbols: how deep it looked is said when a PDB is not found, and that .NET methods have no lines' ($r.Code -eq 0 -and $r.Out -match '(?m)^symbols: ' -and ($r.Out -notmatch 'not found under' -or $r.Out -match 'searched 8 levels down') -and ($r.Out -notmatch "frames without '!' are .NET" -or $r.Out -match 'the \.NET methods have their names from the runtime')) (($r.Out -split "`n") -match '^symbols|\.NET')

    # A kept PDB of Microsoft's that is broken is fetched again. Nothing leaves this PC here: the proxy is not there.
    $proxy = $env:HTTPS_PROXY; $env:HTTPS_PROXY = 'http://127.0.0.1:9'
    try {
        $r = AP -t local stacks $cHelpers[1].Id --native --ms-symbols --top 2; $kept = @(Get-ChildItem "$env:LOCALAPPDATA\agentprobe-fixcli\symbols" -Recurse -Directory | Where-Object { $_.Parent.Name -like '*.pdb' })
        $kept | ForEach-Object { [IO.File]::WriteAllText("$($_.FullName)\$($_.Parent.Name)", "Microsoft C/C++ MSF 7.00`r`n") }
        $r2 = AP -t local stacks $cHelpers[1].Id --native --ms-symbols --top 2
    } finally { $env:HTTPS_PROXY = $proxy }
    Check 'stacks --ms-symbols: a kept PDB that was cut short is fetched again' ($kept.Count -gt 0 -and $r.Out -match 'could not be fetched' -and $r2.Out -match 'could not be fetched') "$($kept.Count) kept`n$(($r2.Out -split "`n") -match '^ms-symbols')"

    # The dashboard's console reads a line as a step does.
    $link = if ((AP home).Out -match 'http://127\.0\.0\.1:\d+/\?k=[0-9A-F]{16,}') { $Matches[0] } else { '' }
    $page = Invoke-RestMethod ($link -replace '/\?', '/api/targets?') -TimeoutSec 30; $id = @(@($page) + @($page.targets) | Where-Object { $_.name -eq 'clia' })[0].id
    function cConsole([string]$line) { try { $a = Invoke-WebRequest (($link -replace '/\?', '/api/run?') + "&id=$id") -Method Post -Body ([Text.Encoding]::UTF8.GetBytes($line)) -UseBasicParsing -TimeoutSec 60; [Text.Encoding]::UTF8.GetString($a.RawContentStream.ToArray()) } catch { "$($_.ErrorDetails.Message)" } }
    $r = cConsole "exec --quiet-ok --shell cmd 'echo %OS%'"; $r2 = cConsole "exec 'Write-Output one; Write-Output two'"; $r3 = cConsole 'exec --reattach abc Write-Output x'
    Check 'the dashboard console: --quiet-ok does not swallow the next option, and a command in quotes is run, not printed' ($r.Trim() -eq 'Windows_NT' -and $r2.Trim() -match '^one\r?\ntwo$' -and $r3 -match 'Nothing was run') "$r`n$r2`n$r3"

    # The one who called `run --on` is gone: so are the runs, before their next step.
    $long = cWrite 'long.txt' "exec Set-Content `"`$env:TEMP\started.txt`" 1`nexec while (-not (Test-Path `"`$env:TEMP\go.txt`")) { Start-Sleep -Milliseconds 100 }`nexec Set-Content `"`$env:TEMP\went-on.txt`" 1"
    $p = Start-Process $Exe -ArgumentList 'run', (Quote $long), '--no-evidence', '--on', 'clia,clib' -WindowStyle Hidden -PassThru; $cHelpers += $p
    Wait-Until { (Test-Path "$c\temp-clia\started.txt") -and (Test-Path "$c\temp-clib\started.txt") }
    $runs = { @(Get-CimInstance Win32_Process -Filter "Name='$([IO.Path]::GetFileName($Exe))'" | Where-Object { $_.ParentProcessId -eq $p.Id }).Count }
    $before = & $runs; $p.Kill(); Wait-Until { (& $runs) -eq 0 } 10; $left = & $runs
    1..2 | ForEach-Object { Set-Content "$c\temp-cli$('ab'[$_ - 1])\go.txt" 1 }
    Check 'run --on: its runs end with it' ($before -eq 2 -and $left -eq 0) "$before before, $left after"

    # More runs than the target keeps: the report and the steps say what is missing.
    $many = cWrite 'many.txt' ("ls `"$c\src`"`n" * 310)
    $r0 = AP -t clia run $many --no-evidence; $r = AP -t clia report -o "$c\many.html"; $r2 = AP -t clia history --as-steps
    Check 'report and history --as-steps say which commands are not kept any more' ($r0.Code -eq 0 -and $r.Out -match 'NOT the whole session: #1 to #\d+ are not in it' -and [IO.File]::ReadAllText("$c\many.html") -match '#1 to #\d+ are not in this report|#1~#\d+' -and $r2.Out -match '(?m)^# .*runs #1 to #\d+, which are not kept') "$($r0.Code) $($r.Out)`n$(($r2.Out -split "`n")[0])"
    $r = AP stop --If-Idle; $l = (AP list).Out
    Check 'stop --If-Idle is --if-idle: it does not stop while PCs are connected' ($l -match '(?m)^clia\s.*\sidle\s') "$($r.Out)`n$l"
}
finally {
    Pop-Location
    foreach ($t in 'clia', 'clib') { if ($cHelpers) { [void](AP -t $t end) } }
    foreach ($p in $cHelpers) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    [void](AP stop)
    foreach ($s in 'fix-cli', 'fix-cli-b', 'fix-cli-c') { Remove-Item "$env:LOCALAPPDATA\agentprobe-$($s -replace '-')" -Recurse -Force -ErrorAction SilentlyContinue }
    $env:AGENTPROBE_INSTANCE = $cInstance; $env:AGENTPROBE_PORT = $cPort; $env:AGENTPROBE_TARGET = $cTarget; $env:AGENTPROBE_NO_UPDATE_CHECK = $cCheck
}
