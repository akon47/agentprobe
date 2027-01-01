<#
.SYNOPSIS
  Checks that agentprobe tells the truth: runs its tools on this PC and compares what they report with what
  Windows itself reports, and exercises behaviour that has a right answer (exit codes, file slicing, leak verdicts,
  UI automation, transfers).

.DESCRIPTION
  Uses `-t local` for most checks, so no second PC is needed. With -Session it also starts a daemon and a local
  target and tests the real remote path (exec, push/pull, history).
  A small test window and a short-lived helper process appear while it runs.

  Exit code = number of failed checks.

.EXAMPLE
  .\tests\verify.ps1 -Exe .\publish\agentprobe.exe -Session
#>
param(
    [string]$Exe = (Join-Path $PSScriptRoot '..\publish\agentprobe.exe'),
    [switch]$Session,
    # Skip the checks that send real mouse and keyboard input (use this on a PC someone is working on).
    [switch]$SkipInput,
    # Run only the check files of tests\checks whose name matches (a wildcard, for example "files" or "*"), not the rest.
    [string]$Only
)

$ErrorActionPreference = 'Stop'
$Exe = (Resolve-Path $Exe).Path
$began = Get-Date
# Two runs at once would share the instance and the ports below, and each would end what the other has started.
$suiteLock = $null
if (-not $Only) {
    $alone = $false; $suiteLock = [Threading.Mutex]::new($false, 'Local\agentprobe-verify-suite', [ref]$alone)
    if (-not $alone) { $suiteLock.Dispose(); Write-Host 'The test suite is running on this PC already (in another window). Nothing was checked.' -ForegroundColor Red; exit 1 }
}
# What is changed for the shell the suite was called from, put back at the end.
$environmentBefore = [Environment]::GetEnvironmentVariables(); $encodingBefore = [Console]::OutputEncoding
# A separate agentprobe instance (own background process, state folder and port) for everything below, so the suite
# never stops or talks to an agentprobe someone is working with on this PC.
$env:AGENTPROBE_INSTANCE = 'verify'
$env:AGENTPROBE_PORT = '48652'
Remove-Item Env:AGENTPROBE_TARGET, Env:AGENTPROBE_LANG, Env:AGENTPROBE_PERSON, Env:AGENTPROBE_SYMBOLS -ErrorAction SilentlyContinue   # the caller's own would change the answers
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false   # agentprobe writes UTF-8; decode it as such on any code page
$work = Join-Path $env:TEMP ("agentprobe-verify-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $work | Out-Null
Push-Location $work   # agentprobe -t local writes into the current folder (dump --keep-remote): never the caller's
# The long form of the folder's path: %TEMP% can be a short (8.3) name, which Windows Firewall does not accept for a
# program and which would not match the long path agentprobe reports.
Add-Type -Namespace ApVerify -Name Paths -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern uint GetLongPathName(string path, System.Text.StringBuilder longPath, uint size);'
$longWork = New-Object System.Text.StringBuilder 1024
if ([ApVerify.Paths]::GetLongPathName($work, $longWork, 1024) -gt 0) { $work = $longWork.ToString() }
$script:pass = 0; $script:fail = 0; $script:failed = @()
$script:extra = @()   # helper processes of the newer checks, stopped at the end whatever happens

# Helpers are waited for by what they did, never for a fixed time: a busy CI machine took 5 seconds for what takes one.
# How long the suite waits for something it has started itself (a helper window, a file a helper writes, a target that
# connects): a minute or more everywhere. A wait ends as soon as the thing is there, so the time costs nothing when all
# goes well, and a fresh machine that compiles a helper for the first time has taken over 20 s to show its window.
function Wait-Until([scriptblock]$condition, [int]$seconds = 60) {
    for ($i = 0; $i -lt $seconds * 5; $i++) { if (& $condition) { return }; Start-Sleep -Milliseconds 200 }
}
# A started PowerShell has started when it has used the processor and stops using it.
function Wait-Settled([int]$id) {
    $script:cpu = -1
    Wait-Until { Start-Sleep -Milliseconds 600; $now = (Get-Process -Id $id -ErrorAction SilentlyContinue).TotalProcessorTime.TotalMilliseconds; $same = $now -gt 50 -and $now - $script:cpu -lt 5; $script:cpu = $now; $same }
}

# Waits until the test window has written what it got (input arrived), then a moment more. Not a fixed time: a CI
# machine sometimes stands still for seconds, and Windows then delivers injected touches late and all at once (6 s
# after they were sent, seen on one of 22 machines). A second touch sent meanwhile would be merged with the first.
function Wait-Arrived([string]$file, [string]$text = '') {
    1..600 | ForEach-Object { if (-not (Test-Path $file) -or ($text -and (Get-Content $file -Raw -ErrorAction SilentlyContinue) -ne $text)) { Start-Sleep -Milliseconds 100 } }
    Start-Sleep -Milliseconds 300
}

# Starts a console program minimized WITHOUT giving it the focus. Start-Process -WindowStyle Minimized activates the
# window it minimizes: on a PC someone is typing on, their next space bar went into agentprobe's window and paused it.
Add-Type -Namespace ApVerify -Name Quiet -MemberDefinition @'
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct SI { public int cb; public string r1, desktop, title; public int x, y, w, h, cx, cy, fill, flags; public short show, r2; public IntPtr r3, i, o, e; }
[StructLayout(LayoutKind.Sequential)] struct PI { public IntPtr process, thread; public int pid, tid; }
[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool CreateProcessW(string app, System.Text.StringBuilder line, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string dir, ref SI si, out PI pi);
public static int Start(string line, string dir) {
  var si = new SI(); si.cb = Marshal.SizeOf(typeof(SI)); si.flags = 1; si.show = 7; PI pi; // STARTF_USESHOWWINDOW, SW_SHOWMINNOACTIVE
  if (!CreateProcessW(null, new System.Text.StringBuilder(line), IntPtr.Zero, IntPtr.Zero, false, 0x10, IntPtr.Zero, dir, ref si, out pi)) throw new System.ComponentModel.Win32Exception(); // CREATE_NEW_CONSOLE
  return pi.pid;
}
'@
function Start-Minimized([string]$exe, [string[]]$arguments) {
    $p = Get-Process -Id ([ApVerify.Quiet]::Start((@($exe) + $arguments | ForEach-Object { Quote $_ }) -join ' ', (Get-Location).Path))
    [void]$p.Handle   # opened now, so that its exit can be read later
    return $p
}

$script:lastRuns = @()
function Check([string]$name, [bool]$ok, [string]$detail = '') {
    if ($ok) { $script:pass++; Write-Host "  ok    $name" -ForegroundColor DarkGreen }
    else {
        $script:fail++; $script:failed += $name; Write-Host "  FAIL  $name  $detail" -ForegroundColor Red
        # What the last commands were and said, whatever the check passed on: a failure that happens once on another
        # machine has to be explained from this output alone.
        Write-Host "    at $(Get-Date -Format HH:mm:ss.fff); the last commands:" -ForegroundColor Red
        foreach ($l in $script:lastRuns) { Write-Host ("    > $($l.Line)  [exit $($l.Code), $($l.Ms) ms, ended $($l.At)]`n      " + (($l.Out -split "`n" | Select-Object -First 8) -join "`n      ")) -ForegroundColor DarkRed }
    }
}

# Quotes one argument the way Windows programs parse their command line (PowerShell 5.1 does not do this reliably).
function Quote([string]$a) {
    if ($a.Length -gt 0 -and $a -notmatch '[\s"]') { return $a }
    $s = $a -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1'
    return '"' + $s + '"'
}

# Runs agentprobe and returns @{ Out = text; Code = exit code }. Output is read as UTF-8; stderr follows stdout.
function AP {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = ($args | ForEach-Object { Quote "$_" }) -join ' '
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.WorkingDirectory = (Get-Location).Path   # .NET starts processes in the process's folder, which Push-Location does not change
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8; $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
    $took = [System.Diagnostics.Stopwatch]::StartNew()
    $p = [System.Diagnostics.Process]::Start($psi)
    $err = $p.StandardError.ReadToEndAsync()
    $out = $p.StandardOutput.ReadToEnd()
    $p.WaitForExit()
    $result = @{ Out = ($out + $err.Result).Replace("`r`n", "`n").TrimEnd("`n"); Code = $p.ExitCode }
    $script:lastRuns = @($script:lastRuns | Select-Object -Last 2) + @{ Line = $psi.Arguments; Out = $result.Out; Code = $result.Code; Ms = $took.ElapsedMilliseconds; At = (Get-Date -Format HH:mm:ss.fff) }
    return $result
}

# AP with stdout and stderr kept apart: @{ Out; Err; Code }.
function APSplit {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = ($args | ForEach-Object { Quote "$_" }) -join ' '
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.WorkingDirectory = (Get-Location).Path
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8; $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
    $p = [System.Diagnostics.Process]::Start($psi)
    $err = $p.StandardError.ReadToEndAsync()
    $out = $p.StandardOutput.ReadToEnd()
    $p.WaitForExit()
    return @{ Out = $out.Replace("`r`n", "`n").TrimEnd("`n"); Err = $err.Result.Replace("`r`n", "`n").TrimEnd("`n"); Code = $p.ExitCode }
}

# AP with text piped into its stdin (as UTF-8 bytes): APIn <text> <arguments...>. No declared parameters: a
# declared one would take any argument that starts like its name (-t).
function APIn {
    $text = [string]$args[0]
    $rest = @($args | Select-Object -Skip 1)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.Arguments = ($rest | ForEach-Object { Quote "$_" }) -join ' '
    $psi.WorkingDirectory = (Get-Location).Path
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8; $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
    $p = [System.Diagnostics.Process]::Start($psi)
    $bytes = (New-Object System.Text.UTF8Encoding $false).GetBytes($text)
    $p.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length); $p.StandardInput.Close()
    $err = $p.StandardError.ReadToEndAsync()
    $out = $p.StandardOutput.ReadToEnd()
    $p.WaitForExit()
    return @{ Out = ($out + $err.Result).Replace("`r`n", "`n").TrimEnd("`n"); Code = $p.ExitCode }
}

# AP with a command line written out as it is (to give it what Windows PowerShell 5.1 gives a program).
function APRaw([string]$arguments) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe; $psi.Arguments = $arguments
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.WorkingDirectory = (Get-Location).Path
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8; $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
    $p = [System.Diagnostics.Process]::Start($psi)
    $err = $p.StandardError.ReadToEndAsync()
    $out = $p.StandardOutput.ReadToEnd()
    $p.WaitForExit()
    return @{ Out = ($out + $err.Result).Replace("`r`n", "`n").TrimEnd("`n"); Code = $p.ExitCode }
}

function Near([double]$a, [double]$b, [double]$relative, [double]$absolute) { [Math]::Abs($a - $b) -le [Math]::Max($absolute, [Math]::Abs($b) * $relative) }

# Ends the suite's own shares (they trust the key of its own instance, which nobody else uses), their sessions first so
# that what those changed is put back, then its background process with the session of -t local. Nothing here waits for ever.
function Stop-Suite {
    $env:AGENTPROBE_INSTANCE = 'verify'; $env:AGENTPROBE_PORT = '48652'
    Remove-Item Env:AGENTPROBE_TARGET, Env:AGENTPROBE_LANG, Env:AGENTPROBE_PERSON -ErrorAction SilentlyContinue
    $ask = {
        param([string]$arguments)
        $psi = New-Object System.Diagnostics.ProcessStartInfo $Exe, $arguments
        $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
        $p = [System.Diagnostics.Process]::Start($psi); $out = $p.StandardOutput.ReadToEndAsync(); [void]$p.StandardError.ReadToEndAsync()
        if ($p.WaitForExit(40000)) { $out.Result } else { $p.Kill(); '' }
    }
    $key = [regex]::Match((& $ask 'home'), '\b[0-9A-F]{4}(-[0-9A-F]{4}){3}\b').Value
    $shares = @(if ($key) { Get-CimInstance Win32_Process -Filter "Name='$(Split-Path $Exe -Leaf)'" | Where-Object { $_.CommandLine -match "\sshare --trust $key --name (\S+)" } })
    foreach ($s in $shares) {
        if ($s.CommandLine -match '--name (\S+)') { [void](& $ask "-t $($Matches[1]) end") }
        Wait-Until { -not (Get-Process -Id $s.ProcessId -ErrorAction SilentlyContinue) } 5
        Stop-Process -Id $s.ProcessId -Force -ErrorAction SilentlyContinue
    }
    [void](& $ask 'stop')
}

# Ends every process the suite has started and that still runs, whether a check keeps its name or not: what descends from
# this shell since the suite began, and what runs from its work folder or was told of it.
function Stop-Helpers {
    $all = @(Get-CimInstance Win32_Process); $mine = @{ $PID = $began }
    do {
        $more = @($all | Where-Object { -not $mine.ContainsKey([int]$_.ProcessId) -and $mine.ContainsKey([int]$_.ParentProcessId) -and $_.CreationDate -ge $mine[[int]$_.ParentProcessId] })
        foreach ($p in $more) { $mine[[int]$p.ProcessId] = $p.CreationDate }
    } while ($more)
    foreach ($p in $all) { if ("$($p.ExecutablePath) $($p.CommandLine)".IndexOf($work, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $mine[[int]$p.ProcessId] = $p.CreationDate } }
    $mine.Remove($PID)
    foreach ($id in $mine.Keys) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
}

Write-Host "agentprobe $((AP version).Out) - $Exe"
Write-Host "work folder: $work`n"

function Write-Summary {
    Write-Host ""
    Write-Host "$script:pass passed, $script:fail failed" -ForegroundColor $(if ($script:fail) { 'Red' } else { 'Green' })
    if ($script:fail) { $script:failed | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red; if ($env:GITHUB_ACTIONS) { Write-Host "::error title=verify.ps1::$_" } } }
}

try {
    if ($Only) {
        Get-ChildItem (Join-Path $PSScriptRoot 'checks') -Filter "$Only.ps1" | ForEach-Object { Write-Host "`nchecks: $($_.BaseName)"; . $_.FullName }
        Write-Summary
        exit $script:fail   # the finally below still runs
    }
    # A run whose window was closed could not end what it had started, and this run would meet its targets.
    if (Get-NetTCPConnection -LocalPort ([int]$env:AGENTPROBE_PORT) -State Listen -ErrorAction SilentlyContinue) { Stop-Suite }
    # ------------------------------------------------------------------ numbers vs Windows
    Write-Host "process numbers (compared with Get-Process / CIM)"
    $helper = Start-Process powershell -ArgumentList '-NoProfile', '-Command', 'Start-Sleep 7200' -WindowStyle Hidden -PassThru   # longer than the suite can take: checks at its very end use it
    Wait-Settled $helper.Id
    $gp = Get-Process -Id $helper.Id
    $r = AP -t local ps $helper.Id
    $line = ($r.Out -split "`n" | Where-Object { $_ -match "^\s*$($helper.Id)\s" } | Select-Object -First 1)
    Check 'ps finds the process by pid' ($null -ne $line) $r.Out
    if ($line) {
        $c = $line.Trim() -split '\s+'
        $gp.Refresh()
        Check 'ps parent pid' ([int]$c[1] -eq $PID) "got $($c[1]), expected $PID"
        Check 'ps image name' ($c[2] -eq 'powershell.exe') $c[2]
        Check 'ps private bytes (MB)' (Near ([double]$c[3]) ($gp.PrivateMemorySize64 / 1MB) 0.15 8) "got $($c[3]), Windows $([int]($gp.PrivateMemorySize64 / 1MB))"
        Check 'ps working set (MB)' (Near ([double]$c[4]) ($gp.WorkingSet64 / 1MB) 0.25 12) "got $($c[4]), Windows $([int]($gp.WorkingSet64 / 1MB))"
        Check 'ps handle count' (Near ([double]$c[5]) $gp.HandleCount 0.15 30) "got $($c[5]), Windows $($gp.HandleCount)"
        Check 'ps thread count' (Near ([double]$c[6]) $gp.Threads.Count 0.3 4) "got $($c[6]), Windows $($gp.Threads.Count)"
    }

    $r = AP -t local proc $helper.Id
    Check 'proc shows the command line' ($r.Out -match 'Start-Sleep 7200') $r.Out
    Check 'proc shows the image path' ($r.Out -match [regex]::Escape($gp.Path)) $r.Out
    Check 'proc reports x64' ($r.Out -match "\(pid $($helper.Id)\)\s+x64") $r.Out

    $r = AP -t local handles $helper.Id
    if ($r.Out -match 'pid \d+: (\d+) handles') { $gp.Refresh(); Check 'handles total' (Near ([double]$Matches[1]) $gp.HandleCount 0.15 30) "got $($Matches[1]), Windows $($gp.HandleCount)" } else { Check 'handles total' $false $r.Out }
    Check 'handles lists object types' ($r.Out -match '(?m)^(Event|File|Key|Thread)\s+\d+') $r.Out

    $r = AP -t local modules $helper.Id --all
    if ($r.Out -match '(\d+) modules loaded') { Check 'modules count' (Near ([double]$Matches[1]) $gp.Modules.Count 0.1 3) "got $($Matches[1]), Windows $($gp.Modules.Count)" } else { Check 'modules count' $false $r.Out }
    Check 'modules lists ntdll with its path' ($r.Out -match 'ntdll\.dll\s+\S+\s+\S+\s+C:\\Windows\\System32\\ntdll\.dll') ''

    # modules --diff: what two processes do not have in common. One of them is given a DLL from a folder that is
    # neither its own, Windows' nor .NET's, as another product's overlay or hook would be: the diff names it, and
    # triage of that process does.
    $foreignDir = Join-Path $work 'foreign'; New-Item -ItemType Directory $foreignDir -Force | Out-Null
    $foreignDll = Join-Path $foreignDir 'apverify-foreign.dll'; Copy-Item "$env:WINDIR\System32\version.dll" $foreignDll
    $foreignScript = Join-Path $work 'foreign.ps1'
    @'
param([string]$Dll)
Add-Type -Namespace ApVerify -Name Loader -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern IntPtr LoadLibraryW(string path);'
if ([ApVerify.Loader]::LoadLibraryW($Dll) -eq [IntPtr]::Zero) { exit 3 }
Start-Sleep 7200
'@ | Set-Content $foreignScript -Encoding UTF8
    $foreign = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Quote $foreignScript), '-Dll', (Quote $foreignDll) -WindowStyle Hidden -PassThru
    $hasIt = { @((Get-Process -Id $foreign.Id -ErrorAction SilentlyContinue).Modules | Where-Object { $_.ModuleName -eq 'apverify-foreign.dll' }).Count -gt 0 }
    Wait-Until { Start-Sleep -Milliseconds 500; $foreign.HasExited -or (& $hasIt) } 30
    if (& $hasIt) {
        $r = AP -t local modules $helper.Id --diff $foreign.Id
        $theirs = @((Get-Process -Id $helper.Id).Modules | ForEach-Object { $_.FileName.ToLower() } | Sort-Object -Unique)
        $mine = @((Get-Process -Id $foreign.Id).Modules | ForEach-Object { $_.FileName.ToLower() } | Sort-Object -Unique)
        $common = @($theirs | Where-Object { $mine -contains $_ }).Count
        if ($r.Out -match "\(pid $($helper.Id)\) has (\d+) modules, .*\(pid $($foreign.Id)\) has (\d+); (\d+) are the same files in both") {
            Check 'modules --diff: the number of files both have matches Windows' (Near ([double]$Matches[3]) $common 0.1 3) "got $($Matches[3]), Windows $common"
        } else { Check 'modules --diff: the number of files both have matches Windows' $false $r.Out }
        $second = ($r.Out -split "only in pid $($foreign.Id)")[1]
        Check 'modules --diff: a DLL only one process has is listed under that process, with its path' ($r.Code -eq 0 -and $second -match "apverify-foreign\.dll\s+\S+\s+$([regex]::Escape($foreignDll))" -and ($r.Out -split "only in pid $($foreign.Id)")[0] -notmatch 'apverify-foreign') $r.Out
        $r = AP -t local modules $helper.Id --diff $foreign.Id --grep 'apverify-'
        Check 'modules --diff --grep: only what matches' ($r.Out -match 'apverify-foreign\.dll' -and @($r.Out -split "`n" | Where-Object { $_ -match '\.dll\s' }).Count -eq 1) $r.Out
        $r = AP -t local triage $foreign.Id
        Check 'triage <app>: a DLL from outside the app''s folder, Windows and .NET is named' ($r.Out -match "(?m)^foreign\s+\d+ DLLs? in $($foreign.Id) from outside .*$([regex]::Escape($foreignDir)): apverify-foreign\.dll" -and $r.Out -notmatch '(?m)^foreign\s.*Windows Defender\\') $r.Out
        $r = AP -t local triage $helper.Id
        Check 'triage <app>: no such line for a process that has only its own and Windows'' DLLs' ($r.Out -notmatch '(?m)^foreign\s.*apverify') $r.Out
    } else { Check 'modules --diff: the helper loaded its DLL' $false "exit $($foreign.ExitCode)" }
    $r = AP -t local modules $helper.Id --diff $helper.Id
    Check 'modules --diff: the same process twice is refused' ($r.Code -eq 2 -and $r.Out -match 'names the same process') $r.Out
    $r = AP -t local modules $helper.Id --diff 'apverify-no-such-process'
    Check 'modules --diff: a process that is not there is said, nothing compared' ($r.Code -ne 0 -and $r.Out -notmatch 'are the same files|Exception') $r.Out
    Stop-Process -Id $foreign.Id -Force -ErrorAction SilentlyContinue

    $r = AP -t local threads $helper.Id --interval 500ms
    Check 'threads runs and names a start module' ($r.Code -eq 0 -and $r.Out -match '\.dll\+0x|\.exe\+0x') $r.Out

    # A thread that was given a name, in a process whose start time is known.
    $namedScript = Join-Path $work 'named.ps1'
    @'
Add-Type -Namespace ApVerify -Name Thr -MemberDefinition '[DllImport("kernel32.dll")] public static extern IntPtr GetCurrentThread(); [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern int SetThreadDescription(IntPtr thread, string description);'
[void][ApVerify.Thr]::SetThreadDescription([ApVerify.Thr]::GetCurrentThread(), 'ApVerify Named Thread')
Set-Content '__WORK__\thread-named.txt' 1
Start-Sleep 7200
'@.Replace('__WORK__', $work) | Set-Content $namedScript -Encoding UTF8
    $named = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$namedScript`"" -WindowStyle Hidden -PassThru
    Wait-Until { Test-Path "$work\thread-named.txt" }
    $r = AP -t local threads $named.Id --grep 'ApVerify Named' --interval 300ms
    $row = ($r.Out -split "`n" | Where-Object { $_ -match 'ApVerify Named Thread' } | Select-Object -First 1)
    Check 'threads --grep finds the thread by its name, and only that one' ($r.Code -eq 0 -and $r.Out -match '(?m)^1 of \d+ threads match' -and $row) $r.Out
    if ("$row" -match '^\s*(\d+)\s.*\s(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)\s') {
        $shown = Get-Date -Month $Matches[2] -Day $Matches[3] -Hour $Matches[4] -Minute $Matches[5] -Second $Matches[6]
        $thread = (Get-Process -Id $named.Id).Threads | Where-Object Id -eq ([int]$Matches[1])
        Check 'threads: CREATED is when Windows says that thread started' ($thread -and [Math]::Abs(($shown - $thread.StartTime).TotalSeconds) -le 2) "row: $row / Windows: thread $($thread.Id) $($thread.StartTime)"
    } else { Check 'threads: CREATED column' $false $r.Out }
    $r = AP -t local threads $named.Id --by-name --interval 300ms
    Check 'threads --by-name counts the threads per name' ($r.Out -match '(?m)^\s*1\s+\S+\s+\d\d-\d\d \d\d:\d\d:\d\d\s+ApVerify Named Thread\s*$' -and $r.Out -match '\(no name\)') $r.Out
    $r = AP -t local threads $named.Id --by-name --grep 'no name' --interval 300ms
    Check 'threads --by-name --grep does not take the placeholder "(no name)" for a name' ($r.Out -notmatch '\(no name\)' -and $r.Out -match 'no thread name matches') $r.Out
    $r = AP -t local threads $named.Id --grep 'NoSuchThreadNameZz' --interval 300ms
    Check 'threads --grep with no match says how many threads were looked at' ($r.Out -match '(?m)^0 of \d+ threads match') $r.Out
    Stop-Process -Id $named.Id -Force

    $r = AP -t local stacks $helper.Id --top 3
    Check 'stacks walks the threads' ($r.Code -eq 0 -and $r.Out -match 'ntdll') $r.Out

    # ------------------------------------------------------------------ who waits for whom (stacks)
    Write-Host "`nwait chains, .NET frames and locks (a helper that deadlocks on purpose)"
    $deadScript = Join-Path $work 'deadlock.ps1'
    @'
Add-Type -TypeDefinition @"
using System; using System.Threading; using System.Runtime.InteropServices;
public static class ApDeadlock {
  public class CacheLock {} public class DbLock {}
  static readonly object a = new CacheLock(), b = new DbLock();
  public static void Managed() {
    new Thread(() => { lock (a) { Thread.Sleep(300); lock (b) { } } }) { IsBackground = true }.Start();
    new Thread(() => { lock (b) { Thread.Sleep(300); lock (a) { } } }) { IsBackground = true }.Start();
  }
  [DllImport("kernel32.dll")] static extern void InitializeCriticalSection(IntPtr cs);
  [DllImport("kernel32.dll")] static extern bool InitializeCriticalSectionEx(IntPtr cs, uint spin, uint flags);
  [DllImport("kernel32.dll")] static extern void EnterCriticalSection(IntPtr cs);
  // noDebugInfo: CRITICAL_SECTION_NO_DEBUG_INFO, which Windows' wait chains never see (and on build 26100 they see no
  // critical section at all): agentprobe has to read the critical section itself.
  public static void Native(bool noDebugInfo) {
    IntPtr c1 = Marshal.AllocHGlobal(64), c2 = Marshal.AllocHGlobal(64);
    if (noDebugInfo) { InitializeCriticalSectionEx(c1, 0, 0x01000000); InitializeCriticalSectionEx(c2, 0, 0x01000000); }
    else { InitializeCriticalSection(c1); InitializeCriticalSection(c2); }
    new Thread(() => { EnterCriticalSection(c1); Thread.Sleep(300); EnterCriticalSection(c2); }) { IsBackground = true }.Start();
    new Thread(() => { EnterCriticalSection(c2); Thread.Sleep(300); EnterCriticalSection(c1); }) { IsBackground = true }.Start();
  }
}
"@
[ApDeadlock]::Managed(); [ApDeadlock]::Native($false); [ApDeadlock]::Native($true)
Start-Sleep 2
Set-Content '__WORK__\deadlocked.txt' 1
Start-Sleep 7200
'@.Replace('__WORK__', $work) | Set-Content $deadScript -Encoding UTF8
    $dead = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$deadScript`"" -WindowStyle Hidden -PassThru
    $script:extra += $dead
    Wait-Until { Test-Path "$work\deadlocked.txt" }
    $r = AP -t local stacks $dead.Id
    $tids = @((Get-Process -Id $dead.Id -ErrorAction SilentlyContinue).Threads | ForEach-Object { "$($_.Id)" })
    Check 'the deadlock helper is running (it compiled and started its threads)' ($tids.Count -gt 0) ""
    $monitor = ($r.Out -split "`n" | Where-Object { $_ -match '^! DEADLOCK: .*Monitor\.Enter' } | Select-Object -First 1)
    $cs = @($r.Out -split "`n" | Where-Object { $_ -match '^! DEADLOCK: .*critical section' })
    Check 'stacks: a .NET lock deadlock is found, with both lock types and the holders' ("$monitor" -match 'thread (\d+) waits for lock \(Monitor\.Enter\) on ApDeadlock\+(Cache|Db)Lock held by thread (\d+); thread (\d+) waits for lock \(Monitor\.Enter\) on ApDeadlock\+(Cache|Db)Lock held by thread (\d+)' -and $Matches[2] -ne $Matches[5] -and $Matches[1] -eq $Matches[6] -and $Matches[3] -eq $Matches[4] -and $tids -contains $Matches[1] -and $tids -contains $Matches[3]) $r.Out
    $csOk = $cs.Count -eq 2
    foreach ($line in $cs) { $csOk = $csOk -and $line -match 'thread (\d+) waits for a critical section held by thread (\d+); thread (\d+) waits for a critical section held by thread (\d+)' -and $Matches[1] -eq $Matches[4] -and $Matches[2] -eq $Matches[3] -and $tids -contains $Matches[1] -and $tids -contains $Matches[2] }
    Check 'stacks: both critical-section deadlocks are found, each with two threads of that process' $csOk $r.Out
    Check 'stacks: a critical section Windows'' wait chain cannot see is read itself, and the answer says so' (([regex]::Matches($r.Out, '(?m)^\s+> waits for a critical section held by thread \d+ \(read from the critical section; Windows'' wait chain said nothing\)')).Count -ge 2) $r.Out
    Check 'stacks: .NET frames come from the runtime, and the answer says the process was paused and for how long' ($r.Out -match '\.NET Framework 4[\d.]*: frames without .!. are \.NET methods, read from the runtime while the process was paused for [\d.]+m?s' -and $r.Out -match '(?m)^\s+ApDeadlock\.<Managed>' -and $r.Out -match '(?m)^\s+\[HelperMethodFrame[^\]]*: System\.Threading\.Monitor\.Enter') $r.Out
    Check 'stacks: the process runs on after being read (not left paused)' (@((Get-Process -Id $dead.Id -ErrorAction SilentlyContinue).Threads | Where-Object { $_.WaitReason -eq 'Suspended' }).Count -eq 0) ''
    $r = AP -t local stacks $dead.Id --native
    Check 'stacks --native leaves the runtime alone: no pause, .NET frames shown as JIT code' ($r.Out -match '\.NET frames left out \(--native\)' -and $r.Out -notmatch 'paused for' -and $r.Out -match '\[managed/JIT') $r.Out
    Stop-Process -Id $dead.Id -Force -ErrorAction SilentlyContinue

    # Many threads, each waiting for a critical section of its own, all held by one thread. Windows chains waiters whose
    # addresses have the same hash, and the block of such a neighbour was taken for a critical section the neighbour
    # held: with two waiters that is rare (one CI machine in several), with two hundred it is certain.
    $manyScript = Join-Path $work 'manywaits.ps1'
    @'
param([string]$Out)
Add-Type -TypeDefinition @"
using System; using System.Threading; using System.Runtime.InteropServices;
public static class ApWaits {
  [DllImport("kernel32.dll")] static extern bool InitializeCriticalSectionEx(IntPtr cs, uint spin, uint flags);
  [DllImport("kernel32.dll")] static extern void EnterCriticalSection(IntPtr cs);
  [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
  public static uint Holder;
  public static void Go(int n) {
    var cs = new IntPtr[n]; for (int i = 0; i < n; i++) { cs[i] = Marshal.AllocHGlobal(64); InitializeCriticalSectionEx(cs[i], 0, 0x01000000); }
    var ready = new ManualResetEvent(false);
    new Thread(() => { Holder = GetCurrentThreadId(); foreach (var c in cs) EnterCriticalSection(c); ready.Set(); Thread.Sleep(-1); }) { IsBackground = true }.Start(); ready.WaitOne();
    for (int i = 0; i < n; i++) { int k = i; new Thread(() => EnterCriticalSection(cs[k]), 262144) { IsBackground = true }.Start(); }
  }
}
"@
[ApWaits]::Go(200); Start-Sleep 2; Set-Content $Out ([ApWaits]::Holder); Start-Sleep 7200
'@ | Set-Content $manyScript -Encoding UTF8
    $many = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$manyScript`"", '-Out', "`"$work\holder.txt`"" -WindowStyle Hidden -PassThru; $script:extra += $many
    1..120 | ForEach-Object { if (-not (Test-Path "$work\holder.txt")) { Start-Sleep -Milliseconds 500 } }; Start-Sleep -Milliseconds 300
    $holder = "$(Get-Content "$work\holder.txt" -ErrorAction SilentlyContinue)".Trim()
    $r = AP -t local stacks $many.Id --native --frames 12
    $right = 0; foreach ($m in [regex]::Matches($r.Out, "(?m)^== (\d+) threads? .*\n\s+> waits for a critical section held by thread $holder\b")) { $right += [int]$m.Groups[1].Value }
    Check 'stacks: 200 threads that wait for critical sections of one thread are all said to wait for that thread' ($holder -and $right -eq 200 -and $r.Out -notmatch 'several threads') "holder $holder, $right of 200 right`n$(($r.Out -split "`n" | Where-Object { $_ -match '^\s+> ' } | Group-Object | Sort-Object Count -Descending | Select-Object -First 4 | ForEach-Object { "$($_.Count) x $($_.Name)" }) -join "`n")"
    Stop-Process -Id $many.Id -Force -ErrorAction SilentlyContinue

    # ------------------------------------------------------------------ what a crash dump says
    # The helper writes its dumps at the first chance, on the stack that raised the exception: what Windows Error
    # Reporting keeps of a crash nobody caught. Three of them: a .NET exception with all memory, the same without,
    # and a native exception. Another process writes them, as Windows Error Reporting does: a process that dumps
    # itself stops its other threads first, and waits for ever when one of them holds the loader lock at that moment
    # (it did on a CI machine; with a thread that loads DLLs all the time it does nearly always).
    Write-Host "`nwhat a crash dump says (a helper writes dumps of exceptions it raises)"
    $crashScript = Join-Path $work 'crash.ps1'
    @'
param([string]$Dir, [switch]$Writer)
Add-Type -TypeDefinition @"
using System; using System.IO; using System.Runtime.InteropServices; using System.Diagnostics; using System.Threading;
public static class ApCrash {
  [StructLayout(LayoutKind.Sequential, Pack = 4)] struct INFO { public uint ThreadId; public IntPtr ExceptionPointers; public int ClientPointers; }
  [DllImport("dbghelp.dll")] static extern bool MiniDumpWriteDump(IntPtr process, int pid, IntPtr file, uint type, ref INFO ex, IntPtr user, IntPtr cb);
  [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
  [DllImport("kernel32.dll")] static extern void RaiseException(uint code, uint flags, uint n, IntPtr args);
  [DllImport("kernel32.dll")] static extern IntPtr AddVectoredExceptionHandler(uint first, IntPtr handler);
  [DllImport("kernel32.dll")] static extern uint RemoveVectoredExceptionHandler(IntPtr handle);
  delegate int Handler(IntPtr pointers);
  static string path; static bool full; static bool done;
  public static uint Tid;
  static readonly Handler handler = OnException;
  static int OnException(IntPtr pointers) {
    if (done || GetCurrentThreadId() != Tid) return 0;
    done = true;
    File.WriteAllText(path + ".tmp", Process.GetCurrentProcess().Id + "|" + Tid + "|" + pointers.ToInt64() + "|" + (full ? 2 : 0));
    File.Move(path + ".tmp", path + ".ask");
    for (int i = 0; i < 1200 && !File.Exists(path + ".done"); i++) Thread.Sleep(50);
    return 0;
  }
  public static void Write(string path) { // in the writer process
    while (!File.Exists(path + ".ask")) Thread.Sleep(50);
    var ask = File.ReadAllText(path + ".ask").Split('|');
    using (var target = Process.GetProcessById(int.Parse(ask[0]))) using (var f = File.Create(path)) {
      var e = new INFO { ThreadId = uint.Parse(ask[1]), ExceptionPointers = new IntPtr(long.Parse(ask[2])), ClientPointers = 1 };
      MiniDumpWriteDump(target.Handle, target.Id, f.SafeFileHandle.DangerousGetHandle(), uint.Parse(ask[3]), ref e, IntPtr.Zero, IntPtr.Zero);
    }
    File.WriteAllText(path + ".done", "");
  }
  static void With(string p, bool f, Action a) {
    path = p; full = f; done = false; Tid = GetCurrentThreadId();
    var h = AddVectoredExceptionHandler(1, Marshal.GetFunctionPointerForDelegate(handler));
    try { a(); } catch (Exception) { } finally { RemoveVectoredExceptionHandler(h); }
  }
  static void PlaceOrder(string id) { throw new InvalidOperationException("ApVerify: the order " + id + " has no customer", new ArgumentNullException("customer")); }
  public static void Managed(string p, bool f) { With(p, f, () => PlaceOrder("A-17")); }
  public static void Native(string p) { With(p, false, () => RaiseException(0xC0000094, 0, 0, IntPtr.Zero)); }
}
"@
if ($Writer) { foreach ($name in 'managed-full', 'managed-small', 'native') { [ApCrash]::Write("$Dir\$name.dmp") }; exit }
[ApCrash]::Managed("$Dir\managed-full.dmp", $true)
[ApCrash]::Managed("$Dir\managed-small.dmp", $false)
[ApCrash]::Native("$Dir\native.dmp")
Set-Content "$Dir\crash-tid.txt" ([ApCrash]::Tid)
'@ | Set-Content $crashScript -Encoding UTF8
    $script:extra += Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$crashScript`"", '-Dir', "`"$work`"", '-Writer' -WindowStyle Hidden -PassThru
    $crash = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$crashScript`"", '-Dir', "`"$work`"" -WindowStyle Hidden -PassThru
    $script:extra += $crash
    [void]$crash.WaitForExit(240000)   # it waits up to a minute for each of the three, and has to compile first
    $crashTid = if (Test-Path "$work\crash-tid.txt") { "$(Get-Content "$work\crash-tid.txt" -Raw)".Trim() } else { '' }
    Check 'the crash helper wrote its three dumps' ($crashTid -and (Test-Path "$work\managed-full.dmp") -and (Test-Path "$work\managed-small.dmp") -and (Test-Path "$work\native.dmp")) "thread '$crashTid'; the helper $(if ($crash.HasExited) { "ended with $($crash.ExitCode)" } else { 'still runs' }); files: $((Get-ChildItem $work -File | Where-Object { $_.Name -match '^(managed-full|managed-small|native)\.dmp' } | ForEach-Object { "$($_.Name) $($_.Length)" }) -join ', ')"
    if ($crashTid) {
        $r = AP -t local dump --analyze "$work\managed-full.dmp"
        Check 'dump --analyze: a .NET exception is named with its type, its message and the exception behind it' ($r.Code -eq 0 -and $r.Out.Contains('0xE0434352') -and $r.Out.Contains('System.InvalidOperationException: ApVerify: the order A-17 has no customer') -and $r.Out.Contains('caused by: System.ArgumentNullException')) $r.Out
        Check 'dump --analyze: the thread is the one that raised it' ($r.Out -match "in thread $crashTid\b" -and $r.Out -match "\.NET frames of thread $crashTid\b") $r.Out
        Check 'dump --analyze: the .NET frames of that thread have the method that threw' ($r.Out -match '(?m)^\s+ApCrash\.PlaceOrder\(System\.String\)\s*$') $r.Out
        Check 'dump --analyze: the native frames go on past the one that raised it (into the .NET runtime)' ($r.Out -match '(?m)^\s+KERNELBASE!RaiseException\+0x[0-9A-F]+\s*\n\s+clr[!+]') $r.Out
        # Which file of each DLL on that stack was loaded, and its version: what the dump recorded, compared with the file.
        $kb = (Get-Item "$env:WINDIR\System32\KernelBase.dll").VersionInfo
        $kbVersion = "$($kb.FileMajorPart).$($kb.FileMinorPart).$($kb.FileBuildPart).$($kb.FilePrivatePart)"
        Check 'dump --analyze: the DLLs on the crashed stack with the path and version that was loaded' ($r.Out -match '(?m)^modules on that stack' -and $r.Out -match "(?mi)^\s+KERNELBASE\s+C:\\Windows\\System32\\KERNELBASE\.dll\s+$([regex]::Escape($kbVersion))\b") "KernelBase $kbVersion`n$($r.Out)"
        $r = AP -t local dump --analyze "$work\native.dmp"
        Check 'dump --analyze: a native exception by its code and its name, in the thread that raised it' ($r.Code -eq 0 -and $r.Out -match '0xC0000094 integer divide by zero' -and $r.Out -match "in thread $crashTid\b" -and $r.Out.Contains('KERNELBASE!RaiseException')) $r.Out
        # The same dump with the processor type of a 32-bit program written into it: what is not read is said, and no
        # fuller dump is recommended, which would be read no better.
        $x86dump = [IO.File]::ReadAllBytes("$work\native.dmp"); $dir = [BitConverter]::ToInt32($x86dump, 12)
        for ($k = 0; $k -lt [BitConverter]::ToInt32($x86dump, 8); $k++) { if ([BitConverter]::ToInt32($x86dump, $dir + 12 * $k) -eq 7) { $at = [BitConverter]::ToInt32($x86dump, $dir + 12 * $k + 8); $x86dump[$at] = 0; $x86dump[$at + 1] = 0 } }
        [IO.File]::WriteAllBytes("$work\x86.dmp", $x86dump)
        $r = AP -t local dump --analyze "$work\x86.dmp"
        Check 'dump --analyze: a dump of a 32-bit program: the exception, that its stack is not walked and why, no hint at a full dump' ($r.Code -eq 0 -and $r.Out.Contains('0xC0000094') -and $r.Out -match '(?m)^stack\s+not walked: this is a dump of 32-bit \(x86\) code' -and $r.Out -notmatch 'crashdumps on --full') $r.Out
        $r = AP -t local dump --analyze "$work\managed-small.dmp"
        Check 'dump --analyze: a small dump gives the exception object or says the heap is not in it' ($r.Code -eq 0 -and $r.Out.Contains('0xE0434352') -and ($r.Out.Contains('System.InvalidOperationException') -or $r.Out.Contains('a small dump leaves the heap out'))) $r.Out
        Set-Content "$work\not-a-dump.dmp" 'this is a text file, not a crash dump' -Encoding ASCII
        $r = AP -t local dump --analyze "$work\not-a-dump.dmp"
        Check 'dump --analyze: a file that is no dump is an error that says so' ($r.Code -eq 2 -and $r.Out.Contains('it is not a minidump file')) "$($r.Code) $($r.Out)"
        $whole = [IO.File]::ReadAllBytes("$work\native.dmp"); $cut = New-Object byte[] 3000; [Array]::Copy($whole, $cut, 3000)
        [IO.File]::WriteAllBytes("$work\cut.dmp", $cut)
        $r = AP -t local dump --analyze "$work\cut.dmp"
        Check 'dump --analyze: a dump cut short is an error, not a report of what little is left' ($r.Code -eq 2 -and $r.Out.Contains('cut short')) "$($r.Code) $($r.Out)"
        $r = AP -t local crashes --why "ApVerifyNoSuchApp$crashTid"
        Check 'crashes --why: no dump of that program is said, with how to get one' ($r.Code -eq 2 -and $r.Out -match 'no crash dump of' -and $r.Out.Contains('crashdumps on')) "$($r.Code) $($r.Out)"
        # A dump in the folder where Windows Error Reporting keeps them, under a name no real program has.
        $werFolder = Join-Path $env:LOCALAPPDATA 'CrashDumps'; $werMade = -not (Test-Path $werFolder)
        if ($werMade) { New-Item -ItemType Directory $werFolder | Out-Null }
        $werName = "apverify$([Guid]::NewGuid().ToString('N').Substring(0, 10)).exe.4711.dmp"
        Copy-Item "$work\native.dmp" (Join-Path $werFolder $werName)
        try {
            $r = AP -t local crashes --why $werName.Substring(0, 18)
            Check 'crashes --why <name>: the newest dump of that program is the one analysed' ($r.Code -eq 0 -and $r.Out.Contains($werName) -and $r.Out -match '0xC0000094 integer divide by zero') "$($r.Code) $($r.Out)"
        }
        finally {
            Remove-Item (Join-Path $werFolder $werName) -Force -ErrorAction SilentlyContinue
            if ($werMade) { Remove-Item $werFolder -Force -ErrorAction SilentlyContinue }
        }

        # The newest dump of a program can be older than its newest crash, which left none: the answer says that
        # first, so the old dump is not read as the cause of the new crash. A program made here crashes once, and an
        # older dump is given its name. (If Windows keeps dumps on this PC, it writes one of that crash: then the
        # answer must say that the dump is of it.)
        $crashName = "apverifycrash$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
        $crashExe = Join-Path $work "$crashName.exe"
        Set-Content "$work\$crashName.cs" 'public static class P { public static void Main() { throw new System.InvalidOperationException("apverify crash"); } }'
        & powershell.exe -NoProfile -Command "Add-Type -Path '$work\$crashName.cs' -OutputAssembly '$crashExe' -OutputType ConsoleApplication" | Out-Null
        if (-not (Test-Path $crashExe)) { Check 'a crashing program could be built for crashes --why' $false $crashExe }
        else {
            $werMade = -not (Test-Path $werFolder)
            if ($werMade) { New-Item -ItemType Directory $werFolder | Out-Null }
            $old = Join-Path $werFolder "$crashName.exe.4711.dmp"
            try {
                $p = Start-Process $crashExe -WindowStyle Hidden -PassThru; [void]$p.WaitForExit(30000)
                $logged = ''; 1..120 | ForEach-Object { if ($logged -notmatch "CRASH $crashName\.exe") { Start-Sleep -Milliseconds 500; $logged = (AP -t local crashes --since 1h $crashName).Out } }
                $real = @(Get-ChildItem $werFolder -Filter "$crashName.exe.*.dmp" -ErrorAction SilentlyContinue)
                Copy-Item "$work\native.dmp" $old; (Get-Item $old).LastWriteTime = (Get-Date).AddHours(-2)
                $r = AP -t local crashes --why $crashName
                # .NET Framework writes its event in the language of the PC; the line is the same in any of them.
                Check 'crashes: the .NET line names the program, the exception and the method, whatever the language of the event' ($logged -match "(?m)\.NET  $crashName\.exe: System\.InvalidOperationException.* at P\.Main\(\)") $logged
                if ($logged -notmatch "CRASH $crashName\.exe") { Check 'the crashing program left its crash in the Application log' $false $logged }
                elseif ($real.Count -eq 0) {
                    Check 'crashes --why: a dump older than the newest crash of that program is said not to be of it, before it is read' ($r.Code -eq 0 -and $r.Out -match "(?m)^! this dump is not of the newest crash, \d\d-\d\d \d\d:\d\d:\d\d CRASH $crashName\.exe .*, which left no dump\. The dump was written .* by pid 4711, \d+h\d\dm earlier" -and $r.Out -match 'Windows kept no dump of that crash: `crashdumps on' -and $r.Out -match '0xC0000094 integer divide by zero' -and $r.Out -notmatch 'came after it') $r.Out   # one crash: .NET's event and Windows' are not two
                } else {
                    Check 'crashes --why: the dump Windows wrote of the newest crash is said to be of it' ($r.Code -eq 0 -and $r.Out -match "(?m)^this dump is of \d\d-\d\d \d\d:\d\d:\d\d CRASH $crashName\.exe .*the newest crash or hang") $r.Out
                }
            }
            finally {
                Get-ChildItem $werFolder -Filter "$crashName.exe*.dmp" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
                if ($werMade) { Remove-Item $werFolder -Force -ErrorAction SilentlyContinue }
            }
        }
    }

    # ------------------------------------------------------------------ names from the developer PC's PDBs
    # A small C program is built twice. One build runs from another folder (the "target"); its frames must get the
    # names and lines of that build's PDB, and never those of the other build.
    Write-Host "`nstacks with the PDBs of this PC (a small C program, built twice)"
    $vcvars = $null
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path $vswhere) {
        $vsPath = "$(& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1)".Trim()
        if ($vsPath -and (Test-Path "$vsPath\VC\Auxiliary\Build\vcvars64.bat")) { $vcvars = "$vsPath\VC\Auxiliary\Build\vcvars64.bat" }
    }
    $symBuilt = $false
    if ($vcvars) {
        $symBuilt = $true
        foreach ($build in @(@{ Dir = "$work\symA"; Ms = 600000 }, @{ Dir = "$work\symB"; Ms = 600123 })) {
            New-Item -ItemType Directory $build.Dir | Out-Null
            # Lines 2 and 3 of this file are what the checks below expect to read back.
            @("#include <windows.h>", "__declspec(noinline) void DeepSleepInner(void) { Sleep($($build.Ms)); }", "__declspec(noinline) void ApVerifyOuter(volatile int *x) { DeepSleepInner(); *x = 1; }", "int main(void) { volatile int x = 0; ApVerifyOuter(&x); return x; }") | Set-Content "$($build.Dir)\apvsym.c" -Encoding ASCII
            @("@echo off", "call `"$vcvars`" >nul 2>&1", "cl /nologo /Z7 /Od apvsym.c /Fe:apvsym.exe /link /DEBUG /INCREMENTAL:NO >build.log 2>&1") | Set-Content "$($build.Dir)\build.cmd" -Encoding ASCII
            $cl = Start-Process cmd.exe -ArgumentList '/c', '.\build.cmd' -WorkingDirectory $build.Dir -WindowStyle Hidden -PassThru
            $script:extra += $cl
            if (-not $cl.WaitForExit(180000) -or -not (Test-Path "$($build.Dir)\apvsym.exe") -or -not (Test-Path "$($build.Dir)\apvsym.pdb")) { $symBuilt = $false }
            Start-Sleep -Milliseconds 1500   # the two builds must not get the same link time stamp
        }
    }
    if (-not $symBuilt) {
        Write-Host '  skipped: no C compiler that builds here (Visual Studio "Desktop development with C++").' -ForegroundColor Yellow
    } else {
        New-Item -ItemType Directory "$work\symrun" | Out-Null
        Copy-Item "$work\symA\apvsym.exe" "$work\symrun\apvsym.exe"
        $symProc = Start-Process "$work\symrun\apvsym.exe" -WindowStyle Hidden -PassThru
        $script:extra += $symProc
        Wait-Until { (Get-Process -Id $symProc.Id -ErrorAction SilentlyContinue).Threads | Where-Object { "$($_.ThreadState)" -eq 'Wait' -and "$($_.WaitReason)" -eq 'ExecutionDelay' } }   # it is in its Sleep
        $r = AP -t local stacks $symProc.Id --symbols "$work\symA"
        Check 'stacks --symbols: frames of the app get the function and the source line from this PC''s PDB' ($r.Code -eq 0 -and $r.Out -match '(?m)^\s+apvsym!DeepSleepInner\+0x[0-9A-F]+ \(apvsym\.c:2\)\s*$' -and $r.Out -match '(?m)^\s+apvsym!ApVerifyOuter\+0x[0-9A-F]+ \(apvsym\.c:3\)\s*$') $r.Out
        Check 'stacks --symbols: the last line says which module was named' ($r.Out -match '(?m)^symbols: apvsym\.exe: named from this PC''s PDB\s*$' -and $r.Out -notmatch '#module') $r.Out
        $r = AP -t local stacks $symProc.Id --symbols "$work\symB"
        Check 'stacks --symbols: another build of the same file names nothing, and the answer says why' ($r.Code -eq 0 -and $r.Out -match '(?m)^symbols: apvsym\.exe: another build than the one on the target' -and $r.Out -match '(?m)^\s+apvsym\+0x[0-9A-F]+\s*$' -and $r.Out -notmatch 'apvsym\.c:') $r.Out
        $env:AGENTPROBE_SYMBOLS = "$work\symB;$work\symA"
        $r = AP -t local stacks $symProc.Id
        Remove-Item Env:AGENTPROBE_SYMBOLS
        Check 'AGENTPROBE_SYMBOLS: several folders, the one with the right build is used' ($r.Out -match '(?m)^\s+apvsym!ApVerifyOuter\+0x[0-9A-F]+ \(apvsym\.c:3\)\s*$') $r.Out
        $r = AP -t local stacks $symProc.Id --symbols "$work\no-such-folder"
        Check 'stacks --symbols with a folder that does not exist: an error that says so' ($r.Code -eq 2 -and $r.Out -match 'is not a folder on this PC') "$($r.Code) $($r.Out)"
        Stop-Process -Id $symProc.Id -Force -ErrorAction SilentlyContinue
    }

    # ------------------------------------------------------------------ text read from a picture
    # Windows' text recognition has languages installed or it has not: asked of Windows PowerShell, where Windows
    # offers it to scripts. With none, the answer must say so and read nothing.
    Write-Host "`ntext read from the screen (Windows' own text recognition)"
    $ocrLangs = @("$(& "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command '$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType = WindowsRuntime]; ([Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages | ForEach-Object { $_.LanguageTag }) -join '',''')".Trim() -split ',' | Where-Object { $_ })
    $ocrScript = Join-Path $work 'ocr.ps1'
    @'
Add-Type -AssemblyName System.Windows.Forms
$f = New-Object System.Windows.Forms.Form; $f.Text = 'ApVerify Ocr'; $f.Width = 560; $f.Height = 300; $f.BackColor = 'White'
$a = New-Object System.Windows.Forms.Label; $a.Text = 'Invoice overdue'; $a.Font = New-Object System.Drawing.Font('Segoe UI', 24); $a.Left = 30; $a.Top = 20; $a.Width = 500; $a.Height = 60; $f.Controls.Add($a)
$b = New-Object System.Windows.Forms.Label; $b.Text = 'Retry payment'; $b.Font = New-Object System.Drawing.Font('Segoe UI', 24); $b.Left = 30; $b.Top = 130; $b.Width = 500; $b.Height = 60; $f.Controls.Add($b)
[Windows.Forms.Application]::Run($f)
'@ | Set-Content $ocrScript -Encoding UTF8
    $ocrForm = Start-Process powershell -ArgumentList '-NoProfile', '-STA', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-File', "`"$ocrScript`"" -PassThru
    $script:extra += $ocrForm
    $ocrWindow = ''; 1..120 | ForEach-Object { if ($ocrWindow -notmatch 'ApVerify Ocr') { Start-Sleep -Milliseconds 500; $ocrWindow = (AP -t local windows 'ApVerify Ocr').Out } }
    Start-Sleep -Milliseconds 700
    if ($ocrLangs.Count -eq 0) {
        $r = AP -t local screenshot --window 'ApVerify Ocr' --text
        Check 'screenshot --text on a PC without text recognition: an error that says so, nothing read' ($r.Code -ne 0 -and $r.Out -match 'no text recognition|did not answer' -and $r.Out.Contains('Nothing was read and no picture was sent')) "$($r.Code) $($r.Out)"
    } else {
        $ocrLang = if ($ocrLangs -contains 'en-US') { 'en-US' } else { $ocrLangs[0] }
        $r = AP -t local screenshot --window 'ApVerify Ocr' --text --lang $ocrLang
        $retry = [regex]::Match($r.Out, '(?im)^@(-?\d+),(-?\d+)\s+.*retry\s*payment')
        $invoice = [regex]::Match($r.Out, '(?im)^@(-?\d+),(-?\d+)\s+.*overdue')
        Check 'screenshot --text: the text of the window is read, as text and without an image' ($r.Code -eq 0 -and $retry.Success -and $r.Out -match 'no image sent' -and $r.Out.Contains("($ocrLang)") -and $r.Out -notmatch '(?m)^saved: ') "$($r.Code) $($r.Out)"
        $rect = [regex]::Match($ocrWindow, '\s(-?\d+),(-?\d+) (\d+)x(\d+)\s')
        if ($retry.Success -and $rect.Success) {
            $x = [int]$retry.Groups[1].Value; $y = [int]$retry.Groups[2].Value
            $left = [int]$rect.Groups[1].Value; $top = [int]$rect.Groups[2].Value; $w = [int]$rect.Groups[3].Value; $h = [int]$rect.Groups[4].Value
            Check 'screenshot --text: the place of a line is on the screen, inside that window, in its lower half' ($x -gt $left -and $x -lt $left + $w -and $y -gt $top + $h * 0.4 -and $y -lt $top + $h) "@$x,$y in $left,$top ${w}x$h"
            if ($invoice.Success) { Check 'screenshot --text: the line above has the smaller y' ([int]$invoice.Groups[2].Value -lt $y) $r.Out }
        } else { Check 'screenshot --text: the place of a line is on the screen, inside that window' $false "$ocrWindow`n$($r.Out)" }
        $r = AP -t local screenshot --window 'ApVerify Ocr' --text --stats
        Check 'screenshot --text with --stats: refused, they answer different questions' ($r.Code -ne 0 -and $r.Out -match 'does not go with') "$($r.Code) $($r.Out)"
    }
    $r = AP -t local screenshot --window 'ApVerify Ocr' --text --lang 'mi-NZ'
    Check 'screenshot --text --lang with a language Windows has no recognition for: an error, nothing read' ($r.Code -ne 0 -and $r.Out.Contains('Nothing was read and no picture was sent')) "$($r.Code) $($r.Out)"
    Stop-Process -Id $ocrForm.Id -Force -ErrorAction SilentlyContinue

    # ------------------------------------------------------------------ what handles refer to
    Write-Host "`nhandle names, named objects, GDI objects, environment, memory text"
    $guid = [Guid]::NewGuid().ToString('N').Substring(0, 12)
    $heldFile = Join-Path $work 'held-names.txt'; Set-Content $heldFile 'x'
    $namedScript = Join-Path $work 'named-objects.ps1'
    @"
Add-Type -Namespace ApVerify -Name Gdi -MemberDefinition '[DllImport("gdi32.dll")] public static extern IntPtr CreateBitmap(int w, int h, uint planes, uint bpp, IntPtr bits); [DllImport("gdi32.dll")] public static extern IntPtr CreateSolidBrush(uint color); [DllImport("gdi32.dll")] public static extern IntPtr CreatePen(int style, int width, uint color); [DllImport("gdi32.dll")] public static extern IntPtr CreateRectRgn(int a, int b, int c, int d);'
`$files = 1..3 | ForEach-Object { [IO.File]::Open('$heldFile', 'Open', 'Read', 'ReadWrite') }
`$mutex = New-Object Threading.Mutex(`$false, 'Local\ApVerify.Named.$guid')
`$ended = 1..3 | ForEach-Object { `$psi = New-Object Diagnostics.ProcessStartInfo 'cmd.exe', '/c exit 0'; `$psi.UseShellExecute = `$false; `$psi.CreateNoWindow = `$true; `$p = [Diagnostics.Process]::Start(`$psi); `$p.WaitForExit(); `$p }
1..120 | ForEach-Object { [void][ApVerify.Gdi]::CreateBitmap(4, 4, 1, 32, [IntPtr]::Zero) }
1..30 | ForEach-Object { [void][ApVerify.Gdi]::CreateSolidBrush([uint32]`$_) }
1..20 | ForEach-Object { [void][ApVerify.Gdi]::CreatePen(0, 1, [uint32]`$_) }
1..15 | ForEach-Object { [void][ApVerify.Gdi]::CreateRectRgn(0, 0, `$_, `$_) }
`$global:marker = 'ApVerifyMemoryMarker-' + '$guid'
Set-Content '$work\named-ready.txt' 'ready'
Start-Sleep 7200
"@ | Set-Content $namedScript -Encoding UTF8
    $env:APVERIFY_ENV = "env-check-$guid"
    $named = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$namedScript`"" -WindowStyle Hidden -PassThru
    Remove-Item Env:APVERIFY_ENV
    $script:extra += $named
    1..240 | ForEach-Object { if (-not (Test-Path "$work\named-ready.txt")) { Start-Sleep -Milliseconds 250 } }

    $r = AP -t local handles $named.Id --names --type 'File,Mutant,Process'
    Check 'handles --names: a file opened three times is one line with count 3 and its path' ($r.Out -match "(?m)^File\s+3\s+$([regex]::Escape($heldFile))\s*$") $r.Out
    Check 'handles --names: a named mutex shows as Local\name' ($r.Out -match "(?m)^Mutant\s+1\s+Local\\ApVerify\.Named\.$guid\s*$") $r.Out
    Check 'handles --names: handles to child processes that have ended are one line: name, ended, count' ($r.Out -match '(?m)^Process\s+3\s+cmd\.exe, ended\s*$') $r.Out
    $winHandles = (Get-Process -Id $named.Id -ErrorAction SilentlyContinue).HandleCount
    $r = AP -t local handles $named.Id --names
    if ($r.Out -match '\): (\d+) handles, (\d+) of them looked at') { Check 'handles --names: the total is what Windows counts' (Near ([double]$Matches[1]) $winHandles 0.1 20) "got $($Matches[1]), Windows $winHandles" } else { Check 'handles --names: total line' $false $r.Out }

    # A handle whose name query would wait for a pending read (a pipe read synchronously) is given up on, not waited for.
    $pipeScript = Join-Path $work 'pipe-reader.ps1'
    @"
`$psi = New-Object Diagnostics.ProcessStartInfo 'powershell.exe', '-NoProfile -Command "[Console]::In.ReadLine()"'
`$psi.UseShellExecute = `$false; `$psi.RedirectStandardInput = `$true; `$psi.CreateNoWindow = `$true
`$child = [Diagnostics.Process]::Start(`$psi)
Set-Content '$work\pipe-child.txt' `$child.Id
Start-Sleep 7200
"@ | Set-Content $pipeScript -Encoding UTF8
    $pipeParent = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$pipeScript`"" -WindowStyle Hidden -PassThru
    $script:extra += $pipeParent
    1..240 | ForEach-Object { if (-not (Test-Path "$work\pipe-child.txt")) { Start-Sleep -Milliseconds 250 } }
    $pipeChild = [int](Get-Content "$work\pipe-child.txt")
    Wait-Settled $pipeChild
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = AP -t local handles $pipeChild --names --type File
    Check 'handles --names: a pipe with a read waiting on it is skipped within a moment, and counted as not looked at' ($r.Code -eq 0 -and $sw.Elapsed.TotalSeconds -lt 8 -and $r.Out -match '(?m)^[1-9]\d* File handles not looked at: [1-9]\d* did not answer within') "$([int]$sw.Elapsed.TotalSeconds)s $($r.Out)"
    Stop-Process -Id $pipeChild, $pipeParent.Id -Force -ErrorAction SilentlyContinue

    # A handle count that grows: --names --interval names what grew.
    $growScript = Join-Path $work 'grow.ps1'
    "`$h = New-Object Collections.ArrayList; while (`$true) { [void]`$h.Add([IO.File]::Open('$heldFile', 'Open', 'Read', 'ReadWrite')); if (`$h.Count -eq 2) { Set-Content '$work\growing.txt' 1 }; Start-Sleep -Milliseconds 250 }" | Set-Content $growScript -Encoding UTF8
    $grow = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$growScript`"" -WindowStyle Hidden -PassThru
    $script:extra += $grow
    Wait-Until { Test-Path "$work\growing.txt" }
    $r = AP -t local handles $grow.Id --names --type File --interval 3s
    Check 'handles --names --interval: the file whose handles grew is listed with how many more' ($r.Out -match "(?m)^File\s+(\d+)\s+\+(\d+)\s+$([regex]::Escape($heldFile))\s*$" -and [int]$Matches[2] -ge 6 -and [int]$Matches[2] -le 16) $r.Out
    Stop-Process -Id $grow.Id -Force -ErrorAction SilentlyContinue

    $r = AP -t local locks --object "Local\ApVerify.Named.$guid"
    Check 'locks --object: names the process that has the named mutex open' ($r.Code -eq 0 -and $r.Out -match "(?m)^\s+powershell\.exe \(pid $($named.Id)\): Mutant Local\\ApVerify\.Named\.$guid\s*$") $r.Out
    $r = AP -t local locks --object "ApVerify.Named.$guid"
    Check 'locks --object: a bare name finds it under Local\ too' ($r.Out -match "pid $($named.Id)\): Mutant Local\\ApVerify\.Named\.$guid") $r.Out
    $r = AP -t local locks --object "Global\ApVerify.Named.$guid"
    Check 'locks --object: a name nobody has open says so, with how many processes were looked at (exit 1)' ($r.Code -eq 1 -and $r.Out -match 'no process that was looked at has it open \(\d+ processes looked at') "$($r.Code) $($r.Out)"

    $r = AP -t local handles $named.Id --gdi
    Add-Type -Namespace ApVerify -Name Gui -MemberDefinition '[DllImport("user32.dll")] public static extern uint GetGuiResources(IntPtr process, uint flags);'
    $gdiWindows = [ApVerify.Gui]::GetGuiResources($named.Handle, 0)
    Check 'handles --gdi: each kind counted as made (bitmaps, brushes, pens, regions)' ($r.Out -match '(?m)^Bitmap\s+120\s*$' -and $r.Out -match '(?m)^Brush\s+30\s*$' -and $r.Out -match '(?m)^Pen\s+20\s*$' -and $r.Out -match '(?m)^Region\s+15\s*$') $r.Out
    Check 'handles --gdi: the total is the GDI count Windows reports' ($r.Out -match "(\d+) GDI objects in the GDI handle table \(Windows counts (\d+)\)" -and [int]$Matches[1] -eq [int]$Matches[2] -and (Near ([double]$Matches[2]) $gdiWindows 0 2)) "$($r.Out)  (GetGuiResources $gdiWindows)"

    $r = AP -t local proc $named.Id --env --grep '^APVERIFY_ENV='
    Check 'proc --env: the environment variable the process was started with' ($r.Out -match "(?m)^APVERIFY_ENV=env-check-$guid\s*$" -and $r.Out -match 'environment variables as the process has them now, 1 match') $r.Out
    $r = AP -t local proc $named.Id
    Check 'proc: a 64-bit process is not UAC-virtualized' ($r.Out -match '(?m)^\s+user\s.*\svirtualized no\s*$') $r.Out
    Check 'proc: a GPU line, with the video memory or why it is unknown' ($r.Out -match '(?m)^\s+gpu\s+(no video memory|dedicated \S+\s+shared|\? \()') $r.Out

    $r = AP -t local vmmap $named.Id --strings "ApVerifyMemoryMarker-$guid"
    Check 'vmmap --strings: finds a string the process holds in memory (UTF-16, a .NET string)' ($r.Code -eq 0 -and $r.Out -match "(?m)^\s*\d+\s+0x[0-9A-F]+\s+utf16\s+.*ApVerifyMemoryMarker-$guid") $r.Out
    Check 'vmmap --strings: says how much was searched, and that images were left out' ($r.Out -match 'searched \S+ of \S+ committed private and mapped memory \(EXE/DLL images left out: --images\)') $r.Out
    $r = AP -t local vmmap $named.Id --strings "ApVerifyNotThere-$([Guid]::NewGuid().ToString('N'))"
    Check 'vmmap --strings: nothing found is exit 1 with 0 matches, not an error' ($r.Code -eq 1 -and $r.Out -match '; no text matches') "$($r.Code) $($r.Out)"
    Stop-Process -Id $named.Id -Force -ErrorAction SilentlyContinue

    # ------------------------------------------------------------------ GPU, kernel pool, atoms, DNS names
    Write-Host "`nGPU, kernel pool, atom tables, DNS names"
    function Size([string]$s) { if ($s -match '^([\d.]+)([BKMG])$') { [double]$Matches[1] * @{ B = 1; K = 1KB; M = 1MB; G = 1GB }[$Matches[2]] } else { -1 } }
    $r = AP -t local top --gpu --top 5
    if ($r.Out -match 'GPU% empty: (.*)') {
        Check 'top --gpu: without GPU counters it says why' ($r.Code -eq 0 -and $Matches[1].Length -gt 10) $r.Out
    } else {
        Check 'top --gpu: GPU%, dedicated and shared columns' ($r.Code -eq 0 -and $r.Out -match 'GPU%\s+DEDICATED\s+SHARED') $r.Out
        # The process with the most video memory, as the performance counter has it, and what proc says about it.
        $byPid = @{}
        foreach ($s in (Get-Counter '\GPU Process Memory(*)\Dedicated Usage' -ErrorAction SilentlyContinue).CounterSamples) { if ($s.InstanceName -match '^pid_(\d+)_') { $byPid[$Matches[1]] = $byPid[$Matches[1]] + $s.CookedValue } }
        $most = $byPid.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 1
        if ($most -and $most.Value -gt 0) {
            $r = AP -t local proc $most.Key
            Check 'proc: dedicated video memory is what the performance counter says' ($r.Out -match '(?m)^\s+gpu\s+dedicated (\S+)' -and (Near (Size $Matches[1]) $most.Value 0.1 (8MB))) "$(($r.Out -split "`n" | Where-Object { $_ -match '^\s+gpu' }))  counter: $([int]($most.Value / 1MB))M"

            # The per-process counter also counts textures a process opened from another one: a process can show more
            # than its whole card holds. Such a figure is marked, and only such a one, against the adapter's own counter.
            [double]$cardUse = 0; foreach ($s in (Get-Counter '\GPU Adapter Memory(*)\Dedicated Usage' -ErrorAction SilentlyContinue).CounterSamples) { $cardUse = [Math]::Max($cardUse, $s.CookedValue) }
            $gpuLine = ($r.Out -split "`n" | Where-Object { $_ -match '^\s+gpu\s' })
            if ($cardUse -gt 0 -and $most.Value -gt $cardUse * 1.2 + 128MB) {
                Check 'proc: a process''s video memory above what its card holds is marked as counted with shared textures' ($gpuLine -match 'more than the whole card holds \(it uses \S+' -and $gpuLine -match 'not memory the process holds') $gpuLine
            } elseif ($cardUse -gt 0 -and $most.Value -lt $cardUse * 0.8) {
                Check 'proc: video memory within what the card holds is not marked' ($gpuLine -notmatch 'more than the whole card') $gpuLine
            }
            $t = AP -t local top --gpu --top 40
            Check 'top --gpu: a line with what each card holds in all, when the adapter counters are there' ($cardUse -eq 0 -or $t.Out -match '(?m)^gpu .+: dedicated \S+( of \S+ VRAM)? in use, shared \S+ \(all processes\)') $t.Out
        }
    }

    $r = AP -t local mem --pool --top 8
    if ($r.Out -match 'kernel pool: nonpaged (\S+) and paged (\S+) in (\d+) tags \(Windows counts nonpaged (\S+), paged (\S+):') {
        Check 'mem --pool: the tagged pool is about what Windows counts (at most its total, most of it)' ((Size $Matches[1]) -le (Size $Matches[4]) * 1.05 -and (Size $Matches[1]) -ge (Size $Matches[4]) * 0.5 -and [int]$Matches[3] -gt 100) $r.Out
    } else { Check 'mem --pool: totals line' $false $r.Out }
    Check 'mem --pool: the biggest tags are listed with the driver files that contain them' ($r.Out -match '(?m)^\S{1,4}\s+\S+\s+\S+\s+\d+\s+\S+\.(sys|exe)') $r.Out

    Add-Type -Namespace ApVerify -Name Atoms -MemberDefinition '[DllImport("kernel32.dll", CharSet=CharSet.Unicode)] public static extern uint GlobalGetAtomNameW(ushort a, System.Text.StringBuilder b, int n); [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClipboardFormatNameW(uint f, System.Text.StringBuilder b, int n);'
    # Counted before and after: other programs add and remove atoms all the time, and the answer lies between the two.
    function CountAtoms { $sb = New-Object Text.StringBuilder 256; $g = 0; $u = 0; for ($atom = 0xC000; $atom -le 0xFFFF; $atom++) { if ([ApVerify.Atoms]::GlobalGetAtomNameW($atom, $sb, 256) -gt 0) { $g++ }; if ([ApVerify.Atoms]::GetClipboardFormatNameW($atom, $sb, 256) -gt 0) { $u++ } }; $g, $u }
    function Between([double]$value, [double]$one, [double]$other, [double]$off) { $value -ge [Math]::Min($one, $other) - $off -and $value -le [Math]::Max($one, $other) + $off }
    $atoms = CountAtoms
    $r = AP -t local mem
    $atomsAfter = CountAtoms
    Check 'mem: atoms in the global and user atom tables are what Windows lists' ($r.Out -match '(?m)^atoms\s+global (\d+) of 16384\s+user (\d+) of 16384' -and (Between $Matches[1] $atoms[0] $atomsAfter[0] 3) -and (Between $Matches[2] $atoms[1] $atomsAfter[1] 5)) "$(($r.Out -split "`n" | Where-Object { $_ -match '^atoms' }))  Windows: global $($atoms[0]) user $($atoms[1]) before, $($atomsAfter[0]) and $($atomsAfter[1]) after"

    # A connection to a name the DNS client looked up shows with that name (needs the internet). Whether it did is what
    # Windows' own list of the cache says: right after the first lookup of a fresh machine it sometimes has no entry for
    # the address (2 of 8 machines), and then there is no name to show.
    $conn = $null; $cached = $false
    1..8 | ForEach-Object {
        if (-not $cached) {
            if ($conn) { $conn.Dispose(); Start-Sleep 2 }
            $conn = New-Object Net.Sockets.TcpClient
            try { $conn.Connect('github.com', 443) } catch { }
            if ($conn.Connected) {
                $address = $conn.Client.RemoteEndPoint.Address; if ($address.IsIPv4MappedToIPv6) { $address = $address.MapToIPv4() }
                $cached = [bool](Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Data -eq "$address" -and $_.Entry -like '*github.com' -and $_.TimeToLive -gt 5 })
            }
        }
    }
    if ($cached) {
        $r = AP -t local net --pid $PID
        Check 'net: a remote address is shown with the name it was looked up as (DNS cache)' ($r.Out -match '\d+\.\d+\.\d+\.\d+:443 \(github\.com( \+\d+)?\)' -and $r.Out -match '\(name\) = from this PC''s DNS cache') $r.Out
    } else { Write-Host "  skipped: $(if ($conn.Connected) { 'Windows'' DNS cache never had the address connected to' } else { 'no connection to github.com (no internet here)' })" -ForegroundColor Yellow }
    $conn.Dispose()

    Write-Host "`nsystem numbers"
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    $r = AP -t local sys
    $ubr = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
    Check 'sys OS build' ($r.Out -match "build $($os.BuildNumber)\.$ubr") ($r.Out -split "`n" | Select-Object -Index 1)
    Check 'sys logical processors' ($r.Out -match "\s$([Environment]::ProcessorCount) logical") ''
    Check 'sys machine name' ($r.Out -match [regex]::Escape($env:COMPUTERNAME)) ''

    $r = AP -t local mem
    $toBytes = { param($t) $n = [double]($t -replace '[^\d.]'); switch -Regex ($t) { 'G$' { $n * 1GB } 'M$' { $n * 1MB } 'K$' { $n * 1KB } default { $n } } }
    if ($r.Out -match 'physical\s+(\S+) total\s+(\S+) available') {
        Check 'mem physical total' (Near (& $toBytes $Matches[1]) $cs.TotalPhysicalMemory 0.03 0) "got $($Matches[1]), Windows $([Math]::Round($cs.TotalPhysicalMemory / 1GB, 2))G"
        $os = Get-CimInstance Win32_OperatingSystem
        Check 'mem physical available' (Near (& $toBytes $Matches[2]) ($os.FreePhysicalMemory * 1KB) 0.15 (512MB)) "got $($Matches[2]), Windows $([Math]::Round($os.FreePhysicalMemory / 1MB, 2))G"
    } else { Check 'mem physical line' $false $r.Out }
    if ($r.Out -match 'commit\s+(\S+) of (\S+) limit') {
        Check 'mem commit limit' (Near (& $toBytes $Matches[2]) ($os.TotalVirtualMemorySize * 1KB) 0.05 0) "got $($Matches[2]), Windows $([Math]::Round($os.TotalVirtualMemorySize / 1MB, 2))G"
    } else { Check 'mem commit line' $false $r.Out }

    Write-Host "`nnetwork"
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0); $listener.Start(); $port = $listener.LocalEndpoint.Port
    $r = AP -t local net --port $port
    Check 'net shows our listening port with our pid' ($r.Out -match "(?m)^\s*$port\s+127\.0\.0\.1\s+$([regex]::Escape((Get-Process -Id $PID).ProcessName))\.exe\($PID\)") $r.Out
    $r = AP -t local net check "127.0.0.1:$port" 'name.invalid:80'
    Check 'net check: open port is OK' ($r.Out -match "127\.0\.0\.1:$port`: OK") $r.Out
    Check 'net check: bad name is a DNS failure, exit 1' ($r.Out -match 'name\.invalid:80: DNS FAILED' -and $r.Code -eq 1) $r.Out
    $r = AP -t local wait --port $port --timeout 5s
    Check 'wait --port succeeds' ($r.Code -eq 0) $r.Out
    $r = AP -t local expect --port $port --port 1 --timeout 1s; $r2 = AP -t local expect --port $port --window --timeout 1s; $r3 = AP -t local expect --port $port --grep
    Check 'expect: a condition given twice or without its value is refused, not left out' ($r.Code -eq 2 -and $r.Out -match '--port is there 2 times' -and $r2.Code -eq 2 -and $r2.Out -match '--window needs a value' -and $r3.Code -eq 2 -and $r3.Out -match '--grep needs a value') "$($r.Out)`n$($r2.Out)`n$($r3.Out)"
    # All must hold at the same time: the file is there at first, and gone by the time the port is open.
    $soon = Join-Path $work 'only-at-first.txt'; Set-Content $soon 'x'
    $later = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0); $later.Start(); $laterPort = $later.LocalEndpoint.Port; $later.Stop()
    $waitOut = Join-Path $work 'wait-both.txt'
    $waiting = Start-Process $Exe -ArgumentList '-t', 'local', 'wait', '--file', "`"$soon`"", '--port', $laterPort, '--timeout', '12s' -WindowStyle Hidden -PassThru -RedirectStandardOutput $waitOut
    [void]$waiting.Handle; Start-Sleep 4; Remove-Item $soon; Start-Sleep 1
    $later = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $laterPort); $later.Start()
    [void]$waiting.WaitForExit(30000); $later.Stop()
    Check 'wait: a condition that held only at first does not count when the last one is met' ($waiting.ExitCode -eq 124 -and (Get-Content $waitOut -Raw) -match 'still waiting for: file .*only-at-first') "$($waiting.ExitCode) $(Get-Content $waitOut -Raw)"
    $listener.Stop()

    # Does the PC reach its network: the gateway (ARP), the DNS servers (a query each), a well-known name, and what
    # Windows concludes. The answer is compared with what Windows itself says about the same adapter.
    # From the routing table, not Get-NetIPConfiguration: that one ends with an error of its own ("Exception setting
    # NetAdapter") on a PC where two adapters answer for one interface, and took the whole suite with it once.
    $upAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up' | ForEach-Object { $_.ifIndex })
    $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $upAdapters -contains $_.ifIndex -and $_.NextHop -ne '0.0.0.0' } | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
    $r = AP -t local triage
    $netLine = ($r.Out -split "`n" | Where-Object { $_ -match '^net\s' } | Select-Object -First 1)
    if ($route) {
        $gw = $route.NextHop
        Check 'triage: a net line with the default gateway, whether it answers, the DNS lookup and what Windows concludes' ($netLine -match "gw $([regex]::Escape($gw)) (answers|does NOT answer|\(not checked)" -and $netLine -match 'www\.msftconnecttest\.com (resolves|not resolved)' -and $netLine -match 'Windows: ') $netLine
        $sys = (AP -t local sys).Out
        Check 'sys: each net line names the gateway, marked when it did not answer' ($sys -match "(?m)^net\s+.*gw $([regex]::Escape($gw))( \((no answer|not checked[^)]*)\))?( dns |\s*$)") $sys
        # sys and triage ask each DNS server the same way (twice within 3s): they agree on which ones answer.
        $sysDns = @{}
        foreach ($l in @($sys -split "`n" | Where-Object { $_ -match '^net\s.*\sdns (.+)$' })) {
            if ($l -match '\sdns (.+)$') { foreach ($s in $Matches[1].Split(',')) { if ($s.Trim() -match '^([\d.]+)( \((.+)\))?$' -and $Matches[3] -notmatch '^not checked') { $sysDns[$Matches[1]] = $Matches[3] -ne 'no answer' } } }
        }
        $triDns = @{}; foreach ($m in [regex]::Matches($netLine, 'dns ([\d.]+) (answers|does NOT answer)')) { $triDns[$m.Groups[1].Value] = $m.Groups[2].Value -eq 'answers' }
        $both = @($triDns.Keys | Where-Object { $sysDns.ContainsKey($_) })
        if ($both.Count -gt 0) { Check 'sys and triage agree on which DNS servers answer' (@($both | Where-Object { $sysDns[$_] -ne $triDns[$_] }).Count -eq 0) "sys: $(($sys -split "`n") -match '^net\s.*\sdns ')  triage: $netLine" }
    } else {
        Check 'triage: without a default gateway the net line says so' ($netLine -match 'no gateway|no network adapter') $netLine
    }

    # ------------------------------------------------------------------ the PC as a whole
    Write-Host "`nthe PC as a whole (event logs, starts and ends, drivers, devices, sensors)"
    $since30 = (Get-Date).AddDays(-30)
    # Not StartTime in the hashtable: Windows PowerShell 5.1 fails to read it back on some cultures and then drops it.
    $sysEvents = { param($provider, $id) @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = $provider; Id = $id } -ErrorAction SilentlyContinue | Where-Object { $_.TimeCreated -ge $since30 }) }
    $kg12 = & $sysEvents 'Microsoft-Windows-Kernel-General' 12
    if ($kg12.Count -gt 0) {
        # Its message has the start time with direction marks (U+200E) around the digits: wevtutil turned them into '?'.
        $r = AP -t local events --provider Microsoft-Windows-Kernel-General --id 12 --level info --since '30d' --max 1
        Check 'events: direction marks in a message come out as nothing, not as ?' ($r.Code -eq 0 -and $r.Out -match 'Kernel-General#12: .*\d{4}-\d\d-\d\dT\d\d:\d\d' -and $r.Out -notmatch "[\u200E\u200F?]\d") $r.Out
        $startTime = (([xml]$kg12[0].ToXml()).Event.EventData.Data | Where-Object Name -eq 'StartTime').'#text'
        $r = AP -t local events --provider Microsoft-Windows-Kernel-General --id 12 --level info --since '30d' --max 1 --data
        Check 'events --data: the event''s own fields, as Windows recorded them' ($r.Out -match "(?m)^  data: .*StartTime=$([regex]::Escape($startTime))") "$startTime / $($r.Out)"
        $r = AP -t local events --provider 'NoSuchProviderForVerifyZz,Microsoft-Windows-Kernel-General' --id 12 --level info --since '30d' --max 1
        Check 'events --provider takes several names' ($r.Out -match 'Kernel-General#12') $r.Out
    }
    # A provider can be named by its classic source name (BugCheck, DCOM): one that differs from its name, if the log has one.
    $classic = Get-WinEvent -LogName System -MaxEvents 3000 -ErrorAction SilentlyContinue | Where-Object { $_.TimeCreated -ge $since30 } | ForEach-Object {
        $p = ([xml]$_.ToXml()).Event.System.Provider
        if ($p.EventSourceName -and $p.EventSourceName -ne $p.Name) { [pscustomobject]@{ Source = $p.EventSourceName; Name = $p.Name; Id = $_.Id } }
    } | Select-Object -First 1
    if ($classic) {
        $r = AP -t local events --provider $classic.Source --id $classic.Id --level info --since '30d' --max 1
        Check 'events --provider: a classic source name finds the events of its provider' ($r.Out -match "$([regex]::Escape($classic.Name))#$($classic.Id)") "$($classic.Source) -> $($classic.Name): $($r.Out)"
    }
    $r = AP -t local events --provider NoSuchProviderForVerifyZz --level info --since '1d'
    Check 'events: a provider that does not exist is named as such, not only "no events"' ($r.Out -match 'provider NoSuchProviderForVerifyZz: NOT registered on this PC') $r.Out
    $r = AP -t local events --provider Microsoft-Windows-Kernel-General --id 59999 --level info --since '1d'
    Check 'events: a provider that exists but logged nothing is said to exist' ($r.Out -match 'provider Microsoft-Windows-Kernel-General: registered on this PC') $r.Out
    $newest = Get-WinEvent -LogName System -MaxEvents 1
    $at = $newest.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
    $r = AP -t local events --around "$at,2000-01-01 03:00" --log System
    Check 'events --around: the window around an event counts it, a window without one says so' ($r.Code -eq 0 -and $r.Out -match "(?m)^\s+\d+\s+Sys $([regex]::Escape($newest.ProviderName))#$($newest.Id) \(" -and $r.Out -match '(?m)^1 of 2 windows had no event at all: 01-01 03:00:00') $r.Out
    $r = AP -t local events --around $at --all-logs --provider $newest.ProviderName --id $newest.Id
    Check 'events --around --all-logs: searches every log that holds events' ($r.Code -eq 0 -and $r.Out -match 'searched \d+ logs that hold events' -and $r.Out -match "(?m)^\s+1\s+Sys $([regex]::Escape($newest.ProviderName))#$($newest.Id) \(") $r.Out

    # What cannot be meant is refused with exit 2, not ignored or answered with nothing.
    foreach ($c in @(
            @('events --id abc', @('events', '--id', 'abc')), @('events --level errror', @('events', '--level', 'errror')), @('events --before without --around', @('events', '--before', '3m')),
            @('events with a pattern that cannot be read', @('events', '--grep', '(')), @('reg --view x86', @('reg', 'HKCU\Software', '--view', 'x86')),
            @('envsnap --dir of a folder that is not there', @('envsnap', '--dir', "$work\no-such-folder")), @('envsnap --reg of a key that is not there', @('envsnap', '--reg', 'HKCU\Software\NoSuchKeyForVerifyZz')),
            @('devices --pcie --grep', @('devices', '--pcie', '--grep', 'x')), @('devices --for without off', @('devices', '--for', '10s')), @('svc --running --stopped', @('svc', '--running', '--stopped')))) {
        $words = $c[1]
        $r = AP -t local @words
        Check "$($c[0]): refused" ($r.Code -eq 2 -and $r.Out -match 'Nothing was done|No snapshot was made') "$($r.Code) $($r.Out)"
    }
    $r = AP -t local events --since '30d' --level info --log System --max 1
    Check 'events: a list that was cut says so' ($r.Out -match 'only the newest 1 events') $r.Out
    $r = AP -t local events --around $at --log System --level info --provider $newest.ProviderName --id $newest.Id --grep 'no-such-text-for-verify-zz'
    Check 'events --around --grep: the pattern counts' ($r.Out -match "only events that match 'no-such-text-for-verify-zz'" -and $r.Out -notmatch "Sys $([regex]::Escape($newest.ProviderName))#$($newest.Id) \(") $r.Out

    # Two events are folded into one line only when that line says what both say: two whose texts part after the 70th character.
    $flat = { param($t) ("$t" -replace '\s+', ' ').Trim() }
    $alike = Get-WinEvent -LogName Application -MaxEvents 1000 -ErrorAction SilentlyContinue | Where-Object { $_.TimeCreated -ge $since30 -and $_.Message -and $_.Message -notmatch '[\u200E\u200F]' } |
        ForEach-Object { $t = & $flat $_.Message; if ($t.Length -gt 100) { [pscustomobject]@{ Provider = $_.ProviderName; Id = $_.Id; Level = $_.Level; Start = $t.Substring(0, 70); Text = $t.Substring(0, [Math]::Min(200, $t.Length)) } } } |
        Group-Object Provider, Id, Level, Start | Where-Object { @($_.Group | Select-Object -ExpandProperty Text -Unique).Count -gt 1 } | Select-Object -First 1
    if ($alike) {
        $one = $alike.Group[0]
        $r = AP -t local events --log Application --provider $one.Provider --id $one.Id --level info --since '30d' --max 1000
        $lines = @($r.Out -split "`n" | Where-Object { (& $flat $_).Contains($one.Start) })
        Check 'events: two texts that part after 70 characters are two lines' ($lines.Count -ge @($alike.Group | Select-Object -ExpandProperty Text -Unique).Count) "$($one.Provider)#$($one.Id): $($lines.Count) lines for $(@($alike.Group | Select-Object -ExpandProperty Text -Unique).Count) texts"
    } else { Write-Host '  skipped: no two events in the Application log that differ only after 70 characters' -ForegroundColor Yellow }

    # The app whose last crash is the oldest is found by its name, whatever crashed after it.
    $crashed = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Application Error'; Id = 1000 } -ErrorAction SilentlyContinue | Where-Object { $_.TimeCreated -ge $since30.AddHours(1) } | ForEach-Object { [pscustomobject]@{ App = "$($_.Properties[0].Value)"; At = $_.TimeCreated } })
    $oldest = $crashed | Group-Object App | ForEach-Object { $_.Group | Sort-Object At | Select-Object -Last 1 } | Sort-Object At | Select-Object -First 1
    if ($oldest -and @($crashed | Select-Object -ExpandProperty App -Unique).Count -gt 1) {
        $r = AP -t local crashes --since '30d' --max 1 $oldest.App
        Check 'crashes <name>: found behind newer crashes of other programs, also with --max 1' ($r.Code -eq 0 -and $r.Out -match "(?m)^\d\d-\d\d \d\d:\d\d:\d\d \S+\s+$([regex]::Escape($oldest.App))") "$($oldest.App) $($oldest.At) / $($r.Out)"
        $r = AP -t local crashes --since '30d' --max 1
        Check 'crashes: a list that was cut says so' ($r.Out -match 'only the newest 1 ') $r.Out
    } else { Write-Host '  skipped: fewer than two programs crashed in the last 30 days' -ForegroundColor Yellow }

    # A registry key's name can hold a slash; a slash is a separator only when there is no such key.
    if (Test-Path 'Registry::HKEY_CLASSES_ROOT\MIME\Database\Content Type') {
        $slashKey = [Microsoft.Win32.Registry]::ClassesRoot.OpenSubKey('MIME\Database\Content Type').GetSubKeyNames() | Where-Object { $_ -match '^\w+/\w+$' } | Select-Object -First 1
        if ($slashKey) {
            $r = AP -t local reg "HKCR\MIME\Database\Content Type\$slashKey"
            Check 'reg: a key with / in its name' ($r.Code -eq 0 -and $r.Out.Contains("\Content Type\$slashKey]")) $r.Out
        }
    }
    $r = AP -t local reg 'HKLM/SOFTWARE/Microsoft/Windows NT/CurrentVersion' --depth 0
    Check 'reg: / as the separator' ($r.Code -eq 0 -and $r.Out -match "CurrentBuildNumber = $($os.BuildNumber)") $r.Out

    # sys lists the graphics cards that are there, not what the registry remembers of ones that are gone.
    $gpuClass = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}'
    $gpuNow = @(Get-PnpDevice -Class Display -PresentOnly -ErrorAction SilentlyContinue | ForEach-Object { (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_Driver -ErrorAction SilentlyContinue).Data } | Where-Object { $_ })
    $gpuKeys = @($gpuNow | ForEach-Object { Get-ItemProperty "$gpuClass\$(($_ -split '\\')[-1])" -ErrorAction SilentlyContinue })
    $gpuLines = @((AP -t local sys).Out -split "`n" | Where-Object { $_ -match '^gpu\s' })
    Check 'sys: every graphics card it lists is present' ($gpuLines.Count -le [Math]::Max(1, $gpuKeys.Count) -and @($gpuLines | Where-Object { $l = $_; $gpuKeys.Count -gt 0 -and -not ($gpuKeys | Where-Object { $_.DriverDesc -and $l.Contains($_.DriverDesc) }) }).Count -eq 0) "$($gpuKeys.DriverDesc -join ', ') / $($gpuLines -join ' | ')"

    # A driver's date is a day, the same in every time zone: the one written in its registry entry.
    $dated = $gpuKeys | Where-Object { $_.DriverDate -match '^(\d+)-(\d+)-(\d{4})$' } | Select-Object -First 1
    if ($dated) {
        [void]($dated.DriverDate -match '^(\d+)-(\d+)-(\d{4})$'); $day = '{0}-{1:00}-{2:00}' -f $Matches[3], [int]$Matches[1], [int]$Matches[2]
        $r = AP -t local devices --class Display --long
        Check 'devices --long: the driver''s date is the day its registry entry names' ($r.Out -match "(?m)^\s+driver\s.* dated $day") "$($dated.DriverDate) / $($r.Out)"
    }

    # boots against the events Windows logged: one start per Kernel-General 12 (plus a fast startup or a resume
    # from hibernation, a Kernel-Boot 27 without one), one unexpected end per Kernel-Power 41 or EventLog 6008.
    $kb27 = & $sysEvents 'Microsoft-Windows-Kernel-Boot' 27
    $kp41 = & $sysEvents 'Microsoft-Windows-Kernel-Power' 41
    $el6008 = & $sysEvents 'EventLog' 6008
    $unexpected = $null
    $r = AP -t local boots --since '30d' --max 500
    if ($r.Out -match '(?m)^(\d+) starts in the last 30d00h; ends: (\d+) UNEXPECTED') {
        $starts = [int]$Matches[1]; $unexpected = [int]$Matches[2]
        $others = @($kb27 | Where-Object { $t27 = $_.TimeCreated; -not ($kg12 | Where-Object { [Math]::Abs(($_.TimeCreated - $t27).TotalMinutes) -le 5 }) }).Count
        Check 'boots: as many starts as Windows logged' ($starts -eq $kg12.Count + $others) "boots $starts, Windows $($kg12.Count) + $others"
        Check 'boots: as many unexpected ends as Kernel-Power 41 / EventLog 6008 say' ($unexpected -ge [Math]::Max($kp41.Count, $el6008.Count) -and $unexpected -le $kp41.Count + $el6008.Count) "boots $unexpected, Windows 41 x$($kp41.Count), 6008 x$($el6008.Count)"
        $latest = $kg12 | Sort-Object TimeCreated | Select-Object -Last 1
        if ($latest -and -not ($kb27 | Where-Object { $_.TimeCreated -gt $latest.TimeCreated.AddMinutes(5) })) {
            $bootBegan = ([datetime](([xml]$latest.ToXml()).Event.EventData.Data | Where-Object Name -eq 'StartTime').'#text').ToString('MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
            Check 'boots: the start that runs now began when the kernel says' ($r.Out -match "(?m)^$bootBegan\s+up (\d+d )?\S+\s+running now") "$bootBegan / $(($r.Out -split "`n") -match 'running now')"
        }
    } else { Check 'boots summary line' $false $r.Out }
    # --logs: the file of a folder last written during the current start, its lines and its last line. UTF-16 with
    # U+AC0A, whose low byte is the byte of a line break: three lines, not four. The time has the date in front when
    # the file was written on another day than the start began (a CI machine started just before midnight).
    $logDir = Join-Path $work 'applogs'; New-Item -ItemType Directory -Path $logDir | Out-Null
    $odd = [char]0xAC0A
    [IO.File]::WriteAllText((Join-Path $logDir 'app-1.log'), "start $odd`r`nworking $odd`r`nlast line $odd", [Text.Encoding]::Unicode)
    $r = AP -t local boots --since '365d' --max 1 --logs $logDir
    Check 'boots --logs: the log file last written during this start, its line count and its last line' ($r.Out -match "(?m)^\s+log: app-1\.log last written (\d\d-\d\d )?\d\d:\d\d:\d\d, 3 lines, last line `"last line $odd`" \(1 file created during it\)") $r.Out

    $r = AP -t local crashes --system --since '30d'
    $cc = Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl
    $kind = switch ($cc.CrashDumpEnabled) { 0 { 'NONE' } 1 { if ($cc.FilterPages -eq 1) { 'active memory dump' } else { 'complete memory dump' } } 2 { 'kernel memory dump' } 3 { 'small memory dumps' } 7 { 'automatic memory dump' } default { "CrashDumpEnabled=$($cc.CrashDumpEnabled)" } }
    Check 'crashes --system: the dump setup is what CrashControl says' ($r.Code -eq 0 -and $r.Out -match "(?m)^dump setup: $([regex]::Escape($kind))" -and $r.Out -match $(if ($cc.AutoReboot -eq 0) { 'stays on the blue screen' } else { 'restarts by itself after a blue screen' })) $r.Out
    $pageOnBoot = @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management').ExistingPageFiles) -match "^\\\?\?\\$($env:SystemDrive)"
    Check 'crashes --system: says whether the boot volume has a page file, as Windows does' (($r.Out -match "page file $([regex]::Escape($env:SystemDrive))\\") -eq [bool]$pageOnBoot) "$pageOnBoot / $(($r.Out -split "`n") -match '^dump setup')"
    if ($null -ne $unexpected) {
        Check 'crashes --system: as many unexpected shutdowns as boots, and a verdict' ($r.Out -match '(?m)^unexpected shutdowns: (none|(\d+))' -and [int]("0" + $Matches[2]) -eq $unexpected -and $r.Out -match '(?m)^-> ') $r.Out
        $tr = (AP -t local triage).Out
        Check 'triage: a line about unexpected shutdowns exactly when there were some in 30 days' (($unexpected -gt 0) -eq ($tr -match '(?m)^resets\s+\d+ unexpected shutdown')) $tr
        if ($tr -match 'pending reboot can explain') { Check 'triage: the pending reboot is the last lead' ((@($tr -split "`n" | Where-Object { $_ -match '^\s+- ' }) | Select-Object -Last 1) -match 'pending reboot') $tr }
    }

    # The board, the memory slots and the disks, against what Windows reports (WMI and the storage module).
    $board = "$((Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue).Product)".Trim()
    $sysText = (AP -t local sys).Out
    if ($board -and $board -notmatch 'To be filled|Default string') {
        Check 'sys: the board''s product name is the one Windows reads' ($sysText -match "(?m)^machine\s.*\sboard $([regex]::Escape($board))") "$board / $(($sysText -split "`n") -match '^machine')"
    }
    $hw = (AP -t local sys --hw).Out
    $modules = @(Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue)
    if ($modules.Count -gt 0) {
        $gb = ($modules | Measure-Object Capacity -Sum).Sum / 1GB
        Check 'sys --hw: as many memory modules, and as much memory in them, as Windows lists' ($hw -match '(?m)^memory\s+(\d+) of (\d+) slots hold a module, ([\d.]+)G in all' -and [int]$Matches[1] -eq $modules.Count -and [int]$Matches[2] -ge $modules.Count -and (Near ([double]$Matches[3]) $gb 0.01 0.06)) "Windows: $($modules.Count) modules, $gb G / $(($hw -split "`n") -match '^memory')"
        $parts = @($modules | ForEach-Object { "$($_.PartNumber)".Trim() } | Where-Object { $_ -and $_ -notmatch '^[0F ]+$|^(Unknown|Not Specified)$' })
        if ($parts.Count -gt 0) { Check 'sys --hw: each module''s part number is the one Windows reads' (@($parts | Where-Object { -not $hw.Contains($_) }).Count -eq 0) "$($parts -join ', ') / $(($hw -split "`n") -match '^  ')" }
    } else { Write-Host '  skipped: Windows lists no memory module (Win32_PhysicalMemory)' -ForegroundColor Yellow }
    foreach ($d in @(Get-PhysicalDisk -ErrorAction SilentlyContinue | Where-Object { $_.DeviceId -match '^\d+$' })) {
        $line = [string](($hw -split "`n" | Where-Object { $_ -match "^disk\s+PhysicalDrive$($d.DeviceId)\s" }) | Select-Object -First 1)
        $size = if ($line -match ' ([\d.]+)G(:|\s*$)') { [double]$Matches[1] } else { -1 }
        Check "sys --hw: disk $($d.DeviceId) is there with the size Windows gives it" ($line -and (Near $size ($d.Size / 1GB) 0.01 0.1)) "$($d.FriendlyName) $([Math]::Round($d.Size / 1GB, 1))G / $line"
    }

    $wakeNames = @{ 1 = 'other'; 2 = 'unknown'; 3 = 'APM timer'; 4 = 'modem ring'; 5 = 'LAN remote'; 6 = 'power switch'; 7 = 'PCI PME#'; 8 = 'AC power restored' }
    $wake = [int](Get-CimInstance Win32_ComputerSystem).WakeUpType
    if ($wakeNames.ContainsKey($wake)) {
        $r = AP -t local sys
        Check 'sys: what started the PC is the SMBIOS wake-up type Windows reports' ($r.Out -match "(?m)^boot\s.*started by: $([regex]::Escape($wakeNames[$wake]))") "Windows: $wake / $(($r.Out -split "`n") -match '^boot')"
    }

    $r = AP -t local drivers --all
    $runningDrivers = @(Get-CimInstance Win32_SystemDriver -Filter "State='Running'").Count
    if ($r.Out -match '^(\d+) kernel drivers running as services') { Check 'drivers: as many running drivers as Windows lists' (Near ([double]$Matches[1]) $runningDrivers 0 3) "got $($Matches[1]), Windows $runningDrivers" } else { Check 'drivers summary line' $false $r.Out }
    $tcpip = Get-Item "$env:WINDIR\System32\drivers\tcpip.sys"
    $tv = $tcpip.VersionInfo
    $r = AP -t local drivers --grep '^tcpip$'
    Check 'drivers: a driver''s version, date and path are its file''s' ($r.Out -match "(?m)^tcpip\s+$($tv.FileMajorPart)\.$($tv.FileMinorPart)\.$($tv.FileBuildPart)\.$($tv.FilePrivatePart)\s+$($tcpip.LastWriteTime.ToString('yyyy-MM-dd'))\s.*Microsoft.*$([regex]::Escape($tcpip.FullName))") $r.Out
    $r = AP -t local drivers
    Check 'drivers: without --all, the non-Microsoft ones and how many were left out' ($r.Out -match '^(\d+) kernel drivers running as services; (\d+) not from Microsoft .*?, (\d+) from Microsoft left out' -and [int]$Matches[2] + [int]$Matches[3] -eq [int]$Matches[1]) ($r.Out -split "`n" | Select-Object -First 1)

    $pnp = @(Get-PnpDevice -PresentOnly)
    # Pictures a second: a window that draws a new one every 50 ms and stands still for 400 ms after every 40th.
    if (-not $SkipInput) {
        $fpsScript = Join-Path $work 'fps.ps1'
        @"
Add-Type -ReferencedAssemblies System.Windows.Forms, System.Drawing @'
using System; using System.Diagnostics; using System.Drawing; using System.Windows.Forms; using System.Threading;
public class F : Form { int n; public F() { Text = "ApFps"; ClientSize = new Size(400, 300); DoubleBuffered = true; StartPosition = FormStartPosition.Manual; Location = new Point(100, 100); }
 protected override bool ShowWithoutActivation { get { return true; } }
 protected override void OnPaint(PaintEventArgs e) { e.Graphics.Clear(Color.FromArgb(n * 37 % 255, n * 91 % 255, 80)); }
 public static void Go(int seconds, string ready) { var f = new F(); f.TopMost = true; f.Show(); System.IO.File.WriteAllText(ready, "1"); timeBeginPeriod(1); var w = Stopwatch.StartNew(); double next = 0; int round = 0;
  while (w.Elapsed.TotalSeconds < seconds) { Application.DoEvents(); if (w.Elapsed.TotalMilliseconds >= next) { f.n++; f.Refresh(); next += 50; if (++round % 40 == 0) { Thread.Sleep(400); next = w.Elapsed.TotalMilliseconds; } } Thread.Sleep(1); } }
 [System.Runtime.InteropServices.DllImport("winmm.dll")] static extern int timeBeginPeriod(int n); }
'@
[F]::Go(60, `$args[0])
"@ | Set-Content $fpsScript -Encoding UTF8
        $fpsApp = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$fpsScript`"", "`"$work\fps-ready.txt`"" -WindowStyle Hidden -PassThru; $script:extra += $fpsApp
        1..300 | ForEach-Object { if (-not (Test-Path "$work\fps-ready.txt")) { Start-Sleep -Milliseconds 200 } }
        $r = AP -t local fps --window 'ApFps' --for 8s
        if ($r.Out -match 'cannot be watched') { Write-Host "  skipped: $($r.Out.Trim())" -ForegroundColor Yellow }
        else {
            $long = @([regex]::Matches($r.Out, '(\d+) ms at [\d.]+s') | ForEach-Object { [int]$_.Groups[1].Value } | Where-Object { $_ -ge 350 })
            Check 'fps: the time between two pictures of a window that draws every 50 ms, and each time it stood still for 400 ms' ($r.Code -eq 0 -and $r.Out -match 'usually (4\d|5\d|6\d)\.\d ms apart' -and $long.Count -ge 3) $r.Out
        }
        Stop-Process -Id $fpsApp.Id -Force -ErrorAction SilentlyContinue
    }
    $r = AP -t local fps --window 'NoSuchWindowZz'
    Check 'fps of a window that is not there: an error' ($r.Code -ne 0 -and $r.Out -match 'no window matches') $r.Out

    # Sound: the playback devices Windows has, and (where there is one and nobody to hear it) a quiet tone with two breaks.
    $play = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render' -ErrorAction SilentlyContinue | Where-Object { $_.GetValue('DeviceState') -eq 1 })   # 1: active (Windows 11 shows a Bluetooth headset's two as one)
    $r = AP -t local audio --for 500ms
    if ((Get-Service AudioSrv -ErrorAction SilentlyContinue).Status -ne 'Running') { Check 'audio: no sound service, and it says so' ($r.Code -ne 0 -and $r.Out -match 'sound service|NO playback device') $r.Out }
    elseif ($play.Count -eq 0) { Check 'audio: no playback device, and it says so' ($r.Out -match 'NO playback device') $r.Out }
    else { $shownPlay = ([regex]::Matches($r.Out, '(?m)^play   ')).Count; Check 'audio: the playback devices Windows has, and not agentprobe itself' ($shownPlay -ge 1 -and $shownPlay -le $play.Count -and $r.Out -notmatch 'agentprobe\.exe') "Windows: $($play.Count) / $($r.Out)" }
    $r = AP -t local audio $helper.Id --for 300ms
    Check 'audio of a program that plays nothing: exit 1' ($r.Code -eq 1) "$($r.Code) $($r.Out)"
    if (-not $SkipInput -and $play.Count -gt 0) {
        $toneScript = Join-Path $work 'tone.ps1'
        @'
$rate = 48000; $ms = New-Object IO.MemoryStream; $w = New-Object IO.BinaryWriter $ms
$parts = @(@(1000,1),@(200,0),@(1000,1),@(100,0),@(800,1)); $n = [int](3100 * $rate / 1000)
$w.Write([Text.Encoding]::ASCII.GetBytes('RIFF')); $w.Write([int](36 + $n*2)); $w.Write([Text.Encoding]::ASCII.GetBytes('WAVEfmt ')); $w.Write([int]16); $w.Write([int16]1); $w.Write([int16]1); $w.Write([int]$rate); $w.Write([int]($rate*2)); $w.Write([int16]2); $w.Write([int16]16); $w.Write([Text.Encoding]::ASCII.GetBytes('data')); $w.Write([int]($n*2))
$i = 0; foreach ($p in $parts) { for ($k = 0; $k -lt $p[0]*$rate/1000; $k++) { $w.Write([int16]($p[1] * 328 * [Math]::Sin(2*[Math]::PI*440*$i/$rate))); $i++ } }
$ms.Position = 0; $sp = New-Object Media.SoundPlayer $ms; Set-Content '__WORK__\tone-ready.txt' 1
while (-not (Test-Path '__WORK__\tone-go.txt')) { Start-Sleep -Milliseconds 20 }; $sp.PlaySync(); Start-Sleep 20
'@.Replace('__WORK__', $work) | Set-Content $toneScript -Encoding UTF8
        $toner = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$toneScript`"" -WindowStyle Hidden -PassThru; $script:extra += $toner
        1..300 | ForEach-Object { if (-not (Test-Path "$work\tone-ready.txt")) { Start-Sleep -Milliseconds 200 } }
        Start-Process powershell -ArgumentList '-NoProfile', '-Command', "Start-Sleep 1; Set-Content '$work\tone-go.txt' 1" -WindowStyle Hidden
        $r = AP -t local audio $toner.Id --for 10s
        Check 'audio: the level of a tone, and both breaks in it with their length' ($r.Code -eq 0 -and $r.Out -match '-(39|40|41) dB; from .* with 2 silences in between: (19\d|20\d) ms at \S+s, (9\d|10\d) ms at ') $r.Out
        Stop-Process -Id $toner.Id -Force -ErrorAction SilentlyContinue
    }

    $r = AP -t local devices
    if ($r.Out -match '^(\d+) devices present, (\d+) with a problem') {
        Check 'devices: as many present devices as Get-PnpDevice' (Near ([double]$Matches[1]) $pnp.Count 0 2) "got $($Matches[1]), Windows $($pnp.Count)"
        $problems = @($pnp | Where-Object { $_.ConfigManagerErrorCode -ne 0 }).Count
        Check 'devices: as many with a problem as Windows' ([int]$Matches[2] -eq $problems) "got $($Matches[2]), Windows $problems"
    } else { Check 'devices summary line' $false $r.Out }
    $link = $pnp | Where-Object InstanceId -like 'PCI\*' | ForEach-Object {
        $p = @(Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_PciDevice_CurrentLinkSpeed, DEVPKEY_PciDevice_CurrentLinkWidth -ErrorAction SilentlyContinue)
        if ($p.Count -eq 2 -and $p[0].Data -and $p[1].Data) { [pscustomobject]@{ Id = $_.InstanceId; Speed = $p[0].Data; Width = $p[1].Data } }
    } | Select-Object -First 1
    if ($link) {
        $r = AP -t local devices --grep "^$([regex]::Escape($link.Id))$" --long
        Check 'devices --long: the PCIe link is the one Windows reports' ($r.Out -match "(?m)^\s+link\s+PCIe Gen$($link.Speed) x$($link.Width),") "$($link.Id) Gen$($link.Speed) x$($link.Width): $($r.Out)"
    }
    # The PCIe tree: as many root ports as Windows has devices of that type, and the link of a device under one.
    $rootPorts = @($pnp | Where-Object InstanceId -like 'PCI\*' | Where-Object { (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_PciDevice_DeviceType -ErrorAction SilentlyContinue).Data -eq 8 })
    $r = AP -t local devices --pcie
    if ($rootPorts.Count -eq 0) { Check 'devices --pcie: no root port, and it says so' ($r.Code -eq 0 -and $r.Out -match 'no PCI Express root port is present') $r.Out }
    else {
        Check 'devices --pcie: as many root ports as Windows lists' ($r.Code -eq 0 -and $r.Out -match "^$($rootPorts.Count) PCI Express root ports") ($r.Out -split "`n" | Select-Object -First 1)
        if ($link) { Check 'devices --pcie: a device with a link is in the tree, with that link' ($r.Out -match "(?m)^\s+.+\s+PCIe Gen$($link.Speed) x$($link.Width),") $r.Out }
    }

    # Devices Windows remembers but that are not plugged in now: as many as Get-PnpDevice counts in the class with the most.
    $allPnp = @(Get-PnpDevice)
    $goneClass = $allPnp | Where-Object { -not $_.Present -and $_.Class } | Group-Object Class | Sort-Object Count -Descending | Select-Object -First 1
    if ($goneClass) {
        $r = AP -t local devices --history --class $goneClass.Name --max 1000
        $inClass = @($allPnp | Where-Object Class -eq $goneClass.Name)
        Check "devices --history: present and not present devices of class $($goneClass.Name) as Get-PnpDevice counts them" ($r.Out -match '; (\d+) match \((\d+) present, (\d+) not present\)' -and [int]$Matches[3] -eq $goneClass.Count -and [int]$Matches[2] -eq @($inClass | Where-Object Present).Count) "Windows: $(@($inClass | Where-Object Present).Count) present, $($goneClass.Count) not / $(($r.Out -split "`n")[0])"
        Check 'devices --history: a device that is not present says so, with when it last arrived and was removed' ($r.Out -match '(?m)\snot present \(last arrived [^,]+, last removed [^)]+\)') ($r.Out -split "`n" | Select-Object -First 3)
    } else { Write-Host '  skipped: Windows remembers no device that is not present' -ForegroundColor Yellow }
    $r = AP -t local devices --history
    Check 'devices --history without --grep or --class asks which devices (exit 2)' ($r.Code -eq 2 -and $r.Out -match '--class') $r.Out

    # Displays and monitors: what sys and display say against Windows' own lists.
    Add-Type -AssemblyName System.Windows.Forms
    $screens = @([System.Windows.Forms.Screen]::AllScreens)
    $presentMonitors = @(Get-PnpDevice -Class Monitor -PresentOnly -ErrorAction SilentlyContinue)
    $goneMonitors = @(Get-PnpDevice -Class Monitor -ErrorAction SilentlyContinue | Where-Object { -not $_.Present })
    $edidNames = @(Get-CimInstance -Namespace root\wmi WmiMonitorID -ErrorAction SilentlyContinue | Where-Object Active | ForEach-Object { -join ($_.UserFriendlyName | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ }) } | Where-Object { $_ })
    $r = AP -t local display
    Check 'display: one block per display Windows has, with its size and place' ($r.Code -eq 0 -and @($r.Out -split "`n" | Where-Object { $_ -match '^display \d+  ' }).Count -eq $screens.Count -and @($screens | Where-Object { $r.Out -notmatch "(?m)^display \d+  $([regex]::Escape($_.DeviceName))  $($_.Bounds.Width)x$($_.Bounds.Height) at $($_.Bounds.X),$($_.Bounds.Y)" }).Count -eq 0) $r.Out
    Check 'display: as many monitors present, and as many remembered but not connected, as Device Manager lists' ($r.Out -match "(?m)^monitors  $($presentMonitors.Count) present in Device Manager; " -and $(if ($goneMonitors.Count -eq 0) { $r.Out -match 'no other monitor remembered' } else { $r.Out -match 'remembered but NOT connected now: ' })) ($r.Out -split "`n" | Where-Object { $_ -match '^monitors' })
    $sys = (AP -t local sys).Out
    $displayLine = ($sys -split "`n" | Where-Object { $_ -match '^display ' }) -join ' '
    Check 'sys and display: every monitor name in the EDIDs Windows read is on the display line' (@($edidNames | Where-Object { -not $displayLine.Contains($_) -or -not $r.Out.Contains($_) }).Count -eq 0) "EDID: $($edidNames -join ', ') / $displayLine"
    if ($presentMonitors.Count -gt 0) {
        Check 'sys: no NO MONITOR while a monitor is present' ($displayLine -notmatch 'NO MONITOR' -and $r.Out -notmatch 'NO MONITOR') $displayLine
        if (-not [System.Windows.Forms.SystemInformation]::TerminalServerSession) {
            Check 'display: desktop duplication gives frames on every display of a PC with a monitor' (@($r.Out -split "`n" | Where-Object { $_ -match '^\s+capture\s+desktop duplication works: first frame after \d+ ms' }).Count -eq $screens.Count) ($r.Out -split "`n" | Where-Object { $_ -match 'capture' })
        }
    } else {
        Check 'sys and display: NO MONITOR when no monitor device is present' ($displayLine -match 'NO MONITOR' -and $r.Out -match '(?m)^! NO MONITOR') $displayLine
    }

    # A hang Windows recorded: its pid, how long it had run and its hang type are the event's.
    $hang = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Application Hang'; Id = 1002 } -MaxEvents 1 -ErrorAction SilentlyContinue
    if ($hang -and $hang.TimeCreated -gt (Get-Date).AddDays(-60)) {
        $hx = [xml]$hang.ToXml(); $hd = @{}; foreach ($d in $hx.Event.EventData.Data) { $hd[$d.Name] = $d.'#text' }
        $hangPid = [Convert]::ToInt32(($hd['ProcessId'] -replace '^0x', ''), 16)
        $r = AP -t local crashes --since '60d' --max 200 $hd['AppName']
        $line = [string](($r.Out -split "`n" | Where-Object { $_ -match "^$([regex]::Escape($hang.TimeCreated.ToString('MM-dd HH:mm:ss'))) HANG " }) | Select-Object -First 1)
        Check 'crashes: a HANG has the pid and hang type of its event, and how long the process had run' ($line -match "\(pid $hangPid; it had run [^;]+; hang type $([regex]::Escape($hd['HangType']))") "$($hd['HangType']) pid $hangPid / $line"
    } else { Write-Host '  skipped: no application hang recorded in the last 60 days' -ForegroundColor Yellow }

    $r = AP -t local sensors
    Check 'sensors: answers, and says what it cannot read' ($r.Code -eq 0 -and $r.Out -match '(?m)^not readable here: voltages') $r.Out
    foreach ($z in @(Get-CimInstance Win32_PerfFormattedData_Counters_ThermalZoneInformation -ErrorAction SilentlyContinue) | Select-Object -First 2) {
        $celsius = $z.Temperature - 273.15
        if ($r.Out -match "(?m)^thermal\s+ACPI $([regex]::Escape($z.Name)): (-?[\d.]+)") { Check "sensors: thermal zone $($z.Name) as its counter says" (Near ([double]$Matches[1]) $celsius 0 3) "got $($Matches[1]), counter $celsius" }
        else { Check "sensors: thermal zone $($z.Name)" $false $r.Out }
    }
    if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        foreach ($d in @(Get-PhysicalDisk)) {
            $t = ($d | Get-StorageReliabilityCounter).Temperature
            if ($t -gt 0 -and $r.Out -match "(?m)^disk\s+PhysicalDrive$($d.DeviceId) .*?: (\d+)") { Check "sensors: disk $($d.DeviceId) temperature as Windows reports it" (Near ([double]$Matches[1]) $t 0 3) "got $($Matches[1]), Windows $t" }
        }
    }

    # ------------------------------------------------------------------ files
    Write-Host "`nfiles"
    $file = Join-Path $work 'lines.txt'
    1..500 | ForEach-Object { "line $_ value=$($_ * 7)" } | Set-Content $file -Encoding UTF8
    Check 'read --tail 3' ((AP -t local read $file --tail 3).Out.Trim() -eq "line 498 value=3486`nline 499 value=3493`nline 500 value=3500") ''
    Check 'read --head 2' ((AP -t local read $file --head 2).Out.Trim() -eq "line 1 value=7`nline 2 value=14") ''
    Check 'read --lines 100-101 numbers the lines' ((AP -t local read $file --lines 100-101).Out.Trim() -eq "100: line 100 value=700`n101: line 101 value=707") ''
    $g = (AP -t local read $file --grep 'value=35$').Out.Trim()
    Check 'read --grep returns exactly the match' ($g -eq '5: line 5 value=35') $g


    # An option of agentprobe after the command would be sent to the target as part of the command: refused, with the way to write it.
    $r = AP -t local exec 'Write-Output must-not-run' --full
    Check 'exec: an agentprobe option after the command is refused, not sent along as part of the command' ($r.Code -eq 2 -and $r.Out -match "'--full' comes after the command" -and $r.Out -notmatch '(?m)^must-not-run') "$($r.Code) $($r.Out)"
    Check 'exec: the same text inside the quotes is the command''s own business' ((AP -t local exec 'Write-Output ok --full').Out -match '(?m)^ok$') ''


    # The firewall rules Windows keeps for programs of agentprobe workspaces, against what Windows has stored.
    $stored = @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules').PSObject.Properties | Where-Object { $_.Value -is [string] -and $_.Value -match '\|App=[^|]*\\agentprobe\\work-' })
    $r = AP -t local firewall leftovers
    if ($stored.Count -eq 0) { Check 'firewall leftovers: none stored, none listed' ($r.Code -eq 0 -and $r.Out -match '^no rule for a program in an agentprobe workspace') $r.Out }
    else { Check 'firewall leftovers lists as many rules as Windows has stored for workspace programs' ($r.Code -eq 0 -and $r.Out -match "(?m)^(\.\.\. \d+ more\. )?$($stored.Count) rules? for programs in agentprobe workspaces") "stored: $($stored.Count)`n$($r.Out)" }

    # The lines of a time span: from the first time up to, not including, the second; a line without a time
    # (a stack trace) belongs to the line before it.
    $timed = Join-Path $work 'timed.log'
    @('2026-01-01 11:59:59 before', '2026-01-01 12:02:00 first', '   at Some.Frame()', '[12:03:30.250] middle', '2026-01-01 12:04:59 last', '2026-01-01 12:05:00 after', 'no time, after', '1/1/2026 1:03:00 PM afternoon') | Set-Content $timed -Encoding UTF8
    $r = AP -t local read $timed --between 12:02 12:05
    Check 'read --between: the lines from the first time up to the second, with the lines that belong to them' ($r.Out.Trim() -eq "2: 2026-01-01 12:02:00 first`n3:    at Some.Frame()`n4: [12:03:30.250] middle`n5: 2026-01-01 12:04:59 last") $r.Out
    $r = AP -t local read --between 12:02-12:05 $timed --grep 'first|after'
    Check 'read --between combines with --grep' ($r.Out.Trim() -eq '2: 2026-01-01 12:02:00 first') $r.Out
    $r = AP -t local read $timed --between 23:00 00:30
    Check 'read --between with nothing in the span: says what span the file does cover' ($r.Out -match 'no line from 23:00:00 up to 00:30:00' -and $r.Out -match 'run from 11:59:59 to 13:03:00') $r.Out
    $r = AP -t local read $timed --between 13:00 13:10
    Check 'read --between reads a 12-hour clock (1:03:00 PM is 13:03)' ($r.Out.Trim() -eq '8: 1/1/2026 1:03:00 PM afternoon') $r.Out
    $r = AP -t local read $timed --between 12:02 12:05 --lines 3-4
    Check 'read --between --lines: a line range that starts on a line without a time still knows whose line it is' ($r.Out.Trim() -eq "3:    at Some.Frame()`n4: [12:03:30.250] middle") $r.Out
    $r = AP -t local read $file --between 12:00 13:00
    Check 'read --between on a file without times says so, not "no lines"' ($r.Out -match 'no line of this file has a time of day') $r.Out

    # --since: from a time of day on (it used to be ignored without a word, and the whole file came back).
    $r = AP -t local read $timed --since 12:04:59
    $sinceLines = ($r.Out -split "`n" | Where-Object { $_ -match '^\d+: ' }) -join "`n"
    $laterNote = $r.Out -match 'is later than the target''s clock'
    Check 'read --since HH:MM:SS: the lines from that time on, with the lines that belong to them (and a note when that time is later than the clock)' ($sinceLines -eq "5: 2026-01-01 12:04:59 last`n6: 2026-01-01 12:05:00 after`n7: no time, after`n8: 1/1/2026 1:03:00 PM afternoon" -and $laterNote -eq ((Get-Date).TimeOfDay -lt [TimeSpan]'12:03:59')) $r.Out
    $now = Get-Date
    if ($now.TimeOfDay.TotalMinutes -gt 40) {
        $recent = Join-Path $work 'recent.log'
        @("$($now.AddMinutes(-30).ToString('HH:mm:ss')) old", "$($now.AddMinutes(-2).ToString('HH:mm:ss')) new") | Set-Content $recent -Encoding UTF8
        $r = AP -t local read $recent --since 10m
        Check 'read --since 10m: counts back from the clock' ($r.Out -match '(?m)^2: .* new\s*$' -and $r.Out -notmatch ' old' -and $r.Out -match "--since 10m: lines from") $r.Out
    }
    $r = AP -t local read $timed --since 7:4x
    Check 'read --since that is neither a time nor a length of time: an error, nothing read' ($r.Code -eq 2 -and $r.Out -match "--since wants a time of day .* '7:4x' is neither") "$($r.Code) $($r.Out)"
    $r = AP -t local read $timed --sinze 10m
    Check 'an option a command does not take is refused (exit 2), not ignored' ($r.Code -eq 2 -and $r.Out -match "read: unknown option '--sinze'\. Nothing was run") "$($r.Code) $($r.Out)"
    $r = AP -t local wait --exit 1 --timeout soon
    Check 'a duration that is not one is refused (exit 2), not replaced by the default' ($r.Code -eq 2 -and $r.Out -match "--timeout wants a length of time .* 'soon' is not one") "$($r.Code) $($r.Out)"
    $r = AP -t local ls $work --top many
    Check 'a number that is not one is refused (exit 2)' ($r.Code -eq 2 -and $r.Out -match "--top wants a whole number; 'many'") "$($r.Code) $($r.Out)"
    $r = AP -t local read $timed --grep -- --sinze
    Check 'an unknown option after an option whose value is -- is still found and refused' ($r.Code -eq 2 -and $r.Out -match "unknown option '--sinze'" -and $r.Out -match '--option=value') "$($r.Code) $($r.Out)"
    $r = AP -t local screenshot --scale '0,5' --stats
    Check 'a decimal number written with a comma is refused, not taken as 1' ($r.Code -eq 2 -and $r.Out -match "--scale wants a number like 0\.5; '0,5'") "$($r.Code) $($r.Out)"
    $r = AP -t local key --no-watch
    Check 'key takes --no-watch (it is not refused as an unknown option)' ($r.Code -eq 2 -and $r.Out -match 'which key\?' -and $r.Out -notmatch 'unknown option') "$($r.Code) $($r.Out)"
    # What a command does not take is refused before anything is done; what it takes is in the answer.
    $r = AP stop --if-idel
    Check 'stop: an option it does not know is refused (it would stop without the condition)' ($r.Code -eq 2 -and $r.Out -match "unknown option '--if-idel'\. Nothing was done\. It takes: --if-idle") "$($r.Code) $($r.Out)"
    $r = AP list --al
    Check 'list: an unknown option is refused' ($r.Code -eq 2 -and $r.Out -match "unknown option '--al'") "$($r.Code) $($r.Out)"
    foreach ($c in 'list', 'stop', 'share', 'update', 'setup', 'name', 'push', 'compare', 'mcp') {
        $asked = AP $c --help; $help = AP help $c
        Check "$c --help explains the command and does nothing, as help $c" ($asked.Code -eq 0 -and $help.Code -eq 0 -and $asked.Out -match "^$c\b" -and $asked.Out -eq $help.Out) "$($asked.Code) $($asked.Out)"
    }
    $r = AP -t local boots --system
    Check 'an option of another command that the usage text only mentions is refused, with the ones it takes' ($r.Code -eq 2 -and $r.Out -match "boots: unknown option '--system'\. Nothing was run\. It takes: .*--since") "$($r.Code) $($r.Out)"
    $r = AP -t local ps -x
    Check 'an unknown option with one dash is refused, not dropped' ($r.Code -eq 2 -and $r.Out -match "ps: unknown option '-x'") "$($r.Code) $($r.Out)"
    $r = AP -t local ls $work -r --top 3
    Check 'a one-letter option that a command does take still works' ($r.Code -eq 0) "$($r.Code) $($r.Out)"
    $r = AP -t local ps --sort
    Check 'an option without its value is refused, not replaced by the default' ($r.Code -eq 2 -and $r.Out -match '--sort needs a value') "$($r.Code) $($r.Out)"
    $r = AP ps -t
    Check '-t without a name is refused (the command would run on whatever PC there is)' ($r.Code -eq 2 -and $r.Out -match '-t needs the name of a PC') "$($r.Code) $($r.Out)"
    $r = AP pss
    Check 'an unknown command names the ones close to it' ($r.Code -eq 2 -and $r.Out -match "Unknown command 'pss'\. Close to it: ps") "$($r.Code) $($r.Out)"
    $r = AP compare all local
    Check 'compare: several PCs on one side are refused, not laid over each other' ($r.Code -eq 2 -and $r.Out -match 'each side is one PC') "$($r.Code) $($r.Out)"
    $r = AP compare local --dir 'C:\No Such Folder ApVerify'
    Check 'compare: a folder that neither PC has is said, not compared as two empty ones' ($r.Code -eq 2 -and $r.Out -match 'on both PCs: .*No Such Folder') "$($r.Code) $($r.Out)"

    foreach ($c in @(@('compare', 'local', '--grep', '('), @('-t', 'local', 'reg', 'HKCU\Environment', '--grep', '('))) {
        $r = AP @c
        Check "$($c -join ' '): a pattern that cannot be read is refused, not answered with nothing" ($r.Code -eq 2 -and $r.Out -match 'bad --grep pattern') "$($r.Code) $($r.Out)"
    }
    $r = AP -t local expect "--looks-like=$work\no-baseline.png"
    Check 'expect --looks-like=FILE is compared like --looks-like FILE (it passed without looking)' ($r.Code -eq 2 -and $r.Out -match 'does not exist on this PC') "$($r.Code) $($r.Out)"

    $r = AP -t local type --no-watch
    Check 'type: --no-watch is not text (with nothing else, there is no text)' ($r.Code -eq 2 -and $r.Out -match 'no text') "$($r.Code) $($r.Out)"
    $r = AP -t local type 'probe-text' --no-watch --window 'Notepad'
    Check 'type with another command''s option (--window): refused before anything is typed' ($r.Code -eq 2 -and $r.Out -match "'--window' is an option of other commands, not of type: nothing was typed" -and $r.Out -match 'type -- <text>') "$($r.Code) $($r.Out)"
    $r = AP -t local wait --exit 1 --timeout 1h30m
    Check 'a length of time in several parts (1h30m) is taken' ($r.Code -eq 0) "$($r.Code) $($r.Out)"
    $r = AP -t local screenshot --region 0 0 40 30 --stats
    Check 'screenshot --region as four words (PowerShell can split X,Y,W,H): the same as with commas' ($r.Code -eq 0 -and $r.Out -match 'the region 0,0 40x30') "$($r.Code) $($r.Out)"

    # --lines: an open end, lines the file does not have, and what is no range (98- was read as line 98 alone).
    $r = AP -t local read $file --lines 499-
    Check 'read --lines 499-: from that line to the end' ($r.Out.Trim() -eq "499: line 499 value=3493`n500: line 500 value=3500") $r.Out
    $r = AP -t local read $file --lines 600-700
    Check 'read --lines past the end says how many lines the file has, not "[empty]"' ($r.Out -match 'the file has 500 lines' -and $r.Out -notmatch '\[empty\]') $r.Out
    $r = AP -t local read $file --lines 98:99
    Check 'read --lines that is no range is refused' ($r.Code -eq 2 -and $r.Out -match "'98:99' is none of them") "$($r.Code) $($r.Out)"

    # The half of the day in front of the time, as Korean Windows writes it (every one of these was read as AM).
    $half = Join-Path $work 'half.log'
    @('2026-01-01 오전 12:01:00 midnight', '2026-01-01 오전 9:05:00 morning', '2026-01-01 오후 12:30:00 noon', '2026-01-01 오후 1:05:03 one', '2026-01-01 PM 1:06:00 two', '2026-01-01 오후 13:07:00 three') | Set-Content $half -Encoding UTF8
    $seen = @(@('00:00', '01:00'), @('09:00', '10:00'), @('12:00', '13:00'), @('13:00', '14:00')) | ForEach-Object { (([regex]::Matches((AP -t local read $half --between $_[0] $_[1]).Out, '(?m)^\d(?=: )')) | ForEach-Object { $_.Value }) -join '' }
    Check 'read --between: AM and PM, also in Korean, are read in front of the time too (12 AM is midnight, 12 PM noon)' (($seen -join ' ') -eq '1 2 3 456') ($seen -join ' ')

    # A date of another year, a folder that may not be listed, and values that were passed over without a word.
    $oldDir = Join-Path $work 'olddates'; New-Item -ItemType Directory "$oldDir\closed" | Out-Null
    Set-Content "$oldDir\old.txt" 'x'; (Get-Item "$oldDir\old.txt").LastWriteTime = [DateTime]'2019-03-04 05:06:07'
    Set-Content "$oldDir\closed\in.txt" 'x'
    Check 'ls and stat: a date of another year is shown with the year' ((AP -t local ls $oldDir).Out -match '2019-03-04 05:06:07\s+old\.txt' -and (AP -t local stat "$oldDir\old.txt").Out -match 'modified\s+2019-03-04 05:06:07') (AP -t local ls $oldDir).Out
    [void](& icacls "$oldDir\closed" /deny '*S-1-1-0:(RD)')
    try {
        $r = AP -t local ls "$oldDir\closed"; $st = AP -t local stat "$oldDir\closed"
        Check 'ls and stat of a folder that may not be listed: an error, not an empty folder' ($r.Code -ne 0 -and $r.Out -match 'cannot be read' -and $r.Out -notmatch '0 entries' -and $st.Code -ne 0 -and $st.Out -match 'cannot be read' -and $st.Out -notmatch '0 files') "$($r.Code) $($r.Out)`n$($st.Code) $($st.Out)"
        $r = AP -t local ls $oldDir -r; $st = AP -t local stat $oldDir
        Check 'ls -r and stat of a folder say how many folders below could not be read, and which' ($r.Code -eq 0 -and $r.Out -match '1 folder below could NOT be read: closed\\' -and $st.Out -match '1 files, .*1 folder below could NOT be read: closed\\') "$($r.Out)`n$($st.Out)"
    }
    finally { [void](& icacls "$oldDir\closed" /remove:d '*S-1-1-0') }
    $r = AP -t local ls $work --glob 'olddates\*.txt'
    Check 'ls --glob with a folder in it looks in that folder, and names it' ($r.Code -eq 0 -and $r.Out -match 'olddates  \(1 entries' -and $r.Out -match 'old\.txt') "$($r.Code) $($r.Out)"
    $r = AP -t local ls $work --sort date
    Check 'ls --sort with an order it does not know is refused' ($r.Code -eq 2 -and $r.Out -match "'date' is none of them") "$($r.Code) $($r.Out)"
    $r = AP -t local net --pid abc
    Check 'net --pid that is not a number is refused, not answered with every listener' ($r.Code -eq 2 -and $r.Out -match "--pid wants a whole number; 'abc'" -and $r.Out -notmatch 'LISTEN') "$($r.Code) $($r.Out)"
    $r = AP -t local locks "$work\no-such-file.txt"
    Check 'locks: a path that does not exist is said, not "not held open"' ($r.Code -ne 0 -and $r.Out -match 'does not exist' -and $r.Out -notmatch 'not held') "$($r.Code) $($r.Out)"

    # http: a body in a code page, one that is longer than is printed, and a file that cannot be written. The last
    # two were "no answer" (exit 7) from a service that had answered.
    $pagePort = 48679
    $pageScript = Join-Path $work 'pages.ps1'
    @'
param([int]$Port)
$l = New-Object System.Net.HttpListener; $l.Prefixes.Add("http://127.0.0.1:$Port/"); $l.Start()
while ($true) {
    $c = $l.GetContext()
    try {
        if ($c.Request.Url.AbsolutePath -eq '/big') { $b = New-Object byte[] 1048576; 1..66 | ForEach-Object { $c.Response.OutputStream.Write($b, 0, $b.Length) } }
        else { $c.Response.ContentType = 'text/plain; charset=euc-kr'; [byte[]]$b = 0xC7, 0xD1, 0xB1, 0xDB; $c.Response.OutputStream.Write($b, 0, 4) }
        $c.Response.Close()
    } catch { }   # the client has read enough and hung up
}
'@ | Set-Content $pageScript -Encoding UTF8
    $pages = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Quote $pageScript), '-Port', $pagePort -WindowStyle Hidden -PassThru
    $script:extra += $pages
    Wait-Until { $pages.HasExited -or (AP -t local http "http://127.0.0.1:$pagePort/").Code -eq 0 }
    $r = AP -t local http "http://127.0.0.1:$pagePort/"
    Check 'http: a body in EUC-KR is read as that' ($r.Code -eq 0 -and $r.Out.Contains('한글') -and $r.Out -notmatch 'not UTF-8') "$($r.Code) $($r.Out)"
    $r = AP -t local http "http://127.0.0.1:$pagePort/big"
    Check 'http: a body over the limit is said to be that, not "no answer"' ($r.Code -eq 2 -and $r.Out -match 'answered 200' -and $r.Out -match 'more than 64M' -and $r.Out -notmatch 'no answer') "$($r.Code) $($r.Out)"
    $r = AP -t local http "http://127.0.0.1:$pagePort/" --save $oldDir
    Check 'http --save to what cannot be written: that is the error, not "no answer"' ($r.Code -eq 2 -and $r.Out -match 'answered 200' -and $r.Out -match 'cannot be written' -and $r.Out -notmatch 'no answer') "$($r.Code) $($r.Out)"
    Stop-Process -Id $pages.Id -Force -ErrorAction SilentlyContinue

    # What a shortcut starts, compared with what was written into it.
    $lnk = Join-Path $work 'ApVerify Shortcut.lnk'
    $shell = New-Object -ComObject WScript.Shell
    $sc = $shell.CreateShortcut($lnk); $sc.TargetPath = "$env:WINDIR\System32\winver.exe"; $sc.Arguments = '--alpha "two words"'; $sc.WorkingDirectory = $env:WINDIR; $sc.Save()
    $r = AP -t local stat $lnk
    Check 'stat on a shortcut: its target, arguments and start folder' ($r.Out -match "(?m)^\s+shortcut\s+target\s+$([regex]::Escape("$env:WINDIR\System32\winver.exe"))\s*$" -and $r.Out -match '(?m)^\s+arguments --alpha "two words"\s*$' -and $r.Out -match "(?m)^\s+start in\s+$([regex]::Escape($env:WINDIR))\s*$") $r.Out

    # A file in this PC's own ANSI code page: 949 on Korean Windows, 1252 on Western European ones, and so on.
    $acp = [int](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\CodePage').ACP
    if ($acp -eq 65001) {
        Write-Host '  skipped: the ANSI code page of this PC is UTF-8, so there is no separate ANSI decoding to check.' -ForegroundColor Yellow
    } else {
        $ansi = [Text.Encoding]::GetEncoding($acp)
        $sample = switch ($acp) { 949 { '한글 줄' } 932 { '日本語の行' } 936 { '中文行' } 950 { '中文行' } default { 'line ' + $ansi.GetString([byte[]](0xE0..0xE5)) } }
        $ansiFile = Join-Path $work 'ansi.txt'
        [IO.File]::WriteAllBytes($ansiFile, $ansi.GetBytes("$sample`r`nsecond"))
        $shown = (AP -t local read $ansiFile).Out
        Check "read decodes a file in the system ANSI code page (cp$acp)" ($shown.Contains($sample)) "expected '$sample', got: $shown"
    }
    $utf16 = Join-Path $work 'utf16.txt'; [IO.File]::WriteAllText($utf16, "유니코드 줄`r`nx", [Text.Encoding]::Unicode)
    Check 'read decodes UTF-16' ((AP -t local read $utf16).Out -match '유니코드 줄') ''

    $r = AP -t local stat $Exe
    $hash = (Get-FileHash $Exe -Algorithm SHA256).Hash.ToLower()
    Check 'stat sha256' ($r.Out -match $hash) ''
    Check 'stat image kind' ($r.Out -match 'x64 native console EXE') $r.Out
    Check 'stat size' ($r.Out -match "size\s+$((Get-Item $Exe).Length) ") ''

    # stat --strings: a .NET string literal (with Korean) at the offset given, and UTF-8 / UTF-16 text in a binary.
    $lit = Join-Path $work 'ApVerifyLiterals.dll'
    Add-Type -TypeDefinition 'public static class ApVerifyLiterals { public static string Text() { return "ApVerify literal \uD55C\uAE00 text"; } }' -OutputAssembly $lit -OutputType Library
    $hangul = "$([char]0xD55C)$([char]0xAE00)"
    $r = AP -t local stat $lit --strings 'ApVerify literal'
    if ($r.Out -match '(?m)^\s+0x([0-9A-F]{8})\s+#US\s+"ApVerify literal (.+) text"') {
        $shownText = $Matches[2]
        $atOffset = [Text.Encoding]::Unicode.GetString([IO.File]::ReadAllBytes($lit), [Convert]::ToInt32($Matches[1], 16), 48)
        Check 'stat --strings: a .NET string literal, its Korean intact, at the offset given' ($shownText -eq $hangul -and $atOffset -eq "ApVerify literal $hangul text") "$atOffset / $($r.Out)"
    } else { Check 'stat --strings finds a .NET string literal' $false $r.Out }
    $blob = Join-Path $work 'blob.bin'
    $utf8 = [Text.Encoding]::UTF8.GetBytes("ApVerify utf8 $hangul line")
    [IO.File]::WriteAllBytes($blob, [byte[]](@(0, 1, 2, 3) + $utf8 + @(0, 0, 0) + [Text.Encoding]::Unicode.GetBytes('ApVerify wide line') + @(0, 0, 9)))
    $r = AP -t local stat $blob --strings 'ApVerify'
    Check 'stat --strings: UTF-8 and UTF-16 text in a binary, each at its offset' ($r.Out -match '2 different texts match' -and $r.Out -match "(?m)^\s+0x00000004\s+utf8\s+`"ApVerify utf8 $hangul line`"" -and $r.Out -match "(?m)^\s+0x$('{0:X8}' -f (4 + $utf8.Length + 3))\s+utf16\s+`"ApVerify wide line`"") $r.Out

    $locked = Join-Path $work 'locked.bin'; $fs = [IO.File]::Open($locked, 'Create', 'ReadWrite', 'None')
    $r = AP -t local locks $locked
    Check 'locks names the process holding the file' ($r.Out -match "pid $PID\)") $r.Out
    $fs.Close()
    Check 'locks reports a free file as free' ((AP -t local locks $locked).Out -match 'not held open') ''

    $r = AP -t local ls $work --sort size
    Check 'ls lists the folder' ($r.Out -match 'lines\.txt' -and $r.Out -match 'entries') $r.Out

    # A 70 MB log with the only interesting line at the very end, and Korean text throughout:
    # searching must cover all of it, and reading its tail must not garble multi-byte characters.
    $big = Join-Path $work 'big.log'
    $sw = New-Object IO.StreamWriter($big, $false, (New-Object Text.UTF8Encoding $false))
    for ($i = 1; $i -le 1100000; $i++) { $sw.Write('2026-01-01 12:00:00 정보 요청 처리 완료 request-id=' + $i + " ok`n") }
    $sw.Write("NEEDLE-AT-THE-END 오류 발생`n"); $sw.Close()
    $r = AP -t local read $big --grep 'NEEDLE-AT-THE-END'
    Check 'read --grep searches the whole of a 70 MB file' ($r.Out.Trim() -eq '1100001: NEEDLE-AT-THE-END 오류 발생') $r.Out.Substring(0, [Math]::Min(120, $r.Out.Length))
    $r = AP -t local read $big --grep 'request-id=1000000 '
    Check 'read --grep reports the right line number deep in the file' ($r.Out.Trim() -match '^1000000: ') $r.Out.Substring(0, [Math]::Min(80, $r.Out.Length))
    $r = AP -t local read $big --tail 2
    Check 'read --tail on a big file returns exactly the last lines' ($r.Out.Trim() -eq "2026-01-01 12:00:00 정보 요청 처리 완료 request-id=1100000 ok`nNEEDLE-AT-THE-END 오류 발생") $r.Out
    $r = AP -t local read $big
    Check 'read (no filter) of a big UTF-8 file: tail shown, no garbled text' ($r.Out -match 'NEEDLE-AT-THE-END 오류 발생' -and $r.Out -notmatch [char]0xFFFD -and $r.Out -match 'showing its last 200 lines') ''
    $r = AP -t local read $big --lines 500000-500001
    Check 'read --lines deep in a big file' ($r.Out.Trim() -eq "500000: 2026-01-01 12:00:00 정보 요청 처리 완료 request-id=500000 ok`n500001: 2026-01-01 12:00:00 정보 요청 처리 완료 request-id=500001 ok") $r.Out

    # kill must take down what was named, and nothing else unless --tree is given.
    $parent = Start-Process powershell -ArgumentList '-NoProfile', '-Command', 'Start-Process powershell -ArgumentList ''-NoProfile'',''-Command'',''Start-Sleep 300'' -WindowStyle Hidden; Start-Sleep 300' -WindowStyle Hidden -PassThru
    Wait-Until { $script:child = Get-CimInstance Win32_Process -Filter "ParentProcessId=$($parent.Id) AND Name='powershell.exe'" | Select-Object -First 1; $script:child }
    $child = $script:child
    if ($child) {
        $r = AP -t local kill --pid $parent.Id
        Start-Sleep 1
        Check 'kill --pid ends that process' ($r.Code -eq 0 -and -not (Get-Process -Id $parent.Id -ErrorAction SilentlyContinue)) $r.Out
        Check 'kill --pid leaves its children alone' ([bool](Get-Process -Id $child.ProcessId -ErrorAction SilentlyContinue)) ''
        Stop-Process -Id $child.ProcessId -Force -ErrorAction SilentlyContinue
    } else { Check 'kill test: child process started' $false ''; Stop-Process -Id $parent.Id -Force -ErrorAction SilentlyContinue }

    $r = AP -t local wait --job 99 --timeout 2s
    Check 'wait --job with an unknown job is an error, not success' ($r.Code -ne 0 -and $r.Code -ne 124) "$($r.Code) $($r.Out)"
    $l6 = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::IPv6Loopback, 0); $l6.Start(); $p6 = $l6.LocalEndpoint.Port
    Check 'wait --port sees an IPv6-only listener' ((AP -t local wait --port $p6 --timeout 3s).Code -eq 0) ''
    $l6.Stop()
    $r = AP share --trust 3F9A
    Check 'share --trust refuses a shortened key' ($r.Code -eq 2) "$($r.Code) $($r.Out)"
    # A typo of --read-only was ignored, and the PC shared with full control. (Tried with --dry-run, which shares nothing whatever becomes of the option.)
    $r = AP share --dry-run --lang en --readonly
    Check 'share refuses an option it does not have, and says which one was probably meant' ($r.Code -eq 2 -and $r.Out -match 'no option --readonly \(did you mean --read-only\?\)' -and $r.Out -match 'Nothing was shared') "$($r.Code) $($r.Out)"
    $r = AP share --dry-run --lang en --name --read-only
    Check 'share does not take an option for the value of the one before it' ($r.Code -eq 2 -and $r.Out -match '--name needs a value') "$($r.Code) $($r.Out)"

    # An app that never goes fully idle: the limit can be raised, and a timeout says what was measured.
    $r = AP -t local wait --idle $helper.Id --below 50 --timeout 15s
    Check 'wait --idle --below: an idle process is below the given limit' ($r.Code -eq 0 -and $r.Out -match 'below 50% of a core') "$($r.Code) $($r.Out)"
    $spin = Start-Process powershell -ArgumentList '-NoProfile', '-Command', 'while ($true) { }' -WindowStyle Hidden -PassThru
    $spin.PriorityClass = 'High'   # it gets its processor whatever else runs here
    $r = AP -t local wait --idle $spin.Id --below 20 --timeout 5s
    Stop-Process -Id $spin.Id -Force
    Check 'wait --idle --below: a busy process times out, and the message says what it used' ($r.Code -eq 124 -and $r.Out -match 'used (\d+)(\.\d+)?% of a core over the last' -and [double]$Matches[1] -gt 20) "$($r.Code) $($r.Out)"
    Check 'wait --below without --idle is an error' ((AP -t local wait --below 5 --timeout 1s).Code -notin 0, 124) ''

    # The managed heap, against a process whose objects are known: 321 kept in a static list, 500 dropped.
    $heapReady = Join-Path $work 'heap-ready.txt'
    $heapScript = "Add-Type 'public class ApVerifyLeak { public byte[] Data = new byte[1000]; } public static class ApVerifyHolder { public static System.Collections.Generic.List<ApVerifyLeak> Kept = new System.Collections.Generic.List<ApVerifyLeak>(); }'; 1..321 | ForEach-Object { [ApVerifyHolder]::Kept.Add((New-Object ApVerifyLeak)) }; 1..500 | ForEach-Object { `$null = New-Object ApVerifyLeak }; 'ready' | Set-Content '$heapReady'; Start-Sleep 7200"
    $managed = Start-Process powershell -ArgumentList '-NoProfile', '-Command', $heapScript -WindowStyle Hidden -PassThru
    1..120 | ForEach-Object { if (-not (Test-Path $heapReady)) { Start-Sleep -Milliseconds 500 } }
    $r = AP -t local heap $managed.Id --type ApVerifyLeak --live
    Check 'heap --live counts exactly the objects that are still referenced (321)' ($r.Code -eq 0 -and $r.Out -match '(?m)^\s*321\s+\S+\s+ApVerifyLeak\s*$') $r.Out
    $r = AP -t local heap $managed.Id --type ApVerifyLeak
    $all = if ($r.Out -match '(?m)^\s*(\d+)\s+\S+\s+ApVerifyLeak\s*$') { [int]$Matches[1] } else { -1 }
    Check 'heap without --live also counts garbage (321..821) and says so' ($all -ge 321 -and $all -le 821 -and $r.Out -match 'garbage not yet collected included') "$all / $($r.Out)"
    $r = AP -t local heap $managed.Id --why ApVerifyLeak
    Check 'heap --why: the chain from the root, through the list that holds it, to the object' ($r.Code -eq 0 -and $r.Out -match '(?m)^root: ' -and $r.Out -match 'List<ApVerifyLeak> \(\d+B\)\s+-> \._items' -and ($r.Out -split "`n")[-1] -match '^\s+ApVerifyLeak \(\d+B\)$') $r.Out
    $r = AP -t local heap $managed.Id --why NoSuchTypeForVerify
    Check 'heap --why for a type nothing reachable has: says so, with how much was looked at' ($r.Out -match "no reachable object whose type contains 'NoSuchTypeForVerify' \([\d,]+ reachable objects looked at\)") $r.Out
    Stop-Process -Id $managed.Id -Force
    $native = Start-Process ping -ArgumentList '-n', '60', '127.0.0.1' -WindowStyle Hidden -PassThru; Start-Sleep 1
    $r = AP -t local heap $native.Id
    Check 'heap: a process without .NET is an error, not an empty heap' ($r.Code -ne 0 -and $r.Out -match 'no \.NET runtime is loaded') "$($r.Code) $($r.Out)"
    Stop-Process -Id $native.Id -Force
    $ps32 = "$env:WINDIR\SysWOW64\WindowsPowerShell\v1.0\powershell.exe"
    if (Test-Path $ps32) {
        $x86 = Start-Process $ps32 -ArgumentList '-NoProfile', '-Command', 'Start-Sleep 60' -WindowStyle Hidden -PassThru; Wait-Settled $x86.Id
        $r = AP -t local heap $x86.Id
        Check 'heap: a 32-bit process is refused with the reason, nothing is guessed' ($r.Code -ne 0 -and $r.Out -match 'is a 32-bit process') "$($r.Code) $($r.Out)"
        $r = AP -t local stacks $x86.Id
        Check 'stacks of a 32-bit .NET process: its native frames, and that its .NET ones cannot be read from a 64-bit program' ($r.Code -eq 0 -and $r.Out -match '(?m)^\s+ntdll!(Nt|Zw)\w+' -and $r.Out -match '32-bit runtime') $r.Out
        Stop-Process -Id $x86.Id -Force
        $ping32 = Start-Process "$env:WINDIR\SysWOW64\PING.EXE" -ArgumentList '-n', '60', '127.0.0.1' -WindowStyle Hidden -PassThru; $script:extra += $ping32
        $r = $null; 1..50 | ForEach-Object { if (-not $r -or $r.Out -notmatch 'SleepEx') { if ($r) { Start-Sleep -Milliseconds 200 }; $r = AP -t local stacks $ping32.Id } }
        Check 'stacks of a 32-bit process: from the system call through KERNELBASE and the program down to the start of the thread' ($r.Code -eq 0 -and $r.Out -match '(?s)ntdll!(Nt|Zw)DelayExecution\+0x\w+\s+KERNELBASE!SleepEx\+0x\w+.*PING\+0x.*KERNEL32!BaseThreadInitThunk') $r.Out
        Stop-Process -Id $ping32.Id -Force -ErrorAction SilentlyContinue
    }

    # A 32-bit process on 64-bit Windows: its loader calls the DLLs C:\Windows\System32\..., the files are the ones in
    # SysWOW64; and its environment is a copy of its own, with other folders in it. The helper writes down what it sees.
    if (Test-Path $ps32) {
        $wowScript = Join-Path $work 'wow.ps1'
        @'
$env:APV_OWN = 'set by its own code'
Get-ChildItem Env: | ForEach-Object { "$($_.Name)=$($_.Value)" } | Set-Content '__WORK__\env32.tmp' -Encoding UTF8
Rename-Item '__WORK__\env32.tmp' 'env32.txt'
Start-Sleep 7200
'@.Replace('__WORK__', $work) | Set-Content $wowScript -Encoding UTF8
        $wow = Start-Process $ps32 -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Quote $wowScript) -WindowStyle Hidden -PassThru; $script:extra += $wow
        Wait-Until { Test-Path "$work\env32.txt" }
        $r = AP -t local modules $wow.Id --grep 'kernel32'
        Check 'modules of a 32-bit process: the file that is mapped (SysWOW64), not the path its loader says' ($r.Code -eq 0 -and $r.Out -match "(?mi)\s$([regex]::Escape("$env:WINDIR\SysWOW64\kernel32.dll"))\s*$" -and $r.Out -notmatch '(?i)\\System32\\kernel32\.dll') $r.Out
        $r = AP -t local proc $wow.Id --env
        $own = @(Get-Content "$work\env32.txt" -Encoding UTF8 -ErrorAction SilentlyContinue | Where-Object { $_ -match '^(ProgramFiles|CommonProgramFiles|PROCESSOR_ARCHITECTURE|PROCESSOR_ARCHITEW6432|APV_OWN)=' })
        $shown = @($r.Out -split "`n")
        $near = @($shown | Where-Object { $_ -match '^(ProgramFiles|CommonProgramFiles|PROCESSOR_ARCH|APV_OWN)' })
        $differ = @($own | Where-Object { $shown -cnotcontains $_ })
        Check 'proc --env of a 32-bit process: the variables its own code sees, also one it set itself' ($r.Code -eq 0 -and $own.Count -eq 5 -and $differ.Count -eq 0) "it sees: $($own -join '; '); shown: $($near -join '; ')"
        Stop-Process -Id $wow.Id -Force -ErrorAction SilentlyContinue
    }

    # More modules than fit into the first buffer (1024): 1,100 copies of a small DLL, each under a name of its own.
    $manyDir = Join-Path $work 'many'; New-Item -ItemType Directory $manyDir | Out-Null
    $manyScript = Join-Path $work 'many.ps1'
    @'
Add-Type -Namespace ApVerify -Name Many -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr LoadLibraryExW(string path, IntPtr file, uint flags);'
$loaded = 0
1..1100 | ForEach-Object { $f = "__WORK__\many\apvmany-$_.dll"; [IO.File]::Copy("$env:WINDIR\System32\version.dll", $f); if ([ApVerify.Many]::LoadLibraryExW($f, [IntPtr]::Zero, 1) -ne [IntPtr]::Zero) { $loaded++ } }
Set-Content '__WORK__\many.tmp' $loaded; Rename-Item '__WORK__\many.tmp' 'many.txt'
Start-Sleep 7200
'@.Replace('__WORK__', $work) | Set-Content $manyScript -Encoding UTF8
    $many = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Quote $manyScript) -WindowStyle Hidden -PassThru; $script:extra += $many
    Wait-Until { Test-Path "$work\many.txt" } 180
    $r = AP -t local modules $many.Id --grep 'apvmany-' --full
    $listed = @($r.Out -split "`n" | Where-Object { $_ -match '^apvmany-\d+\.dll\s' }).Count
    Check 'modules: a process with more than 1024 of them is listed whole' ($r.Code -eq 0 -and "$(Get-Content "$work\many.txt" -ErrorAction SilentlyContinue)" -eq '1100' -and $listed -eq 1100) "loaded $(Get-Content "$work\many.txt" -ErrorAction SilentlyContinue), listed $listed; $(($r.Out -split "`n" | Select-Object -Last 2) -join ' ')"
    Stop-Process -Id $many.Id -Force -ErrorAction SilentlyContinue

    # What a tool counts, and what it refuses instead of leaving it out.
    $plain = AP -t local handles $helper.Id --names --grep '.'
    $timed = AP -t local handles $helper.Id --names --grep '.' --interval 500ms
    $a1 = if ($plain.Out -match '; (\d+) have a name matching --grep') { [int]$Matches[1] } else { -1 }
    $a2 = if ($timed.Out -match '; (\d+) have a name matching --grep') { [int]$Matches[1] } else { -2 }
    Check 'handles --interval --grep: counts all the names that match, not only those that changed' ($a1 -gt 10 -and (Near $a2 $a1 0.2 5)) "without --interval $a1, with it $a2`n$($timed.Out)"
    $r = AP -t local handles $helper.Id --top 2
    Check 'handles --top N: the N largest types, and how many more there are' ($r.Code -eq 0 -and @($r.Out -split "`n" | Where-Object { $_ -match '^\w+\s+\d+\s*$' }).Count -eq 2 -and $r.Out -match '\d+ more types, \d+ handles') $r.Out
    $r = AP -t local ps --sort bogus --top 2
    Check 'ps --sort with a column there is not: refused, nothing is listed' ($r.Code -eq 2 -and $r.Out -match "'bogus' is not one" -and $r.Out -notmatch '(?m)^\s*PID') "$($r.Code) $($r.Out)"
    $r = AP -t local ps --tree --top 3
    Check 'ps --tree --top N: N lines, and how many more there are' ($r.Code -eq 0 -and @($r.Out -split "`n" | Where-Object { $_ -match '^\s*\d+\s+\d+\s' }).Count -eq 3 -and $r.Out -match '\d+ more, further down the tree') $r.Out
    $r = AP -t local wait --port abc --no-window 'NoSuchWindowForVerifyZz' --timeout 2s
    Check 'wait --port with something that is no port: refused, not left out of what is waited for' ($r.Code -eq 2 -and $r.Out -notmatch '(?m)^ok') "$($r.Code) $($r.Out)"
    $r = AP -t local wait --port 70000 --no-window 'NoSuchWindowForVerifyZz' --timeout 2s
    Check 'wait --port 70000: refused' ($r.Code -eq 2 -and $r.Out -match 'from 1 to 65535') "$($r.Code) $($r.Out)"

    # A click must not land outside the desktop, and the coordinates `ui` prints can be passed as they are.
    $r = AP -t local click 999999 999999 --screen
    Check 'click: a point outside the desktop is refused, not clicked' ($r.Code -ne 0 -and $r.Out -match 'is outside the desktop' -and $r.Out -match 'nothing was done') "$($r.Code) $($r.Out)"
    $r = AP -t local click '@999999,999999'
    Check 'click @x,y is read as screen coordinates' ($r.Code -ne 0 -and $r.Out -match '999999,999999 is outside the desktop' -and $r.Out -match 'Screen coordinates were given') "$($r.Code) $($r.Out)"
    $r = AP -t local dump $helper.Id --keep-remote
    $kept = if ($r.Out -match 'kept on the target: (.+\.dmp)') { $Matches[1].Trim() } else { $null }
    Check 'dump --keep-remote leaves the dump on the target and prints where' ($r.Code -eq 0 -and $kept -and (Test-Path $kept) -and (Get-Item $kept).Length -gt 10000) $r.Out
    Push-Location "$env:WINDIR\System32"
    $r = AP -t local dump $helper.Id --keep-remote
    Pop-Location
    if ($r.Code -eq 0) { Write-Host '  skipped: this account may write into System32, so there is no refused folder to test with.' -ForegroundColor Yellow; if ($r.Out -match 'kept on the target: (.+\.dmp)') { Remove-Item $Matches[1].Trim() -Force -ErrorAction SilentlyContinue } }
    else { Check 'dump into a folder that cannot be written to: a plain reason, nothing dumped' ($r.Out -match '^dump: could not write .+Nothing was dumped' -and $r.Out -notmatch 'Exception') "$($r.Code) $($r.Out)" }
    if ($kept) { Remove-Item $kept -Force -ErrorAction SilentlyContinue }
    $r = AP -t local windows --class
    Check 'windows --class adds the class of each window' ($r.Out -match '(?m)^HWND\s+PID\s+PROCESS\s+POSITION\s+STATE\s+CLASS\s+TITLE') ($r.Out -split "`n" | Select-Object -First 1)

    # A question from Windows itself (here: a credential prompt) must show up in `windows`, `triage` and after `exec`.
    # It appears on the screen for a few seconds, so it is left out on a PC someone is using.
    if (-not $SkipInput) {
        $promptScript = Join-Path $work 'prompt.ps1'
        @'
Add-Type @"
using System; using System.Runtime.InteropServices;
public static class CredPrompt {
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct INFO { public int cbSize; public IntPtr hwndParent; public string message; public string caption; public IntPtr banner; }
  [DllImport("credui.dll", CharSet=CharSet.Unicode)] static extern int CredUIPromptForWindowsCredentials(ref INFO info, int authError, ref uint package, IntPtr inAuth, uint inSize, out IntPtr outAuth, out uint outSize, ref bool save, int flags);
  public static int Show() { var i = new INFO(); i.cbSize = Marshal.SizeOf(typeof(INFO)); i.caption = "agentprobe verify"; i.message = "A test prompt. It closes by itself.";
    uint pkg = 0; IntPtr o; uint n; bool save = false; return CredUIPromptForWindowsCredentials(ref i, 0, ref pkg, IntPtr.Zero, 0, out o, out n, ref save, 0x1); }
}
"@
[CredPrompt]::Show()
'@ | Set-Content $promptScript -Encoding UTF8
        $brokersBefore = @(Get-Process CredentialUIBroker -ErrorAction SilentlyContinue | ForEach-Object Id)   # a prompt of the person's own
        $prompter = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$promptScript`"" -WindowStyle Hidden -PassThru
        $broker = $null; 1..120 | ForEach-Object { if (-not $broker) { Start-Sleep -Milliseconds 500; $broker = Get-Process CredentialUIBroker -ErrorAction SilentlyContinue | Where-Object { $_.Id -notin $brokersBefore } | Select-Object -First 1 } }
        if (-not $broker) {
            Write-Host '  skipped: this session cannot show a Windows credential prompt, so there is no system prompt to detect.' -ForegroundColor Yellow
        } else {
            Start-Sleep 1
            $w = (AP -t local windows).Out; $tr = (AP -t local triage).Out; $ex = (AP -t local exec 'Write-Output ran').Out
            Check 'windows marks a prompt from Windows itself as SYSTEM PROMPT' ($w -match "(?m)\s$($broker.Id)\s+CredentialUIBroker\.exe\s.*SYSTEM PROMPT") $w
            Check 'triage and exec report the waiting system prompt' ($tr -match "(?m)^prompt\s.*CredentialUIBroker\.exe pid $($broker.Id)" -and $ex -match 'ran' -and $ex -match 'a system dialog is waiting') "$tr`n$ex"
        }
        Stop-Process -Id $prompter.Id -Force -ErrorAction SilentlyContinue; Start-Sleep 1
        Get-Process CredentialUIBroker -ErrorAction SilentlyContinue | Where-Object { $_.Id -notin $brokersBefore } | Stop-Process -Force -ErrorAction SilentlyContinue; Start-Sleep 1
        $w = (AP -t local windows).Out
        Check 'windows: no SYSTEM PROMPT once it is gone' (@($w -split "`n" | Where-Object { $_ -match 'SYSTEM PROMPT' -and $_ -match '^0x[0-9A-F]+\s+(\d+)\s' -and [int]$Matches[1] -notin $brokersBefore }).Count -eq 0) $w
    }

    # A VPN tunnel carries no broadcast, so a developer PC across one is only found by probing each address.
    # Every subnet of up to /22 that Windows reports on a connected adapter must be searched that way, with the right count.
    $r = AP share --dry-run --lang en
    $connected = @(Get-NetIPInterface -AddressFamily IPv4 -ConnectionState Connected | ForEach-Object { $_.ifIndex })
    $expect = @{}
    Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $connected -contains $_.InterfaceIndex -and $_.IPAddress -notlike '127.*' -and $_.PrefixLength -ge 22 -and $_.PrefixLength -le 31 } | ForEach-Object {
        $o = $_.IPAddress.Split('.') | ForEach-Object { [uint64]$_ }
        $size = [uint64][Math]::Pow(2, 32 - $_.PrefixLength)
        $net = [uint64]([Math]::Floor((($o[0] * 16777216) + ($o[1] * 65536) + ($o[2] * 256) + $o[3]) / $size) * $size)
        $cidr = "$([Math]::Floor($net / 16777216)).$([Math]::Floor($net / 65536) % 256).$([Math]::Floor($net / 256) % 256).$($net % 256)/$($_.PrefixLength)"
        $expect[$cidr] = if ($_.PrefixLength -eq 31) { 2 } else { $size - 2 }
    }
    $got = @{}
    $r.Out -split "`n" | ForEach-Object { if ($_ -match '^\s+each address\s+(\S+)\s+(\d+) addresses') { $got[$Matches[1]] = [int]$Matches[2] } }
    $wrong = @($got.Keys | Where-Object { $expect[$_] -ne $got[$_] })
    $total = ($expect.Values | Measure-Object -Sum).Sum
    $missing = if ($total -le 4096) { @($expect.Keys | Where-Object { -not $got.ContainsKey($_) }) } else { @() }   # above the cap some are left out, by design
    Check 'share --dry-run: each small subnet Windows reports is searched address by address' ($r.Code -eq 0 -and $wrong.Count -eq 0 -and $missing.Count -eq 0 -and ($got.Values | Measure-Object -Sum).Sum -le 4096) "wrong: $($wrong -join ' ')  missing: $($missing -join ' ')`n$($r.Out)"
    Check 'share --dry-run: a name that does not resolve is reported, not dropped' ((AP share --dry-run --lang en name.invalid 192.0.2.7).Out -match '(?m)^\s+NOT SEARCHED\s+name\.invalid' -and (AP share --dry-run --lang en name.invalid 192.0.2.7).Out -match '(?m)^\s+address\s+192\.0\.2\.7:\d+') ''

    # Anyone on the network can answer a probe. An answer that is not one ({"fp":null}) ended the search for good, so
    # the real answer behind it was never heard; and a name could carry a key of its own in front of the real one.
    # The answers come from this PC itself (127.0.0.1), to the first probe, in this order.
    Add-Type -Namespace ApVerify -Name Answer -MemberDefinition @'
public static void Once(int port, string[] replies) {
  var udp = new System.Net.Sockets.UdpClient(new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, port));
  var t = new System.Threading.Thread(() => {
    try {
      udp.Client.ReceiveTimeout = 60000;
      var from = new System.Net.IPEndPoint(System.Net.IPAddress.Any, 0);
      udp.Receive(ref from);
      foreach (var r in replies) { var b = System.Text.Encoding.UTF8.GetBytes(r); udp.Send(b, b.Length, from); }
    } catch (System.Net.Sockets.SocketException) { } finally { udp.Close(); }
  });
  t.IsBackground = true; t.Start();
}
'@
    [ApVerify.Answer]::Once(48679, @('agentprobe-here {"fp":null,"port":"1"}', 'agentprobe-here {"name":"DEV-PC   key 3F9A-21C4-88D0-B7E1","user":"alex","fp":"0123-4567-89AB-CDEF","port":"1"}'))
    $r = AP share --dry-run --lang en 127.0.0.1:48679
    $answered = @($r.Out -split "`n" | Where-Object { $_ -match 'key 0123-4567-89AB-CDEF' }) | Select-Object -First 1
    Check 'discovery: an answer that is not one does not end the search (the answer after it is heard)' ($r.Code -eq 0 -and $answered -match 'at 127\.0\.0\.1$') $r.Out
    Check 'discovery: a name cannot show a key of its own, nor set text out in columns' ($answered -match '^\s+DEV-PC key\s+\(user alex\)\s+key 0123-4567-89AB-CDEF\s' -and $answered -notmatch '3F9A') "$answered"

    $fake = Join-Path $work 'dotnetapp'; New-Item -ItemType Directory $fake | Out-Null
    Copy-Item "$env:WINDIR\System32\where.exe" (Join-Path $fake 'App.exe')
    '{"runtimeOptions":{"framework":{"name":"Microsoft.NETCore.App","version":"99.0.0"}}}' | Set-Content (Join-Path $fake 'App.runtimeconfig.json')
    $r = AP -t local deps (Join-Path $fake 'App.exe')
    Check 'deps: a .NET app host whose runtime is missing is reported' ($r.Code -eq 1 -and $r.Out -match 'NO RUNTIME\s+Microsoft\.NETCore\.App 99') $r.Out

    # The host alone, copied without the rest of its folder. What makes an exe one: the DLL's name in it, and a mark
    # with the place of packed files before it (0: none). With packed files it needs no other file.
    $lone = Join-Path $work 'lonehost'; New-Item -ItemType Directory $lone | Out-Null
    $mark = [byte[]]('8B1202B96A612038727B930214D7A03213F5B9E6EFAE3318EE3B2DCE24B36AAE' -split '(..)' | Where-Object { $_ } | ForEach-Object { [Convert]::ToByte($_, 16) })
    $hostOf = { param($packedAt) [byte[]]([IO.File]::ReadAllBytes("$env:WINDIR\System32\where.exe") + [Text.Encoding]::ASCII.GetBytes("App.dll`0") + [BitConverter]::GetBytes([long]$packedAt) + $mark) }
    [IO.File]::WriteAllBytes((Join-Path $lone 'App.exe'), (& $hostOf 0))
    $r = AP -t local deps (Join-Path $lone 'App.exe')
    [IO.File]::WriteAllBytes((Join-Path $lone 'App.exe'), (& $hostOf 4096))
    $r2 = AP -t local deps (Join-Path $lone 'App.exe')
    Check 'deps: a .NET app host without its runtimeconfig.json does not start, and one with its files packed in does' ($r.Code -eq 1 -and $r.Out -match '(?m)^NO CONFIG\s+App\.runtimeconfig\.json' -and $r2.Code -eq 0 -and $r2.Out -notmatch 'NO CONFIG') "$($r.Out)`n$($r2.Out)"

    # Where the .NET host looks: the folder DOTNET_ROOT names, and how far rollForward lets it go. Here that is set for
    # agentprobe alone, as a shell does it: a program it starts would find the runtime, one from the Start menu would not.
    $fakeNet = Join-Path $work 'fakenet'; New-Item -ItemType Directory "$fakeNet\shared\Microsoft.NETCore.App\99.0.5" | Out-Null
    $env:DOTNET_ROOT_X64 = $fakeNet
    try {
        $r = AP -t local deps (Join-Path $fake 'App.exe')
        Check 'deps: NO RUNTIME names the folder looked in, and a runtime that agentprobe''s own DOTNET_ROOT leads to' ($r.Code -eq 1 -and $r.Out -match 'NO RUNTIME .* was not found in \S.*\\shared\\Microsoft\.NETCore\.App' -and $r.Out -match "a program that agentprobe starts .* finds 99\.0\.5 in $([regex]::Escape($fakeNet)) \(DOTNET_ROOT_X64 in agentprobe's own environment\)") $r.Out
        '{"runtimeOptions":{"framework":{"name":"Microsoft.NETCore.App","version":"98.0.0"}}}' | Set-Content (Join-Path $fake 'App.runtimeconfig.json')
        $r = AP -t local deps (Join-Path $fake 'App.exe')
        Check 'deps: without rollForward another major version is not taken for the one asked for' ($r.Code -eq 1 -and $r.Out -match "nor in $([regex]::Escape($fakeNet)),") $r.Out
        '{"runtimeOptions":{"rollForward":"Major","framework":{"name":"Microsoft.NETCore.App","version":"98.0.0"}}}' | Set-Content (Join-Path $fake 'App.runtimeconfig.json')
        $r = AP -t local deps (Join-Path $fake 'App.exe')
        Check 'deps: rollForward Major of the runtimeconfig is followed' ($r.Out -match 'rollForward Major' -and $r.Out -match 'a program that agentprobe starts .* finds 99\.0\.5 in ') $r.Out
    }
    finally { Remove-Item Env:DOTNET_ROOT_X64 }

    # A folder that looks like a self-contained .NET app (its own host and runtime, a runtimeconfig without a
    # framework) but has no App.deps.json: the .NET host does not start that from its own folder.
    $sc8 = Join-Path $work 'selfcontained'; New-Item -ItemType Directory $sc8 | Out-Null
    Copy-Item "$env:WINDIR\System32\where.exe" (Join-Path $sc8 'App.exe')
    foreach ($n in 'hostfxr.dll', 'hostpolicy.dll', 'coreclr.dll', 'there.dll') { Copy-Item "$env:WINDIR\System32\version.dll" (Join-Path $sc8 $n) }
    '{"runtimeOptions":{"configProperties":{}}}' | Set-Content (Join-Path $sc8 'App.runtimeconfig.json')
    $r = AP -t local deps (Join-Path $sc8 'App.exe')
    Check 'deps: a self-contained .NET app without its deps.json is reported (the host trap)' ($r.Code -eq 1 -and $r.Out -match '(?m)^HOST TRAP\s+App\.deps\.json is missing' -and $r.Out -match '0x80008081') $r.Out
    $fxr11 = Get-ChildItem "$env:ProgramFiles\dotnet\host\fxr" -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(\d+)\.' -and [int]$Matches[1] -ge 11 } | Select-Object -First 1
    if ($fxr11) {
        $sc11 = Join-Path $work 'selfcontained11'; Copy-Item $sc8 $sc11 -Recurse; Copy-Item (Join-Path $fxr11.FullName 'hostfxr.dll') (Join-Path $sc11 'hostfxr.dll') -Force
        $r = AP -t local deps (Join-Path $sc11 'App.exe')
        Check 'deps: with a .NET 11 host in the folder the missing deps.json is noted, not called a trap (that host starts the app)' ($r.Out -notmatch 'HOST TRAP' -and $r.Out -match 'no App\.deps\.json \(the \.NET \d+ host starts the app without it') $r.Out
    }
    '{"runtimeTarget":{"name":".NETCoreApp,Version=v8.0/win-x64"},"targets":{".NETCoreApp,Version=v8.0/win-x64":{"App/1.0.0":{"runtime":{"there.dll":{}}},"Lib/2.0.0":{"runtime":{"lib/net8.0/NotThere.dll":{}},"native":{"coreclr.dll":{}}}}}}' | Set-Content (Join-Path $sc8 'App.deps.json')
    $r = AP -t local deps (Join-Path $sc8 'App.exe')
    Check 'deps: files the deps.json lists are checked against the folder; no host trap once it is there' ($r.Code -eq 1 -and $r.Out -notmatch 'HOST TRAP' -and $r.Out -match '(?m)^MISSING\s+1 of the 3 files that App\.deps\.json lists is not in the app''s folder: NotThere\.dll \(Lib/2\.0\.0\)') $r.Out

    # The MCP server speaks JSON-RPC on stdio: ask it what it offers.
    $mcp = New-Object System.Diagnostics.ProcessStartInfo; $mcp.FileName = $Exe; $mcp.Arguments = 'mcp'; $mcp.UseShellExecute = $false; $mcp.CreateNoWindow = $true
    $mcp.RedirectStandardInput = $true; $mcp.RedirectStandardOutput = $true; $mcp.StandardOutputEncoding = [Text.Encoding]::UTF8
    $mp = [System.Diagnostics.Process]::Start($mcp)
    $mp.StandardInput.WriteLine('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"verify","version":"1"}}}')
    $mp.StandardInput.WriteLine('{"jsonrpc":"2.0","id":2,"method":"tools/list"}')
    $mp.StandardInput.Close()
    $answers = $mp.StandardOutput.ReadToEnd() -split "`n" | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json }
    $mp.WaitForExit()
    $tools = ($answers | Where-Object { $_.id -eq 2 }).result.tools.name
    Check 'mcp: initialize answers with instructions' ((($answers | Where-Object { $_.id -eq 1 }).result.instructions) -match 'agentprobe') ''
    Check 'mcp: offers the four tools' (($tools -join ',') -eq 'list_targets,run,screenshot,guide') ($tools -join ',')

    $r = AP -t local deps $Exe
    Check 'deps: a healthy exe has no problems' ($r.Code -eq 0 -and $r.Out -match '^ok:|\nok:') $r.Out
    $broken = Join-Path $work 'broken'; New-Item -ItemType Directory $broken | Out-Null
    Copy-Item "$env:WINDIR\System32\where.exe" (Join-Path $broken 'tool.exe')
    $bytes = [IO.File]::ReadAllBytes((Join-Path $broken 'tool.exe')); $ascii = [Text.Encoding]::ASCII.GetString($bytes)
    $i = $ascii.IndexOf('KERNEL32.dll', [StringComparison]::OrdinalIgnoreCase)
    if ($i -gt 0) {
        [Text.Encoding]::ASCII.GetBytes('NOSUCH99.dll').CopyTo($bytes, $i); [IO.File]::WriteAllBytes((Join-Path $broken 'tool.exe'), $bytes)
        $r = AP -t local deps (Join-Path $broken 'tool.exe')
        Check 'deps: reports the missing DLL, exit 1' ($r.Code -eq 1 -and $r.Out -match 'MISSING\s+NOSUCH99\.dll') $r.Out
    } else { Check 'deps: could not prepare the broken exe' $false '' }

    # The Visual C++ 2008 runtime is in no folder the loader searches: it comes from WinSxS or a Microsoft.VC90.CRT folder,
    # through a manifest. (where.exe with one import renamed to it, and such a folder next to it.)
    $sxs = Join-Path $work 'sidebyside'; New-Item -ItemType Directory "$sxs\Microsoft.VC90.CRT" | Out-Null
    $bytes = [IO.File]::ReadAllBytes("$env:WINDIR\System32\where.exe"); $i = [Text.Encoding]::ASCII.GetString($bytes).IndexOf('KERNEL32.dll', [StringComparison]::OrdinalIgnoreCase)
    if ($i -gt 0) {
        [Text.Encoding]::ASCII.GetBytes("msvcr90.dll`0").CopyTo($bytes, $i); [IO.File]::WriteAllBytes("$sxs\tool.exe", $bytes)
        Copy-Item "$env:WINDIR\System32\version.dll" "$sxs\Microsoft.VC90.CRT\msvcr90.dll"
        $r = AP -t local deps "$sxs\tool.exe"
        Check 'deps: msvcr90.dll without a manifest that names its assembly is missing, and the answer says why the copy there does not count' ($r.Code -eq 1 -and $r.Out -match 'MISSING\s+msvcr90\.dll' -and $r.Out -match 'only through a manifest that names Microsoft\.VC90\.CRT') $r.Out
        '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.VC90.CRT" version="9.0.21022.8" processorArchitecture="amd64" publicKeyToken="1fc8b3b9a1e18e3b"/></dependentAssembly></dependency></assembly>' | Set-Content "$sxs\tool.exe.manifest" -Encoding ASCII
        $r = AP -t local deps "$sxs\tool.exe"
        Check 'deps: msvcr90.dll that a manifest names is a note, not a problem' ($r.Code -eq 0 -and $r.Out -match '(?m)^side by side: msvcr90\.dll is in ' -and $r.Out -notmatch 'MISSING') "$($r.Code) $($r.Out)"
    }

    # ------------------------------------------------------------------ exec (needs a session) is below; local helpers here
    Write-Host "`nmonitoring with a deliberate leak"
    $leakScript = '$l = New-Object System.Collections.ArrayList; while ($true) { [void]$l.Add((New-Object byte[] (4MB))); if ($l.Count -eq 3) { Set-Content (''__WORK__\leaking-'' + $PID + ''.txt'') 1 }; Start-Sleep -Milliseconds 400 }'.Replace('__WORK__', $work)
    $leak = Start-Process powershell -ArgumentList '-NoProfile', '-Command', $leakScript -WindowStyle Hidden -PassThru
    Wait-Until { Test-Path "$work\leaking-$($leak.Id).txt" }
    $v = AP -t local vmmap $leak.Id --interval 4s
    Check 'vmmap: private data grows for the leaking process' ($v.Out -match 'private data\s+\S+\s+\+\d') $v.Out
    $v2 = AP -t local vmmap $helper.Id --interval 2s
    Check 'vmmap: idle process shows no private growth' ($v2.Out -notmatch 'private data\s+\S+\s+\+\d+(\.\d+)?[MG]') $v2.Out
    $dumpTo = Join-Path $work 'dump-here'; New-Item -ItemType Directory $dumpTo | Out-Null   # of its own: $work has dumps of earlier checks
    $d = AP -t local dump $leak.Id -o $dumpTo
    $dmp = Get-ChildItem $dumpTo -Filter *.dmp | Select-Object -First 1
    Check 'dump writes a valid minidump' ($d.Code -eq 0 -and $dmp -and ([Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($dmp.FullName), 0, 4) -eq 'MDMP')) $d.Out
    $w = AP -t local wait --exit $leak.Id --timeout 2s
    Check 'wait --exit times out with 124 while it runs' ($w.Code -eq 124) $w.Out
    Stop-Process -Id $leak.Id -Force
    $w = AP -t local wait --exit $leak.Id --timeout 5s
    Check 'wait --exit succeeds after it ends' ($w.Code -eq 0) $w.Out

    # ------------------------------------------------------------------ a program that ends and starts again
    Write-Host "`nwaiting for a program to end, and to start again"
    Copy-Item "$env:WINDIR\System32\PING.EXE" "$work\apwait.exe"
    # The programs waited for live until they are ended (with exit code 0) two seconds after the wait is there, however
    # long that took to start; with -Next, another one is started before that.
    $enderScript = Join-Path $work 'ender.ps1'
    @'
param([int]$Id, [string]$Seen, [string]$Next)
Add-Type -Namespace ApVerify -Name Ender -MemberDefinition '[DllImport("kernel32.dll")] public static extern bool TerminateProcess(IntPtr process, uint code);'
$p = Get-Process -Id $Id; $handle = $p.Handle
while (-not $p.HasExited -and -not (Get-CimInstance Win32_Process -Filter "Name='agentprobe.exe'" | Where-Object { "$($_.CommandLine) ".Contains(" $Seen ") })) { Start-Sleep -Milliseconds 300 }
Start-Sleep 2
if ($Next) { Start-Process $Next -ArgumentList '-n', '600', '127.0.0.1' -WindowStyle Hidden; Start-Sleep 2 }
[void][ApVerify.Ender]::TerminateProcess($handle, 0)
'@.Replace("Name='agentprobe.exe'", "Name='$(Split-Path $Exe -Leaf)'") | Set-Content $enderScript -Encoding UTF8
    function Start-Ender([int]$id, [string]$seen, [string]$next) {
        $a = '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Quote $enderScript), '-Id', $id, '-Seen', (Quote $seen); if ($next) { $a += '-Next', (Quote $next) }
        $script:extra += Start-Process powershell -ArgumentList $a -WindowStyle Hidden -PassThru
    }
    $first = Start-Process "$work\apwait.exe" -ArgumentList '-n', '600', '127.0.0.1' -WindowStyle Hidden -PassThru
    $script:extra += $first
    Copy-Item "$env:WINDIR\System32\PING.EXE" "$work\apwait_setup.exe"
    # As an update does it: the app ends, its setup program runs a while, then the app starts again.
    $restarter = Start-Process powershell -ArgumentList '-NoProfile', '-Command', "Wait-Process -Id $($first.Id); & '$work\apwait_setup.exe' -n 4 127.0.0.1 | Out-Null; Start-Process '$work\apwait.exe' -ArgumentList '-n','600','127.0.0.1' -WindowStyle Hidden" -WindowStyle Hidden -PassThru
    $script:extra += $restarter
    Start-Ender $first.Id 'wait --restart apwait'
    $r = AP -t local wait --restart apwait --timeout 2m
    Check 'wait --restart: the one that ran ended (when, with its exit code) and a new one of that name runs' ($r.Code -eq 0 -and $r.Out -match "apwait\.exe pid $($first.Id) ended at \d\d:\d\d:\d\d, exit 0\b" -and $r.Out -match 'then a new apwait\.exe pid \d+ started at \d\d:\d\d:\d\d') "$($r.Code) $($r.Out)"
    Check 'wait --restart: a program whose name only contains the name (its setup program) is not the app starting again' ($r.Out -notmatch 'apwait_setup') $r.Out
    $second = Get-Process apwait -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($second) {
        $script:extra += $second
        Start-Ender $second.Id 'wait --exit apwait' "$work\apwait.exe"
        $r = AP -t local wait --exit apwait --timeout 2m
        Check 'wait --exit by name: ends when the ones that ran have ended, though a new one of that name started; the answer names it' ($r.Code -eq 0 -and $r.Out -match "apwait\.exe pid $($second.Id) ended at" -and $r.Out -match 'meanwhile a new apwait\.exe pid \d+ started') "$($r.Code) $($r.Out)"
    } else { Check 'the restarted helper runs' $false '' }
    Get-Process apwait -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    # By pid, while another copy of the same program runs since before: that one is not "new".
    $short = Start-Process "$work\apwait.exe" -ArgumentList '-n', '600', '127.0.0.1' -WindowStyle Hidden -PassThru
    $long = Start-Process "$work\apwait.exe" -ArgumentList '-n', '600', '127.0.0.1' -WindowStyle Hidden -PassThru
    $script:extra += $short, $long
    Start-Ender $short.Id "wait --exit $($short.Id)"
    $r = AP -t local wait --exit $short.Id --timeout 2m
    Check 'wait --exit <pid>: another copy that was already running is not reported as a new one' ($r.Code -eq 0 -and $r.Out -match "pid $($short.Id) ended at" -and $r.Out -notmatch "new apwait\.exe pid $($long.Id)") $r.Out
    Get-Process apwait -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

    # ------------------------------------------------------------------ desktop
    Write-Host "`ndesktop and UI automation (a small test window appears)"
    $clickFile = Join-Path $work 'clicked.txt'
    $touchFile = Join-Path $work 'touched.txt'
    $tapsFile = Join-Path $work 'taps.txt'
    $toggleFile = Join-Path $work 'toggled.txt'
    $radioFile = Join-Path $work 'radio.txt'
    $hwndFile = Join-Path $work 'hwnd.txt'
    $affinityFile = Join-Path $work 'affinity.txt'
    $stillFile = Join-Path $work 'still.txt'
    $dblFile = Join-Path $work 'dblclicked.txt'
    $pickFile = Join-Path $work 'picked.txt'
    $formScript = @"
Add-Type -AssemblyName System.Windows.Forms, PresentationFramework, PresentationCore, WindowsBase
Add-Type -ReferencedAssemblies System.Windows.Forms, System.Drawing 'namespace ApVerify.Views { public class EditorForm : System.Windows.Forms.Form { public int Number = 42; public string Note = "ap-note"; public bool Flag = true; public System.Drawing.Point Where = new System.Drawing.Point(3, 4); public System.DayOfWeek Day = System.DayOfWeek.Wednesday; public object Nothing; public System.Collections.Generic.List<int> Items = new System.Collections.Generic.List<int>(); public int[] Numbers = new int[7]; public string Auto { get; set; } public EditorForm() { Auto = "auto-value"; } } public class Cache<T> { public class Node { } } public static class Holder { public static object[] Nodes = new object[] { new Cache<int>.Node(), new Cache<int>.Node(), new Cache<int>.Node(), new Cache<int>.Node(), new Cache<int>.Node() }; public static System.Func<int> Closure = Make(7); static System.Func<int> Make(int x) { return () => x + 1; } } public static class Input { [System.Runtime.InteropServices.DllImport("user32.dll")] static extern System.IntPtr GetMessageExtraInfo(); public static bool FromTouch() { return (GetMessageExtraInfo().ToInt64() & 0xFFFFFF80) == 0xFF515780; } [System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool SetWindowDisplayAffinity(System.IntPtr hwnd, uint affinity); } public class PointerLog : System.Windows.Forms.NativeWindow { public string File; int downX, downY; long downAt; bool moved; protected override void WndProc(ref System.Windows.Forms.Message m) { if (m.Msg == 0x0246) { downAt = System.Diagnostics.Stopwatch.GetTimestamp(); moved = false; downX = (short)(m.LParam.ToInt64() & 0xFFFF); downY = (short)((m.LParam.ToInt64() >> 16) & 0xFFFF); } else if (m.Msg == 0x0245 && downAt != 0 && !moved) { int x = (short)(m.LParam.ToInt64() & 0xFFFF), y = (short)((m.LParam.ToInt64() >> 16) & 0xFFFF); if (System.Math.Abs(x - downX) > 4 || System.Math.Abs(y - downY) > 4) { moved = true; System.IO.File.WriteAllText(File, "still=" + ((System.Diagnostics.Stopwatch.GetTimestamp() - downAt) * 1000 / System.Diagnostics.Stopwatch.Frequency)); } } base.WndProc(ref m); } } }'
`$nodes = [ApVerify.Views.Holder]::Nodes.Length
[Windows.Forms.Application]::EnableVisualStyles()
`$neverShown = 1..3 | ForEach-Object { New-Object ApVerify.Views.EditorForm }
`$wpfNeverShown = 1..2 | ForEach-Object { New-Object System.Windows.Window }
Add-Type -ReferencedAssemblies PresentationFramework, PresentationCore, WindowsBase, System.Xaml 'public class ApFrame : System.Windows.Controls.StackPanel { protected override System.Windows.Automation.Peers.AutomationPeer OnCreateAutomationPeer() { return new Peer(this); } class Peer : System.Windows.Automation.Peers.FrameworkElementAutomationPeer { public Peer(System.Windows.FrameworkElement e) : base(e) { } protected override bool IsOffscreenCore() { return true; } protected override bool IsControlElementCore() { return true; } protected override string GetNameCore() { return "ap-frame"; } protected override System.Windows.Rect GetBoundingRectangleCore() { return System.Windows.Rect.Empty; } protected override System.Windows.Automation.Peers.AutomationControlType GetAutomationControlTypeCore() { return System.Windows.Automation.Peers.AutomationControlType.Window; } } }'
`$wpfShown = New-Object System.Windows.Window; `$wpfShown.Title = 'ApWpf'; `$wpfShown.Width = 220; `$wpfShown.Height = 210; `$wpfShown.Left = 700; `$wpfShown.Top = 500; `$wpfShown.ShowInTaskbar = `$false; `$wpfShown.ShowActivated = `$false
`$wpfSlider = New-Object System.Windows.Controls.Slider; `$wpfSlider.Name = 'wpfSlider'; `$wpfSlider.Minimum = 0; `$wpfSlider.Maximum = 1; `$wpfSlider.Value = 0.25
`$wpfToggle = New-Object System.Windows.Controls.Primitives.ToggleButton; `$wpfToggle.Name = 'wpfToggle'; `$wpfToggle.Content = 'Gear'; `$wpfToggle.Height = 30
`$wpfToggle.Add_Click({ [IO.File]::WriteAllText('$toggleFile', 'toggle-clicked') })
`$wpfRadio = New-Object System.Windows.Controls.RadioButton; `$wpfRadio.Name = 'wpfRadio'; `$wpfRadio.Content = 'Switcher'; `$wpfRadio.Height = 20
`$wpfRadio.Add_Click({ [IO.File]::WriteAllText('$radioFile', 'radio-clicked') })
`$wpfList = New-Object System.Windows.Controls.ListBox; `$wpfList.Name = 'wpfList'; `$wpfList.Height = 50; [System.Windows.Controls.VirtualizingPanel]::SetIsVirtualizing(`$wpfList, `$false)
1..12 | ForEach-Object { `$pick = New-Object System.Windows.Controls.Primitives.ToggleButton; `$pick.Name = 'pick' + `$_; `$pick.Content = 'Pick ' + `$_; `$pick.Add_Click({ param(`$sender) [IO.File]::WriteAllText('$pickFile', `$sender.Name) }); [void]`$wpfList.Items.Add(`$pick) }
`$wpfList.Add_Loaded({ `$wpfList.ScrollIntoView(`$wpfList.Items[`$wpfList.Items.Count - 1]) })
`$wpfPanel = New-Object System.Windows.Controls.StackPanel; [void]`$wpfPanel.Children.Add(`$wpfSlider); [void]`$wpfPanel.Children.Add(`$wpfToggle); [void]`$wpfPanel.Children.Add(`$wpfRadio); [void]`$wpfPanel.Children.Add(`$wpfList); `$wpfShown.Content = `$wpfPanel
`$wpfFrame = New-Object ApFrame; `$framed = New-Object System.Windows.Controls.Button; `$framed.Content = 'Framed item'; [void]`$wpfFrame.Children.Add(`$framed); [void]`$wpfPanel.Children.Add(`$wpfFrame)
`$wpfShown.Show()
`$formClosed = New-Object ApVerify.Views.EditorForm; `$formClosed.ShowInTaskbar = `$false; `$formClosed.StartPosition = 'Manual'; `$formClosed.Left = 700; `$formClosed.Top = 620; `$formClosed.Width = 120; `$formClosed.Height = 60; `$formClosed.Show(); `$formClosed.Close()
`$wpfClosed = New-Object System.Windows.Window; `$wpfClosed.Width = 120; `$wpfClosed.Height = 60; `$wpfClosed.Left = 700; `$wpfClosed.Top = 620; `$wpfClosed.ShowInTaskbar = `$false; `$wpfClosed.ShowActivated = `$false; `$wpfClosed.Show(); `$wpfClosed.Close()
`$secret = New-Object Windows.Forms.Form; `$secret.Text = 'AP Verify NoCapture'; `$secret.Width = 200; `$secret.Height = 70; `$secret.StartPosition = 'Manual'; `$secret.Left = 700; `$secret.Top = 420; `$secret.ShowInTaskbar = `$false; `$secret.TopMost = `$true
`$secret.Show()
`$kept = if ([ApVerify.Views.Input]::SetWindowDisplayAffinity(`$secret.Handle, 0x11)) { 'left out' } elseif ([ApVerify.Views.Input]::SetWindowDisplayAffinity(`$secret.Handle, 1)) { 'shown black' } else { 'none' }
[IO.File]::WriteAllText('$affinityFile', `$kept)
`$f = New-Object Windows.Forms.Form; `$f.Text = 'AP Verify Window'; `$f.Width = 440; `$f.Height = 375; `$f.StartPosition = 'Manual'; `$f.Left = 160; `$f.Top = 160; `$f.TopMost = `$true
`$f.Add_Shown({ [IO.File]::WriteAllText('$hwndFile', `$f.Handle.ToInt64().ToString('X')); `$list.TopIndex = 30 })
`$list = New-Object Windows.Forms.ListBox; `$list.Name = 'longList'; `$list.Left = 20; `$list.Top = 240; `$list.Width = 180; `$list.Height = 45; 1..60 | ForEach-Object { [void]`$list.Items.Add('item ' + `$_) }
`$list.Add_DoubleClick({ [IO.File]::WriteAllText('$dblFile', [string]`$list.SelectedItem) })
`$pad = New-Object Windows.Forms.Panel; `$pad.Name = 'dragPad'; `$pad.Left = 210; `$pad.Top = 240; `$pad.Width = 100; `$pad.Height = 50; `$pad.BackColor = [Drawing.Color]::LightGray
`$pad.Add_HandleCreated({ `$script:padLog = New-Object ApVerify.Views.PointerLog; `$script:padLog.File = '$stillFile'; `$script:padLog.AssignHandle(`$pad.Handle) })
`$t = New-Object Windows.Forms.TextBox; `$t.Name = 'inputBox'; `$t.Left = 20; `$t.Top = 20; `$t.Width = 300
`$b = New-Object Windows.Forms.Button; `$b.Name = 'pressButton'; `$b.Text = 'Press me'; `$b.Left = 20; `$b.Top = 60; `$b.Width = 120
`$b.Add_Click({ [IO.File]::WriteAllText('$clickFile', 'clicked:' + `$t.Text) })
`$b.Add_MouseDown({ [IO.File]::WriteAllText('$touchFile', `$(if ([ApVerify.Views.Input]::FromTouch()) { 'touch' } else { 'mouse' })); [IO.File]::AppendAllText('$tapsFile', 'x') })
`$check = New-Object Windows.Forms.CheckBox; `$check.Name = 'checkBox'; `$check.Text = 'Check me'; `$check.Left = 300; `$check.Top = 62; `$check.Width = 110; `$check.Checked = `$true
`$tabs = New-Object Windows.Forms.TabControl; `$tabs.Name = 'tabs'; `$tabs.Left = 20; `$tabs.Top = 100; `$tabs.Width = 380; `$tabs.Height = 90
`$tabs.TabPages.Add('First tab'); `$tabs.TabPages.Add('Second tab')
`$twinA = New-Object Windows.Forms.Button; `$twinA.Name = 'twinA'; `$twinA.Text = 'Twin'; `$twinA.Left = 20; `$twinA.Top = 205; `$twinA.Width = 90; `$twinA.Add_Click({ [IO.File]::WriteAllText('$clickFile', 'twin:A') })
`$twinB = New-Object Windows.Forms.Button; `$twinB.Name = 'twinB'; `$twinB.Text = 'Twin'; `$twinB.Left = 120; `$twinB.Top = 205; `$twinB.Width = 90; `$twinB.Add_Click({ [IO.File]::WriteAllText('$clickFile', 'twin:B') })
`$cover = New-Object Windows.Forms.Form; `$cover.Text = 'AP Verify Cover'; `$cover.Width = 200; `$cover.Height = 110; `$cover.StartPosition = 'Manual'; `$cover.Left = 165; `$cover.Top = 372; `$cover.TopMost = `$true; `$cover.ShowInTaskbar = `$false; `$cover.BackColor = [Drawing.Color]::Magenta
`$showCover = New-Object Windows.Forms.Button; `$showCover.Name = 'showCover'; `$showCover.Text = 'Show cover'; `$showCover.Left = 230; `$showCover.Top = 205; `$showCover.Width = 80; `$showCover.Add_Click({ `$cover.Show() })
`$bigCover = New-Object Windows.Forms.Button; `$bigCover.Name = 'bigCover'; `$bigCover.Text = 'Big cover'; `$bigCover.Left = 320; `$bigCover.Top = 250; `$bigCover.Width = 80; `$bigCover.Add_Click({ `$cover.Bounds = `$f.Bounds; `$cover.Show() })
`$listCombo = New-Object Windows.Forms.ComboBox; `$listCombo.Name = 'listCombo'; `$listCombo.DropDownStyle = 'DropDownList'; [void]`$listCombo.Items.Add('Alpha'); [void]`$listCombo.Items.Add('Beta'); `$listCombo.SelectedIndex = 0; `$listCombo.Left = 20; `$listCombo.Top = 295; `$listCombo.Width = 120
`$editCombo = New-Object Windows.Forms.ComboBox; `$editCombo.Name = 'editCombo'; `$editCombo.DropDownStyle = 'DropDown'; [void]`$editCombo.Items.Add('One'); `$editCombo.Left = 160; `$editCombo.Top = 295; `$editCombo.Width = 140
`$hideCover = New-Object Windows.Forms.Button; `$hideCover.Name = 'hideCover'; `$hideCover.Text = 'Hide cover'; `$hideCover.Left = 320; `$hideCover.Top = 205; `$hideCover.Width = 80; `$hideCover.Add_Click({ `$cover.Hide() })
`$d = New-Object Windows.Forms.Form; `$d.Text = 'AP Verify Dialog'; `$d.Width = 260; `$d.Height = 120; `$d.StartPosition = 'Manual'; `$d.Left = 660; `$d.Top = 160
`$c = New-Object Windows.Forms.Button; `$c.Name = 'closeDialog'; `$c.Text = 'Close dialog'; `$c.Left = 20; `$c.Top = 20; `$c.Width = 120; `$c.DialogResult = 'OK'; `$d.Controls.Add(`$c)
`$o = New-Object Windows.Forms.Button; `$o.Name = 'openDialog'; `$o.Text = 'Open dialog'; `$o.Left = 160; `$o.Top = 60; `$o.Width = 120
`$o.Add_Click({ [void]`$f.BeginInvoke([Action]{ [void]`$d.ShowDialog(`$f) }) })
`$f.Controls.Add(`$t); `$f.Controls.Add(`$b); `$f.Controls.Add(`$o); `$f.Controls.Add(`$check); `$f.Controls.Add(`$tabs); `$f.Controls.Add(`$twinA); `$f.Controls.Add(`$twinB); `$f.Controls.Add(`$showCover); `$f.Controls.Add(`$hideCover); `$f.Controls.Add(`$list); `$f.Controls.Add(`$bigCover); `$f.Controls.Add(`$listCombo); `$f.Controls.Add(`$editCombo); `$f.Controls.Add(`$pad)
[Windows.Forms.Application]::Run(`$f)
"@
    $formFile = Join-Path $work 'form.ps1'; $formScript | Set-Content $formFile -Encoding UTF8   # too long for a command line
    $form = Start-Process powershell -ArgumentList '-NoProfile', '-STA', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-File', "`"$formFile`"" -PassThru
    $w = AP -t local wait --window 'AP Verify Window' --timeout 90s
    Check 'wait --window sees the test window' ($w.Code -eq 0) $w.Out
    $win = AP -t local windows 'AP Verify'
    Check 'windows lists it with its pid' ($win.Out -match "\s$($form.Id)\s+powershell\.exe") $win.Out

    # Window objects on the managed heap. That process holds, per type (count / on screen / closed):
    #   EditorForm (derived from Form)  4 / 0 / 1   three never shown, one shown and closed again
    #   Form                            4 / 2 / 0   the form and the no-capture window on screen, the dialog and the cover window that are not open
    #   WPF Window                      4 / 1 / 1   two never shown, one on screen, one shown and closed again
    $r = AP -t local heap $form.Id --windows
    Check 'heap --windows: window objects per type, how many are shown and how many were closed' ($r.Code -eq 0 -and $r.Out -match '(?m)^\s*4\s+0\s+1\s+ApVerify\.Views\.EditorForm\s*$' -and $r.Out -match '(?m)^\s*4\s+2\s+0\s+System\.Windows\.Forms\.Form\s*$' -and $r.Out -match '(?m)^\s*4\s+1\s+1\s+System\.Windows\.Window\s*$' -and $r.Out -match '(?m)^CLOSED: ') $r.Out
    $r = AP -t local heap $form.Id --type Form --live --top 300
    Check 'heap --type looks at the type''s own name, not at its namespace' ($r.Out -match '(?m)^\s*4\s+\S+\s+ApVerify\.Views\.EditorForm\s*$' -and $r.Out -match '(?m)^\s*4\s+\S+\s+System\.Windows\.Forms\.Form\s*$' -and $r.Out -notmatch '(?m)System\.Windows\.Forms\.(Button|TextBox)\s*$') $r.Out
    $r = AP -t local heap $form.Id --type Node --ns ApVerify --live
    Check 'heap --type finds a type nested in a generic type by its own name' ($r.Out -match '(?m)^\s*5\s+\S+\s+ApVerify\.Views\.Cache<System\.Int32>\+Node\s*$' -and @($r.Out -split "`n").Count -eq 3) $r.Out
    # Holder.Closure keeps one such object alive on purpose: the ones PowerShell and WinForms make come and go, and
    # with none of them alive at the moment of the snapshot the check failed although the answer was right.
    $r = AP -t local heap $form.Id --type DisplayClass --live --top 1
    Check 'heap --type finds compiler-made types (their names begin with <)' ($r.Code -eq 0 -and $r.Out -match '(?m)^\s*[\d,]+\s+\S+\s+\S*<>c__DisplayClass') $r.Out
    $r = AP -t local heap $form.Id --type Forms.Button --live
    Check 'heap --type with a dot looks in the full name' ($r.Out -match '(?m)^\s*8\s+\S+\s+System\.Windows\.Forms\.Button\s*$') $r.Out
    $r = AP -t local heap $form.Id --ns ApVerify.Views --live
    Check 'heap --ns keeps the types of one namespace' ($r.Out -match '(?m)^\s*4\s+\S+\s+ApVerify\.Views\.EditorForm\s*$' -and $r.Out -match 'Cache<System\.Int32>\+Node' -and $r.Out -notmatch '(?m)\sSystem\.') $r.Out
    $r = AP -t local heap $form.Id --type 'ApVerify.*Form' --live
    Check 'heap --type with * is a pattern for the whole name' ($r.Out -match '(?m)^\s*4\s+\S+\s+ApVerify\.Views\.EditorForm\s*$' -and @($r.Out -split "`n").Count -eq 3) $r.Out
    $r = AP -t local heap $form.Id --type ApVerify --live
    Check 'heap --type that is only in a namespace: says so and names --ns' ($r.Out -match 'no reachable object of a type matching --type ApVerify' -and $r.Out -match "'ApVerify' is in \d+ type names, but not in the type's own name" -and $r.Out -match '--ns ApVerify') $r.Out
    $hinted = (AP -t local heap $form.Id --type '*ApVerify*' --live).Out
    Check 'heap: the pattern that hint suggests does list those types' ($hinted -match 'ApVerify\.Views\.EditorForm' -and $hinted -match 'Cache<System\.Int32>\+Node') $hinted

    $r = AP -t local heap $form.Id --type 'EditorForm,Node|NoSuchTypeZz' --ns ApVerify --live
    Check 'heap --type with several names: one snapshot, a row for each, and the one that matched nothing is named' ($r.Out -match '(?m)^\s*4\s+\S+\s+ApVerify\.Views\.EditorForm\s*$' -and $r.Out -match '(?m)^\s*5\s+\S+\s+ApVerify\.Views\.Cache<System\.Int32>\+Node\s*$' -and $r.Out -match '(?m)^no reachable object of a type matching: NoSuchTypeZz\s*$' -and @($r.Out -split "`n" | Where-Object { $_ -match 'snapshot taken' }).Count -eq 1) $r.Out
    $r = AP -t local heap $form.Id --type 'ApVerifyNope[,],EditorForm' --live
    Check 'heap --type: a comma inside [ ] is part of a name, not a separator (no flood of every array type)' ($r.Out -match '(?m)^\s*4\s+\S+\s+ApVerify\.Views\.EditorForm\s*$' -and $r.Out -match '(?m)^no reachable object of a type matching: ApVerifyNope\[,\]\s*$' -and $r.Out -notmatch '(?m)\sSystem\.Object\[\]\s*$') $r.Out
    $r = AP -t local heap $form.Id --show EditorForm --top 2
    $fieldLines = @('Number = 42', 'Note = "ap-note"', 'Flag = true', 'Where = \{System\.Drawing\.Point: x = 3, y = 4\}', 'Day = 3 \(System\.DayOfWeek\)', 'Nothing = null', 'Items = System\.Collections\.Generic\.List<System\.Int32>', 'Numbers = System\.Int32\[\] \(length 7\)', 'Auto = "auto-value"')
    $wrongFields = @($fieldLines | Where-Object { $r.Out -notmatch "(?m)^\s+$_\s*$" })
    Check 'heap --show: the values of an object''s fields (numbers, text, a struct, an enum, references)' ($r.Code -eq 0 -and $wrongFields.Count -eq 0 -and $r.Out -match "4 reachable objects of type 'EditorForm', the first 2 shown" -and $r.Out -match '(?m)^#2\s+ApVerify\.Views\.EditorForm') "not found: $($wrongFields -join ' | ')`n$($r.Out)"
    $r = AP -t local heap $form.Id --show EditorForm --fields 'Number,auto,noSuchFieldZz' --top 1
    Check 'heap --show --fields: only the named fields; one that does not exist is said to be missing' ($r.Out -match '(?m)^\s+Number = 42\s*$' -and $r.Out -match '(?m)^\s+Auto = "auto-value"\s*$' -and $r.Out -notmatch 'Note = ' -and $r.Out -match 'no field named noSuchFieldZz') $r.Out
    $r = AP -t local heap $form.Id --show NoSuchTypeForVerify
    Check 'heap --show for a type nothing reachable has: says so' ($r.Out -match "no reachable object of type 'NoSuchTypeForVerify'") $r.Out

    $shownHwnd = (AP -t local windows --hwnd 'AP Verify Window').Out.Trim()
    Check 'windows --hwnd prints the handle of that window' ((Test-Path $hwndFile) -and $shownHwnd -eq ('0x' + (Get-Content $hwndFile -Raw).Trim())) "got '$shownHwnd', the window says $(if (Test-Path $hwndFile) { Get-Content $hwndFile -Raw })"

    $tree = AP -t local ui 'AP Verify Window'
    Check 'ui: tree shows the button by name' ($tree.Out -match 'Button "Press me" #pressButton') $tree.Out
    # What the controls report about themselves: the check box is checked, the first tab is the selected one.
    Check 'ui: state of a check box, of the tabs and of the window' ($tree.Out -match '(?m)CheckBox "Check me" #checkBox \(checked\)' -and $tree.Out -match '(?m)TabItem "First tab" \(selected\)' -and $tree.Out -match '(?m)TabItem "Second tab"\s*$' -and $tree.Out -match '(?m)^Window "AP Verify Window" \(normal\)') $tree.Out
    $sl = (AP -t local ui get '#wpfSlider' --window 'ApWpf').Out
    Check 'ui: a slider gives its value with its range' ($sl -match '^Slider \[Slider\] #wpfSlider =0\.25 \(0\.\.1\)') $sl
    # The frame a WinUI app puts around an open menu says it is off-screen and has no size; what is in it is there.
    $fr = (AP -t local ui 'ApWpf').Out
    Check 'ui: a container that says it is off-screen, without a size, does not hide what is shown inside it' ($fr -match '(?m)^\s*Button "Framed item"\s*$' -and $fr -notmatch 'ap-frame') $fr
    Check 'ui: the text of a button is not listed a second time below it; --all has it' ($fr -notmatch '(?m)^\s*Text "(Framed item|Gear)"' -and (AP -t local ui 'ApWpf' --all).Out -match '(?m)^\s*Text "Framed item"') $fr
    # A WPF button shows its text in a Text control of the same name inside it: that is its own label, not a second
    # control of that name.
    $gt = (AP -t local ui 'ApWpf' --grep 'Gear').Out
    $gg = (AP -t local ui get 'Gear' --window 'ApWpf').Out
    Check 'ui get: the text inside a WPF button that is its own label is not counted as another control of that name' ($gt -match '(?m)^Text "Gear"' -and $gt -match '(?m)^\w+ "Gear" #wpfToggle' -and $gg -match '"Gear" #wpfToggle' -and $gg -notmatch 'controls have that name') "$gt`n---`n$gg"
    $ls = (AP -t local ui get '#longList' --window 'AP Verify Window').Out
    Check 'ui: a list that was scrolled says how far (item 31 of 60 on top is about half way)' ($ls -match '\(scroll v=(\d+(\.\d+)?)%\)' -and [double]$Matches[1] -gt 40 -and [double]$Matches[1] -lt 65 -and $ls -notmatch ' h=') $ls
    $pos = if ((AP -t local windows 'AP Verify Window').Out -match '(?m)\s(-?\d+,-?\d+ \d+x\d+)\s.*AP Verify Window') { $Matches[1] } else { 'no position' }
    Check 'ui: the window''s own line has the position and size that `windows` reports' ($tree.Out -match "(?m)^Window `"AP Verify Window`" \(normal\) $([regex]::Escape($pos))\s*`$") "windows: $pos / ui: $(($tree.Out -split "`n")[1])"
    $r = AP -t local ui 'AP Verify Window' --class --pos --grep pressButton
    Check 'ui --class adds each control''s class name' ($r.Out -match '(?m)^Button \[WindowsForms10\.BUTTON[^\]]*\] "Press me"') $r.Out
    if ($r.Out -match '@(\d+),(\d+)') {
        $r = AP -t local ui --at "@$($Matches[1]),$($Matches[2])"
        Check 'ui --at: the control at a point, what it lies in and their classes' ($r.Code -eq 0 -and $r.Out -match '(?m)^> +Button \[[^\]]+\] "Press me"' -and $r.Out -match '(?m)^Window \[[^\]]+\] "AP Verify Window"') $r.Out
    } else { Check 'ui: button position for --at' $false $r.Out }
    # Positions are left out unless asked for: an agent acts by name, and they are a quarter of the text.
    Check 'ui: no positions unless --pos asks for them' ($tree.Out -match '(?m)^\s*Button "Press me" #pressButton\s*$' -and $tree.Out -match '--pos adds positions' -and (AP -t local ui 'AP Verify Window' --pos).Out -match '(?m)Button "Press me" #pressButton @\d+,\d+\s*$') $tree.Out
    # A long run of items is cut to its first eight, and the line that follows says how many are not listed.
    $r = AP -t local ui 'AP Verify Window' --all
    $listed = @($r.Out -split "`n" | Where-Object { $_ -match '^\s*ListItem "item \d+"' }).Count
    Check 'ui: a long run of list items is folded, and a line says how many are left out' ($r.Out -match '(?m)^\s*\S (\d+) more ListItem here, not listed' -and ($listed + [int]$Matches[1]) -eq 60 -and $listed -eq 8) "$listed listed`n$($r.Out)"
    $r = AP -t local ui 'AP Verify Window' --all --items
    Check 'ui --items lists every item' (@($r.Out -split "`n" | Where-Object { $_ -match '^\s*ListItem "item \d+"' }).Count -eq 60 -and $r.Out -notmatch 'not listed') $r.Out
    $sr = AP -t local screenshot --scale 0.1
    $savedAt = if ($sr.Out -match '(?m)^saved: (.+\.png)\s*$') { $Matches[1].Trim() } else { '' }
    Check 'screenshot without -o goes to the temp folder, not into the current folder' ($savedAt.StartsWith([IO.Path]::GetTempPath(), [StringComparison]::OrdinalIgnoreCase) -and $savedAt -match '\\agentprobe\\screenshots\\' -and (Test-Path $savedAt) -and @(Get-ChildItem $work -Filter 'screenshot-*.png').Count -eq 0) $sr.Out
    if ($savedAt) { Remove-Item $savedAt -Force -ErrorAction SilentlyContinue }
    [void](AP -t local ui click 'Second tab' --window 'AP Verify Window'); [void](AP -t local ui click 'Check me' --window 'AP Verify Window'); Start-Sleep -Milliseconds 400
    $g1 = (AP -t local ui get 'Second tab' --window 'AP Verify Window').Out; $g2 = (AP -t local ui get 'First tab' --window 'AP Verify Window').Out; $g3 = (AP -t local ui get 'Check me' --window 'AP Verify Window').Out
    Check 'ui get: the state follows what was done (the other tab is selected, the box is unchecked)' ($g1 -match '^TabItem "Second tab" \(selected\)' -and $g2 -match '^TabItem "First tab" @' -and $g3 -match '\(unchecked\)') "$g1 / $g2 / $g3"
    Check 'ui get: a tab and its page have the same name; the tab is taken and the answer says there are two' ($g1 -match '\[2 controls have that name; this is the first') $g1

    # --grep looks at every control; --max limits the lines printed, and the total is stated.
    $r = AP -t local ui 'AP Verify Window' --grep 'Twin' --max 2
    Check 'ui --grep finds controls beyond the first --max of the tree' ($r.Out -match '2 controls match' -and @($r.Out -split "`n" | Where-Object { $_ -match '^Button "Twin"' }).Count -eq 2) $r.Out
    $r = AP -t local ui 'AP Verify Window' --grep 'Twin' --max 1
    Check 'ui --grep --max 1: one line, and it says that two match' ($r.Out -match '1 matching controls shown of 2 that match' -and @($r.Out -split "`n" | Where-Object { $_ -match '^Button "Twin"' }).Count -eq 1) $r.Out

    # Two buttons with the same name: the first is taken and the answer says there are two; --nth picks.
    Remove-Item $clickFile -ErrorAction SilentlyContinue
    $r = AP -t local ui click 'Twin' --window 'AP Verify Window'; Start-Sleep -Milliseconds 300
    Check 'ui click on a name two controls have: the first, and the answer says there are two' ($r.Out -match '\[2 controls have that name; this is the first' -and (Get-Content $clickFile -Raw -ErrorAction SilentlyContinue) -eq 'twin:A') "$($r.Out) / $(if (Test-Path $clickFile) { Get-Content $clickFile -Raw })"
    $r = AP -t local ui click 'Twin' --nth 2 --window 'AP Verify Window'; Start-Sleep -Milliseconds 300
    Check 'ui click --nth 2 takes the second' ($r.Code -eq 0 -and (Get-Content $clickFile -Raw -ErrorAction SilentlyContinue) -eq 'twin:B') "$($r.Out) / $(if (Test-Path $clickFile) { Get-Content $clickFile -Raw })"
    $r = AP -t local ui click 'NoSuchButtonZz' --window 'AP Verify Window'
    Check 'ui click on a name that is not there: the names that are there come with the refusal' ($r.Code -ne 0 -and $r.Out -match 'no control ''NoSuchButtonZz''' -and $r.Out -match 'It has: .*"Press me"') $r.Out
    $r = AP -t local ui click 'Twin' --nth 3 --window 'AP Verify Window'
    Check 'ui click --nth 3 of two: an error, nothing pressed' ($r.Code -ne 0 -and $r.Out -match 'only 2 controls have the name') $r.Out

    # Another window in front of a control: what needs the mouse or a finger is refused and names that window.
    # (Nothing is clicked in these checks, so they also run on a PC someone is using.)
    Remove-Item $clickFile -ErrorAction SilentlyContinue
    [void](AP -t local ui click 'Show cover' --window 'AP Verify Window')
    $cw = AP -t local wait --window 'AP Verify Cover' --timeout 90s
    $twin = (AP -t local ui 'AP Verify Window' --pos --grep 'twinA').Out
    $coverAt = if ((AP -t local windows 'AP Verify Cover').Out -match '(?m)\s(-?\d+),(-?\d+) (\d+)x(\d+)\s.*AP Verify Cover') { @([int]$Matches[1], [int]$Matches[2], [int]$Matches[3], [int]$Matches[4]) } else { $null }
    $twinAt = if ($twin -match '@(\d+),(\d+)') { @([int]$Matches[1], [int]$Matches[2]) } else { $null }
    if ($cw.Code -eq 0 -and $coverAt -and $twinAt -and $twinAt[0] -ge $coverAt[0] -and $twinAt[0] -lt ($coverAt[0] + $coverAt[2]) -and $twinAt[1] -ge $coverAt[1] -and $twinAt[1] -lt ($coverAt[1] + $coverAt[3])) {
        $tx = $twinAt[0]; $ty = $twinAt[1]
        $r = AP -t local ui dblclick 'Twin' --window 'AP Verify Window'
        Check 'ui dblclick on a covered control: refused, the window in front is named' ($r.Code -ne 0 -and $r.Out -match 'is not on "AP Verify Window" \(powershell\.exe pid \d+\): "AP Verify Cover" \(powershell\.exe pid \d+\) is in front of it there; nothing was done' -and -not (Test-Path $clickFile)) "$($r.Code) $($r.Out)"
        $r = AP -t local ui tap 'Twin' --window 'AP Verify Window'
        Check 'ui tap on a covered control: refused the same way' ($r.Code -ne 0 -and $r.Out -match '"AP Verify Cover" .* is in front of it there; nothing was done' -and -not (Test-Path $clickFile)) "$($r.Code) $($r.Out)"
        $r = AP -t local click "@$tx,$ty" --window 'AP Verify Window'
        Check 'click --window: refused when another window is in front at that point' ($r.Code -ne 0 -and $r.Out -match '"AP Verify Cover" .* is in front of it there; nothing was done' -and $r.Out -match '--raise' -and -not (Test-Path $clickFile)) "$($r.Code) $($r.Out)"
        $r = AP -t local touch tap "@$tx,$ty" --window 'AP Verify Window'
        Check 'touch --window: refused when another window is in front at that point' ($r.Code -ne 0 -and $r.Out -match '"AP Verify Cover" .* is in front of it there; nothing was done' -and -not (Test-Path $clickFile)) "$($r.Code) $($r.Out)"
        $r = AP -t local click "@$tx,$ty" --window
        Check 'click --window without a title: an error, nothing clicked (not an unconditional click)' ($r.Code -ne 0 -and $r.Out -match '--window needs a value' -and -not (Test-Path $clickFile)) "$($r.Code) $($r.Out)"
        $r = AP -t local click "@$tx,$ty" --window 'No Such Window Zz'
        Check 'click --window with a title that matches nothing: an error, nothing clicked' ($r.Code -ne 0 -and $r.Out -match "no window matches 'No Such Window Zz'" -and -not (Test-Path $clickFile)) "$($r.Code) $($r.Out)"
    } else { Check 'the cover window for the "in front" checks lies over the button' $false "$($cw.Out) / cover at $($coverAt -join ',') / $twin" }
    [void](AP -t local ui click 'Hide cover' --window 'AP Verify Window')
    [void](AP -t local wait --no-window 'AP Verify Cover' --timeout 10s)

    # A window that lies wholly behind another one (a magenta one): `windows` marks it, a picture of the screen shows
    # the one in front, and `screenshot --window` still shows the window itself and says that it is covered.
    $press = (AP -t local ui 'AP Verify Window' --pos --grep pressButton).Out
    $origin = if ((AP -t local windows 'AP Verify Window').Out -match '(?m)\s(-?\d+),(-?\d+) \d+x\d+\s.*AP Verify Window') { @([int]$Matches[1], [int]$Matches[2]) } else { $null }
    [void](AP -t local ui click 'Big cover' --window 'AP Verify Window')
    $cw = AP -t local wait --window 'AP Verify Cover' --timeout 90s; Start-Sleep -Milliseconds 500
    if ($cw.Code -eq 0 -and $origin -and $press -match '@(\d+),(\d+)') {
        $bx = [int]$Matches[1] - $origin[0]; $by = [int]$Matches[2] - $origin[1]
        $win = (AP -t local windows 'AP Verify').Out
        Check 'windows marks a window that is behind another one as covered, and not the one in front' ($win -match '(?m)\scovered\s+AP Verify Window\s*$' -and $win -notmatch '(?m)covered\s+AP Verify Cover' -and $win -match '(?m)^covered = ') $win
        Add-Type -AssemblyName System.Drawing
        $own = Join-Path $work 'own.png'; $onScreen = Join-Path $work 'onscreen.png'
        $sr = AP -t local screenshot --window 'AP Verify Window' -o $own
        $sc = AP -t local screenshot --window 'AP Verify Cover' -o $onScreen
        $pixel = { param($file, $x, $y) $bmp = [Drawing.Bitmap]::FromFile($file); try { $c = $bmp.GetPixel($x, $y); "$($c.R),$($c.G),$($c.B)" } finally { $bmp.Dispose() } }
        $ownPixel = if (Test-Path $own) { & $pixel $own ($bx - 40) $by } else { 'no file' }
        $coverPixel = if (Test-Path $onScreen) { & $pixel $onScreen ($bx - 40) $by } else { 'no file' }
        Check 'screenshot --window shows the window itself although another window covers it, and says that it is covered' ($sr.Code -eq 0 -and $sr.Out -match 'ON THE SCREEN about \d+% of it is behind "AP Verify Cover"' -and $ownPixel -ne '255,0,255' -and $ownPixel -ne 'no file' -and $coverPixel -eq '255,0,255') "window: $ownPixel  cover: $coverPixel`n$($sr.Out)"
    } else { Check 'the full-size cover window appeared' $false "$($cw.Out) / $press" }
    [void](AP -t local ui click 'Hide cover' --window 'AP Verify Window')
    [void](AP -t local wait --no-window 'AP Verify Cover' --timeout 10s)
    [void](AP -t local ui click 'First tab' --window 'AP Verify Window')
    Check 'ui: tree shows the edit field by id' ($tree.Out -match 'Edit.*#inputBox') $tree.Out
    $s = AP -t local ui set '#inputBox' 'hello ui' --window 'AP Verify Window'
    Check 'ui set succeeds' ($s.Code -eq 0) $s.Out
    Check 'ui get reads the value back' ((AP -t local ui get '#inputBox' --window 'AP Verify Window').Out -match '=hello ui') ''

    # Saying what is expected instead of reading the state: one line, pass or fail.
    $r = AP -t local expect --ui '#inputBox' --has 'hello ui' --in 'AP Verify Window'
    Check 'expect --ui --has: one line and exit 0 when the control reads that' ($r.Code -eq 0 -and $r.Out -match "^ok: control '#inputBox' to read /hello ui/") "$($r.Code) $($r.Out)"
    $r = AP -t local expect --ui '#inputBox' --has 'something else' --in 'AP Verify Window' --timeout 1s
    Check 'expect that does not hold: exit 1, and what the control reads instead' ($r.Code -eq 1 -and $r.Out -match '^FAILED after 1s: .*\(it reads: Edit.* #inputBox =hello ui\)') "$($r.Code) $($r.Out)"
    $r = AP -t local wait --ui 'NoSuchControlZz' --in 'AP Verify Window' --timeout 1s
    Check 'wait --ui for a control that is not there: 124, and it says there is none' ($r.Code -eq 124 -and $r.Out -match "no control 'NoSuchControlZz' in window") "$($r.Code) $($r.Out)"
    $r = AP -t local expect --no-ui 'NoSuchControlZz' --in 'AP Verify Window'
    Check 'expect --no-ui holds for a control that is not there, and not for one that is' ($r.Code -eq 0 -and (AP -t local expect --no-ui 'Press me' --in 'AP Verify Window' --timeout 1s).Code -eq 1) "$($r.Code) $($r.Out)"
    $r = AP -t local expect --ui 'Press me' --in 'No Such Window Zz' --timeout 1s
    Check 'expect in a window that does not exist fails and says that (not "no such control")' ($r.Code -eq 1 -and $r.Out -match "no window matches 'No Such Window Zz'") "$($r.Code) $($r.Out)"

    # A list of commands as one command: quiet when all went well, the failed step when not.
    $stepsFile = Join-Path $work 'steps.txt'
    @('# a comment', 'ui set "#inputBox" "from steps" --window "AP Verify Window"', 'expect --ui "#inputBox" --has "from steps" --in "AP Verify Window"', 'try expect --ui "#inputBox" --has never --in "AP Verify Window" --timeout 1s', 'sleep 100ms', 'show ui get "#inputBox" --window "AP Verify Window"') | Set-Content $stepsFile -Encoding UTF8
    $r = AP -t local run $stepsFile
    Check 'run: every step ran; only the output of the `show` step and one line come back' ($r.Code -eq 0 -and $r.Out -match '(?m)^> ui get "#inputBox"' -and $r.Out -match '=from steps' -and $r.Out -match '(?m)^ok: 5 steps in .*failed but allowed to \(try\): step 3 exit 1' -and $r.Out -notmatch 'set Edit') "$($r.Code) $($r.Out)"
    @('expect --ui "#inputBox" --has nope --in "AP Verify Window" --timeout 1s', 'ui set "#inputBox" "must not run" --window "AP Verify Window"') | Set-Content $stepsFile -Encoding UTF8
    $r = AP -t local run $stepsFile --no-evidence
    Check 'run: stops at the step that fails, with its output and exit code; the rest is not run' ($r.Code -eq 1 -and $r.Out -match '(?m)^step 1 of 2 FAILED \(exit 1\): expect ' -and $r.Out -match 'it reads: Edit.*=from steps' -and $r.Out -match '1 step was not run' -and (AP -t local ui get '#inputBox' --window 'AP Verify Window').Out -match '=from steps') "$($r.Code) $($r.Out)"
    Remove-Item $clickFile -ErrorAction SilentlyContinue
    @('ui click "Press me" --window "AP Verify Window"', 'nosuchcommandzz foo') | Set-Content $stepsFile -Encoding UTF8
    $r = AP -t local run $stepsFile
    Start-Sleep -Milliseconds 300
    Check 'run: a line that is not a command means nothing is run' ($r.Code -eq 2 -and $r.Out -match "line 2: 'nosuchcommandzz' is not a command" -and $r.Out -match 'Nothing was run' -and -not (Test-Path $clickFile)) "$($r.Code) $($r.Out)"
    # The list again and again: where it stops, what it says of the round that failed, {n}, and a step that gets slower.
    $rep = Join-Path $work 'repeat.txt'
    Set-Content $rep "exec -- 'if ({n} -eq 4) { Write-Output `"broke in round {n}`"; exit 9 }'`nshow expect --file `"$file`"" -Encoding UTF8
    (Get-Content $rep -Raw).Replace('exec -- ', 'exec ') | Set-Content $rep -Encoding UTF8
    $r = AP -t local run $rep --repeat 3
    Check 'run --repeat: all rounds good: the last round''s show output, one ok line and how long a round took' ($r.Code -eq 0 -and $r.Out -match '(?m)^ok: 3 rounds of 2 steps in ' -and $r.Out -match '(?m)^a round took \S+ \(median; ' -and ([regex]::Matches($r.Out, '(?m)^> ')).Count -eq 1) $r.Out
    $r = AP -t local run $rep --repeat 9 --no-evidence
    Check 'run --repeat: stops at the first round that fails, with its number, its output and its exit code' ($r.Code -eq 9 -and $r.Out -match '(?m)^round 4 FAILED after ' -and $r.Out -match '(?m)^broke in round 4' -and $r.Out -match '(?m)^3 of 4 rounds passed, 1 failed') "$($r.Code) $($r.Out)"
    $r = AP -t local run $rep --repeat 6 --keep-going --no-evidence
    Check 'run --repeat --keep-going: the rounds after it run too' ($r.Code -eq 9 -and $r.Out -match '(?m)^5 of 6 rounds passed, 1 failed') "$($r.Code) $($r.Out)"
    $r = AP run $rep --repeat
    Check 'run --repeat without a number is refused (it would never end)' ($r.Code -eq 2 -and $r.Out -match '--repeat needs a value') "$($r.Code) $($r.Out)"
    $r = AP run $rep --full
    Check 'run --full: refused with where it belongs, not ignored' ($r.Code -eq 2 -and $r.Out -match 'Nothing was run') "$($r.Code) $($r.Out)"
    $own = Join-Path $work 'own-target.txt'; Set-Content $own 'show ps --top 1 -t local' -Encoding UTF8
    $r = AP -t no-such-pc-zz run $own
    Check 'run: a step''s own -t wins also when it comes after the command' ($r.Code -eq 0 -and $r.Out -match 'processes') "$($r.Code) $($r.Out)"
    $r = AP -t local run $rep --keep-going
    Check 'run --keep-going without --repeat: refused, nothing run' ($r.Code -eq 2 -and $r.Out -match 'Nothing was run') "$($r.Code) $($r.Out)"
    [void](AP -t local ui set '#inputBox' 'hello ui' --window 'AP Verify Window')
    $r = AP -t local ui click 'NoSuchControlZz' --window 'AP Verify Window'
    Check 'ui: "no such control" names the window that was looked in' ($r.Code -ne 0 -and $r.Out -match "no control 'NoSuchControlZz' in window `"AP Verify Window`"") $r.Out
    $s = AP -t local ui set '#inputBox' 'read back' --window 'AP Verify Window'
    Check 'ui set says what the control holds afterwards' ($s.Code -eq 0 -and $s.Out -match 'now ="read back"') $s.Out
    [void](AP -t local ui set '#inputBox' 'hello ui' --window 'AP Verify Window')
    $s = AP -t local ui set '#editCombo' 'typed-in' --window 'AP Verify Window'
    $g = (AP -t local ui get '#editCombo' --window 'AP Verify Window').Out
    Check 'ui set on a combo box puts the text into it (its edit field), and the value is there afterwards' ($s.Code -eq 0 -and $g -match '=typed-in') "$($s.Out) / $g"
    $s = AP -t local ui set '#listCombo' 'NotInTheList' --window 'AP Verify Window'
    $g = (AP -t local ui get '#listCombo' --window 'AP Verify Window').Out
    Check 'ui set that a control does not take is an error, not a silent success' ($s.Code -ne 0 -and $g -match '=Alpha' -and $g -notmatch 'NotInTheList') "$($s.Code) $($s.Out) / $g"
    $c = AP -t local ui click 'Press me' --window 'AP Verify Window'
    Start-Sleep -Milliseconds 500
    Check 'ui click invoked the button (app saw the text)' ((Test-Path $clickFile) -and ((Get-Content $clickFile -Raw -Encoding UTF8) -eq 'clicked:hello ui')) "$($c.Out) / file: $(if (Test-Path $clickFile) { Get-Content $clickFile -Raw -Encoding UTF8 })"

    # An action says what it changed on the screen, so that no second command is needed to find out.
    # What another program shows meanwhile (the person's browser and its link preview) is listed with its name, rightly: once more then.
    1..6 | ForEach-Object { if ($c.Out -match ' pid (\d+)\)' -and [int]$Matches[1] -ne $form.Id) { Start-Sleep 1; $c = AP -t local ui click 'Press me' --window 'AP Verify Window' } }
    Check 'ui click says so when nothing changed on the screen' ($c.Out -match '(?m)^no change seen within \d+(\.\d+)?s \(windows, and this window''s controls\)') $c.Out
    $s = AP -t local ui click 'Check me' --window 'AP Verify Window'
    Check 'ui click says which control reads differently afterwards, and what it read before' ($s.Out -match '(?m)^changed within \d' -and $s.Out -match '(?m)^\s+~ CheckBox "Check me" #checkBox \((un)?checked\)\s+\(was \((un)?checked\)\)\s*$') $s.Out
    $s = AP -t local ui click 'Check me' --window 'AP Verify Window' --no-watch
    Check 'ui click --no-watch leaves the look at the screen out' ($s.Code -eq 0 -and $s.Out -match 'CheckBox "Check me"' -and $s.Out -notmatch 'changed within|no change seen') $s.Out

    # A window without a title (a WPF dialog, a login or splash screen often has none): listed by its class, found
    # by it, its unnamed controls picked by kind and number or by position, and what it says read whole.
    $untitledScript = Join-Path $work 'untitled.ps1'
    @'
Add-Type -AssemblyName System.Windows.Forms
$u = New-Object Windows.Forms.Form; $u.Text = ''; $u.Width = 380; $u.Height = 260; $u.StartPosition = 'Manual'; $u.Left = 620; $u.Top = 300
$box = New-Object Windows.Forms.TextBox; $box.Left = 20; $box.Top = 20; $box.Width = 200; $box.Text = 'apverify-unnamed'
$long = New-Object Windows.Forms.Label; $long.Left = 20; $long.Top = 60; $long.Width = 340; $long.Height = 60
$long.Text = 'The plugin version differs from the program. Installed: v1.0.0.12  Shipped with the program: v1.0.0.15 apverify-end'
$toast = New-Object Windows.Forms.Button; $toast.Name = 'toastButton'; $toast.Text = 'Toast'; $toast.Left = 20; $toast.Top = 140; $toast.Width = 100
$toast.Add_Click({
    $t = New-Object Windows.Forms.Form; $t.Text = ''; $t.FormBorderStyle = 'None'; $t.ShowInTaskbar = $false; $t.StartPosition = 'Manual'; $t.Left = 640; $t.Top = 320; $t.Width = 260; $t.Height = 60
    $l = New-Object Windows.Forms.Label; $l.Text = 'apverify toast text'; $l.Left = 10; $l.Top = 10; $l.Width = 240; $t.Controls.Add($l)
    $timer = New-Object Windows.Forms.Timer; $timer.Interval = 400; $timer.Add_Tick({ $timer.Stop(); $t.Close() }.GetNewClosure()); $t.Show($u); $timer.Start()
})
# The same, but its program is busy for two seconds from just after the window has opened until it closes it.
$busy = New-Object Windows.Forms.Button; $busy.Name = 'busyToast'; $busy.Text = 'Late'; $busy.Left = 140; $busy.Top = 140; $busy.Width = 100
$busy.Add_Click({
    $t = New-Object Windows.Forms.Form; $t.Text = ''; $t.FormBorderStyle = 'None'; $t.ShowInTaskbar = $false; $t.StartPosition = 'Manual'; $t.Left = 640; $t.Top = 320; $t.Width = 260; $t.Height = 60
    $timer = New-Object Windows.Forms.Timer; $timer.Interval = 20; $timer.Add_Tick({ $timer.Stop(); [Threading.Thread]::Sleep(2000); $t.Close() }.GetNewClosure()); $t.Show($u); $t.Refresh(); $timer.Start()
})
$u.Controls.Add($box); $u.Controls.Add($long); $u.Controls.Add($toast); $u.Controls.Add($busy)
[Windows.Forms.Application]::Run($u)
'@ | Set-Content $untitledScript -Encoding UTF8
    $untitled = Start-Process powershell -ArgumentList '-NoProfile', '-STA', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-File', "`"$untitledScript`"" -PassThru
    $script:extra += $untitled
    $uLine = $null; 1..240 | ForEach-Object { if (-not $uLine) { Start-Sleep -Milliseconds 250; $uLine = ((AP -t local windows).Out -split "`n" | Where-Object { $_ -match "^0x[0-9A-F]+\s+$($untitled.Id)\s+powershell\.exe\s" } | Select-Object -First 1) } }
    Check 'windows lists a window without a title, by its class in brackets' ($uLine -match '\[WindowsForms10\.Window\.[^\]]*\]\s*$') "$uLine"
    $uHwnd = if ($uLine -match '^(0x[0-9A-F]+)\s') { $Matches[1] } else { '0x0' }
    $uSize = if ($uLine -match '\s(\d+x\d+)\s') { $Matches[1] } else { '?' }   # in physical pixels: on a scaled display not 380x260
    $r = AP -t local ui get Edit:1 --window $uHwnd
    Check 'ui get Edit:1: a control with neither name nor id, by kind and number' ($r.Code -eq 0 -and $r.Out -match '^Edit \[[^\]]+\] =apverify-unnamed @\d+,\d+') "$($r.Code) $($r.Out)"
    $editAt = if ($r.Out -match '@(\d+),(\d+)') { "@$($Matches[1]),$($Matches[2])" } else { '@0,0' }
    $r = AP -t local ui get $editAt --window $uHwnd
    Check 'ui get @x,y: the control at that point of the screen' ($r.Code -eq 0 -and $r.Out -match '^Edit \[[^\]]+\] =apverify-unnamed') "$editAt $($r.Code) $($r.Out)"
    $r = AP -t local ui get Edit --window $uHwnd
    Check 'ui get Edit (a kind, not a name): says how such a control is named instead' ($r.Code -ne 0 -and $r.Out -match "'Edit' is a kind of control, not a name" -and $r.Out -match 'Edit:1' -and $r.Out -notmatch 'it has no title') "$($r.Code) $($r.Out)"
    $r = AP -t local ui $uHwnd
    Check 'ui listing: a long text is cut, and the first line says so and names the window by handle and class' ($r.Out -match "^window $uHwnd \[WindowsForms10\.Window" -and $r.Out -match 'ui get <name>. gives it whole' -and $r.Out -match 'Text "The plugin version[^"]*…"' -and $r.Out -notmatch 'apverify-end') $r.Out
    $r = AP -t local ui get 'The plugin version' --window $uHwnd
    Check 'ui get: the whole text, not cut' ($r.Code -eq 0 -and $r.Out -match 'Shipped with the program: v1\.0\.0\.15 apverify-end"') $r.Out
    $hint = (AP -t local ui 'No Such Window Zz').Out
    $pasted = if ($hint -match "$uHwnd (\[[^\]]+\])") { $Matches[1] } else { '' }
    $r = AP -t local ui get Edit:1 --window $pasted
    Check 'a window without a title is found by its class as agentprobe printed it (brackets and … included)' ($pasted -match '…\]$' -and $r.Code -eq 0 -and $r.Out -match '=apverify-unnamed') "pasted '$pasted'`n$hint`n$($r.Out)"
    # Its text can only be read while it is there (0.4 s): a machine that stands still just then misses it, and says so.
    $r = $null; foreach ($i in 1..4) { if (-not $r -or $r.Out -match 'could not be read in time') { $r = AP -t local ui click Toast --window $uHwnd } }
    Check 'ui click: a window that opens and closes again within the look is still reported, with what it said' ($r.Code -eq 0 -and $r.Out -match '\+ popup \[[^\]]+\] \(powershell\.exe pid \d+\) opened, \d+x\d+, and closed again within this look; it said:' -and $r.Out -match '(?m)^\s+Text "apverify toast text"') $r.Out
    $r = AP -t local ui click '#busyToast' --window $uHwnd
    Check 'ui click: a window that closed while its busy program kept the look waiting is not reported as open' ($r.Code -eq 0 -and $r.Out -notmatch '(?m)opened, \d+x\d+\s*$' -and ($r.Out -match 'and closed again within this look' -or $r.Out -match 'no change seen')) $r.Out
    $r = AP -t local ui '0x7FFFFFF0'
    Check 'ui of a window that does not exist (any more): says it is gone, not "elevated?"' ($r.Code -ne 0 -and $r.Out -match 'that window is gone' -and $r.Out -notmatch 'elevated') $r.Out
    $r = AP -t local ui get Edit:1 --window ([Convert]::ToInt64($uHwnd.Substring(2), 16))
    Check 'a window handle given as a decimal number (what PowerShell makes of an unquoted 0x...) is found' ($r.Code -eq 0 -and $r.Out -match '=apverify-unnamed') $r.Out
    $sameScript = Join-Path $work 'same.ps1'
    @'
param($State)
Add-Type -AssemblyName System.Windows.Forms
$f = New-Object Windows.Forms.Form; $f.Text = 'AP Same Title'; $f.Width = 300; $f.Height = 150; $f.StartPosition = 'Manual'; $f.Left = 900; $f.Top = 200
if ($State -eq 'min') { $f.WindowState = 'Minimized' }
[Windows.Forms.Application]::Run($f)
'@ | Set-Content $sameScript -Encoding UTF8
    $sameMin = Start-Process powershell -ArgumentList '-NoProfile', '-STA', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-File', "`"$sameScript`"", '-State', 'min' -PassThru
    $sameOn = Start-Process powershell -ArgumentList '-NoProfile', '-STA', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-File', "`"$sameScript`"", '-State', 'on' -PassThru
    $script:extra += $sameMin, $sameOn
    $both = $false; 1..240 | ForEach-Object { if (-not $both) { Start-Sleep -Milliseconds 250; $both = @((AP -t local windows 'AP Same Title').Out -split "`n" | Where-Object { $_ -match 'AP Same Title' }).Count -ge 2 } }
    $r = AP -t local ui 'AP Same Title'
    Check 'ui with a title two windows have: the one on the screen is taken, and the answer names the other' ($both -and $r.Out -match "(?m)^\[2 windows match 'AP Same Title': took 0x[0-9A-F]+ \(powershell\.exe pid $($sameOn.Id), [^)]*\); also 0x[0-9A-F]+ \(powershell\.exe pid $($sameMin.Id), minimized\)") $r.Out
    Stop-Process -Id $sameMin.Id, $sameOn.Id -Force -ErrorAction SilentlyContinue

    $r = AP -t local triage $untitled.Id
    Check 'triage <app>: the windows it shows, with what they say, and a finding when it shows only a small one' ($r.Out -match "(?m)^window\s+$uHwnd \[WindowsForms10\.Window[^\]]*\] $uSize" -and $r.Out -match '(?m)^\s+Edit =apverify-unnamed\s*$' -and $r.Out -match '(?m)^\s+Button "Toast"' -and $r.Out -match "shows only a $uSize window \($uHwnd, above\)") $r.Out
    Stop-Process -Id $untitled.Id -Force -ErrorAction SilentlyContinue

    # A time that the gesture does not take is refused before any input (each gesture has its own).
    $r = AP -t local touch tap 10 10 --screen --duration 300ms --window 'AP Verify Window'
    Check 'touch tap --duration: refused, nothing touched (the move time is a drag''s)' ($r.Code -ne 0 -and $r.Out -match 'touch tap: --duration is not one of its options \(it takes --hold\); nothing was done') "$($r.Code) $($r.Out)"
    $r = AP -t local touch dtap 10 10 --screen --hold 300ms --window 'AP Verify Window'
    Check 'touch dtap --hold: refused, a double tap has a finger''s timing' ($r.Code -ne 0 -and $r.Out -match 'touch dtap: --hold is not one of its options \(a double tap') "$($r.Code) $($r.Out)"

    # A value that is not one of an option's, or that would not be followed, is refused before anything is done: it was
    # taken for the default without a word (a click with the left button, a turn of the wheel wherever the pointer was).
    $r = AP -t local click 10 10 --screen --button rigth
    Check 'click --button with an unknown button: refused, nothing clicked' ($r.Code -eq 2 -and $r.Out -match '--button is left, right or middle' -and $r.Out -match 'Nothing was clicked') "$($r.Code) $($r.Out)"
    $r = AP -t local scroll 3 640; $r2 = AP -t local scroll 3 abc def
    Check 'scroll with half a position, or with words for one: refused, nothing scrolled' ($r.Code -eq 2 -and $r.Out -match 'Nothing was scrolled' -and $r2.Code -eq 2 -and $r2.Out -match "'abc def' is not a position") "$($r.Code) $($r.Out) / $($r2.Code) $($r2.Out)"
    $none = Join-Path $work 'refused.png'
    $r = AP -t local screenshot --scale 3 -o $none; $r2 = AP -t local screenshot --display 1 --window 'AP Verify Window' -o $none
    Check 'screenshot --scale above 1, or --display together with --window: refused, no picture' ($r.Code -eq 2 -and $r.Out -match 'from 0\.1 to 1' -and $r2.Code -eq 2 -and $r2.Out -match '--display and --window' -and -not (Test-Path $none)) "$($r.Code) $($r.Out) / $($r2.Code) $($r2.Out)"
    $r = AP -t local display modes 99; $r2 = AP -t local display modes 1
    Check 'display modes of a display that is not there: an error, not an empty answer' ($r.Code -eq 2 -and $r.Out -match 'display 99 does not exist' -and ($r2.Code -ne 0 -or $r2.Out -match '(?m)^display 1: ')) "$($r.Code) $($r.Out) / $($r2.Code) $($r2.Out)"

    # Windows off the screen that never take the focus: one with more controls than a look for one control reads, one
    # whose program goes deaf for longer than `ui click` waits, and one that changes its color all over (session checks).
    $quietScript = Join-Path $work 'quiet.ps1'; $quietClick = Join-Path $work 'quiet-click.txt'; $quietGo = Join-Path $work 'quiet-go.txt'
    @'
param($Mode, $ClickFile, $GoFile)
Add-Type -ReferencedAssemblies System.Windows.Forms, System.Drawing -TypeDefinition 'public class Quiet : System.Windows.Forms.Form { protected override bool ShowWithoutActivation { get { return true; } } protected override System.Windows.Forms.CreateParams CreateParams { get { var p = base.CreateParams; p.ExStyle |= 0x08000080; return p; } } }'
$f = New-Object Quiet; $f.Text = "AP Quiet $Mode"; $f.Width = 300; $f.Height = 200; $f.StartPosition = 'Manual'; $f.Left = -4000; $f.Top = -4000; $f.ShowInTaskbar = $false
$b = New-Object Windows.Forms.Button; $b.Name = 'press'; $b.Text = 'Press'; $b.Add_Click({ [IO.File]::WriteAllText($ClickFile, 'clicked') }); $f.Controls.Add($b)
if ($Mode -eq 'many') { $l = New-Object Windows.Forms.ListBox; $l.Top = 40; $l.Height = 90; $l.Items.AddRange([object[]](1..5000 | ForEach-Object { "row $_" })); $f.Controls.Add($l) }
if ($Mode -eq 'flash') { $f.FormBorderStyle = 'None'; $f.Controls.Clear(); $f.BackColor = 'Red' }
$t = New-Object Windows.Forms.Timer; $t.Interval = 200; $t.Add_Tick({ if ($Mode -eq 'busy' -and (Test-Path $GoFile)) { $t.Stop(); [IO.File]::WriteAllText("$GoFile.seen", 'x'); [Threading.Thread]::Sleep(45000); [IO.File]::WriteAllText("$GoFile.done", 'x') } elseif ($Mode -eq 'flash' -and (Test-Path "$GoFile.flash")) { $t.Stop(); $f.BackColor = 'Blue' } }); $t.Start()
[Windows.Forms.Application]::Run($f)
'@ | Set-Content $quietScript -Encoding UTF8
    $quiet = @(foreach ($mode in 'many', 'busy', 'flash') { Start-Process powershell -ArgumentList '-NoProfile', '-STA', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-File', "`"$quietScript`"", $mode, "`"$quietClick`"", "`"$quietGo`"" -PassThru })
    $script:extra += $quiet
    $shown = (AP -t local wait --window 'AP Quiet many' --timeout 90s).Code -eq 0 -and (AP -t local wait --window 'AP Quiet busy' --timeout 90s).Code -eq 0
    # Whether the look ends at 4000 controls or at its time limit depends on the machine: neither is "gone".
    $r = AP -t local expect --no-ui 'NoSuchControlZz' --in 'AP Quiet many' --timeout 1s
    Check 'expect --no-ui in a window with more controls than were read: not "gone", and it says why' ($shown -and $r.Code -eq 1 -and $r.Out -match 'could not be looked in: (only the first 4000 controls|ui: not finished within)') "$($r.Code) $($r.Out)"
    Stop-Process -Id $quiet[0].Id -Force -ErrorAction SilentlyContinue

    # raw input: focus, click by coordinates from the tree, select all, type, press the button with the keyboard
    if (-not $SkipInput) {
    Remove-Item $clickFile -ErrorAction SilentlyContinue
    [void](AP -t local focus 'AP Verify Window'); Start-Sleep -Milliseconds 300
    $edit = (AP -t local ui 'AP Verify Window' --pos --grep inputBox).Out
    if ($edit -match '@(\d+),(\d+)') {
        $ex = [int]$Matches[1]; $ey = [int]$Matches[2]
        # --hover moves the pointer and presses nothing
        Add-Type -AssemblyName System.Windows.Forms
        [void](AP -t local click ($ex + 15) ($ey + 2) --hover --screen); Start-Sleep -Milliseconds 200
        $at = [System.Windows.Forms.Cursor]::Position
        Check 'click --hover moves the pointer there without clicking' ([Math]::Abs($at.X - ($ex + 15)) -le 1 -and [Math]::Abs($at.Y - ($ey + 2)) -le 1 -and -not (Test-Path $clickFile)) "pointer at $($at.X),$($at.Y), asked for $($ex + 15),$($ey + 2)"
        $cr = AP -t local click $ex $ey --screen; Start-Sleep -Milliseconds 200
        Check 'click names the window that got the click' ($cr.Out -match "clicked at screen $ex,$ey on `"AP Verify Window`" \(powershell\.exe pid $($form.Id)\)") $cr.Out
        [void](AP -t local key ctrl+a --no-watch); [void](AP -t local type 'typed 한글 a\nb' --no-watch); Start-Sleep -Milliseconds 300
        Check 'click + type put the text in the field, backslashes untouched, --no-watch not typed' ((AP -t local ui get '#inputBox' --window 'AP Verify Window').Out -match '=typed 한글 a\\nb @') (AP -t local ui get '#inputBox' --window 'AP Verify Window').Out
        [void](AP -t local key tab); [void](AP -t local key space); Start-Sleep -Milliseconds 500
        Check 'key presses reached the app (button pressed with the keyboard)' ((Test-Path $clickFile) -and ((Get-Content $clickFile -Raw -Encoding UTF8) -eq 'clicked:typed 한글 a\nb')) "file: $(if (Test-Path $clickFile) { Get-Content $clickFile -Raw -Encoding UTF8 })"
        # A character that is written with Shift, and the plus sign, which joins the keys of a combination.
        [void](AP -t local click $ex $ey --screen); [void](AP -t local key ctrl+a --no-watch)
        $r = AP -t local key ? --no-watch; $r2 = AP -t local key plus --no-watch; Start-Sleep -Milliseconds 300
        $got = (AP -t local ui get '#inputBox' --window 'AP Verify Window').Out
        Check 'key ? and key plus arrive as those characters, with the Shift they need' ($r.Code -eq 0 -and $r2.Code -eq 0 -and $got -match '=\?\+ @') "$($r.Out) / $($r2.Out) / $got"
    } else { Check 'ui: edit field position' $false $edit }

    # Touch: the app must see a finger, not the mouse (Windows marks the mouse messages it makes from touch).
    $press = (AP -t local ui 'AP Verify Window' --pos --grep pressButton).Out
    if ($press -match '@(\d+),(\d+)') {
        $px = $Matches[1]; $py = $Matches[2]
        Remove-Item $clickFile, $touchFile -ErrorAction SilentlyContinue
        [void](AP -t local click "@$px,$py"); Start-Sleep -Milliseconds 400
        Check 'the test window tells mouse from touch: a mouse click is seen as mouse, and it presses the button' ((Get-Content $touchFile -Raw -ErrorAction SilentlyContinue) -eq 'mouse' -and (Test-Path $clickFile)) "$(if (Test-Path $touchFile) { Get-Content $touchFile -Raw }) / pressed: $(Test-Path $clickFile)"
        # A WPF ToggleButton offers only "toggle", which would flip its state without the app's click handler running.
        Remove-Item $toggleFile -ErrorAction SilentlyContinue
        [void](AP -t local focus 'ApWpf'); Start-Sleep -Milliseconds 400
        $r = AP -t local ui click '#wpfToggle' --window 'ApWpf'; Start-Sleep -Milliseconds 500
        Check 'ui click on a button that can only be toggled uses the mouse, so the app''s click handler runs' ($r.Code -eq 0 -and $r.Out -match 'with the mouse \(a button that can only be toggled' -and (Get-Content $toggleFile -Raw -ErrorAction SilentlyContinue) -eq 'toggle-clicked') "$($r.Code) $($r.Out) / $(if (Test-Path $toggleFile) { Get-Content $toggleFile -Raw })"
        # A WPF RadioButton's own action (select) sets it without its Click handler or Command: the mouse clicks it.
        Remove-Item $radioFile -ErrorAction SilentlyContinue
        $r = AP -t local ui click '#wpfRadio' --window 'ApWpf'; Start-Sleep -Milliseconds 500
        Check 'ui click on a radio button uses the mouse, so the app''s click handler runs' ($r.Code -eq 0 -and $r.Out -match 'with the mouse \(a radio button' -and (Get-Content $radioFile -Raw -ErrorAction SilentlyContinue) -eq 'radio-clicked') "$($r.Code) $($r.Out) / $(if (Test-Path $radioFile) { Get-Content $radioFile -Raw })"
        # A toggle button in a list item that is scrolled out of the list: the item is scrolled into view, then the
        # mouse clicks the button (before, it was only toggled, and the app's click handler did not run).
        Remove-Item $pickFile -ErrorAction SilentlyContinue
        $r = AP -t local ui click '#pick1' --window 'ApWpf'; Start-Sleep -Milliseconds 500
        Check 'ui click on a control scrolled out of its list: scrolled into view first, then clicked with the mouse' ($r.Code -eq 0 -and $r.Out -match '(?m)^clicked Button "Pick 1" at \d+,\d+ with the mouse \(a button that can only be toggled[^\n]*; it was scrolled into view first \(it was ' -and (Get-Content $pickFile -Raw -ErrorAction SilentlyContinue) -eq 'pick1') "$($r.Code) $($r.Out) / $(if (Test-Path $pickFile) { Get-Content $pickFile -Raw })"
        # focus presses Alt to be allowed to change the window in front: that must not leave the app in its menu, where
        # the next keys typed would go (GUI_INMENUMODE). From another window, and when it is in front already.
        Add-Type -Namespace ApVerify -Name MenuMode -MemberDefinition '[StructLayout(LayoutKind.Sequential)] public struct GI { public int cb, flags; public IntPtr a, f, c, m, s, r; public int l, t, rr, b; } [DllImport("user32.dll")] static extern bool GetGUIThreadInfo(uint t, ref GI g); public static bool InMenu() { var g = new GI(); g.cb = Marshal.SizeOf(typeof(GI)); GetGUIThreadInfo(0, ref g); return (g.flags & 4) != 0; }'
        $menu = @(); foreach ($i in 1..3) { foreach ($to in 'ApWpf', 'AP Verify Window', 'AP Verify Window') { $fo = AP -t local focus $to; Start-Sleep -Milliseconds 300; $menu += [ApVerify.MenuMode]::InMenu() } }
        Check 'focus does not leave the window in its menu' ($fo.Code -eq 0 -and $menu -notcontains $true) "in menu after each: $($menu -join ', ') / $($fo.Out)"
        [void](AP -t local focus 'AP Verify Window'); Start-Sleep -Milliseconds 300
        Remove-Item $dblFile -ErrorAction SilentlyContinue
        $r = AP -t local ui dblclick 'item 7' --window 'AP Verify Window'; Start-Sleep -Milliseconds 500
        Check 'ui dblclick on a list item scrolled out of sight: scrolled into view, and the app sees the double click on it' ($r.Code -eq 0 -and $r.Out -match '(?m)^double-clicked ListItem "item 7" at \d+,\d+; it was scrolled into view first \(it was ' -and (Get-Content $dblFile -Raw -ErrorAction SilentlyContinue) -eq 'item 7') "$($r.Code) $($r.Out) / $(if (Test-Path $dblFile) { Get-Content $dblFile -Raw })"
        [void](AP -t local focus 'AP Verify Window'); Start-Sleep -Milliseconds 300
        Remove-Item $clickFile, $touchFile -ErrorAction SilentlyContinue
        $r = AP -t local touch tap "@$px,$py" --window 'AP Verify Window'; Wait-Arrived $clickFile
        if ($r.Out -match 'Windows refused the touch input \(InitializeTouchInjection') {
            Write-Host "  skipped: this Windows does not accept injected touch input ($($r.Out.Trim()))." -ForegroundColor Yellow
        } else {
            Check 'touch tap presses the button, and the app sees touch input' ($r.Code -eq 0 -and $r.Out -match "tapped by touch at screen $px,$py on `"AP Verify Window`"" -and (Test-Path $clickFile) -and (Get-Content $touchFile -Raw -ErrorAction SilentlyContinue) -eq 'touch') "$($r.Code) $($r.Out) / pressed: $(Test-Path $clickFile) / seen as: $(if (Test-Path $touchFile) { Get-Content $touchFile -Raw })`n$((AP -t local windows 'AP Verify').Out)"
            # (The tap above is the first touch of this logon session when the suite runs on a fresh machine, and
            # it is sent with the look at the screen around it, so the process lives on after it: the case in
            # which a tap used to reach the button without pressing it.)
            # The same tap again, and once without the look at the screen: each must press the button.
            Remove-Item $clickFile, $touchFile -ErrorAction SilentlyContinue
            $r = AP -t local touch tap "@$px,$py" --window 'AP Verify Window'; Wait-Arrived $clickFile
            Check 'touch tap a second time presses the button again' ($r.Code -eq 0 -and (Test-Path $clickFile) -and (Get-Content $touchFile -Raw -ErrorAction SilentlyContinue) -eq 'touch') "$($r.Code) $($r.Out) / pressed: $(Test-Path $clickFile) / seen as: $(if (Test-Path $touchFile) { Get-Content $touchFile -Raw })`n$((AP -t local windows 'AP Verify').Out)"
            Remove-Item $clickFile, $touchFile -ErrorAction SilentlyContinue
            $r = AP -t local touch tap "@$px,$py" --window 'AP Verify Window' --no-watch; Wait-Arrived $clickFile
            Check 'touch tap --no-watch presses the button and says nothing about the screen' ($r.Code -eq 0 -and (Test-Path $clickFile) -and (Get-Content $touchFile -Raw -ErrorAction SilentlyContinue) -eq 'touch' -and $r.Out -notmatch 'changed within|no change seen') "$($r.Code) $($r.Out) / pressed: $(Test-Path $clickFile) / seen as: $(if (Test-Path $touchFile) { Get-Content $touchFile -Raw })"
            Remove-Item $clickFile, $touchFile -ErrorAction SilentlyContinue
            $r = AP -t local ui tap 'Press me' --window 'AP Verify Window'; Wait-Arrived $clickFile
            Check 'ui tap taps a control by name, by touch' ($r.Code -eq 0 -and $r.Out -match 'tapped Button "Press me" by touch' -and (Test-Path $clickFile) -and (Get-Content $touchFile -Raw -ErrorAction SilentlyContinue) -eq 'touch') "$($r.Code) $($r.Out) / seen as: $(if (Test-Path $touchFile) { Get-Content $touchFile -Raw })"
            Remove-Item $clickFile, $touchFile, $tapsFile -ErrorAction SilentlyContinue
            $r = AP -t local ui dtap 'Press me' --window 'AP Verify Window'; Wait-Arrived $tapsFile 'xx'
            Check 'ui dtap taps twice within one command (the app sees two touches)' ($r.Code -eq 0 -and $r.Out -match 'tapped twice Button "Press me" by touch' -and (Get-Content $tapsFile -Raw -ErrorAction SilentlyContinue) -eq 'xx' -and (Get-Content $touchFile -Raw -ErrorAction SilentlyContinue) -eq 'touch') "$($r.Code) $($r.Out) / taps: $(if (Test-Path $tapsFile) { Get-Content $tapsFile -Raw })"
            Remove-Item $clickFile, $touchFile -ErrorAction SilentlyContinue
            $r = AP -t local touch drag "@$px,$py" "@$([int]$px + 200),$([int]$py + 120)" --duration 200ms; Start-Sleep -Milliseconds 400
            Check 'touch drag that leaves the button does not press it' ($r.Code -eq 0 -and $r.Out -match 'dragged by touch' -and -not (Test-Path $clickFile)) "$($r.Code) $($r.Out)"
            # How long the finger rests before it moves, as the window under it sees the pointer messages.
            $padAt = (AP -t local ui 'AP Verify Window' --pos --grep dragPad).Out
            if ($padAt -match '@(\d+),(\d+)') {
                $gx = [int]$Matches[1]; $gy = [int]$Matches[2]
                Remove-Item $stillFile -ErrorAction SilentlyContinue
                $r = AP -t local touch drag "@$($gx - 35),$gy" "@$($gx + 35),$gy" --duration 200ms --no-watch; Start-Sleep -Milliseconds 400
                $quick = if ((Get-Content $stillFile -Raw -ErrorAction SilentlyContinue) -match 'still=(\d+)') { [int]$Matches[1] } else { -1 }
                Check 'touch drag: the finger moves right after it goes down' ($r.Code -eq 0 -and $quick -ge 0 -and $quick -lt 300) "rested $quick ms / $($r.Out)"
                Remove-Item $stillFile -ErrorAction SilentlyContinue
                $r = AP -t local touch drag "@$($gx - 35),$gy" "@$($gx + 35),$gy" --hold 600ms --duration 200ms --no-watch; Start-Sleep -Milliseconds 400
                $rested = if ((Get-Content $stillFile -Raw -ErrorAction SilentlyContinue) -match 'still=(\d+)') { [int]$Matches[1] } else { -1 }
                Check 'touch drag --hold: the finger rests that long where it went down, then moves, and the answer says so' ($r.Code -eq 0 -and $r.Out -match 'in 200ms after holding still there for 600ms' -and $rested -ge 550 -and $rested -lt 1500) "rested $rested ms / $($r.Out)"
            } else { Check 'ui: the drag pad for the touch drag checks' $false $padAt }
        }
        [void](AP -t local click "@$px,$([int]$py - 45)" --hover)   # the pointer comes back after touch input
    } else { Check 'ui: button position for the touch checks' $false $press }
    }

    # A button whose click handler opens a modal dialog itself, as most WinForms programs do it (the window above opens
    # its dialog from a posted call): the click answers with the dialog, not when the dialog is closed, and the dialog
    # can be read and closed right away. The handler of the second button works for a second before it shows the dialog.
    $directFile = Join-Path $work 'direct.ps1'
    @'
Add-Type -AssemblyName System.Windows.Forms
$f = New-Object Windows.Forms.Form; $f.Text = 'AP Verify Direct'; $f.Width = 360; $f.Height = 160; $f.StartPosition = 'Manual'; $f.Left = 200; $f.Top = 560
function Add-Opener([string]$name, [string]$text, [int]$left, [int]$busyMs) {
    $b = New-Object Windows.Forms.Button; $b.Name = $name; $b.Text = $text; $b.Left = $left; $b.Top = 20; $b.Width = 140; $b.Tag = $busyMs
    $b.Add_Click({ param($sender)
        $busy = [Diagnostics.Stopwatch]::StartNew(); while ($busy.ElapsedMilliseconds -lt [int]$sender.Tag) { }
        $d = New-Object Windows.Forms.Form; $d.Text = 'AP Verify Direct Dialog'; $d.Width = 260; $d.Height = 120; $d.StartPosition = 'Manual'; $d.Left = 600; $d.Top = 560
        $c = New-Object Windows.Forms.Button; $c.Name = 'closeDirect'; $c.Text = 'Close direct'; $c.Left = 20; $c.Top = 20; $c.Width = 120; $c.DialogResult = 'OK'; $d.Controls.Add($c)
        [void]$d.ShowDialog($f)
    })
    $f.Controls.Add($b)
}
Add-Opener 'openDirect' 'Open direct' 20 0
Add-Opener 'openSlow' 'Open slow' 180 1000
[Windows.Forms.Application]::Run($f)
'@ | Set-Content $directFile -Encoding UTF8
    $direct = Start-Process powershell -ArgumentList '-NoProfile', '-STA', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-File', "`"$directFile`"" -PassThru
    $script:extra += $direct
    [void](AP -t local wait --window 'AP Verify Direct' --timeout 90s)
    foreach ($case in @(@{ Button = 'Open direct'; What = 'at once' }, @{ Button = 'Open slow'; What = 'after its handler worked for a second' })) {
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $r = AP -t local ui click $case.Button --window 'AP Verify Direct'
        $took = $clock.Elapsed.TotalSeconds
        Check "ui click on a button whose handler opens a modal dialog itself ($($case.What)): answers with the dialog and what is in it, not when the dialog is closed" ($r.Code -eq 0 -and $took -lt 15 -and $r.Out -match '(?m)^\s+\+ window "AP Verify Direct Dialog" \(powershell\.exe pid \d+\) opened' -and $r.Out -match '(?m)^\s+Button "Close direct" #closeDirect\s*$') "$([math]::Round($took, 1))s`n$($r.Out)"
        $clock.Restart()
        $r = AP -t local ui click 'Close direct' --window 'AP Verify Direct Dialog'
        Check "ui click in that dialog ($($case.What)): it is closed within moments" ($r.Code -eq 0 -and $clock.Elapsed.TotalSeconds -lt 10 -and $r.Out -match 'window "AP Verify Direct Dialog" \(powershell\.exe pid \d+\) closed') "$([math]::Round($clock.Elapsed.TotalSeconds, 1))s`n$($r.Out)"
    }
    Stop-Process -Id $direct.Id -Force -ErrorAction SilentlyContinue

    # A modal dialog disables the window it belongs to: `windows` says so, and a click on that window names it.
    Remove-Item $clickFile -ErrorAction SilentlyContinue
    $od = AP -t local ui click 'Open dialog' --window 'AP Verify Window'
    Check 'ui click says which window opened, with what is in it' ($od.Out -match '(?m)^\s+\+ window "AP Verify Dialog" \(powershell\.exe pid \d+\) opened' -and $od.Out -match '(?m)^\s+Button "Close dialog" #closeDialog\s*$' -and @($od.Out -split "`n" | Where-Object { $_ -match 'Close dialog' }).Count -eq 1) $od.Out
    $dw = AP -t local wait --window 'AP Verify Dialog' --timeout 90s
    $win = (AP -t local windows 'AP Verify').Out
    Check 'windows: the owner of an open modal dialog is marked disabled, the dialog is not' ($dw.Code -eq 0 -and $win -match '(?m)\sdisabled\s+AP Verify Window\s*$' -and $win -notmatch '(?m)disabled\s+AP Verify Dialog' -and $win -match '(?m)^disabled = ') $win
    # What waits at the dialog: `wait --window` for its owner says so, with what the dialog says, and `close` sends
    # nothing to a window under a dialog. (Neither sends input.)
    $ww = AP -t local wait --window 'AP Verify Window' --timeout 5s
    Check 'wait --window: the window is there but disabled under its dialog, and the answer says what the dialog says' ($ww.Code -eq 0 -and $ww.Out -match '(?m)^window 0x[0-9A-F]+ "AP Verify Window" \(powershell\.exe pid \d+\) is disabled: .*window 0x[0-9A-F]+ "AP Verify Dialog"' -and $ww.Out -match '(?m)^\s+Button "Close dialog" #closeDialog\s*$') $ww.Out
    $cl = AP -t local close --pid $form.Id
    Check 'close: a program whose window waits at a dialog is not asked to close, and the answer gives the dialog' ($cl.Code -eq 1 -and $cl.Out -match 'nothing was sent' -and $cl.Out -match '"AP Verify Dialog"' -and $cl.Out -match 'Button "Close dialog"' -and -not $form.HasExited) "$($cl.Code) $($cl.Out)"
    $wp = (AP -t local windows --pid $form.Id).Out
    $rows = @($wp -split "`n" | Where-Object { $_ -match '^0x[0-9A-F]+\s+\d+\s' })
    Check 'windows --pid: only the windows of that process, its dialog among them' ($rows.Count -ge 2 -and @($rows | Where-Object { $_ -notmatch "^0x[0-9A-F]+\s+$($form.Id)\s" }).Count -eq 0 -and $wp -match '(?m)\sAP Verify Dialog\s*$') $wp
    $wg = (AP -t local windows --grep '^AP Verify (Window|Dialog)$').Out
    $rows = @($wg -split "`n" | Where-Object { $_ -match '^0x[0-9A-F]+\s' })
    Check 'windows --grep: a regular expression over the titles' ($rows.Count -eq 2 -and $wg -match '(?m)\sAP Verify Dialog\s*$' -and $wg -match '(?m)\sAP Verify Window\s*$') $wg
    if (-not $SkipInput) {
        $press = (AP -t local ui 'AP Verify Window' --pos --grep pressButton).Out
        if ($press -match '@(\d+),(\d+)') {
            $r = AP -t local click "@$($Matches[1]),$($Matches[2])"
            Start-Sleep -Milliseconds 400
            Check 'click on a disabled window: says that it is disabled, and the app did not get the click' ($r.Out -match 'note: that point is on "AP Verify Window" \(powershell\.exe pid \d+\), which is disabled' -and -not (Test-Path $clickFile)) "$($r.Out) / clicked: $(Test-Path $clickFile)"
        } else { Check 'ui: button position while the dialog is open' $false $press }
    }
    $cd = AP -t local ui click 'Close dialog' --window 'AP Verify Dialog'
    Check 'ui click says which window closed' ($cd.Out -match '(?m)^\s+- window "AP Verify Dialog" \(powershell\.exe pid \d+\) closed') $cd.Out
    Start-Sleep -Milliseconds 700
    $win = (AP -t local windows 'AP Verify').Out
    Check 'windows: no longer disabled once the dialog is closed' ($win -match 'AP Verify Window' -and $win -notmatch 'disabled' -and $win -notmatch 'AP Verify Dialog') $win

    # close: what a window's X button does, then the wait for the program to end; when it does not end, why, as far
    # as it shows: it asks a question (the wait stops early), or it hides its window and goes on. Nothing is killed.
    $closeApp = Join-Path $work 'closeapp.ps1'
    @'
param([string]$Mode = 'normal')
Add-Type -AssemblyName System.Windows.Forms
$f = New-Object Windows.Forms.Form; $f.Text = "AP Close $Mode"; $f.Width = 300; $f.Height = 150; $f.StartPosition = 'Manual'; $f.Left = 900; $f.Top = 200; $f.ShowInTaskbar = $false
$f.Add_FormClosing({ param($s, $e)
    if ($Mode -eq 'ask') { if ([Windows.Forms.MessageBox]::Show($f, 'Save the changes to the test?', 'AP Close Question', 'YesNo') -ne 'Yes') { $e.Cancel = $true } }
    elseif ($Mode -eq 'hide') { $e.Cancel = $true; $f.Hide() } })
[Windows.Forms.Application]::Run($f)
exit 7
'@ | Set-Content $closeApp -Encoding UTF8
    function Start-CloseApp([string]$mode) {
        $p = Start-Process powershell -ArgumentList '-NoProfile', '-STA', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-File', "`"$closeApp`"", '-Mode', $mode -PassThru
        $script:extra += $p
        $w = AP -t local wait --window "AP Close $mode" --timeout 90s
        if ($w.Code -ne 0) { Check "close: the test window ($mode) opens" $false $w.Out }
        return $p
    }
    $p = Start-CloseApp 'normal'
    $r = AP -t local close --pid $p.Id
    [void]$p.WaitForExit(5000)
    Check 'close: the program ends as by its X button, and the answer gives its exit code' ($r.Code -eq 0 -and $p.HasExited -and $p.ExitCode -eq 7 -and $r.Out -match "pid $($p.Id) ended \S+ after its window was asked to close, exit code 7") "$($r.Code) $($r.Out)"
    $p = Start-CloseApp 'ask'
    $r = AP -t local close --pid $p.Id --timeout 20s
    Check 'close: a question the program asks is given with its text, without waiting for --timeout, and nothing is killed' ($r.Code -eq 1 -and -not $p.HasExited -and $r.Out -match 'is still running (\d+(\.\d+)?)s after its window was asked to close; nothing was killed' -and [double]$Matches[1] -lt 10 -and $r.Out -match '"AP Close Question"' -and $r.Out -match 'Save the changes to the test\?') "$($r.Code) $($r.Out)"
    $r = AP -t local wait --exit $p.Id --timeout 2s
    Check 'wait --exit: on a timeout, the dialog the program waits at is named with its text' ($r.Code -eq 124 -and $r.Out -match 'is disabled: .*"AP Close Question"' -and $r.Out -match 'Save the changes to the test\?') "$($r.Code) $($r.Out)"
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    $p = Start-CloseApp 'hide'
    $r = AP -t local close --pid $p.Id --timeout 3s
    Check 'close: a program that hides its window and goes on is said to do so' ($r.Code -eq 1 -and -not $p.HasExited -and $r.Out -match 'no longer shown, and it keeps running') "$($r.Code) $($r.Out)"
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    $p = Start-CloseApp 'normal'
    $r = AP -t local close --window 'AP Close normal'
    [void]$p.WaitForExit(5000)
    Check 'close --window: the one window is closed, and the answer says when it was gone' ($r.Code -eq 0 -and $p.HasExited -and $r.Out -match 'window 0x[0-9A-F]+ "AP Close normal" .* is gone from the screen, \S+ after it was asked to close') "$($r.Code) $($r.Out)"
    # A program of several processes, as a browser is: one with the window, one without. And one that hands over to
    # another process and ends at once, as calc.exe and notepad.exe of Windows 11 do.
    $sib = "apverifysib$([Guid]::NewGuid().ToString('N').Substring(0, 6))"; $sibExe = Join-Path $work "$sib.exe"
    Set-Content "$work\$sib.cs" 'public static class P { [System.STAThread] public static void Main(string[] a) { if (a.Length > 0 && a[0] == "quiet") { System.Threading.Thread.Sleep(90000); return; } if (a.Length > 0 && a[0] == "handover") { System.Diagnostics.Process.Start(System.Reflection.Assembly.GetExecutingAssembly().Location); return; } var f = new System.Windows.Forms.Form(); f.Text = "AP Sibling Window"; f.ShowInTaskbar = false; System.Windows.Forms.Application.Run(f); } }'
    & powershell.exe -NoProfile -Command "Add-Type -Path '$work\$sib.cs' -ReferencedAssemblies System.Windows.Forms -OutputAssembly '$sibExe' -OutputType WindowsApplication" | Out-Null
    if (-not (Test-Path $sibExe)) { Check 'a program with a window could be built for close' $false $sibExe }
    else {
        $quiet = Start-Process $sibExe -ArgumentList 'quiet' -PassThru; $script:extra += $quiet
        $main = Start-Process $sibExe -PassThru; $script:extra += $main
        [void](AP -t local wait --window 'AP Sibling Window' --timeout 90s)
        $r = AP -t local close $sib
        Check 'close: of several processes of one name the one with a window is closed, and the one without is said to be left' ($r.Code -eq 0 -and $main.HasExited -and -not $quiet.HasExited -and $r.Out -match "pid $($main.Id) ended" -and $r.Out -match "1 more of that name has no window, was not asked and still runs: pid $($quiet.Id)") "$($r.Code) $($r.Out)"
        $r = AP -t local close $sib
        Check 'close: a program without any window is an error that says so' ($r.Code -eq 2 -and $r.Out -match 'has no window to close') "$($r.Code) $($r.Out)"
        Stop-Process -Id $quiet.Id -Force -ErrorAction SilentlyContinue
        $script:sibExe = $sibExe
    }
    $r = AP -t local close 'NoSuchProgramForVerifyZz'
    Check 'close: a name no program has is an error that says so' ($r.Code -eq 2 -and $r.Out -match 'no process is named NoSuchProgramForVerifyZz\.exe') "$($r.Code) $($r.Out)"

    # A window that keeps itself out of screen captures is on the screen for the person, not in a screenshot:
    # `windows` marks it, and a screenshot of the area it is in names it.
    $kept = if (Test-Path $affinityFile) { (Get-Content $affinityFile -Raw).Trim() } else { 'none' }
    if ($kept -eq 'none') {
        Write-Host '  skipped: this Windows did not let the test window keep itself out of captures, so there is nothing to detect.' -ForegroundColor Yellow
    } else {
        $win = (AP -t local windows 'AP Verify').Out
        Check 'windows marks a window that keeps itself out of screen captures, and only that one' ($win -match '(?m)\sno-capture\s+AP Verify NoCapture\s*$' -and $win -notmatch '(?m)no-capture\s+AP Verify Window' -and $win -match '(?m)^no-capture = ') $win
        $full = Join-Path $work 'full.png'
        $sr = AP -t local screenshot --scale 0.25 -o $full
        Check 'screenshot names the window that is on the screen but not in the image, and how it came out' ($sr.Out -match "NOT in this image as the person at the PC sees it: .*`"AP Verify NoCapture`" \(powershell\.exe pid $($form.Id)\) at -?\d+,-?\d+ \d+x\d+ \($([regex]::Escape($(if ($kept -eq 'left out') { 'left out: what is behind it shows' } else { 'shown black' })))\)") $sr.Out
        $sr = AP -t local screenshot --window 'AP Verify Window' -o (Join-Path $work 'one.png')
        Check 'screenshot of an area without such a window says nothing of the kind' ($sr.Out -notmatch 'NOT in this image') $sr.Out
    }

    $shot = Join-Path $work 'shot.png'
    $sr = AP -t local screenshot --window 'AP Verify Window' -o $shot
    $okPng = (Test-Path $shot) -and (([IO.File]::ReadAllBytes($shot))[1..3] -join ',') -eq '80,78,71'
    Check 'screenshot of one window is a PNG' $okPng $sr.Out
    if ($okPng -and $sr.Out -match '(\d+)x(\d+) PNG') {
        $b = [IO.File]::ReadAllBytes($shot); $pw = [BitConverter]::ToUInt32($b[19..16], 0); $ph = [BitConverter]::ToUInt32($b[23..20], 0)
        Check 'screenshot size in the file matches what it reports' ($pw -eq [int]$Matches[1] -and $ph -eq [int]$Matches[2]) "file ${pw}x${ph}, reported $($Matches[1])x$($Matches[2])"
    }
    # A part of the picture (what an image costs to read goes by its pixels), and numbers instead of a picture.
    $part = Join-Path $work 'part.png'
    $sr = AP -t local screenshot --control 'Press me' --window 'AP Verify Window' -o $part
    if ((Test-Path $part) -and $sr.Out -match '(\d+)x(\d+) PNG of Button "Press me" #pressButton in window "AP Verify Window"') {
        $b = [IO.File]::ReadAllBytes($part); $cw = [BitConverter]::ToUInt32($b[19..16], 0); $ch = [BitConverter]::ToUInt32($b[23..20], 0)
        Check 'screenshot --control is that control only: the size it reports, a fraction of the window' ($cw -eq [int]$Matches[1] -and $ch -eq [int]$Matches[2] -and $pw -and $cw -lt ($pw / 2) -and $ch -lt ($ph / 4)) "control ${cw}x${ch}, window ${pw}x${ph}"
    } else { Check 'screenshot --control writes a picture of the control' $false $sr.Out }
    $none = Join-Path $work 'none.png'
    $sr = AP -t local screenshot --control 'NoSuchControlZz' --window 'AP Verify Window' -o $none
    Check 'screenshot --control for a control that is not there: an error and no picture' ($sr.Code -ne 0 -and $sr.Out -match "no control 'NoSuchControlZz'" -and -not (Test-Path $none)) "$($sr.Code) $($sr.Out)"
    $sr = AP -t local screenshot --region '999999,999999,10,10' -o $none
    Check 'screenshot --region outside the screen: an error and no picture' ($sr.Code -ne 0 -and $sr.Out -match 'lies outside' -and -not (Test-Path $none)) "$($sr.Code) $($sr.Out)"
    [void](AP -t local ui click 'Show cover' --window 'AP Verify Window' --no-watch)
    if ((AP -t local wait --window 'AP Verify Cover' --timeout 90s).Code -eq 0) {
        Start-Sleep -Milliseconds 500
        $sr = AP -t local screenshot --window 'AP Verify Cover' --stats -o $none
        Check 'screenshot --stats: numbers and no picture; a magenta window is mostly magenta' ($sr.Code -eq 0 -and $sr.Out -match 'no image sent: average color #[0-9A-F]{6}; .* the most common color, about #F808F8, covers (\d+(\.\d+)?)%' -and [double]$Matches[1] -gt 40 -and $sr.Out -notmatch 'saved:' -and -not (Test-Path $none)) "$($sr.Code) $($sr.Out)"
    } else { Check 'the cover window for the --stats check appeared' $false '' }
    [void](AP -t local ui click 'Hide cover' --window 'AP Verify Window' --no-watch)
    [void](AP -t local wait --no-window 'AP Verify Cover' --timeout 10s)


    # A window that covers its display without a frame: `windows` says fullscreen, and a black picture of it says
    # that black is not proof (a full-screen game can bypass the composer, and the GDI copy then shows black).
    if (-not $SkipInput) {
        $fullScript = Join-Path $work 'fullscreen.ps1'
        Set-Content $fullScript -Encoding UTF8 -Value 'Add-Type -AssemblyName System.Windows.Forms; $f = New-Object Windows.Forms.Form; $f.Text = "AP Verify Full"; $f.FormBorderStyle = "None"; $f.StartPosition = "Manual"; $f.Bounds = [Windows.Forms.Screen]::PrimaryScreen.Bounds; $f.BackColor = "Black"; $f.TopMost = $true; $f.ShowInTaskbar = $false; $t = New-Object Windows.Forms.Timer; $t.Interval = 20000; $t.Add_Tick({ $f.Close() }); $t.Start(); [Windows.Forms.Application]::Run($f)'
        $full = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $fullScript -PassThru
        $script:extra += $full
        if ((AP -t local wait --window 'AP Verify Full' --timeout 90s).Code -eq 0) {
            Start-Sleep -Milliseconds 500
            $w = (AP -t local windows 'AP Verify').Out
            Check 'windows marks a frameless window that covers its display as fullscreen, and not a framed one' ($w -match '(?m)\sfullscreen(:1)?(\s+exclusive)?\s+AP Verify Full\s*$' -and $w -notmatch '(?m)fullscreen.*AP Verify Window\s*$' -and $w -match '(?m)^fullscreen = ') $w
            $sr = AP -t local screenshot --display 1 --stats --scale 0.25
            Check 'screenshot --stats of a black full-screen window: says how it was taken and that black is not proof' ($sr.Code -eq 0 -and $sr.Out -match '\(a GDI copy of the screen\), no image sent' -and $sr.Out -match '"AP Verify Full" is full screen on display 1' -and $sr.Out -match 'not proof that the app draws black') $sr.Out
            $dr = AP -t local display
            if ($dr.Out -match '(?m)^front\s+"AP Verify Full"') { Check 'display: the full-screen window in front is called full screen' ($dr.Out -match '(?m)^front\s+"AP Verify Full" .*: FULL SCREEN on display 1') ($dr.Out -split "`n" | Where-Object { $_ -match '^front' }) }
        } else { Check 'the full-screen window appeared' $false '' }
        Stop-Process -Id $full.Id -ErrorAction SilentlyContinue
    }

    # The guide: a short core that stays in an agent's context, and topics that are read when needed.
    $core = AP guide; $all = AP guide all; $topic = AP guide ui
    Check 'guide: the core is short and lists the topics; a topic is that part; all is everything' ($core.Code -eq 0 -and $core.Out.Length -lt ($all.Out.Length / 2) -and $core.Out -match '(?m)^\s+guide ui\s' -and $topic.Out -match '^## Driving the UI' -and $all.Out.Contains($topic.Out.Trim()) -and ($core.Out + $all.Out) -notmatch '<!-- topic') "core $($core.Out.Length) characters, all $($all.Out.Length)"
    $r = AP guide nosuchtopic
    Check 'guide: an unknown topic is an error that lists the topics' ($r.Code -eq 2 -and $r.Out -match "no topic 'nosuchtopic'" -and $r.Out -match 'guide ui') "$($r.Code) $($r.Out)"

    Stop-Process -Id $form.Id -Force
    $w = AP -t local wait --no-window 'AP Verify Window' --timeout 5s
    Check 'wait --no-window after it closes' ($w.Code -eq 0) $w.Out

    # A display above 100% (the scale is raised one step for a moment, as the display settings do, and put back):
    # `windows` says the scale first, gives screen pixels for every window, and marks one that Windows enlarges as a
    # picture. The window is made by a thread that is not DPI aware: 400x300 to its program, bigger on the screen.
    if (-not $SkipInput) {
        Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
namespace ApVerify {
public static class DpiScale {
  [StructLayout(LayoutKind.Sequential)] struct Header { public int type; public int size; public uint adapterLow; public int adapterHigh; public uint id; }
  [StructLayout(LayoutKind.Sequential)] struct GetScale { public Header header; public int minRel; public int curRel; public int maxRel; }
  [StructLayout(LayoutKind.Sequential)] struct SetScale { public Header header; public int rel; }
  [DllImport("user32.dll")] static extern int GetDisplayConfigBufferSizes(uint flags, out uint paths, out uint modes);
  [DllImport("user32.dll")] static extern int QueryDisplayConfig(uint flags, ref uint paths, [Out] byte[] pathArray, ref uint modes, [Out] byte[] modeArray, IntPtr topology);
  [DllImport("user32.dll")] static extern int DisplayConfigGetDeviceInfo(ref GetScale p);
  [DllImport("user32.dll")] static extern int DisplayConfigSetDeviceInfo(ref SetScale p);
  static Header First(int type, int size) {
    uint np, nm; GetDisplayConfigBufferSizes(2, out np, out nm);   // QDC_ONLY_ACTIVE_PATHS
    var paths = new byte[np * 72]; var modes = new byte[nm * 64];
    QueryDisplayConfig(2, ref np, paths, ref nm, modes, IntPtr.Zero);
    return new Header { type = type, size = size, adapterLow = BitConverter.ToUInt32(paths, 0), adapterHigh = BitConverter.ToInt32(paths, 4), id = BitConverter.ToUInt32(paths, 8) };
  }
  // The scale of the first display, in steps from the one Windows recommends: { current, largest }, or null.
  public static int[] Get() { var g = new GetScale { header = First(-3, Marshal.SizeOf(typeof(GetScale))) }; return DisplayConfigGetDeviceInfo(ref g) == 0 ? new[] { g.curRel, g.maxRel } : null; }
  public static int Set(int rel) { var s = new SetScale { header = First(-4, Marshal.SizeOf(typeof(SetScale))), rel = rel }; return DisplayConfigSetDeviceInfo(ref s); }
}
}
'@
        Add-Type -AssemblyName System.Windows.Forms
        $scale = [ApVerify.DpiScale]::Get()
        if ($scale -and $scale[0] -lt $scale[1] -and @([Windows.Forms.Screen]::AllScreens).Count -eq 1) {
            $lineBefore = (AP -t local windows).Out -match '(?m)^display scale'
            $unawareScript = Join-Path $work 'unaware.ps1'
            Set-Content $unawareScript -Encoding UTF8 -Value 'Add-Type -AssemblyName System.Windows.Forms; Add-Type -Namespace ApVerify -Name Dpi -MemberDefinition ''[DllImport("user32.dll")] public static extern IntPtr SetThreadDpiAwarenessContext(IntPtr c);''; [void][ApVerify.Dpi]::SetThreadDpiAwarenessContext([IntPtr](-1)); $f = New-Object Windows.Forms.Form; $f.Text = "AP Verify Unaware"; $f.StartPosition = "Manual"; $f.Left = 120; $f.Top = 120; $f.Width = 400; $f.Height = 300; $f.ShowInTaskbar = $false; [Windows.Forms.Application]::Run($f)'
            $unaware = $null
            try {
                $set = [ApVerify.DpiScale]::Set($scale[0] + 1); Start-Sleep -Seconds 2
                $unaware = Start-Process powershell -ArgumentList '-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', $unawareScript -PassThru
                $script:extra += $unaware
                [void](AP -t local wait --window 'AP Verify Unaware' --timeout 90s); Start-Sleep -Milliseconds 500
                $w = (AP -t local windows 'AP Verify Unaware').Out
                $pct = if ($w -match '(?m)^display scale (\d+)%\. POSITION is in pixels of the screen') { [int]$Matches[1] } else { 0 }
                $size = if ($w -match '(?m)\s-?\d+,-?\d+ (\d+)x(\d+)\s+[^\n]*\bscaled\s+AP Verify Unaware\s*$') { @([int]$Matches[1], [int]$Matches[2]) } else { $null }
                Check 'windows at a display scale above 100%: the scale first, a window Windows enlarges is marked scaled, and its size is in screen pixels' ($set -eq 0 -and $pct -gt 100 -and $size -and [Math]::Abs($size[0] - 400 * $pct / 100) -le 2 -and [Math]::Abs($size[1] - 300 * $pct / 100) -le 2 -and $w -match '(?m)^scaled = ') "set: $set`n$w"
            } finally {
                if ($unaware) { Stop-Process -Id $unaware.Id -Force -ErrorAction SilentlyContinue }
                [void][ApVerify.DpiScale]::Set($scale[0]); Start-Sleep -Seconds 1
            }
            $w = (AP -t local windows).Out
            Check 'windows with the scale put back: the scale line is there only if it was before' ((([ApVerify.DpiScale]::Get())[0] -eq $scale[0]) -and (($w -match '(?m)^display scale') -eq $lineBefore)) $w
        } else { Write-Host "  skipped: the display scale cannot be raised here (several displays, or it is at its largest)." -ForegroundColor Yellow }
    }

    # ------------------------------------------------------------------ real session
    if ($Session) {
        Write-Host "`nremote path (daemon + a local target)"
        # They were asked for with -Session: when they cannot run, that is a failure, not a green run without them.
        $r = AP list; $existing = $r.Out
        if ($r.Code -ne 0) { Check 'the remote checks can run: the background process starts and answers' $false "$($r.Code) $existing" }
        elseif ($existing -notmatch 'No target PC is connected') {
            Check 'the remote checks can run: no target is connected to the suite''s own instance before it connects one' $false "$existing`n    (a live session is not touched: end it, then run the suite again)"
        } else {
            # What the command line says itself is Korean for a person on a Korean Windows, and English for an agent
            # (piped output) whatever the language of the PC.
            $env:AGENTPROBE_LANG = 'ko'
            $piped = (AP list).Out
            $env:AGENTPROBE_PERSON = '1'
            $person = (AP list).Out
            Remove-Item Env:AGENTPROBE_PERSON, Env:AGENTPROBE_LANG
            Check 'list: English for an agent on a Korean PC, Korean for a person' ($piped -match '^No target PC is connected' -and $person -match '^연결된 대상 PC가 없습니다' -and $person -match [regex]::Escape($env:COMPUTERNAME)) "piped: $(($piped -split "`n")[0])  person: $(($person -split "`n")[0])"

            # --trust with this PC's own key, not --yes: another developer PC may be in reach (same LAN, a VPN),
            # and the local target must connect to this one.
            $myKey = [regex]::Match($existing, 'key ([0-9A-F]{4}(-[0-9A-F]{4}){3})').Groups[1].Value
            $share = Start-Minimized $Exe @('share', '--trust', $myKey, '--name', 'verify')
            $up = $false; 1..86 | ForEach-Object { if (-not $up) { Start-Sleep -Milliseconds 700; if ((AP list).Out -match '(?m)^verify\s') { $up = $true } } }
            $connectedAt = Get-Date
            Check 'a local target connects by discovery' $up (AP list).Out
            if ($up) {
                # STATE is about commands (how long ago the last one ended), CONNECTED about the connection.
                [void](AP exec 'Write-Output warm'); Start-Sleep 3
                $listed = (AP list).Out
                Check 'list: STATE is the time since the last command ended, CONNECTED the time the PC connected' ($listed -match '(?m)^verify\s.*\sidle (\d+(\.\d+)?)s\s+(\d\d:\d\d:\d\d)\s' -and [double]$Matches[1] -ge 2.5 -and [double]$Matches[1] -lt 30 -and [Math]::Abs(((Get-Date $Matches[3]) - $connectedAt).TotalSeconds) -lt 40) $listed

                # A second PC connects in the middle of work that never named its target: that work keeps its target.
                $env:AGENTPROBE_INSTANCE = 'verify2'   # another share on this PC; it finds the same developer PC (same port)
                $second = Start-Minimized $Exe @('share', '--trust', $myKey, '--name', 'second')
                $env:AGENTPROBE_INSTANCE = 'verify'
                $two = $false; 1..86 | ForEach-Object { if (-not $two) { Start-Sleep -Milliseconds 700; if ((AP list).Out -match '(?m)^second\s') { $two = $true } } }
                if (-not $two) { Check 'a second target connects to the same developer PC' $false (AP list).Out }
                else {
                    $r = AP exec 'Write-Output "ran-on-$env:AGENTPROBE_INSTANCE"'
                    Check 'a command without -t keeps going to the target in use when another PC connects, and says so' ($r.Code -eq 0 -and $r.Out -match '(?m)^ran-on-verify$' -and $r.Out -match '2 targets are connected and none was named: this went to verify' -and $r.Out -match 'Also connected: second \(connected ') "$($r.Code) $($r.Out)"
                    $env:AGENTPROBE_TARGET = 'second'
                    $r = AP exec 'Write-Output "ran-on-$env:AGENTPROBE_INSTANCE"'
                    Remove-Item Env:AGENTPROBE_TARGET
                    Check 'AGENTPROBE_TARGET names the target for commands without -t' ($r.Code -eq 0 -and $r.Out -match '(?m)^ran-on-verify2$' -and $r.Out -notmatch 'none was named') "$($r.Code) $($r.Out)"
                    [void](AP -t second end)
                    1..120 | ForEach-Object { if ((AP list).Out -match '(?m)^second\s') { Start-Sleep -Milliseconds 500 } }
                }
                if (-not $second.HasExited) { Stop-Process -Id $second.Id -Force -ErrorAction SilentlyContinue }

                # The person at the target presses the space bar in agentprobe's window: commands are refused until Enter is pressed there.
                # (That window gets a real key press, so this is left out on a PC someone is using.)
                if (-not $SkipInput) {
                    $shareTitle = @('sharing this PC', '이 PC 공유 중') | Where-Object { (AP -t local windows $_).Out -match 'agentprobe - ' } | Select-Object -First 1
                    if ($shareTitle) { [void](AP -t local focus $shareTitle); Start-Sleep -Milliseconds 700 }
                    if (-not $shareTitle -or (AP -t local windows $shareTitle).Out -notmatch '(?m)\sforeground\b') {
                        Write-Host '  skipped: the sharing window could not be brought to the front here, so the space bar cannot be pressed in it.' -ForegroundColor Yellow
                    } else {
                        [void](AP -t local key space)
                        $pausedSeen = $false; 1..120 | ForEach-Object { if (-not $pausedSeen) { Start-Sleep -Milliseconds 500; $pausedSeen = (AP list).Out -match '(?m)^verify\s.*\spaused idle ' } }
                        $r = AP -t verify exec 'Write-Output should-not-run'
                        Check 'the space bar in the sharing window pauses: the next command is refused (exit 5) and says why; list shows paused' ($pausedSeen -and $r.Code -eq 5 -and $r.Out -match 'paused by the person at the target' -and $r.Out -notmatch '(?m)^should-not-run') "$pausedSeen / $($r.Code) $($r.Out)`n$((AP list).Out)"
                        [void](AP -t local focus $shareTitle); Start-Sleep -Milliseconds 500; [void](AP -t local key space)   # a second space bar must not undo the pause
                        Start-Sleep 1; $still = AP -t verify exec 'Write-Output should-not-run-either'
                        Check 'pressing the space bar again does not resume (a key held too long must not undo the pause)' ($still.Code -eq 5) "$($still.Code) $($still.Out)"
                        $pr = AP -t verify push $file 'paused.txt'
                        Check 'a push while paused is refused with the same exit code' ($pr.Code -eq 5 -and $pr.Out -match 'paused by the person at the target') "$($pr.Code) $($pr.Out)"
                        [void](AP -t local focus $shareTitle); Start-Sleep -Milliseconds 500; [void](AP -t local key enter)
                        $r = $null; 1..150 | ForEach-Object { if (-not $r -or $r.Code -ne 0) { Start-Sleep -Milliseconds 400; $r = AP -t verify exec 'Write-Output runs-again' } }
                        Check 'Enter resumes: commands run' ($r.Code -eq 0 -and $r.Out -match 'runs-again') "$($r.Code) $($r.Out)"
                    }
                }

                # A PC with several adapters: the list also gives the addresses it does not connect from.
                $listed = (AP list).Out
                $from = if ($listed -match '(?m)^verify\s+\S+\s+\S+\s+(\d+\.\d+\.\d+\.\d+)\s') { $Matches[1] } else { '' }
                $upIf = @(Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { $_.ifIndex })
                $own = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $upIf -contains $_.InterfaceIndex -and $_.IPAddress -notlike '169.254.*' } | ForEach-Object { $_.IPAddress })
                $others = if ($listed -match '(?m)^ADDRESS is the address each PC connects from\. Other addresses it reports having: verify ([\d., ]+)') { @($Matches[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
                $expectOthers = @($own | Where-Object { $_ -ne $from })
                if ($expectOthers.Count -eq 0) { Check 'list: a PC with one address has no "other addresses" line' ($others.Count -eq 0) $listed }
                else { Check 'list: the other addresses of a PC are ones Windows reports for it, and not the one it connects from' ($others.Count -ge 1 -and @($others | Where-Object { $own -notcontains $_ -or $_ -eq $from }).Count -eq 0) "listed: $($others -join ' ')  Windows: $($own -join ' ')  connects from: $from`n$listed" }
            }
            if ($up) {
                $dry = AP share --dry-run --lang en
                Check 'share --dry-run: the developer PC that answers is listed with its key, and nothing is shared' ($dry.Code -eq 0 -and $dry.Out -match "(?m)^\s+$([regex]::Escape($env:COMPUTERNAME))\s+\(user .+\)\s+key $myKey\s+at [\d., ]+$" -and @((AP list).Out -split "`n" | Where-Object { $_ -match '\sidle\s|\sbusy' }).Count -eq 1) $dry.Out

                # The start screen as text (piped): the link, the MCP command with this exe's path, the connected PC.
                $homeText = (AP home).Out
                Check 'home: prints the dashboard link, the MCP command for this exe and the connected PC' ($homeText -match 'http://127\.0\.0\.1:\d+/\?k=[0-9A-F]{16,}' -and $homeText.Contains("claude mcp add agentprobe -- `"$Exe`" mcp") -and $homeText -match '(?m):\s.*\bverify\b.*$') $homeText
                # The page itself: it needs the key of its link, and no other page may show it in a frame.
                $link = if ($homeText -match 'http://127\.0\.0\.1:\d+/\?k=[0-9A-F]{16,}') { $Matches[0] } else { '' }
                $page = try { Invoke-WebRequest $link -UseBasicParsing -TimeoutSec 30 } catch { $null }
                Check 'dashboard: the link of the start screen opens the page, which no other page can put in a frame' ($page -and $page.StatusCode -eq 200 -and $page.Content -match 'id="content"' -and "$($page.Headers['X-Frame-Options'])" -eq 'DENY') "$link $($page.StatusCode) $($page.Headers['X-Frame-Options'])"
                $refused = try { (Invoke-WebRequest ($link -replace 'k=.*', 'k=0123456789ABCDEF') -UseBasicParsing -TimeoutSec 30).StatusCode } catch { [int]$_.Exception.Response.StatusCode }
                Check 'dashboard: without the key nothing is shown' ($refused -eq 403) "answered $refused"
                Check 'home: the first thing to give an agent is the prompt for the chat; no line for an instructions file' ($homeText -match '(?m)^\s+1\. .*\n\s+.*guide.*list' -and $homeText -notmatch 'CLAUDE\.md|AGENTS\.md') $homeText
                $bare = AP
                Check 'no arguments, piped: prints the command list instead of opening a screen' ($bare.Code -eq 0 -and $bare.Out -match 'ON THE PC TO TEST') (($bare.Out -split "`n" | Select-Object -First 2) -join ' / ')

                # The leak verdict needs two minutes of evidence: start watching now and judge at the end of this section.
                $leak2 = Start-Process powershell -ArgumentList '-NoProfile', '-Command', $leakScript -WindowStyle Hidden -PassThru
                Wait-Until { Test-Path "$work\leaking-$($leak2.Id).txt" }
                # A watched process that starts a child later, and an unrelated process that ends with a crash code.
                $watchParent = Start-Process powershell -ArgumentList '-NoProfile', '-Command', "while (-not (Test-Path '$work\watched-go.txt')) { Start-Sleep -Milliseconds 200 }; cmd /c 'ping -n 3 127.0.0.1 >nul & exit 3'; while (-not (Test-Path '$work\watched-again.txt')) { Start-Sleep -Milliseconds 200 }; cmd /c 'ping -n 4 127.0.0.1 >nul'; Start-Sleep 900" -WindowStyle Hidden -PassThru
                Wait-Settled $watchParent.Id
                [void](AP -t verify watch start $leak2.Id $helper.Id $watchParent.Id --interval 1s)
                $watchStarted = Get-Date
                Start-Sleep 2
                Set-Content "$work\watched-go.txt" 1
                Start-Process cmd -ArgumentList '/c', 'ping -n 3 127.0.0.1 >nul & exit -1073741819' -WindowStyle Hidden

                $r = AP -t verify exec '[Console]::Out.Write("first`r`r`nsecond`r`nthird`n")'
                Check 'exec: lines ending in CR CR LF are kept' (($r.Out -split "`n") -join '|' -eq 'first|second|third') ($r.Out -replace "`n", '|')
                $r = AP -t verify read $big --head 120000
                Check 'read: 120000 log lines that differ only in a number come back as the first, the count of the rest and the last' ($r.Code -eq 0 -and @($r.Out -split "`n").Count -eq 2 -and $r.Out -match 'request-id=1 ok' -and $r.Out -match '\[\+119999 more lines like the one above that differ only in numbers; the last one: .*request-id=120000 ok') ($r.Out.Substring(0, [Math]::Min(400, $r.Out.Length)))
                $r = AP -t verify read $big --head 120000 --no-fold
                $savedBig = if ($r.Out -match 'Full output \((\d+) lines\): (.+?\.txt)') { $Matches[2] } else { $null }
                Check 'a 7 MB answer arrives complete (no hang, nothing lost)' ($r.Code -eq 0 -and $savedBig -and (Get-Content $savedBig).Count -eq 120000) "exit $($r.Code), saved $savedBig"
                $r = AP -t verify events --log NoSuchLogForVerify
                Check 'events: an unreadable log is an error, not "no events"' ($r.Code -eq 1 -and $r.Out -match 'could not read NoSuchLogForVerify') "$($r.Code) $($r.Out)"
                $r = AP -t verify dump $helper.Id --full -o $work
                Check 'dump --full reaches the tool (a full dump is written)' ($r.Out -match '(?m)^full dump of') $r.Out

                $r = AP -t verify exec 'Write-Output "한글 ok"; exit 7'
                Check 'exec: unicode output and exit code' ($r.Out -match '한글 ok' -and $r.Code -eq 7) "$($r.Code) $($r.Out)"
                $r = AP -t verify exec --shell cmd 'echo cmd-ok & exit /b 3'
                Check 'exec --shell cmd exit code' ($r.Out -match 'cmd-ok' -and $r.Code -eq 3) "$($r.Code) $($r.Out)"
                # Select-Object -First stops the program in front of it once it has its lines, and PowerShell gives that
                # program -1: with that many lines out the answer is exit 0 and says so; a program that ends with -1 by
                # itself before that keeps its -1.
                $r = AP -t verify exec 'ping -n 30 127.0.0.1 | Select-Object -First 2'
                Check 'exec: a program stopped by Select-Object -First at the end is no failure (exit 0, and said)' ($r.Code -eq 0 -and $r.Out -match 'exit 0, not -1: the last command ends in Select-Object -First 2') "$($r.Code) $($r.Out)"
                $r = AP -t verify exec 'cmd /c "echo one& exit /b -1" | Select-Object -First 5'
                Check 'exec: a program that ends with -1 by itself, before Select-Object -First has its lines, keeps -1' ($r.Code -eq -1 -and $r.Out -match '(?m)^one' -and $r.Out -notmatch 'not -1') "$($r.Code) $($r.Out)"

                # exec --reattach: the target's connection is reset while a command runs (as when its address changes);
                # the target connects again by itself, and the same command answers with the rest and the exit code.
                # Resetting a connection takes administrator rights.
                $tcp = @(Get-NetTCPConnection -OwningProcess $share.Id -State Established -ErrorAction SilentlyContinue | Where-Object { $_.RemotePort -eq [int]$env:AGENTPROBE_PORT -and $_.LocalAddress -match '^\d+\.\d+\.\d+\.\d+$' })
                if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
                    Write-Host '  skipped: exec --reattach needs an elevated shell here, to reset the connection' -ForegroundColor Yellow
                } elseif ($tcp.Count -ne 1) {
                    Check 'exec --reattach: the target''s one connection to this PC is found' $false "$($tcp.Count) connections of pid $($share.Id) to port $env:AGENTPROBE_PORT"
                } else {
                    Add-Type -Namespace ApVerify -Name Tcp -MemberDefinition '[DllImport("iphlpapi.dll")] public static extern uint SetTcpEntry(uint[] row);'
                    $psi = New-Object System.Diagnostics.ProcessStartInfo $Exe, '-t verify exec --reattach 2m "Write-Output before-drop; Start-Sleep 12; Write-Output after-drop; exit 3"'
                    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
                    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8; $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
                    $waiting = [System.Diagnostics.Process]::Start($psi); $waitErr = $waiting.StandardError.ReadToEndAsync(); $waitOut = $waiting.StandardOutput.ReadToEndAsync()
                    Start-Sleep 4
                    function NetOrder([string]$address) { [BitConverter]::ToUInt32([System.Net.IPAddress]::Parse($address).GetAddressBytes(), 0) }
                    function PortOrder([int]$port) { [uint32]((($port -shr 8) -band 0xFF) -bor (($port -band 0xFF) -shl 8)) }
                    $c = $tcp[0]
                    $reset = [ApVerify.Tcp]::SetTcpEntry([uint32[]]@(12, (NetOrder $c.LocalAddress), (PortOrder $c.LocalPort), (NetOrder $c.RemoteAddress), (PortOrder $c.RemotePort))) # MIB_TCP_STATE_DELETE_TCB
                    $ended = $waiting.WaitForExit(150000)
                    $all = $waitOut.Result + $waitErr.Result
                    Check 'exec --reattach: after the connection was reset, the same command answers with the rest of the output and the exit code' ($reset -eq 0 -and $ended -and $waiting.ExitCode -eq 3 -and ([regex]::Matches($all, 'before-drop')).Count -eq 1 -and $all -match '(?m)^after-drop' -and $all -match '\[connected again after \S+; what run #\d+ wrote after the connection dropped follows\]' -and $all -match '\[run #\d+: exit 3 after') "reset $reset, exit $(if ($ended) { $waiting.ExitCode } else { 'none: still waiting' })`n$all"
                    if (-not $ended) { Stop-Process -Id $waiting.Id -Force -ErrorAction SilentlyContinue }
                }
                $r = AP -t verify exec 'Get-Item C:\no-such-path-for-verify'
                Check 'exec: PowerShell error is plain text, not CLIXML' ($r.Out -notmatch 'CLIXML|<Objs' -and $r.Out -match 'no-such-path-for-verify' -and $r.Code -ne 0) $r.Out
                $r = AP -t verify exec '1..20 | ForEach-Object { Get-Item "C:\no-such-path-for-verify-$_" }; Write-Output done'
                Check 'exec: the same error from the same place is printed once, with how many more came and the last one' ($r.Out -match '(?m)^done$' -and ([regex]::Matches($r.Out, 'FullyQualifiedErrorId')).Count -eq 1 -and $r.Out -match 'came 19 more times \(x20 in all\); the last one: .*no-such-path-for-verify-20') $r.Out
                [void](AP -t verify start --name folded '1..20 | ForEach-Object { Get-Item "C:\no-such-path-for-verify-$_" }'); [void](AP -t verify wait --job folded --timeout 30s)
                $r = AP -t verify logs folded --all
                Check 'logs: the same error from the same place is printed once there too' ($r.Out -match 'came 19 more times \(x20 in all\)' -and ([regex]::Matches($r.Out, 'FullyQualifiedErrorId')).Count -eq 1) $r.Out
                if ($script:sibExe) {
                    $r = AP -t verify start --exe $script:sibExe handover
                    Check 'start: a program that ends at once and hands over to another: the window that opened is named' ($r.Code -eq 0 -and $r.Out -match 'already ended with exit 0' -and $r.Out -match 'a window opened since: 0x[0-9A-F]+ "AP Sibling Window" \(apverifysib') $r.Out
                    [void](AP -t verify close --window 'AP Sibling Window')
                }
                $r = AP -t verify exec --no-fold '1..20 | ForEach-Object { Get-Item "C:\no-such-path-for-verify-$_" }'
                Check 'exec --no-fold prints each error' (([regex]::Matches($r.Out, 'FullyQualifiedErrorId')).Count -eq 20) $r.Out
                $before = (Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl).AutoReboot
                $r = AP -t verify crashdumps --no-autoreboot
                if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
                    $set = (Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl).AutoReboot
                    $status = (AP -t verify crashdumps).Out
                    [void](AP -t verify crashdumps off)
                    $after = (Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl).AutoReboot
                    Check 'crashdumps --no-autoreboot: AutoReboot=0 while it is on, as it was after off' ($r.Code -eq 0 -and ($before -eq 0 -or ($set -eq 0 -and $status -match 'stays on it \(AutoReboot=0, set by agentprobe\)')) -and $after -eq $before) "before $before, set $set, after ${after}: $($r.Out) / $status"
                } else {
                    Check 'crashdumps --no-autoreboot: refused without administrator rights, and nothing changed' ($r.Code -eq 2 -and $r.Out -match 'needs agentprobe elevated' -and (Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl).AutoReboot -eq $before) $r.Out
                }
                $r = AP -t verify exec --timeout 2s 'Start-Sleep 30'
                Check 'exec --timeout returns 124' ($r.Code -eq 124) "$($r.Code) $($r.Out)"
                $r = AP -t verify exec '1..1000 | ForEach-Object { "row $_" }'
                $saved = if ($r.Out -match 'Full output \((\d+) lines\): (.+?\.txt)') { $Matches[2] } else { $null }
                Check 'long output is cut and says so' ($r.Out -match 'lines omitted' -and $r.Out -match 'row 1\b' -and $r.Out -match 'row 1000') ''
                Check 'the saved full output has every line' ($saved -and (Get-Content $saved).Count -eq 1000) "saved: $saved"
                $r = AP -t verify exec --full '1..1000 | ForEach-Object { "row $_" }'
                Check 'exec --full prints everything' (($r.Out -split "`n" | Where-Object { $_ -match '^row \d+$' }).Count -eq 1000) ''

                # What is printed has a budget in characters too; a line repeated in a row is printed once; and
                # --quiet-ok keeps a command that went well to its last lines.
                $r = AP -t verify exec '1..150 | ForEach-Object { "$_ " + ("y" * 300) }'
                Check 'long lines: output is cut by its size although it has fewer than 200 lines' ($r.Out -match '\[\.\.\. (\d+) lines omitted\. Full output \(150 lines\)' -and [int]$Matches[1] -gt 30 -and $r.Out -match '(?m)^1 y' -and $r.Out -match '(?m)^150 y') ($r.Out.Substring(0, [Math]::Min(300, $r.Out.Length)))
                $r = AP -t verify exec '1..6 | ForEach-Object { "same line" }; "other"'
                Check 'a line that comes several times in a row is printed once, with how often' (($r.Out -split "`n")[0] -eq 'same line  [x6: this line came 6 times in a row]' -and $r.Out -match '(?m)^other$') $r.Out
                $r = AP -t verify exec --quiet-ok '1..400 | ForEach-Object { "build line $_" }; "Build succeeded."'
                $savedQ = if ($r.Out -match 'Full output \(401 lines\): (.+?\.txt)') { $Matches[1] } else { $null }
                Check 'exec --quiet-ok: a command that went well prints its last lines and where the rest is' ($r.Code -eq 0 -and $r.Out -match '396 earlier lines not shown' -and $r.Out -match '(?m)^Build succeeded\.$' -and $r.Out -notmatch '(?m)^build line 1$' -and $savedQ -and (Get-Content $savedQ).Count -eq 401) $r.Out
                $r = AP -t verify exec --quiet-ok '1..3 | ForEach-Object { "line $_" }; exit 4'
                Check 'exec --quiet-ok: a command that failed prints its output as usual' ($r.Code -eq 4 -and $r.Out -match '(?m)^line 1$' -and $r.Out -match '(?m)^line 3$') "$($r.Code) $($r.Out)"

                # Log lines that differ only in their numbers are folded, and the line says so; other lines never are.
                [void](AP -t verify exec '$l = @("12:00:00 start"); 1..50 | ForEach-Object { $l += ("12:00:{0:00} ERROR retry {1} failed" -f $_, $_) }; $l += "12:01:00 done"; $l += 1..6 | ForEach-Object { "value$_=$_" }; $l | Set-Content fold.log')
                $r = AP -t verify read fold.log
                Check 'read: log lines that differ only in numbers are the first one and a line that counts the rest and gives the last' ($r.Out -match '(?m)^12:00:01 ERROR retry 1 failed$' -and $r.Out -match '\[\+49 more lines like the one above that differ only in numbers; the last one: 12:00:50 ERROR retry 50 failed' -and @($r.Out -split "`n" | Where-Object { $_ -match '^value\d=\d$' }).Count -eq 6 -and @($r.Out -split "`n").Count -eq 10) $r.Out
                Check 'read --no-fold prints every line' (@((AP -t verify read fold.log --no-fold).Out -split "`n").Count -eq 58) ''

                $bin = Join-Path $work 'random.bin'; $rnd = New-Object byte[] (3MB); (New-Object Random 42).NextBytes($rnd); [IO.File]::WriteAllBytes($bin, $rnd)
                [void](AP -t verify push $bin 'roundtrip.bin')
                $back = Join-Path $work 'back.bin'; [void](AP -t verify pull 'roundtrip.bin' $back)
                Check 'push + pull returns identical bytes' ((Test-Path $back) -and (Get-FileHash $back).Hash -eq (Get-FileHash $bin).Hash) ''
                $tree = Join-Path $work 'tree'; New-Item -ItemType Directory "$tree\sub\deep" -Force | Out-Null; 'a' | Set-Content "$tree\a.txt"; '한글' | Set-Content "$tree\sub\deep\k.txt" -Encoding UTF8
                $p1 = AP -t verify push $tree 'treecopy'; $treeBack = Join-Path $work 'treeback'; [void](AP -t verify pull 'treecopy' $treeBack)
                Check 'folder push + pull keeps the structure' ((Test-Path "$treeBack\sub\deep\k.txt") -and (Get-Content "$treeBack\sub\deep\k.txt" -Encoding UTF8) -eq '한글') ''
                $more = Join-Path $work 'more'; New-Item -ItemType Directory $more | Out-Null; 'b' | Set-Content "$more\b.txt"
                $p2 = AP -t verify push $more 'treecopy'
                Check 'folder push says how many files were sent, and separately what a merged folder now holds' ($p1.Out -match '\(2 files, ' -and $p2.Out -match '\(1 file sent, .*merged into the existing folder, which now holds 3 files\)') "$($p1.Out) / $($p2.Out)"
                # One file pushed to a name without an extension: read as a folder (as `push .\bin\Release build` is), not a file that nothing runs.
                $p3 = AP -t verify push $bin 'noext'
                $p3Where = (AP -t verify exec 'if (Test-Path -PathType Leaf noext\random.bin) { "in folder" } elseif (Test-Path -PathType Leaf noext) { "as file" } else { "missing" }').Out.Trim()
                Check 'push of a file to a name without an extension puts it into that folder under its own name, and says so' ($p3.Code -eq 0 -and $p3Where -eq 'in folder' -and $p3.Out -match 'pushed file -> .*\\noext\\random\.bin .*"noext" has no extension, so it was taken as a folder') "$p3Where / $($p3.Out)"
                [void](AP -t verify exec 'Set-Content -NoNewline -Path plainname -Value old')
                $p4 = AP -t verify push $bin 'plainname'
                Check 'push onto an existing file without an extension still replaces that file' ($p4.Code -eq 0 -and (AP -t verify exec '(Get-Item plainname).Length').Out.Trim() -eq "$($rnd.Length)") $p4.Out

                # A script sent with -f is run as a file: its param block works and what follows the file name reaches it.
                $ps = Join-Path $work 'params.ps1'
                "param([int]`$Port = 1, [string]`$Name = 'none', [switch]`$Fast)`r`n`"port=`$Port name=`$Name fast=`$Fast file=`$(`$PSScriptRoot.Length -gt 0)`"`r`nexit 9" | Set-Content $ps -Encoding UTF8
                $r = AP -t verify exec -f $ps -Port 8080 -Name "two words, it's" -Fast
                Check 'exec -f: the script keeps its param block and receives its arguments' ($r.Out -match "port=8080 name=two words, it's fast=True file=True" -and $r.Code -eq 9) "$($r.Code) $($r.Out)"
                $r = AP -t verify exec --timeout 30s -f $ps
                Check 'exec -f without arguments: the defaults of the param block' ($r.Out -match 'port=1 name=none fast=False' -and $r.Code -eq 9) "$($r.Code) $($r.Out)"
                $r = AP -t verify exec -f $ps -Port:7 '-Fast:$false' -Name:x
                Check 'exec -f: -Name:value and -Switch:$false are passed as such' ($r.Out -match 'port=7 name=x fast=False') "$($r.Code) $($r.Out)"
                $ps2 = Join-Path $work 'laststep.ps1'; "Write-Output started`r`ncmd /c exit 5" | Set-Content $ps2 -Encoding UTF8
                $r = AP -t verify exec -f $ps2
                Check 'exec -f: a script whose last step fails returns that exit code, not 0' ($r.Code -eq 5 -and $r.Out -match 'started') "$($r.Code) $($r.Out)"
                $r = AP -t verify exec '@(Get-ChildItem -Filter script-*.*).Count'
                Check 'the script files exec -f ran from are gone from the workspace afterwards' ($r.Out.Trim() -eq '0') $r.Out

                # A UTF-8 script without a byte-order mark: Windows PowerShell 5.1 would read its Korean text as ANSI.
                $noBom = Join-Path $work 'nobom.ps1'
                [IO.File]::WriteAllText($noBom, "if ('한글' -eq ([string][char]0xD55C + [char]0xAE00)) { 'apverify read right' } else { 'apverify read wrong' }", (New-Object System.Text.UTF8Encoding $false))   # ASCII out: the console code page cannot change it
                $r = AP -t verify push $noBom 'nobom.ps1'
                $head = (AP -t verify exec '([IO.File]::ReadAllBytes((Resolve-Path nobom.ps1))[0..2]) -join ","').Out.Trim()
                $ran = (AP -t verify exec 'powershell -NoProfile -ExecutionPolicy Bypass -File .\nobom.ps1').Out
                Check 'push: a UTF-8 .ps1 with non-ASCII text and no byte-order mark gets one, and the answer says so; Windows PowerShell then runs it right' ($r.Out -match 'added a UTF-8 byte-order mark to nobom\.ps1' -and $head -eq '239,187,191' -and $ran -match 'apverify read right') "$($r.Out) / $head / $ran"

                # A script piped in: no file, and quotes and non-ASCII text arrive as written.
                $r = APIn "param([string]`$Who = 'x')`n`$path = `"C:\No Such Dir 4K`"`nWrite-Output `"piped `${Who}: `$path 한글`"" -t verify exec -f - -Who 'two words'
                if ($PSVersionTable.PSEdition -eq 'Desktop') {
                    $q1 = APIn "Write-Output 'http://x.test/a?b=1'" -t verify exec -f -
                    $q2 = APIn "Write-Output 'C:\???\x'" -t verify exec -f -
                    Check 'exec -f - from Windows PowerShell 5.1: a single ? (a URL) is not warned about, a run of ? next to text is' ($q1.Out -notmatch 'could not send' -and $q2.Out -match "looks like characters it could not send") "$($q1.Out)`n$($q2.Out)"
                }
                Check 'exec -f -: the script comes from stdin, its quotes, its arguments and its Korean text intact' ($r.Code -eq 0 -and $r.Out -match '(?m)^piped two words: C:\\No Such Dir 4K 한글$') "$($r.Code) $($r.Out)"
                # A command given as several words, one with a space in it: joined, its quotes would be gone.
                $r = AP -t verify exec Write-Output 'apverify two words'
                Check 'exec: a command of several words where one has a space in it is refused, not run without its quotes' ($r.Code -eq 2 -and $r.Out -match "'apverify two words' has a space in it" -and $r.Out -match 'Nothing was run' -and $r.Out -notmatch '(?m)^apverify$') "$($r.Code) $($r.Out)"
                # What Windows PowerShell 5.1 hands a program for 'Get-ChildItem "C:\My Dir 4K"': the inner quotes unescaped.
                $r = APRaw '-t verify exec "Write-Output "apverify quoted 4K""'
                Check 'exec: double quotes that Windows took as quoting are found, and the command is refused, not run without them' ($r.Code -eq 2 -and $r.Out -match 'double quotes inside it' -and $r.Out -match 'Write-Output apverify quoted 4K' -and $r.Out -match 'Nothing was run' -and $r.Out -match 'exec -f -' -and $r.Out -notmatch '(?m)^apverify') "$($r.Code) $($r.Out)"

                # A job that ends at once answers with what it wrote; PowerShell's CLIXML error stream becomes its message.
                $r = AP -t verify start --name clix 'Write-Output apverify-first; Get-Item C:\apverify-no-such-path'
                Check 'start: a job that ended at once comes with its last lines, the error as a message (not CLIXML)' ($r.Out -match 'already ended with exit 1\. What it wrote' -and $r.Out -match '(?m)^\s+apverify-first' -and $r.Out -match 'apverify-no-such-path' -and $r.Out -notmatch 'CLIXML|<Objs') $r.Out
                $r = AP -t verify logs clix --all
                Check 'logs: Windows PowerShell''s error stream comes as text, not CLIXML' ($r.Out -match 'apverify-no-such-path' -and $r.Out -notmatch 'CLIXML|<Objs|_x000D_') $r.Out
                $jobScript = Join-Path $work 'job.ps1'; "param([string]`$Filter)`r`nWrite-Output `"filter=`$Filter`"" | Set-Content $jobScript -Encoding UTF8
                $r = AP -t verify start --name scriptjob -f $jobScript -Filter 'A!~B&C "quoted"'
                Check 'start -f: a script as a job, its argument with & and quotes intact' ($r.Out -match "(?m)^\s+filter=A!~B&C `"quoted`"") $r.Out

                # A GUI app is tracked as a job only when it is started itself, not through a shell.
                # One of the suite's own: below, programs are closed by its name. Its window never takes the focus.
                $gui = Join-Path $work 'apvgui.exe'
                Set-Content "$work\apvgui.cs" 'using System.Windows.Forms; public class P : Form { protected override bool ShowWithoutActivation { get { return true; } } protected override CreateParams CreateParams { get { var c = base.CreateParams; c.ExStyle |= 0x08000000; return c; } } [System.STAThread] public static void Main() { Application.Run(new P { Text = "AP Verify Program", Width = 260, Height = 120 }); } }'
                & powershell.exe -NoProfile -Command "Add-Type -Path '$work\apvgui.cs' -ReferencedAssemblies System.Windows.Forms, System.Drawing -OutputAssembly '$gui' -OutputType WindowsApplication" | Out-Null
                $r = AP -t verify start --name gui --exe $gui
                $guiPid = if ($r.Out -match 'job \d+ started \(pid (\d+)\)') { [int]$Matches[1] } else { 0 }
                $guiProc = if ($guiPid) { Get-Process -Id $guiPid -ErrorAction SilentlyContinue }
                Check 'start --exe: the job is the app itself (its pid, still running)' ($guiProc -and $guiProc.ProcessName -eq 'apvgui' -and (AP -t verify jobs).Out -match "(?m)^\s*\d+\s+gui\s+$guiPid\s+running") "$($r.Out)`n$((AP -t verify jobs).Out)"
                [void](AP -t verify kill gui); Start-Sleep 1
                Check 'kill <job> closes an app started with --exe, and jobs shows its exit' (-not (Get-Process -Id $guiPid -ErrorAction SilentlyContinue) -and (AP -t verify jobs).Out -match "(?m)^\s*\d+\s+gui\s+$guiPid\s+exit ") (AP -t verify jobs).Out

                # --unelevated: the program gets the rights of the person at the PC when agentprobe is elevated there.
                # Which answer is right depends on where the suite runs: not elevated (nothing to give up), elevated
                # with a desktop shell (its rights: integrity medium, or high where the shell itself is elevated),
                # elevated without a shell (refused, nothing started). The program writes its own groups to a file:
                # S-1-16-8192 is the medium integrity level, whatever the language of Windows.
                $ws = (AP -t verify exec '(Get-Location).Path').Out.Trim()
                $r = AP -t verify start --unelevated --name unel --cwd $ws --exe "$env:WINDIR\System32\cmd.exe" /c '%WINDIR%\System32\whoami.exe /groups > apverify-unel.txt'
                [void](Wait-Until { Start-Sleep -Milliseconds 500; $script:unelGroups = (AP -t verify exec 'if (Test-Path apverify-unel.txt) { Get-Content apverify-unel.txt -Raw } else { "no file" }').Out; $script:unelGroups -match 'S-1-16-\d+' } 12)
                $groups = $script:unelGroups
                $suiteElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
                $unelOk = if (-not $suiteElevated) { $r.Out -match 'job \d+ started' -and $r.Out -match 'agentprobe is not elevated here' -and $groups -match 'S-1-16-8192' }
                          elseif ($r.Out -match 'no desktop shell') { $r.Code -ne 0 -and $r.Out -match 'Nothing was started' -and $groups -match 'no file' }
                          elseif ($r.Out -match 'desktop shell itself runs elevated') { $groups -match 'S-1-16-12288' }
                          else { $r.Out -match "started with the person's rights \(integrity medium\)" -and $r.Out -match 'not captured' -and $groups -match 'S-1-16-8192' -and $groups -notmatch 'S-1-16-12288' }
                Check 'start --unelevated: the program has the rights the answer says (those of the desktop shell under an elevated agentprobe)' ($unelOk -and $r.Out -notmatch 'Exception') "elevated suite: $suiteElevated`n$($r.Out)`n$groups"
                if ($r.Out -match 'job \d+ started') {
                    $j = (AP -t verify jobs).Out
                    Check 'start --unelevated: the job has the program''s exit code' ($j -match '(?m)^\s*\d+\s+unel\s+\d+\s+exit 0\s') $j
                }
                if ($r.Out -match "started with the person's rights \(integrity medium\)") {
                    # The person's own environment, not the one agentprobe has (AGENTPROBE_INSTANCE is set for this suite only), with --env on top.
                    [void](AP -t verify start --unelevated --name unelenv --cwd $ws --env APVERIFY_SET=1 --exe "$env:WINDIR\System32\cmd.exe" /c 'set > apverify-env.txt'); [void](AP -t verify wait --job unelenv --timeout 60s)
                    $set = Get-Content "$ws\apverify-env.txt" -ErrorAction SilentlyContinue
                    Check 'start --unelevated: the environment is the person''s own, with --env on top' (@($set | Where-Object { $_ -eq 'APVERIFY_SET=1' }).Count -eq 1 -and @($set | Where-Object { $_ -match '^USERPROFILE=.' }).Count -eq 1 -and @($set | Where-Object { $_ -match '^AGENTPROBE_INSTANCE=' }).Count -eq 0) ($set -join "`n")
                }
                $r = AP -t verify start --unelevated --name unel2 'Write-Output apverify-unel'
                Check 'start --unelevated without --exe or --lnk is refused, nothing started' ($r.Code -eq 2 -and $r.Out -match 'goes with --exe or --lnk' -and (AP -t verify jobs).Out -notmatch '(?m)^\s*\d+\s+unel2\s') $r.Out

                # A local path that is empty (a variable that was not set) is said in words, not as an exception.
                $r = AP -t verify push '' 'apverify-empty'
                Check 'push of an empty local path is refused in words' ($r.Code -eq 2 -and $r.Out -match 'the local path is empty' -and $r.Out -match 'Nothing was sent' -and $r.Out -notmatch 'Exception') $r.Out

                # A value that is not one is refused before anything is started.
                $before = @(Get-Process apvgui -ErrorAction SilentlyContinue).Count
                $r = AP -t verify start --name bad --measure --timeout soon --exe $gui
                Start-Sleep -Milliseconds 800
                Check 'start --measure --timeout <not a time>: refused, and nothing was started' ($r.Code -eq 2 -and $r.Out -match "--timeout wants a length of time" -and @(Get-Process apvgui -ErrorAction SilentlyContinue).Count -eq $before) "$($r.Code) $($r.Out)"

                # Swapping a running app for another start of it: the running one is closed by its window, not killed.
                $r = AP -t verify start --name old --exe $gui
                $oldPid = if ($r.Out -match 'job \d+ started \(pid (\d+)\)') { [int]$Matches[1] } else { 0 }
                Start-Sleep 2   # its window is up
                $r = AP -t verify start --name new --replace apvgui.exe --exe $gui
                $newPid = if ($r.Out -match 'job \d+ started \(pid (\d+)\)') { [int]$Matches[1] } else { 0 }
                Check 'start --replace closes the running instance by its window, waits for it, then starts' ($oldPid -and $newPid -and $newPid -ne $oldPid -and $r.Out -match "closed apvgui\.exe \(pid $oldPid\) by closing its window" -and -not (Get-Process -Id $oldPid -ErrorAction SilentlyContinue) -and (Get-Process -Id $newPid -ErrorAction SilentlyContinue) -and (AP -t verify jobs).Out -match "(?m)^\s*\d+\s+old\s+$oldPid\s+exit 0\b") "$($r.Out)`n$((AP -t verify jobs).Out)"
                [void](AP -t verify kill new); Start-Sleep 1
                $r = AP -t verify start --name none --replace NoSuchAppForVerifyZz.exe --exe $gui
                Check 'start --replace with nothing to close says so and starts' ($r.Out -match 'no NoSuchAppForVerifyZz\.exe was running' -and $r.Out -match 'job \d+ started') $r.Out
                [void](AP -t verify kill none); Start-Sleep 1

                # A script that launches a program and ends: what that program writes later is not the command's output.
                $childScript = Join-Path $work 'child.ps1'
                @'
$psi = New-Object System.Diagnostics.ProcessStartInfo 'cmd.exe', '/c ping -n 9 127.0.0.1 >nul & echo late-child-output'
$psi.UseShellExecute = $false
[void][System.Diagnostics.Process]::Start($psi)
Write-Output 'script-done'
'@ | Set-Content $childScript -Encoding UTF8
                $sw = [Diagnostics.Stopwatch]::StartNew(); $r = AP -t verify exec -f $childScript; $sw.Stop()
                Check 'exec ends with the script: a program it left running is named, and its later output is not taken' ($r.Code -eq 0 -and $r.Out -match '(?m)^script-done$' -and $r.Out -notmatch 'late-child-output' -and $r.Out -match 'cmd\.exe\(\d+\), which it started, is still running and writes to the same output' -and $sw.Elapsed.TotalSeconds -lt 6) "$($r.Code) after $([int]$sw.Elapsed.TotalSeconds)s: $($r.Out)"
                $r = AP -t verify start --name viashell "& '$gui'"
                Check 'start <command> that only launches a GUI app says the job is not the app' ($r.Out -match 'already ended' -and $r.Out -match 'start --exe') $r.Out
                [void](AP -t verify kill --name apvgui.exe)

                # The folder a job starts in is part of the answer, and a job can be given environment variables.
                $r = AP -t verify start --name cwdjob --exe $gui
                Check 'start --exe names the folder the program started in (its own, by default)' ($r.Out -match "(?m)^job \d+ started \(pid \d+\): apvgui\.exe\s+cwd=$([regex]::Escape($work))\s*$") $r.Out
                [void](AP -t verify kill cwdjob)
                $r = AP -t verify start --name envjob --cwd $work --env AP_VERIFY_ONE=first --env 'AP_VERIFY_TWO=two words' 'Write-Output "$env:AP_VERIFY_ONE/$env:AP_VERIFY_TWO/$((Get-Location).Path)"; Start-Sleep 20'
                Start-Sleep 3
                $lg = (AP -t verify logs envjob).Out
                Check 'start --env and --cwd reach the job, and the answer shows them' ($r.Out -match "cwd=$([regex]::Escape($work))" -and $r.Out -match 'env: AP_VERIFY_ONE=first AP_VERIFY_TWO=two words' -and $lg -match "(?m)^first/two words/$([regex]::Escape($work))\s*$") "$($r.Out)`n$lg"
                [void](AP -t verify kill envjob)
                Check 'start --env without NAME=VALUE is an error' ((AP -t verify start --env NOVALUE 'Write-Output x').Code -eq 2) ''

                # A shortcut is started as the person at the PC starts it: its target, its arguments, its start folder.
                $r = AP -t verify start --name lnkjob --lnk $lnk
                $lnkPid = if ($r.Out -match 'job \d+ started \(pid (\d+)\): winver\.exe\s+cwd=(\S+)') { [int]$Matches[1] } else { 0 }
                $lnkProc = if ($lnkPid) { Get-CimInstance Win32_Process -Filter "ProcessId=$lnkPid" }
                Check 'start --lnk starts the shortcut''s target with its arguments in its start folder' ($lnkProc -and $lnkProc.Name -eq 'winver.exe' -and $lnkProc.CommandLine -match '--alpha "two words"\s*$' -and $r.Out -match "cwd=$([regex]::Escape($env:WINDIR)) \(the shortcut's `"Start in`"\)" -and $r.Out -match 'shortcut target .*winver\.exe\s+args: --alpha "two words"') "$($r.Out)`n$($lnkProc.CommandLine)"
                [void](AP -t verify kill lnkjob); Start-Sleep 1

                # An app that is not running: triage finds it by its Start menu shortcut and says how to start it.
                $menuLnk = Join-Path ([Environment]::GetFolderPath('Programs')) 'ApVerify Probe App.lnk'
                try {
                    Copy-Item $lnk $menuLnk
                    $unLnk = Join-Path ([Environment]::GetFolderPath('Programs')) 'Uninstall ApVerify Probe App.lnk'
                    $sc2 = $shell.CreateShortcut($unLnk); $sc2.TargetPath = "$env:WINDIR\System32\where.exe"; $sc2.Save()
                    # And one that only the list of installed programs knows, with a comma in its path and the number of its icon.
                    $unKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ApVerifyProbe'; $commaExe = "$work\Probe, Inc\ApVerifyProbe.exe"
                    New-Item -ItemType Directory (Split-Path $commaExe) -Force | Out-Null; Copy-Item "$env:WINDIR\System32\winver.exe" $commaExe
                    New-Item $unKey -Force | Out-Null; Set-ItemProperty $unKey DisplayName 'ApVerifyProbe'; Set-ItemProperty $unKey DisplayIcon "`"$commaExe`",0"
                    $tr = (AP -t verify triage ApVerifyProbe).Out
                    Check 'triage finds an installed program whose path has a comma in it' ($tr -match "(?m)^\s+found\s+$([regex]::Escape($commaExe))") $tr
                    Remove-Item $unKey -Recurse -Force
                    $tr = (AP -t verify triage ApVerifyProbe).Out
                    Check 'triage for an app that is not running: where it may be installed and how to start it' ($tr -match "(?m)^process\s+'ApVerifyProbe' is NOT running" -and $tr -match "(?m)^\s+maybe\s+$([regex]::Escape("$env:WINDIR\System32\winver.exe"))\s+\(shortcut\)" -and $tr -match "start --lnk `"$([regex]::Escape($menuLnk))`"" -and $tr -match 'If winver\.exe above is the app') $tr
                    Check 'triage does not offer an uninstaller as the app' ($tr -notmatch 'Uninstall ApVerify' -and $tr -notmatch 'where\.exe') $tr
                } finally { Remove-Item $menuLnk, $unLnk, 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ApVerifyProbe' -Recurse -Force -ErrorAction SilentlyContinue }
                $tr = (AP -t verify triage NoSuchAppForVerifyZz).Out
                Check 'triage for a name nothing is installed under says that nothing was found' ($tr -match "'NoSuchAppForVerifyZz' is not running, and nothing by that name was found") $tr

                # Exit codes of the .NET host are named like crash codes.
                $r = AP -t verify exec --shell cmd 'exit /b -2147450751'
                Check 'exec: an exit code of the .NET host is named' ($r.Code -eq -2147450751 -and $r.Out -match '\[exit code 0x80008081 \.NET host: InvalidArgFailure') "$($r.Code) $($r.Out)"
                $r = AP -t verify deps "$env:WINDIR\System32\where.exe" --run --wait 5s '--' /?
                Check 'deps --run on a program without a .NET host: says there is no host trace, and gives the exit code' ($r.Out -match 'no host trace was written' -and $r.Out -match '(?m)^result\s+the program ended after .* with exit 0\s*$') "$($r.Code) $($r.Out)"
                $r = AP -t verify deps "$env:WINDIR\System32\where.exe" --run --wait 5s '--' -o ap-verify-arg --full   # quoted: PowerShell would take a bare -- for itself
                $activity = Get-Content (Join-Path (Split-Path $Exe) 'agentprobe-activity.log') -Tail 200 -Encoding UTF8 -ErrorAction SilentlyContinue
                Check 'deps --run: what follows -- goes to the program, not to agentprobe' ($r.Out -match 'args: -o ap-verify-arg --full') $r.Out
                Check 'deps --run is in the activity log with the program and its arguments, like any command that starts something' (@($activity | Where-Object { $_ -match '#\d+ deps .*where\.exe --run .*-- -o ap-verify-arg' }).Count -ge 1 -and @($activity | Where-Object { $_ -match 'deps --run: started .*where\.exe -o ap-verify-arg --full in ' }).Count -ge 1) (($activity | Select-Object -Last 6) -join "`n")
                $r = AP -t verify read $big --new --between 12:00 13:00
                Check 'read --between with --new is refused, not answered about lines that were not read' ($r.Code -eq 2 -and $r.Out -match 'does not combine with --new') "$($r.Code) $($r.Out)"

                # A real self-contained .NET app, when this PC can build one: what agentprobe says about a missing
                # deps.json is what the .NET host really does (ends with 0x80008081 from the app's own folder only).
                $sdk = if (Get-Command dotnet -ErrorAction SilentlyContinue) { (& dotnet --version 2>$null | Select-Object -First 1) }
                $built = $false
                if ("$sdk" -match '^(\d+)\.') {
                    # The .NET 11 host no longer has the trap these checks are about: the app is built for .NET 10 at most.
                    $tfm = "net$([Math]::Min([int]$Matches[1], 10)).0"
                    $src = Join-Path $work 'hostapp-src'; $app = Join-Path $work 'hostapp'; New-Item -ItemType Directory $src | Out-Null
                    "<Project Sdk=`"Microsoft.NET.Sdk`"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>$tfm</TargetFramework><RuntimeIdentifier>win-x64</RuntimeIdentifier><SelfContained>true</SelfContained><AssemblyName>ApHostApp</AssemblyName></PropertyGroup></Project>" | Set-Content "$src\hostapp.csproj"
                    'System.Console.WriteLine("ap-host-app ran"); return 7;' | Set-Content "$src\Program.cs"
                    & dotnet publish "$src\hostapp.csproj" -c Release -o $app --nologo -v q --disable-build-servers 2>&1 | Out-Null
                    $built = (Test-Path "$app\ApHostApp.exe") -and (Test-Path "$app\ApHostApp.deps.json")
                }
                if (-not $built) {
                    Write-Host '  skipped: no .NET SDK that can publish a self-contained app here, so the .NET host checks run against no real host.' -ForegroundColor Yellow
                } else {
                    $r = AP -t verify deps "$app\ApHostApp.exe"
                    Check 'deps: a complete self-contained .NET app has no problems' ($r.Code -eq 0 -and $r.Out -match 'ApHostApp\.deps\.json lists \d+ files, all in the folder') $r.Out
                    $r = AP -t verify deps "$app\ApHostApp.exe" --run
                    Check 'deps --run: the host runs it as an app, starts the runtime, and the app''s own exit code comes back' ($r.Code -eq 0 -and $r.Out -match '(?m)^host\s+apphost \d+\.\d+\.\d+.*hostfxr \d+.*hostpolicy \d+' -and $r.Out -match '(?m)^mode\s+app \(' -and $r.Out -match '(?m)^app\s+self-contained, runtime .*coreclr\.dll' -and $r.Out -match '(?m)^result\s+the host started the runtime; the app ended after .* with exit 7\.') "$($r.Code) $($r.Out)"
                    Remove-Item "$app\ApHostApp.deps.json"
                    $r = AP -t verify deps "$app\ApHostApp.exe"
                    Check 'deps: the same app without its deps.json: the host trap is reported' ($r.Code -eq 1 -and $r.Out -match '(?m)^HOST TRAP\s+ApHostApp\.deps\.json is missing') $r.Out
                    $r = AP -t verify start --name trap --exe "$app\ApHostApp.exe"
                    Check 'what deps says is what the .NET host does: started from its own folder it ends with 0x80008081' ($r.Out -match "cwd=$([regex]::Escape($app))" -and $r.Out -match 'already ended with exit 0x80008081 \.NET host: InvalidArgFailure') $r.Out
                    $r = AP -t verify start --name notrap --cwd $work --exe "$app\ApHostApp.exe"
                    Check '... and started from another folder it runs (its own exit code 7)' ($r.Out -match 'already ended with exit 7\.' -and (AP -t verify logs notrap --all).Out -match 'ap-host-app ran') "$($r.Out)`n$((AP -t verify logs notrap --all).Out)"
                    $r = AP -t verify deps "$app\ApHostApp.exe" --run
                    Check 'deps --run names the mode the host took (split/FX), the exit code and what the host wrote' ($r.Code -eq 1 -and $r.Out -match '(?m)^mode\s+split/FX: NOT how an app runs' -and $r.Out -match '(?m)^result\s+the host gave up before it started the runtime: exit 0x80008081 \.NET host: InvalidArgFailure' -and $r.Out -match '(?m)^host trace: .*hosttrace-.*\.log \(\d+ lines') "$($r.Code) $($r.Out)"
                    $r = AP -t verify deps "$app\ApHostApp.exe" --run --cwd $work
                    Check 'deps --run --cwd: from another folder the same app starts' ($r.Code -eq 0 -and $r.Out -match '(?m)^mode\s+app \(' -and $r.Out -match 'with exit 7\.') "$($r.Code) $($r.Out)"
                }

                $grow = Join-Path $work 'grow.log'; 'first' | Set-Content $grow
                [void](AP -t verify read $grow --new)
                Add-Content $grow 'appended one'; Add-Content $grow 'appended two'
                Check 'read --new returns only appended lines' ((AP -t verify read $grow --new).Out.Trim() -eq "appended one`nappended two") ''
                Check 'read --new again says nothing new' ((AP -t verify read $grow --new).Out -match 'no new lines') ''

                [void](AP -t verify start --name napper 'Write-Output job-started; Start-Sleep 60')
                Start-Sleep 2
                Check 'logs returns job output' ((AP -t verify logs napper).Out -match 'job-started') ''
                Check 'logs again returns nothing new' ((AP -t verify logs napper).Out -match 'no new output') ''
                Check 'kill stops the job' ((AP -t verify kill napper).Code -eq 0 -and (AP -t verify wait --job napper --timeout 10s).Code -eq 0) ''

                $rep = (AP -t verify watch).Out
                Check 'watch: lists what a watched process started, and how that ended' ($rep -match "start cmd\.exe\(\d+\) by powershell\.exe\($($watchParent.Id)\)" -and $rep -match '(?m)exit\s+cmd\.exe\(\d+\) code 3\b') $rep
                Check 'watch: lists an unrelated process that ended with a crash code' ($rep -match '(?m)exit\s+cmd\.exe\(\d+\) code 0xC0000005') $rep
                Check 'watch: counts the starts and exits of unrelated processes instead of listing them' ($rep -match '\d+ start/exit events of unrelated processes left out: `watch --all-events` lists them' -and $rep -notmatch 'start agentprobe\.exe') $rep
                # Of everything that happened on this PC the newest 1000 events are listed: what is looked for happens now.
                Set-Content "$work\watched-again.txt" 1
                [void](AP -t verify exec 'Start-Sleep 2')   # an agentprobe.exe that runs longer than the watch takes between two looks
                $more = ''; Wait-Until { $script:more = (AP -t verify watch).Out; $script:more -match "start cmd\.exe\(\d+\) by powershell\.exe\($($watchParent.Id)\)" }
                $all = (AP -t verify watch --all-events).Out
                Check 'watch --all-events: lists those too, from the same point in time' ($all -match '(?m)^all events since ' -and $all -match 'start agentprobe\.exe' -and $all -match "by powershell\.exe\($($watchParent.Id)\)" -and $all -notmatch 'left out') $all
                $leakLine = ($rep -split "`n" | Where-Object { $_ -match "powershell\.exe\($($leak2.Id)\)" } | Select-Object -First 1)
                if (((Get-Date) - $watchStarted).TotalSeconds -lt 110) {
                    Check 'watch: growth seen early is NOT called a leak yet' ("$leakLine" -match 'private .*\(\+\d.*?/min, growing; too early' -and $rep -notmatch 'LIKELY LEAK') $rep
                }
                $remaining = 128 - ((Get-Date) - $watchStarted).TotalSeconds
                if ($remaining -gt 0) { Write-Host "  ...  waiting $([int]$remaining)s so the leak check has two minutes of data"; Start-Sleep ([int]$remaining) }
                $rep = (AP -t verify watch).Out
                $leakLine = ($rep -split "`n" | Where-Object { $_ -match "powershell\.exe\($($leak2.Id)\)" } | Select-Object -First 1)
                $idleLine = ($rep -split "`n" | Where-Object { $_ -match "powershell\.exe\($($helper.Id)\)" } | Select-Object -First 1)
                Check 'watch: steady growth for two minutes is flagged, with a rate' ("$leakLine" -match 'private .*\(\+\d.*?/min, steady growth: LIKELY LEAK') $rep
                Check 'watch: the growth rate is about right (4 MB every 0.4 s = ~600 MB/min)' ("$leakLine" -match 'private .*\(\+(\d+)M/min' -and [int]$Matches[1] -gt 300 -and [int]$Matches[1] -lt 900) $leakLine
                Check 'watch: an idle process is not called a leak' ("$idleLine" -match 'powershell' -and "$idleLine" -notmatch 'LIKELY LEAK') $idleLine
                Stop-Process -Id $leak2.Id -Force; Start-Sleep 3
                $rep = (AP -t verify watch stop).Out
                Check 'watch: reports the exit of the watched process' ($rep -match "exit\s+powershell\.exe\($($leak2.Id)\)") $rep

                [void](AP -t verify exec 'Write-Output ("z" * 5000)')
                $h = (AP -t verify history --last 200).Out
                Check 'history lists what was run, with exit codes' ($h -match 'exit 7\s+exec Write-Output' -and $h -match 'exit 124') $h
                Check 'history: OUT is how much each command wrote (5000 characters and a line break: 5K), and a line adds it up' ($h -match '(?m)^\s*#\s+START\s+TOOK\s+OUT\s+RESULT\s+COMMAND' -and $h -match '(?m)\s5K\s+exit 0\s+exec Write-Output \("z" \* 5000\)' -and $h -match '(?m)^OUT: \S+ characters of output in these \d+ commands') (($h -split "`n" | Select-Object -Last 3) -join "`n")
                $biggest = ((AP -t verify history --last 200 --by-size).Out -split "`n")[1]
                Check 'history --by-size puts the command that wrote most first (the 7 MB read)' ($biggest -match '\s\d+(\.\d+)?M\s+exit 0\s+read ') $biggest

                # A crash that Windows logs is added to a command's answer without being asked for, and only once.
                $crashAt = Get-Date
                # On a PC whose Windows Error Reporting is off, this crash leaves an error box on the screen: not where someone works.
                $crashOut = if ($SkipInput) { '' } else { (AP -t verify exec 'powershell -NoProfile -Command "[Environment]::FailFast(''agentprobe-verify'')"; exit 0').Out }
                $logged = $null; 1..20 | ForEach-Object { if (-not $logged -and -not $SkipInput) { Start-Sleep 1; $logged = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1000; StartTime = $crashAt } -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'powershell\.exe' } | Select-Object -First 1 } }
                if (-not $logged) { Write-Host '  skipped: no crash of the test process here (-SkipInput), or Windows did not log it, so there is nothing to report.' -ForegroundColor Yellow }
                else {
                    $next = (AP -t verify exec 'Write-Output after-crash').Out; $again = (AP -t verify exec 'Write-Output once-more').Out
                    $said = [regex]::Matches("$crashOut`n$next`n$again", 'Windows logged this on the target since the last command: \S+ \S+ CRASH powershell\.exe').Count
                    Check 'a crash Windows logged is added to a command''s answer, once' ($said -eq 1 -and $again -notmatch 'Windows logged this') "said $said times`n$crashOut`n$next`n$again"
                }

                # What changed since the last look: the last look is remembered on the target, so this needs the session.
                $form2 = Start-Process powershell -ArgumentList '-NoProfile', '-STA', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-File', "`"$formFile`"" -PassThru
                if ((AP -t verify wait --window 'AP Verify Window' --timeout 40s).Code -ne 0) { Check 'the test window for the --diff checks appeared' $false '' }
                else {
                    Start-Sleep 1
                    $first = AP -t verify ui 'AP Verify Window' --diff
                    [void](AP -t verify ui set '#inputBox' 'diff me' --window 'AP Verify Window' --no-watch)
                    $second = AP -t verify ui 'AP Verify Window' --diff
                    $third = AP -t verify ui 'AP Verify Window' --diff
                    Check 'ui --diff: the first look is the whole listing and says why; then only what changed; then nothing' ($first.Out -match 'nothing to compare with' -and $first.Out -match 'Button "Press me"' -and $second.Out -match '1 change since the last `ui` of it' -and $second.Out -match '(?m)^~ Edit.* #inputBox =diff me' -and $second.Out -notmatch 'Press me' -and $third.Out -match 'nothing changed among its \d+ listed controls') "$($first.Out)`n$($second.Out)`n$($third.Out)"
                    [void](AP -t verify ui 'AP Verify Window' --depth 1)
                    $r = AP -t verify ui 'AP Verify Window' --diff
                    Check 'ui --diff after a listing with other options: the whole listing, and no control "appeared"' ($r.Code -eq 0 -and $r.Out -match 'made with other options \(--depth 1 ' -and $r.Out -match 'nothing was compared' -and $r.Out -match 'Button "Press me"' -and $r.Out -notmatch '(?m)^\+ ') $r.Out
                    [void](AP -t verify ui 'AP Verify Window' --max 3); $r = AP -t verify ui 'AP Verify Window' --max 3 --diff
                    Check 'ui --diff of listings that were cut: the first line says that it is not the whole window' ($r.Code -eq 0 -and ($r.Out -split "`n")[0] -match 'NOT THE WHOLE WINDOW: the earlier listing left out what comes after the first') $r.Out
                    $d1 = Join-Path $work 'd1.png'; $d2 = Join-Path $work 'd2.png'; $d3 = Join-Path $work 'd3.png'
                    # When the person at the PC changes the window in front meanwhile, the title bar is drawn in another
                    # colour and is rightly part of what changed (the region then starts at 0,0): once more then.
                    $changed = $null
                    foreach ($i in 1..5) {
                        if ($changed -and $changed.Out -notmatch 'ago: 0,0 ') { break }
                        $whole = AP -t verify screenshot --window 'AP Verify Window' -o $d1
                        [void](AP -t verify ui set '#inputBox' "other pixels $i" --window 'AP Verify Window' --no-watch); Start-Sleep -Milliseconds 400
                        $changed = AP -t verify screenshot --window 'AP Verify Window' --diff -o $d2
                    }
                    $wholeSize = if ($whole.Out -match '(\d+)x(\d+) PNG') { @([int]$Matches[1], [int]$Matches[2]) } else { @(0, 0) }
                    Check 'screenshot --diff: after a change, the picture is only the part that changed' ((Test-Path $d2) -and $changed.Out -match 'only the part that changed' -and $changed.Out -match '(\d+)x(\d+) PNG' -and [int]$Matches[1] -lt $wholeSize[0] -and [int]$Matches[2] -lt ($wholeSize[1] / 2)) "$($whole.Out)`n$($changed.Out)"
                    [void](AP -t verify ui click 'Show cover' --window 'AP Verify Window' --no-watch)
                    if ((AP -t verify wait --window 'AP Verify Cover' --timeout 90s).Code -eq 0) {
                        Start-Sleep 1
                        $before = AP -t verify screenshot --window 'AP Verify Cover' --diff -o $d3
                        Remove-Item $d3 -ErrorAction SilentlyContinue
                        $same = AP -t verify screenshot --window 'AP Verify Cover' --diff -o $d3
                        Check 'screenshot --diff: with no picture of that area before, it is the whole picture and says so; unchanged, it is a line of text and no image' ($before.Out -match 'no earlier screenshot of exactly this area' -and $same.Code -eq 0 -and $same.Out -match '^no change: ' -and $same.Out -match 'No image was sent' -and -not (Test-Path $d3)) "$($before.Out)`n$($same.Out)"
                    } else { Check 'the cover window for the screenshot --diff check appeared' $false '' }
                }
                Stop-Process -Id $form2.Id -Force -ErrorAction SilentlyContinue

                # An action whose time limit passed before it was begun is not carried out later: the target lives on after
                # the answer (a -t local process would not), and the agent would have clicked a second time meanwhile.
                Remove-Item $quietClick -ErrorAction SilentlyContinue
                Set-Content $quietGo 'go'; Wait-Until { Test-Path "$quietGo.seen" }
                $r = AP -t verify ui click Press --window 'AP Quiet busy' --no-watch
                Wait-Until { Test-Path "$quietGo.done" } 120; Start-Sleep 5
                Check 'ui click at its time limit: says that nothing was done, and nothing is done later' ($r.Code -ne 0 -and ($r.Out -notmatch 'not finished within' -or $r.Out -match 'nothing was done and nothing will be') -and (Test-Path "$quietGo.done") -and -not (Test-Path $quietClick)) "$($r.Code) $($r.Out) / clicked later: $(Test-Path $quietClick)"
                $r = AP -t verify ui click Press --window 'AP Quiet busy' --no-watch
                1..100 | ForEach-Object { if (-not (Test-Path $quietClick)) { Start-Sleep -Milliseconds 100 } }
                Check 'ui click: the same button is pressed when its program answers again' ($r.Code -eq 0 -and (Test-Path $quietClick)) "$($r.Code) $($r.Out)"

                # MCP: several lines in one `run` are steps.
                $mp = [System.Diagnostics.Process]::Start($mcp)
                $call = @{ jsonrpc = '2.0'; id = 7; method = 'tools/call'; params = @{ name = 'run'; arguments = @{ target = 'verify'; command = "exec 'Write-Output step-one'`nshow exec 'Write-Output step-two'" } } } | ConvertTo-Json -Depth 6 -Compress
                $mp.StandardInput.WriteLine($call); $mp.StandardInput.Close()
                $answer = $mp.StandardOutput.ReadToEnd() -split "`n" | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.id -eq 7 }
                $mp.WaitForExit()
                $stepsText = "$($answer.result.content[0].text)"
                Check 'mcp: `run` with several lines runs them as steps (the output of the `show` step and one line)' ($stepsText -match 'step-two' -and $stepsText -notmatch 'step-one' -and $stepsText -match 'ok: 2 steps in') $stepsText
                $shotR = Join-Path $work 'remote.png'; [void](AP -t verify screenshot --scale 0.25 -o $shotR)
                Check 'screenshot arrives over the session' ((Test-Path $shotR) -and (Get-Item $shotR).Length -gt 1000) ''
                # The firewall: "allow" is a rule for the length of the session. It needs administrator rights, which
                # this script has on the build machine and usually not on a developer's PC; both cases are checked.
                $elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
                $fwApp = Join-Path $work 'fwapp.exe'; Copy-Item "$env:WINDIR\System32\where.exe" $fwApp
                $fwBlocked = Join-Path $work 'fwblocked.exe'; Copy-Item "$env:WINDIR\System32\where.exe" $fwBlocked
                Check 'firewall show: a program without a rule is said to have none' ((AP -t verify firewall show $fwApp).Out -match '^no inbound rule for ') ''
                $r = AP -t verify firewall allow $fwApp
                if (-not $elevated) {
                    Check 'firewall allow without administrator rights: refused with the reason, nothing changed' ($r.Code -ne 0 -and $r.Out -match 'needs an elevated target' -and -not (Get-NetFirewallApplicationFilter -Program $fwApp -ErrorAction SilentlyContinue)) "$($r.Code) $($r.Out)"
                } else {
                    $made = @(Get-NetFirewallApplicationFilter -Program $fwApp -ErrorAction SilentlyContinue | Get-NetFirewallRule)
                    Check 'firewall allow adds an enabled inbound allow rule for exactly that program' ($r.Code -eq 0 -and $made.Count -eq 1 -and "$($made[0].Action)" -eq 'Allow' -and "$($made[0].Direction)" -eq 'Inbound' -and "$($made[0].Enabled)" -eq 'True') "$($r.Code) $($r.Out)"
                    Check 'firewall show lists it' ((AP -t verify firewall show $fwApp).Out -match '(?m)^allow\s+yes\s+agentprobe session fwapp\.exe') (AP -t verify firewall show $fwApp).Out
                    $r = AP -t verify firewall allow $fwApp
                    $made = @(Get-NetFirewallApplicationFilter -Program $fwApp -ErrorAction SilentlyContinue | Get-NetFirewallRule)
                    Check 'firewall allow of the same program again: says it is allowed already, and adds no second rule' ($r.Code -eq 0 -and $r.Out -match 'already allowed in this session' -and $made.Count -eq 1) "$($r.Code) $($r.Out) / $($made.Count) rules"
                    [void](New-NetFirewallRule -DisplayName 'agentprobe verify block' -Direction Inbound -Program $fwBlocked -Action Block)
                    $r = AP -t verify firewall allow $fwBlocked
                    $block = Get-NetFirewallRule -DisplayName 'agentprobe verify block'
                    Check 'firewall allow switches off a block rule for the same program (a block would win)' ($r.Code -eq 0 -and $r.Out -match 'switched off the block rule' -and "$($block.Enabled)" -eq 'False') "$($r.Code) $($r.Out)"
                }
                Check 'firewall dismiss refuses a pid that shows no system dialog' ((AP -t verify firewall dismiss $PID).Code -ne 0 -and (AP -t verify firewall dismiss $PID).Out -match 'shows no system dialog') ''
                if ((AP -t local windows).Out -notmatch 'SYSTEM PROMPT') {
                    $r = AP -t verify firewall dismiss
                    Check 'firewall dismiss without a pid, with no prompt on the screen: says so, closes nothing' ($r.Code -eq 0 -and $r.Out -match 'no prompt of the firewall''s host program .* is on the screen; nothing to close') "$($r.Code) $($r.Out)"
                    Check 'firewall dismiss with a pid that is not a prompt says whose pid it wants' ((AP -t verify firewall dismiss $PID).Out -match 'No prompt of the firewall''s host program is on the screen') ''
                    $r1 = AP -t verify firewall dismiss --auto; $r2 = AP -t verify firewall dismiss --auto; $r3 = AP -t verify firewall dismiss --auto off
                    Check 'firewall dismiss --auto: on for the session, says so when asked again, and off' ($r1.Code -eq 0 -and $r1.Out -match 'from now until the session ends' -and $r2.Out -match '^already on: 0 prompts closed' -and $r3.Out -match 'no longer closed automatically') "$($r1.Out) / $($r2.Out) / $($r3.Out)"
                }

                # Closing the start screen's window asks for this: it must never cut off a connected PC,
                # and with nothing connected it must leave no process behind (the exe stays locked otherwise).

                # ------------------------------------------------------------------ refused before anything is touched
                $r = AP envsnap --save verify-missing --dir "$work\no-such-folder"
                Check 'envsnap --save with a folder that is not there: says that it counts as empty' ($r.Code -eq 0 -and $r.Out -match '(?m)^! --dir .*no-such-folder does not exist on the target: it counts as empty') "$($r.Code) $($r.Out)"
                foreach ($c in @(@('trace --files without start', @('trace', '--files')), @('trace with a pattern that cannot be read', @('trace', '--grep', '(')),
                        @('crashdumps --full without on', @('crashdumps', '--full')), @('crashdumps off --no-autoreboot', @('crashdumps', 'off', '--no-autoreboot')), @('crashdumps on with two programs', @('crashdumps', 'on', 'a.exe', 'b.exe')))) {
                    $words = $c[1]
                    $r = AP @words
                    Check "$($c[0]): refused" ($r.Code -eq 2 -and $r.Out -match 'Nothing was (done|changed)') "$($r.Code) $($r.Out)"
                }
                $dumpsKey = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps'
                $dumpsBefore = Test-Path $dumpsKey
                $r = AP crashdumps on 'C:\Some Folder\ApVerifyNoSuch.exe'
                if ($r.Code -eq 0) {
                    Check 'crashdumps on <path>: the setting is under the program''s file name' (Test-Path "$dumpsKey\ApVerifyNoSuch.exe") $r.Out
                    $dumpDir = Join-Path $work 'dumps here'; [void](New-Item -ItemType Directory $dumpDir -Force); Set-Content (Join-Path $dumpDir 'ApVerifyNoSuch.exe.1.dmp') 'x'
                    [void](AP crashdumps on ApVerifyNoSuch --folder $dumpDir); $r = AP crashdumps
                    Check 'crashdumps: the dumps in a folder set for one app are listed too' ($r.Out -match [regex]::Escape((Join-Path $dumpDir 'ApVerifyNoSuch.exe.1.dmp'))) $r.Out
                    $r = AP crashdumps off ApVerifyNoSuch
                    Check 'crashdumps off: what was turned on is gone, and nothing else' ($r.Code -eq 0 -and $r.Out -match 'reverted: automatic crash dumps \(ApVerifyNoSuch\.exe\)' -and -not (Test-Path "$dumpsKey\ApVerifyNoSuch.exe") -and (Test-Path $dumpsKey) -eq $dumpsBefore) $r.Out
                } else { Check 'crashdumps on: refused only without administrator rights' ($r.Code -eq 2 -and $r.Out -match 'needs agentprobe elevated') "$($r.Code) $($r.Out)" }

                # ------------------------------------------------------------------ trace: failed DNS lookups and TCP connects
                # Elevated, all of it is traced. Without, Windows refuses the kernel file and registry providers, and lets only
                # some accounts run a trace session at all (DNS, TCP): whether this one may is asked of Windows' own tool.
                # Either way the answer must say what was not traced.
                $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
                $tguid = [Guid]::NewGuid().ToString('N').Substring(0, 12)
                [void](cmd /c "logman start apverify-$tguid -p Microsoft-Windows-DNS-Client -rt -ets >nul 2>&1"); $mayTrace = $isAdmin -or $LASTEXITCODE -eq 0
                [void](cmd /c "logman stop apverify-$tguid -ets >nul 2>&1")
                $closedPort = 1; foreach ($candidate in 47913..47999) { if (-not (Get-NetTCPConnection -LocalPort $candidate -ErrorAction SilentlyContinue)) { $closedPort = $candidate; break } }
                $netScript = Join-Path $work 'net-fail.ps1'
                @"
Set-Content '$work\net-ready.txt' 'ready'
while (-not (Test-Path '$work\net-go.txt')) { Start-Sleep -Milliseconds 100 }
try { [void][Net.Dns]::GetHostAddresses('apverify-$tguid.invalid') } catch { }
`$c = New-Object Net.Sockets.TcpClient; try { `$c.Connect('127.0.0.1', $closedPort) } catch { }
try { [void][IO.File]::OpenRead('$work\no-such-file-$tguid.txt') } catch { }
try { throw 'apverify-swallowed-$tguid' } catch { }
Set-Content '$work\net-done.txt' 'done'
Start-Sleep 60
"@ | Set-Content $netScript -Encoding UTF8
                $netHelper = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$netScript`"" -WindowStyle Hidden -PassThru
                $script:extra += $netHelper
                1..240 | ForEach-Object { if (-not (Test-Path "$work\net-ready.txt")) { Start-Sleep -Milliseconds 250 } }
                $r = AP trace start $netHelper.Id
                $started = $r.Out
                if ($r.Code -ne 0) {
                    Check 'trace start: refused only when nothing asked for can be traced, with the reason' (-not $isAdmin -and $r.Code -eq 2 -and $r.Out -match 'needs agentprobe elevated on the target') "$($r.Code) $($r.Out)"
                } else {
                    if ($isAdmin) { Check 'trace start (elevated): files, registry, DNS lookups, TCP connects and .NET exceptions, nothing refused' ($r.Out -match 'tracing what fails \(files, registry, DNS lookups, TCP connects, \.NET exceptions\)' -and $r.Out -notmatch 'NOT traced') $r.Out }
                    elseif ($mayTrace) { Check 'trace start (not elevated): says files and registry are NOT traced and why' ($r.Out -match '(?m)^NOT traced: files and registry \(access denied: needs agentprobe elevated on the target\)') $r.Out }
                    else { Check 'trace start (no trace session for this account): says that files, registry, DNS and TCP are NOT traced and why, and that the helper''s exceptions cannot come' ($r.Out -match '(?m)^NOT traced: files and registry and DNS lookups and TCP connects \(access denied: needs agentprobe elevated on the target\)' -and $r.Out -match 'tracing what fails \(\.NET exceptions\)' -and $r.Out -match "none from powershell\.exe \($($netHelper.Id)\)") $r.Out }
                    Set-Content "$work\net-go.txt" 'go'
                    1..240 | ForEach-Object { if (-not (Test-Path "$work\net-done.txt")) { Start-Sleep -Milliseconds 250 } }
                    # ETW delivers events up to a second or two late.
                    if ($mayTrace) { Wait-Until { $script:r = AP trace --max 60; $script:r.Out -match "apverify-$tguid\.invalid" -and $script:r.Out -match "127\.0\.0\.1:$closedPort\s" -and (-not $isAdmin -or $script:r.Out -match "no-such-file-$tguid\.txt") } 20 } else { $r = AP trace --max 60 }
                    if (-not $mayTrace) { Check 'trace (no trace session for this account): DNS and TCP are named as missing, and no such failure is claimed' ($r.Out -match '(?m)^NOT traced: files and registry and DNS lookups and TCP connects .*missing from this report, not absent' -and $r.Out -notmatch '(?m)^(DNS: |CONNECTION REFUSED)') $r.Out }
                    if ($mayTrace) { Check 'trace: a DNS name that does not exist, with the name and record type' ($r.Out -match "(?m)^DNS: NAME DOES NOT EXIST\s+\d+\s+powershell\.exe\s+dns\s+apverify-$tguid\.invalid \((A|AAAA)\)") $r.Out }
                    if ($mayTrace) { Check 'trace: a TCP connect that was refused, with the address and port' ($r.Out -match "(?m)^CONNECTION REFUSED\s+\d+\s+powershell\.exe\s+connect\s+127\.0\.0\.1:$closedPort\s*$") $r.Out }
                    if ($isAdmin) { Check 'trace: a file that does not exist, as before' ($r.Out -match "(?m)^NAME NOT FOUND\s+\d+\s+powershell\.exe\s+file\s+.*no-such-file-$tguid\.txt") $r.Out }
                    else { Check 'trace report (not elevated): the missing file kinds are named as missing, not absent' ($r.Out -match '(?m)^NOT traced: files and registry .*missing from this report, not absent') $r.Out }
                    # The helper threw an exception that its own catch swallowed: no log has it. Its text is short and the
                    # same on every PC (a row is cut at a fixed width, so a text with the work folder's path in it is not).
                    if ($mayTrace) { Wait-Until { (AP trace --status thrown --max 60).Out -match "apverify-swallowed-$tguid" } 20 }
                    $r = AP trace --status thrown --max 60
                    if (-not $mayTrace) {
                        # Then the exceptions come from each program's own port, which Windows PowerShell (.NET Framework) does
                        # not have. A program that has one is checked further below.
                        Check 'trace (no trace session for this account): says that no exceptions can be seen of a .NET Framework program' ($r.Out -match "(?m)^no exceptions can be seen of powershell\.exe \($($netHelper.Id)\): " -and $r.Out -notmatch '(?m)^EXCEPTION THROWN') $r.Out
                    } elseif ($started -match 'tracing what fails \([^)]*\.NET exceptions') {
                        Check 'trace: a .NET exception the program caught itself, with its type and message' ($r.Out -match "(?m)^EXCEPTION THROWN\s+\d+(\s+\d+\+?)?\s+powershell\.exe\s+\.NET throw\s+System\.Management\.Automation\.RuntimeException: apverify-swallowed-$tguid\s*$" -and $r.Out -match '(?m)^EXCEPTION THROWN\s+\d+(\s+\d+\+?)?\s+powershell\.exe\s+\.NET throw\s+System\.IO\.FileNotFoundException: ') $r.Out
                        Check 'trace --status thrown: only the exceptions' ($r.Out -notmatch '(?m)^(DNS: NAME DOES NOT EXIST|CONNECTION REFUSED|NAME NOT FOUND)\s') $r.Out
                    } else {
                        Check 'trace: .NET exceptions that could not be traced are named as not traced' ($started -match '(?m)^NOT traced: .*\.NET exceptions') $started
                    }
                    $r = AP trace stop --status dns
                    Check 'trace stop --status dns: only the DNS failures' (($r.Out -match 'DNS: NAME DOES NOT EXIST' -or (-not $mayTrace -and $r.Out -match '(?m)^NOT traced: .*DNS lookups')) -and $r.Out -notmatch '(?m)^(CONNECTION REFUSED|NAME NOT FOUND)\s' -and $r.Out -match 'trace stopped') $r.Out
                    if (-not $isAdmin) {
                        $r = AP trace start $netHelper.Id --files
                        Check 'trace start --files without administrator rights: refused with the reason (nothing it asks for can be traced)' ($r.Code -eq 2 -and $r.Out -match 'needs agentprobe elevated on the target') "$($r.Code) $($r.Out)"
                    }
                }
                Stop-Process -Id $netHelper.Id -Force -ErrorAction SilentlyContinue

                # Where an exception the app swallows was thrown: the top frames of its first throw.
                $throwScript = Join-Path $work 'thrower.ps1'
                "Set-Content '$work\thrower-ready.txt' 'ready'`r`nwhile (`$true) { try { [void][IO.File]::OpenRead('$work\apverify-thrown-$tguid.txt') } catch { }; Start-Sleep -Milliseconds 300 }" | Set-Content $throwScript -Encoding UTF8
                $thrower = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$throwScript`"" -WindowStyle Hidden -PassThru
                $script:extra += $thrower
                1..240 | ForEach-Object { if (-not (Test-Path "$work\thrower-ready.txt")) { Start-Sleep -Milliseconds 250 } }
                $r = AP trace start $thrower.Id --exceptions --stacks
                if ($r.Code -eq 0 -and $r.Out -match 'tracing what fails \(\.NET exceptions\)') {
                    if ($mayTrace) { Wait-Until { (AP trace).Out -match 'EXCEPTION THROWN' } 20; Start-Sleep 1 }   # ETW delivers events up to a second or two late
                    foreach ($words in @(@('trace', 'start', '--files', '--stacks'), @('trace', 'start', '--max', '3'))) {
                        $r = AP @words
                        Check "$($words -join ' '): refused, and the running trace goes on" ($r.Code -eq 2 -and (AP trace --max 5).Code -eq 0) "$($r.Code) $($r.Out)"
                    }
                    $r = AP trace stop
                    if (-not $mayTrace) { Check 'trace --exceptions --stacks (no trace session for this account): says that none can be seen of a .NET Framework program' ($r.Code -eq 0 -and $r.Out -match "(?m)^no exceptions can be seen of powershell\.exe \($($thrower.Id)\): " -and $r.Out -notmatch '(?m)^EXCEPTION THROWN') $r.Out }
                    else { Check 'trace --exceptions --stacks: the exception and the top frames of where it was first thrown, named from the live process' ($r.Out -match "(?m)^EXCEPTION THROWN\s+\d+(\s+\d+\+?)?\s+powershell\.exe\s+\.NET throw\s+System\.IO\.FileNotFoundException: " -and $r.Out -match '(?m)^where each was first thrown' -and $r.Out -match '(?m)^\s+at System\.IO\.(__Error|FileStream|File)\.' -and $r.Out -match "pid $($thrower.Id) was paused for \d+ ms" -and $r.Out -match "(?m)^first \.NET exception seen: powershell\.exe \($($thrower.Id)\) thrown \S+ after the start") $r.Out }
                } else {
                    Check 'trace start --exceptions --stacks: refused only when .NET exceptions cannot be traced at all' ($r.Code -eq 2) "$($r.Code) $($r.Out)"
                }
                # An async method throws its exception again at each await it passes: one failure, several throws.
                $burstScript = Join-Path $work 'burst.ps1'
                @"
Add-Type -TypeDefinition 'using System; using System.Threading.Tasks; public static class ApBurst { static async Task A() { await Task.Yield(); throw new InvalidOperationException("apverify-burst"); } static async Task B() { await A(); } static async Task C() { await B(); } public static void Run() { try { C().GetAwaiter().GetResult(); } catch { } } }'
Set-Content '$work\burst-ready.txt' 'ready'
while (-not (Test-Path '$work\burst-go.txt')) { Start-Sleep -Milliseconds 100 }
1..3 | ForEach-Object { [ApBurst]::Run(); Start-Sleep -Milliseconds 800 }
Set-Content '$work\burst-done.txt' 'done'
Start-Sleep 60
"@ | Set-Content $burstScript -Encoding UTF8
                $burster = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$burstScript`"" -WindowStyle Hidden -PassThru
                $script:extra += $burster
                1..240 | ForEach-Object { if (-not (Test-Path "$work\burst-ready.txt")) { Start-Sleep -Milliseconds 250 } }
                $r = AP trace start $burster.Id --exceptions
                if (-not $mayTrace) { Write-Host '  skipped: bursts of exceptions of a .NET Framework program: Windows lets this account run no trace session.' -ForegroundColor Yellow; [void](AP trace stop) }
                elseif ($r.Code -eq 0) {
                    Set-Content "$work\burst-go.txt" 'go'
                    1..240 | ForEach-Object { if (-not (Test-Path "$work\burst-done.txt")) { Start-Sleep -Milliseconds 250 } }
                    Start-Sleep 2
                    $r = AP trace stop
                    $row = ($r.Out -split "`n" | Where-Object { $_ -match 'InvalidOperationException: apverify-burst' } | Select-Object -First 1)
                    Check 'trace: the throws of one exception passed up through async methods are counted, and the bursts they came in' ($row -match '^EXCEPTION THROWN\s+(\d+)\s+(\d+)\s+powershell\.exe' -and [int]$Matches[1] -gt [int]$Matches[2] -and [int]$Matches[2] -eq 3 -and $r.Out -match '(?m)^BURSTS: ') $r.Out
                }
                Stop-Process -Id $burster.Id -Force -ErrorAction SilentlyContinue

                $r = AP trace start $thrower.Id --files --stacks
                Check 'trace --stacks without --exceptions: refused, it is about exceptions' ($r.Code -eq 2 -and $r.Out -match '--stacks is about \.NET exceptions') "$($r.Code) $($r.Out)"
                Stop-Process -Id $thrower.Id -Force -ErrorAction SilentlyContinue

                # ------------------------------------------------------------------ freeze and limit (put back at --off and at the end)
                $victimScript = Join-Path $work 'victim.ps1'
                @"
Add-Type -AssemblyName System.Windows.Forms
Add-Type -Namespace ApVictim -Name Mem -MemberDefinition '[DllImport("kernel32.dll")] public static extern IntPtr VirtualAlloc(IntPtr address, UIntPtr size, uint type, uint protect); [DllImport("kernel32.dll")] public static extern bool VirtualFree(IntPtr address, UIntPtr size, uint type);'
`$f = New-Object System.Windows.Forms.Form; `$f.Text = 'ApVerify Victim'; `$f.Show()
while (`$true) {
    [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 50
    if (Test-Path '$work\victim-allocate.txt') {
        Remove-Item '$work\victim-allocate.txt'
        # Committed straight from Windows (MEM_COMMIT, 0x3000), in two pieces, the second far too large: Windows refuses
        # that one and the process gets a null back. As .NET arrays, .NET itself ran short under the limit now and then
        # (PowerShell needs a little more to handle the failure) and ended the process: seen on two machines.
        `$got = @(); foreach (`$size in 40MB, 760MB) { `$p = [ApVictim.Mem]::VirtualAlloc([IntPtr]::Zero, [UIntPtr]::new([uint64]`$size), 0x3000, 4); if (`$p -eq [IntPtr]::Zero) { break }; `$got += `$p }
        `$text = if (`$got.Count -eq 2) { 'allocated 2' } else { "out of memory after `$(`$got.Count)" }
        foreach (`$p in `$got) { [void][ApVictim.Mem]::VirtualFree(`$p, [UIntPtr]::Zero, 0x8000) }
        Set-Content '$work\victim-result.txt' `$text
    }
}
"@ | Set-Content $victimScript -Encoding UTF8
                $victim = Start-Minimized (Get-Command powershell.exe).Source @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $victimScript)
                $script:extra += $victim
                $up = $false; 1..240 | ForEach-Object { if (-not $up) { Start-Sleep -Milliseconds 250; $up = (AP -t local windows 'ApVerify Victim').Out -match 'ApVerify Victim' } }
                function SuspendedThreads($p) { @((Get-Process -Id $p.Id -ErrorAction SilentlyContinue).Threads | Where-Object { $_.WaitReason -eq 'Suspended' }).Count }

                $r = AP freeze $victim.Id --for 3s
                Start-Sleep -Milliseconds 500
                $all = (Get-Process -Id $victim.Id -ErrorAction SilentlyContinue).Threads.Count
                Check 'freeze --for: every thread of the process is suspended' ($r.Code -eq 0 -and (SuspendedThreads $victim) -eq $all -and $r.Out -match "froze powershell\.exe \($($victim.Id)\): all its threads are suspended.*It resumes at") "$($r.Out)  suspended $(SuspendedThreads $victim) of $all"
                $w = AP windows 'ApVerify Victim'
                Check 'windows: a frozen process''s window is marked SUSPENDED (Windows does not call it hung)' ($w.Out -match '(?m)\sSUSPENDED\b.*ApVerify Victim' -and $w.Out -match '(?m)^SUSPENDED = every thread') $w.Out
                Start-Sleep 4
                Check 'freeze --for: resumed by itself when the time is up' ((SuspendedThreads $victim) -eq 0) "suspended $(SuspendedThreads $victim)"
                $r = AP freeze $victim.Id --off
                Check 'freeze --off after it already resumed: says this session froze nothing of that name (exit 2)' ($r.Code -eq 2 -and $r.Out -match 'has not frozen') "$($r.Code) $($r.Out)"
                $svchost = Get-Process svchost -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($svchost) {
                    $r = AP freeze $svchost.Id
                    Check 'freeze: Windows'' own processes are refused, nothing changed' ($r.Code -eq 2 -and $r.Out -match 'part of Windows' -and $r.Out -match 'Nothing was changed') "$($r.Code) $($r.Out)"
                }

                $before = Get-Process -Id $victim.Id -ErrorAction SilentlyContinue
                $oldAffinity = [int64]$before.ProcessorAffinity; $oldPriority = "$($before.PriorityClass)"
                # What the process had before, in agentprobe's words (a CI runner starts its jobs below normal).
                $wasPriority = @{ Idle = 'idle'; BelowNormal = 'below normal'; Normal = 'normal'; AboveNormal = 'above normal'; High = 'high'; RealTime = 'realtime' }[$oldPriority]
                $r = AP limit $victim.Id --cores 1 --priority below --memory 200MB
                $now = Get-Process -Id $victim.Id -ErrorAction SilentlyContinue
                Check 'limit: one core and below-normal priority, as Windows reports them' ($r.Code -eq 0 -and [int64]$now.ProcessorAffinity -eq 1 -and "$($now.PriorityClass)" -eq 'BelowNormal' -and $r.Out -match "runs on CPU 0 \(1 of \d+\); priority below normal \(was $wasPriority\); may commit at most 200M") "$($r.Out)  affinity $($now.ProcessorAffinity) priority $($now.PriorityClass)"
                Remove-Item "$work\victim-result.txt" -ErrorAction SilentlyContinue
                Set-Content "$work\victim-allocate.txt" 'go'
                1..240 | ForEach-Object { if (-not (Test-Path "$work\victim-result.txt")) { Start-Sleep -Milliseconds 250 } }
                $result = Get-Content "$work\victim-result.txt" -ErrorAction SilentlyContinue
                Check 'limit --memory: allocations beyond the limit fail in the process (800 MB asked, 200 MB allowed)' ("$result" -eq 'out of memory after 1') "$result"
                $r = AP limit $victim.Id --off
                $now = Get-Process -Id $victim.Id -ErrorAction SilentlyContinue
                Check 'limit --off: affinity and priority are put back as they were' ($r.Code -eq 0 -and [int64]$now.ProcessorAffinity -eq $oldAffinity -and "$($now.PriorityClass)" -eq $oldPriority -and $r.Out -match 'no memory limit') "$($r.Out)  affinity $($now.ProcessorAffinity) priority $($now.PriorityClass)"
                Remove-Item "$work\victim-result.txt" -ErrorAction SilentlyContinue
                Set-Content "$work\victim-allocate.txt" 'go'
                1..240 | ForEach-Object { if (-not (Test-Path "$work\victim-result.txt")) { Start-Sleep -Milliseconds 250 } }
                Check 'limit --off: the memory limit is lifted (800 MB can be allocated again)' ("$(Get-Content "$work\victim-result.txt" -ErrorAction SilentlyContinue)" -eq 'allocated 2') "$(Get-Content "$work\victim-result.txt" -ErrorAction SilentlyContinue)"

                # ------------------------------------------------------------------ what comes with the next answer: log lines, a window that stopped responding
                $nguid = [Guid]::NewGuid().ToString('N').Substring(0, 12)
                $ps51 = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
                $appLog = Join-Path $work 'app.log'
                [IO.File]::WriteAllText($appLog, "INFO started`r`n")
                $r = AP -t verify follow $appLog --grep ERROR
                Check 'follow: says which file and which lines' ($r.Code -eq 0 -and $r.Out -match 'following .*app\.log' -and $r.Out.Contains('/ERROR/')) "$($r.Code) $($r.Out)"
                [IO.File]::AppendAllText($appLog, "INFO nothing`r`nERROR ap-$nguid failed`r`n")
                $r = APSplit -t verify ps $helper.Id
                Check 'follow: the next answer has the new matching line and how many lines the log gained' ($r.Code -eq 0 -and $r.Out -match '\[app\.log gained 2 lines since the last command, 1 matching /ERROR/' -and $r.Out.Contains("ERROR ap-$nguid failed") -and -not $r.Out.Contains('INFO nothing')) "$($r.Out)`nstderr: $($r.Err)"
                Check 'follow: what is added to an answer is on stdout, not stderr (Windows PowerShell 5.1 makes every stderr line an error)' ($r.Err -notmatch 'app\.log gained') "stderr: $($r.Err)"
                $r = AP -t verify ps $helper.Id
                Check 'follow: a line is told once' (-not $r.Out.Contains("ap-$nguid")) $r.Out
                $r = AP -t verify follow --off
                [IO.File]::AppendAllText($appLog, "ERROR ap-$nguid again`r`n")
                $r2 = AP -t verify ps $helper.Id
                Check 'follow --off: nothing more is added' ($r.Code -eq 0 -and $r.Out -match 'no longer following 1 log' -and -not $r2.Out.Contains("ap-$nguid")) "$($r.Out)`n$($r2.Out)"

                # A window whose thread waits for a critical section another thread holds for good. Windows decides
                # that it does not respond (IsHungAppWindow); from then on the next answer must say so, once, and why.
                Add-Type -Namespace ApVerify -Name Hung -MemberDefinition '[DllImport("user32.dll")] public static extern bool IsHungAppWindow(IntPtr window);'
                $hangScript = Join-Path $work 'hang.ps1'
                @'
Add-Type -ReferencedAssemblies System.Windows.Forms -TypeDefinition @"
using System; using System.IO; using System.Threading; using System.Windows.Forms; using System.Runtime.InteropServices;
public static class ApHang {
  [DllImport("kernel32.dll")] static extern void InitializeCriticalSection(IntPtr cs);
  [DllImport("kernel32.dll")] static extern void EnterCriticalSection(IntPtr cs);
  static readonly IntPtr store = Marshal.AllocHGlobal(64);
  public static void Run(string go) {
    var f = new Form { Text = "ApVerify Hang", Width = 300, Height = 200 };
    var t = new System.Windows.Forms.Timer { Interval = 200 };
    t.Tick += (s, e) => {
      if (!File.Exists(go)) return;
      t.Stop();
      var held = new ManualResetEvent(false);
      InitializeCriticalSection(store);
      new Thread(() => { EnterCriticalSection(store); held.Set(); Thread.Sleep(Timeout.Infinite); }) { IsBackground = true }.Start();
      held.WaitOne();
      EnterCriticalSection(store);
    };
    t.Start();
    Application.Run(f);
  }
}
"@
[ApHang]::Run('__WORK__\hang-go.txt')
'@.Replace('__WORK__', $work) | Set-Content $hangScript -Encoding UTF8
                $hang = Start-Process powershell -ArgumentList '-NoProfile', '-STA', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-File', "`"$hangScript`"" -PassThru
                $script:extra += $hang
                $hangRow = "(?m)^0x([0-9A-F]+)\s+$($hang.Id)\s.*ApVerify Hang" # its own window: another program's may be listed with it
                $hangWindow = ''; 1..120 | ForEach-Object { if ($hangWindow -notmatch $hangRow) { Start-Sleep -Milliseconds 500; $hangWindow = (AP -t verify windows 'ApVerify Hang').Out } }
                $hangHandle = [regex]::Match($hangWindow, $hangRow).Groups[1].Value
                $r = AP -t verify ps $helper.Id
                Check 'a window that responds is not called hung' ($hangHandle -and $r.Out -notmatch 'ApVerify Hang') "$hangWindow`n$($r.Out)"
                if ($hangHandle) {
                    $caught = AP -t verify hangs on $hang.Id --after 1s
                    Set-Content "$work\hang-go.txt" 'go'
                    $windowsSaysHung = $false
                    1..120 | ForEach-Object { if (-not $windowsSaysHung) { Start-Sleep -Milliseconds 500; $windowsSaysHung = [ApVerify.Hung]::IsHungAppWindow([IntPtr][Convert]::ToInt64($hangHandle, 16)) } }
                    if (-not $windowsSaysHung) {
                        Write-Host '  skipped: Windows did not call the blocked window hung within 30 seconds here.' -ForegroundColor Yellow
                    } else {
                        $r = AP -t verify ps $helper.Id
                        Check 'a window that stopped responding is told with the next answer, with what its thread waits for' ($r.Code -eq 0 -and $r.Out -match "\[powershell\.exe \(pid $($hang.Id)\) window `"ApVerify Hang`" is NOT RESPONDING\." -and $r.Out -match 'critical ?section[^\r\n]*(`hangs show 1`|stacks \d+)') $r.Out
                        $r = AP -t verify ps $helper.Id
                        Check 'it is told once, not with every answer' ($r.Out -notmatch 'ApVerify Hang') $r.Out
                    }
                    if ($windowsSaysHung) {
                        [void](AP -t verify watch start $hang.Id --interval 500ms)
                        $script:seen = ''; Wait-Until { $script:seen += (AP -t verify watch).Out + "`n"; $script:seen -match 'hung\s.*ApVerify Hang' }
                        $watchesHang = $script:seen -match 'hung\s.*ApVerify Hang'
                    }
                    # The same hang, caught by itself while nobody asked: the program's method it is stuck in, and a dump.
                    $list = ''; 1..120 | ForEach-Object { if ($list -notmatch '(?m)^\s+(no )?dump') { Start-Sleep -Milliseconds 500; $list = (AP -t verify hangs).Out } }
                    $dumpFile = [regex]::Match($list, '(?m)^\s+dump (.+\.dmp)\s*$').Groups[1].Value
                    Check 'hangs: a program that stopped responding was caught, with the method it is stuck in and a dump' ($caught.Code -eq 0 -and $list -match "(?m)^#1 .* powershell\.exe \(pid $($hang.Id)\) `"ApVerify Hang`": still not responding\." -and $dumpFile -and (Test-Path $dumpFile) -and (Get-Item $dumpFile).Length -gt 1MB) $list
                    $shown = (AP -t verify hangs show 1).Out
                    Check 'hangs show: every thread, and that the window thread was in the same place a moment later' ($shown -match 'UI thread' -and $shown -match 'RtlEnterCriticalSection' -and $shown -match '1\.5s later \(the same place: stuck there\)') $shown
                    Stop-Process -Id $hang.Id -Force -ErrorAction SilentlyContinue; Start-Sleep 2
                    if ($windowsSaysHung) {
                        Wait-Until { $script:seen += (AP -t verify watch).Out + "`n"; $script:seen -match '(?m)(gone|alive)\s.*window 0x' }
                        [void](AP -t verify watch stop)
                        Check 'watch: a hung window whose program ended is gone, it did not respond again' ($watchesHang -and $script:seen -match "gone\s+powershell\.exe\($($hang.Id)\) window 0x$([regex]::Escape($hangHandle.TrimStart('0'))) is gone after .* without responding again" -and $script:seen -notmatch 'responds again after') $script:seen
                    }
                    $off = (AP -t verify hangs off).Out
                    Check 'hangs: how the hang ended' ($off -match '(?m)^#1 .*: ended \S+ later, still hanging' -and $off -match 'no longer catching hangs') $off
                }
                Stop-Process -Id $hang.Id -Force -ErrorAction SilentlyContinue

                # ------------------------------------------------------------------ stacks: what is paused, and for how long
                # dbghelp serves one command at a time. A .NET process whose stacks are asked for meanwhile is paused when
                # its turn comes, not while it waits for that. Both commands are in the activity log.
                $log = Join-Path (Split-Path $Exe) 'agentprobe-activity.log'
                $logged = { param($text) @(Get-Content $log -Tail 60 -Encoding UTF8 -ErrorAction SilentlyContinue | Where-Object { $_.Contains($text) }).Count -gt 0 }
                $spin2 = Start-Process powershell -ArgumentList '-NoProfile', '-Command', 'while ($true) { }' -WindowStyle Hidden -PassThru; $script:extra += $spin2
                $still = Start-Process powershell -ArgumentList '-NoProfile', '-Command', 'Start-Sleep 7200' -WindowStyle Hidden -PassThru; $script:extra += $still
                Wait-Settled $still.Id
                $sampling = Start-Process $Exe -ArgumentList '-t', 'verify', 'stacks', $spin2.Id, '--sample', '15s', '--native' -WindowStyle Hidden -PassThru; $script:extra += $sampling; [void]$sampling.Handle
                Wait-Until { & $logged "stacks of powershell.exe ($($spin2.Id)) sampled for" }
                Start-Sleep 1
                $reading = Start-Process $Exe -ArgumentList '-t', 'verify', 'stacks', $still.Id -WindowStyle Hidden -PassThru; $script:extra += $reading; [void]$reading.Handle
                Wait-Until { & $logged "stacks of powershell.exe ($($still.Id)) read:" }
                $looks = 0; $pausedLooks = 0
                while ($looks -lt 15 -and -not $sampling.HasExited -and -not $reading.HasExited) {
                    $threads = @((Get-Process -Id $still.Id).Threads); $looks++
                    if (@($threads | Where-Object { "$($_.ThreadState)" -ne 'Wait' -or "$($_.WaitReason)" -ne 'Suspended' }).Count -eq 0) { $pausedLooks++ }
                    Start-Sleep -Milliseconds 200
                }
                Check 'stacks: a .NET process is not paused while the command waits for another one to finish' ($looks -ge 5 -and $pausedLooks -lt $looks / 2) "paused at $pausedLooks of $looks looks"
                [void]$reading.WaitForExit(60000); [void]$sampling.WaitForExit(60000)
                Check 'stacks and stacks --sample are in the activity log, with whose threads were stopped' ($reading.ExitCode -eq 0 -and $sampling.ExitCode -eq 0 -and (& $logged "stacks of powershell.exe ($($still.Id)) read: the process paused for a moment") -and (& $logged "stacks of powershell.exe ($($spin2.Id)) sampled for 15")) ((Get-Content $log -Tail 8 -Encoding UTF8) -join "`n")
                Stop-Process -Id $spin2.Id, $still.Id -Force -ErrorAction SilentlyContinue

                # --global on a capture that runs without it is added, or the answer says why not (agentprobe not elevated).
                [void](AP -t verify dbg start)
                $r = AP -t verify dbg start --global
                Check 'dbg start --global on a running capture: added, or said why not' ($r.Code -eq 0 -and $r.Out -match 'already running' -and $r.Out -match 'services and other sessions is recorded too|needs agentprobe elevated') $r.Out
                $r = AP -t verify dbg --pid
                Check 'dbg --pid without a number is refused before anything is read' ($r.Code -eq 2 -and $r.Out -match '--pid needs a value') "$($r.Code) $($r.Out)"
                $r = AP -t verify dbg --pid abc
                Check 'dbg --pid with something that is no number: refused, not every process shown' ($r.Code -eq 2 -and $r.Out -match "'abc' is not one") "$($r.Code) $($r.Out)"
                # What a program writes with OutputDebugString arrives, and the channel stays open to another capture of the
                # same user (DebugView, say), which asks for every right to it.
                $odsScript = Join-Path $work 'ods.ps1'
                @'
Add-Type -Namespace ApVerify -Name Ods -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern void OutputDebugStringW(string text); [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr OpenEventW(uint access, bool inherit, string name);'
$other = [ApVerify.Ods]::OpenEventW(0x1F0003, $false, 'DBWIN_BUFFER_READY') -ne [IntPtr]::Zero
while ($true) { [ApVerify.Ods]::OutputDebugStringW("apverify-ods other=$other"); Start-Sleep -Milliseconds 500 }
'@ | Set-Content $odsScript -Encoding UTF8
                $ods = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Quote $odsScript) -WindowStyle Hidden -PassThru; $script:extra += $ods
                $script:said = ''; Wait-Until { $script:said = (AP -t verify dbg --pid $ods.Id --tail 1).Out; $script:said -match 'apverify-ods' }
                Check 'dbg: what a program writes with OutputDebugString arrives, and another capture could open the channel too' ($script:said -match 'apverify-ods other=True') $script:said
                Stop-Process -Id $ods.Id -Force -ErrorAction SilentlyContinue
                [void](AP -t verify dbg stop)

                # ------------------------------------------------------------------ blackbox: the minutes before
                # A program that ran for a while ends with an access violation's code: the stretch before is kept, with
                # its start in it, and the next answer says so, once.
                $r = AP -t verify blackbox show
                Check 'blackbox show when it is not on: says so' ($r.Code -ne 0 -and $r.Out -match 'not on') $r.Out
                # Programs under a name of their own (copies of cmd.exe), given to blackbox: their events are listed without
                # those of everything else on this PC, and a crash of another program meanwhile is not taken for theirs.
                $box = Join-Path $work 'apvdoomed.exe'; Copy-Item "$env:WINDIR\System32\cmd.exe" $box
                $r = AP -t verify blackbox on apvdoomed --interval 500ms
                Wait-Until { (AP -t verify blackbox).Out -match '\d+ looks' }
                $doomed = Start-Process $box -ArgumentList '/c "ping -n 6 127.0.0.1 >nul & exit -1073741819"' -WindowStyle Hidden -PassThru; $script:extra += $doomed
                $said = ''; 1..120 | ForEach-Object { if ($said -notmatch "\[blackbox[^\n]*\($($doomed.Id)\) ended") { Start-Sleep -Milliseconds 500; $said = (AP -t verify ps $helper.Id).Out } }
                $said = ($said -split "`n" | Where-Object { $_ -match "\[blackbox.*\($($doomed.Id)\) ended" } | Select-Object -First 1)
                Check 'blackbox: a program that ended with a crash code: the next answer says that the time before was kept' ($r.Code -eq 0 -and $said -match "\[blackbox( kept what came before this|: soon after that, in the same stretch): .*apvdoomed\.exe\($($doomed.Id)\) ended with .*0xC0000005.*``blackbox show \d+``\]") $said
                $no = [regex]::Match($said, 'blackbox show (\d+)').Groups[1].Value
                $again = (AP -t verify ps $helper.Id).Out
                Check 'blackbox: that is said once' ($no -and $again -notmatch "\($($doomed.Id)\) ended with .*``blackbox show $no``") $again
                $r = AP -t verify blackbox show $no --all-events
                Check 'blackbox show --all-events: nothing is left out without saying so, and the crash is in it' ($r.Code -eq 0 -and $r.Out -match "exit  apvdoomed\.exe\($($doomed.Id)\) code .*0xC0000005" -and $r.Out -notmatch 'other programs are not listed') $r.Out
                $r = AP -t verify blackbox show $no
                Check 'blackbox show: the program''s start and its exit in order, between lines of load' ($r.Code -eq 0 -and $r.Out -match "(?s)\d\d:\d\d:\d\d\s+\d+%.*start apvdoomed\.exe\($($doomed.Id)\).*\d\d:\d\d:\d\d\s+\d+%.*exit  apvdoomed\.exe\($($doomed.Id)\) code .*0xC0000005") $r.Out
                $killed = Start-Process $box -ArgumentList '/c pause' -WindowStyle Hidden -PassThru; $script:extra += $killed
                Wait-Until { (AP -t verify blackbox).Out -match "start apvdoomed\.exe\($($killed.Id)\)" }
                Stop-Process -Id $killed.Id -Force
                Wait-Until { (AP -t verify blackbox).Out -match "exit  apvdoomed\.exe\($($killed.Id)\)" }
                $r = AP -t verify blackbox
                Check 'blackbox: a program that somebody ended (exit code -1) is no crash' ($r.Out -match "exit  apvdoomed\.exe\($($killed.Id)\)" -and $r.Out -notmatch "\($($killed.Id)\) ended with") $r.Out
                $r = AP -t verify blackbox --at (Get-Date).AddHours(-3).ToString('yyyy-MM-dd HH:mm:ss')
                Check 'blackbox --at a time before it was on: an error, not an empty answer' ($r.Code -ne 0 -and $r.Out -match 'is not in what is kept') $r.Out
                [void](AP -t verify blackbox off)

                # ------------------------------------------------------------------ push again: only what differs; changes
                $tree = Join-Path $work 'push-tree'; New-Item -ItemType Directory "$tree\sub" | Out-Null
                1..4 | ForEach-Object { Set-Content "$tree\sub\f$_.txt" "file $_" }
                Set-Content "$tree\set.json" 'one'
                $r = AP -t verify push $tree again
                Check 'push a folder: all of it, the first time' ($r.Code -eq 0 -and $r.Out -match '\(5 files, ') $r.Out
                $there = [regex]::Match($r.Out, 'pushed folder -> (.+?) \(').Groups[1].Value
                $on = AP -t verify changes on $there
                $r = AP -t verify push $tree again
                Check 'push it again unchanged: nothing is sent' ($r.Code -eq 0 -and $r.Out -match 'nothing to push: all 5 files are there already') $r.Out
                Set-Content "$tree\set.json" 'another text'; Remove-Item "$tree\sub\f1.txt"; Set-Content "$tree\sub\new.txt" 'new'
                $r = AP -t verify push $tree again
                Check 'push it again after a change: only the files that differ are sent, and one that is only there is said to stay' ($r.Code -eq 0 -and $r.Out -match '3 of 5 files are there already' -and $r.Out -match '1 other file is only in the folder there' -and $r.Out -match '\(2 files sent, ' -and (Get-Content "$there\set.json") -eq 'another text' -and (Test-Path "$there\sub\f1.txt")) $r.Out
                Remove-Item "$there\sub\f2.txt"; Rename-Item "$there\sub\f3.txt" 'f33.txt'; Set-Content "$there\passing.tmp" 'x'; Start-Sleep 1; Remove-Item "$there\passing.tmp"
                Wait-Until { (AP -t verify changes).Out -match '1 made and deleted again' } 20
                $r = AP -t verify changes
                Check 'changes: one new, one changed, one renamed, one deleted, and one that came and went is only counted' ($on.Code -eq 0 -and $r.Out -match ': 1 new, 1 changed, 1 renamed, 1 deleted; 1 made and deleted again' -and $r.Out -match '(?m)^\+ .*sub\\new\.txt\s*$' -and $r.Out -match '(?m)^~ .*set\.json\s*$' -and $r.Out -match '(?m)^> .*f33\.txt  \(was sub\\f3\.txt\)' -and $r.Out -match '(?m)^- .*f2\.txt\s*$' -and $r.Out -notmatch 'passing') $r.Out
                $r = AP -t verify changes off; $r = AP -t verify changes
                Check 'changes when it is off: says so' ($r.Code -ne 0 -and $r.Out -match 'not on') $r.Out

                # ------------------------------------------------------------------ what running, reading and following used to get wrong
                # A script of begin/process/end blocks: nothing may follow them, and its exit code still has to be right.
                $blocks = Join-Path $work 'blocks.ps1'
                "param([int]`$Code = 0)`r`nbegin { `$t = '}' }`r`nprocess { `"in process `$t`" } # end {`r`nend { 'in end'; cmd /c exit `$Code }" | Set-Content $blocks -Encoding UTF8
                $r = AP -t verify exec -f $blocks; $r2 = AP -t verify exec -f $blocks -Code 5
                Check 'exec -f: a script with begin, process and end blocks runs, and its exit code is its last step''s' ($r.Code -eq 0 -and $r.Out -match '(?m)^in process \}$' -and $r.Out -match '(?m)^in end$' -and $r2.Code -eq 5) "$($r.Code) $($r.Out)`n$($r2.Code) $($r2.Out)"
                $scripts = "@(Get-ChildItem -Filter script-*.*).Name -join ' '" # a job started earlier with `start -f` has its own there while it runs
                $had = (AP -t verify exec $scripts).Out.Trim() -split ' '
                $r = AP -t verify exec --shell bash -f $blocks
                $left = @((AP -t verify exec $scripts).Out.Trim() -split ' ' | Where-Object { $_ -and $_ -notin $had })
                Check 'exec -f with a shell that does not exist: refused, and no script file is left in the workspace' ($r.Code -eq 2 -and $r.Out -match "Unknown shell 'bash'" -and $left.Count -eq 0) "$($r.Code) $($r.Out) / $($left -join ' ')"

                # Options that did nothing are refused, and nothing is run.
                $jobsBefore = (AP -t verify jobs).Out -split "`n" | Where-Object { $_ -match '^\s*\d+\s' } | Measure-Object | ForEach-Object Count
                $refused = @(@('exec', '--name', 'x', 'Write-Output ran-anyway'), @('start', '--timeout', '5s', 'Write-Output ran-anyway'), @('start', '--measure', 'Write-Output ran-anyway'), @('start', '--replace-wait', '5s', '--exe', "$env:WINDIR\System32\whoami.exe")) | ForEach-Object { $c = $_; $x = AP -t verify @c; "$($x.Code) $($x.Out)" }
                $jobsAfter = (AP -t verify jobs).Out -split "`n" | Where-Object { $_ -match '^\s*\d+\s' } | Measure-Object | ForEach-Object Count
                Check 'exec --name, start --timeout, --measure and --replace-wait without what they belong to are refused, nothing started' (@($refused | Where-Object { $_ -match '^2 ' -and $_ -match 'Nothing was (run|started)' }).Count -eq 4 -and $jobsAfter -eq $jobsBefore) "$jobsBefore jobs, then $jobsAfter`n$($refused -join "`n")"

                # logs --grep: a pattern that is refused costs no output, and lines that do not match are counted.
                [void](AP -t verify start --name three "'one'; 'two'; 'three'; exit 3"); [void](AP -t verify wait --job three --timeout 60s)
                $r = AP -t verify logs three --grep '('
                Check 'logs --grep with a bad pattern is refused before anything is read' ($r.Code -eq 2 -and $r.Out -match 'Nothing was read') "$($r.Code) $($r.Out)"
                $r = AP -t verify logs three --grep zzz; $r2 = AP -t verify logs three --all
                Check 'logs --grep without a match says how many new lines there were; --all still has them' ($r.Out -match '0 of 3 new lines match' -and $r.Out -notmatch 'no new output' -and $r2.Out -match '(?m)^two$') "$($r.Out)`n$($r2.Out)"
                $r = AP -t verify kill three
                Check 'kill of a job that had ended says so, with its exit code' ($r.Code -eq 0 -and $r.Out -match 'had already ended \(exit 3\b' -and $r.Out -notmatch '(?m)^job \d+ killed') "$($r.Code) $($r.Out)"

                # A log that was rotated and has grown past the old place since: all of the new file is new.
                $rot = Join-Path $work 'rot.log'; [IO.File]::WriteAllText($rot, "old one`r`nold two`r`n")
                [void](AP -t verify read $rot --new)
                Remove-Item $rot; [IO.File]::WriteAllText($rot, "new one, which is longer than all of the old file was`r`nnew two`r`n")
                $r = AP -t verify read $rot --new; $r2 = AP -t verify read $rot --new
                Check 'read --new: a replaced log is read from its first line, and the answer says so' ($r.Out -match '(?m)^new one, ' -and $r.Out -match '(?m)^new two$' -and $r.Out -match 'the file was replaced' -and $r2.Out -match 'no new lines') "$($r.Out)`n$($r2.Out)"
                # A line of more than 1 MB: what follows it is reached (it was waited for to end, for ever).
                [IO.File]::AppendAllText($rot, ('x' * 1200000)); [void](AP -t verify read $rot --new)
                [IO.File]::AppendAllText($rot, "`r`nafter the long line`r`n")
                $r = AP -t verify read $rot --new
                Check 'read --new gets past a line of more than 1 MB' ($r.Out -match '(?m)^after the long line$') "$($r.Out.Length) characters"
                $activity = Get-Content (Join-Path (Split-Path $Exe) 'agentprobe-activity.log') -Tail 200 -Encoding UTF8 -ErrorAction SilentlyContinue
                Check 'read is in the activity log on the target, with the file and what was asked of it' (@($activity | Where-Object { $_.Contains("read $rot --new") }).Count -ge 1) (($activity | Select-Object -Last 8) -join "`n")

                # follow with a pattern: the files written last, how many are left out, and a replaced log.
                $many = Join-Path $work 'manylogs'; New-Item -ItemType Directory $many | Out-Null
                1..203 | ForEach-Object { $f = '{0}\d{1:000}.log' -f $many, $_; [IO.File]::WriteAllText($f, "INFO $_`r`n"); [IO.File]::SetLastWriteTime($f, (Get-Date).AddDays($_ - 300)) }
                $r = AP -t verify follow "$many\*.log" --grep ERROR
                Check 'follow <pattern>: says how many of the files are not followed' ($r.Code -eq 0 -and $r.Out -match '200 files now' -and $r.Out -match '3 more, written longer ago, are NOT followed') "$($r.Code) $($r.Out)"
                [IO.File]::AppendAllText("$many\d203.log", "ERROR newest-$nguid`r`n"); [IO.File]::AppendAllText("$many\d001.log", "ERROR oldest-$nguid`r`n")
                $locked = [IO.File]::Open("$many\d202.log", 'Open', 'ReadWrite', 'None')
                try { $locked.SetLength(0); $locked.Flush($true); $r = AP -t verify ps $helper.Id } finally { $locked.Close() }
                Check 'follow <pattern>: the newest file is followed, an old one from what is written to it now, and one that is locked hides neither' ($r.Out.Contains("newest-$nguid") -and $r.Out.Contains("oldest-$nguid") -and $r.Out -match 'd001\.log gained 1 line ') $r.Out
                Remove-Item "$many\d203.log"; [IO.File]::WriteAllText("$many\d203.log", "ERROR first line of a new file, longer than the old one was-$nguid`r`nINFO x`r`n")
                $r = AP -t verify ps $helper.Id
                Check 'follow: a log that was replaced is reported from its first line' ($r.Out -match 'd203\.log gained 2 lines .*the file was started anew' -and $r.Out.Contains("ERROR first line of a new file")) $r.Out
                [void](AP -t verify follow --off)

                # pull of a folder a program is writing in: an open log comes along, and a file nobody may open is named.
                $busy = Join-Path $work 'busy'; New-Item -ItemType Directory "$busy\empty" | Out-Null; Set-Content "$busy\plain.txt" 'plain'
                $zips = @(Get-ChildItem $env:TEMP -Filter 'agentprobe-pull-*.zip' | ForEach-Object Name)
                $writer = [IO.File]::Open("$busy\open.log", 'Create', 'Write', 'ReadWrite'); $writer.Write([byte[]](65, 66, 67), 0, 3); $writer.Flush()
                try {
                    $r = AP -t verify pull $busy "$work\busy1"
                    Check 'pull of a folder: a file a program has open for writing comes along, and so does an empty folder' ($r.Code -eq 0 -and (Get-Content "$work\busy1\open.log" -Raw) -eq 'ABC' -and (Test-Path "$work\busy1\empty") -and (Test-Path "$work\busy1\plain.txt")) "$($r.Code) $($r.Out)"
                    $alone = [IO.File]::Open("$busy\alone.dat", 'Create', 'Write', 'None')
                    try { $r = AP -t verify pull $busy "$work\busy2" } finally { $alone.Close() }
                    Check 'pull of a folder: a file that cannot be read is named and the exit code is not 0; the rest arrives' ($r.Code -eq 1 -and $r.Out -match 'NOT in the copy, 1 could not be read: alone\.dat' -and (Test-Path "$work\busy2\plain.txt") -and -not (Test-Path "$work\busy2\alone.dat")) "$($r.Code) $($r.Out)"
                }
                finally { $writer.Close() }
                $zipsLeft = @(Get-ChildItem $env:TEMP -Filter 'agentprobe-pull-*.zip' | Where-Object { $zips -notcontains $_.Name })
                Check 'pull of a folder leaves no zip in the temp folder' ($zipsLeft.Count -eq 0) (($zipsLeft | ForEach-Object Name) -join ' ')

                # changes: what was there before and is gone is a deletion, also a folder, and a file that was renamed first.
                $gone = Join-Path $work 'gone'; New-Item -ItemType Directory "$gone\folder" | Out-Null; Set-Content "$gone\a.txt" 'a'
                [void](AP -t verify changes on $gone)
                Remove-Item "$gone\folder"; Rename-Item "$gone\a.txt" 'b.txt'; Remove-Item "$gone\b.txt"
                Wait-Until { (AP -t verify changes).Out -match '2 deleted' } 20
                $r = AP -t verify changes
                Check 'changes: a deleted folder, and a file that was renamed and then deleted, are deletions, not "made and deleted again"' ($r.Out -match '2 deleted' -and $r.Out -match '(?m)^- .*\(folder\)\s+.*folder\s*$' -and $r.Out -match '(?m)^- .*b\.txt  \(was a\.txt\)' -and $r.Out -notmatch 'made and deleted again') $r.Out
                [void](AP -t verify changes off)

                # keep: the number in --restore=N, a folder that holds the copies themselves, and a value of a type .NET does not read.
                $k1 = Join-Path $work 'keep1.txt'; $k2 = Join-Path $work 'keep2.txt'; Set-Content $k1 'one'; Set-Content $k2 'two'
                [void](AP -t verify keep $k1 $k2); Set-Content $k1 'changed'; Set-Content $k2 'changed'
                $r = AP -t verify keep --restore=2
                Check 'keep --restore=2 restores the second only' ($r.Code -eq 0 -and (Get-Content $k1) -eq 'changed' -and (Get-Content $k2) -eq 'two') "$($r.Code) $($r.Out)"
                [void](AP -t verify keep --forget)
                $r = AP -t verify keep .
                Check 'keep of the session workspace is refused: the copies are kept in it' ($r.Code -eq 2 -and $r.Out -match 'where these copies are kept') "$($r.Code) $($r.Out)"
                $odd = "HKCU\Software\agentprobe-verify-odd-$nguid"; $regFile = Join-Path $work 'odd.reg'
                "Windows Registry Editor Version 5.00`r`n`r`n[HKEY_CURRENT_USER\Software\agentprobe-verify-odd-$nguid]`r`n`"list`"=hex(8):01,02,03`r`n`"none`"=hex(0):04,05`r`n" | Set-Content $regFile -Encoding Unicode
                [void](cmd /c "reg import `"$regFile`" >nul 2>&1")
                $oddWas = ((cmd /c "reg query $odd") | Sort-Object) -join "`n"
                [void](AP -t verify keep $odd); [void](cmd /c "reg delete $odd /v list /f >nul 2>&1"); [void](cmd /c "reg add $odd /v none /d other /f >nul 2>&1")
                $r = AP -t verify keep --restore
                $oddNow = ((cmd /c "reg query $odd") | Sort-Object) -join "`n"
                Check 'keep: a registry value of a type .NET does not read is put back as it was' ($r.Code -eq 0 -and $oddWas -match 'REG_RESOURCE_LIST\s+010203' -and $oddWas -match 'REG_NONE\s+0405' -and $oddNow -eq $oddWas) "$($r.Code) $($r.Out)`nwas $oddWas`nnow $oddNow"
                [void](AP -t verify keep --forget); [void](cmd /c "reg delete $odd /f >nul 2>&1")   # forgotten first: `end` would make the key again

                # ------------------------------------------------------------------ elevate (the box itself needs a person at the PC)
                $r = AP -t verify elevate --timeout 0s
                if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
                    Check 'elevate with administrator rights: says that it has them, asks nobody' ($r.Code -eq 0 -and $r.Out -match 'has administrator rights on the target already') $r.Out
                } else { Check 'elevate: a time that makes no sense, or an account that cannot: an error, nobody is asked' ($r.Code -eq 2 -and $r.Out -match '--timeout is from|is not an administrator') "$($r.Code) $($r.Out)" }

                # ------------------------------------------------------------------ run --on: the same steps on several PCs
                # One PC under its two names stands for two: what a process says of itself differs, the rest is the same.
                $several = Join-Path $work 'several.txt'
                Set-Content $several @("exec 'Start-Sleep 2'", "show exec 'Write-Output same'", "show exec 'Write-Output `$PID'") -Encoding UTF8
                $r = AP run $several --on "verify,$env:COMPUTERNAME"
                Check 'run --on: a line for each PC, the answers that are the same once, the others side by side' ($r.Code -eq 0 -and $r.Out -match '(?m)^verify\s+ok\s' -and $r.Out -match "(?m)^$env:COMPUTERNAME\s+ok\s" -and $r.Out -match 'the same on 2 PCs\]\s+same' -and $r.Out -match 'DIFFERENT:' -and $r.Out -match 'ok on all 2 PCs') $r.Out
                $r = AP run $several --on 'verify,no-such-pc' --no-evidence
                Check 'run --on: a PC that is not there fails, the other one''s result stands' ($r.Code -ne 0 -and $r.Out -match '(?m)^verify\s+ok\s' -and $r.Out -match '(?m)^no-such-pc\s+FAILED' -and $r.Out -match '1 of 2 PCs passed') "$($r.Code) $($r.Out)"

                # ------------------------------------------------------------------ fill: a full disk, and limit --upload
                $r = AP -t verify fill $env:SystemDrive --leave 1MB --for 1m
                Check 'fill: the drive Windows runs from is not filled to the brim' ($r.Code -ne 0 -and $r.Out -match 'Nothing was changed') $r.Out
                if ($isElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
                    # A small disk of its own: filled for real, and a program that writes to it meets the full disk.
                    $mount = Join-Path $work 'small'; New-Item -ItemType Directory $mount | Out-Null
                    @("create vdisk file=`"$work\small.vhdx`" maximum=200", "select vdisk file=`"$work\small.vhdx`"", 'attach vdisk', 'create partition primary', 'format fs=ntfs quick label=apv', 'assign') | Set-Content "$work\vd.txt" -Encoding ASCII
                    $dp = (diskpart /s "$work\vd.txt" | Out-String)
                    $vol = Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.FileSystemLabel -eq 'apv' -and $_.DriveLetter } | Select-Object -First 1
                    if (-not $vol) { Write-Host "  skipped: no small disk could be made here. $dp" -ForegroundColor Yellow }
                    else {
                        $drive = "$($vol.DriveLetter):"
                        $r = AP -t verify fill $drive --leave 5MB
                        $free = (New-Object IO.DriveInfo $drive).AvailableFreeSpace / 1MB
                        $why = ''; try { [IO.File]::WriteAllBytes("$drive\big.bin", (New-Object byte[] (20MB))) } catch { $why = '0x{0:X8}' -f $_.Exception.InnerException.HResult }
                        Check 'fill: what was to stay free is free, and writing more than that meets a full disk' ($r.Code -eq 0 -and $free -gt 3 -and $free -lt 7 -and $why -eq '0x80070070') "free $free MB, error $why / $($r.Out)"
                        Remove-Item "$drive\big.bin" -ErrorAction SilentlyContinue
                        $r = AP -t verify fill --off
                        Check 'fill --off: the space is back and no file is left' ($r.Code -eq 0 -and (New-Object IO.DriveInfo $drive).AvailableFreeSpace -gt 100MB -and -not (Get-ChildItem "$drive\" -Filter 'agentprobe-fill*')) $r.Out
                    }
                    "select vdisk file=`"$work\small.vhdx`"`r`ndetach vdisk" | Set-Content "$work\vd2.txt" -Encoding ASCII; [void](diskpart /s "$work\vd2.txt")
                }
                if (-not $SkipInput) {
                    # A program that sends to the gateway as fast as it can, slowed before it opens its socket. The network card's own counter tells.
                    $gateway = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1)
                    $sender = Join-Path $work 'sender.ps1'
                    @'
param($to, $work)
Set-Content "$work\sender-ready.txt" 1; while (-not (Test-Path "$work\sender-go.txt")) { Start-Sleep -Milliseconds 50 }
$b = New-Object byte[] 1400; $u = New-Object Net.Sockets.UdpClient; $u.Connect($to, 9); $w = [Diagnostics.Stopwatch]::StartNew()
while ($w.Elapsed.TotalSeconds -lt 12) { for ($i = 0; $i -lt 10; $i++) { try { [void]$u.Send($b, $b.Length) } catch { } }; [Threading.Thread]::Sleep(1) }
'@ | Set-Content $sender -Encoding UTF8
                    if ($gateway -and $gateway.NextHop -ne '0.0.0.0') {
                        $sp = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$sender`"", $gateway.NextHop, "`"$work`"" -WindowStyle Hidden -PassThru; $script:extra += $sp
                        1..600 | ForEach-Object { if (-not (Test-Path "$work\sender-ready.txt")) { Start-Sleep -Milliseconds 100 } }
                        $rate = { $n = Get-NetAdapterStatistics -Name (Get-NetAdapter -InterfaceIndex $gateway.ifIndex).Name; $a = $n.SentBytes; $w = [Diagnostics.Stopwatch]::StartNew(); Start-Sleep 2; ((Get-NetAdapterStatistics -Name $n.Name).SentBytes - $a) / 1MB / $w.Elapsed.TotalSeconds }
                        $r = AP -t verify limit $sp.Id --upload 300KB
                        Set-Content "$work\sender-go.txt" 1; Start-Sleep 1
                        $slow = & $rate; $r2 = AP -t verify limit $sp.Id --off; $fast = & $rate
                        if ($fast -lt 1.5) { Write-Host "  skipped: the sender gets only $([Math]::Round($fast, 2)) MB/s out here without a limit." -ForegroundColor Yellow }
                        else { Check 'limit --upload: a program sends no more than that, and as before when it is lifted' ($r.Code -eq 0 -and $r2.Code -eq 0 -and $slow -lt 0.8 -and $slow -lt $fast / 2) "limited $slow MB/s, then $fast MB/s / $($r.Out) $($r2.Out)" }
                        Stop-Process -Id $sp.Id -Force -ErrorAction SilentlyContinue
                    }
                }

                # ------------------------------------------------------------------ learn: what somebody does, as steps
                # A form is filled in with mouse and keyboard; the steps that come back do the same to a fresh one. What
                # went into the password field must not be in them.
                if (-not $SkipInput) {
                    $learnForm = Join-Path $work 'learn-form.ps1'
                    @'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$f = New-Object Windows.Forms.Form; $f.Text = 'Learn Test'; $f.Width = 420; $f.Height = 360; $f.StartPosition = 'Manual'; $f.Left = 200; $f.Top = 200; $f.TopMost = $true
$t = New-Object Windows.Forms.TextBox; $t.Name = 'customer'; $t.Left = 20; $t.Top = 20; $t.Width = 200
$p = New-Object Windows.Forms.TextBox; $p.Name = 'secret'; $p.Left = 20; $p.Top = 60; $p.Width = 200; $p.UseSystemPasswordChar = $true
$b = New-Object Windows.Forms.Button; $b.Name = 'save'; $b.Text = 'Save it'; $b.Left = 20; $b.Top = 100
$l = New-Object Windows.Forms.ListBox; $l.Name = 'list'; $l.Left = 20; $l.Top = 140; $l.Height = 90; [void]$l.Items.AddRange(@('one','two','three'))
$s = New-Object Windows.Forms.Label; $s.Name = 'status'; $s.Text = 'nothing'; $s.Left = 20; $s.Top = 250; $s.Width = 350
$b.Add_Click({ $s.Text = "saved $($t.Text) / $($l.SelectedItem)" })
$f.Controls.AddRange(@($t, $p, $b, $l, $s)); [void]$f.ShowDialog()
'@ | Set-Content $learnForm -Encoding UTF8
                    $newForm = { $p = Start-Process powershell -ArgumentList '-NoProfile', '-STA', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-File', "`"$learnForm`"" -PassThru; [void](AP -t local wait --window 'Learn Test' --timeout 60s); Start-Sleep 1; $p }
                    $click = { param($name) $o = (AP -t local ui get $name --window 'Learn Test').Out; if ($o -match '@(\d+),(\d+)') { [void](AP -t local click $Matches[1] $Matches[2] --screen) }; Start-Sleep 1 }
                    $lf = & $newForm; $script:extra += $lf
                    $on = AP -t verify learn on $lf.Id
                    & $click '#customer'; [void](AP -t local type 'Kim Co'); Start-Sleep 1
                    & $click '#secret'; [void](AP -t local type 'topsecret'); Start-Sleep 1
                    & $click 'two'; & $click '#save'
                    $first = (AP -t local ui get '#status' --window 'Learn Test').Out
                    $learned = AP -t verify learn off
                    Stop-Process -Id $lf.Id -Force; Start-Sleep 1
                    Check 'learn: the clicks by name, the text of a field, and not the password' ($on.Code -eq 0 -and $learned.Out -match '(?m)^ui set "#customer" "Kim Co" --window "Learn Test"' -and $learned.Out -match '(?m)^ui click two ' -and $learned.Out -match '(?m)^ui click "#save" ' -and $learned.Out -notmatch 'topsecret' -and $learned.Out -match '# a password field') $learned.Out
                    Set-Content "$work\learned.txt" $learned.Out -Encoding UTF8
                    $lf = & $newForm; $script:extra += $lf
                    $r = AP -t verify run "$work\learned.txt"
                    $again = (AP -t local ui get '#status' --window 'Learn Test').Out
                    Check 'learn: run with those steps does the same again' ($r.Code -eq 0 -and $first -match '"saved Kim Co / two"' -and $again -match '"saved Kim Co / two"') "first: $first / again: $again / $($r.Out)"
                    Stop-Process -Id $lf.Id -Force -ErrorAction SilentlyContinue

                    # Enter right after the last letter (the text was up to 0.2 s old then), a text that looks like an option,
                    # and a right-click and a double-click on something without a name.
                    $lf = & $newForm; $script:extra += $lf
                    $on = AP -t verify learn on $lf.Id
                    & $click '#customer'; [void](AP -t local type --no-watch '--' '-report'); [void](AP -t local key enter --no-watch); Start-Sleep 1
                    $at = (AP -t local ui get '#save' --window 'Learn Test').Out
                    $bare = if ($at -match '@(\d+),(\d+)') { @(([int]$Matches[1] + 150), [int]$Matches[2]) } else { @(0, 0) }
                    [void](AP -t local click $bare[0] $bare[1] --screen --button right --no-watch); Start-Sleep 1
                    [void](AP -t local click $bare[0] $bare[1] --screen --double --no-watch); Start-Sleep 1
                    $learned = AP -t verify learn off
                    Stop-Process -Id $lf.Id -Force; Start-Sleep 1
                    # On a machine that stood still just then the text may be older, and a # line above the step says so.
                    $whole = $learned.Out -match '(?m)^ui set --window "Learn Test" -- "#customer" "-report"\s*$'
                    Check 'learn: the text as it was when Enter was pressed, written so that it is not read as an option' ($on.Code -eq 0 -and ($whole -or $learned.Out -match 'may lack the last letters typed') -and $learned.Out -match '(?m)^key enter\s*$') $learned.Out
                    Check 'learn: a right-click and a double-click on something without a name, by place' ($learned.Out -match "(?m)^click $($bare[0]) $($bare[1]) --screen --button right\s*$" -and $learned.Out -match "(?m)^click $($bare[0]) $($bare[1]) --screen --double\s*$") $learned.Out
                    Set-Content "$work\learned2.txt" $learned.Out -Encoding UTF8
                    $lf = & $newForm; $script:extra += $lf
                    $r = AP -t verify run "$work\learned2.txt"
                    $again = (AP -t local ui get '#customer' --window 'Learn Test').Out
                    Check 'learn: run takes those steps too, and the text is in the field' ($r.Code -eq 0 -and ($again -match '=-report @' -or -not $whole)) "$again / $($r.Code) $($r.Out)"
                    Stop-Process -Id $lf.Id -Force -ErrorAction SilentlyContinue
                }
                $r = AP -t verify learn
                Check 'learn when it is off: says so' ($r.Code -ne 0 -and $r.Out -match 'not on') $r.Out

                # ------------------------------------------------------------------ bundle
                $blogs = Join-Path $work 'blogs'; New-Item -ItemType Directory $blogs | Out-Null
                Set-Content "$blogs\new.log" 'written now'; Set-Content "$blogs\old.log" 'written long ago'; (Get-Item "$blogs\old.log").LastWriteTime = (Get-Date).AddDays(-3)
                $r = AP -t verify bundle $helper.Id --logs $blogs --since 1h --no-screens -o "$work\bundle.zip"
                $un = Join-Path $work 'bundle'; if (Test-Path "$work\bundle.zip") { Expand-Archive "$work\bundle.zip" $un }
                $empty = @(Get-ChildItem $un -Recurse -File -ErrorAction SilentlyContinue | Where-Object Length -lt 5)
                Check 'bundle: one zip with the facts about the PC and the program, the log of that time and not the old one, and an index' ($r.Code -eq 0 -and $empty.Count -eq 0 -and (Test-Path "$un\triage.txt") -and (Test-Path "$un\events.txt") -and (Get-Content "$un\program.txt" -Raw) -match "pid $($helper.Id)" -and (Get-Content "$un\logs\new.log") -eq 'written now' -and -not (Test-Path "$un\logs\old.log") -and (Get-Content "$un\index.txt" -Raw) -match 'new\.log') "$($r.Out) / empty: $($empty.Name)"
                $r = AP -t verify bundle --logs "$work\no-such-folder"
                Check 'bundle with a log folder that is not there: an error, nothing collected' ($r.Code -ne 0 -and $r.Out -match 'does not exist' -and $r.Out -match 'Nothing was collected') $r.Out

                # ------------------------------------------------------------------ display set
                # Another resolution for a moment (not on a PC somebody is using); a program started then sees it, and the old one after.
                $r = AP -t verify display set --resolution 1234x567
                Check 'display set to a resolution the display does not have: refused, with the nearest ones' ($r.Code -ne 0 -and $r.Out -match '1234x567' -and $r.Out -match '\d+x\d+, ' -and $r.Out -match 'Nothing was changed') $r.Out
                $r = AP -t verify display reset
                Check 'display reset with nothing changed: an error' ($r.Code -ne 0 -and $r.Out -match 'changed no display') $r.Out
                if (-not $SkipInput) {
                    $seen = { (powershell -NoProfile -Command 'Add-Type -AssemblyName System.Windows.Forms; $b = [Windows.Forms.Screen]::PrimaryScreen.Bounds; "$($b.Width)x$($b.Height)"' | Out-String).Trim() }
                    $was = & $seen
                    $modes = AP -t verify display modes
                    $other = [regex]::Matches(($modes.Out -split "`n" | Select-Object -First 1), '\d{3,5}x\d{3,5}') | ForEach-Object Value | Where-Object { $_ -ne $was -and [int]($_ -split 'x')[0] -ge 800 } | Select-Object -First 1
                    if (-not $other) { Write-Host "  skipped: the display offers one resolution only ($($modes.Out))." -ForegroundColor Yellow }
                    else {
                        $r = AP -t verify display set --resolution $other --for 8s
                        $now = & $seen
                        Check 'display set --resolution: a program started now sees the new resolution' ($r.Code -eq 0 -and $now -eq $other) "was $was, asked $other, seen $now / $($r.Out)"
                        Wait-Until { (& $seen) -eq $was } 40
                        $now = & $seen
                        Check 'display set --for: the display is put back by itself' ($now -eq $was) "was $was, seen $now"
                        $r = AP -t verify display set --resolution $other; $r2 = AP -t verify display reset
                        $now = & $seen
                        Check 'display reset: as it was' ($r.Code -eq 0 -and $r2.Code -eq 0 -and $now -eq $was) "was $was, seen $now / $($r.Out) $($r2.Out)"
                    }
                    # The scale: what `display` then reads is the DPI Windows gives the monitor, not what was asked for.
                    $scaleNow = { [int]([regex]::Match((AP -t local display).Out, '(?m)^display 1 .*scale (\d+)%').Groups[1].Value) }
                    $scaleWas = & $scaleNow
                    $offered = [regex]::Match($modes.Out, 'scale ([\d, ]+) \(now').Groups[1].Value -split ', ' | Where-Object { $_ } | ForEach-Object { [int]$_ }
                    $otherScale = $offered | Where-Object { $_ -ne $scaleWas } | Select-Object -First 1
                    if (-not $otherScale) { Write-Host "  skipped: the display offers one scale only ($($modes.Out))." -ForegroundColor Yellow }
                    else {
                        $r = AP -t verify display set --scale $otherScale --for 8s
                        $scaleThen = & $scaleNow
                        Check 'display set --scale: the display has the new scale' ($r.Code -eq 0 -and $scaleThen -eq $otherScale) "was $scaleWas, asked $otherScale, read $scaleThen / $($r.Out)"
                        Wait-Until { (& $scaleNow) -eq $scaleWas } 40
                        $scaleThen = & $scaleNow
                        Check 'display set --scale --for: put back by itself' ($scaleThen -eq $scaleWas) "was $scaleWas, read $scaleThen"
                    }
                }

                # ------------------------------------------------------------------ devices off / on
                # A device nobody needs (a software synthesizer, a dial-up protocol) is switched off and comes back by itself; Windows' own list says both.
                $isElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
                $spare = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -match '^(SWD\\MMDEVAPI\\MICROSOFTGSWAVETABLESYNTH|SWD\\MSRRAS\\MS_(PPTP|PPPOE)MINIPORT)$' -and $_.Status -eq 'OK' } | Select-Object -First 1
                if (-not $isElevated) {
                    $r = AP -t verify devices off 'PPTP'
                    Check 'devices off without administrator rights: refused, and says what it needs' ($r.Code -ne 0 -and $r.Out -match 'needs administrator rights' -and $r.Out -match 'Nothing was changed') $r.Out
                } elseif (-not $spare) { Write-Host '  skipped: no device here that can be switched off without harm.' -ForegroundColor Yellow }
                else {
                    $r = AP -t verify devices off $spare.InstanceId --for 6s
                    $then = (Get-PnpDevice -InstanceId $spare.InstanceId).Problem
                    Check 'devices off: Windows has the device as disabled' ($r.Code -eq 0 -and $r.Out -match '(?m)^off: .*On again by itself at ' -and "$then" -match 'DISABLED|^22$') "$then / $($r.Out)"
                    Wait-Until { (Get-PnpDevice -InstanceId $spare.InstanceId).Status -eq 'OK' } 40
                    $after = (Get-PnpDevice -InstanceId $spare.InstanceId).Status
                    $r = AP -t verify ps $helper.Id
                    Check 'devices off --for: on again by itself, and the next answer says so' ("$after" -eq 'OK' -and $r.Out -match '\[device ".*" is on again since ') "$after / $($r.Out)"
                    $r = AP -t verify devices off $spare.InstanceId; $r2 = AP -t verify devices on $spare.InstanceId
                    $after = (Get-PnpDevice -InstanceId $spare.InstanceId).Status
                    Check 'devices on: back at once' ($r.Code -eq 0 -and $r2.Code -eq 0 -and $r2.Out -match '(?m)^on again: ' -and "$after" -eq 'OK') "$after / $($r.Out) $($r2.Out)"
                    $r = AP -t verify devices on $spare.InstanceId
                    Check 'devices on for a device this session did not switch off: refused' ($r.Code -ne 0 -and $r.Out -match 'was not switched off by this session') $r.Out
                    $systemDisk = Get-PnpDevice -PresentOnly -Class DiskDrive -ErrorAction SilentlyContinue | Select-Object -First 1
                    if ($systemDisk) {
                        $r = AP -t verify devices off $systemDisk.InstanceId --for 2s
                        Check 'devices off for a built-in disk: refused' ($r.Code -ne 0 -and $r.Out -match 'cannot be disabled|built-in disk') $r.Out
                        $bus = Get-PnpDevice -PresentOnly -Class System | Where-Object InstanceId -match '^ROOT\\(UMBUS|COMPOSITEBUS)' | Select-Object -First 1
                        $r = AP -t verify devices off $bus.InstanceId --for 2s
                        Check 'devices off for a part of the PC itself: refused' ($r.Code -ne 0 -and $r.Out -match 'cannot be disabled|a part of the PC itself') $r.Out
                    }
                }

                # ------------------------------------------------------------------ .NET exceptions without administrator rights
                # A .NET Core program throws a known number of exceptions and catches them all; its own diagnostics port
                # tells of them (--ports, which is also what a target without administrator rights uses).
                if (Get-Command dotnet -ErrorAction SilentlyContinue) {
                    $td = Join-Path $work 'thrower'; New-Item -ItemType Directory $td | Out-Null
                    $tfm = "net$((dotnet --version) -replace '^(\d+)\..*$', '$1').0"
                    Set-Content "$td\ApThrower.csproj" "<Project Sdk=`"Microsoft.NET.Sdk`"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>$tfm</TargetFramework></PropertyGroup></Project>"
                    Set-Content "$td\Program.cs" 'using System; using System.IO; using System.Threading; if (args.Length > 1) while (true) { Shop.Heavy(); Shop.Light(); Shop.Keep(); Thread.Sleep(5); } while (!File.Exists(args[0])) Thread.Sleep(100); for (var i = 0; i < 7; i++) { try { Shop.Place("A-17"); } catch (InvalidOperationException) { } Thread.Sleep(250); } Thread.Sleep(90000); static class Shop { static double X; static readonly System.Collections.Generic.List<Order> Kept = new(); [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)] public static void Heavy() { for (var i = 0; i < 3000000; i++) X += Math.Sqrt(i); } [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)] public static void Light() { for (var i = 0; i < 1000000; i++) X += Math.Sqrt(i); } public static void Keep() => Kept.Add(new Order()); [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)] public static void Place(string id) => throw new InvalidOperationException($"the order {id} has no customer"); } class Order { public byte[] Data = new byte[2000]; }'
                    $built = (& dotnet build $td -c Release --disable-build-servers -o "$td\out" 2>&1 | Out-String)
                    if (-not (Test-Path "$td\out\ApThrower.exe")) { Check 'a .NET program that throws could be built' $false $built }
                    else {
                        $thrower = Start-Process "$td\out\ApThrower.exe" -ArgumentList "`"$work\throw-go.txt`"" -WindowStyle Hidden -PassThru; $script:extra += $thrower
                        Wait-Until { [IO.Directory]::GetFiles('\\.\pipe\') -match "dotnet-diagnostic-$($thrower.Id)\b" }
                        $r = AP -t verify trace start ApThrower --exceptions --stacks --ports
                        Check 'trace --exceptions --ports: says that they come from the processes'' own ports' ($r.Code -eq 0 -and $r.Out -match 'diagnostics port of each process' -and $r.Out -notmatch 'none from') $r.Out
                        Set-Content "$work\throw-go.txt" 1
                        Wait-Until { (AP -t verify trace).Out -match 'EXCEPTION THROWN x[7-9]' } 30
                        $r = AP -t verify trace stop
                        Check 'trace --exceptions --ports: every throw is counted, with its message and the method that threw' ($r.Out -match '(?m)^EXCEPTION THROWN\s+7\s+(7\s+)?ApThrower\.exe\s.*System\.InvalidOperationException: the order A-17 has no customer' -and $r.Out -notmatch 'no exceptions can be seen|INCOMPLETE' -and $r.Out -match '(?m)^\s+at Shop\.Place\(System\.String\)') $r.Out
                        Stop-Process -Id $thrower.Id -Force -ErrorAction SilentlyContinue

                        # The same program, burning: three parts of its time in Heavy, one in Light, and it keeps one more Order each round.
                        $burner = Start-Process "$td\out\ApThrower.exe" -ArgumentList 'x burn' -WindowStyle Hidden -PassThru; $script:extra += $burner
                        Wait-Until { (Get-Process -Id $burner.Id).TotalProcessorTime.TotalSeconds -gt 1 }
                        $r = AP -t verify stacks $burner.Id --sample 4s
                        $cpuShare = @{}; foreach ($m in [regex]::Matches($r.Out, '(?m)^\s*([\d.]+)%\s+[\d.]+%\s+Shop\.(Heavy|Light)\(\)')) { $cpuShare[$m.Groups[2].Value] = [double]$m.Groups[1].Value }
                        Check 'stacks --sample: a method that does three times the work of another has about three times its share' ($r.Code -eq 0 -and $cpuShare.Heavy -gt 60 -and $cpuShare.Heavy -lt 85 -and $cpuShare.Light -gt 12 -and $cpuShare.Light -lt 37) $r.Out
                        $r = AP -t verify stacks $burner.Id --sample 3s --native
                        Check 'stacks --sample --native: a thread that waits again is not counted for its wait' ($r.Code -eq 0 -and $r.Out -notmatch '(?m)^\s*[\d.]+%\s+[\d.]+%\s+ntdll!Nt(DelayExecution|Wait)') $r.Out
                        $r = AP -t verify heap $burner.Id --save verify; Start-Sleep 3
                        $r2 = AP -t verify heap $burner.Id --diff verify
                        $grew = [regex]::Match($r2.Out, '(?m)^\s*\+([\d,]+)\s+[\d,]+\s+\S+\s+Order\s*$')
                        Check 'heap --save / --diff: names the type that grew' ($r.Code -eq 0 -and $r2.Code -eq 0 -and $grew.Success -and [int]($grew.Groups[1].Value -replace ',') -gt 5) "$($r.Out) $($r2.Out)"
                        $r = AP -t verify heap $burner.Id --diff nosuch
                        Check 'heap --diff with a name nothing was saved as: says so' ($r.Code -ne 0 -and $r.Out -match "nothing was saved as 'nosuch'") $r.Out
                        Stop-Process -Id $burner.Id -Force -ErrorAction SilentlyContinue
                    }
                } else { Write-Host '  skipped: no dotnet SDK here to build a program that throws' -ForegroundColor Yellow }

                # ------------------------------------------------------------------ hold: a file nothing else can open (checked by opening it)
                $canOpen = { param([string]$path, [string]$access) try { $s = [IO.File]::Open($path, 'Open', $access, 'ReadWrite'); $s.Close(); $true } catch { $false } }
                $heldFile = Join-Path $work 'held.txt'; Set-Content $heldFile 'x'
                $r = AP -t verify hold $heldFile --for 5m
                Check 'hold: Windows refuses to open the file, for reading too' ($r.Code -eq 0 -and $r.Out -match '^holding ' -and -not (& $canOpen $heldFile 'Read')) "$($r.Code) $($r.Out)"
                $r = AP -t verify hold --off $heldFile
                Check 'hold --off: the file opens again' ($r.Code -eq 0 -and $r.Out -match 'released' -and (& $canOpen $heldFile 'ReadWrite')) "$($r.Code) $($r.Out)"
                $r = AP -t verify hold $heldFile --allow-read --for 5m
                Check 'hold --allow-read: it can be read and not written' ($r.Code -eq 0 -and (& $canOpen $heldFile 'Read') -and -not (& $canOpen $heldFile 'Write')) "$($r.Code) $($r.Out)"   # left held: `end` must release it
                $r = AP -t verify hold "$env:WINDIR\System32\kernel32.dll"
                Check 'hold: a file of Windows is refused' ($r.Code -ne 0 -and $r.Out -notmatch '^holding ') "$($r.Code) $($r.Out)"

                # ------------------------------------------------------------------ clip: the clipboard of the target (it is this PC's: only where nobody works)
                $clipBefore = $null
                if (-not $SkipInput) {
                    # The text on it is put back when the suite ends. Anything else on it (a picture, files) could not be: it stays.
                    Add-Type -Namespace ApVerify -Name Clip -MemberDefinition '[DllImport("user32.dll")] public static extern int CountClipboardFormats();'
                    $clipText = try { Get-Clipboard -Raw } catch { $null }
                    try { if (-not $clipText -and [ApVerify.Clip]::CountClipboardFormats() -gt 0 -and -not $env:CI) { throw 'not text' }; $script:clipTaken = @{ Text = $clipText }; Set-Clipboard "before-$nguid"; if ("$(Get-Clipboard -Raw)".Trim() -eq "before-$nguid") { $clipBefore = "before-$nguid" } } catch { }
                    if (-not $clipBefore) {
                        Write-Host '  skipped: this session has no clipboard PowerShell can use, or there is something on it that is no text and could not be put back.' -ForegroundColor Yellow
                    } else {
                        $r = AP -t verify clip
                        Check 'clip: the text on the clipboard, with its length' ($r.Code -eq 0 -and $r.Out -match "clipboard: $($clipBefore.Length) characters of text" -and $r.Out.Contains($clipBefore)) "$($r.Code) $($r.Out)"
                        $r = AP -t verify clip set "ap-clip-$nguid"
                        Check 'clip set: Windows has that text on the clipboard' ($r.Code -eq 0 -and "$(Get-Clipboard -Raw)".Trim() -eq "ap-clip-$nguid") "$($r.Code) $($r.Out) / $(Get-Clipboard -Raw)"
                        # Emptied and set again: what `end` puts back is still the text from before (it was forgotten at the second one).
                        $r1 = AP -t verify clip clear; $r = AP -t verify clip set "ap-clip2-$nguid"
                        Check 'clip clear, then clip set: the text that was there first is still what will be put back' ($r1.Code -eq 0 -and $r.Code -eq 0 -and $r.Out -match "the $($clipBefore.Length) characters that were there are put back") "$($r1.Out) / $($r.Out)"   # left there: `end` must put the earlier text back
                    }
                }

                # ------------------------------------------------------------------ start --measure
                $measureScript = Join-Path $work 'measure.ps1'
                @'
Add-Type -AssemblyName System.Windows.Forms
Start-Sleep -Milliseconds 700
$f = New-Object System.Windows.Forms.Form; $f.Text = 'ApVerify Measure'
$f.Add_Shown({ $e = [DateTime]::Now.AddMilliseconds(900); while ([DateTime]::Now -lt $e) { } })
[Windows.Forms.Application]::Run($f)
'@ | Set-Content $measureScript -Encoding UTF8
                $r = AP -t verify start --measure --name measure --exe $ps51 -NoProfile -ExecutionPolicy Bypass -File $measureScript
                $m = [regex]::Match($r.Out, 'measured from the creation of the process: first window (\d+(?:\.\d+)?)s \("ApVerify Measure"\).*CPU settled (\d+(?:\.\d+)?)s')
                Check 'start --measure: the first window not before the program made it, the CPU settled not before its work was done' ($r.Code -eq 0 -and $m.Success -and [double]$m.Groups[1].Value -ge 0.7 -and [double]$m.Groups[2].Value -ge 1.5 -and [double]$m.Groups[2].Value -ge [double]$m.Groups[1].Value) "$($r.Code) $($r.Out)"
                [void](AP -t verify kill measure)

                # ------------------------------------------------------------------ expect --looks-like: the picture against a baseline
                # A window without a frame (a title bar is drawn differently when the window is not in front), whose
                # look changes when a file appears.
                $looksScript = Join-Path $work 'looks.ps1'
                @'
Add-Type -AssemblyName System.Windows.Forms
$f = New-Object System.Windows.Forms.Form; $f.Text = 'ApVerify Looks'; $f.FormBorderStyle = 'None'; $f.Width = 320; $f.Height = 220; $f.BackColor = 'White'
$script:l = New-Object System.Windows.Forms.Label; $l.Text = 'Ready'; $l.Left = 20; $l.Top = 20; $l.Width = 280; $l.Height = 60; $f.Controls.Add($l)
$script:t = New-Object System.Windows.Forms.Timer; $t.Interval = 200
$t.Add_Tick({ if (Test-Path '__WORK__\looks-go.txt') { $script:t.Stop(); $script:l.Text = 'Changed!'; $script:l.BackColor = 'Red' } }); $t.Start()
[Windows.Forms.Application]::Run($f)
'@.Replace('__WORK__', $work) | Set-Content $looksScript -Encoding UTF8
                $looks = Start-Process powershell -ArgumentList '-NoProfile', '-STA', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-File', "`"$looksScript`"" -PassThru
                $script:extra += $looks
                [void](AP -t verify wait --window 'ApVerify Looks' --timeout 30s); Start-Sleep 1
                $baseline = Join-Path $work 'looks-base.png'
                $r = AP -t verify expect --looks-like $baseline --window 'ApVerify Looks'
                Check 'expect --looks-like without a baseline: an error (exit 2), not "differs"' ($r.Code -eq 2 -and $r.Out -match 'does not exist on this PC' -and -not (Test-Path $baseline)) "$($r.Code) $($r.Out)"
                $r = AP -t verify expect --looks-like $baseline --window 'ApVerify Looks' --update
                Check 'expect --looks-like --update writes the baseline' ($r.Code -eq 0 -and $r.Out -match 'baseline written: .*\(\d+x\d+\)' -and (Test-Path $baseline)) "$($r.Code) $($r.Out)"
                $r = AP -t verify expect --looks-like $baseline --window 'ApVerify Looks'
                Check 'expect --looks-like: the unchanged window looks like its baseline (exit 0)' ($r.Code -eq 0 -and $r.Out -match 'looks like looks-base\.png: \d+x\d+ pixels, none differ') "$($r.Code) $($r.Out)"
                Set-Content "$work\looks-go.txt" 'go'; Start-Sleep -Milliseconds 1500
                $r = AP -t verify expect --looks-like $baseline --window 'ApVerify Looks'
                # The label that turned red is 280x60 of 320x220 pixels: 23.9%.
                $pct = if ($r.Out -match '(\d+(?:\.\d+)?)% of the \d+x\d+ pixels differ') { [double]$Matches[1] } else { -1 }
                $diffPng = if ($r.Out -match '(?m)^that part as it is now: (.+\.png)') { $Matches[1].Trim() } else { $null }
                Check 'expect --looks-like: the changed window differs (exit 1), by the share of pixels that changed' ($r.Code -eq 1 -and (Near $pct 23.9 0 2.5)) "$($r.Code) $($r.Out)"
                Check 'expect --looks-like: the part that differs is saved as a picture' ($diffPng -and (Test-Path $diffPng)) "$($r.Out)"
                $r = AP -t verify expect --looks-like $baseline --window 'ApVerify Looks' --allow 30
                Check 'expect --looks-like --allow 30: a quarter of the pixels may differ' ($r.Code -eq 0) "$($r.Code) $($r.Out)"
                $r = AP -t verify expect --looks-like $baseline --window 'ApVerify Looks' --allow 10
                Check 'expect --looks-like --allow 10: a quarter is too much' ($r.Code -eq 1) "$($r.Code) $($r.Out)"
                Stop-Process -Id $looks.Id -Force -ErrorAction SilentlyContinue

                # ------------------------------------------------------------------ record: what happened on the screen, as a timeline
                $recScript = Join-Path $work 'rec.ps1'
                @'
Add-Type -AssemblyName System.Windows.Forms
$script:f = New-Object System.Windows.Forms.Form; $f.Text = 'ApVerify Record'; $f.Width = 360; $f.Height = 240
$script:l = New-Object System.Windows.Forms.Label; $l.Text = 'idle'; $l.Left = 20; $l.Top = 20; $l.Width = 200; $f.Controls.Add($l)
$script:k = New-Object System.Windows.Forms.Timer; $k.Interval = 1200; $k.Add_Tick({ $script:k.Stop(); $script:d.Close(); $script:l.Text = 'done' })
$script:t = New-Object System.Windows.Forms.Timer; $t.Interval = 200
$t.Add_Tick({ if (Test-Path '__WORK__\rec-go.txt') { $script:t.Stop(); $script:l.Text = 'working'; $script:d = New-Object System.Windows.Forms.Form; $script:d.Text = 'ApVerify Flash'; $script:d.Width = 220; $script:d.Height = 100; $script:d.Show($script:f); $script:k.Start() } }); $t.Start()
[Windows.Forms.Application]::Run($f)
'@.Replace('__WORK__', $work) | Set-Content $recScript -Encoding UTF8
                $rec = Start-Process powershell -ArgumentList '-NoProfile', '-STA', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'Bypass', '-File', "`"$recScript`"" -PassThru
                $script:extra += $rec
                [void](AP -t verify wait --window 'ApVerify Record' --timeout 30s); Start-Sleep 1
                $r = AP -t verify record start --window 'ApVerify Record' --interval 150ms --for 2m
                Check 'record start: says what is recorded and how often it looks' ($r.Code -eq 0 -and $r.Out -match 'recording .*ApVerify Record.*a look every 150ms') "$($r.Code) $($r.Out)"
                Start-Sleep 1; Set-Content "$work\rec-go.txt" 'go'; Start-Sleep 4
                $r = AP -t verify record
                $appeared = [regex]::Match($r.Out, '(?m)^\s*\+?(\d+(?:\.\d+)?)s\s.*"ApVerify Flash".*appeared')
                $went = [regex]::Match($r.Out, '(?m)^\s*\+?(\d+(?:\.\d+)?)s\s.*"ApVerify Flash".*(went|closed|gone)')
                Check 'record: the timeline has the dialog that came and went, in that order and about as far apart as it was shown' ($r.Code -eq 0 -and $appeared.Success -and $went.Success -and (Near ([double]$went.Groups[1].Value - [double]$appeared.Groups[1].Value) 1.2 0 1.0)) "$($r.Code) $($r.Out)"
                $recOut = Join-Path $work 'rec-out'
                $r = AP -t verify record stop -o $recOut
                $frames = @(Get-ChildItem $recOut -Recurse -Filter 'frame-*.png' -ErrorAction SilentlyContinue)
                $said = if ($r.Out -match '(\d+) pictures? \(frame-NN') { [int]$Matches[1] } else { -1 }
                Check 'record stop: the pictures of the changes arrive on the developer PC, as many as it says' ($r.Code -eq 0 -and $frames.Count -ge 2 -and $frames.Count -eq $said) "$($r.Code) frames $($frames.Count), said $said`n$($r.Out)"
                $r = AP -t verify record
                Check 'record after stop: an error, nothing is recorded' ($r.Code -ne 0 -and $r.Out -match 'nothing is being recorded') "$($r.Code) $($r.Out)"
                Stop-Process -Id $rec.Id -Force -ErrorAction SilentlyContinue

                # Looks that got no picture are not looks at which nothing changed; a change of the whole picture is not a new size.
                Add-Type -Namespace ApVerify -Name ShowWin -MemberDefinition '[DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindWindowW(string c, string t); [DllImport("user32.dll")] static extern bool ShowWindowAsync(IntPtr h, int how); public static bool Set(string title, int how) { return ShowWindowAsync(FindWindowW(null, title), how); }'
                [void](AP -t verify record start --window 'AP Quiet flash' --interval 100ms --for 5m); Start-Sleep 1
                [void][ApVerify.ShowWin]::Set('AP Quiet flash', 7)   # SW_SHOWMINNOACTIVE
                Wait-Until { (AP -t verify record).Out -match 'looks got no picture' }
                [void][ApVerify.ShowWin]::Set('AP Quiet flash', 4)   # SW_SHOWNOACTIVATE
                Wait-Until { (AP -t verify record).Out -match 'a picture again' }
                $r = AP -t verify record
                Check 'record: looks without a picture are counted in the first line and marked in the timeline' (($r.Out -split "`n")[0] -match '\d+ of \d+ looks got no picture' -and $r.Out -match '(?m)s  ! no picture from here on \(the window is minimized\)' -and $r.Out -match '(?m)s  ! a picture again, after \d+ look' -and $r.Out -notmatch 'nothing changed in what was recorded') $r.Out
                Set-Content "$quietGo.flash" 'go'; Wait-Until { (AP -t verify record).Out -match '(?m)s  changed.*: 100(\.0)?% of the picture|changed its size' }   # not the title bar, which is drawn anew as the window comes back
                $r = AP -t verify record stop -o (Join-Path $work 'rec-flash')
                Check 'record: a window that changes all over is a change of 100% of the picture, not a new size' ($r.Out -match '(?m)s  changed.*: 100(\.0)?% of the picture' -and $r.Out -notmatch 'changed its size') $r.Out

                # ------------------------------------------------------------------ history --as-steps and report
                [void](AP -t verify start --name stepjob -f $blocks -Code 0)
                $r = AP -t verify history --as-steps --last 1
                Check 'history --as-steps: a script sent with start -f is a start line with the script''s place in it' ($r.Out -match '(?m)^start --name stepjob -f SCRIPT-OF-RUN-\d+\.ps1 -- -Code 0\s*$') $r.Out
                $stepFile = Join-Path $work 'step-made.txt'
                [void](AP -t verify exec "Set-Content '$stepFile' 'step-$nguid'")
                [void](AP -t verify expect --file $stepFile)
                $r = AP -t verify expect --timeout 1s --window "NoSuchWindow$nguid"
                [void](AP -t verify exec "Write-Output '<b>ap-$nguid</b>'")
                $r = AP -t verify history --as-steps --last 4
                $stepLines = @($r.Out -split "`n" | Where-Object { $_ -and $_ -notmatch '^#' })
                Check 'history --as-steps: what was done as lines `run` takes; what failed is left out and counted' ($r.Code -eq 0 -and $stepLines.Count -eq 3 -and $stepLines[0] -match '^exec Set-Content ' -and $stepLines[1] -match '^expect --file ' -and $r.Out -match '(?m)^#.*\b1 that failed') "$($r.Code) $($r.Out)"
                $stepsPath = Join-Path $work 'again.steps'
                [IO.File]::WriteAllLines($stepsPath, [string[]]@($stepLines | Select-Object -First 2))
                Remove-Item $stepFile -Force
                $r = AP -t verify run $stepsPath
                Check 'the steps run again and do the same (the file is there again)' ($r.Code -eq 0 -and $r.Out -match 'ok: 2 steps in' -and (Test-Path $stepFile) -and "$(Get-Content $stepFile -Raw)".Trim() -eq "step-$nguid") "$($r.Code) $($r.Out)"

                $reportPath = Join-Path $work 'report.html'
                $r = AP -t verify report -o $reportPath
                $html = if (Test-Path $reportPath) { [IO.File]::ReadAllText($reportPath) } else { '' }
                $said = [regex]::Match($r.Out, '(\d+) commands of the session.*: (\d+) passed, (\d+) failed')
                Check 'report: one HTML file on the developer PC, and the answer says where' ($r.Code -eq 0 -and $r.Out.Contains("saved: $reportPath") -and $html.StartsWith('<!doctype html>') -and $html -notmatch '<script|<link|<img|<iframe') "$($r.Code) $($r.Out)"
                Check 'report: as many lines as commands, as many passed checks as it says' ($said.Success -and ([regex]::Matches($html, '<tr class="')).Count -eq [int]$said.Groups[1].Value -and ([regex]::Matches($html, '<tr class="pass"')).Count -eq [int]$said.Groups[2].Value -and [int]$said.Groups[3].Value -ge 1) "$($r.Out)"
                # Every command the target's history has is on the page (history, result and report themselves are left out).
                $h = AP -t verify history --last 100000
                $historyText = if ($h.Out -match 'Full output \(\d+ lines\): (.+?\.txt)') { [IO.File]::ReadAllText($Matches[1]) } else { $h.Out }
                $historyRows = @($historyText -split "`r?`n" | Where-Object { $_ -match '^\s*\d+\s+\S' })
                $onPage = @{}; [regex]::Matches($html, '<tr class="[a-z]+"><td class="n">(\d+)</td>') | ForEach-Object { $onPage[$_.Groups[1].Value] = $true }
                $missing = @($historyRows | Where-Object { $_ -match '^\s*(\d+)\s' -and -not $onPage.ContainsKey($Matches[1]) -and $_ -notmatch '\s(history|result|report)(\s|$)' })
                Check 'report: no command of the history is missing from the page' ($historyRows.Count -gt 3 -and $missing.Count -eq 0) "history rows $($historyRows.Count), on the page $($onPage.Count), missing: $($missing | Select-Object -First 3 | Out-String)"
                Check 'report: the check that failed is marked as failed' ($html -match "(?m)^<tr class=`"fail`">.*NoSuchWindow$nguid") ''
                Check 'report: output is shown as text (markup in it is escaped)' ($html.Contains("&lt;b&gt;ap-$nguid&lt;/b&gt;") -and -not $html.Contains("<b>ap-$nguid</b>")) ''

                # ------------------------------------------------------------------ firewall block: a program without network
                $r = AP -t verify firewall block $fwApp
                $blockRules = @(Get-NetFirewallApplicationFilter -Program $fwApp -ErrorAction SilentlyContinue | Get-NetFirewallRule | Where-Object { "$($_.Action)" -eq 'Block' })
                if (-not $elevated) {
                    Check 'firewall block without administrator rights: refused with the reason, nothing changed' ($r.Code -ne 0 -and $r.Out -match 'needs an elevated target' -and $blockRules.Count -eq 0) "$($r.Code) $($r.Out)"
                } else {
                    Check 'firewall block: enabled block rules for exactly that program, outbound and inbound' ($r.Code -eq 0 -and @($blockRules | Where-Object { "$($_.Direction)" -eq 'Outbound' -and "$($_.Enabled)" -eq 'True' }).Count -eq 1 -and @($blockRules | Where-Object { "$($_.Direction)" -eq 'Inbound' -and "$($_.Enabled)" -eq 'True' }).Count -eq 1) "$($r.Code) $($r.Out) rules: $($blockRules.Count)"
                    $r = AP -t verify firewall unblock $fwApp
                    $left = @(Get-NetFirewallApplicationFilter -Program $fwApp -ErrorAction SilentlyContinue | Get-NetFirewallRule | Where-Object { "$($_.Action)" -eq 'Block' })
                    Check 'firewall unblock takes the block rules away' ($r.Code -eq 0 -and $left.Count -eq 0) "$($r.Code) $($r.Out) left: $($left.Count)"
                    $r = AP -t verify firewall block $fwApp   # left blocked: `end` must take it back (checked with the session's other firewall rules)
                    Check 'firewall block again after unblock' ($r.Code -eq 0) "$($r.Code) $($r.Out)"
                }

                # ------------------------------------------------------------------ share --read-only: a PC that may be looked at and not touched
                $env:AGENTPROBE_INSTANCE = 'verify2'
                $roShare = Start-Minimized $Exe @('share', '--trust', $myKey, '--name', 'lookonly', '--read-only')
                $env:AGENTPROBE_INSTANCE = 'verify'
                $script:extra += $roShare
                $roUp = $false; 1..86 | ForEach-Object { if (-not $roUp) { Start-Sleep -Milliseconds 700; if ((AP list).Out -match '(?m)^lookonly\s') { $roUp = $true } } }
                if (-not $roUp) { Check 'a target shared read-only connects' $false (AP list).Out }
                else {
                    Check 'list says that the PC is shared read-only' ((AP list).Out -match '(?m)^lookonly\s.*read-only') (AP list).Out
                    $r = AP -t lookonly ps $helper.Id
                    Check 'read-only: looking works' ($r.Code -eq 0 -and $r.Out -match "(?m)^\s*$($helper.Id)\s") "$($r.Code) $($r.Out)"
                    $roMarker = Join-Path $work 'ro-marker.txt'
                    $r = AP -t lookonly exec "Set-Content '$roMarker' x"
                    Check 'read-only: exec is refused with exit code 6 and did not run' ($r.Code -eq 6 -and $r.Out -match 'read-only' -and -not (Test-Path $roMarker)) "$($r.Code) $($r.Out)"
                    $r = AP -t lookonly kill $helper.Id
                    Check 'read-only: kill is refused and the process lives' ($r.Code -eq 6 -and (Get-Process -Id $helper.Id -ErrorAction SilentlyContinue)) "$($r.Code) $($r.Out)"
                    $roPushed = Join-Path $work 'ro-pushed.txt'
                    $r = AP -t lookonly push $appLog $roPushed
                    Check 'read-only: a file is not taken' ($r.Code -eq 6 -and -not (Test-Path $roPushed)) "$($r.Code) $($r.Out)"
                    $r = AP -t lookonly ui click 'Nothing' --window 'ApVerify'
                    Check 'read-only: a click is refused' ($r.Code -eq 6) "$($r.Code) $($r.Out)"
                    $roShot = Join-Path $work 'ro-shot.png'
                    $r = AP -t lookonly screenshot --scale 0.25 -o $roShot
                    Check 'read-only: a screenshot is looking' ($r.Code -eq 0 -and (Test-Path $roShot)) "$($r.Code) $($r.Out)"
                    $activity = @(Get-Content (Join-Path (Split-Path $Exe) 'agentprobe-activity.log') -Tail 200 -Encoding UTF8 -ErrorAction SilentlyContinue)
                    Check 'read-only: what was refused is in the activity log of that PC, as refused' (@($activity | Where-Object { $_.Contains('refused (read-only)') -and $_.Contains('exec') }).Count -ge 1) ($activity | Select-Object -Last 8 | Out-String)
                    $r = AP -t lookonly history --last 20
                    Check 'read-only: what was refused did not run, so the history does not list it as run' ($r.Out -notmatch '(?m)exit 0\s+exec ') $r.Out
                    [void](AP -t lookonly end)
                    1..120 | ForEach-Object { if ((AP list).Out -match '(?m)^lookonly\s') { Start-Sleep -Milliseconds 500 } }
                }
                if (-not $roShare.HasExited) { Stop-Process -Id $roShare.Id -Force -ErrorAction SilentlyContinue }

                # Frozen and limited when the session ends: `end` puts both back (checked after `end` below).
                [void](AP limit $victim.Id --cores 1)
                [void](AP freeze $victim.Id)

                $k = AP stop --if-idle
                Check 'stop --if-idle keeps the background process while a PC is connected' ($k.Out -match 'kept running: 1 target PC is connected' -and (AP list).Out -match '(?m)^verify\s') $k.Out
                $e = AP -t verify end
                Check 'end closes the session and removes the workspace' ($e.Code -eq 0 -and $share.WaitForExit(8000)) $e.Out
                $now = Get-Process -Id $victim.Id -ErrorAction SilentlyContinue
                Check 'end puts back what freeze and limit changed, and says so' ($e.Out -match "put back: (.*, )?limits on powershell\.exe \(pid $($victim.Id)\), freeze of powershell\.exe \(pid $($victim.Id)\)" -and $now -and (SuspendedThreads $victim) -eq 0 -and [int64]$now.ProcessorAffinity -eq $oldAffinity) "$($e.Out)  suspended $(SuspendedThreads $victim) affinity $($now.ProcessorAffinity)"
                Check 'end releases the file that was held, and says so' ((& $canOpen $heldFile 'ReadWrite') -and $e.Out -match 'put back: .*lock on ') $e.Out
                if ($clipBefore) { Check 'end puts the earlier clipboard text back' ("$(Get-Clipboard -Raw)".Trim() -eq $clipBefore -and $e.Out -match 'put back: .*clipboard text') "$(Get-Clipboard -Raw) / $($e.Out)" }
                Stop-Process -Id $victim.Id -Force -ErrorAction SilentlyContinue
                if ($elevated) {
                    $after = @(Get-NetFirewallApplicationFilter -Program $fwApp -ErrorAction SilentlyContinue)
                    $block = Get-NetFirewallRule -DisplayName 'agentprobe verify block' -ErrorAction SilentlyContinue
                    Check 'end takes the session''s firewall rule away and switches the block rule back on' ($after.Count -eq 0 -and $block -and "$($block.Enabled)" -eq 'True') "rules left: $($after.Count), block enabled: $($block.Enabled)"
                    Get-NetFirewallRule -DisplayName 'agentprobe verify block' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
                    Get-NetFirewallRule -DisplayName 'agentprobe session fw*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
                }
                Start-Sleep 1
                $k = AP stop --if-idle
                Start-Sleep 2
                # Asked of this instance's own port: an agentprobe someone uses on this PC may run from the same exe.
                $left = @(Get-NetTCPConnection -LocalPort ([int]$env:AGENTPROBE_PORT) -State Listen -ErrorAction SilentlyContinue)
                Check 'stop --if-idle ends the background process once nothing is connected' ($k.Out -match 'daemon stopped' -and $left.Count -eq 0) "$($k.Out)  still listening: $($left.Count)"
            }
            if (-not $share.HasExited) { Stop-Process -Id $share.Id -Force }
            [void](AP stop)
        }

        . (Join-Path $PSScriptRoot 'session-checks.ps1')

        # ------------------------------------------------------------------ updates
        # A release is only taken with a signature: here by a key made for this run, which agentprobe believes for a feed on
        # this PC itself only.
        function New-FeedKey([string]$folder) {
            New-Item -ItemType Directory $folder | Out-Null
            $p = New-Object Security.Cryptography.CngKeyCreationParameters; $p.ExportPolicy = [Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
            $k = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256, [NullString]::Value, $p)
            $xy = $k.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)[8..71]
            $public = [Convert]::ToBase64String([byte[]](0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04) + $xy)
            Set-Content "$folder\test.pub" $public -Encoding ascii
            return @{ Folder = $folder; Public = $public; Private = [Convert]::ToBase64String($k.Export([Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)) }
        }
        function Sign-Feed($key, [string]$folder, [string]$version) {
            $env:AP_VERIFY_SIGN = $key.Private
            try { & (Join-Path $PSScriptRoot '..\signing\sign-update.ps1') -Exe "$folder\agentprobe.exe" -Version $version -KeyVariable AP_VERIFY_SIGN -KeysDir $key.Folder | Out-Null } finally { Remove-Item Env:AP_VERIFY_SIGN }
        }
        function Write-Feed([string]$folder, [int]$port, [string]$version, [string[]]$names = @('agentprobe.exe', 'update.json', 'update.json.sig')) {
            '{"tag_name":"v' + $version + '","html_url":"https://example.invalid/notes","assets":[' + (($names | ForEach-Object { '{"name":"' + $_ + '","browser_download_url":"http://127.0.0.1:' + $port + '/' + $_ + '"}' }) -join ',') + ']}' | Set-Content "$folder\latest" -Encoding ascii
        }
        $feedKey = New-FeedKey (Join-Path $work 'feedkey'); $otherKey = New-FeedKey (Join-Path $work 'otherkey')

        # A local "release feed" offers a newer exe. A developer-PC copy and a target-PC copy of the exe run as a
        # third instance; neither the exe under test nor a real release is touched.
        Write-Host "`nupdates (a local release feed, copies of the exe)"
        $mainExe = $Exe; $mainInstance = $env:AGENTPROBE_INSTANCE; $mainPort = $env:AGENTPROBE_PORT
        $feedPort = 48673; $u = Join-Path $work 'upd'
        New-Item -ItemType Directory "$u\dev", "$u\target", "$u\feed" | Out-Null
        Copy-Item $mainExe "$u\dev\agentprobe.exe"; Copy-Item $mainExe "$u\target\agentprobe.exe"
        # "The release": the same program with a few bytes appended, so it is another file that still runs.
        $bytes = [IO.File]::ReadAllBytes($mainExe) + [byte[]](1..32)
        [IO.File]::WriteAllBytes("$u\feed\agentprobe.exe", $bytes)
        $released = (Get-FileHash "$u\feed\agentprobe.exe" -Algorithm SHA256).Hash
        $before = (Get-FileHash "$u\dev\agentprobe.exe" -Algorithm SHA256).Hash
        Write-Feed "$u\feed" $feedPort '99.0.0'
        $feed = Start-Process powershell -WindowStyle Hidden -PassThru -ArgumentList '-NoProfile', '-Command', "`$l = New-Object System.Net.HttpListener; `$l.Prefixes.Add('http://127.0.0.1:$feedPort/'); `$l.Start(); while (`$true) { `$c = `$l.GetContext(); `$f = Join-Path '$u\feed' (`$c.Request.Url.AbsolutePath.TrimStart('/')); if (Test-Path `$f -PathType Leaf) { `$b = [IO.File]::ReadAllBytes(`$f); `$c.Response.ContentLength64 = `$b.Length; `$c.Response.OutputStream.Write(`$b, 0, `$b.Length) } else { `$c.Response.StatusCode = 404 }; `$c.Response.Close() }"
        $share2 = $null
        try {
            $Exe = "$u\dev\agentprobe.exe"
            $env:AGENTPROBE_INSTANCE = 'verifyupd'; $env:AGENTPROBE_PORT = '48654'; $env:AGENTPROBE_UPDATE_URL = "http://127.0.0.1:$feedPort/latest"; $env:AGENTPROBE_UPDATE_KEY = $feedKey.Public
            $feedUp = $false; 1..40 | ForEach-Object { if (-not $feedUp) { try { $feedUp = (Invoke-WebRequest "http://127.0.0.1:$feedPort/latest" -UseBasicParsing -TimeoutSec 2).StatusCode -eq 200 } catch { Start-Sleep -Milliseconds 250 } } }
            if (-not $feedUp) { throw 'the local release feed for the update checks did not start' }
            $key2 = [regex]::Match((AP list).Out, 'key ([0-9A-F]{4}(-[0-9A-F]{4}){3})').Groups[1].Value

            # Before anything asks for a check: the background process must find the release by itself.
            $noted = $false; 1..120 | ForEach-Object { if (-not $noted) { Start-Sleep -Milliseconds 500; $noted = (AP list).Out -match 'agentprobe 99\.0\.0 is available' } }
            Check 'the background process finds a newer release by itself, and list says so' $noted (AP list).Out
            $r = AP update --check
            Check 'update --check names the newer release and changes nothing' ($r.Code -eq 0 -and $r.Out -match 'agentprobe 99\.0\.0 is available' -and (Get-FileHash $Exe -Algorithm SHA256).Hash -eq $before) $r.Out
            Check 'update refuses an option it does not know' ((AP update --chek).Code -eq 2 -and (Get-FileHash $Exe -Algorithm SHA256).Hash -eq $before) ''

            # Whatever is not exactly what the key's owner signed is refused, with the exe left as it was.
            function Refused([string]$what, [string]$why) {
                $r = AP update
                Check "update refuses a release $what" ($r.Code -eq 1 -and $r.Out -match $why -and (Get-FileHash $Exe -Algorithm SHA256).Hash -eq $before -and @(Get-ChildItem "$u\dev").Count -eq 1) "$($r.Code) $($r.Out)"
            }
            Write-Feed "$u\feed" $feedPort '99.0.0' @('agentprobe.exe', 'agentprobe.exe.sha256')
            "$($released.ToLower())  agentprobe.exe" | Set-Content "$u\feed\agentprobe.exe.sha256" -Encoding ascii
            Refused 'without a signature, though its checksum is right' 'has no signature'
            Write-Feed "$u\feed" $feedPort '99.0.0'
            Sign-Feed $otherKey "$u\feed" '99.0.0'; Refused 'signed with another key' 'not signed with agentprobe''s key'
            Sign-Feed $feedKey "$u\feed" '98.0.0'; Refused 'that is signed as another version' 'signed update\.json is for 98\.0\.0'
            Sign-Feed $feedKey "$u\feed" '99.0.0'
            $bytes[-1] = $bytes[-1] -bxor 1; [IO.File]::WriteAllBytes("$u\feed\agentprobe.exe", $bytes)
            Refused 'whose exe was changed after it was signed' 'does not match'
            $bytes[-1] = $bytes[-1] -bxor 1; [IO.File]::WriteAllBytes("$u\feed\agentprobe.exe", $bytes)
            $refusedKey = ''
            try { Sign-Feed @{ Private = $otherKey.Private; Folder = $feedKey.Folder } "$u\feed" '99.0.0' } catch { $refusedKey = "$_" }
            Check 'the signing script refuses a key that no exe trusts' ($refusedKey -match 'matches none of the public keys') $refusedKey
            Sign-Feed $feedKey "$u\feed" '99.0.0'

            $share2 = Start-Minimized "$u\target\agentprobe.exe" @('share', '--trust', $key2, '--name', 'updtgt')
            $up = $false; 1..86 | ForEach-Object { if (-not $up) { Start-Sleep -Milliseconds 700; if ((AP list).Out -match '(?m)^updtgt\s') { $up = $true } } }
            if (-not $up) { Check 'update test: the target copy connects' $false (AP list).Out }
            else {
                [void](AP -t updtgt exec "'kept' | Set-Content kept.txt")
                $psi = New-Object System.Diagnostics.ProcessStartInfo $Exe, '-t updtgt exec --timeout 90s "Start-Sleep 25; Write-Output slept"'
                $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
                $waiting = [System.Diagnostics.Process]::Start($psi); $waitErr = $waiting.StandardError.ReadToEndAsync(); $waitOut = $waiting.StandardOutput.ReadToEndAsync()
                Start-Sleep 3
                $r = AP update
                Check 'update while a command runs: explained and held back (exit 4), nothing changed' ($r.Code -eq 4 -and $r.Out -match 'Commands are running right now: updtgt' -and $r.Out -match 'update --force' -and (Get-FileHash $Exe -Algorithm SHA256).Hash -eq $before) "$($r.Code) $($r.Out)"

                $daemonBefore = @(Get-CimInstance Win32_Process -Filter "Name='agentprobe.exe'" | Where-Object { $_.ExecutablePath -eq $Exe -and $_.CommandLine -match '\sdaemon' })[0].ProcessId
                # A virus scanner reads an exe that was just started or written, and it cannot be moved meanwhile: here
                # something has it open for some seconds, as happened by itself on a CI machine.
                $scanner = Start-Process powershell -ArgumentList '-NoProfile', '-Command', "`$f = [IO.File]::Open('$u\dev\agentprobe.exe', 'Open', 'Read', 'Read'); Set-Content '$u\held.txt' 1; Start-Sleep 7; `$f.Close()" -WindowStyle Hidden -PassThru; $script:extra += $scanner
                1..240 | ForEach-Object { if (-not (Test-Path "$u\held.txt")) { Start-Sleep -Milliseconds 250 } }
                $r = AP update --force
                Check 'update --force installs the release: the exe is now the released file' ($r.Code -eq 0 -and (Get-FileHash $Exe -Algorithm SHA256).Hash -eq $released) "$($r.Code) $($r.Out)"
                [void]$waiting.WaitForExit(30000)
                Check 'a command that was waiting is told the run number to fetch its result with' ($waitErr.Result -match 'connection to updtgt lost\. The command keeps running there as run #(\d+)') $waitErr.Result
                $back = $false; 1..86 | ForEach-Object { if (-not $back) { Start-Sleep -Milliseconds 700; $back = (AP list).Out -match '(?m)^updtgt\s' } }
                $daemonAfter = @(Get-CimInstance Win32_Process -Filter "Name='agentprobe.exe'" | Where-Object { $_.ExecutablePath -eq $Exe -and $_.CommandLine -match '\sdaemon' })[0].ProcessId
                Check 'the background process restarted from the new exe and the PC reconnected by itself' ($back -and $daemonAfter -and $daemonAfter -ne $daemonBefore) "before $daemonBefore after $daemonAfter`n$((AP list).Out)"
                $r = AP -t updtgt update --check
                Check 'target update --check only compares versions' ($r.Code -eq 0 -and $r.Out -match 'updtgt: agentprobe \S+, the same as this PC' -and (Get-FileHash "$u\target\agentprobe.exe" -Algorithm SHA256).Hash -eq $before) $r.Out
                $h = ''; 1..60 | ForEach-Object { if ($h -notmatch 'orphaned exit 0') { Start-Sleep 1; $h = (AP -t updtgt history --last 5).Out } }
                Check 'the command kept running on the target and its result is still there' ($h -match 'orphaned exit 0' -and (AP -t updtgt result 2).Out -match 'slept') $h
                Check 'nothing is left next to the exe after the update' (@(Get-ChildItem "$u\dev").Count -eq 1) ((Get-ChildItem "$u\dev").Name -join ', ')

                # The connected PC is brought to this PC's exe; its session, approval and workspace carry over.
                $r = AP -t updtgt update
                Check 'target update: the same version is not sent again without --force' ($r.Code -eq 0 -and $r.Out -match 'already runs' -and (Get-FileHash "$u\target\agentprobe.exe" -Algorithm SHA256).Hash -eq $before) $r.Out
                $r = AP -t updtgt update --force
                Check 'target update: the PC restarts from this PC''s exe and reconnects' ($r.Code -eq 0 -and $r.Out -match 'updtgt is back on agentprobe' -and (Get-FileHash "$u\target\agentprobe.exe" -Algorithm SHA256).Hash -eq $released) "$($r.Code) $($r.Out)"
                $r = AP -t updtgt exec 'Get-Content kept.txt; Write-Output after'
                Check 'target update: no new approval, and the workspace is still there' ($r.Code -eq 0 -and $r.Out -match 'kept' -and $r.Out -match 'after') "$($r.Code) $($r.Out)"
                $h = (AP -t updtgt history --last 30).Out
                Check 'target update: history still lists the commands from before the update' ($h -match "(?m)exit 0 \(before the update\)\s+exec 'kept' \| Set-Content kept\.txt" -and $h -match '(?m)\s(updated|exit 0 \(before the update\))\s+selfupdate ') $h
                Start-Sleep 2
                Check 'target update: nothing is left next to the target''s exe' (@(Get-ChildItem "$u\target" -Filter 'agentprobe.exe*').Count -eq 1) ((Get-ChildItem "$u\target").Name -join ', ')
                [void](AP -t updtgt end); Start-Sleep 2
            }
        }
        finally {
            [void](AP stop)
            Stop-Process -Id $feed.Id -Force -ErrorAction SilentlyContinue
            Get-CimInstance Win32_Process -Filter "Name='agentprobe.exe'" | Where-Object { $_.ExecutablePath -like "$u\*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
            $Exe = $mainExe; $env:AGENTPROBE_INSTANCE = $mainInstance; $env:AGENTPROBE_PORT = $mainPort; Remove-Item Env:AGENTPROBE_UPDATE_URL, Env:AGENTPROBE_UPDATE_KEY -ErrorAction SilentlyContinue
        }

        # Right after an update the old background process still answers for about a second while it leaves. The
        # new start screen asked it, and it offered the version this PC had just installed ("0.5.1 is available (this
        # PC has 0.5.1)"). Here: a copy of the exe made to report an OLDER version (its informational version
        # rewritten, same length), a feed that offers the real exe, and the start screen asked while the old
        # background process is provably still there.
        Write-Host "`nthe start screen right after an update (an older copy of the exe)"
        $mainExe = $Exe; $mainInstance = $env:AGENTPROBE_INSTANCE; $mainPort = $env:AGENTPROBE_PORT
        $o = Join-Path $work 'old'; New-Item -ItemType Directory "$o\dev", "$o\feed" | Out-Null
        $current = (AP version).Out.Trim()
        $chars = $current.ToCharArray(); $k = -1; for ($i = $chars.Length - 1; $i -ge 0; $i--) { if ($chars[$i] -match '[1-9]') { $k = $i; break } }
        $older = if ($k -ge 0) { $chars[$k] = [char]([int]$chars[$k] - 1); -join $chars } else { '' }
        $bytes = [IO.File]::ReadAllBytes($mainExe)
        $text = [Text.Encoding]::ASCII.GetString($bytes)   # one char per byte: indexes match
        $at = $text.IndexOf("$current+", [StringComparison]::Ordinal); $again = if ($at -ge 0) { $text.IndexOf("$current+", $at + 1, [StringComparison]::Ordinal) } else { -1 }
        if ($at -lt 0 -and (Get-Item $mainExe).VersionInfo.ProductVersion -notmatch '\+' -and -not $env:CI) {
            Write-Host "  skipped: this exe was built outside a git repository: it has no '+commit' after its version, by which the version is found in the file." -ForegroundColor Yellow
        } elseif (-not $older -or $at -lt 0 -or $again -ge 0) { Check 'an older copy of the exe could be made (its informational version found once)' $false "version '$current', found at $at and $again" }
        else {
            [Text.Encoding]::ASCII.GetBytes($older).CopyTo($bytes, $at)
            [IO.File]::WriteAllBytes("$o\dev\agentprobe.exe", $bytes)
            Copy-Item $mainExe "$o\feed\agentprobe.exe"
            $oldFeedPort = 48675
            Sign-Feed $feedKey "$o\feed" $current; Write-Feed "$o\feed" $oldFeedPort $current
            $oldFeed = Start-Process powershell -WindowStyle Hidden -PassThru -ArgumentList '-NoProfile', '-Command', "`$l = New-Object System.Net.HttpListener; `$l.Prefixes.Add('http://127.0.0.1:$oldFeedPort/'); `$l.Start(); while (`$true) { `$c = `$l.GetContext(); `$f = Join-Path '$o\feed' (`$c.Request.Url.AbsolutePath.TrimStart('/')); if (Test-Path `$f -PathType Leaf) { `$b = [IO.File]::ReadAllBytes(`$f); `$c.Response.ContentLength64 = `$b.Length; `$c.Response.OutputStream.Write(`$b, 0, `$b.Length) } else { `$c.Response.StatusCode = 404 }; `$c.Response.Close() }"
            try {
                $Exe = "$o\dev\agentprobe.exe"
                $env:AGENTPROBE_INSTANCE = 'verifyold'; $env:AGENTPROBE_PORT = '48656'; $env:AGENTPROBE_UPDATE_URL = "http://127.0.0.1:$oldFeedPort/latest"; $env:AGENTPROBE_UPDATE_KEY = $feedKey.Public
                Check 'the older copy reports the older version' ((AP version).Out.Trim() -eq $older) "$((AP version).Out) instead of $older"
                $noted = $false; 1..120 | ForEach-Object { if (-not $noted) { Start-Sleep -Milliseconds 500; $noted = (AP list).Out -match "agentprobe $([regex]::Escape($current)) is available" } }
                $screen = (AP home).Out
                Check 'start screen of the older version: offers the newer release (the control for the check after the update)' ($noted -and ($screen -split "`n" | Where-Object { $_ -match "$([regex]::Escape($current)).*$([regex]::Escape($older)).*agentprobe update\s*$" })) $screen
                $oldDaemon = @(Get-CimInstance Win32_Process -Filter "Name='agentprobe.exe'" | Where-Object { $_.ExecutablePath -eq $Exe -and $_.CommandLine -match '\sdaemon' })[0].ProcessId
                $r = AP update
                $answers = @()
                foreach ($i in 1..4) {
                    $alive = [bool](Get-Process -Id $oldDaemon -ErrorAction SilentlyContinue)
                    $answers += @{ Alive = $alive; Out = (AP home).Out }
                }
                $inWindow = @($answers | Where-Object { $_.Alive })
                $offered = @($answers | Where-Object { ($_.Out -split "`n") -match 'agentprobe update\s*$' })
                Check 'right after the update, while the old background process still answers, the start screen offers no update' ($r.Code -eq 0 -and $inWindow.Count -ge 1 -and $offered.Count -eq 0) "update exit $($r.Code); answers while the old process was there: $($inWindow.Count) of $($answers.Count); offering an update: $($offered.Count)`n$(($offered | Select-Object -First 1).Out)"
            }
            finally {
                [void](AP stop)
                Stop-Process -Id $oldFeed.Id -Force -ErrorAction SilentlyContinue
                Start-Sleep 1
                Get-CimInstance Win32_Process -Filter "Name='agentprobe.exe'" | Where-Object { $_.ExecutablePath -like "$o\*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
                $Exe = $mainExe; $env:AGENTPROBE_INSTANCE = $mainInstance; $env:AGENTPROBE_PORT = $mainPort; Remove-Item Env:AGENTPROBE_UPDATE_URL, Env:AGENTPROBE_UPDATE_KEY -ErrorAction SilentlyContinue
            }
        }
    }

    # One file per area. Each starts and stops what it needs itself, with an instance and ports of its own.
    # Each file of tests\checks in a process of its own, in Windows PowerShell whatever this runs in: what one of them
    # leaves or breaks off does not reach the next one.
    if ($Session) {
        foreach ($file in Get-ChildItem (Join-Path $PSScriptRoot 'checks') -Filter *.ps1) {
            $options = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-Exe', $Exe, '-Only', $file.BaseName); if ($SkipInput) { $options += '-SkipInput' }
            $counted = $null; $clock = [Diagnostics.Stopwatch]::StartNew()
            & powershell.exe @options | Select-Object -Skip 3 | ForEach-Object {
                if ($_ -match '^(\d+) passed, (\d+) failed$') { $counted = [int]$Matches[1], [int]$Matches[2] }
                elseif ($counted) { if ($_ -match '^  - (.+)$') { $script:failed += "$($file.BaseName): $($Matches[1])" } }
                else { Write-Host $_ }
            }
            if ($counted) { $script:pass += $counted[0]; $script:fail += $counted[1]; Write-Host "$($file.BaseName): $($counted[0]) passed, $($counted[1]) failed in $([int]$clock.Elapsed.TotalSeconds) s" }
            else { Check "the checks in $($file.Name) ran to their end" $false 'they broke off: see the lines above' }
        }
    }
}
finally {
    # Also when the run was stopped with Ctrl+C or by an error, wherever it was: one step that fails does not keep the next from being done.
    if (-not $Only) { try { Stop-Suite } catch { Write-Host "  could not end the suite's own session: $_" -ForegroundColor Yellow } }
    try { Stop-Helpers } catch { Write-Host "  could not look for helpers that still run: $_" -ForegroundColor Yellow }
    foreach ($p in @($helper, $foreign, $leak, $form, $leak2, $watchParent) + $script:extra) { if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
    if ($script:clipTaken) { try { Set-Clipboard -Value $script:clipTaken.Text } catch { Write-Host "  could not put the clipboard's text back: $_" -ForegroundColor Yellow } }
    Pop-Location
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($name in @([Environment]::GetEnvironmentVariables().Keys)) { if (-not $environmentBefore.ContainsKey($name)) { Remove-Item -LiteralPath "Env:\$name" -ErrorAction SilentlyContinue } }
    foreach ($name in $environmentBefore.Keys) { if ([Environment]::GetEnvironmentVariable($name) -cne $environmentBefore[$name]) { [Environment]::SetEnvironmentVariable($name, $environmentBefore[$name]) } }
    try { [Console]::OutputEncoding = $encodingBefore } catch { }   # no console here
    if ($suiteLock) { $suiteLock.Dispose() }
}

Write-Summary
exit $script:fail
