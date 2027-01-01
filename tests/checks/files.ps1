# keep, changes, read, ls, stat, locks, pull and bundle: what they said about files when that was not so.
# In the session on this PC (-t local), as an instance of its own; no window takes the focus and no input is sent.
$filesInstance = $env:AGENTPROBE_INSTANCE; $filesPort = $env:AGENTPROBE_PORT
$env:AGENTPROBE_INSTANCE = 'fixfiles'; $env:AGENTPROBE_PORT = '49940'
$f = Join-Path $work 'files'; New-Item -ItemType Directory $f | Out-Null
$filesKey = "Software\agentprobe-files-$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$filesLinks = @()
function Put([string]$path, [string]$text) { [void][IO.Directory]::CreateDirectory((Split-Path $path)); [IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding $false)) }
function Text([string]$path) { if ([IO.File]::Exists($path)) { [IO.File]::ReadAllText($path) } else { '(none)' } }
function Link([string]$at, [string]$to) { New-Item -ItemType Junction $at -Value $to | Out-Null; $script:filesLinks += $at }
function Deny([string]$path) { [void](cmd /c "icacls `"$path`" /deny *${me}:$(if ([IO.File]::Exists($path)) { '(RD)' } else { '(OI)(CI)(RX)' }) >nul 2>&1") }
function Allow([string]$path) { [void](cmd /c "icacls `"$path`" /remove:d *$me >nul 2>&1") }
# What a program appends to a file it keeps open; the folder's listing goes on showing the size and time from before.
function Open-Log([string]$path, [string]$text) {
    Put $path 'start'; [IO.File]::SetLastWriteTime($path, (Get-Date).AddHours(-5))
    $s = [IO.File]::Open($path, 'Append', 'Write', 'ReadWrite'); $b = [Text.Encoding]::ASCII.GetBytes($text); $s.Write($b, 0, $b.Length); $s.Flush(); return $s
}
try {
    # ------------------------------------------------------------------ read
    $long = "$f\long.txt"; Put $long (('x' * 2500000) + "`nline two`nERROR on line 3`n")
    $r = AP -t local read $long --grep ERROR; $r2 = AP -t local read $long --lines 3; $r3 = AP -t local read $long --lines 9
    Check 'read: a line of more than 1 MB is one line (the numbers after it are right)' ($r.Out.Trim() -eq '3: ERROR on line 3' -and $r2.Out.Trim() -eq '3: ERROR on line 3' -and $r3.Out -match 'the file has 3 lines') "$($r.Out)`n$($r2.Out.Substring(0, [Math]::Min(80, $r2.Out.Length)))`n$($r3.Out)"
    $missed = @(1048574, 1052670 | Where-Object { Put "$f\edge.txt" (('x' * $_) + 'ERROR' + ('y' * 9000) + "`n"); (AP -t local read "$f\edge.txt" --grep ERROR --full).Out -notmatch 'ERROR' })
    Check 'read --grep finds what lies where a long line is cut into pieces' ($missed.Count -eq 0) "not at $missed"
    $ga = [string][char]0xAC00; $err = [string][char]0xC624 + [char]0xB958
    $missed = @(0, 1, 2 | Where-Object { Put "$f\korean.txt" (('a' * $_) + "$err ERROR42" + ($ga * 500000) + "`n"); $o = (AP -t local read "$f\korean.txt" --grep $err).Out; -not $o.Contains("$err ERROR42") })
    Check 'read --grep: a long line of Korean text is not cut in the middle of a character' ($missed.Count -eq 0) "shifted by $missed"
    Put "$f\one.json" ('{' + ('x' * 3000000) + '}'); Put "$f\wide.log" ((1..200 | ForEach-Object { "L$_ " + ('w' * 20000) }) -join "`n")
    $r = AP -t local read "$f\one.json"; $r2 = AP -t local read "$f\wide.log" --full
    $shown = @($r2.Out -split "`n" | Where-Object { $_ -match '^L\d+ ' }).Count
    Check 'read of a big file says how many lines it shows, not 200 whatever it is' ($r.Out -notmatch 'showing its last 200' -and $r.Out -match 'not shown' -and $shown -gt 0 -and $shown -lt 200 -and $r2.Out -match "showing its last $shown lines") "$($r.Out)`n$shown / $($r2.Out.Substring([Math]::Max(0, $r2.Out.Length - 160)))"
    Put "$f\tail.log" ((1..60 | ForEach-Object { "L$_ " + ('w' * 200000) }) -join "`n")
    $r = AP -t local read "$f\tail.log" --tail 50 --full
    Check 'read --tail 50 gives 50 lines, however long they are' (@($r.Out -split "`n" | Where-Object { $_ -match '^L\d+ ' }).Count -eq 50) "$(@($r.Out -split "`n").Count) lines"
    Put "$f\access.log" "127.0.0.1 - - [31/Dec/2026:12:01:01 +0900] a`n127.0.0.1 - - [31/Dec/2026:12:02:02 +0900] b`n127.0.0.1 - - [31/Dec/2026:12:03:03 +0900] c`n"
    Put "$f\colon.log" "started 2026-12-31 11:59:00`n12:01:01:456 a`n12:02:02:456 b`n12:03:03:456 c`n"
    $r = AP -t local read "$f\access.log" --between 12:02 12:03; $r2 = AP -t local read "$f\colon.log" --between 12:02 12:03; $r3 = AP -t local read "$f\colon.log" --between 11:58 12:00
    Check 'read --between: the times of a web server''s access log, and ones with :milliseconds' ($r.Out -match '^2: .* b$' -and $r2.Out -match '^3: .* b$' -and $r3.Out -match '^1: started .*$' -and $r3.Out -notmatch '(?m)^2:') "$($r.Out)`n$($r2.Out)`n$($r3.Out)"
    $r = AP -t local read "$f\colon.log" --since 23h59m --no-fold
    Check 'read --since 23h59m is every time of day, not none' (@($r.Out -split "`n" | Where-Object { $_ -match '^\d: ' }).Count -eq 4) $r.Out
    $bad = @(@('--lines', '0'), @('--tail', '0'), @('--tail', '-5'), @('--head', '0') | Where-Object { (AP -t local read "$f\colon.log" @_).Code -ne 2 } | ForEach-Object { "$_" })
    Check 'read --lines 0, --tail 0, --tail -5, --head 0: refused' ($bad.Count -eq 0) ($bad -join ', ')
    $r = AP -t local read $f; $r2 = AP -t local ls "$f\*.log"; $r3 = AP -t local stat "$f\*.log"
    Check 'read of a folder, and ls and stat of a pattern: said as it is, not "does not exist"' (($r.Out + $r2.Out + $r3.Out) -notmatch 'does not exist' -and $r.Out -match 'is a folder' -and $r2.Out -match '--glob' -and $r3.Out -match '--glob' -and $r.Code -eq 2 -and $r2.Code -eq 2 -and $r3.Code -eq 1) "$($r.Out)`n$($r2.Out)`n$($r3.Out)"

    # ------------------------------------------------------------------ no access, links, files in use
    Put "$f\closed\f.txt" 'x'; Put "$f\closed\dir\g.txt" 'x'; Deny "$f\closed"
    try { $denied = @('read', 'stat', 'pull', 'locks', 'hold' | ForEach-Object { (AP -t local $_ "$f\closed\f.txt").Out }) + @((AP -t local ls "$f\closed\dir").Out) } finally { Allow "$f\closed" }
    Check 'a path that may not be looked at is not said to be missing (read, stat, pull, locks, hold, ls)' (@($denied | Where-Object { $_ -match 'does not exist' -or $_ -notmatch 'cannot be looked at|cannot be read|denied' }).Count -eq 0) ($denied -join "`n")
    $live = Open-Log "$f\logs\live.log" ('x' * 10000); Put "$f\logs\closed.log" 'x'; Put "$f\logs\old.log" 'x'; [IO.File]::SetLastWriteTime("$f\logs\old.log", (Get-Date).AddHours(-5))
    try { $r = AP -t local ls "$f\logs" --since 1h } finally { $live.Close() }
    Check 'ls --since: the log a program has open and writes to is there, with its real size' ($r.Out -match '9\.8K\s.*live\.log' -and $r.Out -match 'closed\.log' -and $r.Out -notmatch 'old\.log') $r.Out
    Put "$f\loop\a.txt" 'abc'; Link "$f\loop\back" "$f\loop"
    $r = AP -t local stat "$f\loop"; $r2 = AP -t local ls "$f\loop" -r
    Check 'stat and ls -r: a junction that leads to the folder above it is named and not followed' ($r.Out -match 'folder, 1 files, 3B; 1 link .*back' -and $r2.Out -match '\(2 entries, 3B; 1 link .*back') "$($r.Out)`n$($r2.Out)"
    $r = AP -t local pull "$f\loop" "$f\pulled"
    Check 'pull: a junction in the folder is not followed, and the answer says so' ($r.Code -eq 1 -and $r.Out -match 'NOT in the copy, 1 is a link .*back' -and (Text "$f\pulled\a.txt") -eq 'abc' -and -not (Test-Path "$f\pulled\back")) "$($r.Code) $($r.Out)"
    Put "$f\st\a.txt" 'a'; Put "$f\st\b.txt" 'b'; Put "$f\st\z.txt" 'z'; $alone = [IO.File]::Open("$f\st\b.txt", 'Open', 'Read', 'None')
    try { $r = AP -t local stat "$f\st" --hashes } finally { $alone.Close() }
    Deny "$f\st\b.txt"
    try { $r2 = AP -t local stat "$f\st\a.txt" "$f\st\b.txt" "$f\st\z.txt" } finally { Allow "$f\st\b.txt" }
    Check 'stat --hashes names the file it could not read; stat goes on after one' ($r.Out -match '1 could not be read: b\.txt' -and $r2.Out -match '(?m)z\.txt$') "$($r.Out)`n$($r2.Out)"
    Put "$f\zone.txt" 'z'; $zones = @(1, 3 | ForEach-Object { Set-Content -LiteralPath "$f\zone.txt" -Stream Zone.Identifier "[ZoneTransfer]`r`nZoneId=$_"; (AP -t local stat "$f\zone.txt").Out })
    Check 'stat: a file from the intranet is not "marked as downloaded", one from the internet is' ($zones[0] -notmatch 'blocked\s+yes' -and $zones[0] -match 'ZoneId=1' -and $zones[1] -match 'blocked\s+yes') ($zones -join "`n")
    $r = AP -t local locks $f
    Check 'locks of a folder: an error that says why' ($r.Code -eq 1 -and $r.Out -match 'is a folder') "$($r.Code) $($r.Out)"

    # ------------------------------------------------------------------ stat --strings
    $dots = [string][char]0x2026; $party = [char]::ConvertFromUtf32(0x1F389); $zero = New-Object byte[] 16
    $bytes = $zero; foreach ($t in "Loading files$dots", "MyApplication $err", "Open$dots", "Wide $party file ok") { $bytes += [Text.Encoding]::Unicode.GetBytes($t) + $zero }
    $bytes += [Text.Encoding]::UTF8.GetBytes("Saved $party file ok") + $zero + [Text.Encoding]::ASCII.GetBytes(('{"note":"text"},' * 60) + '"login":"needle-here"' + (',{"note":"text"}' * 60)) + $zero
    [IO.File]::WriteAllBytes("$f\strings.bin", $bytes)
    $missed = @("files$dots", $err, "Open$dots", "Wide $party file ok", "Saved $party file ok" | Where-Object { (AP -t local stat "$f\strings.bin" --strings $_).Out -notmatch '1 different texts match' })
    Check 'stat --strings: the last characters of a text, and an emoji in it, are found' ($missed.Count -eq 0) "missed: $($missed -join ' | ')"
    $r = AP -t local stat "$f\strings.bin" --strings 'needle-\w+'
    Check 'stat --strings shows the match and what stands around it, also deep in a long text' ($r.Out -match '".{0,60}needle-here') $r.Out

    # ------------------------------------------------------------------ keep: what it did not see at the start it does not touch
    $k = "$f\keep"
    Put "$k\top\app\set.ini" 'before'; Put "$k\top\other\set.ini" 'other'; Put "$k\top\other\thesis.txt" 'other'; Put "$k\top\other\sub\deep.txt" 'other'
    Put "$k\sub\app\a.ini" 'before'; Put "$k\sub\app\data\db.txt" 'before'; Put "$k\sub\other\db.txt" 'other'
    Put "$k\above\v1\app\set.ini" 'before'; Put "$k\above\v2\app\set.ini" 'other'; Put "$k\above\v2\app\doc.txt" 'other'; Link "$k\above\cur" "$k\above\v1"
    New-Item -ItemType Directory "$k\none" | Out-Null; Put "$k\none\other\doc.txt" 'other'
    $r = AP -t local keep "$k\top\app" "$k\sub\app" "$k\above\cur\app" "$k\none\link" "$k\none\packed"
    Check 'keep remembers three folders and two that are not there' ($r.Code -eq 0 -and ([regex]::Matches($r.Out, 'remembered')).Count -eq 5) "$($r.Code) $($r.Out)"
    [IO.Directory]::Delete("$k\top\app", $true); Link "$k\top\app" "$k\top\other"
    [IO.Directory]::Delete("$k\sub\app\data", $true); Link "$k\sub\app\data" "$k\sub\other"; Put "$k\sub\app\a.ini" 'changed'
    [IO.Directory]::Delete("$k\above\cur"); Link "$k\above\cur" "$k\above\v2"
    Link "$k\none\link" "$k\none\other"
    Put "$k\none\packed\objects\pack" 'x'; (Get-Item "$k\none\packed\objects\pack").IsReadOnly = $true
    $others = { "$(Text "$k\top\other\set.ini") $(Text "$k\top\other\thesis.txt") $(Text "$k\top\other\sub\deep.txt") $(Text "$k\sub\other\db.txt") $(Text "$k\above\v2\app\set.ini") $(Text "$k\above\v2\app\doc.txt") $(Text "$k\none\other\doc.txt")" }
    $allThere = 'other other other other other other other'
    $r = AP -t local keep --restore
    Check 'keep --restore never follows a link out of the folder: nothing behind one is deleted or written over' ((& $others) -eq $allThere) "$(& $others)`n$($r.Out)"
    Check 'keep --restore names what it did not put back because of a link (exit 1), and puts the rest back' ($r.Code -eq 1 -and ([regex]::Matches($r.Out, 'could NOT be put back')).Count -eq 4 -and $r.Out -match 'data is a link' -and (Text "$k\sub\app\a.ini") -eq 'before') "$($r.Code) $($r.Out)"
    Check 'keep: a folder made since is deleted, read-only files and all' (-not (Test-Path "$k\none\packed")) $r.Out
    $r = AP -t local end
    Check 'the end of the session follows no link either, and does not say that those settings are back' ((& $others) -eq $allThere -and $r.Out -match 'NOT be put back' -and $r.Out -match 'The copy of how it was is in') "$(& $others)`n$($r.Out)"
    [regex]::Matches($r.Out, '\S+\\kept-[\w-]+') | ForEach-Object { if (Test-Path $_.Value) { Remove-Item $_.Value -Recurse -Force } }   # the copies set aside for a person

    # A folder that cannot be seen for a moment is not one that is not there.
    Put "$k\closed\App\settings.ini" 'mine'; Put "$k\closed\one.ini" 'mine'; Put "$k\away\real\App\settings.ini" 'mine'; Link "$k\away\drive" "$k\away\real"
    Deny "$k\closed"; Rename-Item "$k\away\real" 'gone'
    try { $unseen = @("$k\closed\App", "$k\closed\one.ini", "$k\away\drive\App" | ForEach-Object { AP -t local keep $_ }) } finally { Allow "$k\closed"; Rename-Item "$k\away\gone" 'real' }
    $r = AP -t local keep --restore
    Check 'keep refuses what it cannot see now, and deletes nothing when it can be seen again' (@($unseen | Where-Object { $_.Code -ne 2 -or $_.Out -notmatch 'Nothing was remembered' }).Count -eq 0 -and (Text "$k\closed\App\settings.ini") -eq 'mine' -and (Text "$k\closed\one.ini") -eq 'mine' -and (Text "$k\away\real\App\settings.ini") -eq 'mine') "$(($unseen | ForEach-Object { $_.Out }) -join "`n")`n$($r.Out)"
    [void](AP -t local keep --forget)

    # What the folder's listing does not show: a file that is open, attributes, the same size and time. And many new files.
    Put "$k\d\same.dat" 'AAAA'; Put "$k\d\ro.ini" 'ro'; (Get-Item "$k\d\ro.ini").IsReadOnly = $true; Put "$k\d\plain.ini" 'plain'
    $s = Open-Log "$k\d\open.log" ''; $s.Close(); Put "$k\many\first.txt" 'first'
    [void](AP -t local keep "$k\d" "$k\many")
    $when = (Get-Item "$k\d\same.dat").LastWriteTimeUtc; Put "$k\d\same.dat" 'BBBB'; (Get-Item "$k\d\same.dat").LastWriteTimeUtc = $when
    (Get-Item "$k\d\ro.ini").IsReadOnly = $false; (Get-Item "$k\d\plain.ini").Attributes = 'Hidden'
    # Making and deleting so many files takes a minute or two where a virus scanner looks at each: only on a test machine.
    $many = if ($env:CI) { 20050 } else { Write-Host '  shortened: more than 20,000 new files only where CI is set, 50 here' -ForegroundColor Yellow; 50 }
    foreach ($n in 1..$many) { [IO.File]::Create("$k\many\cache$n.tmp").Close() }
    $s = [IO.File]::Open("$k\d\open.log", 'Append', 'Write', 'ReadWrite'); $s.Write((New-Object byte[] 5000), 0, 5000); $s.Flush()
    try { $r = AP -t local keep; $r2 = AP -t local keep --restore } finally { $s.Close() }
    Check 'keep sees a file its program still has open, changed attributes, and new content of the same size and time' ($r.Out -match 'changed open\.log' -and $r.Out -match 'attributes of ro\.ini' -and $r.Out -match 'attributes of plain\.ini' -and $r.Out -match 'changed same\.dat') $r.Out
    Check 'keep --restore puts those back' ($r2.Code -eq 0 -and (Text "$k\d\open.log") -eq 'start' -and (Text "$k\d\same.dat") -eq 'AAAA' -and (Get-Item "$k\d\ro.ini").IsReadOnly -and -not ((Get-Item "$k\d\plain.ini" -Force).Attributes -band 'Hidden')) "$($r2.Code) $($r2.Out)"
    Check "keep --restore removes every new file, however many ($many here)" (@([IO.Directory]::GetFiles("$k\many")).Count -eq 1) "$(@([IO.Directory]::GetFiles("$k\many")).Count) left`n$($r2.Out)"
    [void](AP -t local keep --forget)

    # The registry: a / in a key's name, and values whose length does not fit their type.
    $hkcu = [Microsoft.Win32.Registry]::CurrentUser
    $setExt = { param($sub, $value) $key = $hkcu.CreateSubKey("$filesKey\$sub"); $key.SetValue('Ext', $value); $key.Close() }
    $getExt = { param($sub) $key = $hkcu.OpenSubKey("$filesKey\$sub"); if ($key) { $key.GetValue('Ext'); $key.Close() } else { '(none)' } }
    & $setExt 'MIME\application/x-v' 'old'; & $setExt 'T\a/b' 'old'; & $setExt 'T\a\b' 'old'; & $setExt 'U\c/d' 'old'; & $setExt 'plain' 'old'
    "Windows Registry Editor Version 5.00`r`n`r`n[HKEY_CURRENT_USER\$filesKey\odd]`r`n`"a`"=dword:00000001`r`n`"odd0`"=hex(4):`r`n`"odd2`"=hex(4):01,02`r`n`"short`"=hex(b):01,00,00,00`r`n`"z`"=dword:00000001`r`n`r`n[HKEY_CURRENT_USER\$filesKey\odd\sub]`r`n`"q`"=dword:00000001`r`n" | Set-Content "$f\odd.reg" -Encoding Unicode
    [void](cmd /c "reg import `"$f\odd.reg`" >nul 2>&1")
    $oddWas = (cmd /c "reg query HKCU\$filesKey\odd /s") -join "`n"
    $r = AP -t local keep "HKCU\$filesKey\MIME\application/x-v" "HKCU\$filesKey\T\a/b" "HKCU\$filesKey\U\c/d" "HKCU/$($filesKey.Replace('\', '/'))/plain" "HKCU\$filesKey\odd"
    foreach ($sub in 'MIME\application/x-v', 'T\a/b', 'T\a\b', 'U\c/d', 'U\c\d', 'plain') { & $setExt $sub 'new' }
    [void](cmd /c "reg delete HKCU\$filesKey\odd /f >nul 2>&1")
    $r2 = AP -t local keep --restore
    $now = @('MIME\application/x-v', 'T\a/b', 'T\a\b', 'U\c/d', 'U\c\d', 'plain' | ForEach-Object { & $getExt $_ }) -join ' '
    Check 'keep: a / in a registry key written with \ belongs to its name, and no other key is touched' ($now -eq 'old old new old new old') "$now`n$($r.Out)`n$($r2.Out)"
    $oddNow = (cmd /c "reg query HKCU\$filesKey\odd /s") -join "`n"
    Check 'keep: registry values whose length does not fit their type come back as they were, and so does all the rest' ($r2.Code -eq 0 -and $oddWas -match 'odd2' -and $oddNow -eq $oddWas) "$($r2.Code) $($r2.Out)`nwas $oddWas`nnow $oddNow"
    [void](AP -t local keep --forget)

    # ------------------------------------------------------------------ changes
    $c = "$f\changes"; Put "$c\w\settings.ini" '12345'; Put "$c\w\same.txt" 'same'; Put "$c\w\del.txt" 'x'; Put "$c\outside\set\moved.txt" 'x'
    [void](AP -t local changes on "$c\w")
    Rename-Item "$c\w\settings.ini" 'settings.bak'; Put "$c\w\settings.ini" '1234567890'
    Put "$c\w\stage\app.dll" 'x'; Put "$c\w\cache\t.bin" 'x'; Start-Sleep -Milliseconds 500
    Rename-Item "$c\w\stage" 'final'; Move-Item "$c\w\cache" "$c\cache-out"; Move-Item "$c\outside\set" "$c\w\set"
    Rename-Item "$c\w\same.txt" 'same2.txt'; Rename-Item "$c\w\same2.txt" 'same.txt'; Remove-Item "$c\w\del.txt"; Put "$c\w\last.txt" 'x'
    Wait-Until { (AP -t local changes).Out -match 'last\.txt' } 20
    $r = AP -t local changes
    Check 'changes: a file renamed away and written anew has changed; it is not new' ($r.Out -match '(?m)^~ .*5B -> 10B\s+settings\.ini\s*$' -and $r.Out -match '(?m)^> .*settings\.bak  \(was settings\.ini\)') $r.Out
    Check 'changes: after a folder was renamed or moved, its files are listed where they are' ($r.Out -match '(?m)^\+ .*final\\app\.dll\s*$' -and $r.Out -match '(?m)^\+ .*set\\moved\.txt\s*$' -and $r.Out -notmatch 'stage\\|cache\\t\.bin' -and $r.Out -match '(?m)^- .*del\.txt') $r.Out
    Check 'changes: a file renamed and renamed back has not changed' ($r.Out -notmatch 'same\.txt') $r.Out
    Start-Sleep 1; $since = [Diagnostics.Stopwatch]::StartNew(); $r = AP -t local changes clear; $r2 = AP -t local changes; $since.Stop()
    Check 'changes clear: the time counts from there' ($r2.Out -match '^in ([\d.]+)(ms|s): 0 new, 0 changed' -and ($Matches[2] -eq 'ms' -or [double]$Matches[1] -le $since.Elapsed.TotalSeconds + 0.1)) "$($r2.Out) / $($since.Elapsed.TotalSeconds) s"
    foreach ($how in 'renamed', 'deleted') {
        if ($how -eq 'renamed') { Rename-Item "$c\w" 'w-old' } else { [IO.Directory]::Delete("$c\w", $true) }
        New-Item -ItemType Directory "$c\w" | Out-Null; Put "$c\w\b.txt" 'x'; Start-Sleep -Milliseconds 300
        $r = AP -t local changes; [void](AP -t local changes clear); Put "$c\w\c.txt" 'x'
        Wait-Until { (AP -t local changes).Out -match 'c\.txt' } 10
        $r2 = AP -t local changes
        Check "changes: the watched folder was $how and made again: said, and watched again after clear" ($r.Out -match 'is NOT watched any more' -and $r.Out -notmatch 'so much changed' -and $r2.Out -match '(?m)^\+ .*c\.txt' -and $r2.Out -notmatch 'INCOMPLETE') "$($r.Out)`n$($r2.Out)"
    }
    [void](AP -t local changes off)

    # ------------------------------------------------------------------ read --new, and what the person at the PC finds in the log
    Put "$f\new.log" "one`n"; [void](AP -t local read "$f\new.log" --new); [IO.File]::AppendAllText("$f\new.log", "ERROR boom`nthree`n")
    $r = AP -t local read "$f\new.log" --new --grep zebra; [IO.File]::AppendAllText("$f\new.log", "ERROR again`nfive`n"); $r2 = AP -t local read "$f\new.log" --new --grep ERROR
    Check 'read --new --grep: the new lines that do not match are counted, not denied' ($r.Out -match '0 of 2 new lines match' -and $r.Out -notmatch 'no new lines' -and $r2.Out -match '(?m)^ERROR again$' -and $r2.Out -match '1 of 2 new lines match') "$($r.Out)`n$($r2.Out)"
    [void](AP -t local follow "$f\new.log" --grep token); [void](AP -t local follow --off); [void](AP -t local stat "$f\new.log" --strings 'boom')
    $activity = @(Get-Content (Join-Path (Split-Path $Exe) 'agentprobe-activity.log') -Tail 100 -Encoding UTF8 -ErrorAction SilentlyContinue)
    Check 'stat --strings and follow are in the activity log on the target, as read is' (@($activity | Where-Object { $_.Contains("stat $f\new.log --strings boom") }).Count -eq 1 -and @($activity | Where-Object { $_.Contains("follow $f\new.log --grep token") }).Count -eq 1) (($activity | Select-Object -Last 8) -join "`n")

    # ------------------------------------------------------------------ bundle
    # Its `triage` asks the gateway and the name servers whether they answer: AP_NO_NETWORK=1 leaves this part out.
    if ($env:AP_NO_NETWORK) { Write-Host '  skipped: bundle (AP_NO_NETWORK)' -ForegroundColor Yellow }
    else {
        $b = "$f\blogs"; $live = Open-Log "$b\open.log" 'xyz'; Put "$b\hidden.log" 'x'; (Get-Item "$b\hidden.log").Attributes = 'Hidden'
        Put "$b\locked.log" ('x' * 100000); $alone = [IO.File]::Open("$b\locked.log", 'Open', 'ReadWrite', 'ReadWrite'); $alone.Lock(90000, 100)
        Put "$f\gone.log" 'x'; [void](AP -t local follow "$f\gone.log"); Remove-Item "$f\gone.log"
        $dumps = @('My.App.exe.11.dmp', 'MyOther.exe.12.dmp')
        Put "$f\kept.ini" 'x'; [void](AP -t local keep "$f\kept.ini")   # so that the session has made its workspace, where dumps lie
        $space = @(Get-ChildItem (Join-Path $env:TEMP 'agentprobe') -Directory -Filter 'work-*' -ErrorAction SilentlyContinue | Sort-Object CreationTime -Descending)[0].FullName
        if ($space) { $dumps | ForEach-Object { Put "$space\$_" 'dump' } }
        try { $r = AP -t local bundle My.App --logs $b --since 1h --no-screens -o "$f\bundle.zip" } finally { $alone.Close(); $live.Close() }
        $un = "$f\bundle"; if (Test-Path "$f\bundle.zip") { Expand-Archive "$f\bundle.zip" $un }
        Check 'bundle --logs: the log a program has open, and a hidden one, are in it' ((Text "$un\logs\open.log") -eq 'startxyz' -and (Test-Path "$un\logs\hidden.log")) $r.Out
        Check 'bundle: a file that could be read only in part is left out as it says, and not in the zip by half' ($r.Out -match 'LEFT OUT .*locked\.log' -and $r.Out -match 'LEFT OUT .*gone\.log: is gone' -and -not (Test-Path "$un\logs\locked.log")) $r.Out
        Check 'bundle My.App: its dumps, not those of every program with "My" in its name' ($space -and (Test-Path "$un\dumps\My.App.exe.11.dmp") -and -not (Test-Path "$un\dumps\MyOther.exe.12.dmp")) "workspace $space`n$($r.Out)"
    }
}
finally {
    [void](AP -t local keep --forget); [void](AP -t local end); [void](AP stop)
    Allow "$f\closed"; Allow "$f\keep\closed"
    $filesLinks | Where-Object { [IO.Directory]::Exists($_) -or (Get-Item $_ -Force -ErrorAction SilentlyContinue) } | ForEach-Object { try { [IO.Directory]::Delete($_) } catch { } }   # the link, not what it leads to
    [void](cmd /c "reg delete HKCU\$filesKey /f >nul 2>&1")
    Remove-Item (Join-Path $env:LOCALAPPDATA 'agentprobe-fixfiles') -Recurse -Force -ErrorAction SilentlyContinue
    $env:AGENTPROBE_INSTANCE = $filesInstance; $env:AGENTPROBE_PORT = $filesPort
}
