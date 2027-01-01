# Checks of a session on the shared PC: what push leaves there, what is added to answers (followed logs, hung windows,
# crashes), what end does to running commands, and how a session comes back. One share of its own, which starts the way it
# does after a restart (`share --resume`), so that no approval and no network search is needed.
$scInstance = $env:AGENTPROBE_INSTANCE; $scPort = $env:AGENTPROBE_PORT; $scCheck = $env:AGENTPROBE_NO_UPDATE_CHECK; $scTarget = $env:AGENTPROBE_TARGET; $scTemp = $env:TEMP; $scTmp = $env:TMP
$env:AGENTPROBE_INSTANCE = 'fixsession'; $env:AGENTPROBE_PORT = '47980'; $env:AGENTPROBE_NO_UPDATE_CHECK = '1'; $env:AGENTPROBE_TARGET = $null
$scStates = 'fixsession', 'fixsessionshare' | ForEach-Object { Join-Path $env:LOCALAPPDATA "agentprobe-$_" }
$sc = Join-Path $work 'session-checks'; $sct = Join-Path $sc 'temp'; New-Item -ItemType Directory $sc, $sct | Out-Null
$scId = [Guid]::NewGuid().ToString('N').Substring(0, 8); $scMe = '*' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$scShare = $null; $scDenied = @()
if (-not ('ApVerify.SharedPc' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'standin.cs') -ReferencedAssemblies System.Core, System.Web.Extensions }
function Rig { AP -t session-rig @args }
function Start-Rig([string[]]$arguments) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo $Exe, ((@('-t', 'session-rig') + $arguments | ForEach-Object { Quote $_ }) -join ' ')
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($psi); $script:extra += $p
    return $p
}
# The run number of a command that runs there now, once it does.
function Wait-Run([string]$text) { $script:scRun = ''; Wait-Until { $script:scRun = [regex]::Match((Rig history).Out, "(?m)^(\d+)\s.*\srunning\s.*$text").Groups[1].Value; $script:scRun } 20; $script:scRun }
function Deny-Reading([string]$path) { & icacls $path /deny "${scMe}:(RD)" | Out-Null; $script:scDenied += $path }
function Sddl([string]$path) { (Get-Acl -LiteralPath $path).GetSecurityDescriptorSddlForm('Access') }

Push-Location $sc
try {
    $scStates | Where-Object { Test-Path $_ } | ForEach-Object { Remove-Item $_ -Recurse -Force }
    [void](AP list)

    # ---- coming back: the file a session resumes from
    Add-Type -AssemblyName System.Security
    $mine = [Security.Cryptography.CngKey]::Import([Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes("$($scStates[0])\controller.key"), $null, 'CurrentUser'), [Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
    $p = New-Object Security.Cryptography.CngKeyCreationParameters; $p.ExportPolicy = [Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
    $its = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256, [NullString]::Value, $p)
    $keyStart = [byte[]]@(0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04)
    $now = [DateTime]::UtcNow.Ticks
    $state = @{
        reason = 'elevate'; lastRun = 8; history = @("7`t$now`t$now`t`t`texec before-it", "8`t$now`t$now`t`t`televate"); label = 'session-rig'; lang = 'en'; expiresUtc = [DateTime]::UtcNow.AddHours(1).ToString('o')
        controllerKey = [Convert]::ToBase64String([byte[]]($keyStart + $mine.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)[8..71])); controllerHost = '127.0.0.1'; controllerPort = [int]$env:AGENTPROBE_PORT
        targetKey = [Convert]::ToBase64String($its.Export([Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob))
    } | ConvertTo-Json
    $resume = "$($scStates[1])\resume.bin"; New-Item -ItemType Directory $scStates[1] -Force | Out-Null
    $resumeBytes = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($state), $null, 'CurrentUser'); [IO.File]::WriteAllBytes($resume, $resumeBytes)
    $held = [IO.File]::Open($resume, 'Open', 'Read', 'Write, Delete')   # another program has it: it cannot be read now, but deleted
    $env:AGENTPROBE_INSTANCE = 'fixsessionshare'
    try { $r = AP share --resume } finally { $held.Dispose(); $env:AGENTPROBE_INSTANCE = 'fixsession' }
    Check 'share --resume: a state file that cannot be read now is left there, and the message says that' ($r.Code -eq 1 -and (Test-Path $resume) -and $r.Out.Contains('resume.bin')) "$($r.Code) $($r.Out) still there: $(Test-Path $resume)"
    [IO.File]::WriteAllBytes($resume, $resumeBytes)

    # Files on their way in that an earlier share, which was killed, has left; one is of a push that may still run.
    $oldPart = "$sct\agentprobe-up-$([Guid]::NewGuid().ToString('N')).tmp"; $newPart = "$sct\agentprobe-up-$([Guid]::NewGuid().ToString('N')).tmp"; $notOurs = "$sct\agentprobe-notes.tmp"
    Set-Content $oldPart, $newPart, $notOurs x; foreach ($f in $oldPart, $notOurs) { (Get-Item $f).LastWriteTimeUtc = [DateTime]::UtcNow.AddDays(-4) }
    $env:AGENTPROBE_INSTANCE = 'fixsessionshare'; $env:TEMP = $sct; $env:TMP = $sct
    try { $scShare = Start-Minimized $Exe @('share', '--resume') } finally { $env:AGENTPROBE_INSTANCE = 'fixsession'; $env:TEMP = $scTemp; $env:TMP = $scTmp }
    $script:extra += $scShare
    Wait-Until { (AP list).Out -match '(?m)^session-rig\s' -or $scShare.HasExited } 40
    if ((AP list).Out -notmatch '(?m)^session-rig\s') { Check 'the target for the session checks connects' $false (AP list).Out; return }
    $h = Rig history; $r = Rig result 7
    Check 'after elevate, history and result say that, not "update" or "reboot"' ($h.Out -match '(?m)^7\s.*no longer followed after elevate' -and $h.Out -match '(?m)^8\s.*elevated' -and $h.Out -notmatch 'update|reboot' -and $r.Out -match 'administrator rights') "$($h.Out)`n$($r.Out)"
    Check 'result: a run that a restart cut off is not a success (exit 1)' ($r.Code -eq 1) "$($r.Code) $($r.Out)"
    Wait-Until { -not (Test-Path $oldPart) } 10
    Check 'what a push that was cut off left in %TEMP% days ago goes at the next start; a new one and other files stay' (-not (Test-Path $oldPart) -and (Test-Path $newPart) -and (Test-Path $notOurs)) ((Get-ChildItem $sct).Name -join ', ')

    # ---- a window that stops responding. Off the screen, never active, and the program ends by itself.
    $hangDir = Join-Path $sc 'hang'; New-Item -ItemType Directory $hangDir | Out-Null; Set-Content "$hangDir\hang" x
    Add-Type -ReferencedAssemblies System.Windows.Forms, System.Drawing -OutputAssembly "$sc\aphang$scId.exe" -OutputType WindowsApplication -TypeDefinition @'
using System; using System.Drawing; using System.IO; using System.Threading; using System.Windows.Forms;
class Quiet : Form {
  protected override bool ShowWithoutActivation { get { return true; } }
  protected override CreateParams CreateParams { get { var c = base.CreateParams; c.ExStyle |= 0x08000080; return c; } } // WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW
  static void Main(string[] a) {
    var until = DateTime.UtcNow.AddMinutes(3);
    var f = new Quiet { Text = "AP session hang", StartPosition = FormStartPosition.Manual, Bounds = new Rectangle(-3000, -3000, 200, 100), ShowInTaskbar = false };
    f.Show(); Application.DoEvents();
    while (DateTime.UtcNow < until) { if (!File.Exists(a[0] + "\\hang")) Application.DoEvents(); Thread.Sleep(50); }
  }
}
'@
    $hung = Start-Process "$sc\aphang$scId.exe" -ArgumentList "`"$hangDir`"" -PassThru -WindowStyle Hidden; $script:extra += $hung
    $hungSince = [Diagnostics.Stopwatch]::StartNew()

    # ---- push
    $there = Join-Path $sc 'shared'; New-Item -ItemType Directory $there | Out-Null
    & icacls $there /grant '*S-1-5-32-546:(OI)(CI)(RX)' | Out-Null   # what the folder gives to others (here: Guests) a file pushed into it has to give too
    Set-Content "$there\reference.txt" x; Set-Content "$there\own.txt" 'before'; & icacls "$there\own.txt" /inheritance:d /remove '*S-1-5-32-546' | Out-Null; $own = Sddl "$there\own.txt"
    $from = Join-Path $sc 'from'; New-Item -ItemType Directory $from | Out-Null; Set-Content "$from\file.txt" 'after'; [IO.File]::WriteAllText("$from\script.ps1", "'$([char]0xE9)'")
    $a = Rig push "$from\file.txt" "$there\new.txt"; $b = Rig push "$from\script.ps1" "$there\script.ps1"; $c = Rig push "$from\file.txt" "$there\own.txt"
    $want = Sddl "$there\reference.txt"; $new = Sddl "$there\new.txt"; $script1 = Sddl "$there\script.ps1"
    Check 'push: a new file has the permissions of its folder, also a script that got a byte-order mark' ($a.Code -eq 0 -and $b.Code -eq 0 -and $new -eq $want -and $script1 -eq $want) "wanted $want`nfile   $new`nscript $script1"
    Check 'push: a file that is replaced keeps its own permissions, and nothing else is left in the folder' ($c.Code -eq 0 -and (Get-Content "$there\own.txt") -eq 'after' -and (Sddl "$there\own.txt") -eq $own -and @(Get-ChildItem $there -Force).Count -eq 4) "was $own`nis  $(Sddl "$there\own.txt")`n$((Get-ChildItem $there -Force).Name -join ', ')"

    $app = Join-Path $sc 'app'; $dist = Join-Path $sc 'dist'; New-Item -ItemType Directory $app, $dist, "$app\closed" | Out-Null
    Set-Content "$dist\a.txt", "$dist\z.txt" 'new'; Set-Content "$app\a.txt", "$app\z.txt", "$app\closed\in.txt" 'old'
    $lock = [IO.File]::Open("$app\z.txt", 'Open', 'Read', 'Read')
    try { $r = Rig push $dist $app } finally { $lock.Dispose() }
    Check 'push of a folder that fails halfway says how many of its files are there already' ($r.Code -ne 0 -and (Get-Content "$app\a.txt") -eq 'new' -and $r.Out -match 'NOT as it was: 1 of its 2 files are there already') "$($r.Code) $($r.Out)"
    Deny-Reading "$app\closed"
    $r = Rig push $dist $app
    Check 'push into a folder with one below that cannot be read succeeds, and the count says what it lacks' ($r.Code -eq 0 -and (Get-Content "$app\z.txt") -eq 'new' -and $r.Out -match 'holds at least 2 files; 1 folder in it could NOT be read: closed\\') "$($r.Code) $($r.Out)"

    # ---- a hung window is told of until somebody was told
    if ($hungSince.ElapsedMilliseconds -lt 7000) { Start-Sleep -Milliseconds (7000 - $hungSince.ElapsedMilliseconds) }
    $note = "aphang$scId\.exe \(pid $($hung.Id)\) window .* is NOT RESPONDING"
    $seen = @($a, $b, $c, $r | Where-Object { $_.Out -match $note }).Count   # it may have hung long enough before this already
    $r = Rig windows 'no window is called this'; $r2 = Rig exec 'Write-Output one'
    Check 'a hung window that `windows` was not asked about is told of with that answer, once' ($seen + [int]($r.Out -match $note) -eq 1 -and $r2.Out -notmatch $note) "before: $seen`n$($r.Out)`n$($r2.Out)"
    Remove-Item "$hangDir\hang"; Start-Sleep -Seconds 4; Set-Content "$hangDir\hang" x; $hungSince.Restart()   # it answers for a while, and hangs again. No command until that is so.

    # ---- meanwhile: a PC of another version; what the next part needs
    $pc = New-Object ApVerify.SharedPc ([int]$env:AGENTPROBE_PORT), 'OLD-PC', 'idold'; $pc.Info['ver'] = '0.1.0'; $pc.Connect()
    Wait-Until { (AP list).Out -match '(?m)^OLD-PC\s' } 20
    $r = AP -t OLD-PC exec x; $r2 = AP -t OLD-PC exec x; $pc.Drop()
    Check 'a PC with another version of agentprobe: said with the first command there, once' ($r.Out -match 'OLD-PC runs agentprobe 0\.1\.0, this PC \d' -and $r2.Out -notmatch '0\.1\.0') "$($r.Out)`n$($r2.Out)"
    $logs = Join-Path $sc 'logs'; New-Item -ItemType Directory $logs | Out-Null
    Set-Content "$logs\app.log" 'start'; Set-Content "$logs\big.log" 'start'; Set-Content "$logs\closed.log" 'start'; Deny-Reading "$logs\closed.log"
    $flood = "INFO nothing`n" * 200050
    if ($hungSince.ElapsedMilliseconds -lt 8000) { Start-Sleep -Milliseconds (8000 - $hungSince.ElapsedMilliseconds) }
    $r = Rig exec 'Write-Output two'
    Check 'a window that answered and hung again between two commands is told of again' ($r.Out -match $note) $r.Out
    Stop-Process -Id $hung.Id -Force

    # ---- follow
    $r = Rig follow "$logs\closed.log" --grep ERROR
    Check 'follow: a log that cannot be read is refused' ($r.Code -ne 0 -and $r.Out -match 'cannot be read.*Nothing is followed') "$($r.Code) $($r.Out)"
    [void](Rig follow "$logs\app.log" --grep 'ERROR|^(a+)+$'); [void](Rig follow "$logs\big.log" --grep ERROR)
    Add-Content "$logs\app.log" (('a' * 60 + '!'), ('x' * 5000 + " ERROR far-$scId"))
    $r = Rig exec 'Write-Output one'
    Check 'follow: a line the pattern takes too long on is said, and the others are still checked, to their end' ($r.Out -match '1 of the lines could NOT be checked' -and $r.Out -match 'gained 2 lines .* 1 matching') $r.Out
    Add-Content "$logs\app.log" (@("ERROR first-$scId") + @(1..250 | ForEach-Object { "INFO $_" })); [IO.File]::AppendAllText("$logs\big.log", $flood + "ERROR late-$scId`n")
    $r = Rig exec 'Write-Output one'; $r2 = Rig exec 'Write-Output two'
    Check 'follow: the command it names for all the lines really has them' ($r.Out -match "first-$scId" -and $r.Out -match 'app\.log" --grep "[^"]+"` has them all') $r.Out
    Check 'follow: of very many new lines it says how many were looked at, and the rest comes next' ($r.Out -match 'only the first 200000 new lines were looked at' -and $r.Out -notmatch "late-$scId" -and $r2.Out -match "late-$scId") "$($r.Out)`n$($r2.Out)"
    Add-Content "$logs\app.log" "ERROR tail-$scId"; Move-Item "$logs\app.log" "$logs\app.1.log"; Set-Content "$logs\app.log" (@(1..400 | ForEach-Object { "INFO new $_" }) + "ERROR fresh-$scId")
    $r = Rig exec 'Write-Output one'
    Check 'follow: a rotated log is read to its end under its new name, and the new one from its first line' ($r.Out -match "tail-$scId" -and $r.Out -match "fresh-$scId" -and $r.Out -notmatch "first-$scId") $r.Out
    Add-Content "$logs\app.log" "ERROR lost-$scId"; Remove-Item "$logs\app.log"; Set-Content "$logs\app.log" "ERROR anew-$scId"
    $r = Rig exec 'Write-Output one'
    Check 'follow: where the end of the old log is gone, that is said' ($r.Out -match "anew-$scId" -and $r.Out -match 'started anew: whatever was written before that.* NOT seen') $r.Out
    # An answer that nobody gets any more takes no note with it.
    $cut = Start-Rig @('exec', "Start-Sleep 60 # cut-$scId"); $no = Wait-Run "cut-$scId"
    $waited = Rig result $no --wait 1s
    Check 'result --wait: a run that is still going when the time is up is exit 124' ($no -and $waited.Code -eq 124 -and $waited.Out -match 'still running') "$($waited.Code) $($waited.Out)"
    Add-Content "$logs\app.log" "ERROR unheard-$scId"; $cut.Kill(); Start-Sleep -Milliseconds 300
    Wait-Until { (Rig result $no).Out -notmatch 'still running' } 20
    $r = Rig exec 'Write-Output one'
    Check 'follow: a line that came during a command that was cut off is told with the next one' ($no -and $r.Out -match "unheard-$scId") $r.Out
    [void](Rig keep "$logs\app.log"); Add-Content "$logs\app.log" "ERROR during-$scId"; $r = Rig exec 'Write-Output one'; $b = Rig keep --restore; $r2 = Rig exec 'Write-Output two'
    Check 'follow: lines that keep --restore brought back are not news' ($r.Out -match "during-$scId" -and $b.Code -eq 0 -and "$($b.Out)$($r2.Out)" -notmatch "(anew|unheard)-$scId|NOT seen") "$($b.Out)`n$($r2.Out)"
    [void](Rig follow --off)

    # ---- a crash of one program is not hidden by a question about another
    Add-Type -OutputAssembly "$sc\apcrash$scId.exe" -OutputType ConsoleApplication -TypeDefinition 'public static class P { public static void Main() { throw new System.InvalidOperationException("apverify crash"); } }'
    $p = Start-Process "$sc\apcrash$scId.exe" -WindowStyle Hidden -PassThru; [void]$p.WaitForExit(30000)
    Wait-Until { @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1000, 1026; StartTime = (Get-Date).AddMinutes(-2) } -ErrorAction SilentlyContinue | Where-Object { $_.ToXml().Contains("apcrash$scId") }).Count -ge 2 } 30
    $r = Rig crashes --since 1h NoSuchApp; $r2 = Rig exec 'Write-Output one'
    Check 'crashes: asked about another program, the answer still has the crash that was logged meanwhile, once' ($r.Out -match "Windows logged this .*apcrash$scId" -and $r2.Out -notmatch "apcrash$scId") "$($r.Out)`n$($r2.Out)"

    # ---- commands and their record
    $pipe = New-Object IO.Pipes.NamedPipeClientStream '.', "agentprobe-$env:USERNAME-fixsession", 'InOut'; $pipe.Connect(5000)
    try {
        $line = [Text.Encoding]::UTF8.GetBytes('{"op":"run","target":"session-rig","tool":"ps","args":["--not-known-here"]}' + "`n"); $pipe.Write($line, 0, $line.Length); $pipe.Flush()
        $answer = (New-Object IO.StreamReader $pipe).ReadToEnd()
    } finally { $pipe.Dispose() }
    Check 'an option only a newer developer PC knows is refused on the target too' ($answer -match '--not-known-here' -and $answer -match '"code":2') $answer
    $r = Rig http --method; $r2 = Rig history --as-steps
    Check 'history --as-steps: a command that was refused for its arguments is one that failed, not the end of the list' ($r.Code -ne 0 -and $r2.Code -eq 0 -and $r2.Out -match '^# \d+ steps') "$($r2.Code) $($r2.Out)"
    [void](Rig watch start "none-$scId.exe`n2026-01-01 00:00:00  forged-$scId"); [void](Rig watch stop); $log = @("$(Split-Path $Exe)\agentprobe-activity.log", "$($scStates[1])\logs\agentprobe-activity.log" | Where-Object { Test-Path $_ } | ForEach-Object { Get-Content $_ -Encoding UTF8 })
    Check 'activity log: a command with a line break in it is one line there' (@($log -match "forged-$scId").Count -ge 1 -and @($log -match "^2026-01-01 .*forged-$scId").Count -eq 0) (($log -match "forged-$scId") -join "`n")
    Check 'activity log: the name of the developer PC is the one it says itself once it is connected' ([bool]($log -match "the developer PC connected now is $([regex]::Escape($env:COMPUTERNAME)) \(")) (($log | Select-Object -Last 12) -join "`n")
    $dir = (Rig exec 'Write-Output "dir=$PWD"').Out -replace '(?s).*?dir=([^\n]+).*', '$1'
    if ($dir -like "$sct\agentprobe\work-*") { Remove-Item -LiteralPath $dir -Recurse -Force }
    $r = Rig exec 'Write-Output "dir=$PWD"'
    Check 'a workspace that something deleted is made again, and that is said' ($r.Code -eq 0 -and $r.Out.Contains("dir=$dir") -and $r.Out -match 'had been deleted') "$dir`n$($r.Code) $($r.Out)"

    # ---- end
    $p = Start-Rig @('exec', "`$null = 'last-$scId'; Set-Content '$sc\pid.txt' `$PID; Start-Sleep 90"); $no = Wait-Run "last-$scId"; Wait-Until { Test-Path "$sc\pid.txt" } 20
    $r = Rig end; $runs = Get-Process -Id ([int](Get-Content "$sc\pid.txt")) -ErrorAction SilentlyContinue
    Check 'end stops a command that is still running, and says so' ($r.Code -eq 0 -and $r.Out -match '1 running command stopped' -and -not $runs) "$($r.Code) $($r.Out) still runs: $([bool]$runs)"
    [void]$scShare.WaitForExit(20000)
}
finally {
    Pop-Location
    Get-ChildItem "$env:LOCALAPPDATA\CrashDumps" -Filter "apcrash$scId*" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue   # where Windows keeps dumps
    foreach ($path in $scDenied) { & icacls $path /remove:d $scMe | Out-Null }
    [void](AP stop)
    if ($scShare -and -not $scShare.HasExited) { Stop-Process -Id $scShare.Id -Force; [void]$scShare.WaitForExit(5000) }
    $env:AGENTPROBE_INSTANCE = $scInstance; $env:AGENTPROBE_PORT = $scPort; $env:AGENTPROBE_NO_UPDATE_CHECK = $scCheck; $env:AGENTPROBE_TARGET = $scTarget; $env:TEMP = $scTemp; $env:TMP = $scTmp
    $scStates | Where-Object { Test-Path $_ } | ForEach-Object { Remove-Item $_ -Recurse -Force -ErrorAction SilentlyContinue }
}
