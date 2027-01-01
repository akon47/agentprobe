# ui, screenshot and record: what they left out, mixed up between two controls, two windows or two agents, or said about
# something else. The windows used here are of one helper program of this file, lie outside the desktop and never take the
# focus; what needs the real mouse or a picture of the screen runs only without -SkipInput.
$uiInstance = $env:AGENTPROBE_INSTANCE; $uiPort = $env:AGENTPROBE_PORT
$env:AGENTPROBE_INSTANCE = 'fix-ui-checks'; $env:AGENTPROBE_PORT = '50081'
$u = Join-Path $work 'ui'; New-Item -ItemType Directory $u | Out-Null
$uiTag = [Guid]::NewGuid().ToString('N').Substring(0, 8)
Add-Type -Namespace ApVerify -Name Halt -MemberDefinition '[DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr p); [DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr p);'
@'
param([string]$tag, [string]$kind)
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
Add-Type -Namespace H -Name W -MemberDefinition '[DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow(); [DllImport("user32.dll")] public static extern int GetWindowLong(IntPtr h, int i); [DllImport("user32.dll")] public static extern int SetWindowLong(IntPtr h, int i, int v); [DllImport("user32.dll")] public static extern uint SetWindowDisplayAffinity(IntPtr h, uint a);'
$script:mine = @()
function Show([string]$title, [string]$body, [int]$width = 300, [int]$height = 300, [int]$left = -20000, [int]$top = -20000, [bool]$front = $false) {
    if ($left -lt -10000) { $left += 800 * $script:mine.Count }   # none over another
    $w = [Windows.Markup.XamlReader]::Parse("<Window xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml' Title='$title $tag' Width='$width' Height='$height' Left='$left' Top='$top' Topmost='$front' WindowStartupLocation='Manual' ShowActivated='False' ShowInTaskbar='False'>$body</Window>")
    $w.Add_SourceInitialized({ param($s, $e) $h = (New-Object Windows.Interop.WindowInteropHelper $s).Handle; [void][H.W]::SetWindowLong($h, -20, [H.W]::GetWindowLong($h, -20) -bor 0x08000000); $script:mine += $h })
    $w.Show(); $w
}
# closed at once should a window of it get the focus after all, and after 3 minutes in any case
$end = [DateTime]::UtcNow.AddMinutes(3)
$t = New-Object Windows.Threading.DispatcherTimer; $t.Interval = [TimeSpan]::FromMilliseconds(100)
$t.Add_Tick({ if ($script:mine -contains [H.W]::GetForegroundWindow() -or [DateTime]::UtcNow -gt $end) { [Environment]::Exit(7) } }); $t.Start()
if ($kind -eq 'screen') {   # only without -SkipInput: windows that can be seen, for the real mouse
    $hidden = Show 'Hidden' '<Grid/>' 200 200 640 500 $true; [void][H.W]::SetWindowDisplayAffinity($script:mine[-1], 0x11)
    [void](Show 'Over' "<Grid Background='White'/>" 300 300 590 450 $true)
}
if ($kind -in 'main', 'screen') {
    $rows = Show $(if ($kind -eq 'main') { 'Rows' } else { 'Seen' }) "<DockPanel><TextBlock x:Name='state' DockPanel.Dock='Top' Text='none'/><ListBox x:Name='list' VirtualizingPanel.IsVirtualizing='False'><ListBox.ItemTemplate><DataTemplate><DockPanel Height='24'><Button Content='Remove' AutomationProperties.AutomationId='Rm' DockPanel.Dock='Right'/><TextBlock Text='{Binding}'/></DockPanel></DataTemplate></ListBox.ItemTemplate></ListBox></DockPanel>" 300 300 $(if ($kind -eq 'main') { -20000 } else { 60 }) $(if ($kind -eq 'main') { -20000 } else { 60 }) ($kind -ne 'main')
    $list = $rows.FindName('list'); $state = $rows.FindName('state'); $items = New-Object 'Collections.ObjectModel.ObservableCollection[string]'
    1..20 | ForEach-Object { $items.Add("item $_") }; $list.ItemsSource = $items
    $list.AddHandler([Windows.Controls.Primitives.ButtonBase]::ClickEvent, [Windows.RoutedEventHandler] { param($s, $e) $state.Text = 'removed ' + $e.OriginalSource.DataContext })
    $list.UpdateLayout(); $list.ScrollIntoView($items[11])
}
if ($kind -eq 'main') {
    $fields = Show 'Fields' "<StackPanel><Button x:Name='fail' Content='Fail'/><Button x:Name='retitle' Content='Retitle'/><TextBlock Text='PlainText'/><TextBox x:Name='one'/><TextBox x:Name='two'/><TextBlock x:Name='err' TextWrapping='Wrap'/></StackPanel>"
    $one = $fields.FindName('one'); $two = $fields.FindName('two'); $err = $fields.FindName('err')
    $one.ClearValue([Windows.FrameworkElement]::NameProperty); $two.ClearValue([Windows.FrameworkElement]::NameProperty) # without an id, as in many apps
    $long = 'Saving the document failed because the server closed the connection while it was being written, code E-'
    $err.Text = $long + '1000-ALPHA'
    $one.Add_TextChanged({ $two.Text = 'copy of ' + $one.Text })
    $fields.FindName('fail').Add_Click({ $err.Text = $long + '4711-ZULU' })
    $fields.FindName('retitle').Add_Click({ $fields.Title = 'Fields other ' + $tag })

    $many = Show 'Many' "<DockPanel><Button x:Name='edit' Content='Edit last' DockPanel.Dock='Top'/><ListBox x:Name='list'/></DockPanel>" 300 700
    $lines = New-Object 'Collections.ObjectModel.ObservableCollection[string]'; 1..15 | ForEach-Object { $lines.Add("line $_") }; $many.FindName('list').ItemsSource = $lines
    $many.FindName('edit').Add_Click({ $lines[13] = 'line 14 edited' })

    # Two that draw with GDI: WPF does not draw a window outside the desktop at all times (a screen that is off, a locked session).
    Add-Type -ReferencedAssemblies System.Windows.Forms, System.Drawing -TypeDefinition 'using System.Drawing; using System.Windows.Forms; public class Quiet : Form { protected override bool ShowWithoutActivation { get { return true; } } protected override CreateParams CreateParams { get { var p = base.CreateParams; p.ExStyle |= 0x08000000; return p; } } public Quiet(string title, int left, int width, int height) { Text = title; StartPosition = FormStartPosition.Manual; ShowInTaskbar = false; Bounds = new Rectangle(left, -20000, width, height); BackColor = Color.White; DoubleBuffered = true; } }'
    $paint = New-Object Quiet "Paint $tag", -12000, 700, 500; $paper = New-Object Windows.Forms.Panel; [Windows.Forms.Control].GetProperty('DoubleBuffered', [Reflection.BindingFlags]'NonPublic,Instance').SetValue($paper, $true, $null) <# or a picture can show it erased and not drawn yet #>; $paper.AccessibleName = 'paper'; $paper.SetBounds(50, 50, 500, 300); $paint.Controls.Add($paper)
    $paper.Add_Paint({ param($s, $e) $e.Graphics.FillRectangle([Drawing.Brushes]::Black, 100, 100, 3, 3) })
    $busy = New-Object Quiet "Busy $tag", -11000, 300, 200; $script:n = 0
    $busy.Add_Paint({ param($s, $e) $e.Graphics.FillRectangle([Drawing.Brushes]::Red, ($script:n * 20) % 200, 20, 60, 60) })
    $paint.Show(); $busy.Show(); $script:mine += $paint.Handle; $script:mine += $busy.Handle
    $b = New-Object Windows.Threading.DispatcherTimer; $b.Interval = [TimeSpan]::FromMilliseconds(60)
    $b.Add_Tick({ $script:n++; $busy.Invalidate(); $busy.Update() }); $b.Start()
} elseif ($kind -eq 'slow') {
    # a button whose action comes back only when its handler is through, as with the classic controls
    Add-Type -ReferencedAssemblies PresentationFramework, PresentationCore, WindowsBase, UIAutomationProvider, UIAutomationTypes, System.Xaml -TypeDefinition 'using System.Windows.Automation.Peers; using System.Windows.Automation.Provider; using System.Windows.Controls; public class Blocking : Button { protected override AutomationPeer OnCreateAutomationPeer() { return new Peer(this); } class Peer : ButtonAutomationPeer, IInvokeProvider { public Peer(Button b) : base(b) { } void IInvokeProvider.Invoke() { System.Threading.Thread.Sleep(9000); } } }'
    $slow = Show 'Slow' "<StackPanel/>"; $block = New-Object Blocking; $block.Content = 'Block'; [void]$slow.Content.Children.Add($block)
}
[IO.File]::WriteAllText((Join-Path $PSScriptRoot "ready-$kind"), 'x')
[Windows.Threading.Dispatcher]::Run()
'@ | Set-Content -Encoding UTF8 (Join-Path $u 'windows.ps1')
function Open-Windows([string]$kind) {
    $p = Start-Minimized 'powershell.exe' @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', (Join-Path $u 'windows.ps1'), '-tag', $uiTag, '-kind', $kind)
    $script:extra += $p; $p
}
function Wait-Windows([string]$kind) { [void](Wait-Until { Test-Path (Join-Path $u "ready-$kind") } 30) }
try {
    $helper = Open-Windows 'main'; $slow = Open-Windows 'slow'; Wait-Windows 'main'; Wait-Windows 'slow'
    $rows = "Rows $uiTag"; $fields = "Fields $uiTag"
    [void](AP -t local ui $rows --diff)   # from here on there is a session, which remembers what was listed
    [void](Wait-Until { (AP -t local ui $rows --items).Out -match 'item 12' } 15)

    # ------------------------------------------------------------------ which control is meant
    $seen = (AP -t local ui $rows --items).Out; $first = [regex]::Match($seen, '(?s)item (\d+)"(?:(?!item ).)*?#Rm').Groups[1].Value
    $r = AP -t local ui click '#Rm' --window $rows --no-watch; $r2 = AP -t local ui get '#state' --window $rows
    Check 'ui click: of several controls with one id the first that is in sight is meant, not one that is scrolled away' ([int]$first -gt 1 -and $r.Code -eq 0 -and $r2.Out -match "removed item $first\b" -and $r.Out -match 'off-screen are not counted') "first $first`n$($r.Out)`n$($r2.Out)"
    $r = AP -t local ui get Remove --nth 18 --window $rows
    Check 'ui --nth: a number past the ones in sight says how many are not' ($r.Code -ne 0 -and $r.Out -match 'more are off-screen') $r.Out
    $r = AP -t local ui get 'item 1' --window $rows
    Check 'ui: an exact name that is scrolled away comes before a part of another name that is in sight' ($r.Out -match '"item 1"') $r.Out
    $r = AP -t local ui click Save As --window "NoSuchWindow$uiTag"; $r2 = AP -t local ui click '' --window "NoSuchWindow$uiTag"; $r3 = AP -t local ui get '#' --window $fields
    Check 'ui <verb>: words left over are refused with the quoted form, and so is an empty name' ($r.Code -eq 2 -and $r.Out -match 'ui click "Save As"' -and $r2.Code -eq 2 -and $r2.Out -match 'is empty' -and $r3.Code -eq 2 -and $r3.Out -match 'is empty') "$($r.Out)`n$($r2.Out)`n$($r3.Out)"
    $r = AP -t local ui get Text:1 --window $fields
    Check 'ui Text:N: the text inside a button is not counted, as it is not listed' ($r.Out -match '"PlainText"') $r.Out

    # ------------------------------------------------------------------ what a listing finds and compares
    $r = AP -t local ui $fields --grep '^Button'; $r2 = AP -t local ui $fields --grep 'E-\d+-ALPHA$|ALPHA"'
    Check 'ui --grep: ^ is the start of a line as printed, and what a line cuts off is found and shown' ($r.Out -match '(?m)^Button "Fail"' -and $r2.Out -match 'past the cut: .*E-1000-ALPHA') "$($r.Out)`n$($r2.Out)"
    $r = AP -t local ui $fields --max 2000000000
    Check 'ui --max: a large number lists the window' ($r.Code -eq 0 -and $r.Out -match 'Button "Retitle"') $r.Out
    [void](AP -t local ui $fields); $r = AP -t local ui click Fail --window $fields; $r2 = AP -t local ui $fields --diff
    Check 'ui: a change behind the cut of a long text is a change, after an action and in --diff' ($r.Out -match 'past the cut.*4711-ZULU' -and $r2.Out -match 'past the cut.*4711-ZULU') "$($r.Out)`n$($r2.Out)"
    $r = AP -t local expect --ui '#err' --has 'ZULU' --in $fields --timeout 2s
    Check 'expect --ui --has: matches the whole text of a control' ($r.Code -eq 0 -and $r.Out -match 'ZULU') $r.Out
    $r = AP -t local ui set Edit:1 abc --window $fields
    Check 'ui set: another field without a name that changed with it is reported' ($r.Code -eq 0 -and $r.Out -match '(?m)^\s+~ Edit ="copy of abc|^\s+~ Edit =copy of abc|(?m)^\s+[~+] .*copy of abc') $r.Out
    [void](AP -t local ui "Many $uiTag"); [void](AP -t local ui click 'Edit last' --window "Many $uiTag" --no-watch); $r = AP -t local ui "Many $uiTag" --diff
    Check 'ui --diff: says that folded items were not compared' ($r.Out -match '\d+ folded list, tree or grid items') $r.Out
    $r = AP -t local ui click Block --window "Slow $uiTag"; $r2 = AP -t local ui set Edit:1 xyz --window $fields
    Check 'ui: an action that has not come back in one program does not keep another one from being compared' ($r2.Out -match 'copy of xyz') "$($r.Out)`n$($r2.Out)"

    # ------------------------------------------------------------------ pictures, each of one window that draws itself
    $r = AP -t local screenshot --window "Paint $uiTag" --control 'paper' --stats
    Check 'screenshot --stats: a few dark pixels are not 0%' ($r.Code -eq 0 -and $r.Out -match 'under 0\.1' -and $r.Out -notmatch '(?<![\d.])0% ') $r.Out
    # By handle. Never an empty name, which would be the window in front.
    function Handle-Of([string]$title) { $m = [regex]::Match((AP -t local windows --hwnd $title).Out, '0x[0-9A-Fa-f]+'); if ($m.Success) { $m.Value } else { "NoSuchWindow$uiTag" } }
    $hwnd = Handle-Of $fields
    [void](AP -t local screenshot --window $hwnd --stats); [void](AP -t local ui click Retitle --window $hwnd --no-watch); $r = AP -t local screenshot --window $hwnd --diff --stats
    Check 'screenshot --diff: the same window under a new title is compared' ($r.Code -eq 0 -and $r.Out -match 'differ from the screenshot taken|nothing changed' -and $r.Out -notmatch 'no (earlier|previous)') $r.Out
    # Two agents, as two programs that each run agentprobe: what one of them takes does not stand between two pictures of the other.
    # (Where the console is UTF-8, Windows PowerShell puts a byte order mark before the first line it sends: so the bytes are sent.)
    $agent = Join-Path $u 'agent.exe'
    Add-Type -OutputType ConsoleApplication -OutputAssembly $agent -TypeDefinition 'using System; using System.Diagnostics; public static class P { public static void Main(string[] a) { string l; while ((l = Console.ReadLine()) != null) { if (l.IndexOf((char)45) < 0) continue; var s = new ProcessStartInfo(a[0], l) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true }; using (var p = Process.Start(s)) { p.StandardInput.Close(); var e = p.StandardError.ReadToEndAsync(); Console.WriteLine((p.StandardOutput.ReadToEnd() + e.Result).Replace("\r", " ").Replace("\n", " ")); } } } }'
    function New-Agents { 1, 2 | ForEach-Object { $s = New-Object Diagnostics.ProcessStartInfo $agent, "`"$Exe`""; $s.UseShellExecute = $false; $s.CreateNoWindow = $true; $s.RedirectStandardInput = $true; $s.RedirectStandardOutput = $true; $p = [Diagnostics.Process]::Start($s); $script:extra += $p; $p } }
    $agents = New-Agents
    function As-Agent([int]$n, [string]$line) { $b = [Text.Encoding]::ASCII.GetBytes("$line`n"); $in = $agents[$n].StandardInput.BaseStream; $in.Write($b, 0, $b.Length); $in.Flush(); $agents[$n].StandardOutput.ReadLine() }
    [void](As-Agent 0 "-t local screenshot --window $hwnd --stats"); [void](As-Agent 1 "-t local screenshot --stats --window $(Handle-Of "Paint $uiTag")")
    $o = As-Agent 0 "-t local screenshot --window $hwnd --diff --stats"; $agents | ForEach-Object { $_.StandardInput.Close() }
    Check 'screenshot --diff: compares with the picture the same agent took before, not with one of another agent' ($o -match 'differ from the screenshot taken|exactly as in the screenshot taken') $o

    $r = AP -t local record start --window "Busy $uiTag" --interval 100ms --for 20s; $r2 = AP -t local record start --window "Busy $uiTag" --interval 100ms --for 20s
    Start-Sleep -Milliseconds 1500; $r3 = AP -t local record; [void](AP -t local record stop -o (Join-Path $u 'rec'))
    Check 'record: a change that has not ended yet is in the timeline' ($r3.Out -match 'still going on') "$($r.Out)`n$($r3.Out)"
    Check 'record start: says that it ended a recording that was running' ($r2.Code -eq 0 -and $r2.Out -match 'it was ended') $r2.Out
    $r = AP -t local record start --region '-90000,-90000,200,100'; $r2 = AP -t local record start --window "Busy $uiTag" --interval '25d'; [void](AP -t local record stop -o (Join-Path $u 'rec'))
    Check 'record start: a region outside the screen and an interval that leaves one look are refused' ($r.Code -eq 2 -and $r.Out -match 'outside the screen' -and $r2.Code -eq 2) "$($r.Out)`n$($r2.Out)"

    # A PNG whose header says 8 bytes instead of 13.
    $png = [byte[]](0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 8, 0x49, 0x48, 0x44, 0x52, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    $bad = Join-Path $u 'damaged.png'; [IO.File]::WriteAllBytes($bad, $png)
    $r = AP -t local expect --window "Paint $uiTag" --looks-like $bad
    Check 'expect --looks-like: a damaged picture file is said to be one' ($r.Code -eq 2 -and $r.Out -match 'header is damaged') $r.Out

    # A program that is stopped takes no messages, and Windows does not call it hung: it is not asked to draw itself.
    [void][ApVerify.Halt]::NtSuspendProcess($slow.Handle)
    if (-not $SkipInput) {
        $clock = [Diagnostics.Stopwatch]::StartNew(); $r = AP -t local screenshot --window "Slow $uiTag" --stats
        Check 'screenshot: a window of a stopped program is not waited for, and --stats says the picture is of the screen' ($clock.Elapsed.TotalSeconds -lt 15 -and $r.Out -match 'part of the SCREEN' -and $r.Out -match 'not responding') "$($clock.Elapsed.TotalSeconds) s`n$($r.Out)"
    }
    [void][ApVerify.Halt]::NtResumeProcess($slow.Handle)

    # ------------------------------------------------------------------ with the real mouse, on windows that can be seen
    if (-not $SkipInput) {
        $screen = Open-Windows 'screen'; Wait-Windows 'screen'; $seenTitle = "Seen $uiTag"
        $on = AP -t local learn on $screen.Id; $picked = @()
        foreach ($nth in 1, 2) {
            $at = (AP -t local ui get '#Rm' --nth $nth --window $seenTitle).Out
            if ($at -match '@(\d+),(\d+)') { [void](AP -t local click $Matches[1] $Matches[2] --screen --no-watch) }
            Start-Sleep -Seconds 1; $picked += [regex]::Match((AP -t local ui get '#state' --window $seenTitle).Out, 'removed item \d+').Value
        }
        $learned = AP -t local learn off
        $steps = @($learned.Out -split "`r?`n" | Where-Object { $_ -match '^ui click "#Rm"' })
        $again = @($steps | ForEach-Object { [void](AP -t local ui click '#Rm' --window $seenTitle --no-watch --nth $(if ($_ -match '--nth (\d+)') { $Matches[1] } else { 1 })); [regex]::Match((AP -t local ui get '#state' --window $seenTitle).Out, 'removed item \d+').Value })
        Check 'learn: in a scrolled list the steps press the same rows again, and a # line says that scrolling is not noted' ($on.Code -eq 0 -and $steps.Count -eq 2 -and $picked[0] -ne $picked[1] -and ($again -join ',') -eq ($picked -join ',') -and $learned.Out -match '(?m)^# .*scrolled to \d+%') "$($picked -join ',') / $($again -join ',')`n$($learned.Out)"
        $r = AP -t local screenshot --region '590,450,300,300' --stats
        Check 'screenshot: a no-capture window that lies wholly behind another is not said to be missing in it' ($r.Code -eq 0 -and $r.Out -notmatch 'NOT in this image') $r.Out

        # Plain click coordinates are pixels of the picture the same agent took.
        $agents = New-Agents
        $o0 = (As-Agent 0 "-t local screenshot --window `"$seenTitle`"") + "`n" + (As-Agent 1 "-t local screenshot --window `"Over $uiTag`"")
        $o = As-Agent 0 '-t local click 20 15 --hover --no-watch'; $o2 = As-Agent 1 '-t local click 20 15 --hover --no-watch'; $agents | ForEach-Object { $_.StandardInput.Close() }
        $left = @($o, $o2 | ForEach-Object { if ($_ -match 'pointer at screen (\d+),') { [int]$Matches[1] } else { -1 } })   # the one window is more than 500 pixels to the right of the other
        Check 'click: the coordinates of two agents each refer to their own latest screenshot' ($left[0] -ge 20 -and $left[1] -ge $left[0] + 400) "$o0`n$o`n$o2"
    }

    # Without a session each command is a process of its own: where the picture was taken has to reach the click all the same.
    [void](AP -t local end)
    $r = AP -t local screenshot --window "Paint $uiTag" -o (Join-Path $u 'paint.png'); $r2 = AP -t local click 99999 99999
    Check 'click -t local without a session: the coordinates are those of the picture taken before' ($r.Code -eq 0 -and $r2.Code -eq 2 -and $r2.Out -match 'taken at -1\d{4},') "$($r.Out)`n$($r2.Out)"
} finally {
    foreach ($p in @($helper, $slow, $screen)) { if ($p -and -not $p.HasExited) { try { $p.Kill() } catch { } } }
    [void](AP -t local end); [void](AP stop)
    Remove-Item (Join-Path $env:LOCALAPPDATA 'agentprobe-fix-ui-checks') -Recurse -Force -ErrorAction SilentlyContinue
    $env:AGENTPROBE_INSTANCE = $uiInstance; $env:AGENTPROBE_PORT = $uiPort
}
