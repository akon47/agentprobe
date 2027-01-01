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
function Show([string]$title, [string]$body, [int]$width = 300, [int]$height = 300) {
    $w = [Windows.Markup.XamlReader]::Parse("<Window xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml' Title='$title $tag' Width='$width' Height='$height' Left='-20000' Top='-20000' WindowStartupLocation='Manual' ShowActivated='False' ShowInTaskbar='False'>$body</Window>")
    $w.Add_SourceInitialized({ param($s, $e) $h = (New-Object Windows.Interop.WindowInteropHelper $s).Handle; [void][H.W]::SetWindowLong($h, -20, [H.W]::GetWindowLong($h, -20) -bor 0x08000000); $script:mine += $h })
    $w.Show(); $w
}
# closed at once should a window of it get the focus after all, and after 3 minutes in any case
$end = [DateTime]::UtcNow.AddMinutes(3)
$t = New-Object Windows.Threading.DispatcherTimer; $t.Interval = [TimeSpan]::FromMilliseconds(100)
$t.Add_Tick({ if ($script:mine -contains [H.W]::GetForegroundWindow() -or [DateTime]::UtcNow -gt $end) { [Environment]::Exit(7) } }); $t.Start()
if ($kind -eq 'main') {
    $rows = Show 'Rows' "<DockPanel><TextBlock x:Name='state' DockPanel.Dock='Top' Text='none'/><ListBox x:Name='list' VirtualizingPanel.IsVirtualizing='False'><ListBox.ItemTemplate><DataTemplate><DockPanel Height='24'><Button Content='Remove' AutomationProperties.AutomationId='Rm' DockPanel.Dock='Right'/><TextBlock Text='{Binding}'/></DockPanel></DataTemplate></ListBox.ItemTemplate></ListBox></DockPanel>"
    $list = $rows.FindName('list'); $state = $rows.FindName('state'); $items = New-Object 'Collections.ObjectModel.ObservableCollection[string]'
    1..20 | ForEach-Object { $items.Add("item $_") }; $list.ItemsSource = $items
    $list.AddHandler([Windows.Controls.Primitives.ButtonBase]::ClickEvent, [Windows.RoutedEventHandler] { param($s, $e) $state.Text = 'removed ' + $e.OriginalSource.DataContext })
    $list.UpdateLayout(); $list.ScrollIntoView($items[11])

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

    $paint = Show 'Paint' "<Grid Background='White'><TextBlock x:Name='paper' Width='500' Height='300' Background='White' Foreground='Black' Text='-'/></Grid>" 700 500
    $busy = Show 'Busy' "<Canvas Background='White'><Rectangle x:Name='box' Fill='Red' Width='60' Height='60'/></Canvas>" 300 200
    $box = $busy.FindName('box'); $script:n = 0
    $b = New-Object Windows.Threading.DispatcherTimer; $b.Interval = [TimeSpan]::FromMilliseconds(60)
    $b.Add_Tick({ $script:n++; [Windows.Controls.Canvas]::SetLeft($box, ($script:n * 20) % 200) }); $b.Start()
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
    [void](Wait-Until { (Test-Path (Join-Path $u "ready-$kind")) -or $p.HasExited } 30)
    $script:extra += $p; $p
}
try {
    $helper = Open-Windows 'main'; $slow = Open-Windows 'slow'
    $rows = "Rows $uiTag"; $fields = "Fields $uiTag"
    [void](AP -t local ui $rows --diff)   # from here on there is a session, which remembers what was listed
    [void](Wait-Until { (AP -t local ui $rows --items).Out -match 'item 12' } 15)

    # ------------------------------------------------------------------ which control is meant
    $seen = (AP -t local ui $rows --items).Out; $first = [regex]::Match($seen, '(?s)item (\d+)"(?:(?!item ).)*?#Rm').Groups[1].Value
    $r = AP -t local ui click '#Rm' --window $rows; $r2 = AP -t local ui get '#state' --window $rows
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
    [void](AP -t local ui "Many $uiTag"); [void](AP -t local ui click 'Edit last' --window "Many $uiTag"); $r = AP -t local ui "Many $uiTag" --diff
    Check 'ui --diff: says that folded items were not compared' ($r.Out -match '\d+ folded list, tree or grid items') $r.Out
    $r = AP -t local ui click Block --window "Slow $uiTag"; $r2 = AP -t local ui set Edit:1 xyz --window $fields
    Check 'ui: an action that has not come back in one program does not keep another one from being compared' ($r2.Out -match 'copy of xyz') "$($r.Out)`n$($r2.Out)"

    # ------------------------------------------------------------------ pictures, each of one window that draws itself
    $r = AP -t local screenshot --window "Paint $uiTag" --control '#paper' --stats
    Check 'screenshot --stats: a few dark pixels are not 0%' ($r.Code -eq 0 -and $r.Out -match 'under 0\.1' -and $r.Out -notmatch '(?<![\d.])0% ') $r.Out
    # By handle. Never an empty name, which would be the window in front.
    function Handle-Of([string]$title) { $m = [regex]::Match((AP -t local windows --hwnd $title).Out, '0x[0-9A-Fa-f]+'); if ($m.Success) { $m.Value } else { "NoSuchWindow$uiTag" } }
    $hwnd = Handle-Of $fields
    [void](AP -t local screenshot --window $hwnd --stats); [void](AP -t local ui click Retitle --window $hwnd); $r = AP -t local screenshot --window $hwnd --diff --stats
    Check 'screenshot --diff: the same window under a new title is compared' ($r.Code -eq 0 -and $r.Out -match 'differ from the screenshot taken|nothing changed' -and $r.Out -notmatch 'no (earlier|previous)') $r.Out
    # Two agents, as two programs that each run agentprobe: what one of them takes does not stand between two pictures of the other.
    $agent = Join-Path $u 'agent.exe'
    Add-Type -OutputType ConsoleApplication -OutputAssembly $agent -TypeDefinition 'using System; using System.Diagnostics; public static class P { public static void Main(string[] a) { string l; while ((l = Console.ReadLine()) != null) { var s = new ProcessStartInfo(a[0], l) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true }; using (var p = Process.Start(s)) { p.StandardInput.Close(); Console.WriteLine(p.StandardOutput.ReadToEnd().Replace("\r", " ").Replace("\n", " ")); } } } }'
    $agents = @(1, 2 | ForEach-Object { $s = New-Object Diagnostics.ProcessStartInfo $agent, "`"$Exe`""; $s.UseShellExecute = $false; $s.CreateNoWindow = $true; $s.RedirectStandardInput = $true; $s.RedirectStandardOutput = $true; $p = [Diagnostics.Process]::Start($s); $script:extra += $p; $p })
    function As-Agent([int]$n, [string]$line) { $agents[$n].StandardInput.WriteLine($line); $agents[$n].StandardOutput.ReadLine() }
    [void](As-Agent 0 "-t local screenshot --window $hwnd --stats"); [void](As-Agent 1 "-t local screenshot --stats --window $(Handle-Of "Paint $uiTag")")
    $o = As-Agent 0 "-t local screenshot --window $hwnd --diff --stats"; $agents | ForEach-Object { $_.StandardInput.Close() }
    Check 'screenshot --diff: compares with the picture the same agent took before, not with one of another agent' ($o -match 'differ from the screenshot taken|exactly as in the screenshot taken') $o

    $r = AP -t local record start --window "Busy $uiTag" --interval 100ms --for 20s; $r2 = AP -t local record start --window "Busy $uiTag" --interval 100ms --for 20s
    Start-Sleep -Milliseconds 2500; $r3 = AP -t local record; [void](AP -t local record stop)
    Check 'record: a change that has not ended yet is in the timeline' ($r3.Out -match 'still going on') "$($r.Out)`n$($r3.Out)"
    Check 'record start: says that it ended a recording that was running' ($r2.Code -eq 0 -and $r2.Out -match 'it was ended') $r2.Out
    $r = AP -t local record start --region '-90000,-90000,200,100'; $r2 = AP -t local record start --window "Busy $uiTag" --interval '25d'; [void](AP -t local record stop)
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
} finally {
    foreach ($p in @($helper, $slow)) { if ($p -and -not $p.HasExited) { try { $p.Kill() } catch { } } }
    [void](AP -t local end); [void](AP stop)
    Remove-Item (Join-Path $env:LOCALAPPDATA 'agentprobe-fix-ui-checks') -Recurse -Force -ErrorAction SilentlyContinue
    $env:AGENTPROBE_INSTANCE = $uiInstance; $env:AGENTPROBE_PORT = $uiPort
}
