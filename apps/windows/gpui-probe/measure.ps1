# Scratch: measures the GPUI probe and the Tauri Segue.exe on the same runner.
# Memory is summed over each app's process tree (Tauri adds msedgewebview2.exe
# children): private bytes (commit) and private working set (Task Manager's
# "Memory" column).
param(
    [Parameter(Mandatory)] [string] $Gpui,
    [Parameter(Mandatory)] [string] $Tauri,
    [Parameter(Mandatory)] [string] $Out
)
$ErrorActionPreference = "Stop"
$Out = (New-Item -ItemType Directory -Force $Out).FullName
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type @"
using System; using System.Runtime.InteropServices;
public static class W { [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l); }
"@

function Tree([int] $root) {
    $all = Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId
    $ids = @($root); $frontier = @($root)
    while ($frontier.Count) {
        $next = @($all | Where-Object { $frontier -contains $_.ParentProcessId } | ForEach-Object { $_.ProcessId })
        $next = @($next | Where-Object { $ids -notcontains $_ })
        $ids += $next; $frontier = $next
    }
    $ids
}

function Sample([int] $root, [string] $label) {
    $ids = Tree $root
    $procs = @(Get-Process -Id $ids -ErrorAction SilentlyContinue)
    $perf = @(Get-CimInstance Win32_PerfRawData_PerfProc_Process | Where-Object { $ids -contains [int]$_.IDProcess })
    [pscustomobject]@{
        state = $label
        processes = $procs.Count
        private_mb = [math]::Round((($procs | Measure-Object PrivateMemorySize64 -Sum).Sum) / 1MB, 1)
        private_ws_mb = [math]::Round((($perf | Measure-Object WorkingSetPrivate -Sum).Sum) / 1MB, 1)
        cpu_ms = [math]::Round((($procs | ForEach-Object { $_.TotalProcessorTime.TotalMilliseconds }) | Measure-Object -Sum).Sum)
    }
}

function Shot([string] $path) {
    $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
    $bmp.Save($path); $g.Dispose(); $bmp.Dispose()
}

function KillTree([int] $root) {
    foreach ($id in (Tree $root)) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
    Start-Sleep 2
}

# Launch to first visible top-level window, three runs; returns the process of
# the last run, left running.
function Launch([string] $name, [string] $exe, [string[]] $argv) {
    $times = @()
    for ($i = 0; $i -lt 3; $i++) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $p = if ($argv) { Start-Process $exe -ArgumentList $argv -PassThru } else { Start-Process $exe -PassThru }
        while ($sw.ElapsedMilliseconds -lt 30000) {
            $p.Refresh()
            if ($p.MainWindowHandle -ne 0) { break }
            Start-Sleep -Milliseconds 10
        }
        $times += $sw.ElapsedMilliseconds
        if ($i -lt 2) { KillTree $p.Id }
    }
    "$name launch-to-window ms: $($times -join ', ')" | Tee-Object -Append "$Out/summary.txt" | Out-Host
    $p
}

$rows = @()

# GPUI: visible window, idle CPU, screenshot.
$p = Launch "gpui" $Gpui @("--open")
Start-Sleep 8
$a = Sample $p.Id "gpui visible"; Start-Sleep 10; $b = Sample $p.Id "gpui visible +10s"
$b | Add-Member idle_cpu_ms_per_10s ($b.cpu_ms - $a.cpu_ms); $rows += $b
Shot "$Out/gpui.png"
KillTree $p.Id

# GPUI scripted phases: tray only, open, closed, reopened, closed again.
$log = Join-Path $Out "gpui-phases.csv"
$p = Start-Process $Gpui -ArgumentList @("--script", $log) -PassThru
foreach ($t in 9, 19, 29, 39, 49) {
    while ((Get-Date) -lt $p.StartTime.AddSeconds($t)) { Start-Sleep -Milliseconds 200 }
    $rows += Sample $p.Id "gpui phase sample at ${t}s"
}
$p.WaitForExit(30000) | Out-Null
"gpui self-reported phases (name, ms since start, private bytes, open-to-first-render ms):" | Tee-Object -Append "$Out/summary.txt"
Get-Content $log | Tee-Object -Append "$Out/summary.txt"

# Tauri Segue.exe: the native window appears before its page; also time how
# long until the msedgewebview2.exe renderer exists.
$webview = @()
for ($i = 0; $i -lt 3; $i++) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $q = Start-Process $Tauri -PassThru
    while ($sw.ElapsedMilliseconds -lt 30000) {
        $kids = @(Get-CimInstance Win32_Process -Filter "Name='msedgewebview2.exe'" | Where-Object { (Tree $q.Id) -contains [int]$_.ProcessId })
        if ($kids | Where-Object { $_.CommandLine -match '--type=renderer' }) { break }
        Start-Sleep -Milliseconds 20
    }
    $webview += $sw.ElapsedMilliseconds
    KillTree $q.Id
}
"tauri launch-to-webview-renderer ms: $($webview -join ', ')" | Tee-Object -Append "$Out/summary.txt" | Out-Host

# Tauri Segue.exe: visible, idle CPU, screenshot, then hidden (WM_CLOSE hides it).
$p = Launch "tauri" $Tauri $null
Start-Sleep 8
$a = Sample $p.Id "tauri visible"; Start-Sleep 10; $b = Sample $p.Id "tauri visible +10s"
$b | Add-Member idle_cpu_ms_per_10s ($b.cpu_ms - $a.cpu_ms); $rows += $b
Shot "$Out/tauri.png"
$p.Refresh(); [W]::PostMessage($p.MainWindowHandle, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
Start-Sleep 10
$rows += Sample $p.Id "tauri hidden 10s"
KillTree $p.Id

$rows | Format-Table -AutoSize | Out-String -Width 200 | Tee-Object -Append "$Out/summary.txt"
$rows | Export-Csv "$Out/samples.csv" -NoTypeInformation
"exe bytes: gpui $((Get-Item $Gpui).Length), tauri $((Get-Item $Tauri).Length)" | Tee-Object -Append "$Out/summary.txt"
