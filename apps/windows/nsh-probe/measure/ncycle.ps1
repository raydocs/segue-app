param([int]$N=5)
Add-Type -AssemblyName System.Drawing
Add-Type 'using System; using System.Runtime.InteropServices; public static class C { [DllImport("user32.dll")] public static extern bool SetProcessDPIAware(); [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y); [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint x, uint y, uint d, IntPtr e); }'
[C]::SetProcessDPIAware() | out-null
$log='C:\Users\dev\lab\nmeasure.log'; function lg($m){ Add-Content $log ((Get-Date).ToUniversalTime().ToString('HH:mm:ss')+' '+$m) }
$b=New-Object System.Drawing.Bitmap 1,1; $g=[System.Drawing.Graphics]::FromImage($b)
function px($x,$y){ $g.CopyFromScreen($x,$y,0,0,(New-Object System.Drawing.Size 1,1)); $b.GetPixel(0,0) }
function click($x,$y){ [C]::SetCursorPos($x,$y)|out-null; Start-Sleep -Milliseconds 120; [C]::mouse_event(2,0,0,0,[IntPtr]::Zero); [C]::mouse_event(4,0,0,0,[IntPtr]::Zero) }
function dark($c){ $c.R -lt 60 -and $c.G -lt 60 -and $c.B -lt 60 }
function white($c){ $c.R -gt 225 -and $c.G -gt 225 -and $c.B -gt 225 }
function reopen($tag){
  $t=0; do { click 1029 776; Start-Sleep -Milliseconds 900; $t++ } until ((white (px 1012 697)) -or $t -ge 3)
  [C]::SetCursorPos(1030,714)|out-null; Start-Sleep -Milliseconds 120
  $sw=[Diagnostics.Stopwatch]::StartNew(); [C]::mouse_event(2,0,0,0,[IntPtr]::Zero); [C]::mouse_event(4,0,0,0,[IntPtr]::Zero)
  $r=-1; while($sw.ElapsedMilliseconds -lt 5000){ if((dark (px 60 232)) -and (white (px 300 300))){ $r=$sw.ElapsedMilliseconds; break }; Start-Sleep -Milliseconds 3 }
  lg "nsh $tag reopen: tray click -> window painted $r ms"; Start-Sleep 2
}
lg 'nsh cycle start'
click 333 15; Start-Sleep 25; lg ("closed: " + (& C:\Users\dev\lab\nmeasure.ps1 -Label nsh-closed -CpuSec 60))
foreach($i in 1..$N){ reopen "c$i"; click 333 15; Start-Sleep 25; lg ("closed: " + (& C:\Users\dev\lab\nmeasure.ps1 -Label "nsh-c$i-closed")) }
reopen 'final'; click 241 15; Start-Sleep 25; lg ("min: " + (& C:\Users\dev\lab\nmeasure.ps1 -Label nsh-minimized -CpuSec 30))
lg 'nsh cycle END'
