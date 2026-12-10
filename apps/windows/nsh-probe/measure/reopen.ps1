# reopen.ps1: open the overflow chevron, find the probe's disc by colour, click it; log where.
Add-Type -AssemblyName System.Drawing
Add-Type 'using System; using System.Runtime.InteropServices; public static class R { [DllImport("user32.dll")] public static extern bool SetProcessDPIAware(); [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y); [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint x, uint y, uint d, IntPtr e); }'
[R]::SetProcessDPIAware()|out-null
function click($x,$y){ [R]::SetCursorPos($x,$y)|out-null; Start-Sleep -Milliseconds 150; [R]::mouse_event(2,0,0,0,[IntPtr]::Zero); [R]::mouse_event(4,0,0,0,[IntPtr]::Zero) }
function find(){ $b=New-Object System.Drawing.Bitmap 500,250; [System.Drawing.Graphics]::FromImage($b).CopyFromScreen(780,550,0,0,$b.Size); $sx=0;$sy=0;$n=0
  for($y=0;$y -lt 250;$y++){ for($x=0;$x -lt 500;$x++){ $c=$b.GetPixel($x,$y); if(([math]::Abs($c.R-0x3b)+[math]::Abs($c.G-0x6c)+[math]::Abs($c.B-0xf5) -lt 24) -or ([math]::Abs($c.R-0x8a)+[math]::Abs($c.G-0x8f)+[math]::Abs($c.B-0x98) -lt 10)){ $sx+=$x;$sy+=$y;$n++ } } }
  if($n -gt 20){ @([int](780+$sx/$n),[int](550+$sy/$n),$n) } }
$f=find; if(-not $f){ click 953 776; Start-Sleep 1; $f=find }
if($f){ click $f[0] $f[1]; Add-Content C:\Users\dev\lab\pinyin.log "reopen: disc at $($f[0]),$($f[1]) ($($f[2]) px)" } else { Add-Content C:\Users\dev\lab\pinyin.log 'reopen: disc not found' }
Start-Sleep 1
