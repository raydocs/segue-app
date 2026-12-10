param([string]$Tag,[int]$N=8)
Add-Type -AssemblyName System.Drawing
Add-Type 'using System; using System.Runtime.InteropServices; public static class T { [DllImport("user32.dll")] public static extern bool SetProcessDPIAware(); [DllImport("user32.dll")] public static extern int GetSystemMetrics(int i); }'
[T]::SetProcessDPIAware()|out-null
$W=[T]::GetSystemMetrics(0); $H=[T]::GetSystemMetrics(1); $x0=[int]($W*0.55); $y0=$H-80
$out=@()
for($i=0;$i -lt $N;$i++){
  $b=New-Object System.Drawing.Bitmap ($W-$x0),80; [System.Drawing.Graphics]::FromImage($b).CopyFromScreen($x0,$y0,0,0,$b.Size)
  $blue=0;$grey=0; for($y=0;$y -lt 80;$y++){ for($x=0;$x -lt $b.Width;$x++){ $c=$b.GetPixel($x,$y); if([math]::Abs($c.R-0x3b)+[math]::Abs($c.G-0x6c)+[math]::Abs($c.B-0xf5) -lt 24){$blue++} elseif([math]::Abs($c.R-0x8a)+[math]::Abs($c.G-0x8f)+[math]::Abs($c.B-0x98) -lt 10){$grey++} } }
  $out += "b$blue/g$grey"; $b.Dispose(); Start-Sleep -Milliseconds 600
}
Add-Content C:\Users\dev\lab\tray.log ((Get-Date).ToUniversalTime().ToString('HH:mm:ss')+" $Tag screen ${W}x${H}: " + ($out -join ' '))
& C:\Users\dev\lab\shot.ps1 -Name "tray-$Tag"
