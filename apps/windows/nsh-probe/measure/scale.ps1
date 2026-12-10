param([int]$Rel)
Add-Type 'using System; using System.Runtime.InteropServices; public static class S { [DllImport("user32.dll")] public static extern bool SystemParametersInfo(uint a, int b, IntPtr c, uint d); }'
[S]::SystemParametersInfo(0x009F,$Rel,[IntPtr]::Zero,1) | out-null
Add-Content C:\Users\dev\lab\tray.log ((Get-Date).ToUniversalTime().ToString('HH:mm:ss')+" scale rel $Rel set")
