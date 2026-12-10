param([int]$Shift=0)
# pinyin.ps1: Microsoft Pinyin in the probe's fields with real key events; field values via UIA.
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
Add-Type 'using System; using System.Runtime.InteropServices; public static class K { [DllImport("user32.dll")] public static extern bool SetProcessDPIAware(); [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y); [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint x, uint y, uint d, IntPtr e); [DllImport("user32.dll")] public static extern void keybd_event(byte v, byte s, uint f, IntPtr e); [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow(); [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l); [DllImport("user32.dll")] public static extern IntPtr LoadKeyboardLayout(string id, uint f); [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, IntPtr p); [DllImport("user32.dll")] public static extern IntPtr GetKeyboardLayout(uint t); }'
[K]::SetProcessDPIAware()|out-null
$log='C:\Users\dev\lab\pinyin.log'; function lg($m){ Add-Content -Encoding UTF8 $log ((Get-Date).ToUniversalTime().ToString('HH:mm:ss')+' '+$m) }
function click($x,$y){ [K]::SetCursorPos($x,$y)|out-null; Start-Sleep -Milliseconds 150; [K]::mouse_event(2,0,0,0,[IntPtr]::Zero); [K]::mouse_event(4,0,0,0,[IntPtr]::Zero); Start-Sleep -Milliseconds 400 }
function key($vk){ [K]::keybd_event($vk,0,0,[IntPtr]::Zero); Start-Sleep -Milliseconds 40; [K]::keybd_event($vk,0,2,[IntPtr]::Zero); Start-Sleep -Milliseconds 60 }
function typ($s){ foreach($ch in $s.ToUpper().ToCharArray()){ key ([byte][char]$ch) } }
function zh(){ $h=[K]::LoadKeyboardLayout('00000804',1); [K]::PostMessage([K]::GetForegroundWindow(),0x50,[IntPtr]::Zero,$h)|out-null; Start-Sleep 1; lg ("layout now 0x{0:x}" -f [int64][K]::GetKeyboardLayout([K]::GetWindowThreadProcessId([K]::GetForegroundWindow(),[IntPtr]::Zero))) }
$A=[System.Windows.Automation.AutomationElement]
$p=Get-Process SegueNsh | select -First 1
function vals(){ $root=$A::FromHandle($p.MainWindowHandle); $c=New-Object System.Windows.Automation.PropertyCondition($A::ControlTypeProperty,[System.Windows.Automation.ControlType]::Edit); ($root.FindAll([System.Windows.Automation.TreeScope]::Descendants,$c) | % { '"'+$_.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value+'"' }) -join ' | ' }
lg 'start'
function clear(){ [K]::keybd_event(0x11,0,0,[IntPtr]::Zero); key 0x41; [K]::keybd_event(0x11,0,2,[IntPtr]::Zero); key 0x08 }
click 180 184; clear; click 180 136; clear; zh; for($i=0;$i -lt $Shift;$i++){ key 0x10; Start-Sleep -Milliseconds 400 }
typ 'nihao'; Start-Sleep -Milliseconds 600; & C:\Users\dev\lab\shot.ps1 -Name py-comp; key 0x20; Start-Sleep 1; lg "1 nihao+space: $(vals)"
click 180 184; Start-Sleep 1; click 180 136; Start-Sleep 1
typ 'zhongwen'; key 0x20; Start-Sleep 1; lg "2 after focus lost and back, zhongwen+space: $(vals)"
typ 'ceshi'; Start-Sleep -Milliseconds 500; click 180 184; Start-Sleep 1; lg "3 ceshi left composing, clicked code field: $(vals)"
& C:\Users\dev\lab\shot.ps1 -Name py-after
key 0x31; key 0x32; key 0x33; Start-Sleep 1; lg "4 digits 123 in code field (pinyin on): $(vals)"
lg 'END'
