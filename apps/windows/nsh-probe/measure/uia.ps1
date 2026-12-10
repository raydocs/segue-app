# uia.ps1 -Name process: what Narrator reads: control type, name, value, toggle state, focusable.
param([string]$Name='SegueNsh',[string]$Out='C:\Users\dev\lab\uia.log')
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
$A=[System.Windows.Automation.AutomationElement]
$p=Get-Process $Name | ? { $_.MainWindowHandle -ne 0 } | select -First 1
$lines=@()
function walk($e,$d){
  $c=$e.Current; $v=''
  try { $v=' value="'+$e.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value+'"' } catch {}
  $pats=($e.GetSupportedPatterns() | % { $_.ProgrammaticName -replace 'PatternIdentifiers.Pattern','' }) -join ','
  $script:lines += ('  '*$d)+"$($c.ControlType.ProgrammaticName -replace 'ControlType.','') name=""$($c.Name)""$v focusable=$($c.IsKeyboardFocusable) patterns=[$pats]"
  $w=[System.Windows.Automation.TreeWalker]::ControlViewWalker; $k=$w.GetFirstChild($e); while($k){ walk $k ($d+1); $k=$w.GetNextSibling($k) }
}
walk ($A::FromHandle($p.MainWindowHandle)) 0
Set-Content $Out $lines -Encoding UTF8
