# nmeasure.ps1 -Label L [-CpuSec N]: SegueNsh.exe and its children.
param([string]$Label,[int]$CpuSec=0)
$all=@(Get-CimInstance Win32_Process); $root=@($all | ? { $_.Name -eq 'SegueNsh.exe' })
$ids=@(); $q=[System.Collections.Queue]::new(); $root | % { $q.Enqueue([int]$_.ProcessId) }
while($q.Count){ $p=$q.Dequeue(); $ids+=$p; $all | ? { $_.ParentProcessId -eq $p } | % { $q.Enqueue([int]$_.ProcessId) } }
$t=@($ids | % { Get-Process -Id $_ -ea 0 })
$mb={ param($v) [math]::Round($v/1MB,1) }
$pws = ($t | % { (Get-Counter "\Process(SegueNsh)\Working Set - Private" -ea 0).CounterSamples.CookedValue } | select -First 1)
$line="$Label n=$($t.Count) private=$(& $mb ($t|measure PrivateMemorySize64 -Sum).Sum)MB ws=$(& $mb ($t|measure WorkingSet64 -Sum).Sum)MB privws=$(& $mb $pws)MB handles=$(($t|measure HandleCount -Sum).Sum) threads=$(($t|% {$_.Threads.Count}|measure -Sum).Sum)"
if($CpuSec){ $c0=(($t|%{$_.TotalProcessorTime.TotalMilliseconds})|measure -Sum).Sum; Start-Sleep $CpuSec; $t|%{$_.Refresh()}; $line+=" cpu${CpuSec}s=$([math]::Round((($t|%{$_.TotalProcessorTime.TotalMilliseconds})|measure -Sum).Sum - $c0))ms" }
$line; Add-Content C:\Users\dev\lab\nmeasure.log ((Get-Date).ToUniversalTime().ToString('HH:mm:ss')+' '+$line)
