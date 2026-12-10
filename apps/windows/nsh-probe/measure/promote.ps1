$k=gci 'HKCU:\Control Panel\NotifyIconSettings' -ea 0 | ? { (Get-ItemProperty $_.PSPath).ExecutablePath -like '*SegueNsh.exe' }
$k | % { Set-ItemProperty $_.PSPath -Name IsPromoted -Value 1 -Type DWord }
Add-Content C:\Users\dev\lab\tray.log ("promoted: " + @($k).Count)
