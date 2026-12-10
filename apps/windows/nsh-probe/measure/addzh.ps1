$l=Get-WinUserLanguageList; if(-not ($l | ? LanguageTag -eq 'zh-Hans-CN')){ $l.Add('zh-Hans-CN') }
($l | ? LanguageTag -eq 'zh-Hans-CN').InputMethodTips.Clear(); ($l | ? LanguageTag -eq 'zh-Hans-CN').InputMethodTips.Add('0804:{81D4E9C9-1D3B-41BC-9E6C-4B40BF79E35E}{FA550B04-5AD7-411f-A5AC-CA038EC515D7}')
Set-WinUserLanguageList $l -Force
Add-Content C:\Users\dev\lab\pinyin.log ((Get-WinUserLanguageList | % { $_.LanguageTag + ' ' + ($_.InputMethodTips -join ',') }) -join ' ; ')
