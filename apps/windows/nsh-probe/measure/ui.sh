#!/bin/bash
n=$1; shift
/Users/ruirui/Developer/segue-app/.amp/in/wps "schtasks /create /tn $n /ru dev /it /sc once /st 23:59 /rl highest /f /tr 'powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\\Users\\dev\\lab\\$*' | out-null; schtasks /run /tn $n | out-null; Start-Sleep 2; while ((schtasks /query /tn $n /fo csv | ConvertFrom-Csv).Status -eq 'Running') { Start-Sleep -Milliseconds 300 }; 'done'"
