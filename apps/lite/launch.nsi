Unicode True
!include x64.nsh
!include FileFunc.nsh
!include StrFunc.nsh
${StrStr}
${StrRep}
Name "Segue Lite 1.2.0"
OutFile "${OUTPUT}"
RequestExecutionLevel admin
SilentInstall silent
SetCompressor /SOLID lzma

Section
  ${IfNot} ${RunningX64}
    SetErrorLevel 64
    MessageBox MB_ICONSTOP|MB_OK "需要 64 位 Windows。"
    Quit
  ${EndIf}
  ${GetParameters} $1
  StrCmp $1 '/CHECK' start
  MessageBox MB_YESNOCANCEL|MB_ICONQUESTION "使用智能分流连接？$\r$\n$\r$\n是：国内域名、国内 IP 和局域网直连$\r$\n否：全局连接，仅局域网直连$\r$\n$\r$\n保持运行窗口打开，按 Ctrl+C 断开。" IDYES smart IDNO global
  Quit
  smart:
    StrCpy $1 smart.json
    Goto start
  global:
    StrCpy $1 global.json
  start:
    System::Call 'kernel32::CreateMutexW(p 0, i 0, w "Global\SegueLiteForeground") p.r3 ?e'
    Pop $2
    StrCmp $3 0 busy
    StrCmp $2 183 busy
    System::Call 'kernel32::GetCurrentProcessId() i.r4'
    System::Call 'kernel32::GetTickCount() i.r5'
    StrCpy $0 "$PROGRAMFILES64\Segue Lite Run-$4-$5"
    System::Call 'kernel32::CreateDirectoryW(w r0, p 0) i.r2'
    StrCmp $2 0 unavailable
    ClearErrors
    ExecWait '"$SYSDIR\icacls.exe" "$0" /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F' $2
    IfErrors failed
    StrCmp $2 0 0 failed
    SetOutPath "$0"
    IfErrors failed
    File "sing-box.exe"
    File "wintun.dll"
    File "libcronet.dll"
    File "smart.json"
    File "global.json"
    File "probe.json"
    File "probe.url"
    File "backup.url"
    File "probe.ip"
    File "*.srs"
    File "LICENSE"
    File "Wintun-LICENSE.txt"
    File "COPYING"
    File "NOTICE"
    IfErrors failed
    FileOpen $6 "$0\probe.ip" r
    FileRead $6 $8
    FileClose $6
    IfErrors failed
    StrCpy $4 probe.url
  probe:
    FileOpen $6 "$0\$4" r
    FileRead $6 $7
    FileClose $6
    IfErrors failed
    nsExec::ExecToStack /TIMEOUT=8000 '"$0\sing-box.exe" tools fetch -o node -c "$0\probe.json" "$7"'
    Pop $2
    Pop $9
    StrCmp $2 0 0 offline
    ${StrRep} $9 "$9" "$\r" ""
    ${StrStr} $6 "$\n$9$\n" "$\nip=$8$\n"
    StrCmp $6 "" 0 connected
  offline:
    StrCmp $4 backup.url exhausted
    StrCpy $4 backup.url
    Goto probe
  exhausted:
    SetErrorLevel 69
    MessageBox MB_ICONSTOP|MB_OK "节点连接或出口验证失败，未接管网络。请换手机热点重试。"
    Goto cleanup
  connected:
    StrCmp $1 '/CHECK' 0 validate
    MessageBox MB_ICONINFORMATION|MB_OK "节点握手和出口验证通过，未接管网络。"
    Goto cleanup
  validate:
    StrCmp $1 smart.json 0 activate
    nsExec::Exec '"$0\sing-box.exe" check -D "$0" -c "$0\smart.json"'
    Pop $2
    StrCmp $2 0 activate
    SetErrorLevel 78
    MessageBox MB_ICONSTOP|MB_OK "智能分流配置检查失败。请重新获取程序，或选择全局模式。"
    Goto cleanup
  activate:
    ClearErrors
    ExecWait '"$0\sing-box.exe" run -D "$0" -c "$0\$1"' $2
    IfErrors failed
    StrCmp $2 0 cleanup
  failed:
    SetErrorLevel 70
    MessageBox MB_ICONSTOP|MB_OK "未能正常运行。请关闭其他 VPN 后重试。"
  cleanup:
    SetOutPath "$SYSDIR"
    ClearErrors
    RMDir /r "$0"
    IfErrors 0 +3
      SetErrorLevel 74
      MessageBox MB_ICONEXCLAMATION|MB_OK "运行文件未能清理。确认已退出后，请移除 $0。"
    Quit
  unavailable:
    SetErrorLevel 73
    MessageBox MB_ICONSTOP|MB_OK "无法创建运行目录。请确认磁盘和权限后重试。"
    Quit
  busy:
    SetErrorLevel 75
    MessageBox MB_ICONEXCLAMATION|MB_OK "请先关闭已运行的 Segue Lite。"
SectionEnd
