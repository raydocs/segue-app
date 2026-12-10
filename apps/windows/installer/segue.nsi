; Segue for Windows per-machine NSIS setup executable (lane W4).
;
; Compiled by apps/windows/installer/package.py after the inner binaries and
; uninstall.exe are already Authenticode-signed. Runs behind a single UAC
; prompt (`RequestExecutionLevel admin`), extracts the staged build directory
; (including WireGuard's signed wintun.dll 0.14.1), and delegates the actual
; install/reinstall/update swap to `segue-update.exe apply`.

Unicode True
SetCompressor /SOLID lzma
; The Rust binaries share much of their code, but the 25 MB kernel sits
; between them: the default 8 MB window reaches none of it (about 370 kB).
SetCompressorDictSize 64

!ifndef SEGUE_VERSION
  !error "SEGUE_VERSION must be defined"
!endif
!ifndef SEGUE_BUILD
  !error "SEGUE_BUILD must be defined"
!endif
!ifndef SEGUE_STAGE_DIR
  !error "SEGUE_STAGE_DIR must be defined"
!endif
!ifndef SEGUE_OUT_FILE
  !error "SEGUE_OUT_FILE must be defined"
!endif
!ifndef SEGUE_PUBLISHER
  !define SEGUE_PUBLISHER "Segue"
!endif
!ifndef SEGUE_ALLOW_DEV
  !define SEGUE_ALLOW_DEV 0
!endif

!include "MUI2.nsh"
!ifdef SEGUE_ICON
  !define MUI_ICON "${SEGUE_ICON}"
  !define MUI_UNICON "${SEGUE_ICON}"
!endif
!include "FileFunc.nsh"
!include "LogicLib.nsh"

Name "Segue ${SEGUE_VERSION}"
OutFile "${SEGUE_OUT_FILE}"
InstallDir "$PROGRAMFILES64\Segue"
RequestExecutionLevel admin
BrandingText "Segue ${SEGUE_VERSION} (build ${SEGUE_BUILD})"

VIProductVersion "${SEGUE_VI_VERSION}"
VIAddVersionKey "ProductName" "Segue"
VIAddVersionKey "CompanyName" "${SEGUE_PUBLISHER}"
VIAddVersionKey "FileDescription" "Segue Setup"
VIAddVersionKey "FileVersion" "${SEGUE_VERSION}"
VIAddVersionKey "ProductVersion" "${SEGUE_VERSION} (${SEGUE_BUILD})"
VIAddVersionKey "LegalCopyright" "Segue"

; Windows Error Reporting LocalDumps: a minidump of each crashing Segue
; process lands in %ProgramData%\Segue\dumps (folder and its DACL made by
; segue-update), at most DumpCount per process. uninstall.nsi removes the keys.
!define WER_LOCAL_DUMPS "Software\Microsoft\Windows\Windows Error Reporting\LocalDumps"
!macro SegueLocalDumps EXE
  WriteRegExpandStr HKLM "${WER_LOCAL_DUMPS}\${EXE}" "DumpFolder" "%ProgramData%\Segue\dumps"
  WriteRegDWORD HKLM "${WER_LOCAL_DUMPS}\${EXE}" "DumpCount" 3
  WriteRegDWORD HKLM "${WER_LOCAL_DUMPS}\${EXE}" "DumpType" 1
!macroend

!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Var ExtraArgs
Var ParamStr
Var OptVal

Section "Install" SecInstall
  SetRegView 64
  SetOutPath "$INSTDIR"
  InitPluginsDir

  StrCpy $ExtraArgs ""
  ${GetParameters} $ParamStr

  ClearErrors
  ${GetOptions} $ParamStr "/SID=" $OptVal
  ${IfNot} ${Errors}
    StrCpy $ExtraArgs '$ExtraArgs --sid "$OptVal"'
  ${EndIf}

  ClearErrors
  ${GetOptions} $ParamStr "/DEV" $OptVal
  ${IfNot} ${Errors}
    !if ${SEGUE_ALLOW_DEV} == 1
      StrCpy $ExtraArgs "$ExtraArgs --dev"
    !else
      DetailPrint "/DEV is disabled in release installers."
      SetErrorLevel 2
      Abort "/DEV is disabled in release installers."
    !endif
  ${EndIf}

  ; Extract pre-signed staged payload into temporary $PLUGINSDIR\payload.
  SetOutPath "$PLUGINSDIR\payload\bin"
  File "${SEGUE_STAGE_DIR}\payload\bin\SegueService.exe"
  File "${SEGUE_STAGE_DIR}\payload\bin\SegueRelease.exe"
  File "${SEGUE_STAGE_DIR}\payload\bin\segue-update.exe"
  File "${SEGUE_STAGE_DIR}\payload\bin\segue-kernel.exe"
  File "${SEGUE_STAGE_DIR}\payload\bin\wintun.dll"
  File "${SEGUE_STAGE_DIR}\payload\bin\ai-lock.txt"
  File "${SEGUE_STAGE_DIR}\payload\bin\cloud.json"

  SetOutPath "$PLUGINSDIR\payload\app"
  File "${SEGUE_STAGE_DIR}\payload\app\Segue.exe"
  File "${SEGUE_STAGE_DIR}\payload\app\cloud.json"

  DetailPrint "Applying Segue build ${SEGUE_BUILD}..."
  nsExec::ExecToLog '"$PLUGINSDIR\payload\bin\segue-update.exe" apply --source "$PLUGINSDIR\payload" --build "${SEGUE_BUILD}"$ExtraArgs'
  Pop $0
  ${If} $0 != 0
    DetailPrint "segue-update exited with status $0."
    SetErrorLevel $0
    Abort "Segue installation failed (exit code $0)."
  ${EndIf}

  !insertmacro SegueLocalDumps "SegueService.exe"
  !insertmacro SegueLocalDumps "segue-kernel.exe"
  !insertmacro SegueLocalDumps "Segue.exe"

  ; Place pre-signed uninstaller and write 64-bit Add/Remove Programs metadata.
  SetOutPath "$INSTDIR"
  File "${SEGUE_STAGE_DIR}\uninstall.exe"

  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Segue" "DisplayName" "Segue"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Segue" "DisplayVersion" "${SEGUE_VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Segue" "DisplayIcon" "$INSTDIR\app\${SEGUE_BUILD}\Segue.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Segue" "Publisher" "${SEGUE_PUBLISHER}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Segue" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Segue" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Segue" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Segue" "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Segue" "NoRepair" 0
SectionEnd
