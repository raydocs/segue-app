; Standalone pre-signed uninstaller for Segue on Windows (lane W4).
;
; Compiled directly with makensis so uninstall.exe is Authenticode-signed at
; build time alongside the service and app binaries. Delegates cleanup (boot
; task, SCM services, Segue WFP/NRPT rules, shortcut, versioned folders) to
; the installed `segue-update.exe uninstall`.

Unicode True
SetCompressor /SOLID lzma

!ifndef SEGUE_VERSION
  !error "SEGUE_VERSION must be defined"
!endif
!ifndef SEGUE_OUT_FILE
  !error "SEGUE_OUT_FILE must be defined"
!endif
!ifndef SEGUE_PUBLISHER
  !define SEGUE_PUBLISHER "Segue"
!endif

!include "MUI2.nsh"
!ifdef SEGUE_ICON
  !define MUI_ICON "${SEGUE_ICON}"
  !define MUI_UNICON "${SEGUE_ICON}"
!endif
!include "LogicLib.nsh"

Name "Segue Uninstaller"
OutFile "${SEGUE_OUT_FILE}"
InstallDir "$PROGRAMFILES64\Segue"
RequestExecutionLevel admin

VIProductVersion "${SEGUE_VI_VERSION}"
VIAddVersionKey "ProductName" "Segue"
VIAddVersionKey "CompanyName" "${SEGUE_PUBLISHER}"
VIAddVersionKey "FileDescription" "Segue Uninstaller"
VIAddVersionKey "FileVersion" "${SEGUE_VERSION}"
VIAddVersionKey "LegalCopyright" "Segue"

!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Var ProgramDataDir
Var CurrentBuild
Var UpdaterPath
Var CurrentFile

Section "Remove Segue" SecRemove
  SetRegView 64

  ReadEnvStr $ProgramDataDir "ProgramData"
  ${If} $ProgramDataDir == ""
    StrCpy $ProgramDataDir "C:\ProgramData"
  ${EndIf}

  StrCpy $UpdaterPath ""
  ${If} ${FileExists} "$ProgramDataDir\Segue\boot\segue-update.exe"
    StrCpy $UpdaterPath "$ProgramDataDir\Segue\boot\segue-update.exe"
  ${ElseIf} ${FileExists} "$ProgramDataDir\Segue\current"
    FileOpen $CurrentFile "$ProgramDataDir\Segue\current" r
    FileRead $CurrentFile $CurrentBuild
    FileClose $CurrentFile
    ; Trim trailing CR/LF.
    ${Do}
      StrCpy $1 $CurrentBuild 1 -1
      ${If} $1 == "$\n"
      ${OrIf} $1 == "$\r"
        StrCpy $CurrentBuild $CurrentBuild -1
      ${Else}
        ${ExitDo}
      ${EndIf}
    ${Loop}
    ${If} ${FileExists} "$PROGRAMFILES64\Segue\bin\$CurrentBuild\segue-update.exe"
      StrCpy $UpdaterPath "$PROGRAMFILES64\Segue\bin\$CurrentBuild\segue-update.exe"
    ${EndIf}
  ${EndIf}

  ${If} $UpdaterPath != ""
    InitPluginsDir
    ClearErrors
    CopyFiles /SILENT "$UpdaterPath" "$PLUGINSDIR\segue-update.exe"
    ${If} ${Errors}
      SetErrorLevel 1
      Abort "Could not copy the Segue cleanup tool. Retry uninstall."
    ${EndIf}
    DetailPrint "Running segue-update uninstall..."
    nsExec::ExecToLog '"$PLUGINSDIR\segue-update.exe" uninstall'
    Pop $0
    ${If} $0 == "error"
      SetErrorLevel 1
      Abort "Could not start the Segue cleanup tool. Retry uninstall."
    ${ElseIf} $0 != 0
      SetErrorLevel $0
      Abort "segue-update uninstall failed (exit code $0)."
    ${EndIf}
  ${Else}
    ; Keep the uninstall entry: services and network rules can still be active.
    SetErrorLevel 2
    Abort "Segue cleanup tool missing. Reinstall Segue, then retry uninstall."
  ${EndIf}

  ; segue.nsi's crash-dump keys. The dumps themselves stay with logs\.
  DeleteRegKey HKLM "Software\Microsoft\Windows\Windows Error Reporting\LocalDumps\SegueService.exe"
  DeleteRegKey HKLM "Software\Microsoft\Windows\Windows Error Reporting\LocalDumps\segue-kernel.exe"
  DeleteRegKey HKLM "Software\Microsoft\Windows\Windows Error Reporting\LocalDumps\Segue.exe"

  Delete /REBOOTOK "$PROGRAMFILES64\Segue\uninstall.exe"
  RMDir /REBOOTOK "$PROGRAMFILES64\Segue"
SectionEnd
