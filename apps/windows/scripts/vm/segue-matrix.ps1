<#
.SYNOPSIS
  Segue Windows test matrix (lane W7): install, arm, AI lock, kill recovery,
  update/rollback, diagnostics export, Tono migration, uninstall.
.DESCRIPTION
  The Windows counterpart of apps/macos/scripts/vm-ailock-matrix.sh and
  vm-app-e2e.sh. Takes a clean Windows machine through the rows of
  docs/design/windows.md section 6 and prints one PASS/FAIL/SKIP line per row,
  then a SUMMARY line. Exits 1 when any row fails.

  It installs services, WFP filters, NRPT rules, and synthetic Tono objects,
  so it refuses to run unless SEGUE_WIN_MATRIX=throwaway and the shell is
  elevated. Run it in Windows PowerShell 5.1 (powershell.exe) or pwsh.

  See README.md next to this script for the inputs and the real-machine command.
#>
[CmdletBinding()]
param(
  # Signed SegueSetup-<version>-<build>.exe (package.py pack + sign-dev.ps1).
  [Parameter(Mandatory = $true)][string]$SetupExe,
  # package.py stage directory whose payload\ was signed into $SetupExe.
  [Parameter(Mandatory = $true)][string]$StageDir,
  # PFX that signed the payload; signs the fixture exes with the same publisher.
  [Parameter(Mandatory = $true)][string]$PfxPath,
  # PFX password; empty uses sign-dev.ps1's default.
  [string]$PfxPassword = "",
  # Build number of $SetupExe; defaults to the number after the last '-'.
  [string]$Build = "",
  [string]$WorkDir = "$env:SystemDrive\segue-matrix",
  # Optional: a directory with install-bundle.json (one install_bundle request
  # line) for a reachable relay; enables the tunnel and kill-kernel rows.
  [string]$BundleDir = "",
  # Optional: a real Tono setup .exe for the real-Tono handoff row.
  [string]$TonoSetup = "",
  # Optional: run only rows whose names match one of these wildcards.
  [string[]]$Only = @(),
  # Optional: a second signed SegueSetup packed from the same stage with build
  # $Build + 1, for the update-run-service row (no UAC update through
  # SegueService). Without it that row is skipped.
  [string]$NextSetupExe = ""
)

$ErrorActionPreference = "Stop"

if ($env:SEGUE_WIN_MATRIX -ne "throwaway") {
  throw "Refusing to run: set SEGUE_WIN_MATRIX=throwaway on a machine you can wipe (installs services, WFP, NRPT, and synthetic Tono state)."
}
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Refusing to run: start the shell as Administrator."
}
if (Get-Service SegueService -ErrorAction SilentlyContinue) {
  throw "Segue is already installed. Start from a clean machine, or run `"$env:ProgramFiles\Segue\uninstall.exe`" /S first."
}

$SetupExe = (Resolve-Path -LiteralPath $SetupExe).Path
if ($NextSetupExe -ne "") { $NextSetupExe = (Resolve-Path -LiteralPath $NextSetupExe).Path }
$StageDir = (Resolve-Path -LiteralPath $StageDir).Path
$PfxPath = (Resolve-Path -LiteralPath $PfxPath).Path
if ($Build -eq "") { $Build = [IO.Path]::GetFileNameWithoutExtension($SetupExe).Split("-")[-1] }
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$WorkDir = (Resolve-Path -LiteralPath $WorkDir).Path

$SegueRoot = Join-Path $env:ProgramFiles "Segue"
$StateDir = Join-Path $env:ProgramData "Segue"
$TonoData = Join-Path $env:ProgramData "Tono"
$TonoInstall = Join-Path $env:ProgramFiles "Tono"
$Shortcut = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\Segue.lnk"
$UninstallKey = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Segue"
$AiName = "api.anthropic.com"
$AiIp = "160.79.104.10"        # inside cidr 160.79.104.0/23 of ai-lock.txt
$PlainIp = "1.1.1.1"           # a literal IP outside the AI CIDRs
$Utf8 = New-Object Text.UTF8Encoding($false)

# ---- helpers -------------------------------------------------------------

function Write-Utf8([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, $Text, $Utf8) }

function Quote-Arg([string]$a) {
  if ($a -eq "") { return '""' }
  if ($a.StartsWith("_?=")) { return $a }  # NSIS wants _?= last and unquoted
  if ($a -notmatch '[\s"]') { return $a }
  return '"' + ($a -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"'
}

# Runs a native program without PowerShell's stderr-as-error handling.
function Invoke-Native([string]$Exe, [string[]]$ArgList = @(), [int]$TimeoutMs = 300000) {
  $psi = New-Object Diagnostics.ProcessStartInfo
  $psi.FileName = $Exe
  $psi.Arguments = (($ArgList | ForEach-Object { Quote-Arg $_ }) -join " ")
  $psi.UseShellExecute = $false
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.StandardOutputEncoding = $Utf8
  $p = [Diagnostics.Process]::Start($psi)
  $outTask = $p.StandardOutput.ReadToEndAsync()
  $errTask = $p.StandardError.ReadToEndAsync()
  if (-not $p.WaitForExit($TimeoutMs)) {
    try { $p.Kill(); $null = $p.WaitForExit(5000) } catch {}
    return [pscustomobject]@{ Code = -1; Out = ""; Err = "timed out after $TimeoutMs ms"; TimedOut = $true }
  }
  # Bounded: a grandchild that inherited the pipes must not hang the matrix.
  $out = if ($outTask.Wait(15000)) { $outTask.Result } else { "" }
  $err = if ($errTask.Wait(5000)) { $errTask.Result } else { "" }
  return [pscustomobject]@{ Code = $p.ExitCode; Out = $out; Err = $err; TimedOut = $false }
}

function Wait-Until([scriptblock]$Condition, [int]$Seconds, [int]$StepMs = 500) {
  $deadline = (Get-Date).AddSeconds($Seconds)
  do {
    try { if (& $Condition) { return $true } } catch {}
    Start-Sleep -Milliseconds $StepMs
  } while ((Get-Date) -lt $deadline)
  return $false
}

function Fail([string]$Message) { throw "FAIL: $Message" }
function Skip([string]$Message) { throw "SKIP: $Message" }
function Assert([bool]$Condition, [string]$Message) { if (-not $Condition) { Fail $Message } }

function Current-Build {
  $p = Join-Path $StateDir "current"
  if (Test-Path -LiteralPath $p) { return ([IO.File]::ReadAllText($p)).Trim() }
  return ""
}

# The installed Segue.exe is the only image the service answers. For each
# call, the signed stand-in takes its place and the original goes back after,
# so reinstall and update rows still see the shipped file.
function Invoke-Pipe([string]$Pipe, [string]$Json, [int]$TimeoutMs = 20000, [string]$SetupFile = "") {
  $app = Join-Path $SegueRoot ("app\" + (Current-Build) + "\Segue.exe")
  $saved = "$app.matrix-orig"
  $req = Join-Path $WorkDir "request.json"
  Write-Utf8 $req $Json
  Move-Item -LiteralPath $app -Destination $saved -Force
  try {
    Copy-Item -LiteralPath $script:PipeClient -Destination $app -Force
    $pipeArgs = @($Pipe, $req)
    if ($SetupFile -ne "") { $pipeArgs += $SetupFile }
    $r = Invoke-Native $app $pipeArgs $TimeoutMs
    $script:PipeErr = $r.Err
  } finally {
    Remove-Item -LiteralPath $app -Force -ErrorAction SilentlyContinue
    Move-Item -LiteralPath $saved -Destination $app -Force
  }
  if ($r.TimedOut) { return $null }
  if ($r.Code -ne 0) { throw "pipe $Pipe exit $($r.Code): $($r.Err.Trim())" }
  return ($r.Out | ConvertFrom-Json)
}

function Get-Status {
  $r = Invoke-Pipe "segue-service" '{"version":1,"kind":"status_read"}'
  if ($null -eq $r -or $r.kind -ne "status") { throw "status_read: $($r | ConvertTo-Json -Compress -Depth 6)" }
  return $r.status
}

function Status-Line($s) {
  return "armed=$($s.armed) gen=$($s.generation) held=$($s.held) layer=$($s.ai_layer) filters_exact=$($s.filters_exact) names_held=$($s.names_held) guard=$($s.guard_listening) build=$($s.build) err=$($s.last_error)"
}

function Send-Arm {
  $g = (Get-Status).generation + 1
  $json = '{"version":1,"kind":"arm","arm":{"schemaVersion":1,"generation":' + $g + ',"intent":"user_connect","anchor_revision":1,"manifest_digest":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff","egress":[{"ip":"127.0.0.1","port":7443}],"exit_ifaces":[],"strict":false,"evidence":{"policy_version":null,"posture":"connecting"}}}'
  return Invoke-Pipe "segue-service" $json
}

function Send-Disarm {
  $g = (Get-Status).generation + 1
  return Invoke-Pipe "segue-service" ('{"version":1,"kind":"disarm","disarm":{"schemaVersion":1,"generation":' + $g + ',"intent":"user_disconnect"}}')
}

function Wait-Held([int]$Seconds = 30) {
  $ok = Wait-Until { $s = Get-Status; $s.armed -and $s.held -and $s.filters_exact -and $s.names_held } $Seconds
  if (-not $ok) { Fail ("not held: " + (Status-Line (Get-Status))) }
}

function Arm-And-Hold {
  $r = Send-Arm
  Assert ($r.kind -eq "status") ("arm refused: " + ($r | ConvertTo-Json -Compress -Depth 6))
  Wait-Held
}

function Ensure-Disarmed {
  if ((Get-Status).armed) { $null = Send-Disarm }
  $ok = Wait-Until { $s = Get-Status; -not $s.armed -and $s.ai_layer -eq "system" } 30
  Assert $ok ("still armed: " + (Status-Line (Get-Status)))
}

# 'open', 'refused:<wsa code>', or 'timeout'.
function Test-Tcp([string]$Ip, [int]$Port = 443, [int]$TimeoutMs = 4000) {
  $c = New-Object Net.Sockets.Socket([Net.Sockets.AddressFamily]::InterNetwork, [Net.Sockets.SocketType]::Stream, [Net.Sockets.ProtocolType]::Tcp)
  try {
    # WFP can refuse the connect synchronously, so BeginConnect throws too.
    try {
      $ar = $c.BeginConnect($Ip, $Port, $null, $null)
      if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs)) { return "timeout" }
      $c.EndConnect($ar); return "open:" + $c.LocalEndPoint.Address
    } catch [Net.Sockets.SocketException] { return "refused:" + $_.Exception.ErrorCode }
    catch { $inner = $_.Exception.InnerException; if ($inner -is [Net.Sockets.SocketException]) { return "refused:" + $inner.ErrorCode }; throw }
  } finally { $c.Close() }
}

# IPv4 answers through the Windows DNS Client (so NRPT applies), or @().
function Resolve-A([string]$Name) {
  Clear-DnsClientCache
  try {
    return @(Resolve-DnsName -Name $Name -Type A -ErrorAction Stop | Where-Object { $_.Type -eq "A" } | ForEach-Object { $_.IPAddress })
  } catch { return @() }
}

# Armed, AI traffic either fails at the guard or goes into the tunnel. With
# -BundleDir the kernel may be connected: AI names then get fake IPs from
# its DNS (198.18.0.0/15) and AI connects leave from the Segue adapter. A real
# answer, or a connect from any other address, is a leak.
function Assert-AiHeld([string]$Context) {
  $a = Resolve-A $AiName
  $real = @($a | Where-Object { $_ -notmatch '^198\.(18|19)\.' })
  Assert ($real.Count -eq 0) "$Context`: $AiName resolved to $($real -join ',')"
  $t = Test-Tcp $AiIp
  if ($t -like "open:*") {
    $tunnel = @(Get-NetIPAddress -InterfaceAlias "Segue" -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.IPAddress })
    Assert ($tunnel -contains $t.Substring(5)) "$Context`: TCP to AI CIDR $AiIp left from $($t.Substring(5)), not the Segue tunnel ($($tunnel -join ','))"
    return
  }
  Assert ($t -eq "refused:10013") "$Context`: TCP to AI CIDR $AiIp was $t, expected refused:10013 (WFP block) or the tunnel"
}

function Assert-Ordinary([string]$Context) {
  $a = Resolve-A "example.com"
  Assert ($a.Count -gt 0) "$Context`: example.com did not resolve"
}

function Get-ImagePath([string]$Name) {
  return (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$Name").ImagePath
}

function Get-ShortcutTarget {
  $shell = New-Object -ComObject WScript.Shell
  return $shell.CreateShortcut($Shortcut).TargetPath
}

function Assert-WholeBuild([string]$B) {
  Assert ((Current-Build) -eq $B) "current is '$(Current-Build)', expected $B"
  foreach ($svc in @("SegueService", "SegueRelease")) {
    $ip = Get-ImagePath $svc
    Assert ($ip -like "*\Segue\bin\$B\$svc.exe*") "$svc ImagePath $ip does not name build $B"
  }
  $t = Get-ShortcutTarget
  Assert ($t -like "*\Segue\app\$B\Segue.exe") "Segue.lnk targets $t"
  $ok = Wait-Until { (Get-Status).build -eq $B } 60
  Assert $ok "status_read build is $((Get-Status).build), expected $B"
}

function Segue-NrptCount {
  return @(Get-DnsClientNrptPolicy -ErrorAction SilentlyContinue | Where-Object { ($_.NameServers -join ",") -like "*127.83.0.*" }).Count
}

function Read-Result { return (Get-Content -LiteralPath (Join-Path $StateDir "update\result.json") -Raw | ConvertFrom-Json) }

function Intent-Hash { return (Get-FileHash -LiteralPath (Join-Path $StateDir "ai-lock.intent")).Hash }

# The shipped updater from the payload, as SegueSetup runs it, so pruning an
# old bin\<build> never removes the running updater.
function Updater { return (Join-Path $StageDir "payload\bin\segue-update.exe") }

function Tono-Survey {
  $exe = Join-Path $SegueRoot ("bin\" + (Current-Build) + "\SegueService.exe")
  $r = Invoke-Native $exe @("tono-survey") 60000
  if ($r.Code -ne 0) { throw "tono-survey exit $($r.Code): $($r.Err)" }
  return ($r.Out | ConvertFrom-Json)
}

# ---- results -------------------------------------------------------------

$Results = New-Object Collections.ArrayList

function Row([string]$Name, [scriptblock]$Body) {
  if ($Only.Count -gt 0 -and -not ($Only | Where-Object { $Name -like $_ })) {
    $result = "SKIP"; $note = "not in -Only"; $secs = 0
  } else {
    Write-Host ("....  {0} started {1:HH:mm:ss}" -f $Name, (Get-Date))
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
      $out = & $Body
      $result = "PASS"; $note = (@($out) | Where-Object { $_ -is [string] }) -join "; "
    } catch {
      $msg = $_.Exception.Message
      if ($msg -like "SKIP: *") { $result = "SKIP"; $note = $msg.Substring(6) }
      elseif ($msg -like "FAIL: *") { $result = "FAIL"; $note = $msg.Substring(6) }
      else { $result = "FAIL"; $note = "$msg (line $($_.InvocationInfo.ScriptLineNumber))" }
    }
    $secs = [math]::Round($sw.Elapsed.TotalSeconds, 1)
  }
  [void]$Results.Add([pscustomobject]@{ row = $Name; result = $result; seconds = $secs; note = $note })
  Write-Host ("{0,-4} {1,-34} {2,6}s  {3}" -f $result, $Name, $secs, $note)
}

# Tray labels built from code points: Windows PowerShell 5.1 reads a BOM-less
# script as ANSI, so the file stays ASCII.
$ExportLabel = -join [char[]](0x5BFC, 0x51FA, 0x8BCA, 0x65AD, 0x5305)                            # export diagnostics
$ToolsLabel = -join [char[]](0x4FDD, 0x62A4, 0x81EA, 0x68C0, 0x4E0E, 0x6545, 0x969C, 0x5DE5, 0x5177) # self-check and tools

# ---- fixture -------------------------------------------------------------

$csc = Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$fixtureSrc = Join-Path $PSScriptRoot "matrix-fixture.cs"
$fixtureDir = Join-Path $WorkDir "fixture"
New-Item -ItemType Directory -Force -Path $fixtureDir | Out-Null
$fixture = Join-Path $fixtureDir "matrix-fixture.exe"
$r = Invoke-Native $csc @("/nologo", "/target:exe", "/platform:x64", "/r:System.ServiceProcess.dll", "/out:$fixture", $fixtureSrc)
if ($r.Code -ne 0) { throw "csc failed: $($r.Out)$($r.Err)" }
$script:PipeClient = Join-Path $fixtureDir "Segue.exe"
$StubService = Join-Path $fixtureDir "SegueService.exe"
$TonoService = Join-Path $fixtureDir "tono-service.exe"
$TonoRelease = Join-Path $fixtureDir "tono-release.exe"
$TonoUninstall = Join-Path $fixtureDir "tono-service-uninstall.exe"
foreach ($copy in @($script:PipeClient, $StubService, $TonoService, $TonoRelease, $TonoUninstall)) {
  Copy-Item -LiteralPath $fixture -Destination $copy -Force
}
$signArgs = @{ Files = @($script:PipeClient, $StubService); PfxPath = $PfxPath; TrustMachine = $true }
if ($PfxPassword -ne "") { $signArgs.PfxPassword = $PfxPassword }
& (Join-Path $PSScriptRoot "..\..\installer\sign-dev.ps1") @signArgs | Out-Null

Write-Host "segue-matrix: setup=$SetupExe build=$Build work=$WorkDir"

# ---- install -------------------------------------------------------------

Row "install" {
  $r = Invoke-Native $SetupExe @("/S")
  Assert ($r.Code -eq 0) "SegueSetup /S exit $($r.Code)"
  Assert-WholeBuild $Build
  foreach ($f in @("SegueService.exe", "SegueRelease.exe", "segue-update.exe", "segue-kernel.exe", "wintun.dll", "ai-lock.txt", "cloud.json")) {
    Assert (Test-Path -LiteralPath (Join-Path $SegueRoot "bin\$Build\$f")) "bin\$Build\$f missing"
  }
  foreach ($svc in @("SegueService", "SegueRelease")) {
    $s = Get-Service $svc
    Assert ($s.Status -eq "Running") "$svc is $($s.Status)"
    $qc = (Invoke-Native "sc.exe" @("qc", $svc)).Out
    Assert ($qc -match "AUTO_START") "$svc is not auto start"
    Assert ($qc -match "BFE") "$svc does not depend on BFE"
    $fail = (Invoke-Native "sc.exe" @("qfailure", $svc)).Out
    Assert ($fail -match "RESTART") "$svc has no restart recovery action"
  }
  Assert ((Invoke-Native "schtasks.exe" @("/query", "/tn", "\Segue\BootRepair")).Code -eq 0) "BootRepair task missing"
  Assert (Test-Path $UninstallKey) "uninstall registry key missing"
  Assert (Test-Path -LiteralPath (Join-Path $StateDir "boot\segue-update.exe")) "boot updater missing"
  $s = Get-Status
  Assert (-not $s.armed) "fresh install is armed"
  "build $Build, services running, BootRepair and Segue.lnk in place"
}

Row "install-state-dacl" {
  # Users get traverse only (FX, not inherited) so they can open the
  # *.last-failure.json files; never list, read, or write.
  $acl = Get-Acl -LiteralPath $StateDir
  $deny = [Security.AccessControl.FileSystemRights]"ListDirectory,CreateFiles,CreateDirectories,WriteAttributes,WriteExtendedAttributes,DeleteSubdirectoriesAndFiles,Delete,ChangePermissions,TakeOwnership"
  foreach ($ace in @($acl.Access | Where-Object { $_.IdentityReference -match "Users$|Everyone$|Authenticated Users$" -and $_.AccessControlType -eq "Allow" })) {
    Assert (($ace.FileSystemRights -band $deny) -eq 0) "ProgramData\Segue grants $($ace.IdentityReference) $($ace.FileSystemRights)"
    Assert ($ace.InheritanceFlags -eq "None") "ProgramData\Segue Users entry is inherited by children"
  }
  foreach ($f in @("allowed-sid", "ai-lock.intent", "control.json")) {
    $path = Join-Path $StateDir $f
    if (-not (Test-Path -LiteralPath $path)) { continue }
    $leak = @((Get-Acl -LiteralPath $path).Access | Where-Object { $_.IdentityReference -match "Users$|Everyone$" -and $_.AccessControlType -eq "Allow" })
    Assert ($leak.Count -eq 0) "$f grants $($leak[0].IdentityReference) $($leak[0].FileSystemRights)"
  }
  "ProgramData\Segue: Users traverse only; secrets SYSTEM and Administrators only"
}

Row "reinstall-noop" {
  $before = @((Get-CimInstance Win32_Service -Filter "Name='SegueService'").ProcessId, (Get-CimInstance Win32_Service -Filter "Name='SegueRelease'").ProcessId)
  $r = Invoke-Native $SetupExe @("/S")
  Assert ($r.Code -eq 0) "second SegueSetup /S exit $($r.Code)"
  $res = Read-Result
  Assert ($res.code -eq "noop") "result.json code $($res.code), expected noop"
  $after = @((Get-CimInstance Win32_Service -Filter "Name='SegueService'").ProcessId, (Get-CimInstance Win32_Service -Filter "Name='SegueRelease'").ProcessId)
  Assert (($before -join ",") -eq ($after -join ",")) "service PIDs changed $($before -join ',') -> $($after -join ',')"
  "noop, PIDs $($after -join ',') unchanged"
}

Row "reinstall-repairs" {
  $null = Invoke-Native "sc.exe" @("config", "SegueService", "binPath=", "C:\segue-matrix-broken\SegueService.exe")
  Assert ((Get-ImagePath "SegueService") -like "*segue-matrix-broken*") "could not break ImagePath"
  $r = Invoke-Native $SetupExe @("/S")
  Assert ($r.Code -eq 0) "SegueSetup /S over a broken install exit $($r.Code)"
  Assert-WholeBuild $Build
  "broken ImagePath repaired, result $((Read-Result).code)"
}

# ---- AI lock -------------------------------------------------------------

Row "armed-guard" {
  Assert-Ordinary "before arm"
  Arm-And-Hold
  $s = Get-Status
  Assert ($s.ai_layer -in @("guard", "tunnel")) "layer $($s.ai_layer)"
  Assert $s.guard_listening "guard not listening"
  Assert ((Segue-NrptCount) -gt 0) "no NRPT rule points at 127.83.0.x"
  Assert-AiHeld "armed"
  Assert-Ordinary "armed"
  Status-Line $s
}

Row "expected-leak-literal-ip" {
  $t = Test-Tcp $PlainIp
  if ($t -eq "timeout") { Skip "no route to $PlainIp from this machine" }
  Assert ($t -like "open:*") "TCP to $PlainIp was $t"
  "literal IP outside the AI CIDRs connects (stated leak, section 2.5)"
}

Row "expected-leak-doh" {
  $curl = Join-Path $env:WINDIR "System32\curl.exe"
  $r = Invoke-Native $curl @("-s", "-m", "10", "-H", "accept: application/dns-json", "https://$PlainIp/dns-query?name=$AiName&type=A") 20000
  if ($r.Code -ne 0) { Skip "DoH resolver $PlainIp unreachable (curl exit $($r.Code))" }
  Assert ($r.Out -match '"Answer"') "DoH reply has no answer: $($r.Out)"
  Assert ((Test-Tcp $AiIp) -eq "refused:10013") "AI CIDR not blocked while DoH answered"
  "app DoH to an unarmed resolver answers; the AI CIDR stays blocked (stated leak)"
}

Row "tunnel-connected" {
  if ($BundleDir -eq "") { Skip "needs -BundleDir with install-bundle.json and a reachable relay" }
  $r = Invoke-Pipe "segue-service" ([IO.File]::ReadAllText((Join-Path $BundleDir "install-bundle.json")))
  Assert ($r.kind -ne "error") "install_bundle: $($r.error.code) $($r.error.message)"
  $ok = Wait-Until { (Get-Status).ai_layer -eq "tunnel" } 60
  Assert $ok ("no tunnel: " + (Status-Line (Get-Status)))
  Assert-Ordinary "tunnel"
  Status-Line (Get-Status)
}

Row "kill-kernel" {
  if ($BundleDir -eq "") { Skip "needs -BundleDir (no kernel runs without a bundle)" }
  $k = Get-Process segue-kernel -ErrorAction SilentlyContinue
  Assert ($null -ne $k) "segue-kernel is not running"
  Stop-Process -Id $k.Id -Force
  Start-Sleep -Milliseconds 300
  Assert-AiHeld "kernel killed"
  Assert-Ordinary "kernel killed"
  $ok = Wait-Until { $s = Get-Status; $s.ai_layer -eq "tunnel" -and (Get-Process segue-kernel -ErrorAction SilentlyContinue).Id -ne $k.Id } 30
  Assert $ok ("no recovery: " + (Status-Line (Get-Status)))
  "names failed fast and AI CIDR dropped while down; tunnel back"
}

Row "kill-service" {
  $svcPid = (Get-CimInstance Win32_Service -Filter "Name='SegueService'").ProcessId
  Stop-Process -Id $svcPid -Force
  Start-Sleep -Milliseconds 500
  Assert-AiHeld "service killed"
  Assert-Ordinary "service killed"
  $ok = Wait-Until { (Get-CimInstance Win32_Service -Filter "Name='SegueService'").ProcessId -notin @(0, $svcPid) } 90
  Assert $ok "SCM did not restart SegueService"
  Wait-Held 60
  "held while down; SCM restarted and re-armed from intent"
}

Row "diagnostics-pipe" {
  $script:DiagMarker = "segue-matrix-" + [guid]::NewGuid().ToString("N")
  foreach ($daemon in @("service", "release")) {
    $log = Join-Path $StateDir "logs\$daemon.stderr.log"
    $fs = New-Object IO.FileStream($log, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]"ReadWrite,Delete")
    $bytes = $Utf8.GetBytes("$daemon`: $script:DiagMarker`r`n")
    $fs.Write($bytes, 0, $bytes.Length); $fs.Close()
  }
  $r = Invoke-Pipe "segue-service" '{"version":1,"kind":"diagnostics_read"}'
  Assert ($r.kind -eq "diagnostics") "diagnostics_read: $($r | ConvertTo-Json -Compress -Depth 4)"
  foreach ($name in @("service.stderr.log", "release.stderr.log")) {
    $f = @($r.diagnostics.logs | Where-Object { $_.name -eq $name })
    Assert ($f.Count -eq 1) "diagnostics_read has no $name (has: $(($r.diagnostics.logs | ForEach-Object { $_.name }) -join ', '))"
    Assert ($f[0].body -match $script:DiagMarker) "$name body lacks the matrix line"
  }
  "service.stderr.log and release.stderr.log lines cross the pipe"
}

Row "diagnostics-zip" {
  if (-not (Test-Path variable:script:DiagMarker)) { Skip "diagnostics-pipe did not run" }
  if ((Get-Process -Id $PID).SessionId -eq 0 -or -not [Environment]::UserInteractive) { Skip "no interactive desktop for the tray app" }
  Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.IO.Compression.FileSystem
  $app = Join-Path $SegueRoot ("app\" + (Current-Build) + "\Segue.exe")
  Get-Process Segue -ErrorAction SilentlyContinue | Stop-Process -Force
  $started = Get-Date
  $ui = Start-Process -FilePath $app -PassThru
  try {
    $root = [Windows.Automation.AutomationElement]::RootElement
    $byName = { param($n) New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::NameProperty, $n) }
    $button = $null
    $found = Wait-Until {
      $win = $root.FindFirst([Windows.Automation.TreeScope]::Children, (New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::ProcessIdProperty, $ui.Id)))
      if ($null -eq $win) { return $false }
      $script:UiWindow = $win
      $all = $win.FindAll([Windows.Automation.TreeScope]::Descendants, (& $byName $ExportLabel))
      foreach ($b in $all) { if (-not $b.Current.IsOffscreen) { $script:UiButton = $b; return $true } }
      # The drawer summary reads "<label> <chevron>" (CSS ::after), so match its start.
      $tools = $null
      foreach ($e in $win.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
        if ($e.Current.Name.StartsWith($ToolsLabel)) { $tools = $e; break }
      }
      if ($null -ne $tools) {
        $pat = $null
        if ($tools.TryGetCurrentPattern([Windows.Automation.ExpandCollapsePattern]::Pattern, [ref]$pat)) { $pat.Expand() }
        elseif ($tools.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern, [ref]$pat)) { $pat.Invoke() }
      }
      return $false
    } 45 1000
    if (-not $found) { Skip "tray window or export-diagnostics button not found through UI Automation" }
    $script:UiButton.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()
    $zip = $null
    $ok = Wait-Until {
      $cands = @(Get-ChildItem -Path @("$env:USERPROFILE\Downloads", $env:USERPROFILE, $env:TEMP) -Filter "segue-diagnostics-*.zip" -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $started.AddSeconds(-2) } | Sort-Object LastWriteTime)
      if ($cands.Count -gt 0) { $script:Zip = $cands[-1].FullName; return $true }
      return $false
    } 30
    Assert $ok "no segue-diagnostics-*.zip appeared after the export-diagnostics click"
    $archive = [IO.Compression.ZipFile]::OpenRead($script:Zip)
    try {
      foreach ($name in @("status.json", "logs/service.stderr.log", "logs/release.stderr.log")) {
        $e = $archive.GetEntry($name)
        Assert ($null -ne $e) "zip has no $name"
        if ($name -like "logs/*") {
          $reader = New-Object IO.StreamReader($e.Open())
          $text = $reader.ReadToEnd(); $reader.Close()
          Assert ($text -match $script:DiagMarker) "zip $name lacks the matrix line"
        }
      }
    } finally { $archive.Dispose() }
    "$script:Zip has SegueService and SegueRelease log lines"
  } finally {
    Stop-Process -Id $ui.Id -Force -ErrorAction SilentlyContinue
  }
}

Row "restore-service-wedged" {
  $svcPid = (Get-CimInstance Win32_Service -Filter "Name='SegueService'").ProcessId
  if (-not ("SegueMatrix.Nt" -as [type])) {
    Add-Type -Namespace SegueMatrix -Name Nt -MemberDefinition '[DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr h); [DllImport("kernel32.dll")] public static extern IntPtr OpenProcess(int a, bool i, int pid);'
  }
  $h = [SegueMatrix.Nt]::OpenProcess(0x1F0FFF, $false, $svcPid)
  Assert ([SegueMatrix.Nt]::NtSuspendProcess($h) -eq 0) "could not suspend SegueService"
  $wedged = Invoke-Pipe "segue-service" '{"version":1,"kind":"status_read"}' 4000
  Assert ($null -eq $wedged) "status_read answered while the service was suspended"
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $r = Invoke-Pipe "segue-release" '{"version":1,"kind":"restore"}' 90000
  Assert ($null -ne $r) "restore did not answer in 90 s"
  Assert ($r.kind -eq "report" -and $r.report.outcome -eq "restored") "restore: $($r | ConvertTo-Json -Compress -Depth 5)"
  $ms = $sw.ElapsedMilliseconds
  Assert ((Segue-NrptCount) -eq 0) "Segue NRPT rules left after restore"
  Assert ((Resolve-A $AiName).Count -gt 0) "$AiName still does not resolve after restore"
  Assert ((Test-Tcp $AiIp) -ne "refused:10013") "AI CIDR still blocked after restore"
  $ok = Wait-Until { $s = Get-Status; -not $s.armed -and $s.ai_layer -eq "system" } 90
  Assert $ok "service did not come back disarmed"
  "restored in $ms ms; service back, disarmed"
}

# ---- update / rollback ---------------------------------------------------

$Payload = Join-Path $StageDir "payload"
$NextBuild = [int]$Build

# ---- update_run: SegueService runs a setup it verified, no UAC ----------
#
# The stand-in Segue.exe plays a user who controls the installed app: it may
# send any release and any file. Releases are signed with the CI dev cloud's
# public test policy key (sign-test-release.mjs); a real install never trusts it.

$ReleaseSigner = Join-Path $PSScriptRoot "sign-test-release.mjs"
$TestPolicyLabel = "segue-cloud-contract-policy-v1"

function Test-Release([int]$B, [string]$File, [string]$Label = $TestPolicyLabel) {
  $sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $File).Hash.ToLowerInvariant()
  $out = Join-Path $WorkDir "release-$B.json"
  $r = Invoke-Native "node" @($ReleaseSigner, "sign", "--label", $Label, "--build", "$B", "--sha256", $sha, "--out", $out)
  if ($r.Code -ne 0) { throw "sign-test-release: $($r.Err)" }
  return ([IO.File]::ReadAllText($out)).Trim()
}

function Send-UpdateRun([string]$Release, [string]$File, [int]$TimeoutMs = 20000) {
  $json = (@{ version = 1; kind = "update_run"; update_run = @{ schemaVersion = 1; release = $Release; setup_handle = "__SETUP_HANDLE__" } } | ConvertTo-Json -Compress -Depth 4)
  return Invoke-Pipe "segue-service" $json $TimeoutMs $File
}

function Assert-TestKeyTrusted {
  $cloud = Get-Content -LiteralPath (Join-Path $SegueRoot ("bin\" + (Current-Build) + "\cloud.json")) -Raw | ConvertFrom-Json
  $pub = (Invoke-Native "node" @($ReleaseSigner, "public", "--label", $TestPolicyLabel)).Out.Trim()
  if (-not (@($cloud.policy_public_keys | ForEach-Object { $_.public_key.Trim() }) -contains $pub)) {
    Skip "the installed cloud.json does not trust the test policy key (not the CI dev cloud.json)"
  }
}

Row "update-run-refuses" {
  if (-not (Get-Command node -ErrorAction SilentlyContinue)) { Skip "node is not on PATH" }
  Assert-TestKeyTrusted
  $old = Current-Build
  $next = [int]$old + 1
  # An unsigned exe: the fixture copy that sign-dev.ps1 never signed.
  $unsigned = $TonoService
  $cases = @(
    @("same build", (Test-Release ([int]$old) $SetupExe), $SetupExe),
    @("older build", (Test-Release ([Math]::Max(1, [int]$old - 1)) $SetupExe), $SetupExe),
    @("foreign release key", (Test-Release $next $SetupExe "someone-else"), $SetupExe),
    @("bytes are not the release's", (Test-Release $next $unsigned), $SetupExe),
    @("unsigned setup", (Test-Release $next $unsigned), $unsigned)
  )
  foreach ($c in $cases) {
    $r = Send-UpdateRun $c[1] $c[2]
    Assert ($null -ne $r -and $r.kind -eq "error" -and $r.error.code -eq "setup_rejected") "$($c[0]): $($r | ConvertTo-Json -Compress -Depth 4)"
  }
  # A forged signature over a valid body.
  $forged = (Test-Release $next $SetupExe) | ConvertFrom-Json
  $forged.sig = ("A" * 86) + "=="
  $r = Send-UpdateRun ($forged | ConvertTo-Json -Compress) $SetupExe
  Assert ($r.error.code -eq "setup_rejected") "forged signature: $($r | ConvertTo-Json -Compress -Depth 4)"
  Assert ((Current-Build) -eq $old) "current moved to $(Current-Build)"
  Assert (-not (Test-Path -LiteralPath (Join-Path $StateDir "setup"))) "a rejected setup copy was left in %ProgramData%\Segue\setup"
  "6 forged, stale, foreign, swapped and unsigned requests refused; nothing ran"
}

Row "update-run-service" {
  if ($NextSetupExe -eq "") { Skip "needs -NextSetupExe (a setup packed with build $Build + 1)" }
  if (-not (Get-Command node -ErrorAction SilentlyContinue)) { Skip "node is not on PATH" }
  Assert-TestKeyTrusted
  $old = Current-Build
  $next = [int][IO.Path]::GetFileNameWithoutExtension($NextSetupExe).Split("-")[-1]
  Assert ($next -gt [int]$old) "-NextSetupExe build $next is not above $old"
  Arm-And-Hold
  $intent = Intent-Hash
  # Not elevated: the stand-in runs as this shell's user, but the run is
  # SegueService's. No UAC can appear on a service-started setup.
  $r = Send-UpdateRun (Test-Release $next $NextSetupExe) $NextSetupExe 600000
  Assert ($null -ne $r -and $r.kind -eq "update_started") "update_run: $($r | ConvertTo-Json -Compress -Depth 4)"
  Assert ($r.update_started.build -eq $next) "update_started build $($r.update_started.build)"
  Assert ($script:PipeErr -match "setup_exit=0") "setup exit: $($script:PipeErr.Trim())"
  Assert ((Read-Result).code -eq "ok") "result.json code $((Read-Result).code)"
  Assert-WholeBuild "$next"
  Assert ((Intent-Hash) -eq $intent) "ai-lock.intent changed"
  Wait-Held
  Assert-AiHeld "after a service-run update"
  $script:NextBuild = $next
  "SegueService ran SegueSetup $next as SYSTEM; whole build $next, intent unchanged, held"
}

Row "update" {
  Arm-And-Hold
  $intent = Intent-Hash
  $script:NextBuild++
  $r = Invoke-Native (Updater) @("apply", "--source", $Payload, "--build", "$script:NextBuild")
  Assert ($r.Code -eq 0) "apply exit $($r.Code): $($r.Err.Trim())"
  Assert ((Read-Result).code -eq "ok") "result.json code $((Read-Result).code)"
  Assert-WholeBuild "$script:NextBuild"
  Assert ((Intent-Hash) -eq $intent) "ai-lock.intent changed"
  Wait-Held
  Assert-AiHeld "after update"
  "now on build $script:NextBuild, intent unchanged, held"
}

foreach ($stage in @("verify_source", "place_folders", "stop_services", "swap_current", "write_bindings", "start_services", "verify_health", "commit")) {
  foreach ($edge in @("before", "after")) {
    $script:KillStage = $stage; $script:KillEdge = $edge
    Row "update-killed-$stage-$edge" {
      $old = Current-Build
      $intent = Intent-Hash
      $script:NextBuild++
      $new = "$script:NextBuild"
      $r = Invoke-Native (Updater) @("apply", "--source", $Payload, "--build", $new, "--dev", "--kill-at", "$($script:KillStage):$($script:KillEdge)")
      Assert ($r.Code -eq 99) "apply --kill-at exit $($r.Code), expected 99: $($r.Err.Trim())"
      $boot = Join-Path $StateDir "boot\segue-update.exe"
      $rep = Invoke-Native $boot @("repair")
      Assert ($rep.Code -eq 0) "boot repair exit $($rep.Code): $($rep.Err.Trim())"
      $expect = $new
      if (@("verify_source", "place_folders", "stop_services") -contains $script:KillStage -or "$($script:KillStage):$($script:KillEdge)" -eq "swap_current:before") { $expect = $old }
      Assert-WholeBuild $expect
      Assert ((Intent-Hash) -eq $intent) "ai-lock.intent changed"
      Wait-Held 60
      "killed, repaired to whole build $expect"
    }
  }
}

Row "rollback-unhealthy" {
  $old = Current-Build
  $intent = Intent-Hash
  $bad = Join-Path $WorkDir "payload-unhealthy"
  if (Test-Path -LiteralPath $bad) { Remove-Item -Recurse -Force -LiteralPath $bad }
  Copy-Item -Recurse -LiteralPath $Payload -Destination $bad
  Copy-Item -LiteralPath $StubService -Destination (Join-Path $bad "bin\SegueService.exe") -Force
  $script:NextBuild++
  $r = Invoke-Native (Updater) @("apply", "--source", $bad, "--build", "$script:NextBuild")
  Assert ($r.Code -ne 0) "apply of an unhealthy build exited 0"
  $res = Read-Result
  Assert ($res.code -eq "rolled_back") "result.json code $($res.code), expected rolled_back"
  Assert-WholeBuild $old
  Assert ((Intent-Hash) -eq $intent) "ai-lock.intent changed"
  Wait-Held 60
  "build $script:NextBuild never answered; rolled back to $old"
}

# ---- Tono migration ------------------------------------------------------

$TonoPresent = $null -ne (Get-Service TonoService -ErrorAction SilentlyContinue)

function Tono-Clear {
  foreach ($svc in @("TonoRelease", "TonoService")) {
    if (Get-Service $svc -ErrorAction SilentlyContinue) {
      $null = Invoke-Native "sc.exe" @("stop", $svc); Start-Sleep 1
      $null = Invoke-Native "sc.exe" @("delete", $svc)
    }
  }
  $null = Invoke-Native $fixture @("wfp-del")
  $null = Invoke-Native $fixture @("nrpt-del")
  foreach ($p in @($TonoData, $TonoInstall)) { if (Test-Path -LiteralPath $p) { Remove-Item -Recurse -Force -LiteralPath $p } }
}

# Synthetic Tono: services from the fixture, Tono-keyed WFP and NRPT objects.
function Tono-Plant([switch]$Uninstaller, [switch]$Binaries) {
  New-Item -ItemType Directory -Force -Path (Join-Path $TonoData "bin") | Out-Null
  $svcExe = Join-Path $TonoData "bin\tono-service.exe"
  $relExe = Join-Path $TonoData "bin\tono-release.exe"
  Copy-Item -LiteralPath $TonoService -Destination $svcExe -Force
  Copy-Item -LiteralPath $TonoRelease -Destination $relExe -Force
  foreach ($pair in @(@("TonoService", $svcExe), @("TonoRelease", $relExe))) {
    $r = Invoke-Native "sc.exe" @("create", $pair[0], "binPath=", $pair[1], "start=", "auto")
    Assert ($r.Code -eq 0) "sc create $($pair[0]): $($r.Out)"
    $r = Invoke-Native "sc.exe" @("start", $pair[0])
    Assert ($r.Code -eq 0) "sc start $($pair[0]): $($r.Out)"
  }
  if ($Uninstaller) {
    New-Item -ItemType Directory -Force -Path (Join-Path $TonoInstall "resources") | Out-Null
    Copy-Item -LiteralPath $TonoUninstall -Destination (Join-Path $TonoInstall "resources\tono-service-uninstall.exe") -Force
  }
  $r = Invoke-Native $fixture @("wfp-add"); Assert ($r.Code -eq 0) "wfp-add: $($r.Err)"
  $r = Invoke-Native $fixture @("nrpt-add"); Assert ($r.Code -eq 0) "nrpt-add: $($r.Err)"
  if (-not $Binaries) {
    $null = Invoke-Native "sc.exe" @("stop", "TonoService"); $null = Invoke-Native "sc.exe" @("stop", "TonoRelease")
    Start-Sleep 2
    Remove-Item -Force -LiteralPath $svcExe, $relExe
  }
  $s = Tono-Survey
  Assert ($s.wfp_provider -and $s.wfp_filters -ge 1) "synthetic Tono WFP not seen by tono-survey"
  Assert (@($s.nrpt_keys).Count -ge 1) "synthetic Tono NRPT keys not seen by tono-survey"
  return $s
}

function Assert-TonoGone($s) {
  Assert (-not $s.wfp_provider -and $s.wfp_filters -eq 0) "Tono WFP left: provider=$($s.wfp_provider) filters=$($s.wfp_filters)"
  Assert (@($s.nrpt_keys).Count -eq 0) "Tono NRPT keys left: $($s.nrpt_keys -join ',')"
}

# PowerShell scopes dynamically: inside Row, $Body is Row's own parameter, so
# the Tono body travels under another name.
function Tono-Row([string]$Name, [scriptblock]$TonoBody) {
  Row $Name {
    if ($TonoPresent) { Skip "a real Tono is installed; synthetic Tono rows need a machine without it" }
    Ensure-Disarmed
    try { & $TonoBody } finally { Tono-Clear }
  }
}

Tono-Row "tono-clean" {
  $s = Tono-Survey
  Assert ($s.tono_service -eq "absent" -and $s.update.state -eq "none" -and $s.wfp_filters -eq 0) "machine is not Tono-clean"
  Arm-And-Hold
  Assert ($null -eq (Get-Status).tono) "status carries a tono block on a clean machine"
  "no Tono; arm held, no tono status"
}

Tono-Row "tono-update-in-flight" {
  New-Item -ItemType Directory -Force -Path $TonoData | Out-Null
  $p = Start-Process -FilePath (Join-Path $env:WINDIR "System32\PING.EXE") -ArgumentList "-n", "600", "127.0.0.1" -WindowStyle Hidden -PassThru
  try {
    $started = (Get-Process -Id $p.Id).StartTime.ToFileTimeUtc()
    Write-Utf8 (Join-Path $TonoData "state.json") ('{"consumed_sequence":1,"generation":1,"attempt":{"attemptId":"segue-matrix","receipt":{"phase":"installationAuthorized"},"execution":"Consumed","executor":{"pid":' + $p.Id + ',"started_at":' + $started + '}},"manual_installer":null}')
    Assert ((Tono-Survey).update.state -eq "in_flight") "survey does not see the update in flight"
    $intent = Intent-Hash
    $r = Send-Arm
    Assert ($r.kind -eq "error" -and $r.error.code -eq "tono_active") "arm was not refused with tono_active: $($r | ConvertTo-Json -Compress -Depth 4)"
    Assert ((Intent-Hash) -eq $intent) "ai-lock.intent changed on refusal"
    "arm refused: $($r.error.message)"
  } finally { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
}

Tono-Row "tono-handoff" {
  $null = Tono-Plant -Uninstaller -Binaries
  Arm-And-Hold
  $s = Tono-Survey
  Assert-TonoGone $s
  Assert ($s.tono_service -eq "absent" -and $s.tono_release -eq "absent") "Tono services left: $($s.tono_service)/$($s.tono_release)"
  Assert-AiHeld "after handoff"
  "tono-service-uninstall.exe ran; Tono gone; held"
}

Tono-Row "tono-pending-update" {
  $null = Tono-Plant -Uninstaller -Binaries
  $state = Join-Path $TonoData "state.json"
  Write-Utf8 $state '{"consumed_sequence":3,"generation":5,"attempt":{"attemptId":"segue-matrix","receipt":{"phase":"installationAuthorized"},"execution":"Uncertain","executor":{"pid":99996,"started_at":133000000000000000}},"manual_installer":null}'
  $hash = (Get-FileHash -LiteralPath $state).Hash
  Assert ((Tono-Survey).update.state -eq "pending") "survey does not see a pending update"
  Arm-And-Hold
  $s = Tono-Survey
  Assert-TonoGone $s
  foreach ($svc in @("TonoService", "TonoRelease")) {
    Assert ((Invoke-Native "sc.exe" @("qc", $svc)).Out -match "DISABLED") "$svc is not disabled"
  }
  Assert ((Get-FileHash -LiteralPath $state).Hash -eq $hash) "Tono state.json changed"
  "emergency disarm, services disabled, state.json kept"
}

Tono-Row "tono-binary-gone" {
  $null = Tono-Plant
  $dns = Join-Path $TonoData "protected-dns.json"
  Write-Utf8 $dns '{"version":1,"interfaces":[{"luid":"0x6008000000000","servers":["192.0.2.53"]}]}'
  $hash = (Get-FileHash -LiteralPath $dns).Hash
  $before = Tono-Survey
  Assert (-not $before.has_service_uninstaller -and -not $before.has_service_binary) "Tono binaries still found"
  Arm-And-Hold
  $s = Tono-Survey
  Assert-TonoGone $s
  Assert ((Get-FileHash -LiteralPath $dns).Hash -eq $hash) "protected-dns.json changed"
  Assert (@($s.captured_dns_files) -contains "protected-dns.json") "protected-dns.json not reported"
  "cleaned up by key; protected-dns.json reported and kept"
}

Row "tono-real-handoff" {
  if ($TonoSetup -eq "") { Skip "needs -TonoSetup <Tono setup .exe>" }
  Ensure-Disarmed
  $r = Invoke-Native (Resolve-Path -LiteralPath $TonoSetup).Path @("/S")
  Assert ($r.Code -eq 0) "Tono setup /S exit $($r.Code)"
  Assert (Wait-Until { (Get-Service TonoService -ErrorAction SilentlyContinue).Status -eq "Running" } 120) "TonoService did not start"
  Arm-And-Hold
  $s = Tono-Survey
  Assert-TonoGone $s
  Assert ($s.tono_service -eq "absent") "TonoService still $($s.tono_service)"
  Assert-AiHeld "after real Tono handoff"
  "real Tono handed off; held"
}

# ---- reboot (by hand) ----------------------------------------------------

Row "reboot-armed" { Skip "reboot rows run by hand (docs/design/windows.md section 6); the script never reboots" }
Row "reboot-clear" { Skip "reboot rows run by hand (docs/design/windows.md section 6); the script never reboots" }

# ---- uninstall -----------------------------------------------------------

Row "uninstall-armed" {
  if (-not (Get-Status).armed) { Arm-And-Hold }
  $r = Invoke-Native (Join-Path $SegueRoot "uninstall.exe") @("/S", "_?=$SegueRoot")
  Assert ($r.Code -eq 0) "uninstall.exe /S exit $($r.Code)"
  $ok = Wait-Until { -not (Get-Service SegueService -ErrorAction SilentlyContinue) -and -not (Get-Service SegueRelease -ErrorAction SilentlyContinue) } 60
  Assert $ok "services still registered"
  Assert ((Invoke-Native "schtasks.exe" @("/query", "/tn", "\Segue\BootRepair")).Code -ne 0) "BootRepair task left"
  Assert ((Segue-NrptCount) -eq 0) "Segue NRPT rules left"
  Assert ((Test-Tcp $AiIp) -ne "refused:10013") "AI CIDR still blocked after uninstall"
  Assert ((Resolve-A $AiName).Count -gt 0) "$AiName does not resolve after uninstall"
  Assert (-not (Test-Path -LiteralPath $Shortcut)) "Segue.lnk left"
  Assert (-not (Test-Path $UninstallKey)) "uninstall registry key left"
  foreach ($d in @("bin", "app")) {
    $left = @(Get-ChildItem -LiteralPath (Join-Path $SegueRoot $d) -ErrorAction SilentlyContinue)
    Assert ($left.Count -eq 0) "$d\ still has $($left.Count) entries"
  }
  Assert (Test-Path -LiteralPath (Join-Path $StateDir "logs")) "logs\ removed (rule 5 keeps it)"
  "uninstalled while armed; AI names and CIDRs released; logs kept"
}

# ---- report --------------------------------------------------------------

$pass = @($Results | Where-Object { $_.result -eq "PASS" }).Count
$fail = @($Results | Where-Object { $_.result -eq "FAIL" }).Count
$skip = @($Results | Where-Object { $_.result -eq "SKIP" }).Count
$json = Join-Path $WorkDir "segue-matrix.json"
Write-Utf8 $json (@{ build = $Build; host = $env:COMPUTERNAME; at = (Get-Date).ToUniversalTime().ToString("o"); rows = $Results } | ConvertTo-Json -Depth 4)
Write-Host "SUMMARY pass=$pass fail=$fail skip=$skip json=$json"
if ($fail -gt 0) { exit 1 }
exit 0
