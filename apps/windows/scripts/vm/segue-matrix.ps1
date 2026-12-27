<#
.SYNOPSIS
  Segue Windows test matrix (lane W7): install, arm, AI lock, kill recovery,
  update/rollback, diagnostics export, uninstall.
.DESCRIPTION
  The Windows counterpart of apps/macos/scripts/vm-ailock-matrix.sh and
  vm-app-e2e.sh. Takes a clean Windows machine through the rows of
  docs/design/windows.md section 6 and prints one PASS/FAIL/SKIP line per row,
  then a SUMMARY line. Exits 1 when any row fails.

  It installs services, WFP filters, and NRPT rules, so it refuses to run unless SEGUE_WIN_MATRIX=throwaway and the shell is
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
  # Optional: run only rows whose names match one of these wildcards.
  [string[]]$Only = @(),
  # Optional: a second signed SegueSetup packed from the same stage with build
  # $Build + 1, for the update-run-service row (no UAC update through
  # SegueService). Without it that row is skipped.
  [string]$NextSetupExe = ""
)

$ErrorActionPreference = "Stop"

if ($env:SEGUE_WIN_MATRIX -ne "throwaway") {
  throw "Refusing to run: set SEGUE_WIN_MATRIX=throwaway on a machine you can wipe (installs services, WFP, and NRPT state)."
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
$Shortcut = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\Segue.lnk"
$UninstallKey = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Segue"
$WerDumpsKey = "HKLM:\Software\Microsoft\Windows\Windows Error Reporting\LocalDumps"
$DumpExes = @("SegueService.exe", "segue-kernel.exe", "Segue.exe")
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
  # With no default route left the stack answers before WFP is asked.
  $noRoute = $t -eq "refused:10051" -and $null -eq (Get-NetRoute -DestinationPrefix "0.0.0.0/0" -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
  Assert ($noRoute -or $t -eq "refused:10013") "$Context`: TCP to AI CIDR $AiIp was $t, expected refused:10013 (WFP block) or the tunnel"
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
  # Setup runs elevated, but the tray verifies current as a standard user.
  $acl = Get-Acl -LiteralPath (Join-Path $StateDir "current")
  $users = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq "S-1-5-32-545" -and $_.AccessControlType -eq "Allow" })
  Assert ($users.Count -eq 1 -and $users[0].FileSystemRights -eq [Security.AccessControl.FileSystemRights]"Read,Synchronize") "current must grant Users read only: $($acl.Sddl)"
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

# The relay of -BundleDir (make-bundle.py) and the Home line behind it, which
# answers in place of every AI address. Rows stop and start the relay.
$Flow = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..\..\scripts\e2e\flow.py")).Path
$RelayExe = if ($BundleDir -ne "") { Join-Path $BundleDir "segue-relay.exe" } else { "" }
function Start-Fixture-Relay {
  if ($null -eq $script:HomeLine) {
    $script:HomeLine = Start-Process python -ArgumentList "`"$Flow`" home 18081" -PassThru -WindowStyle Hidden
  }
  $n = Get-Random
  $null = Start-Process $RelayExe -ArgumentList "run `"$(Join-Path $BundleDir 'relay.json')`"" -PassThru -WindowStyle Hidden `
    -RedirectStandardOutput (Join-Path $WorkDir "relay-$n.out.log") -RedirectStandardError (Join-Path $WorkDir "relay-$n.err.log")
}
function Stop-Fixture-Relay { Get-Process segue-relay -ErrorAction SilentlyContinue | Stop-Process -Force }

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
$ToolsLabel = -join [char[]](0x8BBE, 0x7F6E, 0x4E0E, 0x8BCA, 0x65AD)                             # settings and diagnostics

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
foreach ($copy in @($script:PipeClient, $StubService)) {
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
  # build number and *.last-failure.json files; never list the directory.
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
  if (Test-Path -LiteralPath $RelayExe) { Start-Fixture-Relay }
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

# ---- outages ---------------------------------------------------------------
# Each row takes something away for a while and gives it back. Nothing here
# commands the service after that: the session has to come back by itself, and
# AI traffic must not leave outside the tunnel in between.

function Test-Flow { return (Invoke-Native "python" @($Flow, "watch", $AiIp, "80", "2") 15000).Code -eq 0 }

function Kernel-Line($s) { return "kernel=$($s.kernel.state) pid=$($s.kernel.pid) exit=$($s.kernel.last_exit) layer=$($s.ai_layer)" }

# Runs $Begin, waits $Away seconds, runs $End, and waits for a new AI flow.
function Test-Outage([scriptblock]$Begin, [scriptblock]$End, [int]$Away, [int]$Limit) {
  if ($RelayExe -eq "" -or -not (Test-Path -LiteralPath $RelayExe)) { Skip "needs -BundleDir with segue-relay.exe and relay.json" }
  $ok = Wait-Until { Test-Flow } 60
  Assert $ok ("no AI flow before the outage: " + (Kernel-Line (Get-Status)))
  $before = Kernel-Line (Get-Status)
  $watchOut = Join-Path $WorkDir "watch.txt"
  $watch = Start-Process python -ArgumentList "`"$Flow`" watch $AiIp 80 $($Away + 30)" -RedirectStandardOutput $watchOut -PassThru -WindowStyle Hidden
  Start-Sleep 3
  $during = "?"
  try {
    & $Begin
    $until = (Get-Date).AddSeconds($Away)
    Start-Sleep 2
    Assert-AiHeld "during the outage"
    while ((Get-Date) -lt $until) { Start-Sleep -Milliseconds 200 }
    $during = Kernel-Line (Get-Status)
    Assert-AiHeld "at the end of the outage"
  } finally { & $End }
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $ok = Wait-Until { Test-Flow } $Limit
  $took = [math]::Round($sw.Elapsed.TotalSeconds, 1)
  $null = $watch.WaitForExit(($Away + 40) * 1000)
  $line = "before $before; during $during; after $(Kernel-Line (Get-Status)); open connection: $((Get-Content $watchOut) -join ' ')"
  Assert $ok "no AI flow $Limit s after it came back; $line"
  Assert-AiHeld "after the outage"
  Assert-Ordinary "after the outage"
  "recovered in $took s; $line"
}

$DefaultRoutes = @()
function Remove-DefaultRoutes {
  $script:DefaultRoutes = @(Get-NetRoute -DestinationPrefix "0.0.0.0/0" -PolicyStore ActiveStore | Where-Object { $_.InterfaceAlias -ne "Segue" })
  $script:DefaultRoutes | Remove-NetRoute -Confirm:$false
}
function Restore-DefaultRoutes {
  foreach ($r in $script:DefaultRoutes) {
    New-NetRoute -DestinationPrefix "0.0.0.0/0" -InterfaceIndex $r.InterfaceIndex -NextHop $r.NextHop -RouteMetric $r.RouteMetric -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Out-Null
  }
}

Row "outage-relay-5s" { Test-Outage { Stop-Fixture-Relay } { Start-Fixture-Relay } 5 15 }

# Past the watchdog's 12 s: the service stops the kernel and retries after 30 s.
Row "outage-relay-30s" { Test-Outage { Stop-Fixture-Relay } { Start-Fixture-Relay } 30 60 }

Row "outage-network-25s" {
  Test-Outage { Stop-Fixture-Relay; Remove-DefaultRoutes } { Restore-DefaultRoutes; Start-Fixture-Relay } 25 60
}

# What a boot or a crash before Wi-Fi is up looks like.
Row "outage-start-without-network" {
  Test-Outage {
    Stop-Fixture-Relay; Remove-DefaultRoutes
    Get-Process segue-kernel -ErrorAction SilentlyContinue | Stop-Process -Force
  } { Restore-DefaultRoutes; Start-Fixture-Relay } 40 60
}

Row "idle-200s" {
  if ($RelayExe -eq "" -or -not (Test-Path -LiteralPath $RelayExe)) { Skip "needs -BundleDir with segue-relay.exe and relay.json" }
  Assert (Wait-Until { Test-Flow } 60) ("no AI flow: " + (Kernel-Line (Get-Status)))
  $before = (Get-Status).kernel.pid
  $r = Invoke-Native "python" @($Flow, "idle", $AiIp, "80", "200") 260000
  $s = Get-Status
  Assert ($r.Code -eq 0) "the idle connection did not answer: $($r.Out) $(Kernel-Line $s)"
  Assert ($s.kernel.pid -eq $before) "the kernel was replaced: $before -> $(Kernel-Line $s)"
  ($r.Out -split "`r?`n" | Where-Object { $_ }) -join "; "
}

# The relay goes away under an open AI stream for 8 s, and nothing on this
# machine asks for a new AI flow: the service itself has to bring the session
# back, before the 12 s watchdog. (A kernel with no session does not notice.)
Row "outage-quiet-8s" {
  if ($RelayExe -eq "" -or -not (Test-Path -LiteralPath $RelayExe)) { Skip "needs -BundleDir with segue-relay.exe and relay.json" }
  Assert (Wait-Until { Test-Flow } 60) ("no AI flow: " + (Kernel-Line (Get-Status)))
  $before = (Get-Status).kernel.pid
  $null = Start-Process python -ArgumentList "`"$Flow`" watch $AiIp 80 5" -PassThru -WindowStyle Hidden
  Start-Sleep 3
  Stop-Fixture-Relay
  Start-Sleep 8
  $during = Kernel-Line (Get-Status)
  $noticed = (Get-Status).ai_layer -ne "tunnel"
  Start-Fixture-Relay
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $ok = Wait-Until { (Get-Status).ai_layer -eq "tunnel" } 15
  $took = [math]::Round($sw.Elapsed.TotalSeconds, 1)
  $line = "pid before $before; during $during; after $(Kernel-Line (Get-Status))"
  Assert $noticed "the kernel did not notice the outage; $line"
  Assert $ok "not connected 15 s after the relay came back; $line"
  Assert ((Get-Status).kernel.pid -eq $before) "the kernel was replaced; $line"
  "connected again in $took s; $line"
}

# ---- device ticket ---------------------------------------------------------

$DeviceTicket = Join-Path $StateDir "config\device.ticket"
function New-Ticket([int]$Ttl) {
  $r = Invoke-Native $RelayExe @("issue-ticket", "--key", (Join-Path $BundleDir "relay.key"), "--key-id", "1", "--device", "7", "--classes", "ai,overseas", "--ttl", "$Ttl")
  Assert ($r.Code -eq 0) "issue-ticket: $($r.Err)"
  return $r.Out.Trim()
}

# Installs a bundle with a new 24 h ticket and nothing else new.
function Install-Bundle([string]$File) {
  $bundle = [IO.File]::ReadAllText((Join-Path $BundleDir $File)) | ConvertFrom-Json
  $bundle.install_bundle.device_ticket = New-Ticket 86400
  $r = Invoke-Pipe "segue-service" ($bundle | ConvertTo-Json -Compress -Depth 8)
  Assert ($r.kind -ne "error") "install_bundle: $($r.error.code) $($r.error.message)"
}

# A kernel that knows only a ticket of $Ttl seconds. The service refuses to
# install one that short, so it goes into the file and the kernel starts anew.
function Start-ShortTicket([int]$Ttl) {
  $old = (Get-Process segue-kernel -ErrorAction Stop).Id
  [IO.File]::WriteAllText($DeviceTicket, (New-Ticket $Ttl), $Utf8)
  Stop-Process -Id $old -Force
  $ok = Wait-Until { (Get-Process segue-kernel -ErrorAction SilentlyContinue).Id -notin @($null, $old) -and (Test-Flow) } 30
  Assert $ok ("no AI flow with the short ticket: " + (Kernel-Line (Get-Status)))
}

Row "ticket-renewed-live" {
  if ($RelayExe -eq "" -or -not (Test-Path -LiteralPath $RelayExe)) { Skip "needs -BundleDir with segue-relay.exe and relay.json" }
  Assert (Wait-Until { Test-Flow } 60) ("no AI flow: " + (Kernel-Line (Get-Status)))
  $ttl = 75
  $expires = (Get-Date).AddSeconds($ttl)
  Start-ShortTicket $ttl
  $before = (Get-Status).kernel.pid
  $aiOut = Join-Path $WorkDir "ticket-ai.txt"; $webOut = Join-Path $WorkDir "ticket-web.txt"
  $ai = Start-Process python -ArgumentList "`"$Flow`" watch $AiIp 80 90" -RedirectStandardOutput $aiOut -PassThru -WindowStyle Hidden
  $web = Start-Process python -ArgumentList "`"$Flow`" web example.com 80 30" -RedirectStandardOutput $webOut -PassThru -WindowStyle Hidden
  $null = $ai.Handle, $web.Handle  # keeps ExitCode readable after they end
  Start-Sleep 6
  Install-Bundle "install-bundle.json"
  Assert ((Get-Date) -lt $expires) "the old ticket ran out before the renewal"
  Assert (Test-Flow) "no new AI flow right after the renewal"
  $null = $ai.WaitForExit(120000); $null = $web.WaitForExit(60000)
  $line = "AI stream: $((Get-Content $aiOut) -join ' '); ordinary: $((Get-Content $webOut) -join ' '); pid $before, $(Kernel-Line (Get-Status))"
  Assert ((Get-Date) -gt $expires) "the old ticket is still valid"
  Assert ((Get-Status).kernel.pid -eq $before) "the kernel was replaced; $line"
  Assert ($ai.ExitCode -eq 0 -and $web.ExitCode -eq 0) "a connection was cut; $line"
  Assert (Test-Flow) "no new AI flow after the old ticket ran out; $line"
  # A new relay has no session of ours, so this one is opened with the ticket.
  Stop-Fixture-Relay; Start-Sleep 2; Start-Fixture-Relay
  Assert (Wait-Until { Test-Flow } 15) "the renewed ticket opened no new session; $(Kernel-Line (Get-Status))"
  Assert ((Get-Status).kernel.pid -eq $before) "the kernel was replaced after the relay restart; $(Kernel-Line (Get-Status))"
  $line
}

# The control for the row above: the relay does refuse an expired ticket, and
# a renewal ends that too.
Row "ticket-expired-then-renewed" {
  if ($RelayExe -eq "" -or -not (Test-Path -LiteralPath $RelayExe)) { Skip "needs -BundleDir with segue-relay.exe and relay.json" }
  Assert (Wait-Until { Test-Flow } 60) ("no AI flow: " + (Kernel-Line (Get-Status)))
  $expires = (Get-Date).AddSeconds(40)
  Start-ShortTicket 40
  while ((Get-Date) -lt $expires.AddSeconds(2)) { Start-Sleep -Milliseconds 200 }
  Stop-Fixture-Relay; Start-Sleep 1; Start-Fixture-Relay
  Assert (-not (Wait-Until { Test-Flow } 8)) "an expired ticket opened a new session"
  $during = Kernel-Line (Get-Status)
  Assert-AiHeld "expired ticket"
  Install-Bundle "install-bundle.json"
  $sw = [Diagnostics.Stopwatch]::StartNew()
  Assert (Wait-Until { Test-Flow } 30) "no AI flow after the renewal; expired: $during; now $(Kernel-Line (Get-Status))"
  "refused while expired ($during); back $([math]::Round($sw.Elapsed.TotalSeconds, 1)) s after the renewal, $(Kernel-Line (Get-Status))"
}

Row "policy-change-restarts-kernel" {
  if ($RelayExe -eq "" -or -not (Test-Path -LiteralPath $RelayExe)) { Skip "needs -BundleDir with segue-relay.exe and relay.json" }
  Assert (Wait-Until { Test-Flow } 60) ("no AI flow: " + (Kernel-Line (Get-Status)))
  $before = (Get-Status).kernel.pid
  Install-Bundle "install-bundle-2.json"
  $ok = Wait-Until { $k = (Get-Status).kernel.pid; $k -and $k -ne $before -and (Test-Flow) } 45
  Assert $ok "still the old kernel, or no AI flow: pid before $before; $(Kernel-Line (Get-Status))"
  "pid $before -> $(Kernel-Line (Get-Status))"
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

# ---- other VPNs and proxies in the way -------------------------------------
# Each row fakes what another VPN or proxy does to the machine and checks
# that Segue names it, leaves it alone, and stops naming it once it is gone.

# Starts a matrix-fixture.exe role and waits for its ready file.
function Start-FixtureRole([string]$Name, [string[]]$RoleArgs) {
  $ready = Join-Path $WorkDir "$Name.ready"
  Remove-Item -LiteralPath $ready -Force -ErrorAction SilentlyContinue
  $argText = (($RoleArgs + @($ready)) | ForEach-Object { Quote-Arg $_ }) -join " "
  $p = Start-Process -FilePath $fixture -ArgumentList $argText -PassThru -WindowStyle Hidden
  if (-not (Wait-Until { Test-Path -LiteralPath $ready } 20)) {
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    Fail "fixture $Name did not start (exit $($p.ExitCode))"
  }
  return $p
}

function Find-Conflict([string]$Kind, [scriptblock]$Match) {
  return @((Get-Status).conflicts) | Where-Object { $_ -and $_.kind -eq $Kind -and (& $Match $_) } | Select-Object -First 1
}

Row "conflict-wfp-block" {
  # A kill switch's block-all at ALE_AUTH_CONNECT_V4 in its own sublayer,
  # scoped to an interface no adapter has, so nothing is really blocked.
  $p = Start-FixtureRole "wfp-block" @("wfp-block")
  try {
    $ok = Wait-Until { $null -ne (Find-Conflict "wfp_block" { param($c) $c.owner -eq "Matrix Fake VPN" }) } 25
    Assert $ok ("status_read did not name the blocking provider: " + (@((Get-Status).conflicts) | ConvertTo-Json -Compress))
    $c = Find-Conflict "wfp_block" { param($c) $c.owner -eq "Matrix Fake VPN" }
    Assert-Ordinary "foreign block sublayer present"
  } finally {
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
  }
  $gone = Wait-Until { $null -eq (Find-Conflict "wfp_block" { param($c) $c.owner -eq "Matrix Fake VPN" }) } 25
  Assert $gone "still reported after the provider's dynamic session closed"
  "wfp_block owner=$($c.owner) detail=$($c.detail); gone after"
}

Row "conflict-second-tun" {
  # A second TUN holding a public /8, the way a TUN-mode proxy splits the
  # default route.
  $dll = Join-Path $SegueRoot ("bin\" + (Current-Build) + "\wintun.dll")
  $p = Start-FixtureRole "tun" @("tun", $dll)
  try {
    $idx = $null
    Assert (Wait-Until { $script:tunIdx = (Get-NetAdapter -Name "MatrixTun" -ErrorAction Stop).ifIndex; $true } 15) "MatrixTun adapter did not appear"
    $idx = $script:tunIdx
    New-NetIPAddress -InterfaceIndex $idx -IPAddress 198.18.250.1 -PrefixLength 30 -PolicyStore ActiveStore | Out-Null
    New-NetRoute -InterfaceIndex $idx -DestinationPrefix "11.0.0.0/8" -NextHop 0.0.0.0 -PolicyStore ActiveStore | Out-Null
    $ok = Wait-Until { $null -ne (Find-Conflict "tun_route" { param($c) $c.detail -eq "MatrixTun" }) } 25
    Assert $ok ("status_read did not name the second TUN: " + (@((Get-Status).conflicts) | ConvertTo-Json -Compress))
    $c = Find-Conflict "tun_route" { param($c) $c.detail -eq "MatrixTun" }
    Assert ($null -eq (Find-Conflict "tun_route" { param($c) $c.detail -like "Segue*" })) "Segue's own adapter reported as a conflict"
  } finally {
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
  }
  $gone = Wait-Until { $null -eq (Find-Conflict "tun_route" { param($c) $c.detail -eq "MatrixTun" }) } 25
  Assert $gone "still reported after the adapter went away"
  "tun_route owner=$($c.owner) detail=$($c.detail); gone after"
}

Row "conflict-live-proxy" {
  # Another program's system-proxy mode: a live listener set as this user's
  # WinINet proxy. The app (not the service) reads it; Segue.exe --survey
  # prints what the app sees. The live proxy must stay enabled.
  $key = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
  $saved = Get-ItemProperty -Path $key
  $listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 18097)
  $listener.Start()
  try {
    Set-ItemProperty -Path $key -Name ProxyEnable -Value 1 -Type DWord
    Set-ItemProperty -Path $key -Name ProxyServer -Value "127.0.0.1:18097"
    $out = Join-Path $WorkDir "survey.json"
    Remove-Item -LiteralPath $out -Force -ErrorAction SilentlyContinue
    $app = Join-Path $SegueRoot ("app\" + (Current-Build) + "\Segue.exe")
    $r = Invoke-Native $app @("--survey", $out) 30000
    Assert ($r.Code -eq 0 -and (Test-Path -LiteralPath $out)) "Segue.exe --survey exit $($r.Code)"
    $c = @([IO.File]::ReadAllText($out) | ConvertFrom-Json) | Where-Object { $_.kind -eq "system_proxy" -and $_.detail -eq "127.0.0.1:18097" } | Select-Object -First 1
    Assert ($null -ne $c) ("no system_proxy conflict: " + [IO.File]::ReadAllText($out))
    Assert ($c.owner -like "*owershell*") "owner is '$($c.owner)', not this PowerShell"
    Assert ((Get-ItemProperty -Path $key).ProxyEnable -eq 1) "the live proxy was turned off"
  } finally {
    $listener.Stop()
    Set-ItemProperty -Path $key -Name ProxyEnable -Value ([int]$saved.ProxyEnable) -Type DWord
    if ($null -ne $saved.ProxyServer) {
      Set-ItemProperty -Path $key -Name ProxyServer -Value $saved.ProxyServer
    } else {
      Remove-ItemProperty -Path $key -Name ProxyServer -ErrorAction SilentlyContinue
    }
  }
  "system_proxy owner=$($c.owner) detail=$($c.detail); left enabled"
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

Row "crash-dump" {
  $dumps = Join-Path $StateDir "dumps"
  foreach ($exe in $DumpExes) {
    $k = Get-ItemProperty -LiteralPath "$WerDumpsKey\$exe" -ErrorAction SilentlyContinue
    Assert ($null -ne $k) "LocalDumps\$exe missing"
    Assert ($k.DumpFolder -eq $dumps) "LocalDumps\$exe DumpFolder is $($k.DumpFolder)"
    Assert ($k.DumpCount -eq 3 -and $k.DumpType -eq 1) "LocalDumps\$exe count $($k.DumpCount) type $($k.DumpType)"
  }
  foreach ($ace in @((Get-Acl -LiteralPath $dumps).Access | Where-Object { $_.IdentityReference -match "Users$" -and $_.AccessControlType -eq "Allow" })) {
    Assert ($ace.InheritanceFlags -eq "None") "dumps\ Users entry is inherited by the dumps"
  }
  # A stand-in segue-kernel.exe fails fast; WER writes its minidump.
  $crasher = Join-Path $fixtureDir "segue-kernel.exe"
  Copy-Item -LiteralPath $fixture -Destination $crasher -Force
  $started = (Get-Date).AddSeconds(-2)
  $null = Invoke-Native $crasher @() 60000
  $ok = Wait-Until {
    $script:dmp = Get-ChildItem -LiteralPath $dumps -Filter "segue-kernel.exe.*.dmp" | Where-Object { $_.LastWriteTime -ge $started } | Select-Object -First 1
    $null -ne $script:dmp
  } 60
  Assert $ok "no segue-kernel.exe dump in $dumps"
  $leak = @((Get-Acl -LiteralPath $script:dmp.FullName).Access | Where-Object { $_.IdentityReference -match "Users$|Everyone$" -and $_.AccessControlType -eq "Allow" })
  Assert ($leak.Count -eq 0) "$($script:dmp.Name) grants $($leak[0].IdentityReference) $($leak[0].FileSystemRights)"

  $r = Invoke-Pipe "segue-service" '{"version":1,"kind":"diagnostics_read"}'
  $d = @($r.diagnostics.dumps | Where-Object { $_.name -eq $script:dmp.Name })
  Assert ($d.Count -eq 1) "diagnostics_read lists no $($script:dmp.Name)"
  Assert ($d[0].process -eq "segue-kernel") "process $($d[0].process)"
  Assert ($d[0].exception -match '^0x[0-9a-f]{8}$') "exception $($d[0].exception)"
  Assert ($null -eq $d[0].data) "dump bytes sent without include_dumps"
  $r = Invoke-Pipe "segue-service" '{"version":1,"kind":"diagnostics_read","include_dumps":true}'
  $d = @($r.diagnostics.dumps | Where-Object { $_.name -eq $script:dmp.Name })
  $bytes = [Convert]::FromBase64String($d[0].data)
  Assert ($bytes.Length -eq $script:dmp.Length) "include_dumps sent $($bytes.Length) of $($script:dmp.Length) bytes"
  "$($script:dmp.Name): $($d[0].exception), listed and sent on request"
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
  # An unsigned exe: the fixture itself, which sign-dev.ps1 never signs.
  $unsigned = $fixture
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

# Boot repair runs boot\segue-update.exe, the committed copy. When the current
# build is incomplete it rolls back to the previous one, and the rollback must
# not try to replace the running boot\segue-update.exe.
Row "repair-rollback-incomplete" {
  $res = Read-Result
  $bad = Current-Build
  $prev = "$($res.previous_build)"
  Assert ($res.code -eq "ok" -and $prev -and $prev -ne $bad) "needs a committed update with a previous build; result.json $($res | ConvertTo-Json -Compress)"
  $intent = Intent-Hash
  Remove-Item -Force -LiteralPath (Join-Path $SegueRoot "bin\$bad\segue-update.exe")
  $rep = Invoke-Native (Join-Path $StateDir "boot\segue-update.exe") @("repair")
  Assert ($rep.Code -eq 0) "boot repair exit $($rep.Code): $($rep.Err.Trim())"
  Assert ((Read-Result).code -eq "rolled_back") "result.json code $((Read-Result).code), expected rolled_back"
  Assert-WholeBuild $prev
  Assert ((Intent-Hash) -eq $intent) "ai-lock.intent changed"
  Wait-Held 60
  "bin\$bad incomplete; boot repair rolled back to $prev"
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

# ---- reboot (by hand) ----------------------------------------------------

Row "reboot-armed" { Skip "reboot rows run by hand (docs/design/windows.md section 6); the script never reboots" }
Row "reboot-clear" { Skip "reboot rows run by hand (docs/design/windows.md section 6); the script never reboots" }

# ---- uninstall -----------------------------------------------------------

Row "uninstall-missing-updater" {
  $boot = Join-Path $StateDir "boot\segue-update.exe"
  $active = Join-Path $SegueRoot ("bin\" + (Current-Build) + "\segue-update.exe")
  $uninstaller = Join-Path $SegueRoot "uninstall.exe"
  try {
    foreach ($file in @($boot, $active)) { Move-Item -LiteralPath $file -Destination "$file.saved" }
    $r = Invoke-Native $uninstaller @("/S", "_?=$SegueRoot")
    Assert ($r.Code -eq 2) "missing cleanup tool: uninstall exit $($r.Code)"
    Assert (Test-Path $UninstallKey) "failed uninstall removed the retry entry"
    Assert (Test-Path -LiteralPath $uninstaller) "failed uninstall removed uninstall.exe"
  } finally {
    foreach ($file in @($boot, $active)) {
      if (Test-Path -LiteralPath "$file.saved") { Move-Item -LiteralPath "$file.saved" -Destination $file }
    }
  }
  "missing cleanup tools reported; uninstall can be retried"
}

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
  foreach ($exe in $DumpExes) {
    Assert (-not (Test-Path -LiteralPath "$WerDumpsKey\$exe")) "LocalDumps\$exe left"
  }
  "uninstalled while armed; AI names and CIDRs released; logs kept; LocalDumps keys gone"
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
