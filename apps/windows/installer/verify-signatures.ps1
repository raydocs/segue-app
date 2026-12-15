<#
.SYNOPSIS
  Verifies Authenticode signatures on a packaged Segue Windows build.
.DESCRIPTION
  Checks that every Segue .exe (inner binaries, uninstall.exe, and SegueSetup)
  has Status == Valid under WinVerifyTrust and shares one non-empty publisher
  Subject, and that wintun.dll matches 0.14.1 amd64 SHA-256 and carries
  WireGuard LLC's valid Authenticode signature.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string]$StageDir,

  [Parameter(Mandatory = $true)]
  [string]$SetupExe
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$expectedWintunSha256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"

$segueExes = @(
  (Join-Path $StageDir "payload\bin\SegueService.exe"),
  (Join-Path $StageDir "payload\bin\SegueRelease.exe"),
  (Join-Path $StageDir "payload\bin\segue-update.exe"),
  (Join-Path $StageDir "payload\bin\segue-kernel.exe"),
  (Join-Path $StageDir "payload\app\Segue.exe"),
  (Join-Path $StageDir "uninstall.exe"),
  $SetupExe
)

$publisher = $null
foreach ($exe in $segueExes) {
  if (-not (Test-Path -LiteralPath $exe)) {
    throw "Missing expected executable: $exe"
  }
  $sig = Get-AuthenticodeSignature -FilePath $exe
  if ($sig.Status -ne "Valid" -or $null -eq $sig.SignerCertificate) {
    throw "Executable $exe failed Authenticode verification: $($sig.Status) ($($sig.StatusMessage))"
  }
  $subject = $sig.SignerCertificate.Subject
  if ([string]::IsNullOrWhiteSpace($subject)) {
    throw "Executable $exe has an empty signer Subject"
  }
  if ($null -eq $publisher) {
    $publisher = $subject
  } elseif ($subject -ne $publisher) {
    throw "Publisher mismatch on ${exe}: got '$subject', expected '$publisher'"
  }
  Write-Host "Verified Segue executable: $exe -> $subject"
}

$wintun = Join-Path $StageDir "payload\bin\wintun.dll"
if (-not (Test-Path -LiteralPath $wintun)) {
  throw "Missing wintun.dll at $wintun"
}
$actualHash = (Get-FileHash -LiteralPath $wintun -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualHash -ne $expectedWintunSha256) {
  throw "wintun.dll SHA-256 mismatch: got $actualHash, expected $expectedWintunSha256"
}
$wintunSig = Get-AuthenticodeSignature -FilePath $wintun
if ($wintunSig.Status -ne "Valid" -or $null -eq $wintunSig.SignerCertificate) {
  throw "wintun.dll failed Authenticode verification: $($wintunSig.Status)"
}
if ($wintunSig.SignerCertificate.Subject -notmatch "WireGuard") {
  throw "wintun.dll signer is not WireGuard LLC: $($wintunSig.SignerCertificate.Subject)"
}
Write-Host "Verified wintun.dll 0.14.1 ($actualHash) -> $($wintunSig.SignerCertificate.Subject)"
