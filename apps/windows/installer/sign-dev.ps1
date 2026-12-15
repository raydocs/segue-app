<#
.SYNOPSIS
  Signs Windows executables with a dev Authenticode test certificate.
.DESCRIPTION
  Creates (or loads from -PfxPath) a self-signed CodeSigning certificate so
  inner binaries and the outer NSIS setup .exe share one publisher identity.
  With -TrustMachine (requires Administrator), installs the public certificate
  into LocalMachine\Root and LocalMachine\TrustedPublisher so WinVerifyTrust
  accepts the signatures for both LocalSystem services and desktop apps.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string[]]$Files,

  [string]$PfxPath = "",

  [string]$PfxPassword = "segue-dev-test-cert",

  [string]$Subject = "CN=Segue Dev Test, O=Segue Dev, C=US",

  [switch]$TrustMachine
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$securePwd = ConvertTo-SecureString -String $PfxPassword -Force -AsPlainText
$cert = $null

if ($PfxPath -ne "" -and (Test-Path -LiteralPath $PfxPath)) {
  $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
  $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($PfxPath, $PfxPassword, $flags)
} else {
  $cert = New-SelfSignedCertificate `
    -Type CodeSigningCert `
    -Subject $Subject `
    -KeyAlgorithm RSA `
    -KeyLength 2048 `
    -HashAlgorithm SHA256 `
    -CertStoreLocation "Cert:\CurrentUser\My" `
    -NotAfter (Get-Date).AddYears(2)

  if ($PfxPath -ne "") {
    $parent = Split-Path -Parent $PfxPath
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
      New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    Export-PfxCertificate -Cert $cert -FilePath $PfxPath -Password $securePwd | Out-Null
  }
}

if ($TrustMachine) {
  $publicBytes = $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
  $publicCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($publicBytes)
  foreach ($storeName in @("Root", "TrustedPublisher")) {
    $store = [System.Security.Cryptography.X509Certificates.X509Store]::new(
      $storeName,
      [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine
    )
    $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    try {
      $store.Add($publicCert)
    } finally {
      $store.Close()
    }
  }
}

foreach ($rawPath in $Files) {
  $resolved = (Resolve-Path -LiteralPath $rawPath).Path
  if ([System.IO.Path]::GetFileName($resolved).ToLowerInvariant() -eq "wintun.dll") {
    throw "Refusing to re-sign wintun.dll; keep WireGuard LLC's Authenticode signature."
  }
  $res = Set-AuthenticodeSignature -FilePath $resolved -Certificate $cert -HashAlgorithm SHA256
  if ($null -eq $res.SignerCertificate) {
    throw "Set-AuthenticodeSignature produced no signer certificate for $resolved ($($res.Status): $($res.StatusMessage))"
  }
  if ($TrustMachine -and $res.Status -ne "Valid") {
    throw "Authenticode signature on $resolved did not verify as Valid after trusting test root: $($res.Status) - $($res.StatusMessage)"
  }
  Write-Host "Signed $resolved ($($res.SignerCertificate.Subject), status=$($res.Status))"
}
