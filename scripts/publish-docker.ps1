<#
.SYNOPSIS
  Builds release archives for Windows, macOS and Linux inside Docker into .\publish\dist.

.DESCRIPTION
  Needs Docker (Linux containers) only; no local .NET SDK. Produces, for version <v> from Directory.Build.props:
    CertCheck-<v>-win-x64.zip        CertCheck.exe + bundled OpenSSL DLLs
    CertCheck-<v>-linux-x64.tar.gz   (also linux-arm64) uses the system OpenSSL
    CertCheck-<v>-osx-arm64.zip      CertCheck.app, unsigned (also osx-x64) uses the system OpenSSL
    SHA256SUMS

.PARAMETER Rids
  Space-separated runtime identifiers. Default: win-x64 linux-x64 linux-arm64 osx-arm64 osx-x64.

.PARAMETER OpenSslWinVersion
  Win64 OpenSSL installer version to bundle (e.g. 4.0.3). Requires -OpenSslWinSha256.

.PARAMETER OpenSslWinSha256
  SHA-256 of that installer (see slproweb/opensslhashes on GitHub).

.PARAMETER BundleId
  macOS CFBundleIdentifier. Change it to your own reverse-DNS id before signing.
#>
param(
    [string]$Output = "$PSScriptRoot\..\publish\dist",
    [string]$Rids = "",
    [string]$Version = "",
    [string]$OpenSslWinVersion = "",
    [string]$OpenSslWinSha256 = "",
    [string]$BundleId = ""
)

$ErrorActionPreference = "Stop"
if ([bool]$OpenSslWinVersion -ne [bool]$OpenSslWinSha256) {
    throw "-OpenSslWinVersion and -OpenSslWinSha256 must be given together."
}

$root = Resolve-Path (Join-Path $PSScriptRoot "..")
New-Item -ItemType Directory -Force $Output | Out-Null
$Output = Resolve-Path $Output

$buildArgs = @("build", "--target", "artifacts", "--output", "type=local,dest=$Output")
if ($Rids)              { $buildArgs += @("--build-arg", "RIDS=$Rids") }
if ($Version)           { $buildArgs += @("--build-arg", "VERSION=$Version") }
if ($BundleId)          { $buildArgs += @("--build-arg", "BUNDLE_ID=$BundleId") }
if ($OpenSslWinVersion) { $buildArgs += @("--build-arg", "OPENSSL_WIN_VERSION=$OpenSslWinVersion", "--build-arg", "OPENSSL_WIN_SHA256=$OpenSslWinSha256") }
$buildArgs += $root.Path

docker @buildArgs
if ($LASTEXITCODE -ne 0) { throw "docker build failed" }

Write-Host ""
Write-Host "Archives in ${Output}:" -ForegroundColor Green
Get-ChildItem $Output | Format-Table Name, @{ n = "Size (MB)"; e = { [math]::Round($_.Length / 1MB, 1) } } -AutoSize
