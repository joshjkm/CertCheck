<#
.SYNOPSIS
  Builds a self-contained CertCheck for Windows x64 into .\publish\win-x64.

.DESCRIPTION
  The output folder contains CertCheck.exe plus the OpenSSL libraries (libcrypto / libssl) copied from the
  local "Win64 OpenSSL" installation, so it runs on machines without .NET or OpenSSL installed
  (the Microsoft Visual C++ runtime is still required by OpenSSL).

.PARAMETER OpenSslBinDir
  Folder containing libcrypto-*-x64.dll and libssl-*-x64.dll. Defaults to C:\Program Files\OpenSSL-Win64\bin.
#>
param(
    [string]$OpenSslBinDir = "",
    [string]$Output = "$PSScriptRoot\..\publish\win-x64"
)

$ErrorActionPreference = "Stop"
$project = Join-Path $PSScriptRoot "..\src\CertCheck.App\CertCheck.App.csproj"
$publishArgs = @(
    "publish", $project,
    "-c", "Release",
    "-r", "win-x64",
    "--self-contained", "true",
    "-p:PublishSingleFile=true",
    "-p:IncludeNativeLibrariesForSelfExtract=true",
    "-p:DebugType=none",
    "-o", $Output
)
if ($OpenSslBinDir) { $publishArgs += "-p:OpenSslBinDir=$OpenSslBinDir" }

dotnet @publishArgs
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed" }

Write-Host ""
Write-Host "Published to $(Resolve-Path $Output):" -ForegroundColor Green
Get-ChildItem $Output | Format-Table Name, @{ n = "Size (MB)"; e = { [math]::Round($_.Length / 1MB, 1) } } -AutoSize
