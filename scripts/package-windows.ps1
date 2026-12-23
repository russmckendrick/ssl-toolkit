<#
.SYNOPSIS
  Makes the Windows installer from a built ssl-toolkit.exe.
.PARAMETER Exe
  The program. Sign it first.
.PARAMETER Out
  The .msi to write.
#>
param(
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$Out
)
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$found = Select-String -Path "$root/Cargo.toml" -Pattern '^version = "([0-9]+\.[0-9]+\.[0-9]+)' | Select-Object -First 1
if (-not $found) { throw "Cargo.toml has no version" }

if (-not (Get-Command wix -ErrorAction SilentlyContinue)) {
    # WiX 5 is the last version that is free for everyone.
    dotnet tool install --global wix --version 5.0.2
    if ($LASTEXITCODE -ne 0) { throw "WiX did not install" }
    $env:PATH += ";$env:USERPROFILE\.dotnet\tools"
}
wix build "$root/packaging/windows/ssl-toolkit.wxs" -arch x64 -o $Out `
    -d "Version=$($found.Matches[0].Groups[1].Value)" `
    -d "Exe=$((Resolve-Path $Exe).Path)" `
    -d "Icon=$root\packaging\windows\AppIcon.ico" `
    -d "License=$root\LICENSE"
if ($LASTEXITCODE -ne 0) { throw "WiX could not make the installer" }
