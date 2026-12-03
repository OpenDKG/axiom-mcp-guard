# SPDX-License-Identifier: GPL-3.0-or-later
# Publish a self-contained NativeAOT connector.
param(
    [string]$Runtime = 'win-x64',
    [string]$Configuration = 'Release',
    [string]$Output = 'dist'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$project = Join-Path $root 'src/Axiom.McpGuard/Axiom.McpGuard.csproj'
$out = Join-Path $root $Output
New-Item -ItemType Directory -Force -Path $out | Out-Null

dotnet publish $project -c $Configuration -r $Runtime -p:PublishAot=true --nologo -o $out
if ($LASTEXITCODE -ne 0) { throw 'dotnet publish failed' }

$exe = Join-Path $out 'Axiom.McpGuard.exe'
if (-not (Test-Path $exe)) { throw "Expected executable not found: $exe" }
$hash = (Get-FileHash $exe -Algorithm SHA256).Hash
$size = (Get-Item $exe).Length
Write-Host ("Published {0} ({1:N2} MiB)" -f $exe, ($size / 1MB))
Write-Host "SHA256: $hash"
