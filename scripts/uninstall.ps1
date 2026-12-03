# SPDX-License-Identifier: GPL-3.0-or-later
# Remove the connector binary and pins for the selected install mode.
param(
    [string]$InstallDir = '',
    [switch]$Machine,
    [switch]$RemoveData
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    $InstallDir = if ($Machine) {
        Join-Path $env:ProgramFiles 'AxiomMcpGuard'
    } else {
        Join-Path $env:LOCALAPPDATA 'Programs/AxiomMcpGuard'
    }
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if ($Machine -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Machine-wide uninstall requires an elevated PowerShell window.'
}

if (-not (Test-Path $InstallDir)) {
    Write-Host "Nothing to remove: $InstallDir"
    return
}

$exe = Join-Path $InstallDir 'Axiom.McpGuard.exe'
if (Test-Path $exe) { Remove-Item $exe -Force }
if ($RemoveData) {
    $pins = Join-Path $InstallDir 'pins'
    $evidence = Join-Path $InstallDir 'agent-evidence.jsonl'
    if (Test-Path $pins) { Remove-Item $pins -Recurse -Force }
    if (Test-Path $evidence) { Remove-Item $evidence -Force }
    Write-Host 'Removed pins and evidence.'
} else {
    Write-Host 'Kept pins and evidence. Use -RemoveData to delete them.'
}

$remaining = Get-ChildItem $InstallDir -Force | Select-Object -First 1
if ($null -eq $remaining) { Remove-Item $InstallDir -Force }
Write-Host "Removed connector from $InstallDir"
