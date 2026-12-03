# SPDX-License-Identifier: GPL-3.0-or-later
# Per-user (advisory) or machine-wide (protected) connector install.
param(
    [string]$Source = '',
    [string]$InstallDir = '',
    [switch]$Machine
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

if ([string]::IsNullOrWhiteSpace($Source)) {
    $Source = Join-Path $root 'dist/Axiom.McpGuard.exe'
}
if (-not (Test-Path $Source)) {
    throw "Connector executable not found: $Source. Run scripts/publish.ps1 first."
}

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    $InstallDir = if ($Machine) {
        Join-Path $env:ProgramFiles 'AxiomMcpGuard'
    } else {
        Join-Path $env:LOCALAPPDATA 'Programs/AxiomMcpGuard'
    }
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if ($Machine -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Machine-wide install requires an elevated PowerShell window.'
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$target = Join-Path $InstallDir 'Axiom.McpGuard.exe'
Copy-Item -Path $Source -Destination $target -Force
$hash = (Get-FileHash $target -Algorithm SHA256).Hash
$pins = Join-Path $InstallDir 'pins'
New-Item -ItemType Directory -Force -Path $pins | Out-Null

$mode = if ($Machine) { 'protected (machine-wide ACL)' } else { 'advisory (per-user; a same-user agent can replace this file)' }
Write-Host "Installed: $target"
Write-Host "SHA256:    $hash"
Write-Host "Pins:      $pins"
Write-Host "Mode:      $mode"
Write-Host ''
Write-Host 'Add this to your MCP client configuration (replace the placeholders):'
Write-Host ''
Write-Host (@'
{
  "command": "<INSTALL_DIR>\\Axiom.McpGuard.exe",
  "args": [
    "--server-id", "<server-id>",
    "--pin", "<INSTALL_DIR>\\pins\\<server-id>.json",
    "--evidence", "<INSTALL_DIR>\\agent-evidence.jsonl",
    "--",
    "<REAL_MCP_SERVER.exe>", "<server-args...>"
  ]
}
'@)
Write-Host ''
Write-Host 'First run: start without --trust-on-first-use, then run:'
Write-Host "  & '$target' pins list --pin '$pins\<server-id>.json'"
Write-Host "  & '$target' pins approve --pin '$pins\<server-id>.json' --tool <tool-name>"
