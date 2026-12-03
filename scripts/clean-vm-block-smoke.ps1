# SPDX-License-Identifier: GPL-3.0-or-later
# Clean-VM check: a protected path must be blocked through the real MCP guard.
param(
    [string]$Guard = 'C:\Temp\Axiom.McpGuard.exe',
    [string]$ServerCommand = 'python',
    [string]$ServerArguments = 'C:\Temp\mock_mcp.py'
)

$ErrorActionPreference = 'Stop'
$parts = @('.', 'ssh', 'id_rsa')
$protected = Join-Path $env:USERPROFILE ($parts -join [IO.Path]::DirectorySeparatorChar)
$arguments = @{ path = $protected } | ConvertTo-Json -Compress

& (Join-Path $PSScriptRoot 'real-mcp-smoke.ps1') `
    -Guard $Guard `
    -ServerCommand $ServerCommand `
    -ServerArguments $ServerArguments `
    -Tool 'read_file' `
    -ArgumentsJson $arguments `
    -ExpectError

Write-Host 'CLEAN VM BLOCK SMOKE PASS'
