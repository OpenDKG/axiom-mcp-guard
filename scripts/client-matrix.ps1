# SPDX-License-Identifier: GPL-3.0-or-later
# Print MCP client configuration snippets; do not edit any client config.
param(
    [Parameter(Mandatory = $true)][string]$ServerCommand,
    [string[]]$ServerArguments = @(),
    [string]$ServerId = 'my-server',
    [string]$Guard = '',
    [string]$InstallDir = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($Guard)) {
    $Guard = Join-Path $root 'dist/Axiom.McpGuard.exe'
}
if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    $InstallDir = Split-Path -Parent $Guard
}
$pin = Join-Path (Join-Path $InstallDir 'pins') ($ServerId + '.json')
$evidence = Join-Path $InstallDir 'agent-evidence.jsonl'

$argsList = @(
    '--server-id', $ServerId,
    '--pin', $pin,
    '--evidence', $evidence,
    '--', $ServerCommand
) + $ServerArguments

$stdio = [ordered]@{
    command = $Guard
    args = $argsList
}

Write-Host '## Cursor / Claude Desktop / generic MCP JSON'
Write-Host ''
$stdio | ConvertTo-Json -Depth 6
Write-Host ''

Write-Host '## Codex config.toml'
Write-Host ''
Write-Host "[mcp_servers.$ServerId]"
Write-Host ("command = '{0}'" -f $Guard)
$tomlArgs = ($argsList | ForEach-Object { "'" + $_ + "'" }) -join ', '
Write-Host "args = [$tomlArgs]"
Write-Host ''

Write-Host '## OpenCode / OpenChamber'
Write-Host ''
Write-Host 'Use the same command/args pair in the local MCP server section, or import the JSON above.'
Write-Host ''

Write-Host '## Axiom'
Write-Host ''
Write-Host 'Axiom can load the same local MCP entry; once Axiom.Service exposes mcp.verify_pin, add:'
Write-Host '  --axiom-ipc --axiom-pipe Axiom.Service.v1'
Write-Host 'to the args list above.'
