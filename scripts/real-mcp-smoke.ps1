# SPDX-License-Identifier: GPL-3.0-or-later
# Smoke a real MCP stdio server through the guard: initialize, tools/list, optional tools/call.
param(
    [Parameter(Mandatory = $true)][string]$ServerCommand,
    [string[]]$ServerArguments = @(),
    [string]$ServerId = 'real-server',
    [string]$Guard = '',
    [string]$Tool = '',
    [string]$ArgumentsJson = '{}',
    [int]$TimeoutSeconds = 10,
    [switch]$Modern,
    [switch]$NoTrustOnFirstUse,
    [switch]$ExpectError
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dotnet = if ($env:DOTNET_ROOT) { Join-Path $env:DOTNET_ROOT 'dotnet.exe' } else { 'dotnet' }
if ([string]::IsNullOrWhiteSpace($Guard)) {
    $Guard = Join-Path $root 'dist/Axiom.McpGuard.exe'
    if (-not (Test-Path $Guard)) {
        $Guard = Join-Path $root 'src/Axiom.McpGuard/bin/Release/net10.0/win-x64/publish/Axiom.McpGuard.exe'
    }
}
if (-not (Test-Path $Guard)) {
    throw 'Guard executable not found. Run scripts/publish.ps1 first, or pass -Guard <path>.'
}

$temp = Join-Path $env:TEMP ('axiom-mcpguard-real-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $temp | Out-Null
$pin = Join-Path $temp 'pin.json'
$evidence = Join-Path $temp 'evidence.jsonl'

function Quote([string]$value) {
    if ($value -match '[\s"]') { return '"' + ($value -replace '"', '\"') + '"' }
    return $value
}

$options = @(
    '--server-id', (Quote $ServerId),
    '--pin', (Quote $pin),
    '--evidence', (Quote $evidence)
)
if (-not $NoTrustOnFirstUse) { $options += '--trust-on-first-use' }
$server = (Quote $ServerCommand)
if ($ServerArguments.Count -gt 0) {
    $server += ' ' + (($ServerArguments | ForEach-Object { Quote $_ }) -join ' ')
}
$tail = ($options -join ' ') + ' -- ' + $server

$psi = [System.Diagnostics.ProcessStartInfo]::new()
if ($Guard -match '\.exe$') {
    $psi.FileName = $Guard
    $psi.Arguments = $tail
} else {
    $psi.FileName = $dotnet
    $psi.Arguments = (Quote $Guard) + ' ' + $tail
}
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true
$process = [System.Diagnostics.Process]::Start($psi)

function Send([string]$json) {
    $process.StandardInput.WriteLine($json)
    $process.StandardInput.Flush()
}

function ReadLineWithTimeout() {
    $task = $process.StandardOutput.ReadLineAsync()
    if (-not $task.Wait([Math]::Max(1, $TimeoutSeconds) * 1000)) {
        throw "Timed out waiting for the guard. stderr: $($process.StandardError.ReadToEnd())"
    }
    return $task.Result
}

try {
    if ($Modern) {
        $meta = '{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}'
        Send "{`"jsonrpc`":`"2.0`",`"id`":1,`"method`":`"server/discover`",`"params`":{`"_meta`":$meta}}"
        $discover = ReadLineWithTimeout
        Write-Host "server/discover: $discover"
        Send "{`"jsonrpc`":`"2.0`",`"id`":2,`"method`":`"tools/list`",`"params`":{`"_meta`":$meta}}"
    } else {
        Send '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
        $init = ReadLineWithTimeout
        Write-Host "initialize: $init"
        Send '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
    }

    $list = ReadLineWithTimeout
    $parsed = $list | ConvertFrom-Json
    if ($null -eq $parsed.result.tools) { throw "tools/list did not return tools: $list" }
    Write-Host ("tools: {0}" -f @($parsed.result.tools).Count)
    @($parsed.result.tools) | ForEach-Object { Write-Host ("  - {0}" -f $_.name) }

    if (-not [string]::IsNullOrWhiteSpace($Tool)) {
        $arguments = $ArgumentsJson | ConvertFrom-Json
        $request = @{
            jsonrpc = '2.0'
            id = 3
            method = 'tools/call'
            params = @{ name = $Tool; arguments = $arguments }
        } | ConvertTo-Json -Depth 20 -Compress
        Send $request
        $call = ReadLineWithTimeout
        Write-Host "tools/call: $call"
        $hasError = $call -match '"error"'
        if ($ExpectError -and -not $hasError) { throw "Expected a guard error, got: $call" }
        if (-not $ExpectError -and $hasError) { throw "tools/call returned an error: $call" }
    }

    Write-Host 'REAL MCP SMOKE PASS'
}
finally {
    try { $process.StandardInput.Close() } catch { }
    if (-not $process.WaitForExit(3000)) { $process.Kill($true) }
    Remove-Item -Recurse -Force $temp -ErrorAction SilentlyContinue
}
