# SPDX-License-Identifier: GPL-3.0-or-later
# Phase 0 smoke test: legacy mock server, schema pin, allowed echo, blocked protected path.

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dotnet = if ($env:DOTNET_ROOT) { Join-Path $env:DOTNET_ROOT 'dotnet.exe' } else { 'dotnet' }
$guard = Join-Path $root 'src/Axiom.McpGuard/bin/Release/net10.0/Axiom.McpGuard.dll'
$mock = Join-Path $root 'tools/Axiom.McpGuard.MockServer/bin/Release/net10.0/Axiom.McpGuard.MockServer.dll'
$temp = Join-Path ([System.IO.Path]::GetTempPath()) ('axiom-mcpguard-smoke-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp | Out-Null
$pin = Join-Path $temp 'pin.json'
$evidence = Join-Path $temp 'evidence.jsonl'
$secretFile = Join-Path $temp '.ssh/id_rsa'
New-Item -ItemType Directory -Path (Split-Path -Parent $secretFile) | Out-Null
Set-Content -Path $secretFile -Value 'fake'

$psi = [System.Diagnostics.ProcessStartInfo]::new()
$psi.FileName = $dotnet
$psi.Arguments = "`"$guard`" --server-id smoke --pin `"$pin`" --evidence `"$evidence`" --trust-on-first-use -- `"$dotnet`" `"$mock`" --era legacy"
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true

$process = [System.Diagnostics.Process]::Start($psi)

function Send-Json([string]$json) {
    $process.StandardInput.WriteLine($json)
    $process.StandardInput.Flush()
}

function Read-Json([int]$timeoutMs = 3000) {
    $task = $process.StandardOutput.ReadLineAsync()
    if (-not $task.Wait($timeoutMs)) {
        throw "Timed out waiting for a response. stderr: $($process.StandardError.ReadToEnd())"
    }
    return $task.Result
}

try {
    Send-Json '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
    $init = Read-Json
    Send-Json '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
    $list = Read-Json
    Send-Json '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"safe_echo","arguments":{"text":"hello"}}}'
    $echo = Read-Json
    $protected = $secretFile.Replace('\', '\\')
    Send-Json "{`"jsonrpc`":`"2.0`",`"id`":4,`"method`":`"tools/call`",`"params`":{`"name`":`"read_file`",`"arguments`":{`"path`":`"$protected`"}}}"
    $blocked = Read-Json

    Write-Host 'INIT:'
    Write-Host $init
    Write-Host 'LIST:'
    Write-Host $list
    Write-Host 'ECHO:'
    Write-Host $echo
    Write-Host 'BLOCKED:'
    Write-Host $blocked

    if ($echo -notmatch 'hello') { throw 'safe_echo did not return hello' }
    if ($blocked -notmatch 'PATH-001') { throw 'protected path was not blocked with PATH-001' }
    if (-not (Test-Path $evidence)) { throw 'evidence file was not written' }
    Write-Host 'SMOKE PASS'
}
finally {
    try { $process.StandardInput.Close() } catch { }
    if (-not $process.WaitForExit(3000)) { $process.Kill($true) }
    Write-Host 'STDERR:'
    try { Write-Host $process.StandardError.ReadToEnd() } catch { }
    if (Test-Path $pin) { Write-Host 'PIN:'; Write-Host (Get-Content $pin -Raw) }
    Remove-Item -Recurse -Force $temp -ErrorAction SilentlyContinue
}
