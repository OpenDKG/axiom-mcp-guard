# SPDX-License-Identifier: GPL-3.0-or-later
# Short soak: repeated safe MCP calls through the published NativeAOT guard.
param(
    [int]$Seconds = 30,
    [int]$IntervalSeconds = 2
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$guard = Join-Path $root 'dist/Axiom.McpGuard.exe'
if (-not (Test-Path $guard)) {
    $guard = Join-Path $root 'src/Axiom.McpGuard/bin/Release/net10.0/win-x64/publish/Axiom.McpGuard.exe'
}
if (-not (Test-Path $guard)) {
    throw 'Published Axiom.McpGuard.exe not found. Run scripts/publish.ps1 first.'
}

$dotnet = if ($env:DOTNET_ROOT) { Join-Path $env:DOTNET_ROOT 'dotnet.exe' } else { 'dotnet' }
$mock = Join-Path $root 'tools/Axiom.McpGuard.MockServer/bin/Release/net10.0/Axiom.McpGuard.MockServer.dll'
$temp = Join-Path $env:TEMP ('axiom-mcpguard-soak-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $temp | Out-Null
$pin = Join-Path $temp 'pin.json'
$evidence = Join-Path $temp 'evidence.jsonl'

$psi = [System.Diagnostics.ProcessStartInfo]::new()
$psi.FileName = $guard
$psi.Arguments = "--server-id soak --pin `"$pin`" --evidence `"$evidence`" --trust-on-first-use -- `"$dotnet`" `"$mock`" --era legacy"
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

function ReadResponse([int]$timeoutMs = 5000) {
    $task = $process.StandardOutput.ReadLineAsync()
    if (-not $task.Wait($timeoutMs)) { throw 'Timed out waiting for the guard.' }
    return $task.Result
}

try {
    Send '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
    [void](ReadResponse)
    Send '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
    [void](ReadResponse)

    $samples = @()
    $deadline = (Get-Date).AddSeconds($Seconds)
    $call = 100
    while ((Get-Date) -lt $deadline) {
        Send ('{"jsonrpc":"2.0","id":' + $call + ',"method":"tools/call","params":{"name":"safe_echo","arguments":{"text":"soak"}}}')
        $response = ReadResponse
        if ($response -notmatch 'soak') { throw "Unexpected response: $response" }
        $call++
        $process.Refresh()
        $samples += [Math]::Round($process.WorkingSet64 / 1MB, 1)
        Start-Sleep -Seconds $IntervalSeconds
    }

    $first = $samples[0]
    $last = $samples[-1]
    $max = ($samples | Measure-Object -Maximum).Maximum
    $growth = if ($first -gt 0) { (($last - $first) / $first) * 100 } else { 0 }
    Write-Host ("Soak: {0} samples over {1}s, RSS first={2} MiB last={3} MiB max={4} MiB growth={5:N1}%" -f $samples.Count, $Seconds, $first, $last, $max, $growth)
    Write-Host "Calls: $($call - 100)"
}
finally {
    try { $process.StandardInput.Close() } catch { }
    if (-not $process.WaitForExit(3000)) { $process.Kill($true) }
    Remove-Item -Recurse -Force $temp -ErrorAction SilentlyContinue
}
