# SPDX-License-Identifier: GPL-3.0-or-later
# Clean-VM runtime measurements: cold start and resident memory with a Python mock MCP server.
param(
    [string]$Guard = 'C:\Temp\Axiom.McpGuard.exe',
    [string]$ServerCommand = 'python',
    [string]$ServerArguments = 'C:\Temp\mock_mcp.py'
)

$ErrorActionPreference = 'Stop'
$times = @()
1..20 | ForEach-Object {
    $times += (Measure-Command { & $Guard --version | Out-Null }).TotalMilliseconds
}
$stats = $times | Measure-Object -Minimum -Average -Maximum
Write-Host ("Cold version start ms: min={0:N1} avg={1:N1} max={2:N1}" -f $stats.Minimum, $stats.Average, $stats.Maximum)

$temp = Join-Path $env:TEMP 'axiom-mcpguard-vm-runtime'
New-Item -ItemType Directory -Force -Path $temp | Out-Null
$pin = Join-Path $temp 'pin.json'
$evidence = Join-Path $temp 'evidence.jsonl'
$psi = [System.Diagnostics.ProcessStartInfo]::new()
$psi.FileName = $Guard
$psi.Arguments = "--server-id vm-runtime --pin `"$pin`" --evidence `"$evidence`" --trust-on-first-use -- `"$ServerCommand`" `"$ServerArguments`""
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
    if (-not $task.Wait(10000)) { throw "Timed out. $($process.StandardError.ReadToEnd())" }
    return $task.Result
}
try {
    Send '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
    [void](ReadLineWithTimeout)
    Send '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
    [void](ReadLineWithTimeout)
    Start-Sleep -Milliseconds 800
    $process.Refresh()
    Write-Host ("Proxy RSS MB: {0:N1}" -f ($process.WorkingSet64 / 1MB))
}
finally {
    try { $process.StandardInput.Close() } catch { }
    if (-not $process.WaitForExit(3000)) { $process.Kill($true) }
}
