# SPDX-License-Identifier: GPL-3.0-or-later
# End-to-end stdio benchmark: PowerShell -> guard -> mock MCP server -> back.
param(
    [int]$SmallCalls = 500,
    [int]$LargeCalls = 100,
    [int]$SmallBytes = 1024,
    [int]$LargeBytes = 524288
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$guard = Join-Path $root 'dist/Axiom.McpGuard.exe'
if (-not (Test-Path $guard)) {
    $guard = Join-Path $root 'src/Axiom.McpGuard/bin/Release/net10.0/win-x64/publish/Axiom.McpGuard.exe'
}
if (-not (Test-Path $guard)) { throw 'Guard executable not found. Run scripts/publish.ps1 first.' }
$dotnet = if ($env:DOTNET_ROOT) { Join-Path $env:DOTNET_ROOT 'dotnet.exe' } else { 'dotnet' }
$mock = Join-Path $root 'tools/Axiom.McpGuard.MockServer/bin/Release/net10.0/Axiom.McpGuard.MockServer.dll'

$temp = Join-Path $env:TEMP ('axiom-mcpguard-e2e-bench-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $temp | Out-Null
$pin = Join-Path $temp 'pin.json'
$evidence = Join-Path $temp 'evidence.jsonl'

$psi = [System.Diagnostics.ProcessStartInfo]::new()
$psi.FileName = $guard
$psi.Arguments = "--server-id bench --pin `"$pin`" --evidence `"$evidence`" --trust-on-first-use -- `"$dotnet`" `"$mock`" --era legacy"
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true
$process = [System.Diagnostics.Process]::Start($psi)
$script:id = 0

function Send([string]$json) {
    $process.StandardInput.WriteLine($json)
    $process.StandardInput.Flush()
}

function ReadLineWithTimeout() {
    $task = $process.StandardOutput.ReadLineAsync()
    if (-not $task.Wait(10000)) {
        throw "Timed out. stderr: $($process.StandardError.ReadToEnd())"
    }
    return $task.Result
}

function Measure-Call([string]$text, [int]$count) {
    $samples = New-Object 'System.Collections.Generic.List[double]'
    for ($i = 0; $i -lt $count; $i++) {
        $script:id++
        $json = '{"jsonrpc":"2.0","id":' + $script:id + ',"method":"tools/call","params":{"name":"safe_echo","arguments":{"text":"' + $text + '"}}}'
        $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        Send $json
        $response = ReadLineWithTimeout
        $elapsed = $stopwatch.Elapsed.TotalMilliseconds
        if ($response -notmatch '"result"') { throw "Unexpected response: $response" }
        $samples.Add($elapsed)
    }
    $samples.Sort()
    return @{
        Count = $samples.Count
        Min = $samples[0]
        P50 = $samples[[int][Math]::Ceiling(0.50 * $samples.Count) - 1]
        P95 = $samples[[int][Math]::Ceiling(0.95 * $samples.Count) - 1]
        P99 = $samples[[int][Math]::Ceiling(0.99 * $samples.Count) - 1]
        Max = $samples[$samples.Count - 1]
        Mean = ($samples | Measure-Object -Average).Average
    }
}

try {
    Send '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
    [void](ReadLineWithTimeout)
    Send '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
    [void](ReadLineWithTimeout)

    [void](Measure-Call ('a' * $SmallBytes) 20)
    [void](Measure-Call ('a' * $LargeBytes) 5)

    $small = Measure-Call ('a' * $SmallBytes) $SmallCalls
    $large = Measure-Call ('a' * $LargeBytes) $LargeCalls

    foreach ($entry in @(@{ Name = '1 KiB'; Value = $small }, @{ Name = '512 KiB'; Value = $large })) {
        $v = $entry.Value
        Write-Host ("{0}: calls={1} min={2:F3} mean={3:F3} p50={4:F3} p95={5:F3} p99={6:F3} max={7:F3} ms" -f `
            $entry.Name, $v.Count, $v.Min, $v.Mean, $v.P50, $v.P95, $v.P99, $v.Max)
    }
}
finally {
    try { $process.StandardInput.Close() } catch { }
    if (-not $process.WaitForExit(3000)) { $process.Kill($true) }
    Remove-Item -Recurse -Force $temp -ErrorAction SilentlyContinue
}
