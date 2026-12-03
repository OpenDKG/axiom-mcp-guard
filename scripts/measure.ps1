# SPDX-License-Identifier: GPL-3.0-or-later
# Phase 0 measurement helper: NativeAOT startup and proxy RSS.

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'src/Axiom.McpGuard/bin/Release/net10.0/win-x64/publish/Axiom.McpGuard.exe'
$dotnet = if ($env:DOTNET_ROOT) { Join-Path $env:DOTNET_ROOT 'dotnet.exe' } else { 'dotnet' }
$mock = Join-Path $root 'tools/Axiom.McpGuard.MockServer/bin/Release/net10.0/Axiom.McpGuard.MockServer.dll'
$pin = Join-Path $env:TEMP 'axiom-perf-pin.json'
$evidence = Join-Path $env:TEMP 'axiom-perf-evidence.jsonl'

$times = @()
for ($index = 0; $index -lt 20; $index++) {
    $measure = Measure-Command { & $exe --version | Out-Null }
    $times += $measure.TotalMilliseconds
}

$stats = $times | Measure-Object -Minimum -Average -Maximum
Write-Host ("Cold version start ms: min={0:N1} avg={1:N1} max={2:N1}" -f $stats.Minimum, $stats.Average, $stats.Maximum)

$psi = [System.Diagnostics.ProcessStartInfo]::new()
$psi.FileName = $exe
$psi.Arguments = "--server-id perf --pin `"$pin`" --evidence `"$evidence`" --trust-on-first-use -- `"$dotnet`" `"$mock`" --era legacy"
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true

$process = [System.Diagnostics.Process]::Start($psi)
Start-Sleep -Milliseconds 800
$process.Refresh()
Write-Host ("Proxy RSS MB: {0:N1}" -f ($process.WorkingSet64 / 1MB))

try { $process.StandardInput.Close() } catch { }
if (-not $process.WaitForExit(3000)) { $process.Kill($true) }
Remove-Item $pin, $evidence -ErrorAction SilentlyContinue
