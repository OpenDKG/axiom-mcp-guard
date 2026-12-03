# SPDX-License-Identifier: GPL-3.0-or-later
# Short soak: repeated safe MCP calls through the published NativeAOT guard.
param(
    [int]$Seconds = 30,
    [int]$IntervalSeconds = 2,
    [string]$ServerCommand = '',
    [string[]]$ServerArguments = @(),
    [switch]$EvidenceChain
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

if ([string]::IsNullOrWhiteSpace($ServerCommand)) {
    $dotnetExeName = if ($IsWindows -or $env:OS -eq 'Windows_NT') { 'dotnet.exe' } else { 'dotnet' }
    $ServerCommand = if ($env:DOTNET_ROOT) { Join-Path $env:DOTNET_ROOT $dotnetExeName } else { 'dotnet' }
    if ($ServerArguments.Count -eq 0) {
        $mock = Join-Path $root 'tools/Axiom.McpGuard.MockServer/bin/Release/net10.0/Axiom.McpGuard.MockServer.dll'
        if (-not (Test-Path $mock)) {
            throw "Mock server assembly not found: $mock. Build the solution first or pass -ServerCommand and -ServerArguments."
        }
        $ServerArguments = @($mock, '--era', 'legacy')
    }
}

$resolvedServerCommand = $null
if (Test-Path $ServerCommand) {
    $resolvedServerCommand = (Resolve-Path $ServerCommand).Path
} else {
    $cmd = Get-Command $ServerCommand -ErrorAction SilentlyContinue
    if ($cmd) {
        $resolvedServerCommand = $cmd.Source
    }
}
if (-not $resolvedServerCommand) {
    throw "Server command not found: $ServerCommand"
}

function Format-ProcessArg([string]$value) {
    if ([string]::IsNullOrEmpty($value)) { return '""' }
    if ($value -notmatch '[\s"]') { return $value }
    return '"' + ($value -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"'
}

$temp = Join-Path $env:TEMP ('axiom-mcpguard-soak-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $temp | Out-Null
$pin = Join-Path $temp 'pin.json'
$evidence = Join-Path $temp 'evidence.jsonl'
$evidenceKey = Join-Path $temp 'evidence.key'
$evidenceChainFile = "$evidence.chain.jsonl"
$stderrLog = Join-Path $temp 'stderr.log'

$guardArgs = @(
    '--server-id', 'soak',
    '--pin', $pin,
    '--evidence', $evidence,
    '--trust-on-first-use'
)
if ($EvidenceChain) {
    $guardArgs += @('--evidence-chain', '--evidence-key', $evidenceKey)
}
$guardArgs += '--'
$guardArgs += $resolvedServerCommand
$guardArgs += $ServerArguments

$psi = [System.Diagnostics.ProcessStartInfo]::new()
$psi.FileName = $guard
$psi.Arguments = ($guardArgs | ForEach-Object { Format-ProcessArg $_ }) -join ' '
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true

$process = $null
$stderrStream = $null
$stderrDrainTask = $null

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
    $stderrStream = [System.IO.File]::Create($stderrLog)
    $process = [System.Diagnostics.Process]::Start($psi)
    $stderrDrainTask = $process.StandardError.BaseStream.CopyToAsync($stderrStream)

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

    try { $process.StandardInput.Close() } catch { }
    if (-not $process.WaitForExit(3000)) {
        $process.Kill($true)
        [void]$process.WaitForExit(2000)
    }
    if ($null -ne $stderrDrainTask) {
        [void]$stderrDrainTask.Wait(2000)
    }

    if ($samples.Count -eq 0) {
        throw 'Soak failed: collected 0 RSS samples.'
    }

    $first = $samples[0]
    $last = $samples[-1]
    $max = ($samples | Measure-Object -Maximum).Maximum
    $growth = if ($first -gt 0) { (($last - $first) / $first) * 100 } else { 0 }
    Write-Host ("Soak: {0} samples over {1}s, RSS first={2} MiB last={3} MiB max={4} MiB growth={5:N1}%" -f $samples.Count, $Seconds, $first, $last, $max, $growth)
    Write-Host "Calls: $($call - 100)"

    if ($samples.Count -ge 2 -and $growth -gt 10) {
        throw ("Soak failed: RSS growth {0:N1}% exceeded 10% threshold (first={1} MiB, last={2} MiB)." -f $growth, $first, $last)
    }

    if (-not (Test-Path $evidence)) {
        throw "Soak failed: evidence file not found at $evidence."
    }
    $evidenceLines = @(Get-Content -Path $evidence | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($evidenceLines.Count -eq 0) {
        throw "Soak failed: evidence file is empty at $evidence."
    }
    $lineNumber = 0
    foreach ($line in $evidenceLines) {
        $lineNumber++
        try {
            $null = $line | ConvertFrom-Json
        }
        catch {
            throw "Soak failed: unparseable JSONL in evidence file at line ${lineNumber}: $($_.Exception.Message)"
        }
    }
    Write-Host "Evidence: $($evidenceLines.Count) valid JSONL entries"

    if ($EvidenceChain) {
        if (-not (Test-Path $evidenceChainFile)) {
            throw "Soak failed: evidence chain file not found at $evidenceChainFile."
        }
        if (-not (Test-Path $evidenceKey)) {
            throw "Soak failed: evidence key file not found at $evidenceKey."
        }
        $verifyOutput = & $guard evidence verify --evidence $evidence --chain $evidenceChainFile --key $evidenceKey 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) {
            throw "Soak failed: evidence chain verification failed (exit $LASTEXITCODE): $($verifyOutput.Trim())"
        }
        Write-Host $verifyOutput.Trim()
    }
}
finally {
    if ($null -ne $process) {
        try { $process.StandardInput.Close() } catch { }
        try {
            if (-not $process.HasExited) {
                if (-not $process.WaitForExit(3000)) { $process.Kill($true) }
            }
        } catch { }
        $process.Dispose()
    }
    if ($null -ne $stderrDrainTask) {
        try { [void]$stderrDrainTask.Wait(1000) } catch { }
    }
    if ($null -ne $stderrStream) {
        try { $stderrStream.Dispose() } catch { }
    }
    Remove-Item -Recurse -Force $temp -ErrorAction SilentlyContinue
}
