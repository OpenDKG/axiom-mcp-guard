# SPDX-License-Identifier: GPL-3.0-or-later
# Reproducible connector verification: build, tests, NativeAOT, benchmarks, optional soak.
param(
    [int]$SoakSeconds = 30,
    [switch]$SkipSoak,
    [string]$Output = 'reports/verification.md'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dotnet = if ($env:DOTNET_ROOT) { Join-Path $env:DOTNET_ROOT 'dotnet.exe' } else { 'dotnet' }
$report = New-Object System.Collections.Generic.List[string]
$started = Get-Date

function Add-Line([string]$text) {
    $script:report.Add($text)
    Write-Host $text
}

function Run-Step([string]$name, [scriptblock]$action) {
    Add-Line "## $name"
    Add-Line ''
    $output = & $action 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        Add-Line '```text'
        Add-Line $output.Trim()
        Add-Line '```'
        throw "$name failed (exit $LASTEXITCODE)"
    }

    Add-Line '```text'
    Add-Line $output.Trim()
    Add-Line '```'
    Add-Line ''
}

Push-Location $root
try {
    Add-Line '# Connector verification'
    Add-Line ''
    Add-Line "- Started: $($started.ToString('O'))"
    Add-Line "- Machine: $env:COMPUTERNAME"
    Add-Line "- OS: $([System.Environment]::OSVersion.VersionString)"
    Add-Line "- PowerShell: $($PSVersionTable.PSVersion)"
    Add-Line ''

    Run-Step 'Build' { & $dotnet build 'Axiom.McpGuard.slnx' -c Release --nologo }
    Run-Step 'Tests' { & $dotnet test 'tests/Axiom.McpGuard.Tests/Axiom.McpGuard.Tests.csproj' -c Release --nologo --no-build }
    Run-Step 'NativeAOT publish' { & $dotnet publish 'src/Axiom.McpGuard/Axiom.McpGuard.csproj' -c Release -r win-x64 -p:PublishAot=true --nologo -o 'dist' }

    $exe = Join-Path $root 'dist/Axiom.McpGuard.exe'
    if (-not (Test-Path $exe)) { throw "Published executable not found: $exe" }
    $item = Get-Item $exe
    $hash = (Get-FileHash $exe -Algorithm SHA256).Hash
    Add-Line '## Artifact'
    Add-Line ''
    Add-Line "- Path: ``$exe``"
    Add-Line ("- Size: {0:N2} MiB ({1} bytes)" -f ($item.Length / 1MB), $item.Length)
    Add-Line "- SHA256: ``$hash``"
    Add-Line ''

    Add-Line '## 1 KiB benchmark'
    Add-Line ''
    $small = & $exe benchmark --case large --size 1024 --iterations 10000 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw '1 KiB benchmark failed' }
    Add-Line '```text'
    Add-Line $small.Trim()
    Add-Line '```'
    Add-Line ''

    Add-Line '## 512 KiB benchmark'
    Add-Line ''
    $large = & $exe benchmark --case large --size 524288 --iterations 1000 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw '512 KiB benchmark failed' }
    Add-Line '```text'
    Add-Line $large.Trim()
    Add-Line '```'
    Add-Line ''

    if (-not $SkipSoak) {
        Add-Line '## Soak'
        Add-Line ''
        $soak = & (Join-Path $root 'scripts/soak.ps1') -Seconds $SoakSeconds -IntervalSeconds 2 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) { throw 'Soak failed' }
        Add-Line '```text'
        Add-Line $soak.Trim()
        Add-Line '```'
        Add-Line ''
    }

    Add-Line '## Result'
    Add-Line ''
    Add-Line '- Build: PASS'
    Add-Line '- Tests: PASS'
    Add-Line '- NativeAOT: PASS'
    Add-Line '- Benchmarks: PASS'
    Add-Line "- Soak: $(if ($SkipSoak) { 'SKIPPED' } else { 'PASS' })"
    Add-Line "- Finished: $((Get-Date).ToString('O'))"

    $outPath = Join-Path $root $Output
    $outDir = Split-Path -Parent $outPath
    if ($outDir) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }
    Set-Content -Path $outPath -Value $report -Encoding UTF8
    Write-Host "Report: $outPath"
}
finally {
    Pop-Location
}
