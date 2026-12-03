# SPDX-License-Identifier: GPL-3.0-or-later
# Build the release artifact, checksums, a minimal SBOM and a release manifest.
param(
    [string]$Runtime = 'win-x64',
    [string]$Configuration = 'Release',
    [string]$Output = 'dist',
    [switch]$SkipPublish
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root $Output
$project = Join-Path $root 'src/Axiom.McpGuard/Axiom.McpGuard.csproj'
$dotnetExeName = if ($IsWindows -or $env:OS -eq 'Windows_NT') { 'dotnet.exe' } else { 'dotnet' }
$dotnet = if ($env:DOTNET_ROOT) { Join-Path $env:DOTNET_ROOT $dotnetExeName } else { 'dotnet' }

$dirty = git -C $root status --porcelain
if ($LASTEXITCODE -ne 0) {
    throw "git status failed with exit code $LASTEXITCODE"
}
if ($dirty) {
    throw 'The working tree is dirty. Commit or stash changes before producing a release artifact.'
}

[xml]$props = Get-Content (Join-Path $root 'Directory.Build.props')
$version = @($props.Project.PropertyGroup | ForEach-Object { $_.Version } | Where-Object { $_ }) | Select-Object -First 1
if ([string]::IsNullOrWhiteSpace($version)) { $version = '0.0.0' }
$commit = (git -C $root rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0) {
    throw "git rev-parse HEAD failed with exit code $LASTEXITCODE"
}

if (-not $SkipPublish) {
    & (Join-Path $PSScriptRoot 'publish.ps1') -Runtime $Runtime -Configuration $Configuration -Output $Output
    if ($LASTEXITCODE -ne 0) { throw 'publish.ps1 failed' }

    Get-ChildItem $out -Filter *.pdb -File -ErrorAction SilentlyContinue | Remove-Item -Force
}

$binaryName = if ($Runtime -like 'win-*') { 'Axiom.McpGuard.exe' } else { 'Axiom.McpGuard' }
$exe = Join-Path $out $binaryName
if (-not (Test-Path $exe)) { throw "Published executable not found: $exe" }
$item = Get-Item $exe
$hash = (Get-FileHash $exe -Algorithm SHA256).Hash

$checksums = Join-Path $out 'SHA256SUMS.txt'
Set-Content -Path $checksums -Value ("{0}  {1}" -f $hash.ToLowerInvariant(), $item.Name) -Encoding ASCII

$release = [ordered]@{
    name = 'Axiom.McpGuard'
    version = $version
    commit = $commit
    runtime = $Runtime
    targetFramework = 'net10.0'
    builtAtUtc = (Get-Date).ToUniversalTime().ToString('O')
    file = $item.Name
    sizeBytes = $item.Length
    sha256 = $hash.ToLowerInvariant()
}
$release | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $out 'release.json') -Encoding UTF8

$dotnetVersion = (& $dotnet --version | Out-String).Trim()
if ($LASTEXITCODE -ne 0) {
    throw "dotnet --version failed with exit code $LASTEXITCODE"
}

$sbom = [ordered]@{
    bomFormat = 'CycloneDX'
    specVersion = '1.5'
    version = 1
    metadata = [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString('O')
        component = [ordered]@{
            type = 'application'
            name = 'Axiom.McpGuard'
            version = $version
        }
    }
    components = @(
        [ordered]@{
            type = 'framework'
            name = '.NET Runtime'
            version = $dotnetVersion
        }
    )
}
$sbom | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $out 'sbom.json') -Encoding UTF8

$packages = & $dotnet list $project package --include-transitive
if ($LASTEXITCODE -ne 0) {
    throw "dotnet list package failed with exit code $LASTEXITCODE"
}
Set-Content -Path (Join-Path $out 'packages.txt') -Value $packages -Encoding UTF8

Write-Host ("Release artifact: {0}" -f $exe)
Write-Host ("Version:         {0}" -f $version)
Write-Host ("Commit:          {0}" -f $commit)
Write-Host ("SHA256:          {0}" -f $hash)
Write-Host ("Checksums:       {0}" -f $checksums)
Write-Host ("Manifest:        {0}" -f (Join-Path $out 'release.json'))
Write-Host ("SBOM:            {0}" -f (Join-Path $out 'sbom.json'))
if (-not $SkipPublish) {
    Write-Host 'Code signing is not performed by this script; sign the exe before publishing.'
}
