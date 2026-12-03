# SPDX-License-Identifier: GPL-3.0-or-later
# Sign the published connector with Authenticode and verify the signature.
param(
    [string]$FilePath = 'dist/Axiom.McpGuard.exe',
    [Parameter(Mandatory = $true)][string]$Thumbprint,
    [string]$TimestampUrl = 'https://timestamp.digicert.com'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = if ([System.IO.Path]::IsPathRooted($FilePath)) { $FilePath } else { Join-Path $root $FilePath }
if (-not (Test-Path $exe)) { throw "File not found: $exe" }

$signtoolCommand = Get-Command signtool.exe -ErrorAction SilentlyContinue
$signtool = if ($signtoolCommand) { $signtoolCommand.Source } else { $null }
if (-not $signtool) {
    $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/bin'
    if (Test-Path $kits) {
        $signtool = Get-ChildItem $kits -Recurse -Filter signtool.exe -File |
            Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
            Sort-Object FullName -Descending |
            Select-Object -First 1 -ExpandProperty FullName
    }
}
if (-not $signtool) { throw 'signtool.exe not found. Install the Windows SDK signing tools.' }

& $signtool sign /sha1 $Thumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 $exe
if ($LASTEXITCODE -ne 0) { throw "signtool failed with exit code $LASTEXITCODE" }

$signature = Get-AuthenticodeSignature $exe
Write-Host "Signature status: $($signature.Status)"
Write-Host "Signer:           $($signature.SignerCertificate.Subject)"
Write-Host "Timestamp signer: $(if ($signature.TimeStamperCertificate) { $signature.TimeStamperCertificate.Subject } else { '<none>' })"
if ($signature.Status -ne 'Valid') {
    throw "Signature is not valid: $($signature.StatusMessage)"
}
if ($null -eq $signature.TimeStamperCertificate) {
    throw 'Signature is missing a valid timestamp certificate.'
}

$dir = Split-Path -Parent $exe
$item = Get-Item $exe
$hash = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLowerInvariant()

$checksums = Join-Path $dir 'SHA256SUMS.txt'
if (Test-Path $checksums) {
    $lines = @(Get-Content -Path $checksums)
    $updated = $false
    $newLines = @(foreach ($line in $lines) {
        if ($line -match ('\s+' + [regex]::Escape($item.Name) + '$')) {
            $updated = $true
            "{0}  {1}" -f $hash, $item.Name
        } else {
            $line
        }
    })
    if (-not $updated) {
        $newLines += ("{0}  {1}" -f $hash, $item.Name)
    }
    Set-Content -Path $checksums -Value $newLines -Encoding ASCII
    Write-Host "Updated checksums: $checksums"
}

$releaseJson = Join-Path $dir 'release.json'
if (Test-Path $releaseJson) {
    $manifest = Get-Content -Path $releaseJson -Raw | ConvertFrom-Json
    if ($manifest.PSObject.Properties['sha256']) {
        $manifest.sha256 = $hash
    } else {
        $manifest | Add-Member -NotePropertyName 'sha256' -NotePropertyValue $hash
    }
    if ($manifest.PSObject.Properties['sizeBytes']) {
        $manifest.sizeBytes = $item.Length
    } else {
        $manifest | Add-Member -NotePropertyName 'sizeBytes' -NotePropertyValue $item.Length
    }
    $manifest | ConvertTo-Json -Depth 4 | Set-Content -Path $releaseJson -Encoding UTF8
    Write-Host "Updated manifest:  $releaseJson"
}
