# SPDX-License-Identifier: GPL-3.0-or-later
# Sign the published connector with Authenticode and verify the signature.
param(
    [string]$FilePath = 'dist/Axiom.McpGuard.exe',
    [Parameter(Mandatory = $true)][string]$Thumbprint,
    [string]$TimestampUrl = 'http://timestamp.digicert.com'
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
if ($signature.Status -ne 'Valid') {
    throw "Signature is not valid: $($signature.StatusMessage)"
}
