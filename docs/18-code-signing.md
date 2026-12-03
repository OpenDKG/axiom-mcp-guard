# Code signing

`scripts/sign.ps1` signs the published connector with Authenticode and verifies the result.

```powershell
.\scripts\sign.ps1 -Thumbprint <certificate-thumbprint>
```

It uses `signtool.exe` from the PATH or the Windows SDK, SHA-256 file digest and a timestamp
server. It fails if the resulting signature is not `Valid`.

## What the script does not do

- It does not create or store a certificate. Use your organization's code-signing certificate.
- It does not sign the SBOM or checksum files.
- It does not notarize macOS or sign Linux packages.

## Release order

1. `.\scripts\release.ps1`
2. `.\scripts\sign.ps1 -Thumbprint <thumbprint>`
3. Verify the signature on a clean machine.
4. Publish `Axiom.McpGuard.exe`, `SHA256SUMS.txt`, `release.json` and `sbom.json`.

The SHA-256 in `SHA256SUMS.txt` is calculated before signing. Re-run `scripts/release.ps1` after
signing if you want the manifest to match the signed bytes, or record the signed hash separately.
