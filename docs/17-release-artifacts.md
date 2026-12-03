# Release artifacts

`scripts/release.ps1` produces the release artifact and the accompanying metadata:

```powershell
.\scripts\release.ps1
```

It refuses to run on a dirty working tree. It writes to `dist/`:

| File | Purpose |
|---|---|
| `Axiom.McpGuard.exe` | NativeAOT connector |
| `SHA256SUMS.txt` | SHA-256 checksum of the executable |
| `release.json` | version, commit, runtime, size, SHA-256, build time |
| `sbom.json` | minimal CycloneDX-shaped SBOM |
| `packages.txt` | resolved NuGet package list for the app project |

## Before publishing

1. Run `.\scripts\verify.ps1` on a clean Windows 11 VM and keep `reports/verification.md`.
2. Run `.\scripts\real-mcp-smoke.ps1` against the real MCP servers you support.
3. Sign `Axiom.McpGuard.exe` with Authenticode. This script deliberately does **not** sign; signing
   needs the release certificate and must remain an explicit step.
4. Publish the exe, `SHA256SUMS.txt`, `release.json` and `sbom.json` together.
5. Record the commit and verification report in the release notes.

## What is not covered

- Code signing / timestamping.
- Installer packaging (MSIX/MSI) and auto-update.
- Reproducible-build attestation or SLSA provenance.
- macOS notarization and Linux package signing.
