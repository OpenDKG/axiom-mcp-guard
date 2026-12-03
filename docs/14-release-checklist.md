# Release checklist / clean-VM verification

The connector is functionally complete for Lite mode, but a release needs evidence from a clean
machine. Run this checklist before tagging a release or porting `mcp.verify_pin` into Axiom.

## 1. Clean Windows 11 VM

- Fresh Windows 11 x64 VM, no .NET SDK, no Node, no Docker.
- Windows Defender enabled; no developer exclusions.
- Install the .NET 10 SDK only for the build step (or build on CI and copy `dist/Axiom.McpGuard.exe`).
- Verify the published exe is self-contained: it runs without the SDK.

```powershell
.\scripts\verify.ps1 -SoakSeconds 30
```

The script runs build, tests, NativeAOT publish, 1 KiB/512 KiB benchmarks and a short soak, and writes
`reports/verification.md`.

## 2. Real MCP client/server matrix

| Client | Server | What to verify |
|---|---|---|
| Cursor | filesystem MCP server | `tools/list`, safe read, protected-path block |
| Claude Code | filesystem MCP server | wrapper startup, pin approval, evidence |
| Codex | filesystem MCP server | `/hooks` is unrelated; MCP wrapper still works |
| OpenCode / OpenChamber | filesystem MCP server | wrapper startup, safe call, blocked call |

First smoke each server directly through the guard:

```powershell
.\scripts\real-mcp-smoke.ps1 -ServerCommand '<server.exe>' -ServerArguments '<args>' -Tool '<tool>' -ArgumentsJson '<json>'
```

Then check:

- the client starts the wrapper, not the raw server;
- `tools/list` shows the tools;
- a safe call succeeds;
- a protected path is blocked with `PATH-001`;
- a changed tool schema blocks with `PIN-CHANGED`;
- `doctor --config` sees the wrapper in the client config.

## 3. 24-hour soak

```powershell
.\scripts\soak.ps1 -Seconds 86400 -IntervalSeconds 30
```

Acceptance: no crash, no orphan MCP server, RSS growth under 10% after warm-up, evidence chain
verifies.

## 4. Release artifacts

- Code-sign `Axiom.McpGuard.exe` (Authenticode; notarization if macOS is added).
- Publish SHA-256 checksums and an SBOM.
- Re-run `scripts/verify.ps1` on the signed artifact.
- Record the report and the exact commit in the release notes.

## 5. Known gaps before calling it production

- Per-user install is advisory; a same-user agent can replace the binary or edit the MCP config.
- On Windows, the HMAC key is protected with DPAPI (`DPAPI1` envelope); macOS Keychain / Linux Secret Service remain follow-ups.
- No Authenticode code-signing certificate or `signtool.exe` is installed on the current workstation (release signing blocker).
- Remote MCP HTTP/OAuth is out of scope.
- The signed external ruleset updater is out of scope; baseline rules ship with the binary.
- Axiom `mcp.verify_pin` is not yet in `Axiom.Service`; the guard-side client and stub E2E exist.
