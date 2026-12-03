# Handoff 04: Axiom MCP Guard — release and integration

Last updated: 2026-12-03

| Item | Value |
|---|---|
| Repositories | `https://github.com/a-51-50/axiom-mcp-guard` (private) & `https://github.com/OpenDKG/axiom-mcp-guard` (private) |
| Branch | `main` |
| Last hardening commit | `d8eaf93` |
| Status | Phase 0 Lite + security hardening + Windows DPAPI complete; 24h soak, client installs, signing cert, and Axiom port pending |
| Tests | 138 passed, 0 failed |
| NativeAOT binary | 5.17 MiB |
| Working tree | clean |

This is a connector-only repository. It does not contain OpenDKG/Axiom source. Do not modify
OpenDKG/Axiom without explicit approval from the repository owner.

## Read first

1. `README.md` — scope, commands and current status.
2. `docs/05-phase0-results.md` — what is implemented and measured.
3. `docs/14-release-checklist.md` — release gate.
4. `docs/21-clean-vm-results.md` — latest clean-VM evidence.
5. `docs/06-axiom-ipc-contract.md` and `docs/07-axiom-e2e.md` — the deferred Axiom integration.
6. `docs/02-threat-model.md` — what the guard does and does not protect.

## Ground rules

- Keep the repository private.
- Never commit VM passwords, API keys, private keys, certificate private keys or real user secrets.
- Do not run the production `Axiom.Service` on a development host if it starts firewall, DNS or
  monitoring workers. Use the contract stub or a test pipe.
- Do not claim a performance or soak pass from a `complete` status alone; inspect the actual output.
- Do not treat the per-user install as tamper-proof. It is advisory by design.
- Do not change the wire contract in `docs/06-axiom-ipc-contract.md` silently; update the doc and
  both ends together.

## Current evidence

| Check | Result |
|---|---|
| `dotnet build Axiom.McpGuard.slnx -c Release` | Passed, 0 warnings |
| `dotnet test tests/Axiom.McpGuard.Tests -c Release` | 83 passed |
| NativeAOT publish `win-x64` | 4.98 MiB |
| Local 1 KiB p99 | 0.463 ms |
| Local 512 KiB p99 | 4.478 ms |
| Clean VM 1 KiB p99 | 1.772 ms |
| Clean VM 512 KiB p99 | 28.758-33.382 ms (three 2,000-iteration runs) |
| Clean VM cold start | 45.8 ms average |
| Clean VM RSS | 10.1 MiB |
| 30 s soak | 10.6 → 10.8 MiB (+1.9%) |
| 5 min soak | 10.0 → 10.8 MiB (+8.0%), from an earlier build |
| 24 h soak | **not run** |

Latest generated report: `docs/15-verification-local.md` and `reports/verification.md`.

## Build, test and publish

On this workstation the .NET 10 SDK is under `%TEMP%\dotnet-sdk-10`:

```powershell
$env:DOTNET_ROOT = "$env:TEMP\dotnet-sdk-10"
$env:PATH = "$env:DOTNET_ROOT;$env:PATH"

dotnet build Axiom.McpGuard.slnx -c Release
dotnet test tests/Axiom.McpGuard.Tests/Axiom.McpGuard.Tests.csproj -c Release
```

Full local gate (build, tests, NativeAOT publish, benchmarks, short soak):

```powershell
.\scripts\verify.ps1 -SoakSeconds 30
```

This writes `reports/verification.md`. It republishes into `dist/`, so do not run it after signing
the release executable unless you have copied the signed file elsewhere first.

Publish only:

```powershell
.\scripts\publish.ps1
```

Release metadata (checksums, `release.json`, SBOM, package list):

```powershell
.\scripts\release.ps1
```

`release.ps1` refuses to run on a dirty working tree.

## Architecture map

| Path | Purpose |
|---|---|
| `src/Axiom.McpGuard/Program.cs` | CLI entry point and flags |
| `src/Axiom.McpGuard.Core/Proxy/McpProxy.cs` | stdio proxy, era detection, pin checks, call/result flow |
| `src/Axiom.McpGuard.Core/Inspection/` | argument, path, secret, shell, result, MRTR and task inspection |
| `src/Axiom.McpGuard.Core/Pinning/PinStore.cs` | local pin/pending store |
| `src/Axiom.McpGuard.Core/Enforcement/` | guard-side Axiom named-pipe client and verdict handling |
| `src/Axiom.McpGuard.Core/Audit/` | evidence writer and HMAC chain |
| `src/Axiom.McpGuard.Core/Protocol/` | MCP eras, framing and protocol types |
| `src/Axiom.McpGuard/DoctorCommand.cs` | pin, hash, config and capability checks |
| `tools/Axiom.McpGuard.MockServer/` | legacy/modern mock MCP server for tests |
| `tools/Axiom.McpGuard.AxiomStub/` | contract-faithful Axiom IPC stub |
| `tests/Axiom.McpGuard.Tests/` | unit, integration and E2E tests |
| `scripts/` | publish, install, verify, smoke, soak, release, sign, VM checks |

## Remaining work

### 1. 24-hour soak (release blocker)

Goal: prove the guard does not leak memory, crash, or leave an orphan MCP server over a full day.

Preconditions:

- Published `dist/Axiom.McpGuard.exe` at the commit being released.
- A machine that will stay awake for 24 hours.
- A mock MCP server that the soak script can start.

On a host with the .NET 10 runtime installed:

```powershell
.\scripts\publish.ps1
.\scripts\soak.ps1 -Seconds 86400 -IntervalSeconds 30
```

The script sends `safe_echo` every 30 seconds and reports first/last/max RSS and growth.

Acceptance:

- no crash and no orphaned server process after the run;
- RSS growth under 10% after warm-up;
- evidence is written and parseable;
- result recorded in `docs/12-soak.md` with commit, date and duration.

Gaps to close first if the soak must run on the clean VM:

- `scripts/soak.ps1` currently starts `dotnet` plus
  `tools/Axiom.McpGuard.MockServer/bin/Release/net10.0/Axiom.McpGuard.MockServer.dll`.
  The clean VM is not supposed to have the .NET SDK. Either publish the mock server self-contained
  for `win-x64`, add `-ServerCommand`/`-ServerArguments` parameters to `soak.ps1`, or use the
  Python mock server already present in the VM.
- `soak.ps1` currently passes `--evidence` but not `--evidence-chain`. If the release requires chain
  verification after the soak, add `--evidence-chain` and a key path to the soak setup.
- Keep the VM guest credentials out of the repository. They are in the unattend XML in the VM
  folder; read them there and pass them only to `VBoxManage`.

### 2. Real MCP client/server matrix (release blocker)

Goal: prove that real clients start the wrapper, not the raw server, and that blocks still work.

Clients from `docs/19-client-matrix.md`:

- Cursor;
- Claude Code;
- Codex;
- OpenCode/OpenChamber.

For each client and a real filesystem MCP server, verify:

- the client starts `Axiom.McpGuard.exe` as the MCP command;
- `tools/list` shows the expected tools;
- a safe read succeeds;
- a protected path such as `~/.ssh/id_rsa` is blocked with `PATH-001`;
- changing a tool description or schema produces `PIN-CHANGED`;
- `doctor --config <client-config> --expect Axiom.McpGuard` recognizes the wrapper.

First smoke the server directly through the guard:

```powershell
.\scripts\real-mcp-smoke.ps1 `
  -ServerCommand '<server.exe>' `
  -ServerArguments '<args>' `
  -Tool '<tool>' `
  -ArgumentsJson '<json>'
```

Then add the wrapper through the client's own configuration UI or file. `scripts/client-matrix.ps1`
prints snippets; it never edits client configuration.

Record the matrix results in `docs/19-client-matrix.md`, including client versions and dates.

### 3. Code signing and signed release (release blocker)

Goal: produce a signed NativeAOT executable with matching checksums, SBOM and verification report.

Preconditions:

- Authenticode code-signing certificate with its private key in the Windows certificate store.
- Windows SDK `signtool.exe`.
- Clean working tree.

Steps:

```powershell
git status --porcelain
.\scripts\verify.ps1 -SoakSeconds 30
.\scripts\release.ps1
.\scripts\sign.ps1 -Thumbprint <certificate-thumbprint>
Get-AuthenticodeSignature .\dist\Axiom.McpGuard.exe | Format-List
```

Important: `verify.ps1` republishes into `dist/`. Run it **before** `release.ps1`/`sign.ps1`, or add
a `-SkipPublish`/`-UseExisting` switch so the signed file can be verified without being overwritten.
The same applies to any later `release.ps1` run.

Acceptance:

- `Get-AuthenticodeSignature` reports `Valid` and a timestamp;
- `dist/SHA256SUMS.txt`, `dist/release.json` and `dist/sbom.json` match the signed file;
- the verification report names the exact commit;
- the signed executable is copied to a separate artifact folder before any rebuild.

If no certificate is available, stop here and record the blocker; do not publish an unsigned file as
a release.

### 4. Axiom `mcp.verify_pin` port (blocked on owner approval)

Goal: move pin ownership and the MCP verdict path into the production `Axiom.Service`.

Current state:

- the guard-side client, DTOs, fallback behavior and contract-faithful stub E2E are implemented;
- `Axiom.Service` already has `enforcement.evaluate`;
- `Axiom.Service` does **not** yet have `mcp.verify_pin`;
- no Axiom changes have been made or pushed from this repository.

Required steps after explicit approval:

1. Clone OpenDKG/Axiom fresh from upstream; do not rely on any temporary clone.
2. Read `docs/06-axiom-ipc-contract.md` and `docs/07-axiom-e2e.md`.
3. Add `mcp.verify_pin` to the same named-pipe envelope used by `enforcement.evaluate`.
4. Make the service own the pin store and return `pinRevision`, `approved`, `blocked`,
   `requiresApproval` and `reason`.
5. Emit `EnforcementReceiptV1` for both the pin decision and the tool-call decision.
6. Advertise the `mcp.verify_pin` / `mcpContext` capability; the guard must report `DEGRADED` and
   fall back to local pins when it is absent.
7. Point the guard at the real `Axiom.Service.v1` pipe and run the cases from `docs/07` against the
   real service, not the stub.
8. Keep the test service isolated from host firewall/DNS/monitoring state.

Acceptance:

- safe call allowed through the real service;
- changed tool blocked with `PIN-CHANGED`;
- policy-blocked target blocked by `enforcement.evaluate`;
- receipts contain server, tool, schema, argument and executable hashes plus `pinRevision`;
- `doctor` reports Axiom-enforced, not degraded.

Do not start this task without the owner's explicit permission.

### 5. DPAPI / OS key store for the evidence chain (DONE on Windows — `7aac7cd`)

Completed for Windows:

- `src/Axiom.McpGuard.Core/Audit/EvidenceChain.cs` wraps the 32-byte HMAC key with Win32 DPAPI
  (`CurrentUser` scope, `DPAPI1` envelope via `crypt32.dll` P/Invoke, zero extra NuGet packages),
  migrates legacy raw 32-byte keys atomically in place, and rejects tampered blobs with
  `InvalidDataException`.
- `EvidenceWriter` synchronizes cross-process writes via a named `Mutex` and performs atomic
  rotation; `EvidenceChain.Verify` uses `FixedTimeEquals`.
- Verified end-to-end with `scripts/soak.ps1 -Seconds 20 -IntervalSeconds 5 -EvidenceChain`
  (`Evidence chain: OK (9 entries)`) and 6 new tests in `EvidenceHardeningTests.cs`.
- macOS Keychain / Linux Secret Service remain optional non-Windows follow-ups.

### 6. Real modern MCP server (`subscriptions/listen`)

Goal: validate the modern-era path against a real server, not only the mock.

Current state: `ModernSubscriptionIntegrationTests` and the mock server cover the protocol shape.
Still needed:

- a real MCP server that supports `2026-07-28` and `subscriptions/listen`;
- `tools/list_changed` invalidates the pin and the proxy does not crash;
- no unsolicited `server/discover` probe is sent;
- evidence and doctor output remain correct.

Record the server name/version and the observed notifications.

### 7. CI runner/billing

Current state: `.github/workflows/ci.yml` builds and tests on `windows-latest`/`ubuntu-latest` and
publishes the NativeAOT artifact. Recent runs fail before any step: `runner_name` is empty,
`steps=0`, all jobs fail in seconds. Local build, tests and publish are green. This is an
infrastructure/billing/runner problem, not a compile failure.

Options:

1. Add GitHub Actions minutes or resolve the private-repository billing limit.
2. Register a self-hosted Windows runner and change `runs-on` to its labels.
3. Keep the local `scripts/verify.ps1` gate and treat CI as non-blocking until billing is fixed.

Do not make the repository public to avoid the billing limit.

Acceptance: a push run executes every step and uploads the NativeAOT artifact, or the repository
owner explicitly accepts the local gate as the release gate.

### 8. Blackbox signal path (design decision)

The guard can emit evidence and enforcement verdicts, but the integration with Agent Blackbox is not
decided. Choose between the existing Axiom Python bridge and an HTTP verdict route, document the
decision, then implement and test it. This is not required for Lite mode.

### 9. Installer packaging (out of scope for v0.1)

`scripts/install.ps1` supports per-user and machine-wide copies. MSIX/MSI packaging, auto-update,
reproducible-build attestation and macOS/Linux packaging are out of scope. Add them only with a new
release decision.

## Known tooling gaps

- Resolved in `d8eaf93`: `verify.ps1 -SkipPublish`, `release.ps1 -SkipPublish`, `soak.ps1` async
  stderr draining + `-ServerCommand`/`-ServerArguments` + `-EvidenceChain`, and `sign.ps1`
  `https://` timestamp + automatic `SHA256SUMS.txt`/`release.json` refresh.
- The clean VM does not have the .NET SDK; build on the host and copy the published executable.
- CI is red for infrastructure/billing reasons; local verification is the current gate.
- `sign.ps1` needs a certificate thumbprint and Windows SDK `signtool.exe` (neither is currently
  installed on this workstation).

## Current workstation notes

- .NET 10 SDK: `%TEMP%\dotnet-sdk-10` (set `DOTNET_ROOT` and prepend it to `PATH`).
- VM: `Win11-E2E`, VirtualBox headless, snapshot `f029-verified`, at `F:\bb-lab\vms\Win11-E2E`.
- `VBoxManage.exe`: `H:\VBox\VBoxManage.exe`.
- Guest credentials: read them from the VM's unattend XML; never copy them into the repository.
- Current VM state: powered off.
- The VM has Python 3.12 and the test scripts in `C:\Temp` from the previous run.
- Temporary Axiom clone: `%TEMP%\opendkg-axiom`, clean and unmodified. Clone fresh for any real port.
- Latest local report: `reports/verification.md`.

## Handoff checklist

- [ ] Clone the repository and confirm the latest commit and clean tree.
- [ ] Read the six documents listed at the top.
- [ ] Run `scripts/verify.ps1 -SoakSeconds 30` and compare with the evidence table.
- [ ] Confirm whether Axiom changes are authorized before touching OpenDKG/Axiom.
- [ ] Pick the first release blocker: 24h soak, client matrix, or signing.
- [ ] Update `docs/05-phase0-results.md`, `docs/14-release-checklist.md` and the relevant evidence
      document after each completed gate.
- [ ] Record the exact commit and artifact hash in release notes.

## Definition of done for v0.1

- [ ] 24h soak passes on the target Windows machine.
- [ ] All four clients pass the matrix.
- [ ] Signed executable, checksums and SBOM published together.
- [ ] Axiom real-service E2E passes, if the Axiom milestone is in scope.
- [ ] CI green or the local gate explicitly accepted as the release gate.
- [ ] No known high-severity finding in the threat model is unaddressed.
