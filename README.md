# Axiom MCP Guard

**Phase 0 spike and reference implementation for an MCP guard inside the OpenDKG/Axiom ecosystem.**

> Status: **Phase 0 Lite + security hardening complete on Windows x64**. This repository is an open-source engineering component for the OpenDKG/Axiom ecosystem. It is not a substitute for Axiom's existing agent guard or Agent Blackbox.
>
> Measured locally: NativeAOT binary **5.17 MiB**, **138 tests passing** (0 warnings), 1 KiB p99 **0.341 ms**, 512 KiB p99 **5.123 ms**, Windows DPAPI (`DPAPI1`) HMAC key protection, and real `@modelcontextprotocol/server-filesystem` smoke passing. See `docs/21-clean-vm-results.md` and `docs/05-phase0-results.md`. The service-side `mcp.verify_pin` port is open in `OpenDKG/Axiom#70`.

## What this is

A small, NativeAOT-friendly .NET stdio proxy that sits between an MCP client and a local MCP server. It is intended to become `Axiom.McpGuard`, the MCP-specific layer that complements Axiom's existing:

- `AgentCommandGuard` (local pre-tool checks in agent hooks),
- `enforcement.evaluate` (policy verdicts and `EnforcementReceiptV1` receipts),
- `agent-evidence.jsonl` (local evidence feed),
- Agents / Guard Health UI.

It does **not** replace Axiom, Agent Blackbox, or Axiom's agent hooks. It covers the MCP surface: tool schemas, server identity, tool arguments, tool results, MRTR input requests, and task results.

## Scope for v0.1

- Local **stdio** MCP servers only.
- Dual-era MCP: legacy `2025-11-25` and modern `2026-07-28`.
- Passive era detection; the proxy never sends an unsolicited `server/discover` probe.
- Full tool-definition pinning (name, title, description, input/output schema, annotations, icons).
- Server executable / args / cwd / env-key pinning.
- Argument inspection for protected paths, secrets, destructive shell patterns and metadata endpoints.
- Result inspection for secret leakage, prompt-injection signals and oversized output.
- MRTR (`input_required`) inspection: `inputRequests`, retry `arguments`, and `inputResponses`.
- `tasks/get` result inspection.
- `subscriptions/listen` / legacy `tools/list_changed` pin invalidation.
- Local verdicts plus an optional Axiom named-pipe enforcement client.
- Append-only JSONL evidence in Axiom's existing `agent-evidence.jsonl` shape.

## Non-goals

- Remote Streamable HTTP MCP / OAuth.
- A new firewall, DNS filter, process monitor or OS sandbox.
- A replacement for Axiom's 11 agent-hook adapters.
- A Rust rewrite of `AgentCommandGuard`.
- An external ruleset updater (v0.1 embeds its baseline rules).
- A localhost dashboard.

## Current limitations

- `mcp.verify_pin` is implemented guard-side and against a contract-faithful Axiom stub; the production `Axiom.Service` still needs the command. Without `--axiom-ipc`, the pin store is a local JSON file.
- Per-user installation is **advisory**: a same-user agent can replace the shim or edit its MCP config. Protected mode requires a machine-wide install and service fingerprints; see `docs/02-threat-model.md`.
- `subscriptions/listen` is handled for pin invalidation, but a real long-lived stream needs an integration test with a modern server.
- Task result inspection is implemented for `tasks/get`/`tasks/update`; a task handle that is never polled is passed through.
- The Axiom E2E uses `Axiom.McpGuard.AxiomStub`, not the production service; see `docs/07-axiom-e2e.md`.
- No remote MCP HTTP proxy; no OAuth; no OS sandbox.

## Build

Requires the .NET 10 SDK and, for NativeAOT on Windows, the MSVC build tools.

```powershell
dotnet build Axiom.McpGuard.slnx -c Release
dotnet test tests/Axiom.McpGuard.Tests/Axiom.McpGuard.Tests.csproj -c Release
dotnet publish src/Axiom.McpGuard/Axiom.McpGuard.csproj -c Release -r win-x64 -p:PublishAot=true
```

## Run

```powershell
Axiom.McpGuard --server-id project-tracker --pin .\pins\project-tracker.json -- C:\Tools\project-tracker\server.exe --stdio
```

By default the proxy is in **enforce** mode for high-confidence findings and **audit** mode for advisory findings. Use `--audit` to record only, `--fail-closed` to block a tool call when the guard cannot judge it, and `--axiom-ipc` to ask a local Axiom service through `enforcement.evaluate` (falls back to local verdicts when the service is not running).

In Lite mode, approve or reject changed tools with the local pin commands:

```powershell
Axiom.McpGuard pins list --pin .\pins\project-tracker.json
Axiom.McpGuard pins approve --pin .\pins\project-tracker.json --tool read_file
```

See `docs/08-local-pins.md`.

Check the connector without starting a server:

```powershell
Axiom.McpGuard doctor --pin .\pins\project-tracker.json --evidence .\agent-evidence.jsonl --config .\mcp.json
```

`--config` checks that the MCP client config still references the guard wrapper. See
`docs/09-doctor.md`. Enable the HMAC evidence chain with `--evidence-chain` and verify it with
`Axiom.McpGuard evidence verify`; see `docs/13-evidence-chain.md`. Measure the inspection hot path:

```powershell
Axiom.McpGuard benchmark --case large --size 1024 --iterations 10000
```

See `docs/10-benchmarks.md`. Measure the full stdio path:

```powershell
.\scripts\e2e-benchmark.ps1
```

See `docs/20-e2e-benchmark.md`.

Short soak:

```powershell
.\scripts\soak.ps1 -Seconds 30
```

See `docs/12-soak.md`. Run the reproducible local verification gate:

```powershell
.\scripts\verify.ps1 -SkipSoak
```

See `docs/14-release-checklist.md` and the local report in `docs/15-verification-local.md`.

Smoke a real MCP stdio server through the guard:

```powershell
.\scripts\real-mcp-smoke.ps1 -ServerCommand 'C:\Tools\my-server.exe' -ServerArguments '--stdio'
```

See `docs/16-real-mcp-smoke.md`. Print client configuration snippets:

```powershell
.\scripts\client-matrix.ps1 -ServerCommand 'C:\Tools\my-server.exe' -ServerArguments '--stdio'
```

See `docs/19-client-matrix.md`. Sign the release artifact:

```powershell
.\scripts\sign.ps1 -Thumbprint <certificate-thumbprint>
```

See `docs/18-code-signing.md`.

Install per-user (advisory) or machine-wide (protected):

```powershell
.\scripts\publish.ps1
.\scripts\install.ps1
```

See `docs/11-install.md`. Build release metadata (checksums, manifest, SBOM):

```powershell
.\scripts\release.ps1
```

See `docs/17-release-artifacts.md`.

## Repository layout

| Path | Purpose |
|---|---|
| `src/Axiom.McpGuard.Core` | Protocol, pinning, inspection, verdicts, IPC client |
| `src/Axiom.McpGuard` | NativeAOT stdio proxy entry point |
| `tools/Axiom.McpGuard.MockServer` | Legacy/modern MCP mock server for tests |
| `tests/Axiom.McpGuard.Tests` | Unit and integration tests |
| `docs/` | Plan, architecture, threat model, MCP conformance, ADRs |
| `docs/handoff/` | Implementation handoffs; `04-handoff.md` is the current one |

## Code Signing Policy

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

- **Committers and reviewers:** OpenDKG / `a-51-50` project maintainers.
- **Approvers:** OpenDKG repository owners.
- **Scope:** Only official tagged releases built cleanly from `main` via `.github/workflows/release-signpath.yml` are submitted for signing.
- **Privacy:** This software is 100% local-first and offline on the hot path; it sends **no telemetry, analytics, or user data** to any external server.

## License

GNU GPL v3.0 or later. See `LICENSE` and `NOTICE`.
